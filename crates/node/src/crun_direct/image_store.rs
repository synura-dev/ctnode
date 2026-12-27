//! Content-addressed OCI Distribution v2 image store for `CrunDirectDriver`.
//!
//! - Pulls OCI / Docker v2 manifests and layers over HTTPS/HTTP (`hyper` 1 + `tokio-rustls`).
//! - Uses per-digest `flock` locks (`<hex>.download.lock`, `<hex>.unpack.lock`) so concurrent
//!   pulls of different layers never block each other.
//! - Uses RAII `TempGuard` for every `.tmp-*` file/directory so failures leave zero temp debris,
//!   and only atomically `rename`s into place after verifying `sha256` 100%.

use crate::layout::HomeLayout;
use anyhow::{anyhow, bail, Context, Result};
use http_body_util::{BodyExt, Empty};
use hyper::body::Bytes;
use hyper::header::{HeaderMap, HeaderValue, ACCEPT, AUTHORIZATION, LOCATION, WWW_AUTHENTICATE};
use hyper::{Request, StatusCode};
use hyper_util::rt::TokioIo;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::ffi::{CString, OsStr};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{lchown, FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::io::AsRawFd;
use std::path::{Component, Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpStream;
use url::Url;

const DEFAULT_REQUEST_TIMEOUT_SECS: u64 = 30;
const DEFAULT_MAX_MANIFEST_BYTES: usize = 4 * 1024 * 1024;
const DEFAULT_MAX_BLOB_BYTES: u64 = 2 * 1024 * 1024 * 1024;
const DEFAULT_MAX_UNPACKED_LAYER_BYTES: u64 = 4 * 1024 * 1024 * 1024;
const MAX_CONFIG_BLOB_BYTES: u64 = 4 * 1024 * 1024;
const MAX_REDIRECTS: usize = 3;
const USERNS_UNPACK_TIMEOUT: Duration = Duration::from_secs(600);

const ACCEPT_MANIFEST: &str = concat!(
    "application/vnd.oci.image.index.v1+json, ",
    "application/vnd.docker.distribution.manifest.list.v2+json, ",
    "application/vnd.oci.image.manifest.v1+json, ",
    "application/vnd.docker.distribution.manifest.v2+json"
);

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

fn next_tmp_suffix() -> String {
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("{}-{seq}", std::process::id())
}

/// RAII cleanup guard for temporary files/directories.
/// Deletes the path on `Drop` unless `defuse()` was called after a successful atomic `rename`.
struct TempGuard {
    path: Option<PathBuf>,
    is_dir: bool,
}

impl TempGuard {
    fn file(path: PathBuf) -> Self {
        Self {
            path: Some(path),
            is_dir: false,
        }
    }

    fn dir(path: PathBuf) -> Self {
        Self {
            path: Some(path),
            is_dir: true,
        }
    }

    fn path(&self) -> &Path {
        self.path.as_deref().expect("TempGuard already defused")
    }

    fn defuse(&mut self) {
        self.path = None;
    }
}

impl Drop for TempGuard {
    fn drop(&mut self) {
        if let Some(p) = self.path.take() {
            if self.is_dir {
                let _ = fs::remove_dir_all(&p);
            } else {
                let _ = fs::remove_file(&p);
            }
        }
    }
}

/// Per-resource exclusive `flock` guard (released automatically when dropped).
struct FileLock {
    _file: File,
}

impl FileLock {
    fn acquire_exclusive(lock_path: &Path) -> Result<Self> {
        if let Some(parent) = lock_path.parent() {
            fs::create_dir_all(parent)
                .with_context(|| format!("create lock parent {}", parent.display()))?;
        }
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(lock_path)
            .with_context(|| format!("open lock {}", lock_path.display()))?;
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) } != 0 {
            return Err(io::Error::last_os_error())
                .with_context(|| format!("flock {}", lock_path.display()));
        }
        Ok(Self { _file: file })
    }
}

async fn acquire_lock_async(lock_path: PathBuf) -> Result<FileLock> {
    tokio::task::spawn_blocking(move || FileLock::acquire_exclusive(&lock_path))
        .await
        .context("join flock task")?
}

/// Parsed OCI image reference (`[http(s)://][registry/]repository[:tag|@sha256:...]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImageRef {
    pub scheme: String,
    pub registry: String,
    pub repository: String,
    pub reference: String,
    pub original: String,
}

impl ImageRef {
    pub fn parse(raw: &str) -> Result<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            bail!("image_store: empty image reference");
        }
        if trimmed.contains('\0') || trimmed.contains(' ') {
            bail!("image_store: invalid whitespace/nul in image reference: {trimmed:?}");
        }

        let (scheme, rest) = if let Some(r) = trimmed.strip_prefix("http://") {
            ("http".to_string(), r)
        } else if let Some(r) = trimmed.strip_prefix("https://") {
            ("https".to_string(), r)
        } else {
            ("https".to_string(), trimmed)
        };

        // Split reference (@digest or :tag after last '/')
        let (name_part, reference) = if let Some((name, dig)) = rest.split_once('@') {
            if dig.is_empty() {
                bail!("image_store: empty digest in {trimmed:?}");
            }
            (name, dig.to_string())
        } else {
            let last_slash = rest.rfind('/');
            let last_colon = rest.rfind(':');
            match (last_slash, last_colon) {
                (Some(s), Some(c)) if c > s => (&rest[..c], rest[c + 1..].to_string()),
                (None, Some(c)) => (&rest[..c], rest[c + 1..].to_string()),
                _ => (rest, "latest".to_string()),
            }
        };

        if name_part.is_empty() || reference.is_empty() {
            bail!("image_store: malformed image reference: {trimmed:?}");
        }

        let (registry, repository) = match name_part.split_once('/') {
            Some((first, tail))
                if first.contains('.') || first.contains(':') || first == "localhost" =>
            {
                let reg = if first == "docker.io" {
                    "registry-1.docker.io".to_string()
                } else {
                    first.to_string()
                };
                let repo = if reg == "registry-1.docker.io" && !tail.contains('/') {
                    format!("library/{tail}")
                } else {
                    tail.to_string()
                };
                (reg, repo)
            }
            Some(_) => ("registry-1.docker.io".to_string(), name_part.to_string()),
            None => (
                "registry-1.docker.io".to_string(),
                format!("library/{name_part}"),
            ),
        };

        if repository.is_empty() || repository.contains("..") {
            bail!("image_store: invalid repository in {trimmed:?}");
        }

        Ok(Self {
            scheme,
            registry,
            repository,
            reference,
            original: trimmed.to_string(),
        })
    }

    /// Deterministic, filesystem-safe key for `store/images/refs/<key>.json`.
    pub fn ref_key(&self) -> String {
        let canonical = format!("{}/{}:{}", self.registry, self.repository, self.reference);
        hex_encode(&Sha256::digest(canonical.as_bytes()))
    }

    fn manifest_url(&self) -> String {
        format!(
            "{}://{}/v2/{}/manifests/{}",
            self.scheme, self.registry, self.repository, self.reference
        )
    }

    fn manifest_by_digest_url(&self, digest: &str) -> String {
        format!(
            "{}://{}/v2/{}/manifests/{}",
            self.scheme, self.registry, self.repository, digest
        )
    }

    fn blob_url(&self, digest: &str) -> String {
        format!(
            "{}://{}/v2/{}/blobs/{}",
            self.scheme, self.registry, self.repository, digest
        )
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ImageConfig {
    #[serde(default)]
    pub env: Vec<String>,
    #[serde(default)]
    pub cmd: Vec<String>,
    #[serde(default)]
    pub entrypoint: Vec<String>,
    #[serde(default)]
    pub working_dir: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ImageMeta {
    pub image: String,
    pub manifest_digest: String,
    /// Unpacked layer sha256 hex digests ordered from base -> top.
    pub layers: Vec<String>,
    pub config: ImageConfig,
}

#[derive(Debug, Deserialize)]
struct OciDescriptor {
    #[serde(rename = "mediaType", default)]
    media_type: String,
    digest: String,
    #[serde(default)]
    platform: Option<OciPlatform>,
}

#[derive(Debug, Deserialize)]
struct OciPlatform {
    #[serde(default)]
    architecture: String,
    #[serde(default)]
    os: String,
}

#[derive(Debug, Deserialize)]
struct OciManifestOrIndex {
    #[serde(default)]
    manifests: Option<Vec<OciDescriptor>>,
    #[serde(default)]
    config: Option<OciDescriptor>,
    #[serde(default)]
    layers: Option<Vec<OciDescriptor>>,
}

#[derive(Debug, Deserialize)]
struct OciConfigBlob {
    #[serde(default)]
    config: Option<OciConfigInner>,
}

#[derive(Debug, Deserialize)]
struct OciConfigInner {
    #[serde(rename = "Env", default)]
    env: Option<Vec<String>>,
    #[serde(rename = "Cmd", default)]
    cmd: Option<Vec<String>>,
    #[serde(rename = "Entrypoint", default)]
    entrypoint: Option<Vec<String>>,
    #[serde(rename = "WorkingDir", default)]
    working_dir: Option<String>,
}

#[derive(Debug, Deserialize)]
struct BearerTokenResp {
    #[serde(default)]
    token: Option<String>,
    #[serde(default)]
    access_token: Option<String>,
}

/// Layers keep setuid bits, so only the store's own mode and owner keep other host users out.
/// `Err` says what is wrong; with `repair`, loose modes are tightened instead. A symlink or a
/// foreign owner is never repaired. A store that does not exist yet is fine.
fn check_layer_store(layout: &HomeLayout, uid: u32, repair: bool) -> Result<()> {
    // parent first: whoever may write it can swap the store. (directory, bits it must not have)
    let dirs = [(layout.images_dir(), 0o022), (layout.image_layers_v2_dir(), 0o077)];
    for (dir, banned) in dirs {
        let md = match fs::symlink_metadata(&dir) {
            Ok(md) => md,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e).with_context(|| format!("layer store {}", dir.display())),
        };
        if !md.is_dir() {
            bail!("layer store: {} is not a directory", dir.display());
        }
        if md.uid() != uid {
            bail!("layer store: {} is owned by uid {}, not {uid}", dir.display(), md.uid());
        }
        let mode = md.mode() & 0o777;
        if mode & banned == 0 {
            continue;
        }
        if !repair {
            bail!("layer store: {} has mode {mode:o}, other users can reach setuid files", dir.display());
        }
        fs::set_permissions(&dir, fs::Permissions::from_mode(mode & !banned))
            .with_context(|| format!("layer store: chmod {}", dir.display()))?;
    }
    Ok(())
}

/// Repair the layer store's modes, or fail closed.
pub fn secure_layer_store(layout: &HomeLayout) -> Result<()> {
    // SAFETY: `geteuid` cannot fail.
    check_layer_store(layout, unsafe { libc::geteuid() }, true)
}

/// Line for `ctnode doctor`; reports only.
pub fn layer_store_warning(layout: &HomeLayout) -> Option<String> {
    // SAFETY: `geteuid` cannot fail.
    let found = check_layer_store(layout, unsafe { libc::geteuid() }, false);
    found.err().map(|e| format!("warning: {e:#}"))
}

/// Content-addressed OCI image store backed by `HomeLayout`.
#[derive(Debug, Clone)]
pub struct ImageStore {
    layout: HomeLayout,
    request_timeout: Duration,
    max_manifest_bytes: usize,
    max_blob_bytes: u64,
    allow_http: bool,
    /// `(userns, helper binary)`: unpack inside this namespace so layers keep their owners.
    userns: Option<(Arc<OwnedFd>, PathBuf)>,
}

impl ImageStore {
    pub fn new(layout: HomeLayout) -> Self {
        Self {
            layout,
            request_timeout: Duration::from_secs(DEFAULT_REQUEST_TIMEOUT_SECS),
            max_manifest_bytes: DEFAULT_MAX_MANIFEST_BYTES,
            max_blob_bytes: DEFAULT_MAX_BLOB_BYTES,
            allow_http: false,
            userns: None,
        }
    }

    pub fn with_userns(mut self, userns: OwnedFd, helper_bin: PathBuf) -> Self {
        self.userns = Some((Arc::new(userns), helper_bin));
        self
    }

    pub fn with_allow_http(mut self, allow: bool) -> Self {
        self.allow_http = allow;
        self
    }

    pub fn layout(&self) -> &HomeLayout {
        &self.layout
    }

    pub fn layer_dir(&self, hex_digest: &str) -> Result<PathBuf> {
        validate_sha256_hex(hex_digest)?;
        Ok(self.layout.image_layers_v2_dir().join(hex_digest))
    }

    pub fn blob_path(&self, hex_digest: &str) -> Result<PathBuf> {
        validate_sha256_hex(hex_digest)?;
        Ok(self.layout.blobs_dir().join(hex_digest))
    }

    pub fn ref_meta_path(&self, image_ref: &ImageRef) -> PathBuf {
        self.layout
            .image_refs_dir()
            .join(format!("{}.json", image_ref.ref_key()))
    }

    /// Reads cached image metadata if the ref has already been pulled.
    pub fn get_ref(&self, raw_ref: &str) -> Result<Option<ImageMeta>> {
        let parsed = ImageRef::parse(raw_ref)?;
        let path = self.ref_meta_path(&parsed);
        if !path.is_file() {
            return Ok(None);
        }
        let data = fs::read_to_string(&path)
            .with_context(|| format!("read image ref {}", path.display()))?;
        let meta: ImageMeta = serde_json::from_str(&data)
            .with_context(|| format!("parse image ref {}", path.display()))?;
        Ok(Some(meta))
    }

    /// Returns cached image metadata without touching the network if the ref JSON exists
    /// and every unpacked layer directory is present on disk.
    pub fn get_cached(&self, raw_ref: &str) -> Result<Option<ImageMeta>> {
        let Some(meta) = self.get_ref(raw_ref)? else {
            return Ok(None);
        };
        if meta.layers.is_empty() {
            return Ok(None);
        }
        for hex in &meta.layers {
            let dir = match self.layer_dir(hex) {
                Ok(d) => d,
                Err(_) => return Ok(None),
            };
            if !dir.is_dir() {
                return Ok(None);
            }
        }
        Ok(Some(meta))
    }

    /// Rebuilds the missing layers of a pulled ref from the local blobs, without network.
    /// None when the ref was never pulled or a blob is gone.
    pub async fn restore(&self, raw_ref: &str) -> Result<Option<ImageMeta>> {
        let Some(meta) = self.get_ref(raw_ref)? else {
            return Ok(None);
        };
        let mut blobs = Vec::with_capacity(meta.layers.len());
        for hex in &meta.layers {
            let blob = self.blob_path(hex)?;
            if !blob.is_file() {
                return Ok(None);
            }
            blobs.push((hex, blob));
        }
        if blobs.is_empty() {
            return Ok(None);
        }
        for (hex, blob) in blobs {
            // empty media type: the compression is read from the blob itself
            self.unpack_layer(&blob, hex, "").await?;
        }
        Ok(Some(meta))
    }

    /// Pulls an OCI image (idempotently), verifies all blob `sha256` digests, unpacks layers
    /// atomically under per-digest `flock`, and saves ref metadata to `store/images/refs/`.
    pub async fn pull(&self, raw_ref: &str) -> Result<ImageMeta> {
        self.layout.ensure_base_dirs()?;
        let image_ref = ImageRef::parse(raw_ref)?;
        if image_ref.scheme == "http" && !self.allow_http {
            bail!("image_store: plain http:// is disabled for {}", image_ref.original);
        }

        let mut token: Option<String> = None;

        // 1. Fetch manifest (or OCI index / manifest list)
        let (manifest_bytes, manifest_digest) = self
            .fetch_manifest_bytes(&image_ref.manifest_url(), &mut token)
            .await?;

        if image_ref.reference.starts_with("sha256:") {
            let _ = parse_sha256_digest(&image_ref.reference)?;
            if manifest_digest != image_ref.reference {
                bail!(
                    "image_store: manifest digest mismatch: expected {}, got {}",
                    image_ref.reference,
                    manifest_digest
                );
            }
        }

        let parsed: OciManifestOrIndex =
            serde_json::from_slice(&manifest_bytes).context("parse OCI manifest/index JSON")?;

        let (final_manifest, final_digest) = if let Some(manifests) = parsed.manifests {
            let arch = host_oci_arch();
            let chosen = manifests
                .iter()
                .find(|d| {
                    d.platform
                        .as_ref()
                        .map(|p| p.os == "linux" && p.architecture == arch)
                        .unwrap_or(false)
                })
                .ok_or_else(|| {
                    anyhow!("image_store: no manifest matching linux/{arch} in index")
                })?;

            let _ = parse_sha256_digest(&chosen.digest)?;
            let url = image_ref.manifest_by_digest_url(&chosen.digest);
            let (sub_bytes, sub_digest) = self.fetch_manifest_bytes(&url, &mut token).await?;
            if sub_digest != chosen.digest {
                bail!(
                    "image_store: platform manifest digest mismatch: expected {}, got {}",
                    chosen.digest,
                    sub_digest
                );
            }
            let sub: OciManifestOrIndex =
                serde_json::from_slice(&sub_bytes).context("parse platform OCI manifest")?;
            (sub, sub_digest)
        } else {
            (parsed, manifest_digest)
        };

        let config_desc = final_manifest
            .config
            .ok_or_else(|| anyhow!("image_store: manifest missing config descriptor"))?;
        let layer_descs = final_manifest
            .layers
            .ok_or_else(|| anyhow!("image_store: manifest missing layers"))?;

        // 2. Fetch & parse config blob
        let config_blob_path = self
            .fetch_blob(&image_ref, &config_desc.digest, &mut token)
            .await?;
        let config = parse_image_config(&config_blob_path)?;

        // 3. Fetch & atomically unpack each layer (base -> top)
        let mut layer_hexes = Vec::with_capacity(layer_descs.len());
        for desc in &layer_descs {
            let hex = parse_sha256_digest(&desc.digest)?;
            let blob_path = self.fetch_blob(&image_ref, &desc.digest, &mut token).await?;
            self.unpack_layer(&blob_path, &hex, &desc.media_type).await?;
            layer_hexes.push(hex);
        }

        // 4. Atomically write ref JSON
        let meta = ImageMeta {
            image: image_ref.original.clone(),
            manifest_digest: final_digest,
            layers: layer_hexes,
            config,
        };
        self.save_ref_meta(&image_ref, &meta)?;
        Ok(meta)
    }

    /// Downloads a blob into `store/blobs/sha256/<hex>` with per-digest `flock`,
    /// streaming `Sha256` verification, and RAII cleanup of `.tmp-*` on any failure.
    pub async fn fetch_blob(
        &self,
        image_ref: &ImageRef,
        digest: &str,
        token: &mut Option<String>,
    ) -> Result<PathBuf> {
        let hex = parse_sha256_digest(digest)?;
        let dest = self.layout.blobs_dir().join(&hex);
        if dest.is_file() {
            return Ok(dest);
        }

        let lock_path = self.layout.blobs_dir().join(format!("{hex}.download.lock"));
        let _lock = acquire_lock_async(lock_path).await?;
        if dest.is_file() {
            return Ok(dest);
        }

        let url = image_ref.blob_url(digest);
        let tmp_path = self
            .layout
            .blobs_dir()
            .join(format!(".tmp-{hex}-{}", next_tmp_suffix()));
        let mut guard = TempGuard::file(tmp_path.clone());

        let got_hex = self
            .download_to_file_with_auth(&url, guard.path(), token)
            .await?;
        if got_hex != hex {
            bail!("image_store: sha256 mismatch for {digest}: expected {hex}, got {got_hex}");
        }

        fs::rename(guard.path(), &dest)
            .with_context(|| format!("atomic rename blob to {}", dest.display()))?;
        guard.defuse();
        Ok(dest)
    }

    /// Unpacks a tar / tar.gz / tar.zst layer blob atomically into `store/images/layers_v2/<hex>`,
    /// inside the user namespace when one is set. The store is 0700: layers keep setuid bits.
    /// Uses per-digest `flock` (`<hex>.unpack.lock`) and RAII `TempGuard` for `.tmp-*`.
    pub async fn unpack_layer(
        &self,
        blob_path: &Path,
        hex_digest: &str,
        media_type: &str,
    ) -> Result<PathBuf> {
        let dest_dir = self.layer_dir(hex_digest)?;
        secure_layer_store(&self.layout)?;
        if dest_dir.is_dir() {
            return Ok(dest_dir);
        }

        let layers = self.layout.image_layers_v2_dir();
        fs::create_dir_all(&layers)
            .and_then(|()| fs::set_permissions(&layers, fs::Permissions::from_mode(0o700)))
            .with_context(|| format!("create layer store {}", layers.display()))?;
        let _lock = acquire_lock_async(layers.join(format!("{hex_digest}.unpack.lock"))).await?;
        if dest_dir.is_dir() {
            return Ok(dest_dir);
        }

        let tmp_dir = layers.join(format!(".tmp-{hex_digest}-{}", next_tmp_suffix()));
        fs::create_dir(&tmp_dir)
            .with_context(|| format!("create tmp layer dir {}", tmp_dir.display()))?;
        let mut guard = TempGuard::dir(tmp_dir.clone());

        match &self.userns {
            Some((userns, helper)) => {
                let mut cmd = tokio::process::Command::new(helper);
                cmd.kill_on_drop(true)
                    .args(["__userns", "unpack", "--blob"])
                    .arg(blob_path)
                    .args(["--media", media_type, "--dest"])
                    .arg(&tmp_dir)
                    .arg("--max")
                    .arg(DEFAULT_MAX_UNPACKED_LAYER_BYTES.to_string())
                    .env(super::userns::LAYERS_ENV, &layers)
                    .stdin(Stdio::null());
                // SAFETY: the hook only calls `setns`; `userns` outlives the child's spawn.
                unsafe {
                    cmd.pre_exec(super::userns::setns_pre_exec(userns.as_raw_fd(), None))
                };
                let out = tokio::time::timeout(USERNS_UNPACK_TIMEOUT, cmd.output())
                    .await
                    .context("image_store: unpack in user namespace timed out")?
                    .context("image_store: run __userns unpack")?;
                if !out.status.success() {
                    bail!("{}", String::from_utf8_lossy(&out.stderr).trim());
                }
            }
            None => {
                let (blob, media) = (blob_path.to_path_buf(), media_type.to_string());
                tokio::task::spawn_blocking(move || {
                    let max = DEFAULT_MAX_UNPACKED_LAYER_BYTES;
                    unpack_archive_into(&blob, &tmp_dir, &media, max, None)
                })
                .await
                .context("join unpack_layer task")??;
            }
        }

        fs::rename(guard.path(), &dest_dir)
            .with_context(|| format!("atomic rename layer to {}", dest_dir.display()))?;
        guard.defuse();
        Ok(dest_dir)
    }

    fn save_ref_meta(&self, image_ref: &ImageRef, meta: &ImageMeta) -> Result<()> {
        let dest = self.ref_meta_path(image_ref);
        let tmp = self
            .layout
            .image_refs_dir()
            .join(format!(".tmp-{}-{}", image_ref.ref_key(), next_tmp_suffix()));
        let mut guard = TempGuard::file(tmp);
        let bytes = serde_json::to_vec_pretty(meta).context("serialize ImageMeta")?;
        fs::write(guard.path(), &bytes)
            .with_context(|| format!("write tmp ref {}", guard.path().display()))?;
        fs::rename(guard.path(), &dest)
            .with_context(|| format!("atomic rename ref to {}", dest.display()))?;
        guard.defuse();
        Ok(())
    }

    async fn fetch_manifest_bytes(
        &self,
        url: &str,
        token: &mut Option<String>,
    ) -> Result<(Vec<u8>, String)> {
        let resp = self
            .http_get_bytes_with_auth(url, Some(ACCEPT_MANIFEST), self.max_manifest_bytes, token)
            .await?;
        let digest = format!("sha256:{}", hex_encode(&Sha256::digest(&resp.body)));
        Ok((resp.body, digest))
    }

    async fn http_get_bytes_with_auth(
        &self,
        url: &str,
        accept: Option<&str>,
        max_bytes: usize,
        token: &mut Option<String>,
    ) -> Result<HttpBytesResp> {
        let resp = self
            .http_get_bytes(url, accept, token.as_deref(), max_bytes)
            .await?;
        if resp.status == StatusCode::UNAUTHORIZED {
            if let Some(www) = resp
                .headers
                .get(WWW_AUTHENTICATE)
                .and_then(|v| v.to_str().ok())
            {
                let new_tok = self.fetch_bearer_token(www).await?;
                *token = Some(new_tok);
                let retry = self
                    .http_get_bytes(url, accept, token.as_deref(), max_bytes)
                    .await?;
                if !retry.status.is_success() {
                    bail!("image_store: HTTP {} for {url}", retry.status);
                }
                return Ok(retry);
            }
        }
        if !resp.status.is_success() {
            bail!("image_store: HTTP {} for {url}", resp.status);
        }
        Ok(resp)
    }

    async fn download_to_file_with_auth(
        &self,
        url: &str,
        dest_tmp: &Path,
        token: &mut Option<String>,
    ) -> Result<String> {
        match self
            .http_get_to_file(url, token.as_deref(), dest_tmp)
            .await?
        {
            StreamOutcome::Ok(hex) => Ok(hex),
            StreamOutcome::Unauthorized(Some(www)) => {
                let new_tok = self.fetch_bearer_token(&www).await?;
                *token = Some(new_tok);
                match self
                    .http_get_to_file(url, token.as_deref(), dest_tmp)
                    .await?
                {
                    StreamOutcome::Ok(hex) => Ok(hex),
                    StreamOutcome::Unauthorized(_) => {
                        bail!("image_store: 401 Unauthorized after token refresh for {url}")
                    }
                }
            }
            StreamOutcome::Unauthorized(None) => {
                bail!("image_store: 401 Unauthorized without WWW-Authenticate for {url}")
            }
        }
    }

    async fn fetch_bearer_token(&self, www_auth: &str) -> Result<String> {
        let params = parse_www_authenticate_bearer(www_auth)
            .ok_or_else(|| anyhow!("image_store: unsupported WWW-Authenticate: {www_auth}"))?;
        let mut token_url = Url::parse(&params.realm)
            .with_context(|| format!("invalid bearer realm URL: {}", params.realm))?;
        {
            let mut pairs = token_url.query_pairs_mut();
            if let Some(svc) = &params.service {
                pairs.append_pair("service", svc);
            }
            if let Some(scope) = &params.scope {
                pairs.append_pair("scope", scope);
            }
        }
        let resp = self
            .http_get_bytes(token_url.as_str(), None, None, self.max_manifest_bytes)
            .await?;
        if !resp.status.is_success() {
            bail!(
                "image_store: bearer token endpoint returned HTTP {}",
                resp.status
            );
        }
        let parsed: BearerTokenResp =
            serde_json::from_slice(&resp.body).context("parse bearer token JSON")?;
        parsed
            .token
            .or(parsed.access_token)
            .filter(|t| !t.is_empty())
            .ok_or_else(|| anyhow!("image_store: empty bearer token in response"))
    }

    async fn http_get_bytes(
        &self,
        initial_url: &str,
        accept: Option<&str>,
        bearer: Option<&str>,
        max_bytes: usize,
    ) -> Result<HttpBytesResp> {
        let mut current = Url::parse(initial_url)
            .with_context(|| format!("invalid URL: {initial_url}"))?;
        let mut send_auth = bearer.map(str::to_string);

        for hop in 0..=MAX_REDIRECTS {
            self.validate_url(&current)?;
            let mut resp = self
                .send_single_request(&current, accept, send_auth.as_deref())
                .await?;
            let status = resp.status();
            let headers = resp.headers().clone();

            if is_redirect(status) {
                if hop == MAX_REDIRECTS {
                    bail!("image_store: too many redirects (>{MAX_REDIRECTS}) for {initial_url}");
                }
                let loc = headers
                    .get(LOCATION)
                    .and_then(|v| v.to_str().ok())
                    .ok_or_else(|| anyhow!("image_store: redirect without Location header"))?;
                let next = current
                    .join(loc)
                    .with_context(|| format!("invalid redirect Location: {loc}"))?;
                if next.host_str() != current.host_str() || next.port_or_known_default() != current.port_or_known_default() {
                    send_auth = None;
                }
                current = next;
                continue;
            }

            let mut out = Vec::new();
            while let Some(frame) = tokio::time::timeout(self.request_timeout, resp.body_mut().frame())
                .await
                .context("timeout reading HTTP body")?
            {
                let frame = frame.context("read HTTP body frame")?;
                if let Some(chunk) = frame.data_ref() {
                    if out.len() + chunk.len() > max_bytes {
                        bail!("image_store: response exceeds max_bytes ({max_bytes})");
                    }
                    out.extend_from_slice(chunk);
                }
            }

            return Ok(HttpBytesResp {
                status,
                headers,
                body: out,
            });
        }
        unreachable!()
    }

    async fn http_get_to_file(
        &self,
        initial_url: &str,
        bearer: Option<&str>,
        dest_tmp: &Path,
    ) -> Result<StreamOutcome> {
        let mut current = Url::parse(initial_url)
            .with_context(|| format!("invalid URL: {initial_url}"))?;
        let mut send_auth = bearer.map(str::to_string);

        for hop in 0..=MAX_REDIRECTS {
            self.validate_url(&current)?;
            let mut resp = self
                .send_single_request(&current, None, send_auth.as_deref())
                .await?;
            let status = resp.status();
            let headers = resp.headers().clone();

            if is_redirect(status) {
                if hop == MAX_REDIRECTS {
                    bail!("image_store: too many redirects (>{MAX_REDIRECTS}) for {initial_url}");
                }
                let loc = headers
                    .get(LOCATION)
                    .and_then(|v| v.to_str().ok())
                    .ok_or_else(|| anyhow!("image_store: redirect without Location header"))?;
                let next = current
                    .join(loc)
                    .with_context(|| format!("invalid redirect Location: {loc}"))?;
                if next.host_str() != current.host_str() || next.port_or_known_default() != current.port_or_known_default() {
                    send_auth = None;
                }
                current = next;
                continue;
            }

            if status == StatusCode::UNAUTHORIZED {
                let www = headers
                    .get(WWW_AUTHENTICATE)
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_string);
                return Ok(StreamOutcome::Unauthorized(www));
            }
            if !status.is_success() {
                bail!("image_store: HTTP {status} downloading blob {current}");
            }

            let mut file = File::create(dest_tmp)
                .with_context(|| format!("create tmp blob {}", dest_tmp.display()))?;
            let mut hasher = Sha256::new();
            let mut written: u64 = 0;

            while let Some(frame) = tokio::time::timeout(self.request_timeout, resp.body_mut().frame())
                .await
                .context("timeout reading blob body")?
            {
                let frame = frame.context("read blob body frame")?;
                if let Some(chunk) = frame.data_ref() {
                    written = written.saturating_add(chunk.len() as u64);
                    if written > self.max_blob_bytes {
                        bail!(
                            "image_store: blob exceeds max_blob_bytes ({})",
                            self.max_blob_bytes
                        );
                    }
                    hasher.update(chunk);
                    file.write_all(chunk)
                        .with_context(|| format!("write tmp blob {}", dest_tmp.display()))?;
                }
            }
            file.flush()?;
            return Ok(StreamOutcome::Ok(hex_encode(&hasher.finalize())));
        }
        unreachable!()
    }

    fn validate_url(&self, url: &Url) -> Result<()> {
        match url.scheme() {
            "https" => {}
            "http" if self.allow_http => {}
            other => bail!("image_store: disallowed URL scheme {other:?}"),
        }
        if url.host_str().map(str::is_empty).unwrap_or(true) {
            bail!("image_store: URL missing host: {url}");
        }
        Ok(())
    }

    async fn send_single_request(
        &self,
        url: &Url,
        accept: Option<&str>,
        bearer: Option<&str>,
    ) -> Result<hyper::Response<hyper::body::Incoming>> {
        let host = url
            .host_str()
            .ok_or_else(|| anyhow!("URL missing host: {url}"))?;
        let port = url
            .port_or_known_default()
            .ok_or_else(|| anyhow!("URL missing port: {url}"))?;
        let addr = format!("{host}:{port}");

        let tcp = tokio::time::timeout(self.request_timeout, TcpStream::connect(&addr))
            .await
            .with_context(|| format!("timeout connecting to {addr}"))?
            .with_context(|| format!("connect to {addr}"))?;

        let path_and_query = match url.query() {
            Some(q) => format!("{}?{q}", url.path()),
            None => url.path().to_string(),
        };
        let host_header = match url.port() {
            Some(p) => format!("{host}:{p}"),
            None => host.to_string(),
        };

        let mut req_builder = Request::builder()
            .method("GET")
            .uri(path_and_query)
            .header("Host", host_header)
            .header("User-Agent", "ctnode-image-store/0.1");

        if let Some(a) = accept {
            req_builder = req_builder.header(ACCEPT, HeaderValue::from_str(a)?);
        }
        if let Some(tok) = bearer {
            req_builder = req_builder.header(
                AUTHORIZATION,
                HeaderValue::from_str(&format!("Bearer {tok}"))?,
            );
        }

        let req = req_builder
            .body(Empty::<Bytes>::new())
            .context("build HTTP request")?;

        if url.scheme() == "https" {
            let mut roots = rustls::RootCertStore::empty();
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            let tls_cfg = rustls::ClientConfig::builder()
                .with_root_certificates(roots)
                .with_no_client_auth();
            let connector = tokio_rustls::TlsConnector::from(Arc::new(tls_cfg));
            let server_name = rustls::pki_types::ServerName::try_from(host.to_string())
                .map_err(|_| anyhow!("invalid TLS server name: {host}"))?;
            let tls_stream = tokio::time::timeout(
                self.request_timeout,
                connector.connect(server_name, tcp),
            )
            .await
            .with_context(|| format!("TLS handshake timeout for {host}"))?
            .with_context(|| format!("TLS handshake failed for {host}"))?;

            let (mut sender, conn) =
                hyper::client::conn::http1::handshake(TokioIo::new(tls_stream))
                    .await
                    .context("HTTP/1 handshake over TLS")?;
            tokio::spawn(async move {
                let _ = conn.await;
            });
            let resp = tokio::time::timeout(self.request_timeout, sender.send_request(req))
                .await
                .context("HTTP request timeout")?
                .context("HTTP send_request")?;
            Ok(resp)
        } else {
            let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
                .await
                .context("HTTP/1 handshake")?;
            tokio::spawn(async move {
                let _ = conn.await;
            });
            let resp = tokio::time::timeout(self.request_timeout, sender.send_request(req))
                .await
                .context("HTTP request timeout")?
                .context("HTTP send_request")?;
            Ok(resp)
        }
    }
}

struct HttpBytesResp {
    status: StatusCode,
    headers: HeaderMap,
    body: Vec<u8>,
}

enum StreamOutcome {
    Ok(String),
    Unauthorized(Option<String>),
}

#[derive(Debug, PartialEq, Eq)]
struct BearerChallenge {
    realm: String,
    service: Option<String>,
    scope: Option<String>,
}

fn parse_www_authenticate_bearer(header: &str) -> Option<BearerChallenge> {
    let trimmed = header.trim();
    if trimmed.len() < 7 || !trimmed[..7].eq_ignore_ascii_case("bearer ") {
        return None;
    }
    let rest = trimmed[7..].trim();
    let mut realm = None;
    let mut service = None;
    let mut scope = None;

    // Split on commas outside double quotes.
    let mut parts = Vec::new();
    let mut start = 0usize;
    let mut in_quotes = false;
    let mut escaped = false;
    for (idx, ch) in rest.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_quotes => escaped = true,
            '"' => in_quotes = !in_quotes,
            ',' if !in_quotes => {
                parts.push(&rest[start..idx]);
                start = idx + 1;
            }
            _ => {}
        }
    }
    parts.push(&rest[start..]);

    for part in parts {
        let part = part.trim();
        if let Some((k, v)) = part.split_once('=') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim().trim_matches('"').to_string();
            match key.as_str() {
                "realm" => realm = Some(val),
                "service" => service = Some(val),
                "scope" => scope = Some(val),
                _ => {}
            }
        }
    }

    Some(BearerChallenge {
        realm: realm?,
        service,
        scope,
    })
}

fn is_redirect(status: StatusCode) -> bool {
    matches!(
        status,
        StatusCode::MOVED_PERMANENTLY
            | StatusCode::FOUND
            | StatusCode::SEE_OTHER
            | StatusCode::TEMPORARY_REDIRECT
            | StatusCode::PERMANENT_REDIRECT
    )
}

fn host_oci_arch() -> &'static str {
    match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        "arm" => "arm",
        other => other,
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

pub fn parse_sha256_digest(digest: &str) -> Result<String> {
    let hex = digest
        .strip_prefix("sha256:")
        .ok_or_else(|| anyhow!("image_store: unsupported digest algorithm: {digest:?}"))?;
    validate_sha256_hex(hex)?;
    Ok(hex.to_string())
}

pub fn validate_sha256_hex(hex: &str) -> Result<()> {
    if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!("image_store: invalid sha256 hex: {hex:?}");
    }
    Ok(())
}

fn parse_image_config(blob_path: &Path) -> Result<ImageConfig> {
    let meta = fs::metadata(blob_path)
        .with_context(|| format!("stat config blob {}", blob_path.display()))?;
    if meta.len() > MAX_CONFIG_BLOB_BYTES {
        bail!(
            "image_store: config blob exceeds max size ({MAX_CONFIG_BLOB_BYTES} bytes): {}",
            meta.len()
        );
    }
    let raw = fs::read(blob_path)
        .with_context(|| format!("read config blob {}", blob_path.display()))?;
    let parsed: OciConfigBlob =
        serde_json::from_slice(&raw).context("parse OCI image config JSON")?;
    let Some(cfg) = parsed.config else {
        return Ok(ImageConfig::default());
    };
    Ok(ImageConfig {
        env: cfg.env.unwrap_or_default(),
        cmd: cfg.cmd.unwrap_or_default(),
        entrypoint: cfg.entrypoint.unwrap_or_default(),
        working_dir: cfg.working_dir.filter(|w| !w.is_empty()),
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LayerCompression {
    Gzip,
    Zstd,
    RawTar,
}

fn detect_compression(blob_path: &Path, media_type: &str) -> Result<LayerCompression> {
    if media_type.ends_with("+gzip") || media_type.ends_with(".gzip") {
        return Ok(LayerCompression::Gzip);
    }
    if media_type.ends_with("+zstd") || media_type.ends_with(".zstd") {
        return Ok(LayerCompression::Zstd);
    }
    let mut f = File::open(blob_path)?;
    let mut magic = [0u8; 4];
    let n = f.read(&mut magic)?;
    if n >= 2 && magic[0] == 0x1f && magic[1] == 0x8b {
        return Ok(LayerCompression::Gzip);
    }
    if n >= 4 && magic == [0x28, 0xb5, 0x2f, 0xfd] {
        return Ok(LayerCompression::Zstd);
    }
    Ok(LayerCompression::RawTar)
}

pub(crate) fn unpack_archive_into(
    blob_path: &Path,
    dest_dir: &Path,
    media_type: &str,
    max_unpacked_bytes: u64,
    ids: Option<&IdLimits>,
) -> Result<()> {
    let comp = detect_compression(blob_path, media_type)?;
    let file = File::open(blob_path)
        .with_context(|| format!("open layer blob {}", blob_path.display()))?;
    match comp {
        LayerCompression::Gzip => {
            let dec = flate2::read::GzDecoder::new(file);
            unpack_tar_reader(dec, dest_dir, max_unpacked_bytes, ids)
        }
        LayerCompression::Zstd => {
            let dec = ruzstd::decoding::StreamingDecoder::new(file)
                .map_err(|e| anyhow!("zstd decoder init: {e:?}"))?;
            unpack_tar_reader(dec, dest_dir, max_unpacked_bytes, ids)
        }
        LayerCompression::RawTar => unpack_tar_reader(file, dest_dir, max_unpacked_bytes, ids),
    }
}

/// Sanitizes a tar entry path so it stays strictly inside `dest_dir`.
/// Rejects any `..` component or prefix.
fn sanitize_tar_path(raw: &Path) -> Result<Option<PathBuf>> {
    let mut clean = PathBuf::new();
    for comp in raw.components() {
        match comp {
            Component::CurDir | Component::RootDir => {}
            Component::Normal(part) => clean.push(part),
            Component::ParentDir | Component::Prefix(_) => {
                bail!("image_store: path traversal rejected in tar entry: {:?}", raw);
            }
        }
    }
    if clean.as_os_str().is_empty() {
        Ok(None)
    } else {
        Ok(Some(clean))
    }
}

/// Checks that a link target (relative to `entry_parent` inside rootfs) does not escape rootfs.
fn validate_link_target(entry_rel: &Path, link_target: &Path, is_hardlink: bool) -> Result<()> {
    if is_hardlink {
        // Hardlink targets in tar are relative to archive root.
        let mut depth: i32 = 0;
        for comp in link_target.components() {
            match comp {
                Component::CurDir | Component::RootDir => {}
                Component::Normal(_) => depth += 1,
                Component::ParentDir => {
                    depth -= 1;
                    if depth < 0 {
                        bail!(
                            "image_store: hardlink escapes rootfs: {:?} -> {:?}",
                            entry_rel,
                            link_target
                        );
                    }
                }
                Component::Prefix(_) => {
                    bail!("image_store: invalid hardlink prefix: {:?}", link_target);
                }
            }
        }
        return Ok(());
    }

    // Symlink: if absolute, check it doesn't climb above root; if relative, resolve from parent.
    let mut depth: i32 = if link_target.is_absolute() {
        0
    } else {
        entry_rel
            .parent()
            .map(|p| p.components().count() as i32)
            .unwrap_or(0)
    };
    for comp in link_target.components() {
        match comp {
            Component::CurDir | Component::RootDir => {}
            Component::Normal(_) => depth += 1,
            Component::ParentDir => {
                depth -= 1;
                if depth < 0 {
                    bail!(
                        "image_store: symlink escapes rootfs: {:?} -> {:?}",
                        entry_rel,
                        link_target
                    );
                }
            }
            Component::Prefix(_) => {
                bail!("image_store: invalid symlink prefix: {:?}", link_target);
            }
        }
    }
    Ok(())
}

/// Verifies that no ancestor component of `rel` under `base` is a symlink or non-directory.
fn ensure_no_symlink_ancestors(base: &Path, rel: &Path) -> Result<()> {
    let mut cur = base.to_path_buf();
    if let Some(parent) = rel.parent() {
        for comp in parent.components() {
            if let Component::Normal(part) = comp {
                cur.push(part);
                match fs::symlink_metadata(&cur) {
                    Ok(meta) => {
                        if !meta.file_type().is_dir() {
                            bail!(
                                "image_store: tar entry traverses symlink or non-dir component: {:?}",
                                rel
                            );
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {
                        fs::create_dir(&cur)?;
                    }
                    Err(e) => return Err(e.into()),
                }
            }
        }
    }
    Ok(())
}

/// Owners that exist in the user namespace doing the unpack, as `(first id, count)` ranges.
#[derive(Debug)]
pub(crate) struct IdLimits {
    uids: Vec<(u64, u64)>,
    gids: Vec<(u64, u64)>,
}

impl IdLimits {
    /// From the contents of `/proc/self/{uid,gid}_map` (`inside outside count` lines).
    pub(crate) fn from_maps(uid_map: &str, gid_map: &str) -> Self {
        let ranges = |map: &str| {
            map.lines()
                .filter_map(|l| {
                    let mut p = l.split_whitespace().map(str::parse::<u64>);
                    let (inside, _, count) = (p.next()?.ok()?, p.next()?.ok()?, p.next()?.ok()?);
                    Some((inside, count))
                })
                .collect()
        };
        Self {
            uids: ranges(uid_map),
            gids: ranges(gid_map),
        }
    }

    fn map(ranges: &[(u64, u64)], id: u64) -> Option<u32> {
        ranges
            .iter()
            .any(|&(first, n)| id >= first && id - first < n)
            .then(|| u32::try_from(id).ok())
            .flatten()
    }

    fn owner(&self, header: &tar::Header, rel: &Path) -> Result<(u32, u32)> {
        let check = |kind: &str, ranges: &[(u64, u64)], id: u64| {
            Self::map(ranges, id).ok_or_else(|| {
                anyhow!(
                    "image_store: {rel:?} is owned by {kind} {id}, outside the sub-{kind} range \
                     of this user (extend /etc/sub{kind})"
                )
            })
        };
        Ok((
            check("uid", &self.uids, header.uid().context("tar uid")?)?,
            check("gid", &self.gids, header.gid().context("tar gid")?)?,
        ))
    }
}

fn is_whiteout(meta: &fs::Metadata) -> bool {
    meta.file_type().is_char_device() && meta.rdev() == 0
}

fn c_path(path: &Path) -> Result<CString> {
    CString::new(path.as_os_str().as_bytes()).context("nul byte in path")
}

/// Marks a directory as hiding everything below it in lower layers.
pub(crate) fn set_opaque(dir: &Path) -> Result<()> {
    let p = c_path(dir)?;
    // SAFETY: NUL-terminated strings and a one byte value, all alive for the call.
    let rc = unsafe {
        libc::lsetxattr(
            p.as_ptr(),
            c"user.overlay.opaque".as_ptr(),
            b"y".as_ptr().cast(),
            1,
            0,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error())
            .with_context(|| format!("set opaque on {}", dir.display()));
    }
    Ok(())
}

/// OCI `.wh.` entry `name` inside `parent`, written the way overlayfs reads it.
fn apply_whiteout(parent: &Path, name: &OsStr) -> Result<()> {
    if name == ".wh..opq" {
        return set_opaque(parent);
    }
    let victim = parent.join(name);
    match fs::symlink_metadata(&victim) {
        // replaced by this same layer: a directory must still hide the lower one
        Ok(meta) if meta.is_dir() => set_opaque(&victim),
        Ok(_) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let p = c_path(&victim)?;
            // SAFETY: NUL-terminated path; a 0/0 char device needs no privilege.
            if unsafe { libc::mknod(p.as_ptr(), libc::S_IFCHR, 0) } != 0 {
                return Err(io::Error::last_os_error())
                    .with_context(|| format!("create whiteout {}", victim.display()));
            }
            Ok(())
        }
        Err(e) => Err(e.into()),
    }
}

/// Unpacks a layer. With `ids` (inside a user namespace) entries keep their tar owners;
/// without, everything stays owned by the caller.
fn unpack_tar_reader<R: Read>(
    reader: R,
    dest_dir: &Path,
    max_unpacked_bytes: u64,
    ids: Option<&IdLimits>,
) -> Result<()> {
    let mut archive = tar::Archive::new(reader);
    archive.set_preserve_permissions(true);
    archive.set_preserve_mtime(true);
    archive.set_unpack_xattrs(false);

    let mut total_written: u64 = 0;
    // applied last, children first: a read-only or foreign-owned dir must not block its entries
    let mut dirs: BTreeMap<PathBuf, (u32, Option<(u32, u32)>)> = BTreeMap::new();

    for entry_res in archive.entries().context("read tar entries")? {
        let mut entry = entry_res.context("read tar entry")?;
        let raw_path = entry.path().context("read tar entry path")?.into_owned();
        let Some(rel_path) = sanitize_tar_path(&raw_path)? else {
            continue;
        };

        let entry_type = entry.header().entry_type();

        // Validate OCI whiteout names strictly: reject `.wh.`, `.wh..`, `.wh...`, nested `.wh.`, or separators.
        let whiteout = rel_path
            .file_name()
            .and_then(|n| n.as_bytes().strip_prefix(b".wh."));
        if let Some(name) = whiteout {
            if name != b".wh..opq"
                && (matches!(name, b"" | b"." | b"..")
                    || name.contains(&b'/')
                    || name.contains(&b'\\')
                    || name.starts_with(b".wh."))
            {
                bail!("image_store: invalid whiteout entry: {:?}", rel_path);
            }
        }

        if entry_type.is_symlink() || entry_type.is_hard_link() {
            let link_name = entry
                .link_name()
                .context("read tar link name")?
                .ok_or_else(|| anyhow!("tar link entry missing target: {:?}", rel_path))?
                .into_owned();
            validate_link_target(&rel_path, &link_name, entry_type.is_hard_link())?;
        }

        // Ensure no ancestor directory is a symlink before creating anything.
        ensure_no_symlink_ancestors(dest_dir, &rel_path)?;

        let target_path = dest_dir.join(&rel_path);
        if let Some(name) = whiteout {
            apply_whiteout(
                target_path.parent().unwrap_or(dest_dir),
                OsStr::from_bytes(name),
            )?;
            continue;
        }
        let owner = ids
            .map(|l| l.owner(entry.header(), &rel_path))
            .transpose()?;
        let mode = entry.header().mode().ok().map(|m| m & 0o7777);
        // Symlinks and whiteouts in the way are removed, never written through; so is a file
        // about to be rewritten (it may be a hardlink).
        let mut hides_lower = false;
        if let Ok(meta) = fs::symlink_metadata(&target_path) {
            let replaced_whiteout = is_whiteout(&meta) && !entry_type.is_character_special();
            if meta.file_type().is_symlink()
                || replaced_whiteout
                || (!meta.is_dir() && entry_type.is_file())
            {
                fs::remove_file(&target_path)?;
                hides_lower = replaced_whiteout && entry_type.is_dir();
            }
        }

        if entry_type.is_dir() {
            fs::create_dir_all(&target_path)?;
            if hides_lower {
                set_opaque(&target_path)?;
            }
            dirs.insert(target_path, (mode.unwrap_or(0o755), owner));
        } else if entry_type.is_symlink() {
            let link_name = entry.link_name()?.unwrap().into_owned();
            if target_path.symlink_metadata().is_ok() {
                let _ = fs::remove_file(&target_path);
            }
            std::os::unix::fs::symlink(&link_name, &target_path)?;
            if let Some((uid, gid)) = owner {
                lchown(&target_path, Some(uid), Some(gid))?;
            }
        } else if entry_type.is_hard_link() {
            let link_name = entry.link_name()?.unwrap().into_owned();
            let clean_link = sanitize_tar_path(&link_name)?
                .ok_or_else(|| anyhow!("empty hardlink target for {:?}", rel_path))?;
            ensure_no_symlink_ancestors(dest_dir, &clean_link)?;
            let src = dest_dir.join(&clean_link);
            let src_meta = fs::symlink_metadata(&src)
                .with_context(|| format!("stat hardlink source {:?}", clean_link))?;
            if src_meta.file_type().is_symlink() {
                bail!(
                    "image_store: hardlink source is symlink: {:?} -> {:?}",
                    rel_path,
                    clean_link
                );
            }
            if target_path.symlink_metadata().is_ok() {
                let _ = fs::remove_file(&target_path);
            }
            fs::hard_link(&src, &target_path)?;
        } else if entry_type.is_file() {
            let mut out = File::create(&target_path)?;
            let remaining = max_unpacked_bytes.saturating_sub(total_written);
            let mut limited = (&mut entry).take(remaining.saturating_add(1));
            let copied = io::copy(&mut limited, &mut out)?;
            total_written = total_written.saturating_add(copied);
            if total_written > max_unpacked_bytes {
                bail!(
                    "image_store: unpacked layer exceeds max size ({max_unpacked_bytes} bytes)"
                );
            }
            // chown first: it clears setuid/setgid
            if let Some((uid, gid)) = owner {
                lchown(&target_path, Some(uid), Some(gid))?;
            }
            if let Some(mode) = mode {
                fs::set_permissions(&target_path, fs::Permissions::from_mode(mode))?;
            }
        }
        // Skip block/char devices & fifos in rootless unpack.
    }

    for (dir, (mode, owner)) in dirs.into_iter().rev() {
        if !fs::symlink_metadata(&dir).is_ok_and(|m| m.is_dir()) {
            continue;
        }
        if let Some((uid, gid)) = owner {
            lchown(&dir, Some(uid), Some(gid))?;
        }
        fs::set_permissions(&dir, fs::Permissions::from_mode(mode))?;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::extract::{Path as AxumPath, State};
    use axum::http::{HeaderMap as AxumHeaders, StatusCode as AxumStatus};
    use axum::response::IntoResponse;
    use axum::routing::get;
    use axum::Router;
    use flate2::write::GzEncoder;
    use flate2::Compression;
    use std::collections::HashMap;
    use std::sync::atomic::AtomicUsize;

    fn make_tar_gz(files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut tar_buf = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut tar_buf);
            for (path, content) in files {
                let mut header = tar::Header::new_gnu();
                header.set_size(content.len() as u64);
                header.set_mode(0o644);
                header.set_cksum();
                builder.append_data(&mut header, *path, *content).unwrap();
            }
            builder.finish().unwrap();
        }
        let mut gz = GzEncoder::new(Vec::new(), Compression::fast());
        gz.write_all(&tar_buf).unwrap();
        gz.finish().unwrap()
    }

    fn make_tar_zstd(files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut tar_buf = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut tar_buf);
            for (path, content) in files {
                let mut header = tar::Header::new_gnu();
                header.set_size(content.len() as u64);
                header.set_mode(0o644);
                header.set_cksum();
                builder.append_data(&mut header, *path, *content).unwrap();
            }
            builder.finish().unwrap();
        }
        ruzstd::encoding::compress_to_vec(
            tar_buf.as_slice(),
            ruzstd::encoding::CompressionLevel::Fastest,
        )
    }

    fn sha256_digest(bytes: &[u8]) -> String {
        format!("sha256:{}", hex_encode(&Sha256::digest(bytes)))
    }

    #[derive(Clone)]
    struct MockRegistry {
        manifests: Arc<HashMap<String, Vec<u8>>>,
        blobs: Arc<HashMap<String, Vec<u8>>>,
        require_token: Option<String>,
        blob_hits: Arc<AtomicUsize>,
    }

    async fn spawn_mock_registry(state: MockRegistry) -> String {
        let app = Router::new()
            .route(
                "/token",
                get(|State(st): State<MockRegistry>| async move {
                    let tok = st.require_token.clone().unwrap_or_else(|| "tok-123".into());
                    axum::Json(serde_json::json!({ "token": tok }))
                }),
            )
            .route(
                "/v2/{repo}/manifests/{reference}",
                get(
                    |State(st): State<MockRegistry>,
                     headers: AxumHeaders,
                     AxumPath((_repo, reference)): AxumPath<(String, String)>| async move {
                        if let Some(expected) = &st.require_token {
                            let ok = headers
                                .get(axum::http::header::AUTHORIZATION)
                                .and_then(|v| v.to_str().ok())
                                == Some(&format!("Bearer {expected}"));
                            if !ok {
                                let host = headers
                                    .get(axum::http::header::HOST)
                                    .and_then(|v| v.to_str().ok())
                                    .unwrap_or("127.0.0.1");
                                let mut h = AxumHeaders::new();
                                h.insert(
                                    axum::http::header::WWW_AUTHENTICATE,
                                    format!(
                                        "Bearer realm=\"http://{host}/token\",service=\"mock\",scope=\"repo:pull\""
                                    )
                                    .parse()
                                    .unwrap(),
                                );
                                return (AxumStatus::UNAUTHORIZED, h, Vec::new()).into_response();
                            }
                        }
                        match st.manifests.get(&reference) {
                            Some(b) => (AxumStatus::OK, b.clone()).into_response(),
                            None => (AxumStatus::NOT_FOUND, Vec::new()).into_response(),
                        }
                    },
                ),
            )
            .route(
                "/v2/{repo}/blobs/{digest}",
                get(
                    |State(st): State<MockRegistry>,
                     AxumPath((_repo, digest)): AxumPath<(String, String)>| async move {
                        st.blob_hits.fetch_add(1, Ordering::Relaxed);
                        match st.blobs.get(&digest) {
                            Some(b) => (AxumStatus::OK, b.clone()).into_response(),
                            None => (AxumStatus::NOT_FOUND, Vec::new()).into_response(),
                        }
                    },
                ),
            )
            .with_state(state);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        format!("127.0.0.1:{}", addr.port())
    }

    fn temp_layout() -> (tempfile::TempDir, HomeLayout) {
        layout_in(tempfile::tempdir().unwrap())
    }

    /// Prefer `/tmp` when it supports whiteout `mknod` and matches our euid (host `/media` mounts
    /// may be NTFS/FUSE with foreign ownership); fall back beside the test binary for overlayfs `/tmp`.
    fn temp_layout_for_whiteouts() -> (tempfile::TempDir, HomeLayout) {
        let dir = tempfile::tempdir().unwrap();
        let probe = dir.path().join(".wh-probe");
        let c = std::ffi::CString::new(probe.as_os_str().as_encoded_bytes()).unwrap();
        let ok = unsafe { libc::mknod(c.as_ptr(), libc::S_IFCHR | 0o600, 0) } == 0
            && fs::metadata(&dir).is_ok_and(|m| m.uid() == unsafe { libc::geteuid() });
        let _ = fs::remove_file(&probe);
        if ok {
            return layout_in(dir);
        }
        drop(dir);
        let exe = std::env::current_exe().unwrap();
        layout_in(tempfile::tempdir_in(exe.parent().unwrap()).unwrap())
    }

    fn layout_in(tmp: tempfile::TempDir) -> (tempfile::TempDir, HomeLayout) {
        let layout = HomeLayout::new(
            tmp.path().join("home"),
            tmp.path().join("cache"),
            tmp.path().join("run"),
        );
        layout.ensure_base_dirs().unwrap();
        (tmp, layout)
    }

    #[test]
    fn parse_image_ref_variants() {
        let a = ImageRef::parse("alpine").unwrap();
        assert_eq!(a.registry, "registry-1.docker.io");
        assert_eq!(a.repository, "library/alpine");
        assert_eq!(a.reference, "latest");

        let b = ImageRef::parse("ghcr.io/org/app:v1.2").unwrap();
        assert_eq!(b.registry, "ghcr.io");
        assert_eq!(b.repository, "org/app");
        assert_eq!(b.reference, "v1.2");

        let c = ImageRef::parse("http://127.0.0.1:5000/demo:1").unwrap();
        assert_eq!(c.scheme, "http");
        assert_eq!(c.registry, "127.0.0.1:5000");
        assert_eq!(c.repository, "demo");
        assert_eq!(c.reference, "1");
    }

    #[tokio::test]
    async fn pull_gzip_and_zstd_layers_with_bearer_auth_and_idempotency() {
        let (_tmp, layout) = temp_layout();

        let layer1 = make_tar_gz(&[("etc/hello.txt", b"hello-gz")]);
        let layer2 = make_tar_zstd(&[("usr/bin/app", b"hello-zstd")]);
        let config_bytes = serde_json::to_vec(&serde_json::json!({
            "config": {
                "Env": ["PATH=/usr/bin:/bin"],
                "Cmd": ["/usr/bin/app"],
                "WorkingDir": "/app"
            }
        }))
        .unwrap();

        let l1_dig = sha256_digest(&layer1);
        let l2_dig = sha256_digest(&layer2);
        let cfg_dig = sha256_digest(&config_bytes);

        let manifest = serde_json::to_vec(&serde_json::json!({
            "schemaVersion": 2,
            "config": {
                "mediaType": "application/vnd.oci.image.config.v1+json",
                "digest": cfg_dig,
                "size": config_bytes.len()
            },
            "layers": [
                {
                    "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
                    "digest": l1_dig,
                    "size": layer1.len()
                },
                {
                    "mediaType": "application/vnd.oci.image.layer.v1.tar+zstd",
                    "digest": l2_dig,
                    "size": layer2.len()
                }
            ]
        }))
        .unwrap();

        let mut manifests = HashMap::new();
        manifests.insert("v1".to_string(), manifest);
        let mut blobs = HashMap::new();
        blobs.insert(cfg_dig.clone(), config_bytes);
        blobs.insert(l1_dig.clone(), layer1);
        blobs.insert(l2_dig.clone(), layer2);

        let hits = Arc::new(AtomicUsize::new(0));
        let host = spawn_mock_registry(MockRegistry {
            manifests: Arc::new(manifests),
            blobs: Arc::new(blobs),
            require_token: Some("secret-tok".to_string()),
            blob_hits: hits.clone(),
        })
        .await;

        let store = ImageStore::new(layout.clone()).with_allow_http(true);
        let img_ref = format!("http://{host}/demo:v1");
        let meta = store.pull(&img_ref).await.unwrap();

        assert_eq!(meta.layers.len(), 2);
        assert_eq!(meta.config.env, vec!["PATH=/usr/bin:/bin"]);
        assert_eq!(meta.config.cmd, vec!["/usr/bin/app"]);
        assert_eq!(meta.config.working_dir.as_deref(), Some("/app"));

        let l1_dir = store.layer_dir(&meta.layers[0]).unwrap();
        let l2_dir = store.layer_dir(&meta.layers[1]).unwrap();
        assert_eq!(fs::read(l1_dir.join("etc/hello.txt")).unwrap(), b"hello-gz");
        assert_eq!(fs::read(l2_dir.join("usr/bin/app")).unwrap(), b"hello-zstd");

        // Ref JSON persisted
        let cached = store.get_ref(&img_ref).unwrap().unwrap();
        assert_eq!(cached, meta);

        // Idempotent re-pull does NOT re-download blobs
        let hits_before = hits.load(Ordering::Relaxed);
        let meta2 = store.pull(&img_ref).await.unwrap();
        assert_eq!(meta2, meta);
        assert_eq!(hits.load(Ordering::Relaxed), hits_before);
    }

    #[tokio::test]
    async fn sha256_mismatch_fails_and_leaves_no_tmp_files() {
        let (_tmp, layout) = temp_layout();

        let good_cfg = b"{}".to_vec();
        let cfg_dig = sha256_digest(&good_cfg);
        let corrupted_layer = b"not-the-right-bytes".to_vec();
        let fake_dig = format!("sha256:{}", "a".repeat(64));

        let manifest = serde_json::to_vec(&serde_json::json!({
            "schemaVersion": 2,
            "config": { "mediaType": "application/vnd.oci.image.config.v1+json", "digest": cfg_dig },
            "layers": [{ "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip", "digest": fake_dig }]
        }))
        .unwrap();

        let mut manifests = HashMap::new();
        manifests.insert("bad".to_string(), manifest);
        let mut blobs = HashMap::new();
        blobs.insert(cfg_dig, good_cfg);
        blobs.insert(fake_dig.clone(), corrupted_layer);

        let host = spawn_mock_registry(MockRegistry {
            manifests: Arc::new(manifests),
            blobs: Arc::new(blobs),
            require_token: None,
            blob_hits: Arc::new(AtomicUsize::new(0)),
        })
        .await;

        let store = ImageStore::new(layout.clone()).with_allow_http(true);
        let err = store
            .pull(&format!("http://{host}/demo:bad"))
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("sha256 mismatch"),
            "unexpected error: {err:#}"
        );

        // Verify zero .tmp-* files left in blobs_dir or image_layers_dir
        for dir in [layout.blobs_dir(), layout.image_layers_dir()] {
            for entry in fs::read_dir(&dir).unwrap().flatten() {
                let name = entry.file_name().to_string_lossy().to_string();
                assert!(
                    !name.starts_with(".tmp-"),
                    "leftover temp entry in {}: {name}",
                    dir.display()
                );
            }
        }
    }

    #[tokio::test]
    async fn unpack_rejects_path_traversal_and_cleans_tmp_dir() {
        let (_tmp, layout) = temp_layout();
        let store = ImageStore::new(layout.clone());

        // Craft a raw tar containing a symlink escaping rootfs (`../../etc/passwd`)
        let mut tar_buf = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut tar_buf);
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(tar::EntryType::Symlink);
            header.set_size(0);
            header.set_mode(0o777);
            builder
                .append_link(&mut header, "bin/evil", "../../etc/passwd")
                .unwrap();
            builder.finish().unwrap();
        }
        let hex = hex_encode(&Sha256::digest(&tar_buf));
        let blob_path = layout.blobs_dir().join(&hex);
        fs::write(&blob_path, &tar_buf).unwrap();

        let err = store
            .unpack_layer(&blob_path, &hex, "application/vnd.oci.image.layer.v1.tar")
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("escapes rootfs"),
            "unexpected error: {err:#}"
        );
        assert!(!layout.image_layers_dir().join(&hex).exists());

        for entry in fs::read_dir(layout.image_layers_dir()).unwrap().flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            assert!(!name.starts_with(".tmp-"), "leftover tmp dir: {name}");
        }
    }

    #[tokio::test]
    async fn unpack_rejects_write_through_symlink_dir() {
        let (_tmp, layout) = temp_layout();
        let store = ImageStore::new(layout.clone());

        // Symlink `esc -> /etc` followed by file `esc/pwned` must be rejected.
        let mut tar_buf = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut tar_buf);
            let mut sym = tar::Header::new_gnu();
            sym.set_entry_type(tar::EntryType::Symlink);
            sym.set_size(0);
            sym.set_mode(0o777);
            builder.append_link(&mut sym, "esc", "/etc").unwrap();

            let mut file_hdr = tar::Header::new_gnu();
            let data = b"pwned";
            file_hdr.set_size(data.len() as u64);
            file_hdr.set_mode(0o644);
            file_hdr.set_cksum();
            builder.append_data(&mut file_hdr, "esc/pwned", &data[..]).unwrap();
            builder.finish().unwrap();
        }
        let hex = hex_encode(&Sha256::digest(&tar_buf));
        let blob_path = layout.blobs_dir().join(&hex);
        fs::write(&blob_path, &tar_buf).unwrap();

        let err = store
            .unpack_layer(&blob_path, &hex, "application/vnd.oci.image.layer.v1.tar")
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("traverses symlink"),
            "unexpected error: {err:#}"
        );
        assert!(!layout.image_layers_dir().join(&hex).exists());
    }

    #[tokio::test]
    async fn unpack_rejects_invalid_whiteout_dotdot() {
        let (_tmp, layout) = temp_layout();
        let store = ImageStore::new(layout.clone());

        let mut tar_buf = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut tar_buf);
            let mut hdr = tar::Header::new_gnu();
            hdr.set_size(0);
            hdr.set_mode(0o644);
            hdr.set_cksum();
            builder
                .append_data(&mut hdr, "sub/.wh...", &b""[..])
                .unwrap();
            builder.finish().unwrap();
        }
        let hex = hex_encode(&Sha256::digest(&tar_buf));
        let blob_path = layout.blobs_dir().join(&hex);
        fs::write(&blob_path, &tar_buf).unwrap();

        let err = store
            .unpack_layer(&blob_path, &hex, "application/vnd.oci.image.layer.v1.tar")
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("invalid whiteout"),
            "unexpected error: {err:#}"
        );
        assert!(!layout.image_layers_dir().join(&hex).exists());
    }

    #[tokio::test]
    async fn pull_rejects_manifest_digest_mismatch() {
        let (_tmp, layout) = temp_layout();

        let manifest = serde_json::to_vec(&serde_json::json!({
            "schemaVersion": 2,
            "config": { "mediaType": "application/vnd.oci.image.config.v1+json", "digest": format!("sha256:{}", "b".repeat(64)) },
            "layers": []
        }))
        .unwrap();
        let wrong_ref_digest = format!("sha256:{}", "c".repeat(64));

        let mut manifests = HashMap::new();
        manifests.insert(wrong_ref_digest.clone(), manifest);

        let host = spawn_mock_registry(MockRegistry {
            manifests: Arc::new(manifests),
            blobs: Arc::new(HashMap::new()),
            require_token: None,
            blob_hits: Arc::new(AtomicUsize::new(0)),
        })
        .await;

        let store = ImageStore::new(layout).with_allow_http(true);
        let err = store
            .pull(&format!("http://{host}/demo@{wrong_ref_digest}"))
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("manifest digest mismatch"),
            "unexpected error: {err:#}"
        );
    }

    #[test]
    fn parse_bearer_challenge_case_insensitive_and_quoted_comma() {
        let parsed = parse_www_authenticate_bearer(
            r#"bearer realm="https://auth.example/token",service="reg",scope="repository:org/app:pull,push""#,
        )
        .unwrap();
        assert_eq!(parsed.realm, "https://auth.example/token");
        assert_eq!(parsed.service.as_deref(), Some("reg"));
        assert_eq!(parsed.scope.as_deref(), Some("repository:org/app:pull,push"));
    }

    #[test]
    fn get_cached_returns_some_without_network_and_none_if_layer_missing() {
        let (_tmp, layout) = temp_layout();
        let store = ImageStore::new(layout.clone());
        let img_ref = "https://127.0.0.1:1/offline/demo:v1";
        let parsed = ImageRef::parse(img_ref).unwrap();

        let l1 = "a".repeat(64);
        let l2 = "b".repeat(64);
        let l1_dir = store.layer_dir(&l1).unwrap();
        let l2_dir = store.layer_dir(&l2).unwrap();
        fs::create_dir_all(&l1_dir).unwrap();
        fs::create_dir_all(&l2_dir).unwrap();

        let meta = ImageMeta {
            image: img_ref.to_string(),
            manifest_digest: format!("sha256:{}", "c".repeat(64)),
            layers: vec![l1.clone(), l2.clone()],
            config: ImageConfig::default(),
        };
        store.save_ref_meta(&parsed, &meta).unwrap();

        // Cache hit: returns Some without any network call
        assert_eq!(store.get_cached(img_ref).unwrap(), Some(meta));

        // Cache miss: removing one layer dir invalidates cache
        fs::remove_dir_all(&l2_dir).unwrap();
        assert_eq!(store.get_cached(img_ref).unwrap(), None);
    }

    fn tar_of(entries: &[(&str, tar::EntryType, u32, u64)]) -> Vec<u8> {
        let mut builder = tar::Builder::new(Vec::new());
        for (path, kind, mode, uid) in entries {
            let mut h = tar::Header::new_gnu();
            h.set_entry_type(*kind);
            h.set_size(0);
            h.set_mode(*mode);
            h.set_uid(*uid);
            h.set_gid(*uid);
            builder.append_data(&mut h, path, &b""[..]).unwrap();
        }
        builder.into_inner().unwrap()
    }

    async fn unpack_raw(layout: &HomeLayout, tar: &[u8]) -> PathBuf {
        let hex = hex_encode(&Sha256::digest(tar));
        let blob = layout.blobs_dir().join(&hex);
        fs::write(&blob, tar).unwrap();
        ImageStore::new(layout.clone())
            .unpack_layer(&blob, &hex, "application/vnd.oci.image.layer.v1.tar")
            .await
            .unwrap()
    }

    fn is_opaque(dir: &Path) -> bool {
        let c = std::ffi::CString::new(dir.as_os_str().as_encoded_bytes()).unwrap();
        let mut buf = [0u8; 4];
        let n = unsafe {
            libc::lgetxattr(c.as_ptr(), c"user.overlay.opaque".as_ptr(), buf.as_mut_ptr().cast(), 4)
        };
        n == 1 && buf[0] == b'y'
    }

    #[tokio::test]
    async fn unpack_turns_whiteouts_into_overlay_form_and_keeps_modes() {
        use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
        use tar::EntryType::{Directory as D, Regular as F};
        let (_tmp, layout) = temp_layout_for_whiteouts();
        let dir = unpack_raw(
            &layout,
            &tar_of(&[
                ("a/.wh.b", F, 0o644, 0),
                ("c/.wh..wh..opq", F, 0o644, 0),
                ("c/new", F, 0o644, 0),
                // replaced in the same layer, in both orders
                ("d/.wh.e", F, 0o644, 0),
                ("d/e", D, 0o755, 0),
                ("d/g", D, 0o755, 0),
                ("d/.wh.g", F, 0o644, 0),
                ("d/.wh.f", F, 0o644, 0),
                ("d/f", F, 0o600, 0),
                ("var/lib/pg", D, 0o700, 0),
                ("tmp", D, 0o1777, 0),
                ("bin/su", F, 0o4755, 0),
            ]),
        )
        .await;
        let meta = |p: &str| fs::symlink_metadata(dir.join(p)).unwrap();
        assert!(!dir.join("a/.wh.b").exists() && !dir.join("c/.wh..wh..opq").exists());
        assert!(meta("a/b").file_type().is_char_device(), "a/b not a whiteout");
        assert_eq!(meta("a/b").rdev(), 0);
        assert!(is_opaque(&dir.join("c")));
        assert!(is_opaque(&dir.join("d/e")) && is_opaque(&dir.join("d/g")));
        assert!(!is_opaque(&dir.join("d")));
        assert!(meta("d/f").file_type().is_file());
        let mode = |p: &str| meta(p).permissions().mode() & 0o7777;
        assert_eq!(mode("var/lib/pg"), 0o700);
        assert_eq!(mode("tmp"), 0o1777);
        assert_eq!(mode("bin/su"), 0o4755);
        let store_dir = fs::metadata(dir.parent().unwrap()).unwrap();
        assert_eq!(store_dir.permissions().mode() & 0o777, 0o700);
    }

    #[test]
    fn get_cached_ignores_v1_layers_and_leaves_them() {
        let (_tmp, layout) = temp_layout();
        let store = ImageStore::new(layout.clone());
        let img = "https://127.0.0.1:1/offline/old:v1";
        let hex = "a".repeat(64);
        let v1 = layout.image_layers_dir().join(&hex);
        fs::create_dir_all(&v1).unwrap();
        let meta = ImageMeta {
            image: img.to_string(),
            manifest_digest: format!("sha256:{hex}"),
            layers: vec![hex],
            config: ImageConfig::default(),
        };
        store.save_ref_meta(&ImageRef::parse(img).unwrap(), &meta).unwrap();
        assert_eq!(store.get_cached(img).unwrap(), None);
        assert!(v1.is_dir());
    }

    #[tokio::test]
    async fn restore_rebuilds_v2_layers_from_local_blobs_only() {
        let (_tmp, layout) = temp_layout();
        let store = ImageStore::new(layout.clone());
        // nothing listens here: any network use fails
        let img = "https://127.0.0.1:1/offline/blob:v1";
        let tar = tar_of(&[("etc", tar::EntryType::Directory, 0o755, 0)]);
        let hex = hex_encode(&Sha256::digest(&tar));
        let meta = ImageMeta {
            image: img.to_string(),
            manifest_digest: format!("sha256:{hex}"),
            layers: vec![hex.clone()],
            config: ImageConfig::default(),
        };
        store.save_ref_meta(&ImageRef::parse(img).unwrap(), &meta).unwrap();
        assert_eq!(store.restore(img).await.unwrap(), None);

        fs::write(layout.blobs_dir().join(&hex), &tar).unwrap();
        assert_eq!(store.restore(img).await.unwrap(), Some(meta.clone()));
        assert!(store.layer_dir(&hex).unwrap().join("etc").is_dir());
        assert_eq!(store.get_cached(img).unwrap(), Some(meta));
    }

    #[test]
    fn unpack_keeps_mapped_owners_and_refuses_ids_outside_the_range() {
        let (euid, egid) = unsafe { (libc::geteuid(), libc::getegid()) };
        let limits = IdLimits::from_maps(
            &format!("0 1000 1\n1 100000 65536\n{euid} {euid} 1\n"),
            &format!("0 1000 1\n1 100000 65536\n{egid} {egid} 1\n"),
        );
        let tmp = tempfile::tempdir().unwrap();
        let entry = |id: u32, gid: u32| {
            let mut b = tar::Builder::new(Vec::new());
            let mut h = tar::Header::new_gnu();
            h.set_size(0);
            h.set_mode(0o4750);
            h.set_uid(id.into());
            h.set_gid(gid.into());
            b.append_data(&mut h, format!("f{id}"), &b""[..]).unwrap();
            b.into_inner().unwrap()
        };
        unpack_tar_reader(&entry(euid, egid)[..], tmp.path(), 1024, Some(&limits)).unwrap();
        let meta = fs::metadata(tmp.path().join(format!("f{euid}"))).unwrap();
        assert_eq!((meta.uid(), meta.gid(), meta.mode() & 0o7777), (euid, egid, 0o4750));

        let err = unpack_tar_reader(&entry(200_000, 0)[..], tmp.path(), 1024, Some(&limits))
            .unwrap_err()
            .to_string();
        assert!(err.contains("uid 200000") && err.contains("/etc/subuid"), "{err}");
        assert!(!tmp.path().join("f200000").exists());
    }

    #[test]
    fn layer_store_loose_modes_are_reported_then_repaired() {
        let (_tmp, layout) = temp_layout();
        assert!(layer_store_warning(&layout).is_none(), "missing store is fine");
        secure_layer_store(&layout).unwrap();
        let (images, v2) = (layout.images_dir(), layout.image_layers_v2_dir());
        fs::create_dir_all(&v2).unwrap();
        let chmod = |p: &Path, m| fs::set_permissions(p, fs::Permissions::from_mode(m)).unwrap();
        let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
        chmod(&images, 0o777);
        chmod(&v2, 0o755);
        let w = layer_store_warning(&layout).expect("warning");
        assert!(w.contains("mode"), "{w}");
        assert_eq!((mode(&images), mode(&v2)), (0o777, 0o755), "doctor changes nothing");
        secure_layer_store(&layout).unwrap();
        assert_eq!((mode(&images), mode(&v2)), (0o755, 0o700));
        assert!(layer_store_warning(&layout).is_none());
    }

    #[test]
    fn layer_store_symlink_or_foreign_owner_is_refused() {
        let (tmp, layout) = temp_layout();
        let v2 = layout.image_layers_v2_dir();
        fs::create_dir_all(&v2).unwrap();
        let me = fs::metadata(&v2).unwrap().uid();
        let err = check_layer_store(&layout, me + 1, true).unwrap_err().to_string();
        assert!(err.contains("owned by"), "{err}");
        fs::remove_dir(&v2).unwrap();
        std::os::unix::fs::symlink(tmp.path(), &v2).unwrap();
        let err = secure_layer_store(&layout).unwrap_err().to_string();
        assert!(err.contains("not a directory"), "{err}");
    }

    #[tokio::test]
    async fn unpacked_layer_is_reused_only_from_a_private_store() {
        let (_tmp, layout) = temp_layout();
        let store = ImageStore::new(layout.clone());
        let hex = "a".repeat(64);
        fs::create_dir_all(store.layer_dir(&hex).unwrap()).unwrap();
        let v2 = layout.image_layers_v2_dir();
        fs::set_permissions(&v2, fs::Permissions::from_mode(0o755)).unwrap();
        store.unpack_layer(Path::new("/nonexistent"), &hex, "").await.unwrap();
        assert_eq!(fs::metadata(&v2).unwrap().permissions().mode() & 0o777, 0o700);
    }
}
