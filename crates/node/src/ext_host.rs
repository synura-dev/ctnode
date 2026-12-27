//! Signed extension host (`AppRunner` over Unix domain socket).
//!
//! Security model (fail-closed):
//! - Extension name is strictly validated (`[a-zA-Z0-9][a-zA-Z0-9_-]*`, no path traversal).
//! - Binary/script is opened once with `O_NOFOLLOW`, verified in-memory via `minisign`,
//!   and executed from `/proc/self/fd/<fd>` to eliminate TOCTOU races.
//! - Child process is spawned with `env_clear()`, only `CTNODE_EXT_SOCK` set, and
//!   mandatory `RLIMIT_AS` + `RLIMIT_CPU` applied via `setrlimit` in `pre_exec` (fail-closed).
//! - Unix socket peer credentials (`uid` + `pid`) are verified on every connection.
//! - All IPC calls enforce `max_body_bytes` and `timeout_ms`; child crashes return
//!   `AppError::Unavailable` without panicking or bringing down the node.

use ctcommon::app_runner::{AppError, AppLimits, AppRequest, AppResponse, AppRunner};
use minisign_verify::{PublicKey, Signature};
use std::collections::{BTreeMap, HashSet};
use std::ffi::OsStr;
use std::fs::{File, OpenOptions};
use std::io::Read;
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;

const MAX_NAME_LEN: usize = 64;
const MAX_BINARY_BYTES: u64 = 128 * 1024 * 1024;
const MAX_MANIFEST_BYTES: u64 = 1024 * 1024;
const MAX_SIG_BYTES: u64 = 4096;
const DEFAULT_STARTUP_TIMEOUT_MS: u64 = 2_000;
const HEALTH_CONNECT_TIMEOUT_MS: u64 = 500;

/// Specification for launching a signed extension process.
#[derive(Clone, Debug)]
pub struct ExtensionSpec {
    pub name: String,
    pub binary_path: PathBuf,
    pub sig_path: PathBuf,
    pub pubkey: String,
    pub socket_path: PathBuf,
    pub limits: AppLimits,
    pub startup_timeout_ms: u64,
}

/// Validate extension name: `[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}`, no path traversal.
pub fn validate_extension_name(name: &str) -> Result<(), AppError> {
    if name.is_empty() || name.len() > MAX_NAME_LEN {
        return Err(AppError::Protocol(format!(
            "invalid extension name length: {}",
            name.len()
        )));
    }
    let bytes = name.as_bytes();
    if !bytes[0].is_ascii_alphanumeric() {
        return Err(AppError::Protocol(
            "extension name must start with ASCII alphanumeric".into(),
        ));
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || *b == b'_' || *b == b'-')
    {
        return Err(AppError::Protocol(
            "extension name may only contain [a-zA-Z0-9_-]".into(),
        ));
    }
    Ok(())
}

/// CDI device name: same rule as the policy allowlist (`nvidia.com/gpu=<index>`).
fn valid_cdi_device(d: &str) -> bool {
    crate::gpu::gpu_device_ok(d)
}

/// Validate resource limits fail-closed: `mem_mb` and `cpu_secs` must be non-zero
/// and strictly below `RLIM_INFINITY`.
fn validate_rlimits(limits: &AppLimits) -> Result<(libc::rlim_t, libc::rlim_t), AppError> {
    if limits.mem_mb == 0 {
        return Err(AppError::ResourceLimit("mem_mb must be > 0".into()));
    }
    if limits.cpu_secs == 0 {
        return Err(AppError::ResourceLimit("cpu_secs must be > 0".into()));
    }
    let mem_bytes = limits
        .mem_mb
        .checked_mul(1024 * 1024)
        .ok_or_else(|| AppError::ResourceLimit("mem_mb overflow".into()))?;
    let mem_rlim = libc::rlim_t::try_from(mem_bytes)
        .map_err(|_| AppError::ResourceLimit("mem_mb exceeds rlim_t".into()))?;
    // reason: rlim_t is u64 on this target so `>=` equals `==`; kept to stay correct where RLIM_INFINITY is not MAX.
    #[allow(clippy::absurd_extreme_comparisons)]
    if mem_rlim >= libc::RLIM_INFINITY {
        return Err(AppError::ResourceLimit(
            "mem_mb must be < RLIM_INFINITY".into(),
        ));
    }
    let cpu_rlim = libc::rlim_t::try_from(limits.cpu_secs)
        .map_err(|_| AppError::ResourceLimit("cpu_secs exceeds rlim_t".into()))?;
    #[allow(clippy::absurd_extreme_comparisons)] // reason: see mem_rlim above
    if cpu_rlim >= libc::RLIM_INFINITY {
        return Err(AppError::ResourceLimit(
            "cpu_secs must be < RLIM_INFINITY".into(),
        ));
    }
    Ok((mem_rlim, cpu_rlim))
}

fn read_regular_nofollow(path: &Path, max_bytes: u64) -> std::io::Result<(File, Vec<u8>)> {
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "not a regular file",
        ));
    }
    if meta.len() > max_bytes {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("file exceeds max {max_bytes} bytes"),
        ));
    }
    let mut bytes = Vec::with_capacity(meta.len() as usize);
    file.by_ref()
        .take(max_bytes.saturating_add(1))
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > max_bytes {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("file exceeds max {max_bytes} bytes"),
        ));
    }
    Ok((file, bytes))
}

/// Open `binary_path` without following symlinks, check it is a regular file within size cap,
/// and read its bytes from the same open descriptor.
pub(crate) fn open_and_read_binary(binary_path: &Path) -> Result<(File, Vec<u8>), AppError> {
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(binary_path)
        .map_err(|e| AppError::SignatureInvalid(format!("open binary failed: {e}")))?;
    let meta = file
        .metadata()
        .map_err(|e| AppError::SignatureInvalid(format!("stat binary failed: {e}")))?;
    if !meta.is_file() {
        return Err(AppError::SignatureInvalid(
            "extension binary must be a regular file".into(),
        ));
    }
    if meta.len() > MAX_BINARY_BYTES {
        return Err(AppError::ResourceLimit(format!(
            "extension binary {} exceeds max {} bytes",
            meta.len(),
            MAX_BINARY_BYTES
        )));
    }
    let mut bytes = Vec::with_capacity(meta.len() as usize);
    file.by_ref()
        .take(MAX_BINARY_BYTES.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|e| AppError::SignatureInvalid(format!("read binary failed: {e}")))?;
    if bytes.len() as u64 > MAX_BINARY_BYTES {
        return Err(AppError::ResourceLimit(format!(
            "extension binary exceeds max {MAX_BINARY_BYTES} bytes"
        )));
    }
    Ok((file, bytes))
}

/// Verify a `minisign` signature over in-memory `binary` bytes using `sig_path` and base64 `pubkey`.
pub fn verify_bytes_signature(
    binary: &[u8],
    sig_path: &Path,
    pubkey: &str,
) -> Result<(), AppError> {
    let mut sig_file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(sig_path)
        .map_err(|e| AppError::SignatureInvalid(format!("open signature failed: {e}")))?;
    let meta = sig_file
        .metadata()
        .map_err(|e| AppError::SignatureInvalid(format!("stat signature failed: {e}")))?;
    if !meta.is_file() {
        return Err(AppError::SignatureInvalid(
            "signature must be a regular file".into(),
        ));
    }
    if meta.len() > MAX_SIG_BYTES {
        return Err(AppError::SignatureInvalid(format!(
            "signature file {} exceeds max {MAX_SIG_BYTES} bytes",
            meta.len()
        )));
    }
    let mut sig_bytes = Vec::with_capacity(meta.len() as usize);
    sig_file
        .by_ref()
        .take(MAX_SIG_BYTES.saturating_add(1))
        .read_to_end(&mut sig_bytes)
        .map_err(|e| AppError::SignatureInvalid(format!("read signature failed: {e}")))?;
    if sig_bytes.len() as u64 > MAX_SIG_BYTES {
        return Err(AppError::SignatureInvalid(format!(
            "signature exceeds max {MAX_SIG_BYTES} bytes"
        )));
    }
    let sig_str = String::from_utf8(sig_bytes)
        .map_err(|e| AppError::SignatureInvalid(format!("signature not utf-8: {e}")))?;
    let pk = PublicKey::from_base64(pubkey.trim())
        .map_err(|e| AppError::SignatureInvalid(format!("invalid public key: {e}")))?;
    let sig = Signature::decode(&sig_str)
        .map_err(|e| AppError::SignatureInvalid(format!("invalid signature format: {e}")))?;
    pk.verify(binary, &sig, false)
        .map_err(|e| AppError::SignatureInvalid(format!("signature verification failed: {e}")))?;
    Ok(())
}

/// Verify a `minisign` signature for `binary_path` using `sig_path` and base64 `pubkey`.
/// Fail-closed on missing files, symlinks, malformed key/signature, or verification mismatch.
pub fn verify_extension_signature(
    binary_path: &Path,
    sig_path: &Path,
    pubkey: &str,
) -> Result<(), AppError> {
    let (_file, binary) = open_and_read_binary(binary_path)?;
    verify_bytes_signature(&binary, sig_path, pubkey)
}

fn verify_peer_cred(stream: &UnixStream, expected_pid: u32) -> Result<(), AppError> {
    let cred = stream
        .peer_cred()
        .map_err(|e| AppError::Unavailable(format!("peer_cred failed: {e}")))?;
    let expected_uid = unsafe { libc::geteuid() };
    if cred.uid() != expected_uid {
        return Err(AppError::Unavailable(format!(
            "peer uid mismatch: got {}, expected {expected_uid}",
            cred.uid()
        )));
    }
    if cred.pid() != Some(expected_pid as i32) {
        return Err(AppError::Unavailable(format!(
            "peer pid mismatch: got {:?}, expected {expected_pid}",
            cred.pid()
        )));
    }
    Ok(())
}

/// Extension host running a signed child process communicating over a Unix domain socket.
pub struct UnixSocketAppRunner {
    name: String,
    socket_path: PathBuf,
    limits: AppLimits,
    child_pid: u32,
    child: Mutex<Option<Child>>,
}

/// Valid Android-lite extension permissions.
pub const VALID_PERMISSIONS: [&str; 8] = [
    "sandbox:read",
    "sandbox:write",
    "egress:read",
    "egress:write",
    "gpu",
    "fs:ro",
    "ext:manage",
    "admin",
];

pub fn is_valid_permission(p: &str) -> bool {
    VALID_PERMISSIONS.contains(&p)
}

/// Declarative setting field in an extension manifest.
#[derive(Clone, Debug, PartialEq, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct SettingField {
    pub key: String,
    pub label: String,
    #[serde(rename = "type", alias = "field_type")]
    pub field_type: String,
    #[serde(default)]
    pub default: Option<serde_json::Value>,
    #[serde(default)]
    pub options: Vec<String>,
    #[serde(default)]
    pub secret: bool,
}

/// Read-only bind mount contributed by an extension to tenant sandboxes.
#[derive(Clone, Debug, PartialEq, Eq, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExtensionMount {
    pub source: PathBuf,
    pub destination: String,
}

/// Declarative TOML manifest for an extension in `--ext-dir`.
#[derive(Clone, Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExtensionManifest {
    pub name: String,
    #[serde(default)]
    pub features: Vec<String>,
    #[serde(default)]
    pub ro_mounts: Vec<ExtensionMount>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    pub binary: Option<PathBuf>,
    pub sig: Option<PathBuf>,
    pub pubkey: Option<String>,
    pub limits: Option<AppLimits>,
    pub startup_timeout_ms: Option<u64>,
    /// Extension protocol version; missing = 1, anything else is rejected at load.
    pub api: Option<u32>,
    /// Optional OCI/driver runtime declaration (loaded by Task R1).
    pub runtime: Option<ctcommon::isolation::RuntimeDecl>,
    /// Optional GPU declaration (CDI devices + allowlisted env); never merged into `ext_env`.
    pub gpu: Option<crate::gpu::GpuExtDecl>,
    /// Requested Android-lite permissions.
    #[serde(default)]
    pub permissions: Vec<String>,
    /// Declarative settings schema.
    #[serde(default)]
    pub settings: Vec<SettingField>,
}

/// Validated extension metadata loaded from `--ext-dir`.
#[derive(Clone, Debug)]
pub struct LoadedExtension {
    pub name: String,
    pub features: Vec<String>,
    pub ro_mounts: Vec<ExtensionMount>,
    pub env: BTreeMap<String, String>,
    pub binary_path: Option<PathBuf>,
    pub sig_path: Option<PathBuf>,
    pub pubkey: Option<String>,
    pub limits: AppLimits,
    pub startup_timeout_ms: u64,
    /// Optional runtime declaration, registered at node start by `runtime_ext`.
    pub runtime: Option<ctcommon::isolation::RuntimeDecl>,
    pub gpu: Option<crate::gpu::GpuExtDecl>,
    pub permissions: Vec<String>,
    pub settings: Vec<SettingField>,
}

impl LoadedExtension {
    /// Build an `ExtensionSpec` for launching this extension via `UnixSocketAppRunner::start`, if it has a signed binary.
    pub fn to_spec(&self, socket_dir: &Path) -> Option<ExtensionSpec> {
        Some(ExtensionSpec {
            name: self.name.clone(),
            binary_path: self.binary_path.clone()?,
            sig_path: self.sig_path.clone()?,
            pubkey: self.pubkey.clone()?,
            socket_path: socket_dir.join(format!("ext-{}.sock", self.name)),
            limits: self.limits.clone(),
            startup_timeout_ms: self.startup_timeout_ms,
        })
    }
}

/// Registry of extensions discovered in `--ext-dir`.
#[derive(Clone, Debug, Default)]
pub struct ExtensionRegistry {
    extensions: Vec<LoadedExtension>,
    /// (extension name, error code) for extensions skipped at load (for doctor).
    rejected: Vec<(String, &'static str)>,
    /// (manifest stem, reason) for `manifest_invalid` entries.
    invalid_reasons: Vec<(String, String)>,
}

pub const E_UNTRUSTED_KEY: &str = "untrusted_key";
pub const E_UNSIGNED_MANIFEST: &str = "unsigned_manifest";
pub const E_BAD_SIGNATURE: &str = "bad_signature";
pub const E_MOUNT_OUTSIDE: &str = "mount_outside_ext_dir";
pub const E_MANIFEST_INVALID: &str = "manifest_invalid";

/// Decode a base64 minisign pubkey to raw bytes (None if it is not a valid minisign key); compared by bytes, not text.
fn decode_key(k: &str) -> Option<Vec<u8>> {
    use base64::Engine;
    let k = k.trim();
    PublicKey::from_base64(k).ok()?;
    base64::engine::general_purpose::STANDARD.decode(k).ok()
}

/// Verify `<manifest>.minisig` over the manifest bytes against the node owner's trusted keys.
/// Legacy ("Ed") signatures are accepted here: the manifest is tiny, so pre-hashing is not needed.
/// Codes: missing sig -> unsigned_manifest; trusted key id matches but verify fails (or sig malformed) -> bad_signature;
/// no trusted key has the signature's key id -> untrusted_key.
fn verify_manifest(path: &Path, raw: &[u8], trusted: &[Vec<u8>]) -> Result<(), &'static str> {
    use base64::Engine;
    let mut sp = path.as_os_str().to_owned();
    sp.push(".minisig");
    let sig_bytes = match read_regular_nofollow(Path::new(&sp), MAX_SIG_BYTES) {
        Ok((_, bytes)) => bytes,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err(E_UNSIGNED_MANIFEST),
        Err(_) => return Err(E_BAD_SIGNATURE),
    };
    let sig_str = String::from_utf8(sig_bytes).map_err(|_| E_BAD_SIGNATURE)?;
    let sig = Signature::decode(&sig_str).map_err(|_| E_BAD_SIGNATURE)?;
    let key_id = sig_str
        .lines()
        .nth(1)
        .and_then(|l| {
            base64::engine::general_purpose::STANDARD
                .decode(l.trim())
                .ok()
        })
        .filter(|b| b.len() >= 10)
        .map(|b| b[2..10].to_vec())
        .ok_or(E_BAD_SIGNATURE)?;
    let mut id_matched = false;
    for k in trusted
        .iter()
        .filter(|k| k.len() >= 10 && k[2..10] == key_id[..])
    {
        id_matched = true;
        let b64 = base64::engine::general_purpose::STANDARD.encode(k);
        if PublicKey::from_base64(&b64)
            .map(|pk| pk.verify(raw, &sig, true).is_ok())
            .unwrap_or(false)
        {
            return Ok(());
        }
    }
    Err(if id_matched {
        E_BAD_SIGNATURE
    } else {
        E_UNTRUSTED_KEY
    })
}

impl ExtensionRegistry {
    pub fn is_empty(&self) -> bool {
        self.extensions.is_empty()
    }

    /// Doctor lines for extensions skipped at load (name + error code).
    pub fn rejected_report(&self) -> String {
        self.rejected
            .iter()
            .map(|(n, c)| format!("warning: extension rejected: {n} ({c})\n"))
            .collect()
    }

    /// Reason text of a `manifest_invalid` entry (by manifest stem).
    pub fn invalid_reason(&self, stem: &str) -> Option<&str> {
        self.invalid_reasons
            .iter()
            .find(|(n, _)| n == stem)
            .map(|(_, r)| r.as_str())
    }

    pub fn rejected(&self) -> &[(String, &'static str)] {
        &self.rejected
    }

    pub fn extensions(&self) -> &[LoadedExtension] {
        &self.extensions
    }

    #[cfg(test)]
    pub(crate) fn from_loaded_for_test(extensions: Vec<LoadedExtension>) -> Self {
        Self {
            extensions,
            rejected: Vec::new(),
            invalid_reasons: Vec::new(),
        }
    }

    /// Scan `dir` for `*.toml` extension manifests, validate names/mounts, and verify minisign signatures
    /// (fail-closed) for any extension declaring a binary. A manifest that is invalid after its signature verified
    /// (parse/name/api/tag/dest/rlimits) is skipped like the others (`manifest_invalid`), never stopping the node.
    ///
    /// `trusted_keys`: minisign pubkeys (base64) configured by the node owner. A manifest's own `pubkey` is only
    /// accepted when it decodes to one of them (a signature proves integrity, not origin). A signed extension with
    /// an untrusted key is skipped (code `untrusted_key`, see `rejected`) without failing the others; an empty list
    /// loads no signed extension (fail closed, one warning). Extensions without a binary need no key.
    pub fn load_dir(dir: &Path, trusted_keys: &[String]) -> Result<Self, AppError> {
        let trusted: Vec<Vec<u8>> = trusted_keys
            .iter()
            .filter_map(|k| match decode_key(k) {
                Some(b) => Some(b),
                None => {
                    tracing::warn!("ignoring invalid trusted extension key");
                    None
                }
            })
            .collect();
        let mut rejected = Vec::new();
        let mut invalid_reasons = Vec::new();
        let mut warned_empty = false;
        let canon_dir = dir
            .canonicalize()
            .map_err(|e| AppError::Io(format!("canonicalize ext-dir {}: {e}", dir.display())))?;
        let rd = std::fs::read_dir(dir)
            .map_err(|e| AppError::Io(format!("read ext-dir {}: {e}", dir.display())))?;
        let mut paths: Vec<PathBuf> = rd
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| {
                p.extension().and_then(|s| s.to_str()) == Some("toml")
                    && std::fs::symlink_metadata(p)
                        .is_ok_and(|m| m.is_file() || m.file_type().is_symlink())
            })
            .collect();
        paths.sort();

        let mut extensions = Vec::with_capacity(paths.len());
        let mut seen_names = HashSet::new();
        let mut seen_dests = HashSet::new();
        let mut seen_runtime_names = HashSet::new();
        let mut seen_gpu = false;
        for path in paths {
            let stem = path
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("?")
                .to_string();
            let raw_bytes = match read_regular_nofollow(&path, MAX_MANIFEST_BYTES) {
                Ok((_, bytes)) => bytes,
                Err(e) => {
                    tracing::warn!(
                        "extension manifest {}: {E_MANIFEST_INVALID}: {e}; skipped",
                        path.display()
                    );
                    invalid_reasons.push((stem.clone(), e.to_string()));
                    rejected.push((stem, E_MANIFEST_INVALID));
                    continue;
                }
            };
            // The manifest itself must be signed by a trusted key (`<file>.toml.minisig`): it declares mounts and env.
            if let Err(code) = verify_manifest(&path, &raw_bytes, &trusted) {
                if trusted.is_empty() && !warned_empty {
                    warned_empty = true;
                    tracing::warn!("no trusted extension keys configured (--ext-trusted-key): no extension will load");
                }
                tracing::warn!("extension manifest {}: {code}; skipped", path.display());
                rejected.push((stem, code));
                continue;
            }
            // A manifest that is signed but broken (parse/name/api/tag/dest/rlimits) skips only that extension (code `manifest_invalid`).
            let outcome = (|| -> Result<Option<LoadedExtension>, AppError> {
                let raw = String::from_utf8(raw_bytes)
                    .map_err(|e| AppError::Io(format!("read manifest {}: {e}", path.display())))?;
                let m: ExtensionManifest = toml::from_str(&raw).map_err(|e| {
                    AppError::Protocol(format!("parse manifest {}: {e}", path.display()))
                })?;
                validate_extension_name(&m.name)?;
                if m.api.unwrap_or(1) != 1 {
                    return Err(AppError::Protocol(format!(
                        "extension {}: unsupported api {:?} (only 1)",
                        m.name, m.api
                    )));
                }
                if let Some(rt) = &m.runtime {
                    if !matches!(
                        rt.kind,
                        ctcommon::isolation::RuntimeKind::Oci
                            | ctcommon::isolation::RuntimeKind::Driver
                    ) {
                        return Err(AppError::Protocol(format!(
                            "extension {}: {}: kind {:?}",
                            m.name,
                            ctcommon::isolation::RUNTIME_KIND_UNSUPPORTED,
                            rt.kind
                        )));
                    }
                    rt.validate()
                        .map_err(|e| AppError::Protocol(format!("extension {}: {e}", m.name)))?;
                }
                if let Some(rt) = &m.runtime {
                    if seen_runtime_names.contains(&rt.name) {
                        return Err(AppError::Protocol(format!(
                            "extension {}: duplicate runtime name: {}",
                            m.name, rt.name
                        )));
                    }
                }
                if let Some(g) = &m.gpu {
                    if seen_gpu {
                        return Err(AppError::Protocol(format!(
                            "extension {}: duplicate gpu section",
                            m.name
                        )));
                    }
                    for d in &g.cdi_devices {
                        if !valid_cdi_device(d) {
                            return Err(AppError::Protocol(format!(
                                "extension {}: gpu: invalid cdi device {:?}",
                                m.name, d
                            )));
                        }
                    }
                    if let Some((k, _)) = g
                        .env
                        .iter()
                        .find(|(k, v)| !crate::gpu::gpu_env_value_ok(k, v))
                    {
                        return Err(AppError::Protocol(format!(
                            "extension {}: gpu: env value for {k} invalid",
                            m.name
                        )));
                    }
                    if let Some(k) = g
                        .env
                        .keys()
                        .find(|k| !crate::gpu::ENV_ALLOWLIST.contains(&k.as_str()))
                    {
                        return Err(AppError::Protocol(format!(
                            "extension {}: gpu: env key {k} not allowed",
                            m.name
                        )));
                    }
                }
                if seen_names.contains(&m.name) {
                    return Err(AppError::Protocol(format!(
                        "duplicate extension name: {}",
                        m.name
                    )));
                }
                for p in &m.permissions {
                    if !is_valid_permission(p) {
                        return Err(AppError::Protocol(format!(
                            "extension {}: unknown permission {:?}",
                            m.name, p
                        )));
                    }
                }
                for s in &m.settings {
                    if s.key.trim().is_empty() {
                        return Err(AppError::Protocol(format!(
                            "extension {}: setting key must not be empty",
                            m.name
                        )));
                    }
                    if !matches!(s.field_type.as_str(), "bool" | "string" | "int" | "select") {
                        return Err(AppError::Protocol(format!(
                            "extension {}: invalid setting field_type {:?}",
                            m.name, s.field_type
                        )));
                    }
                }
                for f in &m.features {
                    let t = f.trim();
                    if !t.is_empty() && !t.starts_with("ext:") {
                        return Err(AppError::Protocol(format!(
                            "extension {}: feature tag {:?} must start with \"ext:\"",
                            m.name, t
                        )));
                    }
                }

                let resolve = |p: PathBuf| if p.is_absolute() { p } else { dir.join(p) };
                let mut ro_mounts = Vec::with_capacity(m.ro_mounts.len());
                let mut mount_outside = false;
                let mut local_dests: HashSet<String> = HashSet::new();
                for rm in m.ro_mounts {
                    if !rm.destination.starts_with('/')
                        || rm.destination.len() < 2
                        || Path::new(&rm.destination)
                            .components()
                            .any(|c| matches!(c, std::path::Component::ParentDir))
                    {
                        return Err(AppError::Protocol(format!(
                            "extension {}: invalid mount destination {:?}",
                            m.name, rm.destination
                        )));
                    }
                    if rm
                        .source
                        .components()
                        .any(|c| matches!(c, std::path::Component::ParentDir))
                    {
                        return Err(AppError::Protocol(format!(
                            "extension {}: mount source {:?} must not contain '..'",
                            m.name, rm.source
                        )));
                    }
                    if seen_dests.contains(&rm.destination)
                        || !local_dests.insert(rm.destination.clone())
                    {
                        return Err(AppError::Protocol(format!(
                            "extension {}: duplicate mount destination {:?}",
                            m.name, rm.destination
                        )));
                    }
                    // Canonicalize (follows symlinks) and require the source to live under the ext-dir.
                    match resolve(rm.source).canonicalize() {
                        Ok(c) if c.starts_with(&canon_dir) => ro_mounts.push(ExtensionMount {
                            source: c,
                            destination: rm.destination,
                        }),
                        _ => {
                            mount_outside = true;
                            break;
                        }
                    }
                }
                if mount_outside {
                    tracing::warn!("extension {}: {E_MOUNT_OUTSIDE}: ro_mounts source must exist inside {}; skipped", m.name, dir.display());
                    rejected.push((m.name.clone(), E_MOUNT_OUTSIDE));
                    return Ok(None);
                }

                let (binary_path, sig_path, pubkey) = match (m.binary, m.sig, m.pubkey) {
                    (None, None, None) => (None, None, None),
                    (Some(b), Some(s), Some(pk)) => {
                        let is_trusted = decode_key(&pk)
                            .map(|k| trusted.contains(&k))
                            .unwrap_or(false);
                        if !is_trusted {
                            if trusted.is_empty() && !warned_empty {
                                warned_empty = true;
                                tracing::warn!("no trusted extension keys configured (--ext-trusted-key): signed extensions will not load");
                            }
                            tracing::warn!("extension {}: {E_UNTRUSTED_KEY}: manifest pubkey is not in the node's trusted keys; skipped", m.name);
                            rejected.push((m.name.clone(), E_UNTRUSTED_KEY));
                            return Ok(None);
                        }
                        let b = resolve(b);
                        let s = resolve(s);
                        if let Err(e) = verify_extension_signature(&b, &s, &pk) {
                            tracing::warn!("extension {}: {E_BAD_SIGNATURE}: {e}; skipped", m.name);
                            rejected.push((m.name.clone(), E_BAD_SIGNATURE));
                            return Ok(None);
                        }
                        (Some(b), Some(s), Some(pk))
                    }
                    _ => {
                        return Err(AppError::SignatureInvalid(format!(
                            "extension {}: binary, sig, and pubkey must all be set together",
                            m.name
                        )));
                    }
                };

                let limits = m.limits.unwrap_or_default();
                validate_rlimits(&limits)?;

                Ok(Some(LoadedExtension {
                    runtime: m.runtime,
                    gpu: m.gpu,
                    name: m.name,
                    features: m.features,
                    ro_mounts,
                    env: m.env,
                    binary_path,
                    sig_path,
                    pubkey,
                    limits,
                    startup_timeout_ms: m.startup_timeout_ms.unwrap_or(DEFAULT_STARTUP_TIMEOUT_MS),
                    permissions: m.permissions,
                    settings: m.settings,
                }))
            })();
            match outcome {
                Ok(Some(e)) => {
                    // names/dests are reserved only by an extension that really loads (a broken one holds no slot)
                    seen_names.insert(e.name.clone());
                    seen_gpu |= e.gpu.is_some();
                    if let Some(rt) = &e.runtime {
                        seen_runtime_names.insert(rt.name.clone());
                    }
                    seen_dests.extend(e.ro_mounts.iter().map(|m| m.destination.clone()));
                    extensions.push(e)
                }
                Ok(None) => {}
                Err(e) => {
                    tracing::warn!(
                        "extension manifest {}: {E_MANIFEST_INVALID}: {e}; skipped",
                        path.display()
                    );
                    invalid_reasons.push((stem.clone(), e.to_string()));
                    rejected.push((stem, E_MANIFEST_INVALID));
                }
            }
        }
        Ok(Self {
            extensions,
            rejected,
            invalid_reasons,
        })
    }

    /// Capability/role tags of the loaded extensions: `ext:<name>` plus each extension's declared `features`.
    pub fn feature_tags(&self) -> Vec<String> {
        let mut out = Vec::new();
        for ext in &self.extensions {
            let ext_tag = format!("ext:{}", ext.name);
            if !out.contains(&ext_tag) {
                out.push(ext_tag);
            }
            for f in &ext.features {
                let t = f.trim();
                if !t.is_empty() && !out.iter().any(|x| x == t) {
                    out.push(t.to_string());
                }
            }
        }
        out
    }

    /// Read-only bind mounts `(destination, source)` from all loaded extensions.
    pub fn sandbox_ro_mounts(&self) -> Vec<(String, PathBuf)> {
        self.extensions
            .iter()
            .flat_map(|e| {
                e.ro_mounts
                    .iter()
                    .map(|m| (m.destination.clone(), m.source.clone()))
            })
            .collect()
    }

    /// The (single) `[gpu]` declaration of a loaded extension, if any.
    pub fn gpu_decl(&self) -> Option<crate::gpu::GpuExtDecl> {
        self.extensions.iter().find_map(|e| e.gpu.clone())
    }

    /// Environment variables `(key, value)` from all loaded extensions.
    pub fn sandbox_env(&self) -> Vec<(String, String)> {
        self.extensions
            .iter()
            .flat_map(|e| e.env.iter().map(|(k, v)| (k.clone(), v.clone())))
            .collect()
    }
}

impl UnixSocketAppRunner {
    /// Validate spec & rlimits, open & verify binary (anti-TOCTOU), spawn isolated child
    /// from `/proc/self/fd/<fd>`, and wait for its verified Unix socket to accept connections.
    pub async fn start(spec: ExtensionSpec) -> Result<Self, AppError> {
        Self::start_with_admin(spec, None).await
    }

    /// Same as `start`, optionally passing a pre-connected Unix socket fd (`CTNODE_ADMIN_FD`)
    /// for host-bound per-extension admin RPC.
    pub async fn start_with_admin(
        spec: ExtensionSpec,
        admin_fd: Option<std::os::unix::net::UnixStream>,
    ) -> Result<Self, AppError> {
        validate_extension_name(&spec.name)?;
        let (mem_rlim, cpu_rlim) = validate_rlimits(&spec.limits)?;

        // Open once with O_NOFOLLOW and verify the exact bytes of this open file descriptor.
        let (binary_file, binary_bytes) = open_and_read_binary(&spec.binary_path)?;
        verify_bytes_signature(&binary_bytes, &spec.sig_path, &spec.pubkey)?;
        drop(binary_bytes);

        // Only unlink a stale Unix socket; refuse to remove regular files or symlinks.
        match std::fs::symlink_metadata(&spec.socket_path) {
            Ok(md) => {
                if !std::os::unix::fs::FileTypeExt::is_socket(&md.file_type()) {
                    return Err(AppError::Io(format!(
                        "refusing to unlink non-socket path {}",
                        spec.socket_path.display()
                    )));
                }
                std::fs::remove_file(&spec.socket_path)
                    .map_err(|e| AppError::Io(format!("remove stale socket failed: {e}")))?;
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(AppError::Io(format!("stat stale socket failed: {e}")));
            }
        }

        let raw_fd = binary_file.as_raw_fd();
        let fd_path = format!("/proc/self/fd/{raw_fd}");
        let admin_raw_fd = admin_fd.as_ref().map(|s| s.as_raw_fd());

        let mut cmd = Command::new(&fd_path);
        cmd.env_clear()
            .env("CTNODE_EXT_SOCK", &spec.socket_path)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        if let Some(afd) = admin_raw_fd {
            cmd.env("CTNODE_ADMIN_FD", afd.to_string());
        }

        // SAFETY: `pre_exec` runs after `fork()` and before `exec()`.
        // Only async-signal-safe `libc::setpgid`, `libc::fcntl`, and `libc::setrlimit` are called.
        unsafe {
            cmd.pre_exec(move || {
                if libc::setpgid(0, 0) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                let flags = libc::fcntl(raw_fd, libc::F_GETFD);
                if flags < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                if libc::fcntl(raw_fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                if let Some(afd) = admin_raw_fd {
                    let aflags = libc::fcntl(afd, libc::F_GETFD);
                    if aflags < 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    if libc::fcntl(afd, libc::F_SETFD, aflags & !libc::FD_CLOEXEC) < 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                }
                let as_lim = libc::rlimit {
                    rlim_cur: mem_rlim,
                    rlim_max: mem_rlim,
                };
                if libc::setrlimit(libc::RLIMIT_AS, &as_lim) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                let cpu_lim = libc::rlimit {
                    rlim_cur: cpu_rlim,
                    rlim_max: cpu_rlim,
                };
                if libc::setrlimit(libc::RLIMIT_CPU, &cpu_lim) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }

        let child = cmd
            .spawn()
            .map_err(|e| AppError::Io(format!("spawn extension {} failed: {e}", spec.name)))?;
        // Keep `binary_file` and `admin_fd` alive until after `spawn()` completes.
        drop(binary_file);
        drop(admin_fd);

        let child_pid = child.id();
        let runner = Self {
            name: spec.name,
            socket_path: spec.socket_path,
            limits: spec.limits,
            child_pid,
            child: Mutex::new(Some(child)),
        };

        let startup_ms = if spec.startup_timeout_ms == 0 {
            DEFAULT_STARTUP_TIMEOUT_MS
        } else {
            spec.startup_timeout_ms
        };
        let deadline = Instant::now() + Duration::from_millis(startup_ms);

        loop {
            if let Some(status) = runner.try_wait_child()? {
                runner.cleanup();
                return Err(AppError::Unavailable(format!(
                    "extension {} exited during startup: {status}",
                    runner.name
                )));
            }
            if let Ok(stream) = UnixStream::connect(&runner.socket_path).await {
                if verify_peer_cred(&stream, runner.child_pid).is_ok() {
                    return Ok(runner);
                }
            }
            if Instant::now() >= deadline {
                runner.cleanup();
                return Err(AppError::Timeout);
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    pub fn child_pid(&self) -> u32 {
        self.child_pid
    }

    /// Kill child process and remove Unix socket file.
    pub fn shutdown(&mut self) {
        self.cleanup();
    }

    fn try_wait_child(&self) -> Result<Option<std::process::ExitStatus>, AppError> {
        let mut guard = self
            .child
            .lock()
            .map_err(|_| AppError::Io("child lock poisoned".into()))?;
        match guard.as_mut() {
            Some(c) => c
                .try_wait()
                .map_err(|e| AppError::Io(format!("try_wait failed: {e}"))),
            None => Ok(None),
        }
    }

    fn cleanup(&self) {
        if let Ok(mut guard) = self.child.lock() {
            if let Some(mut c) = guard.take() {
                let pgid = c.id() as libc::pid_t;
                if pgid > 0 {
                    // SAFETY: child was placed in its own process group (`setpgid(0, 0)`)
                    // and has not been reaped yet.
                    unsafe {
                        libc::kill(-pgid, libc::SIGKILL);
                    }
                }
                let _ = c.kill();
                let _ = c.wait();
            }
        }
        if std::fs::symlink_metadata(&self.socket_path)
            .is_ok_and(|md| std::os::unix::fs::FileTypeExt::is_socket(&md.file_type()))
        {
            let _ = std::fs::remove_file(&self.socket_path);
        }
    }
}

impl Drop for UnixSocketAppRunner {
    fn drop(&mut self) {
        self.cleanup();
    }
}

#[async_trait::async_trait]
impl AppRunner for UnixSocketAppRunner {
    fn kind(&self) -> &'static str {
        "unix-socket-ext"
    }

    async fn invoke(&self, req: AppRequest) -> Result<AppResponse, AppError> {
        if req.body.len() > self.limits.max_body_bytes {
            return Err(AppError::ResourceLimit(format!(
                "request body {} exceeds limit {}",
                req.body.len(),
                self.limits.max_body_bytes
            )));
        }

        let timeout_ms = if req.timeout_ms > 0 {
            req.timeout_ms.min(self.limits.timeout_ms)
        } else {
            self.limits.timeout_ms
        };

        let mut payload = serde_json::to_vec(&req)
            .map_err(|e| AppError::Protocol(format!("serialize request failed: {e}")))?;
        payload.push(b'\n');

        // Base64 expands body by ~4/3; allow headroom for JSON framing and headers.
        let max_frame_bytes = self
            .limits
            .max_body_bytes
            .saturating_mul(2)
            .saturating_add(65_536);
        let read_cap = (max_frame_bytes as u64).saturating_add(1);
        let socket_path = self.socket_path.clone();
        let max_body = self.limits.max_body_bytes;
        let expected_pid = self.child_pid;

        let fut = async move {
            let mut stream = UnixStream::connect(&socket_path)
                .await
                .map_err(|e| AppError::Unavailable(format!("connect failed: {e}")))?;
            verify_peer_cred(&stream, expected_pid)?;

            stream
                .write_all(&payload)
                .await
                .map_err(|e| AppError::Unavailable(format!("write failed: {e}")))?;
            let _ = stream.shutdown().await;

            let mut limited = BufReader::new(stream.take(read_cap));
            let mut line = String::new();
            let n = limited
                .read_line(&mut line)
                .await
                .map_err(|e| AppError::Unavailable(format!("read failed: {e}")))?;

            if n == 0 {
                return Err(AppError::Unavailable("extension closed connection".into()));
            }
            if n > max_frame_bytes {
                return Err(AppError::ResourceLimit(
                    "response frame exceeds limit".into(),
                ));
            }

            let resp: AppResponse = serde_json::from_str(line.trim_end())
                .map_err(|e| AppError::Protocol(format!("invalid response json: {e}")))?;
            if resp.body.len() > max_body {
                return Err(AppError::ResourceLimit(format!(
                    "response body {} exceeds limit {}",
                    resp.body.len(),
                    max_body
                )));
            }
            Ok(resp)
        };

        match tokio::time::timeout(Duration::from_millis(timeout_ms), fut).await {
            Ok(res) => res,
            Err(_) => Err(AppError::Timeout),
        }
    }

    async fn health(&self) -> Result<(), AppError> {
        if let Some(status) = self.try_wait_child()? {
            return Err(AppError::Unavailable(format!(
                "extension {} exited: {status}",
                self.name
            )));
        }
        let has_child = self.child.lock().map(|g| g.is_some()).unwrap_or(false);
        if !has_child {
            return Err(AppError::Unavailable("extension stopped".into()));
        }
        match tokio::time::timeout(
            Duration::from_millis(HEALTH_CONNECT_TIMEOUT_MS),
            UnixStream::connect(&self.socket_path),
        )
        .await
        {
            Ok(Ok(stream)) => verify_peer_cred(&stream, self.child_pid),
            Ok(Err(e)) => Err(AppError::Unavailable(format!("health connect failed: {e}"))),
            Err(_) => Err(AppError::Timeout),
        }
    }
}

/// Test-only minisign (legacy "Ed" scheme) signer so tests can sign manifests with a throwaway key.
#[cfg(test)]
pub(crate) mod test_sign {
    use base64::Engine;
    use ring::signature::{Ed25519KeyPair, KeyPair};

    fn b64(b: &[u8]) -> String {
        base64::engine::general_purpose::STANDARD.encode(b)
    }
    fn kp(seed: u8) -> Ed25519KeyPair {
        Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).unwrap()
    }
    /// Base64 minisign public key for `seed`.
    pub(crate) fn pubkey(seed: u8) -> String {
        let mut v = b"Ed".to_vec();
        v.extend_from_slice(&[seed; 8]);
        v.extend_from_slice(kp(seed).public_key().as_ref());
        b64(&v)
    }
    pub(crate) const MK_SEED: u8 = 9;
    pub(crate) fn mk_pub() -> String {
        pubkey(MK_SEED)
    }
    /// Minisign signature file text over `msg`.
    pub(crate) fn sign(seed: u8, msg: &[u8]) -> String {
        let k = kp(seed);
        let sig = k.sign(msg);
        let mut line = b"Ed".to_vec();
        line.extend_from_slice(&[seed; 8]);
        line.extend_from_slice(sig.as_ref());
        let mut g = sig.as_ref().to_vec();
        g.extend_from_slice(b"t");
        let global = k.sign(&g);
        format!(
            "untrusted comment: x\n{}\ntrusted comment: t\n{}\n",
            b64(&line),
            b64(global.as_ref())
        )
    }
    /// Write `<path>.minisig` signing the current bytes of `path`.
    pub(crate) fn sign_file(seed: u8, path: &std::path::Path) {
        let mut sp = path.as_os_str().to_owned();
        sp.push(".minisig");
        std::fs::write(sp, sign(seed, &std::fs::read(path).unwrap())).unwrap();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    /// Sign every unsigned `*.toml` manifest in `dir` with the test manifest key, trust it, and load.
    fn load_signed(dir: &Path, keys: &[String]) -> Result<ExtensionRegistry, AppError> {
        for e in std::fs::read_dir(dir).unwrap().flatten() {
            let p = e.path();
            if p.extension().and_then(|s| s.to_str()) == Some("toml")
                && !p.with_extension("toml.minisig").exists()
            {
                test_sign::sign_file(test_sign::MK_SEED, &p);
            }
        }
        let mut k = keys.to_vec();
        k.push(test_sign::mk_pub());
        ExtensionRegistry::load_dir(dir, &k)
    }

    /// A manifest that is signed but invalid is skipped with `manifest_invalid`; load_dir itself succeeds (node keeps running).
    fn assert_skipped_invalid(dir: &Path, stem: &str, want: &str) {
        let reg = load_signed(dir, &[TEST_PK.to_string()])
            .expect("load_dir must not fail on a broken manifest");
        assert!(reg.extensions().len() < 2, "{:?}", reg.extensions());
        assert!(
            reg.rejected().iter().any(|(_, c)| *c == E_MANIFEST_INVALID),
            "{:?}",
            reg.rejected()
        );
        let why = reg
            .invalid_reason(stem)
            .unwrap_or_else(|| panic!("no reason for {stem}: {:?}", reg.rejected()));
        assert!(why.contains(want), "reason {why:?} lacks {want:?}");
    }

    #[test]
    fn duplicate_runtime_name_is_skipped_and_broken_one_holds_no_slot() {
        let rt = |ext: &str, extra: &str, n: &str| {
            format!("name = \"{ext}\"\n{extra}[runtime]\nkind = \"oci\"\nname = \"{n}\"\nbinary = \"x\"\nsig = \"s\"\nsha256 = \"{}\"\nisolation = \"gvisor\"\n", "ab".repeat(32))
        };
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join("01.toml"), rt("e1", "", "same")).unwrap();
        std::fs::write(d.path().join("02.toml"), rt("e2", "", "same")).unwrap();
        assert_skipped_invalid(d.path(), "02", "duplicate runtime name");
        // a broken first manifest (bad api) does not reserve the runtime name
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join("01.toml"), rt("e1", "api = 2\n", "same")).unwrap();
        std::fs::write(d.path().join("02.toml"), rt("e2", "", "same")).unwrap();
        let reg = load_signed(d.path(), &[TEST_PK.to_string()]).unwrap();
        assert_eq!(names(&reg), vec!["e2"]);
    }

    fn names(reg: &ExtensionRegistry) -> Vec<&str> {
        reg.extensions().iter().map(|e| e.name.as_str()).collect()
    }

    #[test]
    fn manifest_must_be_signed_by_trusted_key() {
        let d = tempfile::tempdir().unwrap();
        let w = |n: &str| {
            std::fs::write(
                d.path().join(n),
                format!("name = \"{}\"\n", n.trim_end_matches(".toml")),
            )
            .unwrap()
        };
        for n in [
            "unsigned.toml",
            "tampered.toml",
            "foreign.toml",
            "good.toml",
        ] {
            w(n);
        }
        test_sign::sign_file(test_sign::MK_SEED, &d.path().join("tampered.toml"));
        std::fs::write(
            d.path().join("tampered.toml"),
            "name = \"tampered\"\n# evil\n",
        )
        .unwrap();
        test_sign::sign_file(5, &d.path().join("foreign.toml"));
        test_sign::sign_file(test_sign::MK_SEED, &d.path().join("good.toml"));
        let reg = ExtensionRegistry::load_dir(d.path(), &[test_sign::mk_pub()]).unwrap();
        assert_eq!(names(&reg), vec!["good"]);
        let mut r: Vec<_> = reg.rejected().to_vec();
        r.sort();
        assert_eq!(
            r,
            vec![
                ("foreign".to_string(), E_UNTRUSTED_KEY),
                ("tampered".to_string(), E_BAD_SIGNATURE),
                ("unsigned".to_string(), E_UNSIGNED_MANIFEST),
            ]
        );
        // No trusted keys: nothing loads (fail closed).
        let reg = ExtensionRegistry::load_dir(d.path(), &[]).unwrap();
        assert!(reg.is_empty());
    }

    #[test]
    fn mounts_must_stay_inside_ext_dir() {
        let d = tempfile::tempdir().unwrap();
        let out = tempfile::tempdir().unwrap();
        std::fs::create_dir(d.path().join("share")).unwrap();
        std::os::unix::fs::symlink(out.path(), d.path().join("link")).unwrap();
        let mf = |n: &str, src: &str| {
            std::fs::write(d.path().join(format!("{n}.toml")), format!("name = \"{n}\"\n[[ro_mounts]]\nsource = \"{src}\"\ndestination = \"/opt/{n}\"\n")).unwrap()
        };
        mf("ok", "share");
        mf("abs", "/etc");
        mf("sym", "link");
        let reg = load_signed(d.path(), &[]).unwrap();
        assert_eq!(names(&reg), vec!["ok"]);
        assert_eq!(
            reg.sandbox_ro_mounts(),
            vec![(
                "/opt/ok".into(),
                d.path().canonicalize().unwrap().join("share")
            )]
        );
        let mut r: Vec<_> = reg.rejected().to_vec();
        r.sort();
        assert_eq!(
            r,
            vec![
                ("abs".to_string(), E_MOUNT_OUTSIDE),
                ("sym".to_string(), E_MOUNT_OUTSIDE)
            ]
        );
    }

    #[test]
    fn trusted_key_with_bad_binary_signature_is_skipped_and_doctor_lists_it() {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join("ext.bin"), b"tampered payload").unwrap();
        std::fs::write(d.path().join("ext.bin.minisig"), TEST_SIG).unwrap();
        std::fs::write(
            d.path().join("bad.toml"),
            format!("name = \"bad\"\nbinary = \"ext.bin\"\nsig = \"ext.bin.minisig\"\npubkey = \"{TEST_PK}\"\n"),
        )
        .unwrap();
        std::fs::write(d.path().join("good.toml"), "name = \"good\"\n").unwrap();
        let reg = load_signed(d.path(), &[TEST_PK.to_string()]).unwrap();
        assert_eq!(names(&reg), vec!["good"]);
        assert_eq!(reg.rejected(), &[("bad".to_string(), E_BAD_SIGNATURE)]);
        assert_eq!(
            reg.rejected_report(),
            "warning: extension rejected: bad (bad_signature)\n"
        );
    }

    const TEST_PK: &str = "RWQBAgMEBQYHCHm1Vi6P5lT5QHixEuipi6eQH4U65pW+1+DjkQutBJZk";
    const WRONG_PK: &str = "RWQREhMUFRYXGOfxYqEL7FWa/qGV5NzoS2lWjV0ssJY+tEbAaF4rF/Lw";
    const TEST_PAYLOAD: &[u8] = b"hello ctmgr extension\n"; // signed fixture: renaming would break the minisign signature
    const TEST_SIG: &str = "\
untrusted comment: ctmgr test sig
RUQBAgMEBQYHCB93WU2c46thr8w4fNq66iAs47sOqyWrWoB8vJ7Cs33sRGTS0PuW4AJjzZIsaN5RWrp+pvW2uWlZKU38WdOyLgA=
trusted comment: test-unit
QiUZB4w+XhGWH2MEwZf6CCkdFAJJt3jBeaYfmfQ87On4bTkDcj6ucyVHoOqp4yj+YNBBiNT6d6mBo0sgMQcJBg==
";

    const MOCK_SCRIPT: &[u8] = br#"#!/usr/bin/python3
import json, os, socket, time

sock_path = os.environ["CTNODE_EXT_SOCK"]
srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
srv.bind(sock_path)
srv.listen(8)

while True:
    conn, _ = srv.accept()
    try:
        data = b""
        while not data.endswith(b"\n"):
            chunk = conn.recv(65536)
            if not chunk:
                break
            data += chunk
        if not data:
            continue
        req = json.loads(data.decode("utf-8"))
        route = req.get("route", "")
        if route == "/echo":
            resp = {"status": 200, "headers": [["x-echo", "ok"]], "body": req.get("body", "")}
        elif route == "/slow":
            time.sleep(1.5)
            resp = {"status": 200, "headers": [], "body": ""}
        else:
            resp = {"status": 404, "headers": [], "body": ""}
        conn.sendall((json.dumps(resp) + "\n").encode("utf-8"))
    finally:
        conn.close()
"#;

    const MOCK_SIG: &str = "\
untrusted comment: ctmgr test sig
RUQBAgMEBQYHCPPo86ls5JWK8AKdvlzUSNnyH6FxC+/mTOLS3q5O1hoOoC3hRyyyam08kTjXhcH1xeFX6KQQ5d5Tuk/MYaUm8QE=
trusted comment: test-mock-ext
KhTxwXzD1L5K1FsMsdalJmasck8omW1jsqV5qx8YnqGVmSrFcWXsSRej9VpUBTTyHpAcSHRC/MqQXnyZI4rbCA==
";

    #[test]
    fn validate_name_rejects_bad_and_traversal() {
        assert!(validate_extension_name("my_ext-1").is_ok());
        assert!(validate_extension_name("a").is_ok());
        assert!(validate_extension_name("").is_err());
        assert!(validate_extension_name("-bad").is_err());
        assert!(validate_extension_name("_bad").is_err());
        assert!(validate_extension_name("../evil").is_err());
        assert!(validate_extension_name("a/b").is_err());
        assert!(validate_extension_name(&"a".repeat(65)).is_err());
    }

    #[test]
    fn validate_rlimits_rejects_zero_and_overflow() {
        assert!(validate_rlimits(&AppLimits::default()).is_ok());

        let zero_mem = AppLimits {
            mem_mb: 0,
            ..AppLimits::default()
        };
        assert!(matches!(
            validate_rlimits(&zero_mem),
            Err(AppError::ResourceLimit(_))
        ));

        let zero_cpu = AppLimits {
            cpu_secs: 0,
            ..AppLimits::default()
        };
        assert!(matches!(
            validate_rlimits(&zero_cpu),
            Err(AppError::ResourceLimit(_))
        ));

        let overflow_mem = AppLimits {
            mem_mb: u64::MAX,
            ..AppLimits::default()
        };
        assert!(matches!(
            validate_rlimits(&overflow_mem),
            Err(AppError::ResourceLimit(_))
        ));

        let inf_cpu = AppLimits {
            cpu_secs: u64::MAX,
            ..AppLimits::default()
        };
        assert!(matches!(
            validate_rlimits(&inf_cpu),
            Err(AppError::ResourceLimit(_))
        ));
    }

    #[test]
    fn verify_signature_valid_and_fail_closed_cases() {
        let dir = tempfile::tempdir().unwrap();
        let bin = dir.path().join("ext.bin");
        let sig = dir.path().join("ext.bin.minisig");

        std::fs::write(&bin, TEST_PAYLOAD).unwrap();
        std::fs::write(&sig, TEST_SIG).unwrap();

        // Valid signature passes.
        assert!(verify_extension_signature(&bin, &sig, TEST_PK).is_ok());

        // Wrong pubkey fails closed.
        let err = verify_extension_signature(&bin, &sig, WRONG_PK).unwrap_err();
        assert!(matches!(err, AppError::SignatureInvalid(_)));

        // Tamper 1 byte in binary -> fails closed.
        let mut tampered = TEST_PAYLOAD.to_vec();
        tampered[0] ^= 0x01;
        std::fs::write(&bin, &tampered).unwrap();
        let err = verify_extension_signature(&bin, &sig, TEST_PK).unwrap_err();
        assert!(matches!(err, AppError::SignatureInvalid(_)));

        // Restore binary, remove .minisig -> fails closed.
        std::fs::write(&bin, TEST_PAYLOAD).unwrap();
        std::fs::remove_file(&sig).unwrap();
        let err = verify_extension_signature(&bin, &sig, TEST_PK).unwrap_err();
        assert!(matches!(err, AppError::SignatureInvalid(_)));
    }

    #[tokio::test]
    async fn start_rejects_invalid_signature_and_bad_limits() {
        let dir = tempfile::tempdir().unwrap();
        let bin = dir.path().join("mock_ext.py");
        let sig = dir.path().join("mock_ext.py.minisig");
        let sock = dir.path().join("ext.sock");

        std::fs::write(&bin, MOCK_SCRIPT).unwrap();
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::write(&sig, MOCK_SIG).unwrap();

        let bad_sig_spec = ExtensionSpec {
            name: "mock_ext-1".into(),
            binary_path: bin.clone(),
            sig_path: sig.clone(),
            pubkey: WRONG_PK.into(),
            socket_path: sock.clone(),
            limits: AppLimits::default(),
            startup_timeout_ms: 1_000,
        };
        let err = UnixSocketAppRunner::start(bad_sig_spec)
            .await
            .err()
            .unwrap();
        assert!(matches!(err, AppError::SignatureInvalid(_)));
        assert!(!sock.exists());

        let zero_limit_spec = ExtensionSpec {
            name: "mock_ext-1".into(),
            binary_path: bin,
            sig_path: sig,
            pubkey: TEST_PK.into(),
            socket_path: sock,
            limits: AppLimits {
                mem_mb: 0,
                ..AppLimits::default()
            },
            startup_timeout_ms: 1_000,
        };
        let err = UnixSocketAppRunner::start(zero_limit_spec)
            .await
            .err()
            .unwrap();
        assert!(matches!(err, AppError::ResourceLimit(_)));
    }

    #[tokio::test]
    async fn start_refuses_to_unlink_non_socket_and_load_dir_rejects_symlink_manifest() {
        let dir = tempfile::tempdir().unwrap();
        let bin = dir.path().join("mock_ext.py");
        let sig = dir.path().join("mock_ext.py.minisig");
        let sock = dir.path().join("not-a-socket");

        std::fs::write(&bin, MOCK_SCRIPT).unwrap();
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::write(&sig, MOCK_SIG).unwrap();
        std::fs::write(&sock, b"keep").unwrap();

        let err = UnixSocketAppRunner::start(ExtensionSpec {
            name: "mock_ext-1".into(),
            binary_path: bin,
            sig_path: sig,
            pubkey: TEST_PK.into(),
            socket_path: sock.clone(),
            limits: AppLimits::default(),
            startup_timeout_ms: 1_000,
        })
        .await
        .err()
        .unwrap();
        assert!(matches!(err, AppError::Io(ref m) if m.contains("non-socket")), "{err:?}");
        assert_eq!(std::fs::read(&sock).unwrap(), b"keep");

        let ext_dir = dir.path().join("exts");
        std::fs::create_dir_all(&ext_dir).unwrap();
        let target = dir.path().join("real.toml");
        std::fs::write(&target, "name = \"sym\"\n").unwrap();
        std::os::unix::fs::symlink(&target, ext_dir.join("sym.toml")).unwrap();
        let reg = ExtensionRegistry::load_dir(&ext_dir, &[test_sign::mk_pub()]).unwrap();
        assert!(reg.extensions().is_empty());
        assert!(reg
            .rejected()
            .iter()
            .any(|(name, code)| name == "sym" && *code == E_MANIFEST_INVALID));
    }

    #[tokio::test]
    async fn unix_socket_runner_lifecycle_invoke_timeout_crash_shutdown() {
        let dir = tempfile::tempdir().unwrap();
        let bin = dir.path().join("mock_ext.py");
        let sig = dir.path().join("mock_ext.py.minisig");
        let sock = dir.path().join("ext.sock");

        std::fs::write(&bin, MOCK_SCRIPT).unwrap();
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::write(&sig, MOCK_SIG).unwrap();

        let spec = ExtensionSpec {
            name: "mock_ext-1".into(),
            binary_path: bin,
            sig_path: sig,
            pubkey: TEST_PK.into(),
            socket_path: sock.clone(),
            limits: AppLimits {
                mem_mb: 256,
                cpu_secs: 30,
                max_body_bytes: 1_048_576,
                timeout_ms: 2_000,
            },
            startup_timeout_ms: 3_000,
        };

        let mut runner = UnixSocketAppRunner::start(spec).await.unwrap();
        assert_eq!(runner.kind(), "unix-socket-ext");

        // 1. Health check succeeds (and verifies peer_cred uid + pid).
        runner.health().await.unwrap();

        // 2. Invoke /echo succeeds.
        let resp = runner
            .invoke(AppRequest {
                id: "1".into(),
                route: "/echo".into(),
                headers: vec![],
                body: b"hello world".to_vec(),
                timeout_ms: 1_000,
            })
            .await
            .unwrap();
        assert_eq!(resp.status, 200);
        assert_eq!(resp.body, b"hello world");

        // 3. Invoke /slow exceeding timeout -> AppError::Timeout.
        let err = runner
            .invoke(AppRequest {
                id: "2".into(),
                route: "/slow".into(),
                headers: vec![],
                body: vec![],
                timeout_ms: 150,
            })
            .await
            .unwrap_err();
        assert_eq!(err, AppError::Timeout);

        // 4. Kill child mid-flight -> invoke returns AppError::Unavailable (host stays alive).
        {
            let mut guard = runner.child.lock().unwrap();
            if let Some(c) = guard.as_mut() {
                let _ = c.kill();
                let _ = c.wait();
            }
        }
        let err = runner
            .invoke(AppRequest {
                id: "3".into(),
                route: "/echo".into(),
                headers: vec![],
                body: b"after crash".to_vec(),
                timeout_ms: 500,
            })
            .await
            .unwrap_err();
        assert!(matches!(err, AppError::Unavailable(_)));

        // 5. Shutdown cleans up socket file.
        runner.shutdown();
        assert!(!sock.exists());
    }

    #[test]
    fn extension_registry_loads_manifests_and_verifies_signatures() {
        let dir = tempfile::tempdir().unwrap();
        let bin = dir.path().join("ext.bin");
        let sig = dir.path().join("ext.bin.minisig");
        std::fs::write(&bin, TEST_PAYLOAD).unwrap();
        std::fs::write(&sig, TEST_SIG).unwrap();

        let manifest = format!(
            r#"
name = "metrics-1"
features = ["ext:metrics-v1", "ext:metrics-1"]
binary = "ext.bin"
sig = "ext.bin.minisig"
pubkey = "{TEST_PK}"

[[ro_mounts]]
source = "share"
destination = "/opt/metrics"

[env]
METRICS_ENABLED = "1"
"#
        );
        std::fs::write(dir.path().join("01-metrics.toml"), manifest).unwrap();
        std::fs::create_dir(dir.path().join("share")).unwrap();

        let reg = load_signed(dir.path(), &[TEST_PK.to_string()]).unwrap();
        assert_eq!(reg.extensions().len(), 1);
        assert_eq!(reg.feature_tags(), vec!["ext:metrics-1", "ext:metrics-v1"]);
        assert_eq!(
            reg.sandbox_ro_mounts(),
            vec![(
                "/opt/metrics".into(),
                dir.path().canonicalize().unwrap().join("share")
            )]
        );
        assert_eq!(
            reg.sandbox_env(),
            vec![("METRICS_ENABLED".into(), "1".into())]
        );
        let spec = reg.extensions()[0].to_spec(dir.path()).unwrap();
        assert_eq!(spec.name, "metrics-1");
        assert_eq!(spec.socket_path, dir.path().join("ext-metrics-1.sock"));

        // Trusted key but wrong binary signature -> that extension is skipped, load_dir does not fail
        let bad_manifest = format!(
            r#"
name = "bad-ext"
binary = "ext.bin"
sig = "ext.bin.minisig"
pubkey = "{WRONG_PK}"
"#
        );
        std::fs::write(dir.path().join("02-bad.toml"), bad_manifest).unwrap();
        let reg = load_signed(dir.path(), &[TEST_PK.to_string(), WRONG_PK.to_string()]).unwrap();
        assert_eq!(names(&reg), vec!["metrics-1"]);
        assert_eq!(reg.rejected(), &[("bad-ext".to_string(), E_BAD_SIGNATURE)]);
    }

    #[test]
    fn extension_registry_rejects_traversal_duplicates_and_non_ext_features() {
        // 1. ParentDir in mount source
        let d = tempfile::tempdir().unwrap();
        std::fs::write(
            d.path().join("a.toml"),
            "name = \"a\"\n[[ro_mounts]]\nsource = \"../etc\"\ndestination = \"/opt/a\"\n",
        )
        .unwrap();
        assert_skipped_invalid(d.path(), "a", "must not contain '..'");

        // 2. ParentDir in mount destination
        let d = tempfile::tempdir().unwrap();
        std::fs::write(
            d.path().join("a.toml"),
            "name = \"a\"\n[[ro_mounts]]\nsource = \"share\"\ndestination = \"/opt/../etc\"\n",
        )
        .unwrap();
        assert_skipped_invalid(d.path(), "a", "invalid mount destination");

        // 3. Duplicate extension name
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join("01.toml"), "name = \"dup\"\n").unwrap();
        std::fs::write(d.path().join("02.toml"), "name = \"dup\"\n").unwrap();
        assert_skipped_invalid(d.path(), "02", "duplicate extension name");

        // 4. Duplicate mount destination
        let d = tempfile::tempdir().unwrap();
        // sources exist inside ext-dir: e1 really loads and owns the dest (a rejected extension no longer holds it)
        std::fs::create_dir(d.path().join("a")).unwrap();
        std::fs::create_dir(d.path().join("b")).unwrap();
        std::fs::write(
            d.path().join("01.toml"),
            "name = \"e1\"\n[[ro_mounts]]\nsource = \"a\"\ndestination = \"/opt/shared\"\n",
        )
        .unwrap();
        std::fs::write(
            d.path().join("02.toml"),
            "name = \"e2\"\n[[ro_mounts]]\nsource = \"b\"\ndestination = \"/opt/shared\"\n",
        )
        .unwrap();
        assert_skipped_invalid(d.path(), "02", "duplicate mount destination");

        // 5. Non-ext: feature tag rejected
        let d = tempfile::tempdir().unwrap();
        std::fs::write(
            d.path().join("01.toml"),
            "name = \"e1\"\nfeatures = [\"gvisor\"]\n",
        )
        .unwrap();
        assert_skipped_invalid(d.path(), "01", "must start with");
    }

    #[test]
    fn manifest_old_parses_and_runtime_api_new() {
        let old: ExtensionManifest = toml::from_str("name = \"e1\"\n").unwrap();
        assert!(old.api.is_none() && old.runtime.is_none());
        let new: ExtensionManifest = toml::from_str(
            "name = \"rt\"\napi = 1\n[runtime]\nkind = \"driver\"\nname = \"fc\"\nbinary = \"fc\"\nsig = \"fc.minisig\"\nsha256 = \"ab\"\nisolation = \"microvm\"\n[runtime.caps]\nneeds_kvm = true\n",
        )
        .unwrap();
        assert_eq!(
            new.runtime.unwrap().kind,
            ctcommon::isolation::RuntimeKind::Driver
        );
    }

    fn signed_fixture(pk: &str) -> tempfile::TempDir {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join("ext.bin"), TEST_PAYLOAD).unwrap();
        std::fs::write(d.path().join("ext.bin.minisig"), TEST_SIG).unwrap();
        let m = format!(
            "name = \"s1\"\nbinary = \"ext.bin\"\nsig = \"ext.bin.minisig\"\npubkey = \"{pk}\"\n"
        );
        std::fs::write(d.path().join("01.toml"), m).unwrap();
        std::fs::write(d.path().join("02-plain.toml"), "name = \"plain\"\n").unwrap();
        d
    }

    #[test]
    fn valid_signature_with_untrusted_key_is_skipped_not_fatal() {
        let d = signed_fixture(TEST_PK);
        // Owner trusts a different key: s1 is skipped (untrusted_key), unsigned `plain` still loads.
        let reg = load_signed(d.path(), &[WRONG_PK.to_string()]).unwrap();
        assert_eq!(
            reg.extensions()
                .iter()
                .map(|e| e.name.as_str())
                .collect::<Vec<_>>(),
            vec!["plain"]
        );
        assert_eq!(reg.rejected(), &[("s1".to_string(), E_UNTRUSTED_KEY)]);
    }

    #[test]
    fn trusted_key_loads_and_empty_list_loads_no_signed_extension() {
        let d = signed_fixture(TEST_PK);
        // key given with surrounding whitespace still matches by decoded bytes
        let reg = load_signed(d.path(), &[format!(" {TEST_PK}\n")]).unwrap();
        assert_eq!(reg.extensions().len(), 2);
        assert!(reg.rejected().is_empty());
        // Empty list: fail closed for signed extensions; unsigned ones (no process) are unaffected.
        let reg = load_signed(d.path(), &[]).unwrap();
        assert_eq!(reg.extensions().len(), 1);
        assert_eq!(reg.extensions()[0].name, "plain");
        assert_eq!(reg.rejected().len(), 1);
    }

    #[test]
    fn manifest_runtime_unsupported_kind_and_none_isolation_rejected() {
        let rt = |kind: &str, iso: &str| {
            format!("name = \"rt\"\n[runtime]\nkind = \"{kind}\"\nname = \"x\"\nbinary = \"x\"\nsig = \"s\"\nsha256 = \"ab\"\nisolation = \"{iso}\"\n")
        };
        for (k, i, want) in [
            ("oci", "none", "isolation `none`"),
            ("driver", "none", "isolation `none`"),
        ] {
            let d = tempfile::tempdir().unwrap();
            std::fs::write(d.path().join("01.toml"), rt(k, i)).unwrap();
            assert_skipped_invalid(d.path(), "01", want);
        }
        // `driver` with non-`none` isolation is accepted.
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join("01.toml"), rt("driver", "userns-container")).unwrap();
        let reg = load_signed(d.path(), &[]).unwrap();
        assert_eq!(reg.extensions().len(), 1);
        assert_eq!(
            reg.extensions()[0].runtime.as_ref().unwrap().kind,
            ctcommon::isolation::RuntimeKind::Driver
        );
    }

    #[test]
    fn gpu_section_valid_loads_and_stays_out_of_ext_env() {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(
            d.path().join("01.toml"),
            "name = \"g\"\n[gpu]\ncdi_devices = [\"nvidia.com/gpu=0\"]\n[gpu.env]\nCUDA_CACHE_MAXSIZE = \"1\"\n",
        )
        .unwrap();
        let reg = load_signed(d.path(), &[]).unwrap();
        assert_eq!(names(&reg), vec!["g"], "{:?}", reg.rejected());
        let g = reg.gpu_decl().expect("gpu decl");
        assert_eq!(g.cdi_devices, vec!["nvidia.com/gpu=0"]);
        assert_eq!(g.env.get("CUDA_CACHE_MAXSIZE").map(String::as_str), Some("1"));
        assert!(reg.sandbox_env().is_empty());
    }

    #[test]
    fn gpu_section_bad_env_or_device_or_second_is_invalid() {
        let gm = |name: &str, devs: &str, env: &str| {
            format!("name = \"{name}\"\n[gpu]\ncdi_devices = [{devs}]\n[gpu.env]\n{env}")
        };
        for (devs, env, want) in [
            ("", "LD_PRELOAD = \"/x\"\n", "LD_PRELOAD"),
            ("\"/dev/nvidia0\"", "", "cdi"),
            ("\"nvidia.com/gpu\"", "", "cdi"),
            ("\"a b/gpu=0\"", "", "cdi"),
            ("\"nvidia.com/gpu=all\"", "", "cdi"),
            ("\"nvidia.com/gpu=-1\"", "", "cdi"),
            ("\"nvidia.com/../gpu=0\"", "", "cdi"),
            ("\"-x.com/gpu=0\"", "", "cdi"),
            ("", "CUDA_CACHE_MAXSIZE = \"abc\"\n", "CUDA_CACHE_MAXSIZE"),
            ("", "CUDA_CACHE_MAXSIZE = \"\"\n", "CUDA_CACHE_MAXSIZE"),
            ("", "CUDA_MODULE_LOADING = \"X\"\n", "CUDA_MODULE_LOADING"),
            ("", "CUDA_CACHE_DISABLE = \"a\\nb\"\n", "CUDA_CACHE_DISABLE"),
            ("", "CUDA_CACHE_DISABLE = \"a\\u0000b\"\n", "CUDA_CACHE_DISABLE"),
            ("", "CUDA_DEVICE_MAX_CONNECTIONS = \"é\"\n", "CUDA_DEVICE_MAX_CONNECTIONS"),
        ] {
            let d = tempfile::tempdir().unwrap();
            std::fs::write(d.path().join("01.toml"), gm("g", devs, env)).unwrap();
            assert_skipped_invalid(d.path(), "01", want);
            let reg = load_signed(d.path(), &[]).unwrap();
            assert!(reg.gpu_decl().is_none());
        }
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join("01.toml"), gm("g1", "\"nvidia.com/gpu=0\"", "")).unwrap();
        std::fs::write(d.path().join("02.toml"), gm("g2", "\"nvidia.com/gpu=1\"", "")).unwrap();
        assert_skipped_invalid(d.path(), "02", "gpu");
        let reg = load_signed(d.path(), &[]).unwrap();
        assert_eq!(names(&reg), vec!["g1"]);
    }

    #[test]
    fn gpu_env_value_length_and_good_values() {
        let gm = |env: String| format!("name = \"g\"\n[gpu]\ncdi_devices = []\n[gpu.env]\n{env}");
        let d = tempfile::tempdir().unwrap();
        let long = "a".repeat(257);
        std::fs::write(d.path().join("01.toml"), gm(format!("CUDA_DEVICE_MAX_CONNECTIONS = \"{long}\"\n"))).unwrap();
        assert_skipped_invalid(d.path(), "01", "CUDA_DEVICE_MAX_CONNECTIONS");
        let d = tempfile::tempdir().unwrap();
        std::fs::write(
            d.path().join("01.toml"),
            gm("CUDA_MODULE_LOADING = \"LAZY\"\nCUDA_CACHE_MAXSIZE = \"4294967296\"\nCUDA_CACHE_DISABLE = \"0\"\nCUDA_DEVICE_MAX_CONNECTIONS = \"8\"\n".into()),
        )
        .unwrap();
        let reg = load_signed(d.path(), &[]).unwrap();
        assert!(reg.gpu_decl().is_some(), "{:?}", reg.rejected());
    }

    #[test]
    fn gpu_section_in_unsigned_manifest_is_unsigned_manifest() {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(
            d.path().join("01.toml"),
            "name = \"g\"\n[gpu]\ncdi_devices = [\"nvidia.com/gpu=0\"]\n",
        )
        .unwrap();
        let reg = ExtensionRegistry::load_dir(d.path(), &[]).unwrap();
        assert!(reg.extensions().is_empty());
        assert!(reg.rejected().iter().any(|(_, c)| *c == E_UNSIGNED_MANIFEST));
        assert!(reg.gpu_decl().is_none());
    }

    #[test]
    fn manifest_api_other_than_1_rejected() {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join("01.toml"), "name = \"e1\"\napi = 2\n").unwrap();
        assert_skipped_invalid(d.path(), "01", "unsupported api");
    }

    #[test]
    fn broken_extension_does_not_hold_name_or_dest_slot() {
        let d = tempfile::tempdir().unwrap();
        std::fs::create_dir(d.path().join("share")).unwrap();
        let mf = |f: &str, body: &str| std::fs::write(d.path().join(f), body).unwrap();
        mf("01-a.toml", "name = \"a\"\nfeatures = [\"nope\"]\n[[ro_mounts]]\nsource = \"share\"\ndestination = \"/opt/x\"\n");
        mf(
            "02-a.toml",
            "name = \"a\"\n[[ro_mounts]]\nsource = \"share\"\ndestination = \"/opt/x\"\n",
        );
        let reg = load_signed(d.path(), &[]).unwrap();
        assert_eq!(names(&reg), vec!["a"], "{:?}", reg.rejected());
        assert_eq!(reg.rejected(), &[("01-a".to_string(), E_MANIFEST_INVALID)]);
        assert!(reg
            .invalid_reason("01-a")
            .unwrap()
            .contains("must start with"));
    }

    #[test]
    fn cli_extension_resolver_priority_and_validation() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        let sibling_dir = d.path().join("bin");
        let ext_dir = d.path().join("extensions");
        let path_dir = d.path().join("path_bin");
        std::fs::create_dir_all(&sibling_dir).unwrap();
        std::fs::create_dir_all(&ext_dir).unwrap();
        std::fs::create_dir_all(&path_dir).unwrap();
        let fake_exe = sibling_dir.join("ctnode");
        std::fs::write(&fake_exe, b"").unwrap();

        let make_exec = |p: &Path| {
            std::fs::write(p, b"#!/bin/sh\nexit 0\n").unwrap();
            let mut perm = std::fs::metadata(p).unwrap().permissions();
            perm.set_mode(0o755);
            std::fs::set_permissions(p, perm).unwrap();
        };

        // Invalid extension names are rejected.
        for bad in ["", "a/b", "..", "-x", "../evil"] {
            assert!(
                resolve_cli_extension(
                    bad,
                    Some(&fake_exe),
                    Some(&ext_dir),
                    Some(path_dir.as_os_str()),
                )
                .is_none(),
                "expected None for {bad:?}"
            );
        }

        // Empty PATH segment (`::`) is skipped and still resolves valid entries.
        let path_with_empty = std::ffi::OsString::from(format!("::{}", path_dir.display()));
        assert!(resolve_cli_extension(
            "app",
            Some(&fake_exe),
            Some(&ext_dir),
            Some(path_with_empty.as_os_str()),
        )
        .is_none());

        // Missing extension returns None.
        assert!(resolve_cli_extension(
            "app",
            Some(&fake_exe),
            Some(&ext_dir),
            Some(path_dir.as_os_str()),
        )
        .is_none());

        // Non-executable file is ignored.
        let p_path = path_dir.join("ctnode-app");
        std::fs::write(&p_path, b"not exec").unwrap();
        assert!(resolve_cli_extension(
            "app",
            Some(&fake_exe),
            Some(&ext_dir),
            Some(path_dir.as_os_str()),
        )
        .is_none());

        // 3rd priority: $PATH.
        make_exec(&p_path);
        assert_eq!(
            resolve_cli_extension(
                "app",
                Some(&fake_exe),
                Some(&ext_dir),
                Some(path_dir.as_os_str()),
            ),
            Some(p_path)
        );

        // 2nd priority: ~/.local/share/ctnode/extensions beats $PATH.
        let p_ext = ext_dir.join("ctnode-app");
        make_exec(&p_ext);
        assert_eq!(
            resolve_cli_extension(
                "app",
                Some(&fake_exe),
                Some(&ext_dir),
                Some(path_dir.as_os_str()),
            ),
            Some(p_ext)
        );

        // 1st priority: sibling of ctnode beats extensions dir and $PATH.
        let p_sib = sibling_dir.join("ctnode-app");
        make_exec(&p_sib);
        assert_eq!(
            resolve_cli_extension(
                "app",
                Some(&fake_exe),
                Some(&ext_dir),
                Some(path_dir.as_os_str()),
            ),
            Some(p_sib)
        );
    }
}

fn is_executable_file(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    match std::fs::metadata(path) {
        Ok(m) => m.is_file() && (m.permissions().mode() & 0o111 != 0),
        Err(_) => false,
    }
}

/// Default user directory for CLI extensions: `~/.local/share/ctnode/extensions`.
pub fn default_cli_extensions_dir() -> Option<PathBuf> {
    if let Some(xdg) = std::env::var_os("XDG_DATA_HOME").filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(xdg).join("ctnode").join("extensions"));
    }
    std::env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .map(|h| PathBuf::from(h).join(".local/share/ctnode/extensions"))
}

/// Resolve CLI extension binary `ctnode-<name>` in priority order:
/// 1. Sibling of `current_exe`
/// 2. `extensions_dir` (`~/.local/share/ctnode/extensions`)
/// 3. `$PATH`
pub fn resolve_cli_extension(
    name: &str,
    current_exe: Option<&Path>,
    extensions_dir: Option<&Path>,
    path_env: Option<&OsStr>,
) -> Option<PathBuf> {
    if validate_extension_name(name).is_err() {
        return None;
    }
    let bin_name = format!("ctnode-{name}");
    if let Some(sibling) = current_exe
        .and_then(|p| p.parent())
        .map(|d| d.join(&bin_name))
    {
        if is_executable_file(&sibling) {
            return Some(sibling);
        }
    }
    if let Some(candidate) = extensions_dir.map(|d| d.join(&bin_name)) {
        if is_executable_file(&candidate) {
            return Some(candidate);
        }
    }
    if let Some(paths) = path_env {
        for dir in std::env::split_paths(paths) {
            if dir.as_os_str().is_empty() {
                continue;
            }
            let candidate = dir.join(&bin_name);
            if is_executable_file(&candidate) {
                return Some(candidate);
            }
        }
    }
    None
}

/// Execute an external CLI extension `ctnode <ext> [args...]`, inheriting stdio,
/// setting `CTNODE_BIN`, and returning the extension's exit code.
pub fn run_cli_extension(args: &[String]) -> i32 {
    let Some((ext, rest)) = args.split_first() else {
        eprintln!("error: missing subcommand");
        return 2;
    };
    if let Err(e) = validate_extension_name(ext) {
        eprintln!("error: invalid subcommand '{ext}': {e}");
        return 2;
    }
    let current_exe = std::env::current_exe().ok();
    let ext_dir = default_cli_extensions_dir();
    let path_env = std::env::var_os("PATH");
    let Some(bin) = resolve_cli_extension(
        ext,
        current_exe.as_deref(),
        ext_dir.as_deref(),
        path_env.as_deref(),
    ) else {
        let hint_dir = ext_dir
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "~/.local/share/ctnode/extensions".to_string());
        eprintln!(
            "error: unknown subcommand '{ext}' (extension binary 'ctnode-{ext}' not found)\nhint: install 'ctnode-{ext}' next to ctnode, in {hint_dir}, or in $PATH"
        );
        return 127;
    };
    let mut cmd = Command::new(&bin);
    cmd.args(rest)
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());
    if let Some(exe) = &current_exe {
        cmd.env("CTNODE_BIN", exe);
    }
    match cmd.status() {
        Ok(status) => status.code().unwrap_or(1),
        Err(e) => {
            eprintln!("error: failed to run {}: {e}", bin.display());
            127
        }
    }
}
