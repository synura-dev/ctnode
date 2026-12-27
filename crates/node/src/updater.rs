//! Remote self-update for `ctnode`, verified fail-closed via `minisign`.
use anyhow::{anyhow, bail, Context, Result};
use http_body_util::{BodyExt, Empty, Limited};
use hyper::body::Bytes;
use hyper::Request;
use hyper_util::rt::TokioIo;
use minisign_verify::{PublicKey, Signature};
use sha2::{Digest, Sha256};
use std::cmp::Ordering;
use std::ffi::OsString;
use std::fmt;
use std::io::{ErrorKind, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use url::Url;

pub const MAX_UPDATE_BYTES: usize = 128 * 1024 * 1024;
const MAX_SIG_BYTES: usize = 64 * 1024;
const FETCH_TIMEOUT: Duration = Duration::from_secs(60);

#[derive(Debug, Clone)]
pub struct UpdateSpec {
    pub binary_url: String,
    pub sig_url: String,
    pub pubkey: String,
    pub target_path: PathBuf,
    pub dry_run: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdateOutcome {
    VerifiedDryRun {
        sha256: String,
    },
    Updated {
        target: PathBuf,
        backup: Option<PathBuf>,
        sha256: String,
    },
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(digest.len() * 2);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn backup_path_for(target: &Path) -> PathBuf {
    let mut os: OsString = target.as_os_str().to_os_string();
    os.push(".bak");
    PathBuf::from(os)
}

fn check_update_size(len: usize) -> Result<()> {
    if len == 0 {
        bail!("update binary is empty");
    }
    if len > MAX_UPDATE_BYTES {
        bail!("update binary size {len} exceeds max {MAX_UPDATE_BYTES} bytes");
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum PreId {
    Num(u64),
    Str(String),
}

impl Ord for PreId {
    fn cmp(&self, other: &Self) -> Ordering {
        match (self, other) {
            (PreId::Num(a), PreId::Num(b)) => a.cmp(b),
            (PreId::Num(_), PreId::Str(_)) => Ordering::Less,
            (PreId::Str(_), PreId::Num(_)) => Ordering::Greater,
            (PreId::Str(a), PreId::Str(b)) => a.cmp(b),
        }
    }
}

impl PartialOrd for PreId {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SemVer {
    major: u64,
    minor: u64,
    patch: u64,
    pre: Vec<PreId>,
}

impl SemVer {
    fn parse_num(s: &str) -> Option<u64> {
        if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        if s.len() > 1 && s.starts_with('0') {
            return None;
        }
        s.parse::<u64>().ok()
    }

    fn parse(raw: &str) -> Option<Self> {
        let s = raw.strip_prefix('v').unwrap_or(raw);
        let (without_build, build) = match s.split_once('+') {
            Some((a, b)) => (a, Some(b)),
            None => (s, None),
        };
        if let Some(b) = build {
            if b.is_empty()
                || b.split('.').any(|id| {
                    id.is_empty()
                        || !id
                            .bytes()
                            .all(|c| c.is_ascii_alphanumeric() || c == b'-')
                })
            {
                return None;
            }
        }
        let (core, pre_str) = match without_build.split_once('-') {
            Some((a, b)) => (a, Some(b)),
            None => (without_build, None),
        };
        let mut parts = core.split('.');
        let major = Self::parse_num(parts.next()?)?;
        let minor = Self::parse_num(parts.next()?)?;
        let patch = Self::parse_num(parts.next()?)?;
        if parts.next().is_some() {
            return None;
        }
        let mut pre = Vec::new();
        if let Some(ps) = pre_str {
            if ps.is_empty() {
                return None;
            }
            for id in ps.split('.') {
                if id.is_empty()
                    || !id
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || c == b'-')
                {
                    return None;
                }
                if id.bytes().all(|c| c.is_ascii_digit()) {
                    pre.push(PreId::Num(Self::parse_num(id)?));
                } else {
                    pre.push(PreId::Str(id.to_string()));
                }
            }
        }
        Some(Self {
            major,
            minor,
            patch,
            pre,
        })
    }
}

impl Ord for SemVer {
    fn cmp(&self, other: &Self) -> Ordering {
        (self.major, self.minor, self.patch)
            .cmp(&(other.major, other.minor, other.patch))
            .then_with(|| match (self.pre.is_empty(), other.pre.is_empty()) {
                (true, true) => Ordering::Equal,
                (true, false) => Ordering::Greater,
                (false, true) => Ordering::Less,
                (false, false) => self.pre.cmp(&other.pre),
            })
    }
}

impl PartialOrd for SemVer {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl fmt::Display for SemVer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)?;
        if !self.pre.is_empty() {
            f.write_str("-")?;
            for (i, id) in self.pre.iter().enumerate() {
                if i > 0 {
                    f.write_str(".")?;
                }
                match id {
                    PreId::Num(n) => write!(f, "{n}")?,
                    PreId::Str(s) => f.write_str(s)?,
                }
            }
        }
        Ok(())
    }
}

/// Extract release semver from the minisign-authenticated `trusted comment`.
/// Accepts only explicit `version=`/`version:`/`ver=`/`ver:` or `ctnode-<semver>` tokens;
/// fails closed (`None`) if missing, malformed, or conflicting.
fn extract_signed_version(trusted_comment: &str) -> Option<SemVer> {
    let mut explicit = None;
    let mut prefixed = None;
    for tok in trusted_comment.split_whitespace() {
        let lower = tok.to_ascii_lowercase();
        if let Some(prefix) = ["version=", "version:", "ver=", "ver:"]
            .iter()
            .find(|p| lower.starts_with(**p))
        {
            let v = SemVer::parse(&tok[prefix.len()..])?;
            if explicit.is_some() {
                return None;
            }
            explicit = Some(v);
            continue;
        }
        if lower.starts_with("ctnode-") {
            if let Some(v) = SemVer::parse(&tok["ctnode-".len()..]) {
                if prefixed.is_some() {
                    return None;
                }
                prefixed = Some(v);
            }
        }
    }
    match (explicit, prefixed) {
        (Some(e), Some(p)) if e != p => None,
        (Some(e), _) => Some(e),
        (None, p) => p,
    }
}

fn check_version_upgrade(
    current_version: &str,
    candidate: Option<&SemVer>,
    force: bool,
) -> Result<()> {
    if force {
        return Ok(());
    }
    let current = SemVer::parse(current_version)
        .ok_or_else(|| anyhow!("invalid current version: {current_version}"))?;
    let next = candidate.ok_or_else(|| {
        anyhow!(
            "signed metadata missing release version; refusing update without explicit force"
        )
    })?;
    if next <= &current {
        bail!(
            "refusing downgrade or same-version update: candidate {next} <= current {current} (explicit force required)"
        );
    }
    Ok(())
}

fn open_parent_dir(parent: &Path) -> Result<std::fs::File> {
    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(parent)
        .with_context(|| format!("open parent dir {}", parent.display()))
}

fn sync_dir_fd(dir: &std::fs::File, parent: &Path) -> Result<()> {
    dir.sync_all()
        .with_context(|| format!("sync parent dir {}", parent.display()))
}

/// Verify `new_bytes` against `sig_str` and `pubkey` (minisign), enforce anti-downgrade
/// against the running package version, then atomically replace `target_path`.
/// Fail-closed: empty/oversized payload, invalid key/signature, verification mismatch,
/// downgrade/replay, or symlink target returns Err without touching disk.
pub fn apply_verified_update(
    new_bytes: &[u8],
    sig_str: &str,
    pubkey: &str,
    target_path: &Path,
    dry_run: bool,
) -> Result<UpdateOutcome> {
    apply_verified_update_with_version(
        new_bytes,
        sig_str,
        pubkey,
        target_path,
        dry_run,
        env!("CARGO_PKG_VERSION"),
        false,
    )
}

/// Same as [`apply_verified_update`], with explicit `current_version` and `force` override
/// for allowing downgrades, same-version reinstalls, or signatures without version metadata.
pub fn apply_verified_update_with_version(
    new_bytes: &[u8],
    sig_str: &str,
    pubkey: &str,
    target_path: &Path,
    dry_run: bool,
    current_version: &str,
    force: bool,
) -> Result<UpdateOutcome> {
    check_update_size(new_bytes.len())?;

    let pk = PublicKey::from_base64(pubkey.trim()).context("invalid minisign public key")?;
    let sig = Signature::decode(sig_str).context("invalid minisign signature")?;
    pk.verify(new_bytes, &sig, false)
        .context("minisign signature verification failed")?;

    let candidate_ver = extract_signed_version(sig.trusted_comment());
    check_version_upgrade(current_version, candidate_ver.as_ref(), force)?;

    let sha256 = sha256_hex(new_bytes);
    if dry_run {
        return Ok(UpdateOutcome::VerifiedDryRun { sha256 });
    }

    let raw_parent = target_path.parent().ok_or_else(|| {
        anyhow!(
            "target path {} has no parent directory",
            target_path.display()
        )
    })?;
    let parent = if raw_parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        raw_parent
    };
    let parent_dir = open_parent_dir(parent)?;

    let has_existing = match std::fs::symlink_metadata(target_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                bail!("refusing to update symlink target {}", target_path.display());
            }
            if !meta.file_type().is_file() {
                bail!(
                    "refusing to update non-regular target {}",
                    target_path.display()
                );
            }
            true
        }
        Err(e) if e.kind() == ErrorKind::NotFound => false,
        Err(e) => {
            return Err(e)
                .with_context(|| format!("stat target {}", target_path.display()));
        }
    };

    let rand_id: u64 = rand::random();
    let tmp_path = parent.join(format!(
        ".ctnode-update.{}.{rand_id:016x}.tmp",
        std::process::id()
    ));

    let write_res: Result<()> = (|| {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o755)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&tmp_path)
            .with_context(|| format!("create temp file {}", tmp_path.display()))?;
        f.write_all(new_bytes).context("write update temp file")?;
        f.set_permissions(std::fs::Permissions::from_mode(0o755))
            .context("chmod 0755 update temp file")?;
        f.sync_all().context("sync update temp file")?;
        Ok(())
    })();
    if let Err(e) = write_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(e);
    }

    let backup = if has_existing {
        let bak = backup_path_for(target_path);
        let bak_tmp = {
            let mut os: OsString = bak.as_os_str().to_os_string();
            os.push(format!(".tmp.{}.{rand_id:016x}", std::process::id()));
            PathBuf::from(os)
        };
        let bak_res: Result<()> = (|| {
            let mut src = std::fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                .open(target_path)
                .with_context(|| format!("open {} for backup", target_path.display()))?;
            if !src
                .metadata()
                .with_context(|| format!("fstat {} for backup", target_path.display()))?
                .is_file()
            {
                bail!(
                    "refusing to back up non-regular target {}",
                    target_path.display()
                );
            }
            let mut dst = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o755)
                .custom_flags(libc::O_NOFOLLOW)
                .open(&bak_tmp)
                .with_context(|| format!("create backup temp {}", bak_tmp.display()))?;
            std::io::copy(&mut src, &mut dst).context("copy target to backup temp")?;
            dst.set_permissions(std::fs::Permissions::from_mode(0o755))
                .context("chmod 0755 backup temp file")?;
            dst.sync_all().context("sync backup temp")?;
            drop(dst);
            std::fs::rename(&bak_tmp, &bak).with_context(|| {
                format!("atomic rename {} -> {}", bak_tmp.display(), bak.display())
            })?;
            sync_dir_fd(&parent_dir, parent)?;
            Ok(())
        })();
        if let Err(e) = bak_res {
            let _ = std::fs::remove_file(&bak_tmp);
            let _ = std::fs::remove_file(&tmp_path);
            return Err(e);
        }
        Some(bak)
    } else {
        None
    };

    if let Err(e) = std::fs::rename(&tmp_path, target_path).with_context(|| {
        format!(
            "atomic rename {} -> {}",
            tmp_path.display(),
            target_path.display()
        )
    }) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(e);
    }
    sync_dir_fd(&parent_dir, parent)?;

    Ok(UpdateOutcome::Updated {
        target: target_path.to_path_buf(),
        backup,
        sha256,
    })
}

fn is_loopback(u: &Url) -> bool {
    match u.host() {
        Some(url::Host::Ipv4(a)) => a.is_loopback(),
        Some(url::Host::Ipv6(a)) => a.is_loopback(),
        Some(url::Host::Domain(d)) => d == "localhost",
        None => false,
    }
}

/// https only, except for loopback hosts (tests / tunnel).
fn check_scheme(url: &Url) -> Result<()> {
    match url.scheme() {
        "https" => Ok(()),
        "http" if is_loopback(url) => Ok(()),
        s => Err(anyhow!(
            "refusing to fetch over {s}: https required (http only for loopback)"
        )),
    }
}

/// TLS server name: DNS name or IP literal (bracketed IPv6 hosts included).
fn server_name(u: &Url) -> Result<rustls::pki_types::ServerName<'static>> {
    use rustls::pki_types::ServerName;
    Ok(match u.host().ok_or_else(|| anyhow!("no host"))? {
        url::Host::Domain(d) => ServerName::try_from(d.to_string())?,
        url::Host::Ipv4(a) => ServerName::IpAddress(std::net::IpAddr::V4(a).into()),
        url::Host::Ipv6(a) => ServerName::IpAddress(std::net::IpAddr::V6(a).into()),
    })
}

async fn fetch_url(url_str: &str, max_bytes: usize) -> Result<Vec<u8>> {
    let url = Url::parse(url_str).with_context(|| format!("invalid URL: {url_str}"))?;
    check_scheme(&url)?;

    let host = url
        .host_str()
        .ok_or_else(|| anyhow!("URL missing host"))?
        .to_string();
    let port = url
        .port_or_known_default()
        .ok_or_else(|| anyhow!("URL missing port"))?;
    let host_header = if url.port().is_some() {
        format!("{host}:{port}")
    } else {
        host.clone()
    };
    let mut uri_path = url.path().to_string();
    if uri_path.is_empty() {
        uri_path.push('/');
    }
    if let Some(q) = url.query() {
        uri_path.push('?');
        uri_path.push_str(q);
    }

    let req = Request::builder()
        .method("GET")
        .uri(&uri_path)
        .header("Host", &host_header)
        .header("Connection", "close")
        .body(Empty::<Bytes>::new())
        .context("build HTTP request")?;

    let io_fut = async move {
        let tcp = tokio::net::TcpStream::connect((host.trim_matches(['[', ']']), port))
            .await
            .with_context(|| format!("connect {host}:{port}"))?;

        let resp = if url.scheme() == "https" {
            let mut roots = rustls::RootCertStore::empty();
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::ring::default_provider(),
            ))
            .with_safe_default_protocol_versions()?
            .with_root_certificates(roots)
            .with_no_client_auth();
            let tls = tokio_rustls::TlsConnector::from(Arc::new(cfg))
                .connect(server_name(&url)?, tcp)
                .await
                .context("TLS handshake")?;
            let (mut tx, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
                .await
                .context("HTTP/1 handshake")?;
            tokio::spawn(async move {
                let _ = conn.await;
            });
            tx.send_request(req).await.context("send HTTPS request")?
        } else {
            let (mut tx, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
                .await
                .context("HTTP/1 handshake")?;
            tokio::spawn(async move {
                let _ = conn.await;
            });
            tx.send_request(req).await.context("send HTTP request")?
        };

        if !resp.status().is_success() {
            bail!("HTTP GET {url_str} failed with status {}", resp.status());
        }

        let collected = Limited::new(resp.into_body(), max_bytes)
            .collect()
            .await
            .map_err(|e| {
                anyhow!("read response body from {url_str} (limit {max_bytes} bytes): {e}")
            })?;
        Ok::<Vec<u8>, anyhow::Error>(collected.to_bytes().to_vec())
    };

    tokio::time::timeout(FETCH_TIMEOUT, io_fut)
        .await
        .with_context(|| {
            format!(
                "fetch {url_str} timed out after {}s",
                FETCH_TIMEOUT.as_secs()
            )
        })?
}

/// Download `sig_url` and `binary_url`, verify via `minisign` and semver anti-downgrade, and apply the update.
pub async fn fetch_and_update(spec: &UpdateSpec) -> Result<UpdateOutcome> {
    let sig_bytes = fetch_url(&spec.sig_url, MAX_SIG_BYTES).await?;
    let sig_str = String::from_utf8(sig_bytes).context("signature file is not valid UTF-8")?;
    let new_bytes = fetch_url(&spec.binary_url, MAX_UPDATE_BYTES).await?;
    apply_verified_update(
        &new_bytes,
        &sig_str,
        &spec.pubkey,
        &spec.target_path,
        spec.dry_run,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_PK: &str = "RWQBAgMEBQYHCHm1Vi6P5lT5QHixEuipi6eQH4U65pW+1+DjkQutBJZk";
    const TEST_PAYLOAD: &[u8] = b"hello ctmgr extension\n"; // signed fixture: renaming would break the minisign signature
    const TEST_SIG: &str = "\
untrusted comment: ctmgr test sig
RUQBAgMEBQYHCB93WU2c46thr8w4fNq66iAs47sOqyWrWoB8vJ7Cs33sRGTS0PuW4AJjzZIsaN5RWrp+pvW2uWlZKU38WdOyLgA=
trusted comment: test-unit
QiUZB4w+XhGWH2MEwZf6CCkdFAJJt3jBeaYfmfQ87On4bTkDcj6ucyVHoOqp4yj+YNBBiNT6d6mBo0sgMQcJBg==
";

    #[test]
    fn server_name_handles_ipv6_and_dns() {
        assert!(matches!(
            server_name(&"https://[::1]:8443/x".parse().unwrap()).unwrap(),
            rustls::pki_types::ServerName::IpAddress(_)
        ));
        assert!(matches!(
            server_name(&"https://h.example/x".parse().unwrap()).unwrap(),
            rustls::pki_types::ServerName::DnsName(_)
        ));
    }

    #[test]
    fn scheme_is_https_except_loopback() {
        let ok = |u: &str| check_scheme(&u.parse().unwrap()).is_ok();
        assert!(ok("https://example.com/x") && ok("http://127.0.0.1:1/x") && ok("http://localhost/x"));
        assert!(!ok("http://example.com/x") && !ok("ftp://localhost/x"));
    }

    fn has_tmp_files(dir: &Path) -> bool {
        std::fs::read_dir(dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .any(|e| e.file_name().to_string_lossy().contains(".tmp"))
    }

    fn blake2b_512(msg: &[u8]) -> [u8; 64] {
        // RFC 7693 unkeyed BLAKE2b-512, used by minisign prehashed ("ED") signatures.
        const IV: [u64; 8] = [
            0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1,
            0x510e527fade682d1, 0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179,
        ];
        const SIGMA: [[usize; 16]; 12] = [
            [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
            [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
            [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
            [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
            [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
            [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
            [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
            [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
            [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
            [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
            [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
            [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
        ];
        fn g(v: &mut [u64; 16], a: usize, b: usize, c: usize, d: usize, x: u64, y: u64) {
            v[a] = v[a].wrapping_add(v[b]).wrapping_add(x);
            v[d] = (v[d] ^ v[a]).rotate_right(32);
            v[c] = v[c].wrapping_add(v[d]);
            v[b] = (v[b] ^ v[c]).rotate_right(24);
            v[a] = v[a].wrapping_add(v[b]).wrapping_add(y);
            v[d] = (v[d] ^ v[a]).rotate_right(16);
            v[c] = v[c].wrapping_add(v[d]);
            v[b] = (v[b] ^ v[c]).rotate_right(63);
        }
        fn compress(h: &mut [u64; 8], block: &[u8; 128], t: u128, last: bool) {
            let mut m = [0u64; 16];
            for (i, word) in m.iter_mut().enumerate() {
                *word = u64::from_le_bytes(block[i * 8..i * 8 + 8].try_into().unwrap());
            }
            let mut v = [0u64; 16];
            v[..8].copy_from_slice(h);
            v[8..].copy_from_slice(&IV);
            v[12] ^= t as u64;
            v[13] ^= (t >> 64) as u64;
            if last {
                v[14] = !v[14];
            }
            for s in SIGMA {
                g(&mut v, 0, 4, 8, 12, m[s[0]], m[s[1]]);
                g(&mut v, 1, 5, 9, 13, m[s[2]], m[s[3]]);
                g(&mut v, 2, 6, 10, 14, m[s[4]], m[s[5]]);
                g(&mut v, 3, 7, 11, 15, m[s[6]], m[s[7]]);
                g(&mut v, 0, 5, 10, 15, m[s[8]], m[s[9]]);
                g(&mut v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
                g(&mut v, 2, 7, 8, 13, m[s[12]], m[s[13]]);
                g(&mut v, 3, 4, 9, 14, m[s[14]], m[s[15]]);
            }
            for i in 0..8 {
                h[i] ^= v[i] ^ v[i + 8];
            }
        }
        let mut h = IV;
        h[0] ^= 0x0101_0040;
        let mut t = 0u128;
        let mut rem = msg;
        while rem.len() > 128 {
            let block: &[u8; 128] = rem[..128].try_into().unwrap();
            t += 128;
            compress(&mut h, block, t, false);
            rem = &rem[128..];
        }
        let mut last = [0u8; 128];
        last[..rem.len()].copy_from_slice(rem);
        t += rem.len() as u128;
        compress(&mut h, &last, t, true);
        let mut out = [0u8; 64];
        for (i, word) in h.iter().enumerate() {
            out[i * 8..i * 8 + 8].copy_from_slice(&word.to_le_bytes());
        }
        out
    }

    fn sign_with_comment(seed: u8, msg: &[u8], trusted_comment: &str) -> (String, String) {
        use base64::Engine;
        use ring::signature::{Ed25519KeyPair, KeyPair};
        let b64 = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b);
        let kp = Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).unwrap();
        let mut pk = b"Ed".to_vec();
        pk.extend_from_slice(&[seed; 8]);
        pk.extend_from_slice(kp.public_key().as_ref());

        // Use prehashed minisign ("ED") to match verify(..., allow_legacy = false).
        let sig = kp.sign(&blake2b_512(msg));
        let mut line = b"ED".to_vec();
        line.extend_from_slice(&[seed; 8]);
        line.extend_from_slice(sig.as_ref());
        let mut g = sig.as_ref().to_vec();
        g.extend_from_slice(trusted_comment.as_bytes());
        let global = kp.sign(&g);
        (
            b64(&pk),
            format!(
                "untrusted comment: test\n{}\ntrusted comment: {trusted_comment}\n{}\n",
                b64(&line),
                b64(global.as_ref())
            ),
        )
    }

    #[test]
    fn semver_parse_and_ordering() {
        let p = |s: &str| SemVer::parse(s).unwrap();
        assert!(p("0.1.3") < p("0.1.4"));
        assert!(p("0.1.4") < p("0.2.0"));
        assert!(p("0.2.0-alpha.1") < p("0.2.0-alpha.2"));
        assert!(p("0.2.0-alpha.2") < p("0.2.0-beta"));
        assert!(p("0.2.0-beta") < p("0.2.0"));
        assert_eq!(p("v0.2.0+build.1"), p("0.2.0"));
        for bad in ["", "1.2", "01.2.3", "1.2.3-", "1.2.3+", "1.2.3.4", "abc"] {
            assert!(SemVer::parse(bad).is_none(), "expected None for {bad:?}");
        }
        assert_eq!(
            extract_signed_version("timestamp:1700000000 version=0.2.0"),
            Some(p("0.2.0"))
        );
        assert_eq!(
            extract_signed_version("ctnode-1.0.0-rc.1"),
            Some(p("1.0.0-rc.1"))
        );
        assert_eq!(
            extract_signed_version("ctnode-v1.0.0-rc.1"),
            Some(p("1.0.0-rc.1"))
        );
        assert_eq!(
            extract_signed_version("ctnode-linux-x86_64 version=0.2.0"),
            Some(p("0.2.0"))
        );
        for missing in [
            "test-unit",
            "ctnode v1.0.0-rc.1",
            "release notes 9.9.9",
            "version=invalid 9.9.9",
            "version=invalid ctnode-9.9.9",
            "version=0.2.0 version=0.3.0",
            "version=0.2.0 ctnode-0.3.0",
            "ctnode-0.2.0 ctnode-0.3.0",
            "ctnode-01.2.3",
        ] {
            assert_eq!(
                extract_signed_version(missing),
                None,
                "expected None for {missing:?}"
            );
        }
    }

    #[test]
    fn valid_signature_replaces_atomically_with_0755_and_backup() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("ctnode");
        std::fs::write(&target, b"old-binary").unwrap();

        let (pk, sig) = sign_with_comment(7, TEST_PAYLOAD, "version=0.2.0");
        let outcome =
            apply_verified_update_with_version(TEST_PAYLOAD, &sig, &pk, &target, false, "0.1.3", false)
                .unwrap();
        let expected_sha = sha256_hex(TEST_PAYLOAD);
        let expected_bak = dir.path().join("ctnode.bak");
        assert_eq!(
            outcome,
            UpdateOutcome::Updated {
                target: target.clone(),
                backup: Some(expected_bak.clone()),
                sha256: expected_sha,
            }
        );

        assert_eq!(std::fs::read(&target).unwrap(), TEST_PAYLOAD);
        let mode = std::fs::metadata(&target).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o755);
        assert_eq!(
            std::fs::metadata(&expected_bak).unwrap().permissions().mode() & 0o777,
            0o755
        );
        assert_eq!(std::fs::read(&expected_bak).unwrap(), b"old-binary");
        assert!(!has_tmp_files(dir.path()));
    }

    #[test]
    fn downgrade_same_version_and_missing_version_rejected_unless_forced() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("ctnode");
        std::fs::write(&target, b"old-binary").unwrap();

        // Older version rejected fail-closed.
        let (pk, sig_old) = sign_with_comment(7, TEST_PAYLOAD, "version=0.1.2");
        let err = apply_verified_update_with_version(
            TEST_PAYLOAD,
            &sig_old,
            &pk,
            &target,
            false,
            "0.1.3",
            false,
        )
        .unwrap_err();
        assert!(err.to_string().contains("downgrade"), "{err:#}");
        assert_eq!(std::fs::read(&target).unwrap(), b"old-binary");
        assert!(!dir.path().join("ctnode.bak").exists());
        assert!(!has_tmp_files(dir.path()));

        // Same version rejected fail-closed (replay protection).
        let (_, sig_same) = sign_with_comment(7, TEST_PAYLOAD, "version=0.1.3");
        let err = apply_verified_update_with_version(
            TEST_PAYLOAD,
            &sig_same,
            &pk,
            &target,
            false,
            "0.1.3",
            false,
        )
        .unwrap_err();
        assert!(err.to_string().contains("same-version"), "{err:#}");
        assert_eq!(std::fs::read(&target).unwrap(), b"old-binary");

        // Pre-release of same version rejected as downgrade.
        let (_, sig_pre) = sign_with_comment(7, TEST_PAYLOAD, "version=0.1.3-rc.1");
        assert!(apply_verified_update_with_version(
            TEST_PAYLOAD,
            &sig_pre,
            &pk,
            &target,
            false,
            "0.1.3",
            false,
        )
        .is_err());

        // Legacy unversioned signature rejected fail-closed via apply_verified_update.
        let err = apply_verified_update(TEST_PAYLOAD, TEST_SIG, TEST_PK, &target, false)
            .unwrap_err();
        assert!(err.to_string().contains("missing release version"), "{err:#}");
        assert_eq!(std::fs::read(&target).unwrap(), b"old-binary");

        // Explicit force allows downgrade.
        let outcome = apply_verified_update_with_version(
            TEST_PAYLOAD,
            &sig_old,
            &pk,
            &target,
            false,
            "0.1.3",
            true,
        )
        .unwrap();
        assert!(matches!(outcome, UpdateOutcome::Updated { .. }));
        assert_eq!(std::fs::read(&target).unwrap(), TEST_PAYLOAD);
    }

    #[test]
    fn symlink_target_rejected_fail_closed() {
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("real");
        let link = dir.path().join("ctnode");
        std::fs::write(&real, b"keep-me").unwrap();
        std::os::unix::fs::symlink(&real, &link).unwrap();

        let (pk, sig) = sign_with_comment(7, TEST_PAYLOAD, "version=0.2.0");
        let err =
            apply_verified_update_with_version(TEST_PAYLOAD, &sig, &pk, &link, false, "0.1.3", false)
                .unwrap_err();
        assert!(err.to_string().contains("symlink"), "{err:#}");
        assert_eq!(std::fs::read(&real).unwrap(), b"keep-me");
        assert!(!dir.path().join("ctnode.bak").exists());
        assert!(!has_tmp_files(dir.path()));
    }

    #[test]
    fn symlink_parent_dir_rejected_before_rename() {
        let dir = tempfile::tempdir().unwrap();
        let real_dir = dir.path().join("real");
        let link_dir = dir.path().join("link");
        std::fs::create_dir(&real_dir).unwrap();
        let real_target = real_dir.join("ctnode");
        std::fs::write(&real_target, b"old-binary").unwrap();
        std::os::unix::fs::symlink(&real_dir, &link_dir).unwrap();

        let (pk, sig) = sign_with_comment(7, TEST_PAYLOAD, "version=0.2.0");
        let err = apply_verified_update_with_version(
            TEST_PAYLOAD,
            &sig,
            &pk,
            &link_dir.join("ctnode"),
            false,
            "0.1.3",
            false,
        )
        .unwrap_err();
        assert!(err.to_string().contains("open parent dir"), "{err:#}");
        assert_eq!(std::fs::read(&real_target).unwrap(), b"old-binary");
        assert!(!real_dir.join("ctnode.bak").exists());
        assert!(!has_tmp_files(&real_dir));
    }

    #[test]
    fn tampered_byte_rejected_fail_closed_without_touching_target() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("ctnode");
        std::fs::write(&target, b"old-binary").unwrap();

        let mut tampered = TEST_PAYLOAD.to_vec();
        tampered[0] ^= 0x01;

        let err = apply_verified_update(&tampered, TEST_SIG, TEST_PK, &target, false).unwrap_err();
        assert!(err.to_string().contains("verification failed"), "{err:#}");
        assert_eq!(std::fs::read(&target).unwrap(), b"old-binary");
        assert!(!dir.path().join("ctnode.bak").exists());
        assert!(!has_tmp_files(dir.path()));
    }

    #[test]
    fn dry_run_verifies_without_modifying_target() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("ctnode");
        std::fs::write(&target, b"old-binary").unwrap();

        let (pk, sig) = sign_with_comment(7, TEST_PAYLOAD, "version=0.2.0");
        let outcome =
            apply_verified_update_with_version(TEST_PAYLOAD, &sig, &pk, &target, true, "0.1.3", false)
                .unwrap();
        assert_eq!(
            outcome,
            UpdateOutcome::VerifiedDryRun {
                sha256: sha256_hex(TEST_PAYLOAD),
            }
        );
        assert_eq!(std::fs::read(&target).unwrap(), b"old-binary");
        assert!(!dir.path().join("ctnode.bak").exists());
        assert!(!has_tmp_files(dir.path()));
    }

    #[test]
    fn empty_and_oversized_payloads_rejected_fail_closed() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("ctnode");
        std::fs::write(&target, b"old-binary").unwrap();

        let err = apply_verified_update(&[], TEST_SIG, TEST_PK, &target, false).unwrap_err();
        assert!(err.to_string().contains("empty"), "{err:#}");
        assert_eq!(std::fs::read(&target).unwrap(), b"old-binary");
        assert!(!has_tmp_files(dir.path()));

        let err = check_update_size(MAX_UPDATE_BYTES + 1).unwrap_err();
        assert!(err.to_string().contains("exceeds max"), "{err:#}");
    }

    #[tokio::test]
    async fn fetch_url_rejects_plain_http_non_loopback() {
        let err = fetch_url("http://example.com/ctnode", MAX_UPDATE_BYTES)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("https required"), "{err:#}");
    }
}
