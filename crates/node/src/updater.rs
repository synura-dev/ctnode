//! Remote self-update for `ctnode`, verified fail-closed via `minisign`.
use anyhow::{anyhow, bail, Context, Result};
use http_body_util::{BodyExt, Empty, Limited};
use hyper::body::Bytes;
use hyper::Request;
use hyper_util::rt::TokioIo;
use minisign_verify::{PublicKey, Signature};
use sha2::{Digest, Sha256};
use std::ffi::OsString;
use std::io::Write;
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

/// Verify `new_bytes` against `sig_str` and `pubkey` (minisign), then atomically replace `target_path`.
/// Fail-closed: empty/oversized payload, invalid key/signature, or verification mismatch returns Err without touching disk.
pub fn apply_verified_update(
    new_bytes: &[u8],
    sig_str: &str,
    pubkey: &str,
    target_path: &Path,
    dry_run: bool,
) -> Result<UpdateOutcome> {
    check_update_size(new_bytes.len())?;

    let pk = PublicKey::from_base64(pubkey.trim()).context("invalid minisign public key")?;
    let sig = Signature::decode(sig_str).context("invalid minisign signature")?;
    pk.verify(new_bytes, &sig, false)
        .context("minisign signature verification failed")?;

    let sha256 = sha256_hex(new_bytes);
    if dry_run {
        return Ok(UpdateOutcome::VerifiedDryRun { sha256 });
    }

    let parent = target_path.parent().ok_or_else(|| {
        anyhow!(
            "target path {} has no parent directory",
            target_path.display()
        )
    })?;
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

    let backup = if target_path.exists() {
        let bak = backup_path_for(target_path);
        let bak_tmp = {
            let mut os: OsString = bak.as_os_str().to_os_string();
            os.push(format!(".tmp.{}.{rand_id:016x}", std::process::id()));
            PathBuf::from(os)
        };
        let bak_res: Result<()> = (|| {
            let mut src = std::fs::File::open(target_path)
                .with_context(|| format!("open {} for backup", target_path.display()))?;
            let mut dst = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o755)
                .open(&bak_tmp)
                .with_context(|| format!("create backup temp {}", bak_tmp.display()))?;
            std::io::copy(&mut src, &mut dst).context("copy target to backup temp")?;
            dst.sync_all().context("sync backup temp")?;
            std::fs::rename(&bak_tmp, &bak).with_context(|| {
                format!("atomic rename {} -> {}", bak_tmp.display(), bak.display())
            })?;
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

/// Download `sig_url` and `binary_url`, verify via `minisign`, and apply the update.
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

    #[test]
    fn valid_signature_replaces_atomically_with_0755_and_backup() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("ctnode");
        std::fs::write(&target, b"old-binary").unwrap();

        let outcome =
            apply_verified_update(TEST_PAYLOAD, TEST_SIG, TEST_PK, &target, false).unwrap();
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
        assert_eq!(std::fs::read(&expected_bak).unwrap(), b"old-binary");
        assert!(!has_tmp_files(dir.path()));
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

        let outcome =
            apply_verified_update(TEST_PAYLOAD, TEST_SIG, TEST_PK, &target, true).unwrap();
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
