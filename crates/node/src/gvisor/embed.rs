//! Verify + extract the gVisor tarball (zstd+tar) into `<state>/gvisor/<ver>/`.
use anyhow::{anyhow, bail, Result};
use sha2::{Digest, Sha512};
use std::io::Read;
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path, PathBuf};

pub struct Embedded {
    pub bytes: &'static [u8],
    pub version: &'static str,
    pub sha512: &'static str,
}

/// Tarball embedded at build time (feature `embed-gvisor`); `None` in default builds.
#[cfg(feature = "embed-gvisor")]
pub fn embedded() -> Option<Embedded> {
    // GVISOR_TARBALL points at the verified copy build.rs placed in OUT_DIR (no TOCTOU with the vendor file).
    static BYTES: &[u8] = include_bytes!(env!("GVISOR_TARBALL"));
    Some(Embedded {
        bytes: BYTES,
        version: env!("GVISOR_VERSION"),
        sha512: env!("GVISOR_SHA512"),
    })
}
#[cfg(not(feature = "embed-gvisor"))]
pub fn embedded() -> Option<Embedded> {
    None
}

fn hex512(b: &[u8]) -> String {
    Sha512::digest(b)
        .iter()
        .map(|x| format!("{x:02x}"))
        .collect()
}

const MANIFEST: &str = "MANIFEST";
const MAX_UNPACKED: u64 = 1 << 30;

/// Extract (if needed) and return `<state>/gvisor/<ver>`. Errors starting with `hash` = tarball pin mismatch.
pub fn ensure_extracted(state: &Path, tarball: &[u8], ver: &str, sha512: &str) -> Result<PathBuf> {
    if !hex512(tarball).eq_ignore_ascii_case(sha512.trim()) {
        bail!("hash: gvisor tarball does not match pin");
    }
    if ver.is_empty() || ver.contains('/') || ver.contains("..") {
        bail!("bad version {ver:?}");
    }
    let root = state.join("gvisor");
    std::fs::create_dir_all(&root)?;
    let dest = root.join(ver);
    if dest.exists() {
        if verify_dir(&dest, sha512) {
            return Ok(dest);
        }
        std::fs::remove_dir_all(&dest)?;
    }
    clean_stale_tmp(&root, STALE_TMP);
    let tmp = root.join(format!("{ver}.tmp-{:016x}", rand::random::<u64>()));
    std::fs::create_dir(&tmp)?;
    let r = extract(tarball, &tmp, sha512).and_then(|()| install_tmp(&tmp, &dest, sha512));
    if r.is_err() {
        let _ = std::fs::remove_dir_all(&tmp);
    }
    r?;
    Ok(dest)
}

const STALE_TMP: std::time::Duration = std::time::Duration::from_secs(600);

/// Remove `*.tmp-*` siblings older than `max_age` (left by a crashed install).
fn clean_stale_tmp(root: &Path, max_age: std::time::Duration) {
    let Ok(rd) = std::fs::read_dir(root) else {
        return;
    };
    for e in rd.flatten() {
        let old = e
            .metadata()
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| t.elapsed().ok())
            .is_some_and(|a| a > max_age);
        if old && e.file_name().to_string_lossy().contains(".tmp-") {
            let _ = std::fs::remove_dir_all(e.path());
        }
    }
}

/// Atomically move the extracted `tmp` to `dest`. If another installer won the race (rename fails)
/// and `dest` verifies, drop `tmp` and succeed.
fn install_tmp(tmp: &Path, dest: &Path, sha512: &str) -> Result<()> {
    match std::fs::rename(tmp, dest) {
        Ok(()) => Ok(()),
        Err(_) if verify_dir(dest, sha512) => {
            let _ = std::fs::remove_dir_all(tmp);
            Ok(())
        }
        Err(e) => Err(e.into()),
    }
}

fn extract(tarball: &[u8], dir: &Path, sha512: &str) -> Result<()> {
    let dec =
        ruzstd::decoding::StreamingDecoder::new(tarball).map_err(|e| anyhow!("zstd: {e:?}"))?;
    let mut ar = tar::Archive::new(dec.take(MAX_UNPACKED));
    let mut manifest = format!("tarball {sha512}\n");
    for ent in ar.entries()? {
        let mut ent = ent?;
        let ty = ent.header().entry_type();
        let rel = ent.path()?.into_owned();
        let mut clean = PathBuf::new();
        for c in rel.components() {
            match c {
                Component::Normal(p) => clean.push(p),
                Component::CurDir => {}
                _ => bail!("unsafe path {rel:?} in tarball"),
            }
        }
        if clean.as_os_str().is_empty() {
            if ty.is_dir() {
                continue;
            }
            bail!("unsafe path {rel:?} in tarball");
        }
        if clean == Path::new(MANIFEST) {
            bail!("unsafe path {rel:?} in tarball");
        }
        let out = dir.join(&clean);
        if ty.is_dir() {
            std::fs::create_dir_all(&out)?;
            std::fs::set_permissions(&out, std::fs::Permissions::from_mode(0o755))?;
        } else if ty.is_file() {
            if let Some(p) = out.parent() {
                std::fs::create_dir_all(p)?;
            }
            let mut buf = Vec::new();
            ent.read_to_end(&mut buf)?;
            std::fs::write(&out, &buf)?;
            std::fs::set_permissions(&out, std::fs::Permissions::from_mode(0o555))?;
            manifest.push_str(&format!("{} {}\n", hex512(&buf), clean.display()));
        } else {
            // symlinks, hardlinks, devices: not accepted
            bail!("unsupported entry type in tarball: {rel:?}");
        }
    }
    if !dir.join("runsc").is_file() {
        bail!("tarball has no runsc");
    }
    let m = dir.join(MANIFEST);
    std::fs::write(&m, manifest)?;
    std::fs::set_permissions(&m, std::fs::Permissions::from_mode(0o444))?;
    Ok(())
}

/// Every manifest file exists with its hash and mode 0555, and the manifest matches the pin.
fn verify_dir(dir: &Path, sha512: &str) -> bool {
    let Ok(text) = std::fs::read_to_string(dir.join(MANIFEST)) else {
        return false;
    };
    let mut lines = text.lines();
    if lines.next() != Some(&format!("tarball {sha512}")) {
        return false;
    }
    let mut n = 0;
    for l in lines {
        let Some((h, rel)) = l.split_once(' ') else {
            return false;
        };
        let p = dir.join(rel);
        let Ok(b) = std::fs::read(&p) else {
            return false;
        };
        let Ok(md) = std::fs::metadata(&p) else {
            return false;
        };
        if !hex512(&b).eq_ignore_ascii_case(h) || md.permissions().mode() & 0o777 != 0o555 {
            return false;
        }
        n += 1;
    }
    n > 0 && dir.join("runsc").is_file()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    const FIX: &[u8] = include_bytes!("../../tests/fixtures/gvisor-mini.tar.zstd");

    fn fix_sha() -> String {
        hex512(FIX)
    }

    /// kind: b'0' file, b'5' dir, b'2' symlink (content = link target). Names are written raw
    /// (the tar builder would refuse `..`).
    fn tarball(entries: &[(&str, u8, &str)]) -> (Vec<u8>, String) {
        let mut b = tar::Builder::new(Vec::new());
        for (name, kind, content) in entries {
            let mut h = tar::Header::new_old();
            let n = name.as_bytes();
            h.as_old_mut().name[..n.len()].copy_from_slice(n);
            h.set_entry_type(tar::EntryType::new(*kind));
            h.set_mode(0o755);
            let body: &[u8] = if *kind == b'0' {
                content.as_bytes()
            } else {
                &[]
            };
            if *kind == b'2' {
                let c = content.as_bytes();
                h.as_old_mut().linkname[..c.len()].copy_from_slice(c);
            }
            h.set_size(body.len() as u64);
            h.set_cksum();
            b.append(&h, body).unwrap();
        }
        let z = ruzstd::encoding::compress_to_vec(
            b.into_inner().unwrap().as_slice(),
            ruzstd::encoding::CompressionLevel::Fastest,
        );
        let sha = hex512(&z);
        (z, sha)
    }

    #[test]
    fn extracts_with_modes() {
        let t = tempfile::tempdir().unwrap();
        let d = ensure_extracted(t.path(), FIX, "v1", &fix_sha()).unwrap();
        assert_eq!(d, t.path().join("gvisor/v1"));
        assert_eq!(
            std::fs::metadata(d.join("runsc"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o555
        );
        assert!(d.join("gvisor-bin/x").is_file());
    }

    #[test]
    fn second_call_does_not_reextract() {
        let t = tempfile::tempdir().unwrap();
        let d = ensure_extracted(t.path(), FIX, "v1", &fix_sha()).unwrap();
        let m1 = std::fs::metadata(d.join("runsc"))
            .unwrap()
            .modified()
            .unwrap();
        std::thread::sleep(Duration::from_millis(20));
        ensure_extracted(t.path(), FIX, "v1", &fix_sha()).unwrap();
        assert_eq!(
            std::fs::metadata(d.join("runsc"))
                .unwrap()
                .modified()
                .unwrap(),
            m1
        );
    }

    #[test]
    fn tamper_triggers_reextract() {
        let t = tempfile::tempdir().unwrap();
        let d = ensure_extracted(t.path(), FIX, "v1", &fix_sha()).unwrap();
        let p = d.join("gvisor-bin/x");
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
        std::fs::write(&p, b"Z").unwrap();
        ensure_extracted(t.path(), FIX, "v1", &fix_sha()).unwrap();
        assert_ne!(std::fs::read(&p).unwrap(), b"Z");
    }

    #[test]
    fn wrong_hash_errors_with_hash() {
        let t = tempfile::tempdir().unwrap();
        let e = ensure_extracted(t.path(), FIX, "v1", &"0".repeat(128)).unwrap_err();
        assert!(e.to_string().starts_with("hash"), "{e}");
        assert!(!t.path().join("gvisor/v1").exists());
    }

    fn rejects(entries: &[(&str, u8, &str)]) {
        let t = tempfile::tempdir().unwrap();
        let state = t.path().join("state");
        let (z, sha) = tarball(entries);
        assert!(
            ensure_extracted(&state, &z, "v1", &sha).is_err(),
            "{entries:?} accepted"
        );
        // nothing left in <state>/gvisor (no tmp dir, no version dir) and nothing outside state
        assert_eq!(std::fs::read_dir(state.join("gvisor")).unwrap().count(), 0);
        assert_eq!(std::fs::read_dir(t.path()).unwrap().count(), 1);
    }

    #[test]
    fn rejects_parent_dir() {
        rejects(&[("runsc", b'0', "x"), ("../evil", b'0', "x")]);
    }

    #[test]
    fn rejects_absolute_path() {
        rejects(&[("runsc", b'0', "x"), ("/tmp/evil", b'0', "x")]);
    }

    // Symlinks are rejected outright at the symlink entry, so a following `link/pwn` is never reached.
    #[test]
    fn rejects_escaping_symlink() {
        rejects(&[("runsc", b'0', "x"), ("link", b'2', "../../evil")]);
    }

    #[test]
    fn rejects_dir_symlink_before_pwn_entry() {
        rejects(&[
            ("runsc", b'0', "x"),
            ("d", b'5', ""),
            ("link", b'2', "d/.."),
            ("link/pwn", b'0', "x"),
        ]);
    }

    #[test]
    fn rejects_hardlink() {
        rejects(&[("runsc", b'0', "x"), ("h", b'1', "runsc")]);
    }

    #[test]
    fn rejects_device() {
        rejects(&[("runsc", b'0', "x"), ("dev", b'3', "")]);
    }

    #[test]
    fn install_race_loser_succeeds_and_cleans_tmp() {
        let t = tempfile::tempdir().unwrap();
        let d = ensure_extracted(t.path(), FIX, "v1", &fix_sha()).unwrap();
        let tmp = t.path().join("gvisor/v1.tmp-race");
        std::fs::create_dir(&tmp).unwrap();
        extract(FIX, &tmp, &fix_sha()).unwrap();
        install_tmp(&tmp, &d, &fix_sha()).unwrap();
        assert!(!tmp.exists());
        assert!(verify_dir(&d, &fix_sha()));
    }

    #[test]
    fn stale_tmp_cleaned_fresh_kept() {
        let t = tempfile::tempdir().unwrap();
        let root = t.path().join("gvisor");
        std::fs::create_dir_all(root.join("v1.tmp-old")).unwrap();
        std::fs::create_dir_all(root.join("v1.tmp-new")).unwrap();
        let old = std::fs::File::open(root.join("v1.tmp-old")).unwrap();
        old.set_modified(std::time::SystemTime::now() - Duration::from_secs(3600))
            .unwrap();
        ensure_extracted(t.path(), FIX, "v1", &fix_sha()).unwrap();
        assert!(!root.join("v1.tmp-old").exists());
        assert!(root.join("v1.tmp-new").exists());
    }

    #[test]
    fn accepts_sane_synthetic_tarball() {
        let t = tempfile::tempdir().unwrap();
        let (z, sha) = tarball(&[("runsc", b'0', "bin"), ("gvisor-bin/", b'5', "")]);
        ensure_extracted(t.path(), &z, "v1", &sha).unwrap();
    }
}
