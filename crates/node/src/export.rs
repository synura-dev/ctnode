//! `ctnode export <dir>`: copy the running binary to `<dir>/ctnode` (0755) + `<dir>/ctnode.sha256` (sha256sum format).
use anyhow::{Context, Result};
use sha2::{Digest, Sha256};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

pub fn export(dir: &Path) -> Result<PathBuf> {
    export_from(&std::env::current_exe().context("current_exe")?, dir)
}

pub fn export_from(src: &Path, dir: &Path) -> Result<PathBuf> {
    std::fs::create_dir_all(dir).with_context(|| format!("create {}", dir.display()))?;
    let bytes = std::fs::read(src).with_context(|| format!("read {}", src.display()))?;
    let sum = format!("{}  ctnode\n", hex(&Sha256::digest(&bytes)));
    put(dir, "ctnode", bytes.as_slice(), 0o755)?;
    put(dir, "ctnode.sha256", sum.as_bytes(), 0o644)?;
    Ok(dir.join("ctnode"))
}

/// Write a temp file then rename over the target (never writes through a pre-existing symlink at the target).
fn put(dir: &Path, name: &str, data: &[u8], mode: u32) -> Result<()> {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    put_via(
        dir,
        name,
        &format!(".{name}.{}.{nanos:08x}.tmp", std::process::id()),
        data,
        mode,
    )
}

/// The temp file is created with O_EXCL (fails on any existing path, symlink included), so nothing is written through a planted link.
fn put_via(dir: &Path, name: &str, tmp_name: &str, data: &[u8], mode: u32) -> Result<()> {
    use std::io::Write;
    let tmp = dir.join(tmp_name);
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(&tmp)
        .with_context(|| format!("create {}", tmp.display()))?;
    let res = f
        .write_all(data)
        .and_then(|_| f.sync_all())
        .with_context(|| format!("write {}", tmp.display()));
    drop(f);
    let res = res.and_then(|_| {
        std::fs::rename(&tmp, dir.join(name))
            .with_context(|| format!("rename to {}", dir.join(name).display()))
    });
    if res.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    res
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn symlink_at_temp_path_is_not_written_through() {
        let t = tempfile::tempdir().unwrap();
        let victim = t.path().join("victim");
        std::fs::write(&victim, b"keep").unwrap();
        std::os::unix::fs::symlink(&victim, t.path().join(".x.tmp")).unwrap();
        assert!(put_via(t.path(), "x", ".x.tmp", b"new", 0o755).is_err());
        assert_eq!(std::fs::read(&victim).unwrap(), b"keep");
    }

    #[test]
    fn export_overwrites_existing_regular_file() {
        let t = tempfile::tempdir().unwrap();
        let src = t.path().join("src");
        std::fs::write(&src, b"v2").unwrap();
        let out = t.path().join("out");
        std::fs::create_dir(&out).unwrap();
        std::fs::write(out.join("ctnode"), b"old").unwrap();
        export_from(&src, &out).unwrap();
        assert_eq!(std::fs::read(out.join("ctnode")).unwrap(), b"v2");
    }

    #[test]
    fn export_copies_and_checksums() {
        use std::os::unix::fs::PermissionsExt;
        let t = tempfile::tempdir().unwrap();
        let src = t.path().join("src");
        std::fs::write(&src, b"hello bin").unwrap();
        let out = t.path().join("out");
        std::fs::create_dir(&out).unwrap();
        let victim = t.path().join("victim");
        std::fs::write(&victim, b"keep").unwrap();
        std::os::unix::fs::symlink(&victim, out.join("ctnode")).unwrap();
        export_from(&src, &out).unwrap();
        assert_eq!(std::fs::read(out.join("ctnode")).unwrap(), b"hello bin");
        assert_eq!(std::fs::read(&victim).unwrap(), b"keep");
        assert_eq!(
            std::fs::metadata(out.join("ctnode"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o755
        );
        let want = format!("{}  ctnode\n", hex(&Sha256::digest(b"hello bin")));
        assert_eq!(
            std::fs::read_to_string(out.join("ctnode.sha256")).unwrap(),
            want
        );
    }
}
