//! Secret store: one file per name under `<data>/secrets/` (dir 0700, file 0600). Values come from stdin only and
//! never reach logs, errors or labels. A store readable by group/other is refused (fail closed).
use ctcommon::sbspec::{Layer, LayerError};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

const MAX_VALUE: u64 = 64 * 1024;

pub fn store_dir(data: &Path) -> PathBuf {
    data.join("secrets")
}

/// `[A-Z0-9_]{1,64}`: no separators, dots or traversal possible.
pub fn valid_name(n: &str) -> bool {
    (1..=64).contains(&n.len())
        && n.bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
}

fn bad_name(n: &str) -> anyhow::Error {
    anyhow::anyhow!("invalid secret name {n:?}: use [A-Z0-9_], 1-64 chars")
}

fn check_mode(p: &Path, want_dir: bool) -> anyhow::Result<()> {
    let m = std::fs::symlink_metadata(p)?;
    if want_dir != m.is_dir() {
        anyhow::bail!("{} has the wrong file type", p.display());
    }
    if m.mode() & 0o077 != 0 {
        anyhow::bail!(
            "{} is accessible by group/other (mode {:o}); run: chmod {} {}",
            p.display(),
            m.mode() & 0o777,
            if want_dir { "700" } else { "600" },
            p.display()
        );
    }
    if m.uid() != unsafe { libc::geteuid() } {
        anyhow::bail!("{} is not owned by the current user", p.display());
    }
    Ok(())
}

/// Doctor line: `Some(warning)` when the store (or a file in it) is too open; `None` when fine or absent.
pub fn doctor_warning(dir: &Path) -> Option<String> {
    if !dir.exists() {
        return None;
    }
    if let Err(e) = check_mode(dir, true) {
        return Some(format!("secrets: {e}"));
    }
    for (n, p) in entries(dir) {
        if let Err(e) = check_mode(&p, false) {
            return Some(format!("secrets: {n}: {e}"));
        }
    }
    None
}

fn entries(dir: &Path) -> Vec<(String, PathBuf)> {
    let mut v: Vec<_> = std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| {
            let n = e.file_name().into_string().ok()?;
            valid_name(&n).then(|| (n, e.path()))
        })
        .collect();
    v.sort();
    v
}

/// Atomic write: tmp created 0600 before any byte is written, then renamed.
pub fn set(dir: &Path, name: &str, value: &[u8]) -> anyhow::Result<()> {
    if !valid_name(name) {
        return Err(bad_name(name));
    }
    if value.is_empty() || value.len() as u64 > MAX_VALUE {
        anyhow::bail!("secret value must be 1..={MAX_VALUE} bytes");
    }
    if !dir.exists() {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)?;
    }
    check_mode(dir, true)?;
    let tmp = dir.join(format!(".tmp.{}", std::process::id()));
    let _ = std::fs::remove_file(&tmp);
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)?;
    let r = f.write_all(value).and_then(|_| f.sync_all());
    drop(f);
    if let Err(e) = r.and_then(|_| std::fs::rename(&tmp, dir.join(name))) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e.into());
    }
    Ok(())
}

pub fn list(dir: &Path) -> anyhow::Result<Vec<String>> {
    if !dir.exists() {
        return Ok(vec![]);
    }
    check_mode(dir, true)?;
    Ok(entries(dir).into_iter().map(|(n, _)| n).collect())
}

pub fn rm(dir: &Path, name: &str) -> anyhow::Result<bool> {
    if !valid_name(name) {
        return Err(bad_name(name));
    }
    match std::fs::remove_file(dir.join(name)) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e.into()),
    }
}

fn node_err(name: &str, reason: &str, hint: String) -> LayerError {
    LayerError {
        error: "rejected".into(),
        layer: Layer::Node,
        field: "secrets".into(),
        asked: name.into(),
        limit: "secret store".into(),
        reason: reason.into(),
        hint,
    }
}

/// Resolve the names a spec references into (name, value) pairs for injection. Values never enter errors.
// reason: LayerError is the public error type; boxing would change the API.
#[allow(clippy::result_large_err)]
pub fn resolve(dir: &Path, names: &[String]) -> Result<Vec<(String, String)>, LayerError> {
    let mut out = Vec::with_capacity(names.len());
    for n in names {
        if !valid_name(n) {
            return Err(node_err(
                n,
                "invalid secret name",
                "use [A-Z0-9_], 1-64 chars".into(),
            ));
        }
        let p = dir.join(n);
        if !p.exists() {
            return Err(node_err(
                n,
                "secret not found",
                format!("run: ctnode secret set {n}"),
            ));
        }
        if let Err(e) = check_mode(dir, true).and_then(|_| check_mode(&p, false)) {
            return Err(node_err(
                n,
                "secret store permissions too open",
                e.to_string(),
            ));
        }
        let v = std::fs::read_to_string(&p).map_err(|_| {
            node_err(
                n,
                "secret unreadable",
                "check the file and its encoding (UTF-8)".into(),
            )
        })?;
        out.push((n.clone(), v));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::{Arc, Mutex};

    fn mode(p: &Path) -> u32 {
        std::fs::metadata(p).unwrap().mode() & 0o777
    }

    #[test]
    fn set_creates_0700_dir_0600_file() {
        let t = tempfile::tempdir().unwrap();
        let d = store_dir(t.path());
        set(&d, "DB_PASSWORD", b"hunter2").unwrap();
        assert_eq!(mode(&d), 0o700);
        assert_eq!(mode(&d.join("DB_PASSWORD")), 0o600);
        assert_eq!(list(&d).unwrap(), vec!["DB_PASSWORD"]);
        assert_eq!(std::fs::read(d.join("DB_PASSWORD")).unwrap(), b"hunter2");
        assert!(rm(&d, "DB_PASSWORD").unwrap());
        assert!(!rm(&d, "DB_PASSWORD").unwrap());
        assert!(list(&d).unwrap().is_empty());
    }

    #[test]
    fn bad_names_refused() {
        let t = tempfile::tempdir().unwrap();
        let d = store_dir(t.path());
        for n in ["", "a", "../X", "A/B", ".X", "A.B", &"A".repeat(65)] {
            assert!(set(&d, n, b"v").is_err(), "{n}");
            assert!(rm(&d, n).is_err(), "{n}");
        }
        assert!(!d.exists());
    }

    #[test]
    fn missing_secret_is_layer_error() {
        let t = tempfile::tempdir().unwrap();
        let d = store_dir(t.path());
        set(&d, "A", b"x").unwrap();
        let e = resolve(&d, &["A".into(), "NOPE".into()]).unwrap_err();
        assert_eq!(
            (e.layer, e.asked.as_str(), e.reason.as_str()),
            (Layer::Node, "NOPE", "secret not found")
        );
        assert_eq!(
            resolve(&d, &["A".into()]).unwrap(),
            vec![("A".to_string(), "x".to_string())]
        );
    }

    #[test]
    fn open_permissions_refused_and_warned() {
        let t = tempfile::tempdir().unwrap();
        let d = store_dir(t.path());
        set(&d, "A", b"x").unwrap();
        assert!(doctor_warning(&d).is_none());
        std::fs::set_permissions(d.join("A"), std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(resolve(&d, &["A".into()]).is_err());
        assert!(doctor_warning(&d).unwrap().contains("group/other"));
        std::fs::set_permissions(d.join("A"), std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o750)).unwrap();
        assert!(resolve(&d, &["A".into()]).is_err());
        assert!(set(&d, "B", b"y").is_err());
        assert!(list(&d).is_err());
        assert!(doctor_warning(&d).is_some());
    }

    #[derive(Clone)]
    struct Buf(Arc<Mutex<Vec<u8>>>);
    impl Write for Buf {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn value_never_in_logs_or_errors() {
        let buf = Buf(Arc::new(Mutex::new(vec![])));
        let b2 = buf.clone();
        let sub = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_writer(move || b2.clone())
            .finish();
        let t = tempfile::tempdir().unwrap();
        let d = store_dir(t.path());
        let mut errs = String::new();
        tracing::subscriber::with_default(sub, || {
            set(&d, "TOKEN", b"s3cr3t-VALUE").unwrap();
            let _ = resolve(&d, &["TOKEN".into()]).unwrap();
            errs += &format!("{:?}", resolve(&d, &["MISSING".into()]).unwrap_err());
            std::fs::set_permissions(d.join("TOKEN"), std::fs::Permissions::from_mode(0o666))
                .unwrap();
            errs += &format!("{:?}", resolve(&d, &["TOKEN".into()]).unwrap_err());
            errs += &doctor_warning(&d).unwrap();
        });
        let logs = String::from_utf8(buf.0.lock().unwrap().clone()).unwrap();
        assert!(!logs.contains("s3cr3t") && !errs.contains("s3cr3t"));
        assert!(errs.contains("TOKEN"));
    }
}
