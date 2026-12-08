//! Secret store: one file per name under `<data>/secrets/` (dir 0700, file 0600). Values come from stdin only and
//! never reach logs, errors or labels. A store readable by group/other is refused (fail closed).
use ctcommon::sbspec::{Layer, LayerError};
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

const MAX_VALUE: u64 = 64 * 1024;
const TMP_PREFIX: &str = ".tmp.";
const TMP_STALE: std::time::Duration = std::time::Duration::from_secs(60);

/// A secret value. Debug/Display are masked; use `expose()` only at the injection point.
pub struct Secret(String);
impl Secret {
    pub fn expose(&self) -> &str {
        &self.0
    }
}
impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Secret(***)")
    }
}
impl std::fmt::Display for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("***")
    }
}
impl PartialEq for Secret {
    fn eq(&self, o: &Self) -> bool {
        self.0 == o.0
    }
}

/// Refuse a terminal stdin (the value would be echoed); otherwise like `read_value`.
pub fn read_value_checked(r: impl Read, is_tty: bool) -> anyhow::Result<Vec<u8>> {
    if is_tty {
        anyhow::bail!(
            "refusing to read secret from a terminal; pipe it: printf %s \"$VAL\" | ctnode secret set NAME"
        );
    }
    read_value(r)
}

/// Read a value from stdin-like input: over 64KiB (checked after trimming one trailing newline) is refused.
pub fn read_value(r: impl Read) -> anyhow::Result<Vec<u8>> {
    let mut v = Vec::new();
    r.take(MAX_VALUE + 3).read_to_end(&mut v)?;
    if v.ends_with(b"\r\n") {
        v.truncate(v.len() - 2);
    } else if v.ends_with(b"\n") {
        v.pop();
    }
    if v.len() as u64 > MAX_VALUE {
        anyhow::bail!("secret value must be 1..={MAX_VALUE} bytes");
    }
    Ok(v)
}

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
    check_meta(p, &std::fs::symlink_metadata(p)?, want_dir)
}

fn check_meta(p: &Path, m: &std::fs::Metadata, want_dir: bool) -> anyhow::Result<()> {
    if want_dir != m.is_dir() || (!want_dir && !m.file_type().is_file()) {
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

/// Remove `.tmp.*` leftovers older than a minute (crashed `set`).
fn clean_stale_tmp(dir: &Path) {
    for e in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        let old = e
            .metadata()
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| t.elapsed().ok())
            .is_some_and(|a| a >= TMP_STALE);
        if old && e.file_name().to_string_lossy().starts_with(TMP_PREFIX) {
            let _ = std::fs::remove_file(e.path());
            tracing::debug!(file = %e.file_name().to_string_lossy(), "removed stale secret tmp");
        }
    }
}

/// Atomic write: tmp created 0600 before any byte is written, then renamed.
pub fn set(dir: &Path, name: &str, value: &[u8]) -> anyhow::Result<()> {
    if !valid_name(name) {
        return Err(bad_name(name));
    }
    if value.is_empty() || value.len() as u64 > MAX_VALUE {
        tracing::warn!(name, "secret set refused: bad size");
        anyhow::bail!("secret value must be 1..={MAX_VALUE} bytes");
    }
    if std::str::from_utf8(value).is_err() {
        tracing::warn!(name, "secret set refused: not UTF-8");
        anyhow::bail!("secret value must be valid UTF-8");
    }
    if !dir.exists() {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)?;
    }
    check_mode(dir, true)?;
    clean_stale_tmp(dir);
    let tmp = dir.join(format!(
        "{TMP_PREFIX}{}.{}",
        std::process::id(),
        rand::random::<u64>()
    ));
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
    if let Ok(d) = std::fs::File::open(dir) {
        let _ = d.sync_all();
    }
    tracing::debug!(name, "secret set");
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
    if dir.exists() {
        check_mode(dir, true)?;
    }
    match std::fs::remove_file(dir.join(name)) {
        Ok(()) => {
            tracing::debug!(name, "secret removed");
            Ok(true)
        }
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

/// Open without following symlinks, check the opened fd (no path race), read at most MAX_VALUE bytes.
// reason: LayerError is the public error type.
#[allow(clippy::result_large_err)]
fn read_secret(dir: &Path, n: &str) -> Result<Secret, LayerError> {
    let p = dir.join(n);
    let f = match std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(&p)
    {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            tracing::warn!(name = n, "secret not found");
            return Err(node_err(
                n,
                "secret not found",
                format!("run: ctnode secret set {n}"),
            ));
        }
        Err(_) => {
            tracing::warn!(name = n, "secret not openable (symlink or unreadable)");
            return Err(node_err(
                n,
                "secret unreadable",
                "must be a regular file, not a symlink".into(),
            ));
        }
    };
    let perm = f
        .metadata()
        .map_err(anyhow::Error::from)
        .and_then(|m| check_meta(&p, &m, false));
    if let Err(e) = check_mode(dir, true).and(perm) {
        tracing::warn!(name = n, "secret store permissions too open or wrong type");
        return Err(node_err(
            n,
            "secret store permissions too open",
            e.to_string(),
        ));
    }
    let unreadable = |why: &str| {
        tracing::warn!(name = n, why, "secret unreadable");
        node_err(
            n,
            "secret unreadable",
            "check the file size (<= 64KiB) and encoding (UTF-8)".into(),
        )
    };
    let mut buf = Vec::new();
    f.take(MAX_VALUE + 1)
        .read_to_end(&mut buf)
        .map_err(|_| unreadable("io"))?;
    if buf.len() as u64 > MAX_VALUE {
        return Err(unreadable("over cap"));
    }
    let v = String::from_utf8(buf).map_err(|_| unreadable("not utf-8"))?;
    tracing::debug!(name = n, "secret resolved");
    Ok(Secret(v))
}

/// Resolve the names a spec references into (name, value) pairs for injection. Values never enter errors.
// reason: LayerError is the public error type; boxing would change the API.
#[allow(clippy::result_large_err)]
pub fn resolve(dir: &Path, names: &[String]) -> Result<Vec<(String, Secret)>, LayerError> {
    let mut out = Vec::with_capacity(names.len());
    for n in names {
        if !valid_name(n) {
            tracing::warn!(name = %n, "invalid secret name");
            return Err(node_err(
                n,
                "invalid secret name",
                "use [A-Z0-9_], 1-64 chars".into(),
            ));
        }
        out.push((n.clone(), read_secret(dir, n)?));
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
            vec![("A".to_string(), Secret("x".into()))]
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
        assert!(logs.lines().count() >= 1, "no log lines captured");
        assert!(logs.contains("TOKEN"));
        assert!(!logs.contains("s3cr3t") && !errs.contains("s3cr3t"));
        assert!(errs.contains("TOKEN"));
    }

    #[test]
    fn fifo_refused_without_hanging() {
        let t = tempfile::tempdir().unwrap();
        let d = store_dir(t.path());
        set(&d, "A", b"x").unwrap();
        let f = d.join("F");
        let c = std::ffi::CString::new(f.to_str().unwrap()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let r = resolve(&d, &["F".into()]).is_err();
            let w = doctor_warning(&d).is_some();
            let _ = tx.send((r, w));
        });
        let (r, w) = rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("hung on FIFO");
        assert!(r && w);
    }

    #[test]
    fn symlink_refused() {
        let t = tempfile::tempdir().unwrap();
        let d = store_dir(t.path());
        set(&d, "A", b"x").unwrap();
        std::os::unix::fs::symlink(d.join("A"), d.join("L")).unwrap();
        assert!(resolve(&d, &["L".into()]).is_err());
    }

    #[test]
    fn over_cap_file_refused() {
        let t = tempfile::tempdir().unwrap();
        let d = store_dir(t.path());
        set(&d, "A", b"x").unwrap();
        std::fs::write(d.join("BIG"), vec![b'a'; MAX_VALUE as usize + 1]).unwrap();
        std::fs::set_permissions(d.join("BIG"), std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(resolve(&d, &["BIG".into()]).is_err());
    }

    #[test]
    fn secret_debug_is_masked() {
        let s = Secret("topsecret".into());
        assert!(!format!("{s:?}{s}").contains("topsecret"));
        assert_eq!(s.expose(), "topsecret");
    }

    #[test]
    fn stale_tmp_cleaned_and_not_listed() {
        let t = tempfile::tempdir().unwrap();
        let d = store_dir(t.path());
        set(&d, "A", b"x").unwrap();
        let old = d.join(".tmp.1.2");
        let new = d.join(".tmp.3.4");
        std::fs::write(&old, b"x").unwrap();
        std::fs::write(&new, b"x").unwrap();
        let past = std::time::SystemTime::now() - std::time::Duration::from_secs(300);
        std::fs::File::options()
            .write(true)
            .open(&old)
            .unwrap()
            .set_modified(past)
            .unwrap();
        assert_eq!(list(&d).unwrap(), vec!["A"]);
        set(&d, "B", b"y").unwrap();
        assert!(!old.exists() && new.exists());
    }

    #[test]
    fn stdin_cap_and_utf8() {
        let mut big = vec![b'a'; MAX_VALUE as usize];
        big.extend_from_slice(b"\nmore");
        assert!(read_value(&big[..]).is_err());
        let mut ok = vec![b'a'; MAX_VALUE as usize];
        ok.push(b'\n');
        assert_eq!(read_value(&ok[..]).unwrap().len() as u64, MAX_VALUE);
        let mut over = vec![b'a'; MAX_VALUE as usize + 1];
        over.push(b'\n');
        assert!(read_value(&over[..]).is_err());
        let t = tempfile::tempdir().unwrap();
        assert!(set(&store_dir(t.path()), "A", &[0xff, 0xfe]).is_err());
    }

    #[test]
    fn tty_stdin_refused() {
        assert!(read_value_checked(&b"v"[..], true).is_err());
        assert_eq!(read_value_checked(&b"v\n"[..], false).unwrap(), b"v");
    }

    #[test]
    fn read_value_boundaries() {
        let m = MAX_VALUE as usize;
        let with = |tail: &[u8]| {
            let mut v = vec![b'a'; m];
            v.extend_from_slice(tail);
            v
        };
        for tail in [&b""[..], b"\n", b"\r\n"] {
            assert_eq!(read_value(&with(tail)[..]).unwrap().len(), m);
        }
        assert!(read_value(&with(b"\r\nEXTRA")[..]).is_err());
        assert!(read_value(&with(b"a")[..]).is_err());
    }

    #[test]
    fn doctor_does_not_remove_tmp() {
        let t = tempfile::tempdir().unwrap();
        let d = store_dir(t.path());
        set(&d, "A", b"x").unwrap();
        let old = d.join(".tmp.1.2");
        std::fs::write(&old, b"x").unwrap();
        let past = std::time::SystemTime::now() - std::time::Duration::from_secs(300);
        std::fs::File::options()
            .write(true)
            .open(&old)
            .unwrap()
            .set_modified(past)
            .unwrap();
        assert!(doctor_warning(&d).is_none());
        assert!(old.exists());
    }

    #[test]
    fn rm_refuses_symlinked_dir() {
        let t = tempfile::tempdir().unwrap();
        let real = t.path().join("real");
        set(&real, "A", b"x").unwrap();
        let d = t.path().join("link");
        std::os::unix::fs::symlink(&real, &d).unwrap();
        assert!(rm(&d, "A").is_err());
        assert!(real.join("A").exists());
    }
}
