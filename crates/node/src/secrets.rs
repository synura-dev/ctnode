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

/// Directory name inside the per-sandbox `etc_dir` where staged secrets live.
pub const SANDBOX_SECRETS_DIR: &str = "secrets";
/// Mount point inside the sandbox where each secret is bound read-only.
pub const SANDBOX_SECRETS_MOUNT: &str = "/run/secrets";

/// Effective secret store directory: recipe override (tests) or `<paths.data>/secrets`.
pub fn store_dir_for(recipe: &crate::recipe::NodeRecipe) -> PathBuf {
    recipe
        .secrets_dir
        .clone()
        .unwrap_or_else(|| store_dir(&crate::paths::Paths::current().data))
}

/// Per-sandbox staging directory for materialized secret files (`0700` dir, `0400` files).
pub fn sandbox_dir(ed: &Path) -> PathBuf {
    ed.join(SANDBOX_SECRETS_DIR)
}

/// Parse the `ct.secrets` label (comma-separated names only; never values).
pub fn parse_label(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

/// Deduplicate secret names while preserving order.
pub fn unique_names(names: &[String]) -> Vec<String> {
    let mut seen = std::collections::BTreeSet::new();
    let mut out = Vec::with_capacity(names.len());
    for n in names {
        if seen.insert(n.as_str()) {
            out.push(n.clone());
        }
    }
    out
}

/// Materialize resolved secrets into `<ed>/secrets/<NAME>` (`0700` dir, `0400` read-only files).
/// Never follows symlinks, never exposes values in errors/logs, and cleans up on any failure.
// reason: LayerError is the public error type.
#[allow(clippy::result_large_err)]
pub fn stage_for_sandbox(
    store: &Path,
    ed: &Path,
    names: &[String],
) -> Result<Vec<(String, PathBuf)>, LayerError> {
    let unique = unique_names(names);
    if unique.is_empty() {
        return Ok(vec![]);
    }
    let resolved = resolve(store, &unique)?;
    let dst_dir = sandbox_dir(ed);
    if let Ok(meta) = std::fs::symlink_metadata(&dst_dir) {
        if !meta.is_dir() {
            return Err(node_err(
                "",
                "sandbox secrets path is not a directory",
                format!("remove {}", dst_dir.display()),
            ));
        }
        clean_sandbox_dir(ed);
    }
    if let Err(e) = std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&dst_dir)
    {
        return Err(node_err(
            "",
            "cannot create sandbox secrets dir",
            e.to_string(),
        ));
    }
    if let Err(e) = check_mode(&dst_dir, true) {
        clean_sandbox_dir(ed);
        return Err(node_err(
            "",
            "sandbox secrets dir permissions too open",
            e.to_string(),
        ));
    }
    let mut out = Vec::with_capacity(resolved.len());
    for (name, secret) in resolved {
        let path = dst_dir.join(&name);
        let res = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o400)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&path)
            .and_then(|mut f| {
                f.write_all(secret.expose().as_bytes())?;
                f.sync_all()
            });
        if let Err(e) = res {
            clean_sandbox_dir(ed);
            return Err(node_err(
                &name,
                "cannot stage secret for sandbox",
                e.kind().to_string(),
            ));
        }
        out.push((name, path));
    }
    if let Ok(d) = std::fs::File::open(&dst_dir) {
        let _ = d.sync_all();
    }
    Ok(out)
}

/// Like `stage_for_sandbox`, but preserves existing regular secret files instead of wiping them first.
/// Used by `restart()` so live processes are not disrupted if `podman.restart` has not run yet or fails.
// reason: LayerError is the public error type.
#[allow(clippy::result_large_err)]
pub fn ensure_staged_for_sandbox(
    store: &Path,
    ed: &Path,
    names: &[String],
) -> Result<Vec<(String, PathBuf)>, LayerError> {
    let unique = unique_names(names);
    if unique.is_empty() {
        return Ok(vec![]);
    }
    let resolved = resolve(store, &unique)?;
    let dst_dir = sandbox_dir(ed);
    match std::fs::symlink_metadata(&dst_dir) {
        Ok(meta) if !meta.is_dir() => {
            return Err(node_err(
                "",
                "sandbox secrets path is not a directory",
                format!("remove {}", dst_dir.display()),
            ));
        }
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if let Err(ce) = std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(&dst_dir)
            {
                return Err(node_err(
                    "",
                    "cannot create sandbox secrets dir",
                    ce.to_string(),
                ));
            }
        }
        Err(e) => {
            return Err(node_err(
                "",
                "cannot inspect sandbox secrets dir",
                e.to_string(),
            ));
        }
    }
    if let Err(e) = check_mode(&dst_dir, true) {
        return Err(node_err(
            "",
            "sandbox secrets dir permissions too open",
            e.to_string(),
        ));
    }
    let mut created = Vec::new();
    let mut out = Vec::with_capacity(resolved.len());
    for (name, secret) in resolved {
        let path = dst_dir.join(&name);
        match std::fs::symlink_metadata(&path) {
            Ok(m) if m.file_type().is_file() => {
                if let Err(e) = check_meta(&path, &m, false) {
                    return Err(node_err(
                        &name,
                        "sandbox secret permissions too open or wrong owner",
                        e.to_string(),
                    ));
                }
                out.push((name, path));
                continue;
            }
            Ok(_) => {
                return Err(node_err(
                    &name,
                    "sandbox secret path is not a regular file",
                    "must be a regular file, not a symlink".into(),
                ));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(node_err(
                    &name,
                    "cannot inspect staged secret",
                    e.kind().to_string(),
                ));
            }
        }
        let res = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o400)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&path)
            .and_then(|mut f| {
                f.write_all(secret.expose().as_bytes())?;
                f.sync_all()
            });
        if let Err(e) = res {
            for p in created {
                let _ = std::fs::remove_file(p);
            }
            return Err(node_err(
                &name,
                "cannot stage secret for sandbox",
                e.kind().to_string(),
            ));
        }
        created.push(path.clone());
        out.push((name, path));
    }
    if !created.is_empty() {
        if let Ok(d) = std::fs::File::open(&dst_dir) {
            let _ = d.sync_all();
        }
    }
    Ok(out)
}

/// Shift ownership of `<ed>/secrets/` and its regular files to `(uid, gid)` (the sandbox's userns root)
/// while keeping restrictive `0700` dir / `0400` file modes so other host users cannot read them.
/// Skips syscalls when a path already has `(uid, gid)`.
pub fn shift_sandbox_dir(ed: &Path, uid: u32, gid: u32) -> std::io::Result<()> {
    let dst_dir = sandbox_dir(ed);
    let Ok(meta) = std::fs::symlink_metadata(&dst_dir) else {
        return Ok(());
    };
    if !meta.is_dir() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "sandbox secrets path is not a directory",
        ));
    }
    let lchown_if_needed = |p: &Path, m: &std::fs::Metadata| -> std::io::Result<()> {
        if m.uid() == uid && m.gid() == gid {
            return Ok(());
        }
        crate::workshift::lchown(p, uid, gid)
    };
    for entry in std::fs::read_dir(&dst_dir)? {
        let entry = entry?;
        let p = entry.path();
        let m = std::fs::symlink_metadata(&p)?;
        if m.file_type().is_file() {
            lchown_if_needed(&p, &m)?;
        }
    }
    lchown_if_needed(&dst_dir, &meta)?;
    Ok(())
}

fn open_path_nofollow(p: &Path) -> Option<std::fs::File> {
    use std::os::unix::ffi::OsStrExt;
    use std::os::fd::FromRawFd;
    let c = std::ffi::CString::new(p.as_os_str().as_bytes()).ok()?;
    let fd = unsafe {
        libc::open(
            c.as_ptr(),
            libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    (fd >= 0).then(|| unsafe { std::fs::File::from_raw_fd(fd) })
}

/// Zero and remove all staged secret files under `<ed>/secrets/`, then remove the directory.
/// Safe to call when absent; never follows symlinks and never modifies hardlinked targets.
pub fn clean_sandbox_dir(ed: &Path) {
    let dst_dir = sandbox_dir(ed);
    let Ok(meta) = std::fs::symlink_metadata(&dst_dir) else {
        return;
    };
    if !meta.is_dir() {
        return;
    }
    let euid = unsafe { libc::geteuid() };
    if let Ok(rd) = std::fs::read_dir(&dst_dir) {
        for entry in rd.flatten() {
            let p = entry.path();
            if let Ok(m) = std::fs::symlink_metadata(&p) {
                if m.file_type().is_file() {
                    let len = m.len().min(MAX_VALUE) as usize;
                    if len > 0 && m.nlink() == 1 {
                        use std::os::fd::AsRawFd;
                        use std::os::unix::fs::PermissionsExt;
                        // O_PATH avoids symlink traversal and works even on mode 0o000 files.
                        if let Some(pf) = open_path_nofollow(&p) {
                            if let Ok(pm) = pf.metadata() {
                                if pm.file_type().is_file()
                                    && pm.nlink() == 1
                                    && pm.uid() == euid
                                {
                                    let fd_path = format!("/proc/self/fd/{}", pf.as_raw_fd());
                                    let chmod_ok = pm.mode() & 0o600 == 0o600
                                        || std::fs::set_permissions(
                                            &fd_path,
                                            std::fs::Permissions::from_mode(0o600),
                                        )
                                        .is_ok();
                                    if chmod_ok {
                                        if let Ok(mut wf) = std::fs::OpenOptions::new()
                                            .write(true)
                                            .custom_flags(libc::O_NONBLOCK)
                                            .open(&fd_path)
                                        {
                                            if let Ok(wm) = wf.metadata() {
                                                if wm.file_type().is_file()
                                                    && wm.nlink() == 1
                                                    && wm.dev() == pm.dev()
                                                    && wm.ino() == pm.ino()
                                                {
                                                    let zeros = vec![0u8; len];
                                                    let _ = wf.write_all(&zeros);
                                                    let _ = wf.sync_all();
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                    let _ = std::fs::remove_file(&p);
                } else if m.file_type().is_symlink() {
                    let _ = std::fs::remove_file(&p);
                }
            }
        }
    }
    let _ = std::fs::remove_dir(&dst_dir);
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
    crate::events::emit_global(
        crate::events::UsageEvent::new(crate::events::EventKind::Audit)
            .actor("secrets")
            .ok(true)
            .data(serde_json::json!({ "action": "secret_set", "name": name })),
    );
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
            crate::events::emit_global(
                crate::events::UsageEvent::new(crate::events::EventKind::Audit)
                    .actor("secrets")
                    .ok(true)
                    .data(serde_json::json!({ "action": "secret_rm", "name": name, "removed": true })),
            );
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

    #[test]
    fn stage_for_sandbox_creates_0700_dir_0400_files_and_cleans() {
        let t = tempfile::tempdir().unwrap();
        let store = store_dir(t.path());
        let ed = t.path().join("etc-k");
        set(&store, "API_KEY", b"sk-test-1234").unwrap();
        set(&store, "DB_PASS", b"pw-5678").unwrap();
        let names = vec!["API_KEY".into(), "DB_PASS".into(), "API_KEY".into()];
        let staged = stage_for_sandbox(&store, &ed, &names).unwrap();
        assert_eq!(staged.len(), 2);
        assert_eq!(mode(&sandbox_dir(&ed)), 0o700);
        for (n, p) in &staged {
            assert_eq!(mode(p), 0o400, "secret {n} must be 0400");
        }
        assert_eq!(std::fs::read(&staged[0].1).unwrap(), b"sk-test-1234");
        assert_eq!(std::fs::read(&staged[1].1).unwrap(), b"pw-5678");
        clean_sandbox_dir(&ed);
        assert!(!sandbox_dir(&ed).exists());
        // Calling again when absent is a no-op.
        clean_sandbox_dir(&ed);
    }

    #[test]
    fn stage_for_sandbox_fails_closed_and_cleans_on_error() {
        let t = tempfile::tempdir().unwrap();
        let store = store_dir(t.path());
        let ed = t.path().join("etc-k");
        set(&store, "GOOD", b"val").unwrap();
        let e = stage_for_sandbox(&store, &ed, &["GOOD".into(), "MISSING".into()]).unwrap_err();
        assert_eq!(e.asked, "MISSING");
        assert_eq!(e.reason, "secret not found");
        assert!(!sandbox_dir(&ed).exists());
    }

    #[test]
    fn stage_for_sandbox_refuses_symlink_dir() {
        let t = tempfile::tempdir().unwrap();
        let store = store_dir(t.path());
        let ed = t.path().join("etc-k");
        let target = t.path().join("target");
        std::fs::create_dir_all(&ed).unwrap();
        std::fs::create_dir_all(&target).unwrap();
        std::os::unix::fs::symlink(&target, sandbox_dir(&ed)).unwrap();
        set(&store, "A", b"x").unwrap();
        assert!(stage_for_sandbox(&store, &ed, &["A".into()]).is_err());
    }

    #[test]
    fn parse_label_roundtrip() {
        assert!(parse_label("").is_empty());
        assert_eq!(
            parse_label("API_KEY, DB_PASS, "),
            vec!["API_KEY", "DB_PASS"]
        );
    }

    #[test]
    fn ensure_staged_checks_dir_and_file_modes() {
        let t = tempfile::tempdir().unwrap();
        let store = store_dir(t.path());
        let ed = t.path().join("etc-k");
        set(&store, "A", b"val").unwrap();
        ensure_staged_for_sandbox(&store, &ed, &["A".into()]).unwrap();
        let dst = sandbox_dir(&ed);
        std::fs::set_permissions(&dst, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(ensure_staged_for_sandbox(&store, &ed, &["A".into()]).is_err());
        std::fs::set_permissions(&dst, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::set_permissions(dst.join("A"), std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(ensure_staged_for_sandbox(&store, &ed, &["A".into()]).is_err());
        std::fs::set_permissions(dst.join("A"), std::fs::Permissions::from_mode(0o400)).unwrap();
        assert!(ensure_staged_for_sandbox(&store, &ed, &["A".into()]).is_ok());
    }

    #[test]
    fn clean_sandbox_dir_does_not_touch_symlink_target() {
        let t = tempfile::tempdir().unwrap();
        let ed = t.path().join("etc-k");
        let dst = sandbox_dir(&ed);
        std::fs::create_dir_all(&dst).unwrap();
        let outside = t.path().join("outside");
        std::fs::write(&outside, b"keep-me").unwrap();
        std::fs::set_permissions(&outside, std::fs::Permissions::from_mode(0o400)).unwrap();
        std::os::unix::fs::symlink(&outside, dst.join("LINK")).unwrap();
        clean_sandbox_dir(&ed);
        assert!(!dst.exists());
        assert_eq!(std::fs::read(&outside).unwrap(), b"keep-me");
        assert_eq!(mode(&outside), 0o400);
    }

    #[test]
    fn clean_sandbox_dir_does_not_modify_hardlink_target() {
        let t = tempfile::tempdir().unwrap();
        let ed = t.path().join("etc-k");
        let dst = sandbox_dir(&ed);
        std::fs::create_dir_all(&dst).unwrap();
        let outside = t.path().join("outside");
        std::fs::write(&outside, b"keep-me").unwrap();
        std::fs::set_permissions(&outside, std::fs::Permissions::from_mode(0o400)).unwrap();
        std::fs::hard_link(&outside, dst.join("HARDLINK")).unwrap();
        clean_sandbox_dir(&ed);
        assert!(!dst.exists());
        assert_eq!(std::fs::read(&outside).unwrap(), b"keep-me");
        assert_eq!(mode(&outside), 0o400);
    }

    #[test]
    fn clean_sandbox_dir_handles_mode_0000_file() {
        use std::io::{Seek, SeekFrom};
        let t = tempfile::tempdir().unwrap();
        let ed = t.path().join("etc-k");
        let dst = sandbox_dir(&ed);
        std::fs::create_dir_all(&dst).unwrap();
        let p = dst.join("ZERO");
        std::fs::write(&p, b"secret-zero").unwrap();
        let mut reader = std::fs::File::open(&p).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o000)).unwrap();
        clean_sandbox_dir(&ed);
        assert!(!dst.exists());
        reader.seek(SeekFrom::Start(0)).unwrap();
        let mut buf = Vec::new();
        reader.read_to_end(&mut buf).unwrap();
        assert_eq!(buf, vec![0u8; b"secret-zero".len()]);
    }

    #[test]
    fn set_and_rm_emit_audit_without_value() {
        let _guard = crate::events::test_global_lock();
        let sink = Arc::new(crate::events::VecSink::default());
        crate::events::set_global(sink.clone());
        let t = tempfile::tempdir().unwrap();
        let d = store_dir(t.path());
        set(&d, "AUDIT_TEST_KEY", b"ultra-secret-payload").unwrap();
        assert!(rm(&d, "AUDIT_TEST_KEY").unwrap());
        let got = sink.0.lock().unwrap();
        let dump = format!("{got:?}");
        assert!(got.iter().any(|e| {
            e.kind == crate::events::EventKind::Audit
                && e.data["action"] == "secret_set"
                && e.data["name"] == "AUDIT_TEST_KEY"
        }));
        assert!(got.iter().any(|e| {
            e.kind == crate::events::EventKind::Audit
                && e.data["action"] == "secret_rm"
                && e.data["name"] == "AUDIT_TEST_KEY"
        }));
        assert!(!dump.contains("ultra-secret-payload"));
    }
}
