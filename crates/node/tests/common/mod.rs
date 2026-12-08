//! Helpers shared by the IT binaries (it_local, it_gate).

/// Writable per-process dir for the node's per-sandbox files (`sandbox-etc/<key>` lives next to `pkg_cache.dir`; the default is a
/// system path the test user cannot write). Under CARGO_TARGET_DIR so a nested podman node that mounts it at the same path can bind it.
/// A `static` is never dropped, so the dir is named `ctnode-it-<pid>`; siblings are GC'd only when older than 24h AND their pid is
/// gone here (another pid namespace sharing CARGO_TARGET_DIR could look dead while alive, hence the age gate). Without
/// CARGO_TARGET_DIR: `temp_dir()`, no GC.
#[allow(dead_code)]
pub fn it_cache_dir() -> String {
    static D: std::sync::OnceLock<std::path::PathBuf> = std::sync::OnceLock::new();
    let d = D.get_or_init(|| {
        let target = std::env::var("CARGO_TARGET_DIR").ok();
        let base = target
            .as_ref()
            .map(std::path::PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        if target.is_some() {
            let old = std::time::Duration::from_secs(24 * 3600);
            for e in std::fs::read_dir(&base).into_iter().flatten().flatten() {
                let pid = e
                    .file_name()
                    .to_string_lossy()
                    .strip_prefix("ctnode-it-")
                    .and_then(|p| p.parse::<u32>().ok());
                let aged = e
                    .metadata()
                    .and_then(|m| m.modified())
                    .ok()
                    .and_then(|t| t.elapsed().ok())
                    .is_some_and(|a| a > old);
                if aged
                    && pid.is_some_and(|p| !std::path::Path::new(&format!("/proc/{p}")).exists())
                {
                    let _ = std::fs::remove_dir_all(e.path());
                }
            }
        }
        let d = base.join(format!("ctnode-it-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        d
    });
    d.join("pkgcache").to_string_lossy().into_owned()
}

/// Read an IT env var by its `CTNODE_*` name; falls back to the deprecated `CTMGR_*` name (one more version) with a warning.
#[allow(dead_code)]
pub fn it_env(name: &str) -> Result<String, std::env::VarError> {
    std::env::var(name).or_else(|_| {
        let old = name.replacen("CTNODE_", "CTMGR_", 1);
        let v = std::env::var(&old)?;
        eprintln!("warning: {old} is deprecated, use {name}");
        Ok(v)
    })
}
