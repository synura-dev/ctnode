//! Helpers shared by the IT binaries (it_local, it_gate).

/// Writable per-process dir for the node's per-sandbox files (`sandbox-etc/<key>` lives next to `pkg_cache.dir`; the default is a
/// system path the test user cannot write). Under CARGO_TARGET_DIR so a nested podman node that mounts it at the same path can bind it.
/// A `static` is never dropped, so the dir is named `ctnode-it-<pid>` and the next run removes siblings whose pid is gone.
pub fn it_cache_dir() -> String {
    static D: std::sync::OnceLock<std::path::PathBuf> = std::sync::OnceLock::new();
    let d = D.get_or_init(|| {
        let base = std::path::PathBuf::from(std::env::var("CARGO_TARGET_DIR").unwrap_or_else(|_| "/tmp".into()));
        for e in std::fs::read_dir(&base).into_iter().flatten().flatten() {
            let pid = e.file_name().to_string_lossy().strip_prefix("ctnode-it-").and_then(|p| p.parse::<u32>().ok());
            if pid.is_some_and(|p| !std::path::Path::new(&format!("/proc/{p}")).exists()) {
                let _ = std::fs::remove_dir_all(e.path());
            }
        }
        let d = base.join(format!("ctnode-it-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        d
    });
    d.join("pkgcache").to_string_lossy().into_owned()
}
