//! gVisor runtime support: extract the embedded runsc, `runsc-ct` wrapper, `ctnode gvisor install`.
pub mod embed;
pub mod level_probe;
pub mod probe;
pub mod wrap;

use anyhow::{anyhow, Context, Result};
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};

/// Default podman drop-in registering the runtime.
pub const DEFAULT_DROPIN: &str = "/etc/containers/containers.conf.d/60-ctnode-ct-runsc.conf";
/// Runtime name registered in podman. Not `runsc`, so podman can never fall back to a bare runsc on PATH.
pub const RUNTIME_NAME: &str = "ct-runsc";

fn tmp_sibling(p: &Path) -> PathBuf {
    let mut n = p.file_name().unwrap_or_default().to_os_string();
    n.push(format!(".tmp-{:016x}", rand::random::<u64>()));
    p.with_file_name(n)
}

/// Write `bytes` to `path` via tmp + rename (never writes through an existing file/symlink).
pub(crate) fn write_atomic(path: &Path, bytes: &[u8], mode: u32) -> Result<()> {
    let tmp = tmp_sibling(path);
    let r = std::fs::write(&tmp, bytes)
        .and_then(|()| std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(mode)))
        .and_then(|()| std::fs::rename(&tmp, path));
    if r.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    Ok(r?)
}

/// Point symlink `link` at `target` via tmp symlink + rename.
pub(crate) fn symlink_atomic(target: &Path, link: &Path) -> Result<()> {
    let tmp = tmp_sibling(link);
    let r = symlink(target, &tmp).and_then(|()| std::fs::rename(&tmp, link));
    if r.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    Ok(r?)
}

/// Extract the embedded runsc into `<state>/gvisor/<ver>/`, add the `runsc-ct` symlink and
/// `flags.json` (0444), and write the podman drop-in. Returns the version dir.
pub fn install(state: &Path, dropin: &Path, platform: &str, overlay2: &str) -> Result<PathBuf> {
    let emb = embed::embedded()
        .ok_or_else(|| anyhow!("not-embedded: build with --features embed-gvisor"))?;
    let cfg = wrap::Cfg {
        platform: platform.into(),
        overlay2: overlay2.into(),
        extra: vec![],
    };
    wrap::runsc_argv(&cfg, &[])?; // reject forbidden flags before writing anything
    let dir = embed::ensure_extracted(state, emb.bytes, emb.version, emb.sha512)?;
    write_atomic(&dir.join("flags.json"), &serde_json::to_vec(&cfg)?, 0o444)?;
    let link = dir.join("runsc-ct");
    symlink_atomic(&std::env::current_exe().context("current_exe")?, &link)?;
    let toml = wrap::drop_in_toml(&link)?; // validate before writing the drop-in
    if let Some(p) = dropin.parent() {
        std::fs::create_dir_all(p)?;
    }
    write_atomic(dropin, toml.as_bytes(), 0o644)?;
    Ok(dir)
}

/// Shared default for runsc `--overlay2` (G0 result). G4b's wrapper default must use this same value.
pub const DEFAULT_OVERLAY2: &str = "none";

/// Ok(true) = installed now; Ok(false) = skipped (dev `runsc_dir`, or already installed: keeps the platform the probe chose in flags.json).
pub fn try_install(state: &Path, dropin: &Path, cfg: &crate::recipe::GvisorCfg) -> Result<bool> {
    use crate::recipe::GvisorPlatform as P;
    if cfg.runsc_dir.is_some() {
        return Ok(false);
    }
    if let Some(e) = embed::embedded() {
        if dropin.exists()
            && state
                .join("gvisor")
                .join(e.version)
                .join("flags.json")
                .exists()
        {
            return Ok(false);
        }
    }
    let platform = match cfg.platform {
        P::Auto => "auto",
        P::Systrap => "systrap",
        P::Kvm => "kvm",
    };
    install(
        state,
        dropin,
        platform,
        cfg.overlay2.as_deref().unwrap_or(DEFAULT_OVERLAY2),
    )?;
    Ok(true)
}

/// Run BEFORE the podman service is used (drop-in must exist when it starts). Failure is only logged: the probe reports it.
pub fn ensure_installed(state: &Path, cfg: &crate::recipe::GvisorCfg) {
    if let Err(e) = try_install(state, Path::new(DEFAULT_DROPIN), cfg) {
        tracing::warn!("gvisor install: {e:#}");
    }
}

#[cfg(feature = "runtime-podman")]
/// Canary cleanup cap (own timeout, separate from the probe budget).
const CLEANUP_CAP: std::time::Duration = std::time::Duration::from_secs(30);

#[cfg(feature = "runtime-podman")]
/// Node probe (startup and every retry): old-canary cleanup (capped), then a fresh canary so its deadline starts after the cleanup.
pub async fn probe_node(
    sock: &Path,
    state: &Path,
    recipe: &mut crate::recipe::NodeRecipe,
) -> Vec<String> {
    let c0 = crate::local::PodmanCanary::new(sock.to_path_buf(), recipe);
    if tokio::time::timeout(CLEANUP_CAP, c0.cleanup_stale())
        .await
        .is_err()
    {
        tracing::warn!("canary cleanup timed out");
    }
    let canary = crate::local::PodmanCanary::new(sock.to_path_buf(), recipe);
    let view = std::sync::Arc::new(probe::HostView::new(
        state.to_path_buf(),
        recipe.gvisor.clone(),
    ));
    let feats = startup(recipe, view, &canary).await;
    // a stale drop-in (runtime file gone) shows up as an opaque podman error: name it in the reason when not ready
    if !recipe.gvisor_ready {
        // blocking (file read + `--version` up to 10s): keep it off the async workers
        let problem = tokio::task::spawn_blocking(probe::installed_runtime_problem)
            .await
            .unwrap_or_else(|_| Some("ct-runsc check failed".into()));
        if let Some(p) = problem {
            recipe.gvisor_reason = format!("{}; {p}", recipe.gvisor_reason);
        }
    }
    feats
}

/// Retry schedule for a failed probe: 15s, 30s, 60s, then every 120s.
pub fn retry_delay(n: u32) -> std::time::Duration {
    std::time::Duration::from_secs(match n {
        0 => 15,
        1 => 30,
        2 => 60,
        _ => 120,
    })
}

/// Run `attempt` (true = PASS) until it passes, sleeping `delay(n)` after the n-th failure. Returns the attempt count.
pub async fn retry_until<F, Fut>(mut attempt: F, delay: impl Fn(u32) -> std::time::Duration) -> u32
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let mut n = 0u32;
    loop {
        // wait first: the caller's own probe just failed, so retry n (0-based) happens after delay(n)
        tokio::time::sleep(delay(n)).await;
        n += 1;
        if attempt().await {
            return n;
        }
    }
}

/// Refusals decided before any canary runs (missing controller/swap/runsc): fixed by host changes, not by retrying.
fn is_fixed_refusal(code: &str) -> bool {
    code.starts_with("cgroup-") || code == "swap" || code.starts_with("runsc")
}

static LAST_FIXED_WARN: std::sync::Mutex<Option<std::time::Instant>> = std::sync::Mutex::new(None);

/// True (and records now) when `every` has passed since the last true.
fn warn_due(
    last: &std::sync::Mutex<Option<std::time::Instant>>,
    every: std::time::Duration,
) -> bool {
    let mut g = last.lock().unwrap();
    let due = g.is_none_or(|t| t.elapsed() >= every);
    if due {
        *g = Some(std::time::Instant::now());
    }
    due
}

/// Probe + gate the recipe; returns the feature tags. Never fails: a refused probe yields `gvisor-err:<code>` tags.
/// A failed probe is retried by the caller (`retry_until`); a PASS is never re-checked while running.
pub async fn startup(
    recipe: &mut crate::recipe::NodeRecipe,
    v: std::sync::Arc<dyn probe::CgroupView>,
    c: &dyn probe::Canary,
) -> Vec<String> {
    let res = probe::probe(v, c, &recipe.gvisor).await;
    match &res {
        Ok(r) => tracing::info!("gvisor ready: platform {} {:?}", r.platform, r.warnings),
        Err(e) => {
            let why = e.iter().map(|x| (x.code, &x.detail)).collect::<Vec<_>>();
            if e.iter().all(|x| is_fixed_refusal(x.code)) {
                // host config (cgroup/runsc): retrying every 120s cannot help; warn first time and every 30 min
                if warn_due(&LAST_FIXED_WARN, std::time::Duration::from_secs(1800)) {
                    tracing::warn!("gvisor NOT ready (host config, still retrying): {why:?}");
                }
            } else {
                tracing::error!("gvisor NOT ready, node will not host sandboxes: {why:?}");
            }
        }
    }
    probe::gate_gvisor(recipe, &res);
    probe::features_for(&res)
}

#[cfg(test)]
pub(crate) mod fakes {
    use super::probe::{Canary, CgroupView};
    /// Fake host: `V(true)` = healthy, `V(false)` = runsc hash mismatch.
    pub struct V(pub bool);
    impl CgroupView for V {
        fn controllers(&self) -> Vec<String> {
            ["cpu", "cpuset", "io", "memory", "pids"]
                .map(String::from)
                .to_vec()
        }
        fn apply_platform(&self, _: &str) -> Result<(), String> {
            Ok(())
        }
        fn has_swap_max(&self) -> bool {
            true
        }
        fn kvm_rw(&self) -> bool {
            false
        }
        fn runsc(&self) -> Result<(), &'static str> {
            if self.0 {
                Ok(())
            } else {
                Err("hash")
            }
        }
    }
    pub struct C;
    #[async_trait::async_trait]
    impl Canary for C {
        async fn mem_hog(&self) -> Result<i64, String> {
            Ok(137)
        }
        async fn fork_bomb(&self) -> Result<u32, String> {
            Ok(1)
        }
        async fn leaks(&self) -> Result<String, String> {
            Ok("MEMTOTAL_KB=65536\nNPROC=1\nCPUINFO=1\nDMI=\n".into())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::fakes::{C, V};
    use super::*;

    #[test]
    fn try_install_skips_with_dev_runsc_dir() {
        let t = tempfile::tempdir().unwrap();
        let dropin = t.path().join("d.conf");
        let cfg = crate::recipe::GvisorCfg {
            runsc_dir: Some(t.path().into()),
            ..Default::default()
        };
        assert!(!try_install(t.path(), &dropin, &cfg).unwrap());
        assert!(!dropin.exists());
    }

    #[test]
    fn install_error_is_logged_not_fatal() {
        let t = tempfile::tempdir().unwrap();
        let dropin = t.path().join("d.conf");
        if embed::embedded().is_none() {
            let e = try_install(t.path(), &dropin, &Default::default()).unwrap_err();
            assert!(format!("{e:#}").contains("not-embedded"), "{e:#}");
        }
        // ensure_installed must swallow the error and return (only when it cannot touch the real drop-in)
        if embed::embedded().is_none() {
            ensure_installed(t.path(), &Default::default());
        }
    }

    #[tokio::test]
    async fn startup_ok_advertises_gvisor_and_gates_recipe() {
        let mut r = crate::recipe::NodeRecipe::default();
        assert_eq!(
            startup(&mut r, std::sync::Arc::new(V(true)), &C).await,
            vec!["gvisor".to_string()]
        );
        assert!(r.gvisor_ready);
    }

    #[tokio::test]
    async fn startup_err_advertises_code_not_gvisor() {
        let mut r = crate::recipe::NodeRecipe {
            gvisor_ready: true,
            ..Default::default()
        };
        let f = startup(&mut r, std::sync::Arc::new(V(false)), &C).await;
        assert_eq!(f, vec!["gvisor-err:hash".to_string()]);
        assert!(!f.contains(&"gvisor".to_string()));
        assert!(!r.gvisor_ready);
    }

    #[test]
    fn fixed_refusals_warn_rarely() {
        assert!(
            is_fixed_refusal("cgroup-cpuset")
                && is_fixed_refusal("swap")
                && is_fixed_refusal("runsc-exec")
                && !is_fixed_refusal("canary-image")
        );
        let last = std::sync::Mutex::new(None);
        let h = std::time::Duration::from_secs(3600);
        assert!(warn_due(&last, h));
        assert!(!warn_due(&last, h));
        assert!(warn_due(&last, std::time::Duration::ZERO));
    }

    #[test]
    fn retry_delay_backs_off_then_caps() {
        let d: Vec<u64> = (0..6).map(|n| retry_delay(n).as_secs()).collect();
        assert_eq!(d, vec![15, 30, 60, 120, 120, 120]);
    }

    #[tokio::test]
    async fn retry_until_pass_retries_after_transient_failures() {
        let calls = std::sync::atomic::AtomicU32::new(0);
        let n = retry_until(
            || {
                let k = calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                async move { k >= 2 }
            },
            |_| std::time::Duration::ZERO,
        )
        .await;
        assert_eq!(n, 3);
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 3);
    }

    #[cfg(feature = "runtime-podman")]
    #[test]
    fn only_old_or_foreign_named_canaries_are_stale() {
        let now = 10_000u64;
        assert!(
            !crate::local::stale_canary(&format!("ct-canary-{:x}-{:016x}", now - 5, 1u64), now),
            "fresh: belongs to a live run"
        );
        assert!(
            crate::local::stale_canary(&format!("/ct-canary-{:x}-{:016x}", now - 3600, 1u64), now),
            "old, leading slash"
        );
        assert!(
            crate::local::stale_canary("ct-canary-00000000000000ff", now),
            "legacy name without stamp"
        );
    }

    #[test]
    fn write_atomic_replaces_not_writes_through_symlink() {
        let t = tempfile::tempdir().unwrap();
        let target = t.path().join("t");
        std::fs::write(&target, "orig").unwrap();
        let p = t.path().join("p");
        symlink(&target, &p).unwrap();
        write_atomic(&p, b"new", 0o444).unwrap();
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "orig");
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "new");
        assert_eq!(
            std::fs::read_dir(t.path()).unwrap().count(),
            2,
            "tmp left behind"
        );
    }

    #[test]
    fn symlink_atomic_replaces_existing() {
        let t = tempfile::tempdir().unwrap();
        let l = t.path().join("l");
        symlink_atomic(Path::new("/a"), &l).unwrap();
        symlink_atomic(Path::new("/b"), &l).unwrap();
        assert_eq!(std::fs::read_link(&l).unwrap(), Path::new("/b"));
        assert_eq!(std::fs::read_dir(t.path()).unwrap().count(), 1);
    }
}
