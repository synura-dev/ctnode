//! User namespaces made by `crun` (one made by ctnode itself is stripped of its capabilities by
//! AppArmor) and the hidden `ctnode __userns <op>` helper that runs inside them.
use super::{uidmap, CrunDirectDriver};
use crate::layout::HomeLayout;
use ctcommon::runtime::{RtError, RtResult};
use std::ffi::OsString;
use std::io;
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::path::{Component, Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;
use tokio::process::Command;

const HELPER_TIMEOUT: Duration = Duration::from_secs(60);

/// Pinned namespaces: they live as long as these descriptors, with no process inside.
pub struct NsFds {
    pub user: OwnedFd,
    pub net: Option<OwnedFd>,
}

/// Create a holder, pin its namespaces and delete it.
pub async fn holder_fds(
    drv: &CrunDirectDriver,
    dir: &Path,
    name: &str,
    plan: &uidmap::IdMapPlan,
    with_net: bool,
) -> RtResult<NsFds> {
    let root = drv.cfg.state_root.join("netns-root");
    let opened = drv.open_holder(dir, &root, name, plan, with_net).await;
    drv.delete_ns_holder(&root, name).await;
    let _ = std::fs::remove_dir_all(dir);
    let (_, user, net) = opened?;
    Ok(NsFds {
        user: user.into(),
        net: net.map(Into::into),
    })
}

/// One user namespace for daemon housekeeping, with the same mapping as the sandboxes.
#[derive(Default)]
pub struct MaintUserns(tokio::sync::OnceCell<NsFds>);

impl MaintUserns {
    /// Made on first use; a failure is not cached.
    pub async fn get(&self, drv: &CrunDirectDriver) -> RtResult<&NsFds> {
        self.0
            .get_or_try_init(|| async {
                let plan = uidmap::detect_id_map_plan();
                if !plan.is_multi_uid() {
                    return Err(RtError::Unavailable(plan.doctor_line()));
                }
                let dir = drv.cfg.state_root.join("maint-holder");
                // the `-netns` suffix lets `sweep_netns_holders` collect a leftover
                holder_fds(drv, &dir, "maint-netns", &plan, false).await
            })
            .await
    }
}

/// `pre_exec` hook joining `user` then `net`. Only `setns`: async-signal-safe.
pub fn setns_pre_exec(
    user: RawFd,
    net: Option<RawFd>,
) -> impl FnMut() -> io::Result<()> + Send + Sync + 'static {
    move || {
        // SAFETY: plain syscalls on descriptors the parent keeps open across `spawn`.
        if unsafe { libc::setns(user, libc::CLONE_NEWUSER) } != 0 {
            return Err(io::Error::last_os_error());
        }
        if let Some(net) = net {
            if unsafe { libc::setns(net, libc::CLONE_NEWNET) } != 0 {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(())
    }
}

impl CrunDirectDriver {
    /// Remove a tree the daemon owns; what sub-UIDs own is removed inside the maintenance userns.
    pub(crate) async fn remove_tree(&self, path: &Path) -> io::Result<()> {
        let owned = path.to_path_buf();
        let first = tokio::task::spawn_blocking(move || uidmap::remove_dir_all_rootless(&owned))
            .await
            .map_err(io::Error::other)?;
        let denied = match first {
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => e,
            other => return other,
        };
        let ns = match self.maint.get(self).await {
            Ok(ns) => ns,
            Err(e) => {
                tracing::warn!("crun-direct: maintenance userns unavailable: {e}");
                return Err(denied);
            }
        };
        let mut cmd = Command::new(&self.cfg.helper_bin);
        cmd.kill_on_drop(true)
            .args(["__userns", "rm", "--root"])
            .arg(&self.cfg.state_root)
            .arg(path)
            .stdin(Stdio::null());
        // SAFETY: the hook only calls `setns`.
        unsafe { cmd.pre_exec(setns_pre_exec(ns.user.as_raw_fd(), None)) };
        let out = tokio::time::timeout(HELPER_TIMEOUT, cmd.output())
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "__userns rm timed out"))??;
        if out.status.success() {
            Ok(())
        } else {
            Err(io::Error::other(format!(
                "__userns rm ({}): {}",
                out.status,
                String::from_utf8_lossy(&out.stderr).trim()
            )))
        }
    }
}

/// `(state_root, path)` of `rm --root <state_root> <path>`.
fn parse_rm(args: &[OsString]) -> Option<(PathBuf, PathBuf)> {
    match args {
        [op, flag, root, path] if op == "rm" && flag == "--root" => {
            Some((root.into(), path.into()))
        }
        _ => None,
    }
}

/// The real path to remove: it must lie in a `bundles/l-*` of `state_root` or in a `.tmp-*`
/// of the layer store. Root inside the userns is the user on the host, so nothing else is allowed.
fn check_rm_path(state_root: &Path, layers: &Path, path: &Path) -> Result<PathBuf, &'static str> {
    if path.components().any(|c| c == Component::ParentDir) {
        return Err("`..` in path");
    }
    let meta = std::fs::symlink_metadata(path).map_err(|_| "cannot stat path")?;
    if meta.file_type().is_symlink() {
        return Err("path is a symlink");
    }
    let real = std::fs::canonicalize(path).map_err(|_| "cannot resolve path")?;
    // Below `base` the given path and the real one must be the same: no symlink was followed
    // (`l-link`, `upper/esc/`). `base` itself may sit behind the user's own symlinks.
    let first_below = |base: &Path, prefix: &str| {
        let given = path.strip_prefix(base).ok()?;
        if real.strip_prefix(std::fs::canonicalize(base).ok()?).ok()? != given {
            return None;
        }
        let name = given.components().next()?.as_os_str().to_str()?;
        (!name.strip_prefix(prefix)?.is_empty()).then_some(())
    };
    if first_below(&state_root.join("bundles"), "l-")
        .or_else(|| first_below(layers, ".tmp-"))
        .is_none()
    {
        return Err("outside local bundles and layer temp dirs");
    }
    Ok(real)
}

/// Entry point of `ctnode __userns ...`. Exit 0 done, 1 removal failed, 2 refused.
pub fn helper_main(args: &[OsString]) -> i32 {
    let Some((root, path)) = parse_rm(args) else {
        eprintln!("__userns: usage: rm --root <state_root> <path>");
        return 2;
    };
    let layers = HomeLayout::from_env().image_layers_dir();
    let target = match check_rm_path(&root, &layers, &path) {
        Ok(t) => t,
        Err(why) => {
            eprintln!("__userns rm: refused: {why}");
            return 2;
        }
    };
    match uidmap::remove_dir_all_rootless(&target) {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("__userns rm: {e}");
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    fn os(a: &[&str]) -> Vec<OsString> {
        a.iter().map(OsString::from).collect()
    }

    #[test]
    fn rm_argv_is_parsed_strictly() {
        assert_eq!(
            parse_rm(&os(&["rm", "--root", "/s", "/s/bundles/l-a"])),
            Some(("/s".into(), "/s/bundles/l-a".into()))
        );
        for bad in [
            &["rm", "/s"][..],
            &["ls", "--root", "/s", "/p"],
            &["rm", "--root", "/s", "/p", "/q"],
        ] {
            assert_eq!(parse_rm(&os(bad)), None, "{bad:?}");
        }
    }

    #[test]
    fn rm_path_is_limited_to_local_bundles_and_tmp_layers() {
        let tmp = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(tmp.path()).unwrap();
        let (state, layers, outside) = (base.join("state"), base.join("layers"), base.join("out"));
        for d in ["bundles/l-a/upper", "bundles/other"] {
            std::fs::create_dir_all(state.join(d)).unwrap();
        }
        std::fs::create_dir_all(layers.join(".tmp-x")).unwrap();
        std::fs::create_dir_all(layers.join("abc")).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        symlink(&outside, state.join("bundles/l-link")).unwrap();
        symlink(&outside, state.join("bundles/l-a/upper/esc")).unwrap();
        symlink(state.join("bundles/l-a"), state.join("bundles/l-alias")).unwrap();
        let check = |p: PathBuf| check_rm_path(&state, &layers, &p);

        for ok in [
            state.join("bundles/l-a"),
            state.join("bundles/l-a/upper"),
            layers.join(".tmp-x"),
        ] {
            assert_eq!(check(ok.clone()), Ok(ok));
        }
        // the state dir itself behind a symlink is fine
        let alias = base.join("alias");
        symlink(&state, &alias).unwrap();
        assert_eq!(
            check_rm_path(&alias, &layers, &alias.join("bundles/l-a")),
            Ok(state.join("bundles/l-a"))
        );
        for bad in [
            PathBuf::from("/etc"),
            outside.clone(),
            state.clone(),
            state.join("bundles"),
            state.join("bundles/other"),
            state.join("bundles/l-a/../other"),
            state.join("bundles/l-a/../../../out"),
            state.join("bundles/l-link"),
            state.join("bundles/l-alias"),
            state.join("bundles/l-a/upper/esc"),
            state.join("bundles/l-a/upper/esc/"),
            state.join("bundles/l-gone"),
            layers.clone(),
            layers.join("abc"),
        ] {
            assert!(check(bad.clone()).is_err(), "accepted {bad:?}");
        }
    }

    /// Host only (real crun + subuid): `CTNODE_IT_BIN=<ctnode> CTNODE_IT_DIR=<empty dir>`.
    #[tokio::test]
    #[ignore = "needs real crun, subuid ranges and a built ctnode"]
    async fn real_userns_rm_subuid_dir() {
        let env = |k: &str| {
            PathBuf::from(std::env::var_os(k).unwrap_or_else(|| panic!("{k} unset")))
        };
        let base = env("CTNODE_IT_DIR");
        let state = base.join("state");
        let mut cfg = super::super::CrunDirectCfg::new(state.clone(), base.join("rootfs"));
        cfg.helper_bin = env("CTNODE_IT_BIN");
        let drv = CrunDirectDriver::new(cfg);

        let bundle = state.join("bundles/l-it");
        let outside = base.join("outside");
        std::fs::create_dir_all(bundle.join("upper")).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("keep"), b"k").unwrap();
        symlink(&outside, bundle.join("upper/esc")).unwrap();

        let ns = drv.maint.get(&drv).await.expect("maintenance userns");
        let mut sh = Command::new("/bin/sh");
        sh.args([
            "-c",
            "mkdir \"$1\" && echo x > \"$1/f\" && chown -R 999:999 \"$1\" && chmod 700 \"$1\"",
            "sh",
        ])
        .arg(bundle.join("upper/pg"));
        unsafe { sh.pre_exec(setns_pre_exec(ns.user.as_raw_fd(), None)) };
        assert!(sh.status().await.unwrap().success(), "chown in userns");

        let denied = std::fs::read_dir(bundle.join("upper/pg")).unwrap_err();
        assert_eq!(denied.kind(), io::ErrorKind::PermissionDenied);

        // refused by the helper itself, also from inside the userns
        for bad in [outside.clone(), bundle.join("upper/esc"), PathBuf::from("/etc")] {
            let mut h = Command::new(&drv.cfg.helper_bin);
            h.args(["__userns", "rm", "--root"]).arg(&state).arg(&bad);
            unsafe { h.pre_exec(setns_pre_exec(ns.user.as_raw_fd(), None)) };
            let out = h.output().await.unwrap();
            assert_eq!(out.status.code(), Some(2), "{bad:?}");
            println!("refused {bad:?}: {}", String::from_utf8_lossy(&out.stderr).trim());
        }

        let std_err = std::fs::remove_dir_all(&bundle).unwrap_err();
        println!("std alone: {std_err}");
        drv.remove_tree(&bundle).await.expect("remove_tree");
        assert!(!bundle.exists());
        assert!(outside.join("keep").exists(), "symlink was followed");
        println!("rm subuid dir ok");
    }
}
