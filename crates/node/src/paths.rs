//! Default directories. Root or inside the node image: the legacy system paths. Other users: XDG (self-host rootless).
//! An explicit flag or recipe value always wins; `Paths::fill` only replaces values still equal to the legacy default.
use crate::recipe::NodeRecipe;
use std::path::{Path, PathBuf};

const LEGACY_CONTAINERS: &str = "/var/lib/containers";

/// Inputs that pick the layout (injected so tests need no real env).
#[derive(Clone, Debug, Default)]
pub struct Env {
    pub uid: u32,
    /// `CTNODE_IN_IMAGE=1` or marker file: the node container image keeps the old paths.
    pub in_image: bool,
    pub home: Option<PathBuf>,
    pub xdg_data: Option<PathBuf>,
    pub xdg_state: Option<PathBuf>,
    pub xdg_config: Option<PathBuf>,
    pub xdg_runtime: Option<PathBuf>,
}

/// Explicit env var, or the podman marker file only for root (rootless podman on a host also writes /run/.containerenv).
pub fn is_in_image(var: Option<&str>, containerenv: bool, uid: u32) -> bool {
    var == Some("1") || (containerenv && uid == 0)
}

impl Env {
    pub fn current() -> Self {
        let var = |k: &str| std::env::var_os(k).map(PathBuf::from);
        Env {
            uid: unsafe { libc::geteuid() },
            in_image: is_in_image(
                std::env::var("CTNODE_IN_IMAGE").ok().as_deref(),
                Path::new("/run/.containerenv").exists(),
                unsafe { libc::geteuid() },
            ),
            home: var("HOME"),
            xdg_data: var("XDG_DATA_HOME"),
            xdg_state: var("XDG_STATE_HOME"),
            xdg_config: var("XDG_CONFIG_HOME"),
            xdg_runtime: var("XDG_RUNTIME_DIR"),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Paths {
    /// true = system layout (root / image / no HOME): `fill` changes nothing.
    pub legacy: bool,
    pub data: PathBuf,
    pub state: PathBuf,
    pub config: PathBuf,
    /// ctnode runtime dir (sockets).
    pub runtime: PathBuf,
    /// false = XDG_RUNTIME_DIR unset, `runtime`/`podman_sock` are guesses (/run/user/<uid>).
    pub runtime_set: bool,
    pub podman_sock: PathBuf,
    /// podman storage root (volumes live under it; quota helper root).
    pub containers: PathBuf,
}

/// XDG: only absolute values count.
fn abs(p: &Option<PathBuf>) -> Option<&PathBuf> {
    p.as_ref().filter(|p| p.is_absolute())
}

impl Paths {
    pub fn current() -> Self {
        Self::from_env(&Env::current())
    }

    pub fn legacy() -> Self {
        Paths {
            legacy: true,
            data: "/var/lib/ctnode".into(),
            state: "/var/lib/ctnode".into(),
            config: "/etc/ctnode".into(),
            runtime: "/run/ctnode".into(),
            runtime_set: true,
            podman_sock: "/run/podman/podman.sock".into(),
            containers: LEGACY_CONTAINERS.into(),
        }
    }

    pub fn from_env(e: &Env) -> Self {
        let home = abs(&e.home);
        if e.uid == 0 || e.in_image || (home.is_none() && abs(&e.xdg_data).is_none()) {
            return Self::legacy();
        }
        let pick =
            |x: &Option<PathBuf>, rel: &str| abs(x).cloned().or_else(|| home.map(|h| h.join(rel)));
        let Some(data_home) = pick(&e.xdg_data, ".local/share") else {
            return Self::legacy();
        };
        let data = data_home.join("ctnode");
        let runtime_set = abs(&e.xdg_runtime).is_some();
        let runtime_home = abs(&e.xdg_runtime)
            .cloned()
            .unwrap_or_else(|| PathBuf::from(format!("/run/user/{}", e.uid)));
        Paths {
            legacy: false,
            // no HOME and a partial XDG set: the missing dirs fall back to the data dir
            state: pick(&e.xdg_state, ".local/state").map_or(data.clone(), |d| d.join("ctnode")),
            config: pick(&e.xdg_config, ".config").map_or(data.clone(), |d| d.join("ctnode")),
            data,
            runtime_set,
            runtime: runtime_home.join("ctnode"),
            podman_sock: runtime_home.join("podman/podman.sock"),
            containers: data_home.join("containers"),
        }
    }

    /// Replace recipe fields still at the legacy default (an explicit recipe value, even equal to legacy, is indistinguishable: accepted).
    pub fn fill(&self, r: &mut NodeRecipe) {
        if self.legacy {
            return;
        }
        if r.disk_quota.root_in_node == Path::new(LEGACY_CONTAINERS) {
            r.disk_quota.root_in_node = self.containers.clone();
        }
        if r.volumes_dir == Path::new("/var/lib/containers/storage/volumes") {
            r.volumes_dir = self.containers.join("storage/volumes");
        }
        if r.pkg_cache.dir == "/var/lib/containers/ctnode/pkgcache" {
            // same root as the quota helper (`rel_path` rejects anything outside it); sandbox-etc is its sibling
            r.pkg_cache.dir = self
                .containers
                .join("ctnode/pkgcache")
                .to_string_lossy()
                .into();
        }
    }
}

/// Sum of sub-id counts of every line matching the user (by name or uid).
fn subid_total(c: Option<&str>, user: &str, uid: u32) -> u64 {
    c.map_or(0, |c| {
        c.lines()
            .filter_map(|l| {
                let mut f = l.split(':');
                let (who, _start, count) =
                    (f.next()?, f.next(), f.next()?.trim().parse::<u64>().ok()?);
                (who == user || who == uid.to_string()).then_some(count)
            })
            .sum()
    })
}

/// Sub-id ranges needed: `auto:size=N` from recipe.userns, never below 65536 (one full user namespace).
pub fn subid_need(userns: &str) -> u64 {
    let n = userns
        .split("size=")
        .nth(1)
        .and_then(|s| s.split(',').next())
        .and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or(0);
    n.max(65536)
}

/// Resolve the username for sub-id lookups and fix hints: USER -> LOGNAME -> numeric uid.
pub fn resolve_user(user: Option<&str>, logname: Option<&str>, uid: u32) -> String {
    user.filter(|s| !s.is_empty())
        .or_else(|| logname.filter(|s| !s.is_empty()))
        .map(str::to_string)
        .unwrap_or_else(|| uid.to_string())
}

/// (subuid total, subgid total, hints) for a non-root user (pure: file contents injected). Empty hints = fine.
pub fn subid_problems(
    subuid: Option<&str>,
    subgid: Option<&str>,
    user: &str,
    uid: u32,
    need: u64,
) -> (u64, u64, Vec<String>) {
    let (u, g) = (
        subid_total(subuid, user, uid),
        subid_total(subgid, user, uid),
    );
    let mut v = vec![];
    for (n, f, t) in [("subuid", "/etc/subuid", u), ("subgid", "/etc/subgid", g)] {
        if t < need {
            let what = if t == 0 {
                format!("no range for {user} in {f}")
            } else {
                format!("range {t} < need {need}")
            };
            v.push(format!("{n}: {what}; fix (as root): usermod --add-subuids 100000-165535 --add-subgids 100000-165535 {user}"));
        }
    }
    (u, g, v)
}

/// Nearest existing ancestor is writable? (a dir we could create). Never creates anything.
fn creatable(p: &Path) -> bool {
    let mut d = Some(p);
    while let Some(x) = d {
        if x.exists() {
            return std::ffi::CString::new(x.as_os_str().as_encoded_bytes())
                .is_ok_and(|c| unsafe { libc::access(c.as_ptr(), libc::W_OK) } == 0);
        }
        d = x.parent();
    }
    false
}

/// Doctor text + `true` when something blocks (unwritable dir, missing/small sub-id range). Reports only; fixes nothing.
pub fn doctor_lines(
    p: &Paths,
    uid: u32,
    user: &str,
    subuid: Option<&str>,
    subgid: Option<&str>,
    need: u64,
    quota_socket: bool,
) -> (String, bool) {
    let mut bad = false;
    let mut s = format!(
        "paths: data={} state={} runtime={} podman-sock={}\n",
        p.data.display(),
        p.state.display(),
        p.runtime.display(),
        p.podman_sock.display()
    );
    for (n, d) in [
        ("data", &p.data),
        ("state", &p.state),
        ("runtime", &p.runtime),
    ] {
        if n == "runtime" && !p.runtime_set {
            continue;
        }
        if !creatable(d) {
            bad = true;
            s += &format!("path-not-writable: {n} dir {} (not writable by uid {uid}); choose another with --state or fix ownership\n", d.display());
        }
    }
    if !p.runtime_set {
        s += &format!("warning: XDG_RUNTIME_DIR unset; podman socket assumed {} (pass --sock or log in via a systemd user session)\n", p.podman_sock.display());
    }
    if uid != 0 {
        let (u, g, v) = subid_problems(subuid, subgid, user, uid, need);
        s += &format!("subid: subuid total {u}, subgid total {g}, need {need}\n");
        bad |= !v.is_empty();
        for l in v {
            s += &format!("{l}\n");
        }
        if quota_socket && !p.legacy {
            s += "warning: [disk_quota].socket is a root-only feature (loop mount + helper); it does not apply to rootless paths\n";
        }
    }
    (s, bad)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn user(xdg: bool) -> Env {
        Env {
            uid: 1000,
            home: Some("/home/u".into()),
            xdg_data: xdg.then(|| "/x/data".into()),
            xdg_state: xdg.then(|| "/x/state".into()),
            xdg_config: xdg.then(|| "/x/cfg".into()),
            xdg_runtime: Some("/run/user/1000".into()),
            ..Default::default()
        }
    }

    #[test]
    fn root_and_image_keep_system_paths() {
        for e in [
            Env {
                uid: 0,
                ..user(true)
            },
            Env {
                in_image: true,
                ..user(true)
            },
        ] {
            let p = Paths::from_env(&e);
            assert!(p.legacy);
            assert_eq!(
                (p.data.as_path(), p.runtime.as_path()),
                (Path::new("/var/lib/ctnode"), Path::new("/run/ctnode"))
            );
            assert_eq!(p.podman_sock, PathBuf::from("/run/podman/podman.sock"));
        }
    }

    #[test]
    fn user_defaults_under_home() {
        let p = Paths::from_env(&user(false));
        assert!(!p.legacy);
        assert_eq!(p.data, PathBuf::from("/home/u/.local/share/ctnode"));
        assert_eq!(p.state, PathBuf::from("/home/u/.local/state/ctnode"));
        assert_eq!(p.config, PathBuf::from("/home/u/.config/ctnode"));
        assert_eq!(p.runtime, PathBuf::from("/run/user/1000/ctnode"));
        assert_eq!(
            p.podman_sock,
            PathBuf::from("/run/user/1000/podman/podman.sock")
        );
    }

    #[test]
    fn xdg_vars_win_and_relative_ignored() {
        let p = Paths::from_env(&user(true));
        assert_eq!(
            (p.data, p.state),
            (
                PathBuf::from("/x/data/ctnode"),
                PathBuf::from("/x/state/ctnode")
            )
        );
        let p = Paths::from_env(&Env {
            xdg_data: Some("rel".into()),
            ..user(false)
        });
        assert_eq!(p.data, PathBuf::from("/home/u/.local/share/ctnode"));
    }

    #[test]
    fn runtime_falls_back_to_run_user_uid() {
        let p = Paths::from_env(&Env {
            xdg_runtime: None,
            ..user(false)
        });
        assert_eq!(p.runtime, PathBuf::from("/run/user/1000/ctnode"));
    }

    #[test]
    fn partial_xdg_without_home_does_not_panic() {
        let e = Env {
            uid: 1000,
            xdg_data: Some("/x/data".into()),
            ..Default::default()
        };
        let p = Paths::from_env(&e);
        assert_eq!(
            (p.data.as_path(), p.state.as_path()),
            (Path::new("/x/data/ctnode"), Path::new("/x/data/ctnode"))
        );
        let e = Env {
            uid: 1000,
            xdg_state: Some("/x/s".into()),
            ..Default::default()
        };
        let _ = Paths::from_env(&e); // no data root known: must not panic
    }

    #[test]
    fn pkgcache_lives_under_containers_root() {
        let mut r = NodeRecipe::default();
        Paths::from_env(&user(false)).fill(&mut r);
        assert_eq!(
            r.pkg_cache.dir,
            "/home/u/.local/share/containers/ctnode/pkgcache"
        );
    }

    #[test]
    fn image_marker_rules() {
        assert!(is_in_image(Some("1"), false, 1000));
        assert!(!is_in_image(None, true, 1000)); // rootless podman also creates /run/.containerenv
        assert!(is_in_image(None, true, 0));
        assert!(!is_in_image(None, false, 0));
    }

    #[test]
    fn no_home_no_xdg_is_legacy() {
        assert!(
            Paths::from_env(&Env {
                uid: 1000,
                ..Default::default()
            })
            .legacy
        );
    }

    #[test]
    fn fill_replaces_legacy_only() {
        let p = Paths::from_env(&user(false));
        let mut r = NodeRecipe::default();
        p.fill(&mut r);
        assert_eq!(
            r.disk_quota.root_in_node,
            PathBuf::from("/home/u/.local/share/containers")
        );
        assert_eq!(
            r.volumes_dir,
            PathBuf::from("/home/u/.local/share/containers/storage/volumes")
        );
        assert_eq!(
            r.pkg_cache.dir,
            "/home/u/.local/share/containers/ctnode/pkgcache"
        );
        let mut r = NodeRecipe::default();
        r.pkg_cache.dir = "/custom/pc".into();
        r.volumes_dir = "/custom/v".into();
        r.disk_quota.root_in_node = PathBuf::from("/custom/dq");
        p.fill(&mut r);
        assert_eq!(
            (
                r.pkg_cache.dir.as_str(),
                r.volumes_dir.as_path(),
                r.disk_quota.root_in_node.as_path()
            ),
            (
                "/custom/pc",
                Path::new("/custom/v"),
                Path::new("/custom/dq")
            )
        );
        let mut r = NodeRecipe::default();
        Paths::legacy().fill(&mut r);
        assert_eq!(r, NodeRecipe::default());
    }

    #[test]
    fn resolve_user_falls_back_to_logname_then_uid() {
        assert_eq!(resolve_user(Some("alice"), Some("bob"), 1000), "alice");
        assert_eq!(resolve_user(Some(""), Some("bob"), 1000), "bob");
        assert_eq!(resolve_user(None, Some(""), 1000), "1000");
        assert_eq!(resolve_user(None, None, 1001), "1001");
    }
    #[test]
    fn subid_hints_sum_ranges_and_need() {
        let n = 65536;
        let (u, g, v) = subid_problems(
            Some("u:100000:65536\n"),
            Some("1000:100000:65536"),
            "u",
            1000,
            n,
        );
        assert_eq!((u, g, v.len()), (65536, 65536, 0));
        // several lines (name + uid) are summed
        assert!(subid_problems(
            Some("u:1:40000\n1000:50000:30000"),
            Some("u:1:65536"),
            "u",
            1000,
            n
        )
        .2
        .is_empty());
        let (_, _, v) = subid_problems(Some("other:1:2"), None, "u", 1000, n);
        assert_eq!(v.len(), 2);
        assert!(
            v[0].contains("no range")
                && v[0]
                    .contains("usermod --add-subuids 100000-165535 --add-subgids 100000-165535 u")
        );
        let (_, _, v) = subid_problems(Some("u:1:1024"), Some("u:1:65536"), "u", 1000, n);
        assert_eq!(v.len(), 1);
        assert!(v[0].contains("range 1024 < need 65536"), "{v:?}");
        assert_eq!(
            (
                subid_need("auto:size=1024"),
                subid_need(""),
                subid_need("auto:size=100000")
            ),
            (65536, 65536, 100000)
        );
    }

    #[test]
    fn doctor_reports_unwritable_dir_and_subid() {
        if unsafe { libc::geteuid() } == 0 {
            return; // root can write anywhere
        }
        let t = tempfile::tempdir().unwrap();
        std::fs::set_permissions(
            t.path(),
            std::os::unix::fs::PermissionsExt::from_mode(0o500),
        )
        .unwrap();
        let mut p = Paths::from_env(&user(false));
        p.data = t.path().join("ctnode");
        let (s, bad) = doctor_lines(&p, 1000, "u", None, None, 65536, false);
        assert!(bad && s.contains("path-not-writable: data"), "{s}");
        assert!(
            s.contains("--add-subuids") && s.contains("subuid total 0") && s.contains("need 65536"),
            "{s}"
        );
        let (s, _) = doctor_lines(&p, 0, "root", None, None, 65536, false);
        assert!(!s.contains("subuid"));
        std::fs::set_permissions(
            t.path(),
            std::os::unix::fs::PermissionsExt::from_mode(0o700),
        )
        .unwrap();
    }

    #[test]
    fn doctor_runtime_unset_warns_not_unwritable() {
        let p = Paths::from_env(&Env {
            xdg_runtime: None,
            ..user(false)
        });
        assert!(!p.runtime_set);
        let (s, _) = doctor_lines(
            &p,
            1000,
            "u",
            Some("u:1:65536"),
            Some("u:1:65536"),
            65536,
            true,
        );
        assert!(
            !s.contains("path-not-writable: runtime") && s.contains("XDG_RUNTIME_DIR unset"),
            "{s}"
        );
        assert!(s.contains("disk_quota"));
    }
}
