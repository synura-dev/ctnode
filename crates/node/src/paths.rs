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

impl Env {
    pub fn current() -> Self {
        let var = |k: &str| std::env::var_os(k).map(PathBuf::from);
        Env {
            uid: unsafe { libc::geteuid() },
            in_image: std::env::var("CTNODE_IN_IMAGE").map_or(false, |v| v == "1") || Path::new("/run/.containerenv").exists(),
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
            podman_sock: "/run/podman/podman.sock".into(),
            containers: LEGACY_CONTAINERS.into(),
        }
    }

    pub fn from_env(e: &Env) -> Self {
        let home = abs(&e.home);
        if e.uid == 0 || e.in_image || (home.is_none() && abs(&e.xdg_data).is_none()) {
            return Self::legacy();
        }
        let pick = |x: &Option<PathBuf>, rel: &str| abs(x).cloned().or_else(|| home.map(|h| h.join(rel))).unwrap();
        let data_home = pick(&e.xdg_data, ".local/share");
        let runtime_home = abs(&e.xdg_runtime).cloned().unwrap_or_else(|| PathBuf::from(format!("/run/user/{}", e.uid)));
        Paths {
            legacy: false,
            data: data_home.join("ctnode"),
            state: pick(&e.xdg_state, ".local/state").join("ctnode"),
            config: pick(&e.xdg_config, ".config").join("ctnode"),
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
            r.pkg_cache.dir = self.data.join("pkgcache").to_string_lossy().into();
        }
    }
}

/// Subuid/subgid hints for a non-root user (pure: file contents injected). Empty = fine.
pub fn subid_problems(subuid: Option<&str>, subgid: Option<&str>, user: &str, uid: u32) -> Vec<String> {
    let has = |c: Option<&str>| {
        c.map_or(false, |c| {
            c.lines().any(|l| {
                let mut f = l.split(':');
                let (who, _start, count) = (f.next().unwrap_or(""), f.next(), f.next().and_then(|n| n.trim().parse::<u64>().ok()));
                (who == user || who == uid.to_string()) && count.map_or(false, |n| n > 0)
            })
        })
    };
    let mut v = vec![];
    if !has(subuid) {
        v.push(format!("subuid: no range for {user} in /etc/subuid; fix (as root): usermod --add-subuids 100000-165535 {user}"));
    }
    if !has(subgid) {
        v.push(format!("subgid: no range for {user} in /etc/subgid; fix (as root): usermod --add-subgids 100000-165535 {user}"));
    }
    v
}

/// Nearest existing ancestor is writable? (a dir we could create). Never creates anything.
fn creatable(p: &Path) -> bool {
    let mut d = Some(p);
    while let Some(x) = d {
        if x.exists() {
            return std::ffi::CString::new(x.as_os_str().as_encoded_bytes()).map_or(false, |c| unsafe { libc::access(c.as_ptr(), libc::W_OK) } == 0);
        }
        d = x.parent();
    }
    false
}

/// Doctor text: the paths in use, unwritable ones and (non-root) missing subuid/subgid. Reports only; fixes nothing.
pub fn doctor_lines(p: &Paths, uid: u32, user: &str, subuid: Option<&str>, subgid: Option<&str>) -> String {
    let mut s = format!("paths: data={} state={} runtime={} podman-sock={}\n", p.data.display(), p.state.display(), p.runtime.display(), p.podman_sock.display());
    for (n, d) in [("data", &p.data), ("state", &p.state), ("runtime", &p.runtime)] {
        if !creatable(d) {
            s += &format!("path-not-writable: {n} dir {} (not writable by uid {uid}); choose another with --state or fix ownership\n", d.display());
        }
    }
    if uid != 0 {
        for l in subid_problems(subuid, subgid, user, uid) {
            s += &format!("{l}\n");
        }
    }
    s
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
        for e in [Env { uid: 0, ..user(true) }, Env { in_image: true, ..user(true) }] {
            let p = Paths::from_env(&e);
            assert!(p.legacy);
            assert_eq!((p.data.as_path(), p.runtime.as_path()), (Path::new("/var/lib/ctnode"), Path::new("/run/ctnode")));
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
        assert_eq!(p.podman_sock, PathBuf::from("/run/user/1000/podman/podman.sock"));
    }

    #[test]
    fn xdg_vars_win_and_relative_ignored() {
        let p = Paths::from_env(&user(true));
        assert_eq!((p.data, p.state), (PathBuf::from("/x/data/ctnode"), PathBuf::from("/x/state/ctnode")));
        let p = Paths::from_env(&Env { xdg_data: Some("rel".into()), ..user(false) });
        assert_eq!(p.data, PathBuf::from("/home/u/.local/share/ctnode"));
    }

    #[test]
    fn runtime_falls_back_to_run_user_uid() {
        let p = Paths::from_env(&Env { xdg_runtime: None, ..user(false) });
        assert_eq!(p.runtime, PathBuf::from("/run/user/1000/ctnode"));
    }

    #[test]
    fn no_home_no_xdg_is_legacy() {
        assert!(Paths::from_env(&Env { uid: 1000, ..Default::default() }).legacy);
    }

    #[test]
    fn fill_replaces_legacy_only() {
        let p = Paths::from_env(&user(false));
        let mut r = NodeRecipe::default();
        p.fill(&mut r);
        assert_eq!(r.disk_quota.root_in_node, PathBuf::from("/home/u/.local/share/containers"));
        assert_eq!(r.volumes_dir, PathBuf::from("/home/u/.local/share/containers/storage/volumes"));
        assert_eq!(r.pkg_cache.dir, "/home/u/.local/share/ctnode/pkgcache");
        let mut r = NodeRecipe::default();
        r.pkg_cache.dir = "/custom/pc".into();
        r.volumes_dir = "/custom/v".into();
        p.fill(&mut r);
        assert_eq!((r.pkg_cache.dir.as_str(), r.volumes_dir.as_path()), ("/custom/pc", Path::new("/custom/v")));
        let mut r = NodeRecipe::default();
        Paths::legacy().fill(&mut r);
        assert_eq!(r, NodeRecipe::default());
    }

    #[test]
    fn subid_hints() {
        assert!(subid_problems(Some("u:100000:65536\n"), Some("1000:100000:65536"), "u", 1000).is_empty());
        let v = subid_problems(Some("other:1:2"), None, "u", 1000);
        assert_eq!(v.len(), 2);
        assert!(v[0].contains("usermod --add-subuids") && v[1].contains("usermod --add-subgids"));
        assert_eq!(subid_problems(Some("u:1:0"), Some("u:1:5"), "u", 1000).len(), 1);
    }

    #[test]
    fn doctor_reports_unwritable_dir_and_subid() {
        let mut p = Paths::from_env(&user(false));
        p.data = "/proc/nope/ctnode".into();
        let s = doctor_lines(&p, 1000, "u", None, None);
        assert!(s.contains("paths: data=/proc/nope/ctnode") && s.contains("path-not-writable: data"), "{s}");
        assert!(s.contains("--add-subuids") && s.contains("--add-subgids"));
        assert!(!doctor_lines(&p, 0, "root", None, None).contains("subuid"));
    }
}
