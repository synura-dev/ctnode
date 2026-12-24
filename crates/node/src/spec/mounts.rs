use super::{ro_bind, sandbox_hostname, translate_bind_path};
use crate::recipe::NodeRecipe;
use ctcommon::EgressPolicy;
use serde_json::Value;

/// Per-sandbox /etc files the node owns (sibling of the pkg cache dir, on node storage). Podman's own copies live in the
/// runroot on the host root disk and were rw bind mounts: a tenant could append to /etc/hosts without limit (bypasses the XFS cap)
/// and /etc/hosts leaked the `u<id>-` key alias.
pub fn etc_dir(r: &NodeRecipe, key: &str) -> std::path::PathBuf {
    let d = std::path::Path::new(&r.pkg_cache.dir);
    d.parent().unwrap_or(d).join("sandbox-etc").join(key)
}

/// (file name, destination in the sandbox, content). ProxyAllowlist resolv.conf mirrors assets/containers.conf `dns_servers`;
/// Direct uses public resolvers so sandboxes can resolve domains without enabling podman's node-local DNS (port 53).
pub fn etc_files(
    key: &str,
    hostadd: &[String],
    egress: EgressPolicy,
) -> [(&'static str, &'static str, String); 4] {
    let h = sandbox_hostname(key);
    // spec `hostadd` entries (`name:ip`) become `ip name` lines: DNS is off, so ctcache resolves only through here
    let extra: String = hostadd
        .iter()
        .filter_map(|e| e.split_once(':'))
        .filter(|(n, ip)| !n.is_empty() && !ip.is_empty())
        .map(|(n, ip)| format!("{ip} {n}\n"))
        .collect();
    let resolv = match egress {
        EgressPolicy::ProxyAllowlist => "nameserver 127.0.0.1\n".into(),
        EgressPolicy::Direct => "nameserver 1.1.1.1\nnameserver 9.9.9.9\n".into(),
        EgressPolicy::None => String::new(),
    };
    [
        (
            "hosts",
            "/etc/hosts",
            format!("127.0.0.1 localhost\n::1 localhost\n127.0.1.1 {h}\n{extra}"),
        ),
        ("hostname", "/etc/hostname", format!("{h}\n")),
        ("resolv.conf", "/etc/resolv.conf", resolv),
        ("containerenv", "/run/.containerenv", String::new()),
    ]
}

/// ro bind mounts of the node-owned files; podman skips its own file when the user mounts that destination.
pub fn etc_mounts(dir: &std::path::Path, key: &str) -> Vec<Value> {
    etc_files(key, &[], EgressPolicy::ProxyAllowlist)
        .iter()
        .map(|(n, dest, _)| ro_bind(dest, &dir.join(n).to_string_lossy()))
        .collect()
}

/// Like `etc_mounts`, translating `dir` for `Topology::Sibling` when configured on `r`.
pub fn etc_mounts_for_recipe(r: &NodeRecipe, dir: &std::path::Path, key: &str) -> Vec<Value> {
    let host_dir = translate_bind_path(r, dir);
    etc_mounts(&host_dir, key)
}

/// create_dir_all + explicit 0755 (a tenant-visible bind source must not depend on the node's umask), like agent.rs.
pub fn mkdir_755(p: &std::path::Path) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::create_dir_all(p)?;
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o755))
}

/// Name of the empty file the gVisor wrapper binds over the DMI product_name (instead of /dev/null, whose statfs is the host dev fs).
pub const DMI_EMPTY: &str = "dmi-empty";

/// Copies of the shared cfg dirs the sandbox mounts (same conditions as `create_spec`), placed in the per-sandbox dir so every
/// bind source sits on the sandbox's own project (statfs inside the sandbox shows its quota, not the node disk).
///
/// `generate` is for the canary (doctor/probe) only: a missing/partial shared dir is filled with the agent's content (0644).
/// The real create path passes false and fails closed (NotFound) when the cache is on but the agent has not written its cfg
/// (pkgcache disabled/not started): sandboxes must not get config pointing at a ctcache service that does not exist.
pub fn write_cfgs(r: &NodeRecipe, dir: &std::path::Path, generate: bool) -> std::io::Result<()> {
    fn copy_dir(from: &std::path::Path, to: &std::path::Path) -> std::io::Result<()> {
        use std::os::unix::fs::PermissionsExt;
        // shortcut: a missing shared dir (agent not started yet) is skipped; podman then refuses the missing bind source, as before
        if !from.is_dir() {
            return Ok(());
        }
        mkdir_755(to)?;
        for e in std::fs::read_dir(from)? {
            let e = e?;
            if e.file_type()?.is_file() {
                // fs::copy keeps the source mode (0600 from a umask-077 node/test); the sandbox user must be able to read it
                let f = to.join(e.file_name());
                std::fs::copy(e.path(), &f)?;
                std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o644))?;
            }
        }
        Ok(())
    }
    let cache = r.pkg_cache.enabled && r.proxy_host.is_some();
    if cache {
        let to = dir.join("ctcache");
        if !generate && !pkgcache_cfg_dir(r).is_dir() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "pkg cache config not ready",
            ));
        }
        copy_dir(&pkgcache_cfg_dir(r), &to)?;
        if generate {
            use std::os::unix::fs::PermissionsExt;
            mkdir_755(&to)?;
            for (n, c) in pkgcache_cfg_files(r.pkg_cache.port) {
                let f = to.join(&n);
                if !f.exists() {
                    std::fs::write(&f, c)?;
                }
                // umask 077 must not hide them (also for files that already existed); chmod only on a diff (foreign owner -> EPERM)
                if std::fs::metadata(&f)?.permissions().mode() & 0o777 != 0o644 {
                    std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o644))?;
                }
            }
        }
    }
    if !(cache && r.pkg_cache.routes.iter().any(|x| x == "apt"))
        && aptroot_cfg_dir(r).join("apt.conf").exists()
    {
        copy_dir(&aptroot_cfg_dir(r), &dir.join("ctaptroot"))?;
    }
    Ok(())
}

/// Host catatonit candidates (libpod's own lookup list).
pub(super) const INIT_CANDIDATES: [&str; 5] = [
    "/usr/libexec/podman/catatonit",
    "/usr/local/libexec/podman/catatonit",
    "/usr/libexec/catatonit/catatonit",
    "/usr/bin/catatonit",
    "/usr/local/bin/catatonit",
];

/// Copies the init binary (`init: true`) into the per-sandbox dir and returns the copy's path for the spec's `init_path`
/// (libpod would bind the host's catatonit to /run/podman-init: statfs there shows the whole host disk). None = no binary
/// found (libpod's default stays).
/// shortcut: first existing candidate; no recipe override.
pub fn place_init(dir: &std::path::Path) -> std::io::Result<Option<std::path::PathBuf>> {
    let Some(src) = INIT_CANDIDATES
        .iter()
        .map(std::path::Path::new)
        .find(|p| p.is_file())
    else {
        return Ok(None);
    };
    mkdir_755(dir)?;
    let dst = dir.join("init");
    std::fs::copy(src, &dst)?;
    // explicit: fs::copy keeps the source mode; the sandbox must be able to execute it
    std::fs::set_permissions(&dst, std::os::unix::fs::PermissionsExt::from_mode(0o755))?;
    Ok(Some(dst))
}

/// Write the files atomically (tmp + rename); unchanged content is left alone, so it is idempotent.
pub fn write_etc(
    dir: &std::path::Path,
    key: &str,
    hostadd: &[String],
    egress: EgressPolicy,
) -> std::io::Result<()> {
    if key.is_empty() || key.contains('/') || key.starts_with('.') {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "bad sandbox key",
        ));
    }
    use std::os::unix::fs::PermissionsExt;
    mkdir_755(dir)?;
    let mut files: Vec<(&str, String)> = etc_files(key, hostadd, egress)
        .into_iter()
        .map(|(n, _, c)| (n, c))
        .collect();
    files.push((DMI_EMPTY, String::new()));
    for (n, c) in files {
        let p = dir.join(n);
        // explicit 0644: bind sources the sandbox reads must not depend on the node's umask (also heals a stale mode)
        let m644 = std::fs::Permissions::from_mode(0o644);
        if std::fs::read_to_string(&p).is_ok_and(|x| x == c) {
            // only when it differs: a foreign-owned file (node once ran as root) would EPERM
            if std::fs::metadata(&p)?.permissions().mode() & 0o777 != 0o644 {
                std::fs::set_permissions(&p, m644)?;
            }
            continue;
        }
        // unique tmp name: concurrent creates of one key must not share it
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let t = dir.join(format!(
            ".{n}.{}.{}.tmp",
            std::process::id(),
            SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        if let Err(e) = std::fs::write(&t, &c)
            .and_then(|_| std::fs::set_permissions(&t, m644))
            .and_then(|_| std::fs::rename(&t, &p))
        {
            let _ = std::fs::remove_file(&t);
            return Err(e);
        }
    }
    Ok(())
}

/// Host dir (in the node) mounted ro at /etc/ctcache; sibling of the cache store dir. Written by the agent (T6b).
pub fn pkgcache_cfg_dir(r: &NodeRecipe) -> std::path::PathBuf {
    let d = std::path::Path::new(&r.pkg_cache.dir);
    d.parent().unwrap_or(d).join("pkgcache-cfg")
}

/// Host dir mounted ro at /etc/ctcache when the cache is off (apt.conf with only the sandbox-user line).
pub fn aptroot_cfg_dir(r: &NodeRecipe) -> std::path::PathBuf {
    let d = std::path::Path::new(&r.pkg_cache.dir);
    d.parent().unwrap_or(d).join("aptroot-cfg")
}

/// apt.conf for cache-off sandboxes: capability-dropped sandboxes can't drop privileges to `_apt`.
pub fn aptroot_cfg_files() -> (String, String) {
    ("apt.conf".into(), "APT::Sandbox::User \"root\";\n".into())
}

/// Static config files the sandbox reads from /etc/ctcache (cargo.toml is bound at /.cargo/config.toml).
/// [GD] tool acceptance verified in T7.
pub fn pkgcache_cfg_files(port: u16) -> Vec<(String, String)> {
    let cargo = format!("[source.crates-io]\nreplace-with = \"ctcache\"\n\n[source.ctcache]\nregistry = \"sparse+http://ctcache:{port}/crates/index/\"\n");
    // APT::Sandbox::User root: apt's privilege drop (setgroups/seteuid) fails in capability-dropped sandboxes (T7 smoke)
    let apt = format!("APT::Sandbox::User \"root\";\nAcquire::http::Proxy::deb.debian.org \"http://ctcache:{port}/\";\nAcquire::http::Proxy::security.debian.org \"http://ctcache:{port}/\";\n");
    vec![("cargo.toml".into(), cargo), ("apt.conf".into(), apt)]
}
