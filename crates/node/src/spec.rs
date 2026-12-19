use crate::net::labels;
use crate::recipe::{NodeRecipe, Topology, GVISOR_RUNTIME};
use ctcommon::limits::validate_labels;
use ctcommon::{EgressPolicy, SandboxSpec};
use serde_json::{json, Value};

/// Translate a container-local bind-mount path (`state_dir/...`) to the corresponding host path
/// (`host_state_dir/...`) when running in `Topology::Sibling`. In `Topology::Nested`, returns `path` unchanged.
/// Paths containing `..` (`Component::ParentDir`) are never translated so results cannot escape `host_state_dir`.
pub fn translate_bind_path(r: &NodeRecipe, path: &std::path::Path) -> std::path::PathBuf {
    if r.topology == Topology::Sibling
        && !path
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        if let (Some(state_dir), Some(host_state_dir)) = (&r.state_dir, &r.host_state_dir) {
            if let Ok(rel) = path.strip_prefix(state_dir) {
                return if rel.as_os_str().is_empty() {
                    host_state_dir.clone()
                } else {
                    host_state_dir.join(rel)
                };
            }
        }
    }
    path.to_path_buf()
}

/// Hardened libpod SpecGenerator. Hardening is fixed here; nothing in `SandboxSpec` can loosen it.
/// /work is a named volume (never a host path).
/// Test helper: selects the runtime itself (gVisor when nothing is selectable). Production callers pass their own `sel`.
#[cfg(test)]
pub fn create_spec(s: &SandboxSpec, r: &NodeRecipe, net: &str, vol: &str) -> Value {
    let sel = select_runtime(r).unwrap_or(SelectedRuntime {
        name: GVISOR_RUNTIME.into(),
        oci: Some(GVISOR_RUNTIME.into()),
        level: ctcommon::isolation::IsolationLevel::Gvisor,
    });
    create_spec_with(s, r, net, vol, &sel)
}

pub fn create_spec_with(
    s: &SandboxSpec,
    r: &NodeRecipe,
    net: &str,
    vol: &str,
    sel: &SelectedRuntime,
) -> Value {
    let mut volumes = vec![json!({"Name": vol, "Dest": "/work", "Options": ["rw"]})];
    if let Some(ref dm) = s.data {
        assert!(
            ctcommon::storage::vol_id_ok(&dm.vol_id),
            "invalid data vol_id: must pass check_create first"
        );
        volumes.push(
            json!({"Name": format!("ctdata-{}", dm.vol_id), "Dest": "/data", "Options": ["rw"]}),
        );
    }
    let mut out = json!({
        "name": s.key,
        "image": s.image,
        "command": ["sleep", "infinity"],
        "labels": labels(&s.key, &s.labels, r),
        "cap_drop": ["ALL"],
        "no_new_privileges": true,
        "init": true,
        "stop_timeout": 10,
        // image VOLUMEs must not become anonymous volumes (bypass disk accounting)
        "image_volume_mode": "ignore",
        // P0 R1: the node image defaults to cgroups=disabled; limits need it enabled
        "cgroups_mode": "enabled",
        "netns": {"nsmode": "bridge"},
        "networks": {net: {}},
        "volumes": volumes,
        "resource_limits": resources(s),
        "r_limits": [{"type": "nofile", "hard": s.nofile, "soft": s.nofile}],
        "restart_policy": "no", // idle/TTL is server-driven
    });
    if !r.userns.is_empty() {
        let (mode, val) = r.userns.split_once(':').unwrap_or((r.userns.as_str(), ""));
        out["userns"] = json!({"nsmode": mode, "value": val});
        if mode == "auto" {
            // libpod ignores userns.value for auto (range sized from the image: uid 65534 = whole pool), so also send idmappings
            // shortcut: only `size=N` is forwarded; uidmapping/gidmapping options are not
            let size = val
                .split(',')
                .find_map(|o| o.strip_prefix("size=")?.parse::<u32>().ok());
            let mut opts = json!({});
            if let Some(n) = size {
                opts["Size"] = json!(n);
            }
            out["idmappings"] = json!({"AutoUserNs": true, "AutoUserNsOpts": opts});
        }
    }
    // tenants always get ct-runsc; a recipe may only pick another runtime for host tests
    // the caller selected once (select_runtime) and compares the created container against the same value
    if let Some(rt) = &sel.oci {
        out["oci_runtime"] = json!(rt);
    }
    // private IPC ns: host ipcns shares the node's /dev/shm across tenants
    out["ipcns"] = json!({"nsmode": "private"});
    // own UTS ns + hostname = the user-visible sandbox name (host utsns would show the node's hostname)
    out["utsns"] = json!({"nsmode": "private"});
    out["hostname"] = json!(sandbox_hostname(&s.key));
    // /tmp tmpfs sized to the memory limit (df shows the limit; writes count against sandbox memory)
    let mut mounts = vec![
        json!({"destination": "/tmp", "type": "tmpfs", "source": "tmpfs",
        "options": [format!("size={}", s.memory_bytes), "mode=1777", "nosuid", "nodev"]}),
    ];
    if let Some(d) = &r.toolchain_dir {
        let host_d = translate_bind_path(r, d);
        mounts.push(ro_bind("/opt/toolchains", &host_d.to_string_lossy()));
    }
    let mut env = serde_json::Map::new();
    let cache = r.pkg_cache.enabled && r.proxy_host.is_some();
    if s.egress == EgressPolicy::ProxyAllowlist {
        if let Some(h) = &r.proxy_host {
            let u = format!("http://{h}:{}", r.proxy_port);
            let np = if cache {
                "localhost,127.0.0.1,ctcache"
            } else {
                "localhost,127.0.0.1"
            };
            for (k, v) in [
                ("HTTPS_PROXY", &u),
                ("HTTP_PROXY", &u),
                ("https_proxy", &u),
                ("http_proxy", &u),
                ("NO_PROXY", &np.to_string()),
                ("no_proxy", &np.to_string()),
            ] {
                env.insert(k.into(), json!(v));
            }
        }
    }
    if cache {
        // both egress kinds use the cache (Q2); only enabled routes get their env/mount
        // sources are per-sandbox copies (write_cfgs): a shared host dir would make df show the node disk
        let cfg = etc_dir(r, &s.key).join("ctcache");
        let base = format!("http://ctcache:{}", r.pkg_cache.port);
        let on = |n: &str| r.pkg_cache.routes.iter().any(|x| x == n);
        let mut set = |k: &str, v: String| {
            env.insert(k.into(), json!(v));
        };
        if on("npm") {
            set("npm_config_registry", format!("{base}/npm/"));
        }
        if on("pypi") {
            set("PIP_INDEX_URL", format!("{base}/pypi/simple/"));
            set("PIP_TRUSTED_HOST", format!("ctcache:{}", r.pkg_cache.port));
            set("UV_DEFAULT_INDEX", format!("{base}/pypi/simple/"));
            set("UV_INDEX_URL", format!("{base}/pypi/simple/"));
        }
        if on("pbs") {
            set("UV_PYTHON_INSTALL_MIRROR", format!("{base}/pbs"));
        }
        if on("node") {
            for k in [
                "NVM_NODEJS_ORG_MIRROR",
                "FNM_NODE_DIST_MIRROR",
                "MISE_NODE_MIRROR_URL",
            ] {
                set(k, format!("{base}/node/dist"));
            }
        }
        if on("apt") {
            set("APT_CONFIG", "/etc/ctcache/apt.conf".into());
        }
        if on("go") {
            set("GOPROXY", format!("{base}/go,direct"));
        }
        let host_cfg = translate_bind_path(r, &cfg);
        mounts.push(ro_bind("/etc/ctcache", &host_cfg.to_string_lossy()));
        if on("crates") {
            mounts.push(ro_bind(
                "/.cargo/config.toml",
                &host_cfg.join("cargo.toml").to_string_lossy(),
            ));
        }
        out["hostadd"] = json!([format!(
            "ctcache:{}",
            r.proxy_host.as_deref().unwrap_or_default()
        )]);
    }
    // apt not covered by the cache config: still give it its root sandbox user (no proxy lines).
    // Only when the node wrote the file, else podman would refuse the bind mount of a missing dir.
    if !(cache && r.pkg_cache.routes.iter().any(|x| x == "apt")) {
        let d = aptroot_cfg_dir(r);
        if d.join("apt.conf").exists() {
            env.insert("APT_CONFIG".into(), json!("/etc/ctaptroot/apt.conf"));
            let host_apt = translate_bind_path(r, &etc_dir(r, &s.key).join("ctaptroot"));
            mounts.push(ro_bind("/etc/ctaptroot", &host_apt.to_string_lossy()));
        } else {
            static WARNED: std::sync::Once = std::sync::Once::new();
            WARNED.call_once(|| {
                tracing::warn!(
                    "aptroot cfg missing ({}): apt may fail in sandboxes",
                    d.display()
                )
            });
        }
    }
    for (dest, src) in &r.ext_ro_mounts {
        let host_src = translate_bind_path(r, src);
        mounts.push(ro_bind(dest, &host_src.to_string_lossy()));
    }
    for (k, v) in &r.ext_env {
        env.entry(k.clone()).or_insert_with(|| json!(v));
    }
    if let Some(ref gui) = s.gui {
        if sel.name == "crun" && s.key.starts_with("l-") {
            if gui.wayland_socket.is_some() || gui.pipewire_socket.is_some() {
                env.insert("XDG_RUNTIME_DIR".into(), json!("/run/ctnode-gui"));
            }
            if let Some(ref sock) = gui.wayland_socket {
                mounts.push(rw_bind("/run/ctnode-gui/wayland-0", sock));
                env.insert("WAYLAND_DISPLAY".into(), json!("wayland-0"));
            }
            if let Some(ref sock) = gui.pipewire_socket {
                mounts.push(rw_bind("/run/ctnode-gui/pipewire-0", sock));
            }
            if gui.fonts_ro {
                mounts.push(ro_bind("/usr/share/fonts", "/usr/share/fonts"));
            }
            if gui.dri_render {
                out["devices"] = json!([{"path": "/dev/dri/renderD128"}]);
            }
            if let Some(shm) = gui.shm_size_bytes {
                out["shm_size"] = json!(shm);
            }
        }
    }
    if !mounts.is_empty() {
        out["mounts"] = json!(mounts);
    }
    if !env.is_empty() {
        out["env"] = Value::Object(env);
    }
    out
}

/// Runtime for tenant sandboxes: always `GVISOR_RUNTIME`, except host tests (`allow_crun_for_tests`) which use the recipe's `oci_runtime`.
/// Registry key is `u<owner>-<name>`; the hostname is `<name>` as an RFC 1123 label (<= 63, [a-z0-9-], no edge '-'), else "sandbox".
fn sandbox_hostname(key: &str) -> String {
    let name = match key.strip_prefix('u').and_then(|k| k.split_once('-')) {
        Some((id, n)) if !id.is_empty() && id.bytes().all(|b| b.is_ascii_digit()) => n,
        _ => key,
    };
    let s: String = name
        .to_ascii_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .take(63)
        .collect();
    let s = s.trim_matches('-');
    if s.is_empty() {
        "sandbox".into()
    } else {
        s.into()
    }
}

/// Result of runtime selection: the runtime and the level verified for exactly that runtime.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SelectedRuntime {
    pub name: String,
    /// Value for libpod `oci_runtime`: an ext runtime's verified 0500 copy path (never the ext-dir original); `None` = podman default (host tests).
    pub oci: Option<String>,
    pub level: ctcommon::isolation::IsolationLevel,
}

impl SelectedRuntime {
    /// Below gVisor: the container gets `ct.unsafe=<name>` and an audit line.
    pub fn is_unsafe(&self) -> bool {
        self.level < ctcommon::isolation::IsolationLevel::Gvisor
    }
}

/// Runtime for a create: first of `runtime_prefs` that is (a) a registry runtime verified >= `min_isolation`, or (b) `ct-runsc` while
/// `gvisor_ready`. Host tests (`allow_crun_for_tests`) use the recipe's `oci_runtime`; owner `allow_unsafe=["crun"]` is the last resort.
/// Nothing fits -> `isolation_below_floor` (fail closed).
pub fn select_runtime(r: &NodeRecipe) -> Result<SelectedRuntime, String> {
    use ctcommon::isolation::IsolationLevel as L;
    if r.allow_crun_for_tests {
        return Ok(SelectedRuntime {
            name: r.oci_runtime.clone().unwrap_or_else(|| "crun".into()),
            oci: r.oci_runtime.clone(),
            level: L::None,
        });
    }
    for p in &r.runtime_prefs {
        // shortcut: a runtime with args cannot be passed by path alone (podman takes no args for an absolute --runtime), so it is never picked
        if r.ext_runtimes
            .iter()
            .any(|x| &x.name == p && !x.args.is_empty())
        {
            tracing::warn!("runtime skipped: {p} (args not supported yet)");
        }
        if let Some(x) = r
            .ext_runtimes
            .iter()
            .find(|x| &x.name == p && x.args.is_empty() && x.verified >= r.min_isolation)
        {
            return Ok(SelectedRuntime {
                name: x.name.clone(),
                oci: Some(x.path.to_string_lossy().into_owned()),
                level: x.verified,
            });
        }
        if p == GVISOR_RUNTIME && r.gvisor_ready && L::Gvisor >= r.min_isolation {
            return Ok(SelectedRuntime {
                name: GVISOR_RUNTIME.into(),
                oci: Some(GVISOR_RUNTIME.into()),
                level: L::Gvisor,
            });
        }
    }
    // only the literal "crun": the recipe's oci_runtime never picks the binary here
    if r.allow_unsafe_crun {
        return Ok(SelectedRuntime {
            name: "crun".into(),
            oci: Some("crun".into()),
            level: L::None,
        });
    }
    Err("isolation_below_floor".into())
}

/// Label `ct.unsafe=<runtime>` on a spec whose runtime isolates below gVisor. Returns true when the label was set.
pub fn mark_unsafe(cs: &mut Value, sel: &SelectedRuntime) -> bool {
    if sel.is_unsafe() {
        cs["labels"]["ct.unsafe"] = json!(sel.name);
    }
    sel.is_unsafe()
}

/// Runtimes a start/restart may run under right now (fail closed: empty = nothing may start). Unlike `select_runtime`
/// this is a set, not the single create-time choice: an existing container is judged against the policy at start time.
pub fn allowed_runtimes(r: &NodeRecipe) -> Vec<String> {
    use ctcommon::isolation::IsolationLevel as L;
    let mut v = Vec::new();
    if r.gvisor_ready && L::Gvisor >= r.min_isolation {
        v.push(GVISOR_RUNTIME.to_string());
    }
    for x in r
        .ext_runtimes
        .iter()
        .filter(|x| x.args.is_empty() && x.verified >= r.min_isolation)
    {
        v.push(x.path.to_string_lossy().into_owned());
    }
    if r.allow_unsafe_crun {
        v.push("crun".into());
    }
    if r.allow_crun_for_tests {
        if let Some(o) = &r.oci_runtime {
            v.push(o.clone());
        }
    }
    v
}

/// Podman runtime value of the selected runtime (None when nothing is selected or the host default applies).
pub fn tenant_runtime(r: &NodeRecipe) -> Option<String> {
    select_runtime(r).ok().and_then(|s| s.oci)
}

pub(crate) fn ro_bind(dest: &str, src: &str) -> Value {
    json!({"destination": dest, "source": src, "type": "bind", "options": ["ro", "nosuid", "nodev"]})
}

fn rw_bind(dest: &str, src: &str) -> Value {
    json!({"destination": dest, "source": src, "type": "bind", "options": ["rw", "nosuid", "nodev"]})
}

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
const INIT_CANDIDATES: [&str; 5] = [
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

/// cpu.weight mapped to cgroup-v1 style shares (1024 <-> weight 100), clamped to podman's 2..=262144.
pub fn shares(weight: u32) -> u64 {
    (weight as u64 * 1024 / 100).clamp(2, 262_144)
}

/// Floor for the pids limit. runsc's native cgroup also counts sentry threads (G0c): a limit <= 32 never
/// starts the sandbox, so we use a 128 floor. Reaching the cap kills the sandbox (fail-safe: no guest-visible fork errors).
pub const MIN_PIDS: u32 = 128;

pub fn effective_pids(requested: u32) -> u32 {
    requested.max(MIN_PIDS)
}

/// Swap a sandbox may use. Local (self-host, key `l-*`) sandboxes never get swap, even if a path skipped
/// `check_caps` (defence in depth, ctmgr-0011); hosted sandboxes keep their plan's swap.
fn swap_allowed(s: &SandboxSpec) -> u64 {
    if s.key.starts_with("l-") {
        0
    } else {
        s.swap_bytes
    }
}

/// libpod LinuxResources. libpod swap is memory+swap total.
/// No memory.high (`unified`) for any runtime: measured on gVisor, memory.high + an anon hog throttles the sentry forever
/// (oom_kill 0, exec hangs >3 min); without it the sandbox is OOM-killed in ~15 s and page cache (dd 800M) is fine.
/// See docs/superpowers/specs/2026-12-08-gvisor-memory-high-results.md.
pub fn resources(s: &SandboxSpec) -> Value {
    let mut cpu = json!({
        "quota": (s.cpus * 100_000.0).round() as i64,
        "period": 100_000,
        "shares": shares(s.cpu_weight),
    });
    if let Some(ref cpus) = s.cpuset_cpus {
        cpu["cpus"] = json!(cpus);
    }
    let mut out = json!({
        "cpu": cpu,
        "memory": {"limit": s.memory_bytes, "swap": s.memory_bytes + swap_allowed(s)},
        "pids": {"limit": effective_pids(s.pids)},
    });
    if let Some(w) = s.io_weight {
        out["blockIO"] = json!({"weight": w});
    }
    out
}

/// Everything `create` verifies before touching podman (fail-closed).
pub fn check_create(s: &SandboxSpec, r: &NodeRecipe) -> Result<(), String> {
    validate_labels(&s.labels)?;
    if !(s.cpus.is_finite() && s.cpus > 0.0) || s.memory_bytes == 0 || s.pids == 0 {
        return Err("cpus, memory and pids must be > 0".into());
    }
    if let Some(ref cs) = s.cpuset_cpus {
        ctcommon::validate_cpuset_cpus(cs)?;
    }
    if let Some(w) = s.io_weight {
        ctcommon::validate_io_weight(w)?;
    }
    if let Some(n) = s.nice {
        ctcommon::validate_nice(n)?;
    }
    if s.egress == EgressPolicy::Direct && !r.direct_egress_ready {
        return Err("direct egress not enabled on this node".into());
    }
    let sel = select_runtime(r)?;
    if s.gui.is_some() {
        s.validate()?;
        if !s.key.starts_with("l-") {
            return Err("gui capability is only allowed for local sandboxes (l-*)".into());
        }
        if sel.name != "crun" {
            return Err(format!(
                "gui capability requires crun runtime (got {}); gVisor and other runtimes are not supported",
                sel.name
            ));
        }
    }
    if r.userns.is_empty() && !r.allow_shared_userns_for_tests {
        return Err("node userns not configured".into());
    }
    if let Some(ref dm) = s.data {
        if !ctcommon::storage::vol_id_ok(&dm.vol_id) {
            return Err("invalid data vol_id".into());
        }
    }
    check_cgroups(s, r)
}

/// cgroup files a spec needs that this node cannot enforce -> refuse instead of running unlimited.
pub fn check_cgroups(s: &SandboxSpec, r: &NodeRecipe) -> Result<(), String> {
    // memory.swap.max always needed: resources() always sets swap (swap == memory is the hard RAM cap)
    let _ = s;
    if tenant_runtime(r).as_deref() == Some(GVISOR_RUNTIME)
        && r.probe_unsupported.iter().any(|u| u == "cpuset")
    {
        return Err("node cannot enforce cpuset (required by gvisor)".into());
    }
    // probe findings always reject; the operator list cannot suppress them
    if let Some(n) = r.probe_unsupported.iter().find(|n| *n != "cpuset") {
        return Err(format!("node cannot enforce {n}"));
    }
    for n in [
        "cpu.max",
        "cpu.weight",
        "memory.max",
        "pids.max",
        "memory.swap.max",
    ] {
        if r.cgroup_unsupported.iter().any(|u| u == n) {
            return Err(format!("node cannot enforce {n}"));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn gui_rejected_on_gvisor_fail_closed() {
        let mut s = sp(EgressPolicy::ProxyAllowlist);
        s.key = "l-gui".into();
        s.gui = Some(ctcommon::GuiSpec {
            wayland_socket: Some("/run/user/1000/wayland-0".into()),
            pipewire_socket: None,
            dri_render: false,
            fonts_ro: true,
            shm_size_bytes: Some(64 << 20),
        });
        let gvisor_recipe = NodeRecipe {
            gvisor_ready: true,
            ..NodeRecipe::default()
        };
        let err = check_create(&s, &gvisor_recipe).unwrap_err();
        assert!(
            err.contains("gVisor") && err.contains("crun"),
            "unexpected err: {err}"
        );

        // Server-owned sandbox (non l-*) rejected even on crun
        let mut server_s = s.clone();
        server_s.key = "u1-gui".into();
        assert!(check_create(&server_s, &ready())
            .unwrap_err()
            .contains("local sandboxes"));

        // shm_size_bytes > memory_bytes rejected
        let mut big_shm = s.clone();
        big_shm.gui.as_mut().unwrap().shm_size_bytes = Some(1 << 30); // > 512 MiB
        assert!(check_create(&big_shm, &ready()).is_err());

        // Invalid GuiSpec also rejected on crun
        s.gui.as_mut().unwrap().wayland_socket = Some("/run/user/1000/podman/podman.sock".into());
        assert!(check_create(&s, &ready()).is_err());
    }

    #[test]
    fn gui_spec_generator_mounts_env_devices_on_crun() {
        let mut s = sp(EgressPolicy::ProxyAllowlist);
        s.key = "l-gui".into();
        s.gui = Some(ctcommon::GuiSpec {
            wayland_socket: Some("/run/user/1000/wayland-0".into()),
            pipewire_socket: Some("/run/user/1000/pipewire-0".into()),
            dri_render: true,
            fonts_ro: true,
            shm_size_bytes: Some(128 << 20),
        });
        let r = ready();
        check_create(&s, &r).unwrap();
        let sel = select_runtime(&r).unwrap();
        let spec = create_spec_with(&s, &r, "net0", "vol0", &sel);

        let mounts = spec["mounts"].as_array().unwrap();
        assert!(mounts.iter().any(|m| {
            m["destination"] == "/run/ctnode-gui/wayland-0"
                && m["source"] == "/run/user/1000/wayland-0"
                && m["options"].as_array().unwrap().contains(&json!("rw"))
        }));
        assert!(mounts.iter().any(|m| {
            m["destination"] == "/run/ctnode-gui/pipewire-0"
                && m["source"] == "/run/user/1000/pipewire-0"
                && m["options"].as_array().unwrap().contains(&json!("rw"))
        }));
        assert!(mounts.iter().any(|m| {
            m["destination"] == "/usr/share/fonts"
                && m["source"] == "/usr/share/fonts"
                && m["options"].as_array().unwrap().contains(&json!("ro"))
        }));
        assert_eq!(spec["env"]["XDG_RUNTIME_DIR"], json!("/run/ctnode-gui"));
        assert_eq!(spec["env"]["WAYLAND_DISPLAY"], json!("wayland-0"));
        assert_eq!(spec["devices"], json!([{"path": "/dev/dri/renderD128"}]));
        assert_eq!(spec["shm_size"], json!(128u64 << 20));

        // pipewire-only still sets XDG_RUNTIME_DIR without WAYLAND_DISPLAY
        s.gui.as_mut().unwrap().wayland_socket = None;
        let pw_spec = create_spec_with(&s, &r, "net0", "vol0", &sel);
        assert_eq!(pw_spec["env"]["XDG_RUNTIME_DIR"], json!("/run/ctnode-gui"));
        assert!(pw_spec["env"].get("WAYLAND_DISPLAY").is_none());
    }

    #[test]
    fn resources_maps_cpuset_and_io_weight() {
        let mut s = sp(EgressPolicy::ProxyAllowlist);
        let r0 = resources(&s);
        assert!(r0["cpu"].get("cpus").is_none());
        assert!(r0.get("blockIO").is_none());
        s.cpuset_cpus = Some("0-1,3".into());
        s.io_weight = Some(500);
        let r1 = resources(&s);
        assert_eq!(r1["cpu"]["cpus"], json!("0-1,3"));
        assert_eq!(r1["blockIO"]["weight"], json!(500));
        assert!(check_create(&s, &ready()).is_ok());
        s.cpuset_cpus = Some("bad!".into());
        assert!(check_create(&s, &ready()).is_err());
        s.cpuset_cpus = None;
        s.io_weight = Some(0);
        assert!(check_create(&s, &ready()).is_err());
        s.io_weight = None;
        s.nice = Some(20);
        assert!(check_create(&s, &ready()).is_err());
    }

    #[test]
    fn pids_floor_boundaries() {
        use super::{effective_pids, MIN_PIDS};
        for (req, want) in [
            (0, 128),
            (1, 128),
            (32, 128),
            (127, 128),
            (128, 128),
            (129, 129),
            (512, 512),
        ] {
            assert_eq!(effective_pids(req), want, "pids {req}");
        }
        assert_eq!(MIN_PIDS, 128);
    }

    use super::*;

    fn sp(egress: EgressPolicy) -> SandboxSpec {
        // via serde so the test is independent of SandboxSpec's optional fields
        serde_json::from_value(
            json!({"key": "u1-a", "image": "alpine", "cpus": 0.5, "cpu_weight": 50,
            "memory_bytes": 536870912u64, "swap_bytes": 1073741824u64, "pids": 512, "nofile": 4096,
            "disk_bytes": 2147483648u64, "egress": egress, "labels": {}}),
        )
        .unwrap()
    }

    fn ready() -> NodeRecipe {
        NodeRecipe {
            direct_egress_ready: true,
            allow_crun_for_tests: true,
            ..NodeRecipe::default()
        }
    }

    #[test]
    fn create_rejects_reserved_labels() {
        let mut s = sp(EgressPolicy::ProxyAllowlist);
        s.labels.insert("ct.test.run".into(), "x".into());
        s.labels.insert("app".into(), "y".into());
        assert!(check_create(&s, &ready()).is_ok());
        s.labels.insert("ct.managed".into(), "false".into());
        assert!(check_create(&s, &ready()).is_err());
    }

    #[test]
    fn create_rejects_direct_unless_ready() {
        let s = sp(EgressPolicy::Direct);
        let crun = NodeRecipe {
            allow_crun_for_tests: true,
            ..NodeRecipe::default()
        };
        assert!(check_create(&s, &crun)
            .unwrap_err()
            .contains("direct egress"));
        assert!(check_create(&s, &ready()).is_ok());
        // free plan needs no direct-egress readiness
        assert!(check_create(&sp(EgressPolicy::ProxyAllowlist), &crun).is_ok());
    }

    #[test]
    fn create_rejects_empty_userns_unless_test_flag() {
        let s = sp(EgressPolicy::ProxyAllowlist);
        assert_eq!(NodeRecipe::default().userns, "auto:size=1024");
        let mut r = NodeRecipe {
            userns: String::new(),
            allow_crun_for_tests: true,
            ..NodeRecipe::default()
        };
        assert!(check_create(&s, &r).unwrap_err().contains("userns"));
        r.allow_shared_userns_for_tests = true;
        assert!(check_create(&s, &r).is_ok());
    }

    #[test]
    fn caller_cannot_set_the_node_written_cap_labels() {
        for k in ["ct.cap.cpus", "ct.cap.mem", "ct.cap.disk", "ct.owner"] {
            let mut s = sp(EgressPolicy::ProxyAllowlist);
            s.labels.insert(k.into(), "1".into());
            assert!(check_create(&s, &ready()).is_err(), "{k}");
        }
    }

    #[test]
    fn guard_rejects_bad_limits() {
        let r = ready();
        for (k, v) in [
            ("cpus", json!(0.0)),
            ("cpus", json!(-1.0)),
            ("memory_bytes", json!(0)),
            ("pids", json!(0)),
        ] {
            let mut j = serde_json::to_value(sp(EgressPolicy::ProxyAllowlist)).unwrap();
            j[k] = v;
            let s: SandboxSpec = serde_json::from_value(j).unwrap();
            assert!(check_create(&s, &r).is_err(), "{k}");
        }
        let mut s = sp(EgressPolicy::ProxyAllowlist);
        s.cpus = f64::NAN;
        assert!(check_create(&s, &r).is_err());
    }

    #[test]
    fn spec_no_proxy_for_free() {
        let mut r = NodeRecipe {
            proxy_host: Some("10.89.0.1".into()),
            ..NodeRecipe::default()
        };
        r.pkg_cache.enabled = false; // cache env tested separately
        let s = create_spec(&sp(EgressPolicy::ProxyAllowlist), &r, "n", "v");
        assert_eq!(s["env"]["NO_PROXY"], json!("localhost,127.0.0.1"));
        assert_eq!(s["env"]["no_proxy"], json!("localhost,127.0.0.1"));
    }

    #[test]
    fn spec_hardening() {
        let s = create_spec(
            &sp(EgressPolicy::Direct),
            &NodeRecipe::default(),
            "ctn-u1-a",
            "ctv-u1-a",
        );
        assert_eq!(s["cap_drop"], json!(["ALL"]));
        assert_eq!(s["no_new_privileges"], json!(true));
        assert_eq!(s["init"], json!(true));
        assert_eq!(s["cgroups_mode"], json!("enabled"));
        assert_eq!(s["restart_policy"], json!("no"));
        assert_eq!(
            s["volumes"],
            json!([{"Name": "ctv-u1-a", "Dest": "/work", "Options": ["rw"]}])
        );
        assert_eq!(
            s["mounts"].as_array().unwrap().len(),
            1,
            "only the /tmp tmpfs, no host bind"
        );
        for k in ["privileged", "devices", "cap_add", "image_volumes"] {
            assert!(s.get(k).is_none(), "{k}");
        }
        assert_eq!(s["netns"]["nsmode"], json!("bridge"));
        assert_eq!(s["networks"], json!({"ctn-u1-a": {}}));
        assert_eq!(s["labels"]["ct.managed"], json!("true"));
    }

    #[test]
    fn spec_runtime_from_recipe() {
        let mut r = NodeRecipe {
            userns: String::new(),
            allow_crun_for_tests: true,
            ..NodeRecipe::default()
        };
        let s = create_spec(&sp(EgressPolicy::Direct), &r, "n", "v");
        assert!(
            s.get("oci_runtime").is_none()
                && s.get("runtime_flags").is_none()
                && s.get("userns").is_none()
        );
        r.oci_runtime = Some("custom".into());
        r.userns = "auto:size=1024".into();
        let s = create_spec(&sp(EgressPolicy::Direct), &r, "n", "v");
        assert_eq!(s["oci_runtime"], json!("custom"));
        // production: recipe cannot pick the runtime, tenants always get ct-runsc
        r.allow_crun_for_tests = false;
        let s = create_spec(&sp(EgressPolicy::Direct), &r, "n", "v");
        assert_eq!(s["oci_runtime"], json!(GVISOR_RUNTIME));
        assert!(
            s.get("runtime_flags").is_none(),
            "flags live in runsc-ct, never in the spec"
        );
        assert_eq!(s["userns"], json!({"nsmode": "auto", "value": "size=1024"}));
        // libpod ignores userns.value for auto: the size must also go via idmappings or storage sizes it from the image
        assert_eq!(s["idmappings"]["AutoUserNs"], json!(true));
        assert_eq!(s["idmappings"]["AutoUserNsOpts"]["Size"], json!(1024));
        r.userns = "auto".into();
        let s = create_spec(&sp(EgressPolicy::Direct), &r, "n", "v");
        assert_eq!(s["idmappings"]["AutoUserNs"], json!(true));
        assert!(s["idmappings"]["AutoUserNsOpts"].get("Size").is_none());
        for m in ["host", "keep-id", ""] {
            r.userns = m.into();
            let s = create_spec(&sp(EgressPolicy::Direct), &r, "n", "v");
            assert!(s.get("idmappings").is_none(), "{m}");
        }
    }

    #[test]
    fn spec_never_sets_memory_high() {
        // measured (docs/superpowers/specs/2026-12-08-gvisor-memory-high-results.md): memory.high + anon hog hangs a gVisor sandbox
        // (throttled forever, oom_kill 0); without it the sandbox is OOM-killed in ~15 s. So no runtime gets `unified`.
        let s = sp(EgressPolicy::Direct);
        for rt in [None, Some("crun"), Some(GVISOR_RUNTIME)] {
            let r = NodeRecipe {
                allow_crun_for_tests: true,
                oci_runtime: rt.map(Into::into),
                ..NodeRecipe::default()
            };
            let spec = create_spec(&s, &r, "n", "v");
            assert!(
                spec["resource_limits"].get("unified").is_none(),
                "{rt:?}: {spec}"
            );
            assert_eq!(
                spec["resource_limits"]["memory"]["limit"],
                json!(512u64 << 20)
            );
        }
        let d = create_spec(&s, &NodeRecipe::default(), "n", "v");
        assert!(d["resource_limits"].get("unified").is_none(), "{d}");
    }

    #[test]
    fn local_key_swap_forced_zero_in_resources() {
        let mut l = sp(EgressPolicy::Direct);
        l.key = "l-a".into();
        l.swap_bytes = 1 << 30;
        let v = create_spec(&l, &NodeRecipe::default(), "n", "v");
        assert_eq!(
            v["resource_limits"]["memory"]["swap"], v["resource_limits"]["memory"]["limit"],
            "swap == memory means no swap"
        );
    }

    #[test]
    fn spec_swap_and_weight() {
        let s = create_spec(&sp(EgressPolicy::Direct), &NodeRecipe::default(), "n", "v");
        assert_eq!(s["resource_limits"]["memory"]["limit"], json!(512u64 << 20));
        assert_eq!(
            s["resource_limits"]["memory"]["swap"],
            json!((512u64 << 20) + (1u64 << 30))
        );
        let mut z = sp(EgressPolicy::Direct);
        z.swap_bytes = 0;
        let s0 = create_spec(&z, &NodeRecipe::default(), "n", "v");
        assert_eq!(s0["resource_limits"]["memory"]["swap"], json!(512u64 << 20)); // swap_bytes=0 -> swap == memory
        assert_eq!(s["resource_limits"]["cpu"]["quota"], json!(50000));
        assert_eq!(s["resource_limits"]["cpu"]["shares"], json!(512));
        assert_eq!(s["resource_limits"]["pids"]["limit"], json!(512));
        assert_eq!(shares(1), 10);
        assert_eq!(shares(10000), 102400);
    }

    #[test]
    fn spec_proxy_env_only_for_free() {
        let mut r = NodeRecipe::default();
        r.pkg_cache.enabled = false; // cache env tested separately
        assert!(create_spec(&sp(EgressPolicy::ProxyAllowlist), &r, "n", "v")
            .get("env")
            .is_none());
        r.proxy_host = Some("10.89.0.1".into());
        let s = create_spec(&sp(EgressPolicy::ProxyAllowlist), &r, "n", "v");
        assert_eq!(s["env"]["HTTPS_PROXY"], json!("http://10.89.0.1:3128"));
        assert!(create_spec(&sp(EgressPolicy::Direct), &r, "n", "v")
            .get("env")
            .is_none());
    }

    fn cached() -> NodeRecipe {
        let mut r = NodeRecipe {
            proxy_host: Some("10.89.0.1".into()),
            toolchain_dir: Some("/tc".into()),
            ..NodeRecipe::default()
        };
        r.pkg_cache.enabled = true;
        r
    }

    const ALL_ENV: [&str; 10] = [
        "npm_config_registry",
        "PIP_INDEX_URL",
        "PIP_TRUSTED_HOST",
        "UV_DEFAULT_INDEX",
        "UV_INDEX_URL",
        "UV_PYTHON_INSTALL_MIRROR",
        "NVM_NODEJS_ORG_MIRROR",
        "FNM_NODE_DIST_MIRROR",
        "MISE_NODE_MIRROR_URL",
        "APT_CONFIG",
    ];

    #[test]
    fn spec_pkg_cache_env_hosts_noproxy() {
        let s = create_spec(&sp(EgressPolicy::ProxyAllowlist), &cached(), "n", "v");
        assert_eq!(s["hostadd"], json!(["ctcache:10.89.0.1"]));
        for k in ALL_ENV {
            assert!(s["env"].get(k).is_some(), "{k}");
        }
        assert_eq!(
            s["env"]["npm_config_registry"],
            json!("http://ctcache:3129/npm/")
        );
        assert_eq!(s["env"]["APT_CONFIG"], json!("/etc/ctcache/apt.conf"));
        assert_eq!(s["env"]["NO_PROXY"], json!("localhost,127.0.0.1,ctcache"));
        assert_eq!(s["env"]["no_proxy"], json!("localhost,127.0.0.1,ctcache"));
        assert_eq!(s["env"]["HTTPS_PROXY"], json!("http://10.89.0.1:3128"));
        assert_eq!(s["env"]["http_proxy"], json!("http://10.89.0.1:3128"));
    }

    #[test]
    fn spec_pkg_cache_direct_gets_cache_env_not_proxy() {
        let s = create_spec(&sp(EgressPolicy::Direct), &cached(), "n", "v");
        assert_eq!(s["hostadd"], json!(["ctcache:10.89.0.1"]));
        for k in ALL_ENV {
            assert!(s["env"].get(k).is_some(), "{k}");
        }
        assert!(s["env"].get("HTTPS_PROXY").is_none() && s["env"].get("NO_PROXY").is_none());
    }

    #[test]
    fn spec_pkg_cache_disabled_route_has_no_env() {
        let mut r = cached();
        r.pkg_cache.routes = vec!["npm".into(), "apt".into()];
        let s = create_spec(&sp(EgressPolicy::ProxyAllowlist), &r, "n", "v");
        assert!(
            s["env"].get("npm_config_registry").is_some() && s["env"].get("APT_CONFIG").is_some()
        );
        for k in [
            "PIP_INDEX_URL",
            "UV_DEFAULT_INDEX",
            "UV_PYTHON_INSTALL_MIRROR",
            "NVM_NODEJS_ORG_MIRROR",
        ] {
            assert!(s["env"].get(k).is_none(), "{k}");
        }
        // crates off -> no cargo mount
        let dests: Vec<_> = s["mounts"]
            .as_array()
            .unwrap()
            .iter()
            .map(|m| m["destination"].clone())
            .collect();
        assert!(!dests.contains(&json!("/.cargo/config.toml")));
        assert!(dests.contains(&json!("/etc/ctcache")));
    }

    #[test]
    fn spec_pkg_cache_mounts_merge_ro() {
        let s = create_spec(&sp(EgressPolicy::ProxyAllowlist), &cached(), "n", "v");
        let m = s["mounts"].as_array().unwrap();
        let find = |d: &str| {
            m.iter()
                .find(|x| x["destination"] == json!(d))
                .unwrap_or_else(|| panic!("{d}"))
        };
        assert_eq!(find("/opt/toolchains")["source"], json!("/tc"));
        assert_eq!(
            find("/etc/ctcache")["source"],
            json!("/var/lib/containers/ctnode/sandbox-etc/u1-a/ctcache")
        );
        assert_eq!(
            find("/.cargo/config.toml")["source"],
            json!("/var/lib/containers/ctnode/sandbox-etc/u1-a/ctcache/cargo.toml")
        );
        assert_eq!(m.len(), 4, "3 ro binds + /tmp tmpfs");
        for x in m.iter().filter(|x| x["destination"] != json!("/tmp")) {
            assert!(
                x["options"].as_array().unwrap().contains(&json!("ro")),
                "{x}"
            );
        }
        // no toolchain: still the two cache mounts
        let mut r = cached();
        r.toolchain_dir = None;
        assert_eq!(
            create_spec(&sp(EgressPolicy::Direct), &r, "n", "v")["mounts"]
                .as_array()
                .unwrap()
                .len(),
            3
        );
    }

    #[test]
    fn spec_private_ipc_and_sized_tmp() {
        // host ipcns would share the node's /dev/shm across tenants; /tmp tmpfs must show the memory limit
        for r in [
            NodeRecipe::default(),
            NodeRecipe {
                gvisor_ready: true,
                ..NodeRecipe::default()
            },
        ] {
            let sp = sp(EgressPolicy::Direct);
            let s = create_spec(&sp, &r, "n", "v");
            assert_eq!(s["ipcns"], json!({"nsmode": "private"}));
            let m = s["mounts"]
                .as_array()
                .unwrap()
                .iter()
                .find(|x| x["destination"] == json!("/tmp"))
                .unwrap();
            assert_eq!(m["type"], json!("tmpfs"));
            assert_eq!(m["source"], json!("tmpfs"));
            let o = m["options"].as_array().unwrap();
            for x in [
                format!("size={}", sp.memory_bytes),
                "mode=1777".into(),
                "nosuid".into(),
                "nodev".into(),
            ] {
                assert!(o.contains(&json!(x)), "{x}");
            }
        }
    }

    #[test]
    fn spec_pkg_cache_disabled_changes_nothing() {
        let mut r = cached();
        r.pkg_cache.enabled = false;
        let s = create_spec(&sp(EgressPolicy::ProxyAllowlist), &r, "n", "v");
        assert!(s.get("hostadd").is_none());
        assert_eq!(s["env"].as_object().unwrap().len(), 6);
        assert_eq!(s["env"]["NO_PROXY"], json!("localhost,127.0.0.1"));
        assert_eq!(s["mounts"].as_array().unwrap().len(), 2);
        assert!(create_spec(&sp(EgressPolicy::Direct), &r, "n", "v")
            .get("env")
            .is_none());
        // no proxy_host (gateway unknown) -> cache not wired either
        let mut r = cached();
        r.proxy_host = None;
        let s = create_spec(&sp(EgressPolicy::Direct), &r, "n", "v");
        assert!(s.get("env").is_none() && s.get("hostadd").is_none());
    }

    #[test]
    fn spec_cache_off_missing_aptroot_file_adds_nothing() {
        let tmp = tempfile::tempdir().unwrap();
        let mut r = cached();
        r.pkg_cache.dir = tmp.path().join("pkgcache").to_string_lossy().into();
        r.pkg_cache.enabled = false;
        for e in [EgressPolicy::Direct, EgressPolicy::ProxyAllowlist] {
            let s = create_spec(&sp(e), &r, "n", "v");
            assert!(s.get("env").is_none_or(|e| e.get("APT_CONFIG").is_none()));
            let dests: Vec<_> = s["mounts"]
                .as_array()
                .unwrap()
                .iter()
                .map(|m| m["destination"].clone())
                .collect();
            assert!(
                !dests.contains(&json!("/etc/ctcache"))
                    && !dests.contains(&json!("/etc/ctaptroot"))
            );
        }
    }

    #[test]
    fn spec_cache_on_apt_route_off_uses_aptroot_no_proxy() {
        let tmp = tempfile::tempdir().unwrap();
        let mut r = cached();
        r.pkg_cache.dir = tmp.path().join("pkgcache").to_string_lossy().into();
        r.pkg_cache.routes = vec!["npm".into()];
        let cfg = tmp.path().join("aptroot-cfg");
        std::fs::create_dir_all(&cfg).unwrap();
        std::fs::write(cfg.join("apt.conf"), aptroot_cfg_files().1).unwrap();
        let s = create_spec(&sp(EgressPolicy::Direct), &r, "n", "v");
        assert_eq!(s["env"]["APT_CONFIG"], json!("/etc/ctaptroot/apt.conf"));
        let m = s["mounts"]
            .as_array()
            .unwrap()
            .iter()
            .find(|x| x["destination"] == json!("/etc/ctaptroot"))
            .unwrap();
        assert_eq!(
            m["source"],
            json!(tmp
                .path()
                .join("sandbox-etc/u1-a/ctaptroot")
                .to_string_lossy())
        );
        assert!(!std::fs::read_to_string(cfg.join("apt.conf"))
            .unwrap()
            .contains("Proxy"));
    }

    #[test]
    fn spec_cache_off_still_sets_apt_sandbox_user() {
        let tmp = tempfile::tempdir().unwrap();
        let mut r = cached();
        r.pkg_cache.dir = tmp.path().join("pkgcache").to_string_lossy().into();
        let cfg = tmp.path().join("aptroot-cfg");
        r.pkg_cache.enabled = false;
        // cfg dir missing: nothing added, spec still created (podman would refuse a missing bind source)
        let s = create_spec(&sp(EgressPolicy::Direct), &r, "n", "v");
        assert!(s.get("env").is_none() && s["mounts"].as_array().unwrap().len() == 2);
        std::fs::create_dir_all(&cfg).unwrap();
        std::fs::write(cfg.join("apt.conf"), aptroot_cfg_files().1).unwrap();
        let _src = json!(cfg.to_string_lossy());
        for e in [EgressPolicy::Direct, EgressPolicy::ProxyAllowlist] {
            let s = create_spec(&sp(e), &r, "n", "v");
            assert_eq!(s["env"]["APT_CONFIG"], json!("/etc/ctaptroot/apt.conf"));
            let m = s["mounts"]
                .as_array()
                .unwrap()
                .iter()
                .find(|x| x["destination"] == json!("/etc/ctaptroot"))
                .unwrap();
            assert_eq!(
                m["source"],
                json!(tmp
                    .path()
                    .join("sandbox-etc/u1-a/ctaptroot")
                    .to_string_lossy())
            );
        }
        // cache on but apt route off: same fallback; apt route on: cache's own apt.conf, no aptroot mount
        r.pkg_cache.enabled = true;
        r.pkg_cache.routes = vec!["npm".into()];
        let s = create_spec(&sp(EgressPolicy::Direct), &r, "n", "v");
        assert_eq!(s["env"]["APT_CONFIG"], json!("/etc/ctaptroot/apt.conf"));
        assert!(s["mounts"]
            .as_array()
            .unwrap()
            .iter()
            .any(|x| x["destination"] == json!("/etc/ctcache")));
        r.pkg_cache.routes = vec!["apt".into()];
        let s = create_spec(&sp(EgressPolicy::Direct), &r, "n", "v");
        assert_eq!(s["env"]["APT_CONFIG"], json!("/etc/ctcache/apt.conf"));
        assert!(!s["mounts"]
            .as_array()
            .unwrap()
            .iter()
            .any(|x| x["destination"] == json!("/etc/ctaptroot")));
        let f = aptroot_cfg_files();
        assert_eq!(f.0, "apt.conf");
        assert!(f.1.contains("APT::Sandbox::User \"root\";") && !f.1.contains("Proxy"));
    }

    #[test]
    fn pkgcache_cfg_files_content() {
        let f = pkgcache_cfg_files(4000);
        let get = |n: &str| f.iter().find(|(k, _)| k == n).unwrap().1.clone();
        let c = get("cargo.toml");
        assert!(
            c.contains("replace-with = \"ctcache\"")
                && c.contains("sparse+http://ctcache:4000/crates/index/")
        );
        let a = get("apt.conf");
        assert!(a.contains("APT::Sandbox::User \"root\";"));
        assert!(a.contains("Acquire::http::Proxy::deb.debian.org \"http://ctcache:4000/\";"));
        assert!(a.contains("Acquire::http::Proxy::security.debian.org \"http://ctcache:4000/\";"));
    }

    #[test]
    fn create_fail_closed_without_gvisor() {
        let s = sp(EgressPolicy::ProxyAllowlist);
        let mut r = NodeRecipe::default();
        assert_eq!(check_create(&s, &r).unwrap_err(), "isolation_below_floor");
        r.allow_crun_for_tests = true;
        assert!(check_create(&s, &r).is_ok());
        let r = NodeRecipe {
            gvisor_ready: true,
            ..NodeRecipe::default()
        };
        assert!(check_create(&s, &r).is_ok());
    }

    #[test]
    fn isolation_floor_levels() {
        use ctcommon::isolation::IsolationLevel as L;
        let s = sp(EgressPolicy::ProxyAllowlist);
        let v = |l| NodeRecipe {
            ext_runtimes: vec![xrt("x", l)],
            runtime_prefs: vec!["x".into()],
            ..NodeRecipe::default()
        };
        assert_eq!(
            check_create(&s, &v(L::UsernsContainer)).unwrap_err(),
            "isolation_below_floor"
        );
        assert!(check_create(&s, &v(L::Gvisor)).is_ok());
        assert!(check_create(&s, &v(L::Microvm)).is_ok());
        let mut r = v(L::UsernsContainer);
        r.min_isolation = L::UsernsContainer;
        assert!(check_create(&s, &r).is_ok());
        // `none` floor alone does not open the door; only allow_unsafe does
        let mut r = NodeRecipe {
            min_isolation: L::None,
            ..NodeRecipe::default()
        };
        assert_eq!(check_create(&s, &r).unwrap_err(), "isolation_below_floor");
        r.allow_unsafe_crun = true;
        assert!(check_create(&s, &r).is_ok());
    }

    /// gvisor_ready=false must not be the only door: a verified runtime counts, a weaker verified one does not.
    #[test]
    fn isolation_ok_uses_verified_level_not_only_gvisor_ready() {
        use ctcommon::isolation::IsolationLevel as L;
        let s = sp(EgressPolicy::ProxyAllowlist);
        let weak = NodeRecipe {
            gvisor_ready: false,
            ext_runtimes: vec![xrt("x", L::UsernsContainer)],
            runtime_prefs: vec!["x".into()],
            min_isolation: L::Gvisor,
            ..NodeRecipe::default()
        };
        assert_eq!(
            check_create(&s, &weak).unwrap_err(),
            "isolation_below_floor"
        );
        let strong = NodeRecipe {
            gvisor_ready: false,
            ext_runtimes: vec![xrt("x", L::Gvisor)],
            runtime_prefs: vec!["x".into()],
            ..NodeRecipe::default()
        };
        assert!(check_create(&s, &strong).is_ok());
    }

    #[test]
    fn unsafe_crun_ignores_recipe_oci_runtime() {
        let s = sp(EgressPolicy::ProxyAllowlist);
        let r = NodeRecipe {
            allow_unsafe_crun: true,
            oci_runtime: Some("/bin/evil".into()),
            ..NodeRecipe::default()
        };
        let sel = select_runtime(&r).unwrap();
        assert_eq!(
            (sel.name.as_str(), sel.oci.as_deref()),
            ("crun", Some("crun"))
        );
        assert_eq!(create_spec(&s, &r, "n", "v")["oci_runtime"], json!("crun"));
        let none = NodeRecipe {
            allow_unsafe_crun: true,
            oci_runtime: None,
            ..NodeRecipe::default()
        };
        assert_eq!(select_runtime(&none).unwrap().oci.as_deref(), Some("crun"));
    }

    fn xrt(
        name: &str,
        l: ctcommon::isolation::IsolationLevel,
    ) -> crate::runtime_ext::RegisteredRuntime {
        crate::runtime_ext::RegisteredRuntime {
            name: name.into(),
            path: format!("/state/runtimes/{name}/abc123/{name}").into(),
            args: vec![],
            verified: l,
        }
    }

    #[test]
    fn ext_runtime_gvisor_without_gvisor_ready_is_picked_and_passes_gate() {
        use ctcommon::isolation::IsolationLevel as L;
        let s = sp(EgressPolicy::ProxyAllowlist);
        let r = NodeRecipe {
            gvisor_ready: false,
            ext_runtimes: vec![xrt("ct-x", L::Gvisor)],
            runtime_prefs: vec!["ct-x".into(), "ct-runsc".into()],
            ..NodeRecipe::default()
        };
        assert!(check_create(&s, &r).is_ok());
        let sel = select_runtime(&r).unwrap();
        assert_eq!((sel.name.as_str(), sel.level), ("ct-x", L::Gvisor));
        // podman gets the verified copy, never the ext-dir original
        let spec = create_spec(&s, &r, "n", "v");
        assert_eq!(
            spec["oci_runtime"],
            json!("/state/runtimes/ct-x/abc123/ct-x")
        );
    }

    #[test]
    fn missing_ext_runtime_falls_to_runsc_if_ready_else_err() {
        let s = sp(EgressPolicy::ProxyAllowlist);
        let prefs = vec!["ct-x".to_string(), "ct-runsc".to_string()];
        let r = NodeRecipe {
            gvisor_ready: true,
            runtime_prefs: prefs.clone(),
            ..NodeRecipe::default()
        };
        assert_eq!(select_runtime(&r).unwrap().name, GVISOR_RUNTIME);
        assert_eq!(
            create_spec(&s, &r, "n", "v")["oci_runtime"],
            json!(GVISOR_RUNTIME)
        );
        let r = NodeRecipe {
            gvisor_ready: false,
            runtime_prefs: prefs,
            ..NodeRecipe::default()
        };
        assert_eq!(select_runtime(&r), Err("isolation_below_floor".to_string()));
        assert_eq!(check_create(&s, &r).unwrap_err(), "isolation_below_floor");
    }

    #[test]
    fn runtime_below_floor_is_never_picked_and_gate_uses_picked_level() {
        use ctcommon::isolation::IsolationLevel as L;
        let r = NodeRecipe {
            gvisor_ready: false,
            ext_runtimes: vec![xrt("weak", L::UsernsContainer), xrt("strong", L::Microvm)],
            runtime_prefs: vec!["weak".into()],
            ..NodeRecipe::default()
        };
        // strong exists but is not preferred: the gate must not borrow its level
        assert_eq!(select_runtime(&r), Err("isolation_below_floor".to_string()));
        let r = NodeRecipe {
            runtime_prefs: vec!["weak".into(), "strong".into()],
            ..r
        };
        assert_eq!(select_runtime(&r).unwrap().name, "strong");
    }

    #[test]
    fn unsafe_label_present_when_crun_allowed() {
        let s = sp(EgressPolicy::ProxyAllowlist);
        let r = NodeRecipe {
            allow_unsafe_crun: true,
            ..NodeRecipe::default()
        };
        let sel = select_runtime(&r).unwrap();
        assert!(sel.is_unsafe());
        let mut cs = create_spec(&s, &r, "n", "v");
        assert!(mark_unsafe(&mut cs, &sel));
        assert_eq!(cs["labels"]["ct.unsafe"], json!("crun"));
        let g = NodeRecipe {
            gvisor_ready: true,
            ..NodeRecipe::default()
        };
        let ok = select_runtime(&g).unwrap();
        let mut cs = create_spec(&s, &g, "n", "v");
        assert!(!mark_unsafe(&mut cs, &ok) && cs["labels"].get("ct.unsafe").is_none());
    }

    #[test]
    fn runsc_spec_has_no_flags_and_keeps_hardening() {
        let r = NodeRecipe {
            gvisor_ready: true,
            ..NodeRecipe::default()
        };
        let s = create_spec(&sp(EgressPolicy::Direct), &r, "n", "v");
        assert_eq!(s["oci_runtime"], json!(GVISOR_RUNTIME));
        assert!(s.get("runtime_flags").is_none() && s["mounts"].as_array().unwrap().len() == 1);
        assert_eq!(s["cap_drop"], json!(["ALL"]));
    }

    #[test]
    fn operator_list_cannot_suppress_probe_findings() {
        let r = NodeRecipe {
            gvisor_ready: true,
            probe_unsupported: vec!["io".into()],
            cgroup_unsupported: vec!["io".into()],
            ..NodeRecipe::default()
        };
        assert!(check_cgroups(&sp(EgressPolicy::Direct), &r)
            .unwrap_err()
            .contains("io"));
        let r = NodeRecipe {
            probe_unsupported: vec!["cpuset".into()],
            cgroup_unsupported: vec!["cpuset".into()],
            gvisor_ready: true,
            ..NodeRecipe::default()
        };
        assert!(check_cgroups(&sp(EgressPolicy::Direct), &r).is_err());
    }

    #[test]
    fn runsc_requires_cpuset() {
        let mut r = NodeRecipe {
            gvisor_ready: true,
            ..NodeRecipe::default()
        };
        assert!(check_cgroups(&sp(EgressPolicy::Direct), &r).is_ok());
        r.probe_unsupported = vec!["cpuset".into()];
        assert!(check_cgroups(&sp(EgressPolicy::Direct), &r)
            .unwrap_err()
            .contains("cpuset"));
        assert!(check_create(&sp(EgressPolicy::Direct), &r).is_err());
        // crun does not need cpuset
        r.allow_crun_for_tests = true;
        assert!(check_cgroups(&sp(EgressPolicy::Direct), &r).is_ok());
        // probe-reported file names merge with the static list
        r.probe_unsupported = vec!["pids.max".into()];
        assert!(check_cgroups(&sp(EgressPolicy::Direct), &r)
            .unwrap_err()
            .contains("pids.max"));
    }

    #[test]
    fn spec_refuses_unsupported_cgroup() {
        let mut r = NodeRecipe::default();
        assert!(check_cgroups(&sp(EgressPolicy::Direct), &r).is_ok());
        r.cgroup_unsupported = vec!["memory.swap.max".into()];
        assert!(check_cgroups(&sp(EgressPolicy::Direct), &r)
            .unwrap_err()
            .contains("memory.swap.max"));
        let mut s = sp(EgressPolicy::Direct);
        s.swap_bytes = 0;
        // resources() always sets swap, so a node without swap accounting must refuse even at swap_bytes=0
        assert!(check_cgroups(&s, &r)
            .unwrap_err()
            .contains("memory.swap.max"));
    }

    #[test]
    fn etc_mounts_are_ro_node_files() {
        let r = NodeRecipe::default();
        let d = etc_dir(&r, "u12-anime");
        let m = etc_mounts(&d, "u12-anime");
        for (dest, f) in [
            ("/etc/hosts", "hosts"),
            ("/etc/hostname", "hostname"),
            ("/etc/resolv.conf", "resolv.conf"),
            ("/run/.containerenv", "containerenv"),
        ] {
            let x = m
                .iter()
                .find(|x| x["destination"] == json!(dest))
                .unwrap_or_else(|| panic!("{dest} missing"));
            assert_eq!(x["type"], json!("bind"));
            assert!(
                x["options"].as_array().unwrap().contains(&json!("ro")),
                "{dest} not ro"
            );
            assert_eq!(x["source"], json!(d.join(f).to_string_lossy()));
        }
        assert_eq!(m.len(), 4);
    }

    #[test]
    fn etc_content_no_key_alias_and_dns_matches_conf() {
        let f = etc_files("u12-anime", &[], EgressPolicy::ProxyAllowlist);
        let hosts = &f[0].2;
        assert!(hosts.contains("127.0.1.1 anime") && hosts.contains("::1 localhost"));
        assert!(!hosts.contains("u12-"));
        assert_eq!(f[1].2, "anime\n");
        assert!(f[3].2.is_empty());
        let conf = include_str!("../assets/containers.conf");
        let ns: Vec<&str> = conf
            .lines()
            .find(|l| l.starts_with("dns_servers"))
            .unwrap()
            .split('"')
            .skip(1)
            .step_by(2)
            .collect();
        let want: String = ns.iter().map(|n| format!("nameserver {n}\n")).collect();
        assert_eq!(f[2].2, want);

        let fd = etc_files("u12-anime", &[], EgressPolicy::Direct);
        assert_eq!(fd[2].2, "nameserver 1.1.1.1\nnameserver 9.9.9.9\n");
    }

    #[test]
    fn etc_hosts_follows_spec_hostadd() {
        let mut r = cached();
        r.proxy_host = Some("10.89.0.1".into());
        let s = create_spec(&sp(EgressPolicy::ProxyAllowlist), &r, "n", "v");
        let ha: Vec<String> = serde_json::from_value(s["hostadd"].clone()).unwrap();
        assert!(etc_files("u1-a", &ha, EgressPolicy::ProxyAllowlist)[0]
            .2
            .lines()
            .any(|l| l == "10.89.0.1 ctcache"));
        let off = create_spec(
            &sp(EgressPolicy::ProxyAllowlist),
            &NodeRecipe::default(),
            "n",
            "v",
        );
        assert!(off.get("hostadd").is_none());
        assert!(!etc_files("u1-a", &[], EgressPolicy::ProxyAllowlist)[0]
            .2
            .contains("ctcache"));
        let bad = etc_files(
            "u1-a",
            &["ctcache:".into(), "noip".into(), ":1.2.3.4".into()],
            EgressPolicy::ProxyAllowlist,
        );
        assert_eq!(
            bad[0].2,
            etc_files("u1-a", &[], EgressPolicy::ProxyAllowlist)[0].2,
            "malformed hostadd adds no line"
        );
    }

    /// Every bind source of a sandbox lives under its own per-sandbox dir (project-tagged); only /work volume and tmpfs differ.
    #[test]
    fn all_bind_sources_are_in_per_sandbox_dir() {
        let tmp = tempfile::tempdir().unwrap();
        let mut r = cached();
        r.pkg_cache.dir = tmp.path().join("pkgcache").to_string_lossy().into();
        let cfg = tmp.path().join("aptroot-cfg");
        std::fs::create_dir_all(&cfg).unwrap();
        std::fs::write(cfg.join("apt.conf"), aptroot_cfg_files().1).unwrap();
        let ed = etc_dir(&r, "u1-a");
        for routes in [vec!["npm", "apt", "crates"], vec!["npm"]] {
            r.pkg_cache.routes = routes.into_iter().map(String::from).collect();
            let s = create_spec(&sp(EgressPolicy::ProxyAllowlist), &r, "n", "v");
            let mut ms: Vec<Value> = s["mounts"].as_array().unwrap().clone();
            ms.extend(etc_mounts(&ed, "u1-a"));
            for m in ms {
                let (dest, src) = (
                    m["destination"].as_str().unwrap(),
                    m["source"].as_str().unwrap(),
                );
                if m["type"] == json!("tmpfs") {
                    continue;
                }
                // /opt/toolchains is the operator's read-only toolchain dir (not a tenant disk), the only exception
                if dest == "/opt/toolchains" {
                    continue;
                }
                assert!(
                    std::path::Path::new(src).starts_with(&ed),
                    "{dest} <- {src} outside {}",
                    ed.display()
                );
            }
        }
    }

    /// Invariant: every bind source the spec puts under the per-sandbox dir exists once write_cfgs ran, whatever the shared cfg dirs hold.
    #[test]
    fn every_spec_bind_source_exists_after_write_cfgs() {
        for (cache, shared_cache, shared_apt) in [
            (true, false, false),
            (true, true, false),
            (true, false, true),
            (false, false, false),
            (false, false, true),
        ] {
            let tmp = tempfile::tempdir().unwrap();
            let mut r = cached();
            r.pkg_cache.enabled = cache;
            r.pkg_cache.dir = tmp.path().join("pkgcache").to_string_lossy().into();
            if shared_cache {
                std::fs::create_dir_all(pkgcache_cfg_dir(&r)).unwrap();
                for (n, b) in pkgcache_cfg_files(r.pkg_cache.port) {
                    std::fs::write(pkgcache_cfg_dir(&r).join(n), b).unwrap();
                }
            }
            if shared_apt {
                std::fs::create_dir_all(aptroot_cfg_dir(&r)).unwrap();
                std::fs::write(aptroot_cfg_dir(&r).join("apt.conf"), aptroot_cfg_files().1)
                    .unwrap();
            }
            for routes in [vec!["npm", "apt", "crates"], vec!["npm", "crates"]] {
                r.pkg_cache.routes = routes.iter().map(|x| x.to_string()).collect();
                let ed = etc_dir(&r, "u1-a");
                let s = create_spec(&sp(EgressPolicy::ProxyAllowlist), &r, "n", "v");
                // real create: fail closed when the cache is on and the agent's cfg is missing; otherwise sources exist
                let real = write_cfgs(&r, &etc_dir(&r, "real"), false);
                assert_eq!(
                    real.is_err(),
                    cache && !shared_cache,
                    "real create cache={cache} shared_cache={shared_cache}: {real:?}"
                );
                if let Err(e) = real {
                    assert!(e.to_string().contains("pkg cache config not ready"), "{e}");
                }
                // canary: always has every source, files readable by the sandbox user whatever the umask
                write_cfgs(&r, &ed, true).unwrap();
                if cache {
                    use std::os::unix::fs::PermissionsExt;
                    for f in std::fs::read_dir(ed.join("ctcache")).unwrap() {
                        assert_eq!(
                            f.unwrap().metadata().unwrap().permissions().mode() & 0o777 & 0o444,
                            0o444
                        );
                    }
                }
                for m in s["mounts"].as_array().unwrap() {
                    let src = std::path::Path::new(m["source"].as_str().unwrap_or("/"));
                    if src.starts_with(&ed) {
                        assert!(src.exists(), "cache={cache} shared_cache={shared_cache} shared_apt={shared_apt} routes={routes:?}: {src:?} missing");
                    }
                }
            }
        }
    }

    #[test]
    fn copied_cfg_files_are_0644_whatever_the_source_mode() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let mut r = cached();
        r.pkg_cache.dir = tmp.path().join("pkgcache").to_string_lossy().into();
        r.pkg_cache.routes = vec!["npm".into(), "crates".into()];
        // sources 0600 (what a umask-077 node writes); no process-wide umask change, so no race with other tests
        let dirs = [pkgcache_cfg_dir(&r), aptroot_cfg_dir(&r)];
        for d in &dirs {
            std::fs::create_dir_all(d).unwrap();
        }
        for (n, b) in pkgcache_cfg_files(r.pkg_cache.port) {
            std::fs::write(dirs[0].join(n), b).unwrap();
        }
        std::fs::write(dirs[1].join("apt.conf"), aptroot_cfg_files().1).unwrap();
        for d in &dirs {
            for e in std::fs::read_dir(d).unwrap() {
                let p = e.unwrap().path();
                std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
            }
        }
        let ed = etc_dir(&r, "u1-a");
        write_cfgs(&r, &ed, false).unwrap();
        for sub in ["ctcache", "ctaptroot"] {
            let mut n = 0;
            for f in std::fs::read_dir(ed.join(sub)).unwrap() {
                n += 1;
                let f = f.unwrap();
                assert_eq!(
                    f.metadata().unwrap().permissions().mode() & 0o777,
                    0o644,
                    "{sub}/{:?}",
                    f.file_name()
                );
            }
            assert!(n > 0, "{sub} empty");
        }
    }

    #[test]
    fn write_cfgs_and_etc_populate_the_sources() {
        let tmp = tempfile::tempdir().unwrap();
        let mut r = cached();
        r.pkg_cache.dir = tmp.path().join("pkgcache").to_string_lossy().into();
        let shared = pkgcache_cfg_dir(&r);
        std::fs::create_dir_all(&shared).unwrap();
        for (n, b) in pkgcache_cfg_files(3129) {
            std::fs::write(shared.join(n), b).unwrap();
        }
        let ed = etc_dir(&r, "u1-a");
        write_etc(&ed, "u1-a", &[], EgressPolicy::ProxyAllowlist).unwrap();
        write_cfgs(&r, &ed, false).unwrap();
        assert_eq!(
            std::fs::read_to_string(ed.join("ctcache/cargo.toml")).unwrap(),
            pkgcache_cfg_files(3129)[0].1
        );
        assert!(ed.join("ctcache/apt.conf").is_file());
        assert!(
            ed.join(DMI_EMPTY).is_file()
                && std::fs::metadata(ed.join(DMI_EMPTY)).unwrap().len() == 0
        );
        // cache off + no aptroot cfg: nothing copied
        let off = NodeRecipe {
            pkg_cache: crate::pkgcache::PkgCacheCfg {
                dir: r.pkg_cache.dir.clone(),
                ..Default::default()
            },
            ..NodeRecipe::default()
        };
        let d2 = tmp.path().join("x");
        write_cfgs(&off, &d2, false).unwrap();
        assert!(!d2.exists());
    }

    #[test]
    fn per_sandbox_dirs_are_0755_regardless_of_umask() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let mut r = cached();
        r.pkg_cache.dir = tmp.path().join("pkgcache").to_string_lossy().into();
        let shared = pkgcache_cfg_dir(&r);
        std::fs::create_dir_all(&shared).unwrap();
        std::fs::write(shared.join("apt.conf"), "x").unwrap();
        let ed = etc_dir(&r, "u1-a");
        // restrictive dirs already there (as a 077-umask create would leave them) must be widened
        std::fs::create_dir_all(ed.join("ctcache")).unwrap();
        std::fs::set_permissions(&ed, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::set_permissions(ed.join("ctcache"), std::fs::Permissions::from_mode(0o700))
            .unwrap();
        write_etc(&ed, "u1-a", &[], EgressPolicy::ProxyAllowlist).unwrap();
        write_cfgs(&r, &ed, false).unwrap();
        for d in [ed.clone(), ed.join("ctcache")] {
            assert_eq!(
                std::fs::metadata(&d).unwrap().permissions().mode() & 0o777,
                0o755,
                "{}",
                d.display()
            );
        }
    }

    #[test]
    fn place_init_copies_into_dir() {
        let tmp = tempfile::tempdir().unwrap();
        match place_init(tmp.path()).unwrap() {
            Some(p) => assert!(p.starts_with(tmp.path()) && p.is_file()),
            None => assert!(!INIT_CANDIDATES
                .iter()
                .any(|c| std::path::Path::new(c).is_file())),
        }
    }

    /// Mode must not depend on the node's umask. Forced without touching umask: stale 0600 files that content-equality skips.
    #[test]
    fn write_etc_sets_0644_even_on_unchanged_content() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let d = tmp.path().join("k");
        write_etc(&d, "u1-a", &[], EgressPolicy::ProxyAllowlist).unwrap();
        for n in ["hosts", "hostname", "resolv.conf", DMI_EMPTY] {
            std::fs::set_permissions(d.join(n), std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        write_etc(&d, "u1-a", &[], EgressPolicy::ProxyAllowlist).unwrap();
        for n in ["hosts", "hostname", "resolv.conf", DMI_EMPTY] {
            let m = std::fs::metadata(d.join(n)).unwrap().permissions().mode() & 0o777;
            assert_eq!(m, 0o644, "{n}");
        }
    }

    #[test]
    fn write_cfgs_generate_sets_0644_on_existing_files() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let mut r = cached();
        r.pkg_cache.dir = tmp.path().join("pkgcache").to_string_lossy().into();
        let ed = etc_dir(&r, "u1-a");
        let c = ed.join("ctcache");
        std::fs::create_dir_all(&c).unwrap();
        let f = c.join("cargo.toml");
        std::fs::write(&f, "x").unwrap();
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o600)).unwrap();
        write_cfgs(&r, &ed, true).unwrap();
        for (n, _) in pkgcache_cfg_files(r.pkg_cache.port) {
            let m = std::fs::metadata(c.join(&n)).unwrap().permissions().mode() & 0o777;
            assert_eq!(m, 0o644, "{n}");
        }
    }

    #[test]
    fn place_init_is_0755() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        if let Some(p) = place_init(&tmp.path().join("d")).unwrap() {
            assert_eq!(
                std::fs::metadata(p).unwrap().permissions().mode() & 0o777,
                0o755
            );
        }
    }

    #[test]
    fn write_etc_atomic_idempotent() {
        let d = std::env::temp_dir()
            .join(format!("ctetc-{}", std::process::id()))
            .join("k");
        let _ = std::fs::remove_dir_all(&d);
        write_etc(&d, "u1-a", &[], EgressPolicy::ProxyAllowlist).unwrap();
        let hosts = d.join("hosts");
        assert!(std::fs::read_to_string(&hosts)
            .unwrap()
            .contains("127.0.1.1 a"));
        let ino = std::os::unix::fs::MetadataExt::ino(&std::fs::metadata(&hosts).unwrap());
        write_etc(&d, "u1-a", &[], EgressPolicy::ProxyAllowlist).unwrap();
        assert_eq!(
            ino,
            std::os::unix::fs::MetadataExt::ino(&std::fs::metadata(&hosts).unwrap()),
            "unchanged file not rewritten"
        );
        std::fs::write(&hosts, "tampered").unwrap();
        write_etc(&d, "u1-a", &[], EgressPolicy::ProxyAllowlist).unwrap();
        assert!(
            std::fs::read_to_string(&hosts)
                .unwrap()
                .contains("localhost"),
            "regenerated"
        );
        let left = std::fs::read_dir(&d)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
            .count();
        assert_eq!(left, 0, "no tmp left");
        assert!(write_etc(&d, "../x", &[], EgressPolicy::ProxyAllowlist).is_err());
        let _ = std::fs::remove_dir_all(d.parent().unwrap());
    }

    #[test]
    fn spec_hostname_is_sandbox_name() {
        let r = NodeRecipe::default();
        let mut x = sp(EgressPolicy::Direct);
        let s = create_spec(&x, &r, "n", "v");
        assert_eq!(s["hostname"], json!("a"));
        assert_eq!(s["utsns"], json!({"nsmode": "private"}));
        let long = format!("u1-{}", "a".repeat(80));
        for (key, want) in [
            ("u12-my-box", "my-box"),
            ("u3-Foo_Bar", "foo-bar"),
            ("u3--x-", "x"),
            ("u3-", "sandbox"),
            ("weird", "weird"),
            (long.as_str(), &"a".repeat(63)[..]),
        ] {
            x.key = key.into();
            assert_eq!(
                create_spec(&x, &r, "n", "v")["hostname"],
                json!(want),
                "{key}"
            );
        }
    }

    #[test]
    fn spec_goproxy_env() {
        let mut r = cached();
        let s = create_spec(&sp(EgressPolicy::ProxyAllowlist), &r, "n", "v");
        assert_eq!(
            s["env"]["GOPROXY"],
            json!(format!("http://ctcache:{}/go,direct", r.pkg_cache.port))
        );
        r.pkg_cache.routes.retain(|x| x != "go");
        let s = create_spec(&sp(EgressPolicy::ProxyAllowlist), &r, "n", "v");
        assert!(s["env"].get("GOPROXY").is_none());
    }

    #[test]
    fn spec_data_volume_separation_and_validation() {
        let r = ready();
        // data: None -> only /work mounted, no /data
        let s0 = sp(EgressPolicy::Direct);
        assert!(check_create(&s0, &r).is_ok());
        let spec0 = create_spec(&s0, &r, "n", "ctv-work-1");
        assert_eq!(
            spec0["volumes"],
            json!([{"Name": "ctv-work-1", "Dest": "/work", "Options": ["rw"]}])
        );

        // data: Some(valid) -> mounts both /work (ephemeral) and /data (persistent ctdata-<vol_id>)
        let vid = "0123456789abcdef0123456789abcdef";
        let mut s1 = sp(EgressPolicy::Direct);
        s1.data = Some(ctcommon::storage::DataMount {
            vol_id: vid.into(),
            quota_bytes: 1 << 30,
        });
        assert!(check_create(&s1, &r).is_ok());
        let spec1 = create_spec(&s1, &r, "n", "ctv-work-1");
        assert_eq!(
            spec1["volumes"],
            json!([
                {"Name": "ctv-work-1", "Dest": "/work", "Options": ["rw"]},
                {"Name": format!("ctdata-{vid}"), "Dest": "/data", "Options": ["rw"]},
            ])
        );

        // invalid vol_id -> rejected fail-closed by check_create
        let mut bad = sp(EgressPolicy::Direct);
        bad.data = Some(ctcommon::storage::DataMount {
            vol_id: "../bad".into(),
            quota_bytes: 1 << 30,
        });
        assert!(check_create(&bad, &r).unwrap_err().contains("vol_id"));
    }

    #[test]
    fn translate_bind_path_nested_vs_sibling() {
        let mut r = NodeRecipe {
            state_dir: Some(std::path::PathBuf::from("/var/lib/containers/ctnode")),
            host_state_dir: Some(std::path::PathBuf::from("/home/u/.local/share/ctnode/n1")),
            ..Default::default()
        };

        // Nested: unchanged
        r.topology = Topology::Nested;
        assert_eq!(
            translate_bind_path(
                &r,
                std::path::Path::new("/var/lib/containers/ctnode/sandbox-etc/k1")
            ),
            std::path::PathBuf::from("/var/lib/containers/ctnode/sandbox-etc/k1")
        );

        // Sibling: translates prefix state_dir -> host_state_dir, leaves outside paths untouched
        r.topology = Topology::Sibling;
        assert_eq!(
            translate_bind_path(
                &r,
                std::path::Path::new("/var/lib/containers/ctnode/sandbox-etc/k1/hosts")
            ),
            std::path::PathBuf::from("/home/u/.local/share/ctnode/n1/sandbox-etc/k1/hosts")
        );
        assert_eq!(
            translate_bind_path(&r, std::path::Path::new("/var/lib/containers/ctnode")),
            std::path::PathBuf::from("/home/u/.local/share/ctnode/n1")
        );
        assert_eq!(
            translate_bind_path(&r, std::path::Path::new("/opt/other")),
            std::path::PathBuf::from("/opt/other")
        );
        // Path traversal (`..`) must never be translated into host_state_dir
        assert_eq!(
            translate_bind_path(
                &r,
                std::path::Path::new("/var/lib/containers/ctnode/../etc/shadow")
            ),
            std::path::PathBuf::from("/var/lib/containers/ctnode/../etc/shadow")
        );
    }

    #[test]
    fn sibling_spec_and_extension_hooks_apply() {
        let mut r = cached();
        r.topology = Topology::Sibling;
        r.state_dir = Some(std::path::PathBuf::from("/var/lib/containers/ctnode"));
        r.host_state_dir = Some(std::path::PathBuf::from("/host/ctnode"));
        r.toolchain_dir = Some(std::path::PathBuf::from(
            "/var/lib/containers/ctnode/toolchains",
        ));
        r.ext_ro_mounts = vec![(
            "/opt/ext/data".into(),
            std::path::PathBuf::from("/var/lib/containers/ctnode/ext/data"),
        )];
        r.ext_env = vec![("CT_EXT_MODE".into(), "enabled".into())];

        let s = create_spec(&sp(EgressPolicy::ProxyAllowlist), &r, "n", "v");
        let mounts = s["mounts"].as_array().unwrap();
        let find = |dest: &str| mounts.iter().find(|m| m["destination"] == dest).unwrap();
        assert_eq!(
            find("/opt/toolchains")["source"],
            json!("/host/ctnode/toolchains")
        );
        assert_eq!(
            find("/etc/ctcache")["source"],
            json!("/host/ctnode/sandbox-etc/u1-a/ctcache")
        );
        assert_eq!(
            find("/.cargo/config.toml")["source"],
            json!("/host/ctnode/sandbox-etc/u1-a/ctcache/cargo.toml")
        );
        assert_eq!(
            find("/opt/ext/data")["source"],
            json!("/host/ctnode/ext/data")
        );
        assert_eq!(s["env"]["CT_EXT_MODE"], json!("enabled"));

        let em = etc_mounts_for_recipe(
            &r,
            std::path::Path::new("/var/lib/containers/ctnode/sandbox-etc/u1-a"),
            "u1-a",
        );
        assert!(em.iter().any(|m| m["destination"] == "/etc/hosts"
            && m["source"] == "/host/ctnode/sandbox-etc/u1-a/hosts"));
    }
}
