mod mounts;
mod runtime;
mod validate;

#[cfg(test)]
mod gpu_tests;
#[cfg(test)]
mod tests;

#[cfg(test)]
use mounts::INIT_CANDIDATES;

pub use mounts::{
    aptroot_cfg_dir, aptroot_cfg_files, etc_dir, etc_files, etc_mounts, etc_mounts_for_recipe,
    mkdir_755, pkgcache_cfg_dir, pkgcache_cfg_files, place_init, write_cfgs, write_etc, DMI_EMPTY,
};
pub use runtime::{allowed_runtimes, mark_unsafe, select_runtime, tenant_runtime, SelectedRuntime};
pub use validate::{
    check_cgroups, check_create, effective_pids, resolve_gpu_device, resources, sandbox_runtime_override, shares, MIN_PIDS,
};

use crate::net::labels;
#[cfg(test)]
use crate::recipe::GVISOR_RUNTIME;
use crate::recipe::{NodeRecipe, Topology};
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

pub(crate) fn ro_bind(dest: &str, src: &str) -> Value {
    json!({"destination": dest, "source": src, "type": "bind", "options": ["ro", "nosuid", "nodev"]})
}

fn rw_bind(dest: &str, src: &str) -> Value {
    json!({"destination": dest, "source": src, "type": "bind", "options": ["rw", "nosuid", "nodev"]})
}
