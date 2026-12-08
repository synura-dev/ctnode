//! `runsc-ct`: ctnode invoked via a symlink named `runsc-ct` execs the real runsc with fixed flags.
use anyhow::{anyhow, bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Cfg {
    /// "auto" (= systrap for now) | "systrap" | "kvm"
    pub platform: String,
    /// shortcut: value of --overlay2 comes from config, default "none" (G0 C7: none writes via the gofer to the podman upper, so SizeRw/du see it).
    #[serde(default = "default_overlay2")]
    pub overlay2: String,
    /// extra runsc flags (normally empty); forbidden ones are rejected.
    #[serde(default)]
    pub extra: Vec<String>,
}

fn default_overlay2() -> String {
    "none".into()
}

impl Default for Cfg {
    fn default() -> Self {
        Cfg {
            platform: "auto".into(),
            overlay2: default_overlay2(),
            extra: vec![],
        }
    }
}

/// Flags that must never reach runsc (spec section 6). `--network`/`--platform`/`--overlay2` are set by us only.
fn forbidden(flag: &str) -> bool {
    let f = flag.trim_start_matches('-');
    let (name, _) = f.split_once('=').unwrap_or((f, ""));
    matches!(
        name,
        "net-raw"
            | "ignore-cgroups"
            | "allow-flag-override"
            | "debug"
            | "strace"
            | "network"
            | "platform"
            | "overlay2"
            | "directfs"
    ) || ["host-uds", "host-fifo", "nvproxy", "tpuproxy", "TESTONLY"]
        .iter()
        .any(|p| name.starts_with(p))
}

/// Native cgroups: runsc release-20261109.0 sets up the cgroup itself rootless (G0c); 20261123.2 cannot
/// (device-filter eBPF) and is not used. `--ignore-cgroups` is never added by us and is forbidden from outside.
pub fn runsc_argv(cfg: &Cfg, podman_args: &[String]) -> Result<Vec<String>> {
    let platform = match cfg.platform.as_str() {
        "auto" | "systrap" => "systrap",
        "kvm" => "kvm",
        p => bail!("bad platform {p:?}"),
    };
    if cfg.overlay2.is_empty() || cfg.overlay2.starts_with('-') {
        bail!("bad overlay2 {:?}", cfg.overlay2);
    }
    for e in &cfg.extra {
        if forbidden(e) {
            bail!("forbidden runsc flag {e:?}");
        }
    }
    let mut v = vec![
        format!("--platform={platform}"),
        "--network=sandbox".into(),
        format!("--overlay2={}", cfg.overlay2),
        "--directfs=false".into(),
    ];
    v.extend(cfg.extra.iter().cloned());
    v.extend(podman_args.iter().cloned());
    Ok(v)
}

/// What podman asked the runtime to do (only what the wrapper needs to act on).
#[derive(Debug, PartialEq, Eq)]
pub enum Cmd {
    Create { bundle: PathBuf },
    Other,
}

/// Global flags podman may pass before the subcommand: (bool flags, value flags).
const GLOBAL_BOOL: &[&str] = &["systemd-cgroup"];
const GLOBAL_VAL: &[&str] = &["root", "log", "log-format", "debug-log", "panic-log"];

/// Allow-list per subcommand: (name, bool flags, value flags, min positionals, max positionals).
/// `exec` takes the id then a free command line (runsc stops flag parsing at the first positional).
/// Podman 6 calls exactly these (G0: `create --bundle B --pid-file P ID`, `start ID`, `exec --pid-file ..`,
/// `kill ID SIG`, `delete --force ID`; `state ID`); `--console-socket` is added for tty sandboxes.
#[allow(clippy::type_complexity)]
const SUBS: &[(&str, &[&str], &[&str], usize, usize)] = &[
    (
        "create",
        &[],
        &["bundle", "b", "pid-file", "console-socket"],
        1,
        1,
    ),
    ("start", &[], &[], 1, 1),
    (
        "exec",
        &["detach", "d", "tty", "t"],
        &[
            "pid-file",
            "process",
            "p",
            "console-socket",
            "cwd",
            "env",
            "e",
            "user",
            "u",
            "preserve-fds",
        ],
        1,
        usize::MAX,
    ),
    ("kill", &["all", "a"], &[], 1, 2),
    ("delete", &["force", "f"], &[], 1, 1),
    ("state", &[], &[], 1, 1),
];

/// Fail closed on podman-passed args with an allow-list: only the subcommands/flags above pass
/// (Go flag parsing is last-wins, so a forbidden or node-owned flag must never reach runsc).
/// Handles `--f=v` and `--f v`. `--debug` stays rejected (runsc debug logs may hold guest data).
pub fn check_podman_args(args: &[String]) -> Result<Cmd> {
    let mut it = args.iter();
    let sub = loop {
        let a = it.next().ok_or_else(|| anyhow!("no runtime subcommand"))?;
        if !a.starts_with('-') {
            break a.as_str();
        }
        if forbidden(a) {
            bail!("forbidden runsc flag from podman: {a:?}");
        }
        let name = a.trim_start_matches('-');
        let (n, v) = name
            .split_once('=')
            .map_or((name, None), |(n, v)| (n, Some(v)));
        if GLOBAL_BOOL.contains(&n) && v.is_none() {
        } else if GLOBAL_VAL.contains(&n) {
            if v.is_none() {
                it.next()
                    .ok_or_else(|| anyhow!("flag {a:?} needs a value"))?;
            }
        } else {
            bail!("runsc flag not allowed: {a:?}");
        }
    };
    let &(_, bools, vals, min, max) = SUBS
        .iter()
        .find(|s| s.0 == sub)
        .ok_or_else(|| anyhow!("runtime subcommand not allowed: {sub:?}"))?;
    let (mut bundle, mut pos): (Option<String>, Vec<String>) = (None, vec![]);
    while let Some(a) = it.next() {
        if pos.is_empty() && a.starts_with('-') {
            if forbidden(a) {
                bail!("forbidden runsc flag from podman: {a:?}");
            }
            let name = a.trim_start_matches('-');
            let (n, v) = name
                .split_once('=')
                .map_or((name, None), |(n, v)| (n, Some(v)));
            if bools.contains(&n) && v.is_none() {
            } else if vals.contains(&n) {
                let val = match v {
                    Some(v) => v.to_string(),
                    None => it
                        .next()
                        .ok_or_else(|| anyhow!("flag {a:?} needs a value"))?
                        .clone(),
                };
                if n == "bundle" || n == "b" {
                    bundle = Some(val);
                }
            } else {
                bail!("runsc {sub} flag not allowed: {a:?}");
            }
        } else if pos.len() < max {
            pos.push(a.clone());
            if sub == "exec" {
                break; // rest is the command line
            }
        } else {
            bail!("too many arguments for {sub}");
        }
    }
    if pos.len() < min {
        bail!("{sub}: missing container id");
    }
    Ok(match sub {
        "create" => Cmd::Create {
            bundle: PathBuf::from(bundle.ok_or_else(|| anyhow!("create: no --bundle"))?),
        },
        _ => Cmd::Other,
    })
}

pub fn drop_in_toml(path: &Path) -> Result<String> {
    let s = path
        .to_str()
        .ok_or_else(|| anyhow!("runtime path is not UTF-8"))?;
    if s.chars().any(char::is_control) {
        bail!("runtime path contains control characters");
    }
    let p = s.replace('\\', "\\\\").replace('"', "\\\"");
    Ok(format!(
        "[engine.runtimes]\n{} = [\"{p}\"]\n",
        super::RUNTIME_NAME
    ))
}

/// True when this process was started as `runsc-ct` (multicall by argv0).
pub fn is_wrapper(argv0: &str) -> bool {
    Path::new(argv0)
        .file_name()
        .is_some_and(|n| n == "runsc-ct")
}

const DMI_PRODUCT: &str = "/sys/devices/virtual/dmi/id/product_name";

/// Sanitise the bundle's mounts before runsc sees them (only the wrapper does this; users cannot add mounts):
/// - non-sysfs `/sys` (rootless podman binds the host /sys, G4b) -> real `sysfs`, so runsc serves its synthetic one;
/// - non-cgroup `/sys/fs/cgroup` (host bind) -> `cgroup` mount;
/// - bind ro /dev/null over the DMI product_name (runsc ignores linux.maskedPaths, G0d; reads come back empty). Idempotent.
///
/// Returns the new config.json bytes, or None when nothing needs changing.
pub fn rewrite_sys_mount(config: &[u8]) -> Result<Option<Vec<u8>>> {
    rewrite_mounts(config, Path::new(DMI_PRODUCT))
}

/// Destination as path components once (drops a trailing `/`, `.`, `//`) so "/sys/" is still "/sys".
fn norm(d: &str) -> String {
    Path::new(d)
        .components()
        .collect::<PathBuf>()
        .to_string_lossy()
        .into_owned()
}

/// `host_dmi` = where the DMI file lives on this machine (injectable for tests).
fn rewrite_mounts(config: &[u8], host_dmi: &Path) -> Result<Option<Vec<u8>>> {
    use serde_json::json;
    let mut v: serde_json::Value = serde_json::from_slice(config).context("config.json")?;
    let mut changed = false;
    let obj = v
        .as_object_mut()
        .ok_or_else(|| anyhow!("config.json is not an object"))?;
    let ms = obj
        .entry("mounts")
        .or_insert_with(|| json!([]))
        .as_array_mut()
        .ok_or_else(|| anyhow!("mounts is not an array"))?;
    for m in ms.iter_mut() {
        let dest = norm(m["destination"].as_str().unwrap_or(""));
        let new = match (Some(dest.as_str()), m["type"].as_str()) {
            (Some("/sys"), t) if t != Some("sysfs") => {
                json!({"destination": "/sys", "type": "sysfs", "source": "sysfs", "options": ["ro", "nosuid", "noexec", "nodev"]})
            }
            (Some("/sys/fs/cgroup"), t) if t != Some("cgroup") => {
                json!({"destination": "/sys/fs/cgroup", "type": "cgroup", "source": "cgroup", "options": ["ro", "nosuid", "noexec", "nodev"]})
            }
            _ => continue,
        };
        *m = new;
        changed = true;
    }
    // Only when this host has the file (ARM / some VMs have no DMI: binding onto a missing path makes runsc create fail).
    if host_dmi.exists() {
        // empty file from the per-sandbox dir (next to the /etc/hostname source) so statfs shows the sandbox's own project;
        // /dev/null when the node did not write it (older sandbox / not a ctnode create)
        let src = ms
            .iter()
            .find(|m| norm(m["destination"].as_str().unwrap_or("")) == "/etc/hostname")
            .and_then(|m| m["source"].as_str())
            .and_then(|p| {
                Path::new(p)
                    .parent()
                    .map(|d| d.join(crate::spec::DMI_EMPTY))
            })
            .filter(|p| p.is_file())
            .map_or_else(
                || "/dev/null".to_string(),
                |p| p.to_string_lossy().into_owned(),
            );
        let dmi = json!({"destination": DMI_PRODUCT, "type": "bind", "source": src, "options": ["bind", "ro"]});
        let orig = ms.clone();
        // drop mounts on the DMI path or on a parent of it (except /sys itself), then ours goes LAST (later mount wins)
        ms.retain(|m| {
            let d = norm(m["destination"].as_str().unwrap_or(""));
            !(Path::new(DMI_PRODUCT).starts_with(&d) && d.starts_with("/sys/"))
        });
        ms.push(dmi);
        changed |= *ms != orig;
    }
    Ok(if changed {
        Some(serde_json::to_vec(&v)?)
    } else {
        None
    })
}

/// exec `<dir of argv0>/runsc` with flags from `<dir>/flags.json`. runsc (release-20261109.0) manages
/// the cgroup natively; on `create` the wrapper first sanitises the bundle's /sys mounts.
/// Only returns on failure (fail closed: runsc is not started).
pub fn exec_wrapper() -> anyhow::Error {
    fn go() -> Result<std::convert::Infallible> {
        let mut args = std::env::args();
        let argv0 = args.next().ok_or_else(|| anyhow!("no argv0"))?;
        let dir = Path::new(&argv0)
            .parent()
            .filter(|p| p.is_absolute())
            .ok_or_else(|| anyhow!("runsc-ct must be run by absolute path"))?;
        let cfg: Cfg =
            serde_json::from_slice(&std::fs::read(dir.join("flags.json")).context("flags.json")?)?;
        let pargs: Vec<String> = args.collect();
        let cmd = check_podman_args(&pargs)?;
        let argv = runsc_argv(&cfg, &pargs)?;
        if let Cmd::Create { bundle } = cmd {
            let cfg_path = bundle.join("config.json");
            let raw = std::fs::read(&cfg_path).context("config.json")?;
            if let Some(new) = rewrite_sys_mount(&raw)? {
                super::write_atomic(&cfg_path, &new, 0o600).context("rewrite config.json")?;
            }
        }
        Err(anyhow!(
            "exec runsc: {}",
            std::process::Command::new(dir.join("runsc"))
                .args(argv)
                .exec()
        ))
    }
    go().unwrap_err()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| x.to_string()).collect()
    }

    /// rewrite with a DMI file that "exists" on the host (/dev/null does everywhere)
    fn rw(c: &[u8]) -> Result<Option<Vec<u8>>> {
        rewrite_mounts(c, Path::new("/dev/null"))
    }

    #[test]
    fn dmi_mask_skipped_when_host_has_no_dmi() {
        let cfg = br#"{"mounts":[{"destination":"/proc","type":"proc"}]}"#;
        assert!(
            rewrite_mounts(cfg, Path::new("/nonexistent/dmi/product_name"))
                .unwrap()
                .is_none()
        );
        // /sys fix still applies without DMI
        let sysbind = br#"{"mounts":[{"destination":"/sys","type":"bind","source":"/sys"}]}"#;
        let v: serde_json::Value = serde_json::from_slice(
            &rewrite_mounts(sysbind, Path::new("/nonexistent"))
                .unwrap()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(v["mounts"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn dmi_mask_goes_last_and_drops_parent_mounts() {
        let cfg = br#"{"mounts":[{"destination":"/sys/devices/virtual/dmi","type":"tmpfs"},{"destination":"/sys/devices","type":"bind","source":"/x"},{"destination":"/sys","type":"sysfs","source":"sysfs"},{"destination":"/x","type":"tmpfs"}]}"#;
        let v: serde_json::Value = serde_json::from_slice(&rw(cfg).unwrap().unwrap()).unwrap();
        let dests: Vec<&str> = v["mounts"]
            .as_array()
            .unwrap()
            .iter()
            .map(|m| m["destination"].as_str().unwrap())
            .collect();
        assert_eq!(
            dests,
            ["/sys", "/x", "/sys/devices/virtual/dmi/id/product_name"]
        );
        // not-last mask (a later user mount) is moved to the end
        let cfg2 = br#"{"mounts":[{"destination":"/sys/devices/virtual/dmi/id/product_name","type":"bind","source":"/dev/null","options":["bind","ro"]},{"destination":"/x","type":"tmpfs"}]}"#;
        let v: serde_json::Value = serde_json::from_slice(&rw(cfg2).unwrap().unwrap()).unwrap();
        assert_eq!(
            v["mounts"][1]["destination"],
            "/sys/devices/virtual/dmi/id/product_name"
        );
    }

    #[test]
    fn dmi_mask_uses_per_sandbox_empty_file() {
        let d = std::env::temp_dir().join(format!("ct-dmi-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let cfg = format!(
            r#"{{"mounts":[{{"destination":"/etc/hostname","type":"bind","source":"{}/hostname"}}]}}"#,
            d.display()
        );
        let src = |c: &str| -> String {
            let v: serde_json::Value =
                serde_json::from_slice(&rw(c.as_bytes()).unwrap().unwrap()).unwrap();
            v["mounts"].as_array().unwrap().last().unwrap()["source"]
                .as_str()
                .unwrap()
                .to_string()
        };
        assert_eq!(src(&cfg), "/dev/null", "no empty file written: fallback");
        std::fs::write(d.join(crate::spec::DMI_EMPTY), "").unwrap();
        assert_eq!(
            src(&cfg),
            format!("{}/{}", d.display(), crate::spec::DMI_EMPTY)
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn destinations_are_normalised_before_matching() {
        let cfg = br#"{"mounts":[{"destination":"/sys/","type":"bind","source":"/sys"},{"destination":"/sys/devices/virtual/dmi/","type":"tmpfs"}]}"#;
        let v: serde_json::Value = serde_json::from_slice(&rw(cfg).unwrap().unwrap()).unwrap();
        let m = v["mounts"].as_array().unwrap();
        assert_eq!(m[0]["type"], "sysfs");
        assert_eq!(m.len(), 2);
        assert_eq!(
            m[1]["destination"],
            "/sys/devices/virtual/dmi/id/product_name"
        );
    }

    #[test]
    fn argv_fixed_flags_then_podman_args() {
        let a = runsc_argv(&Cfg::default(), &s(&["--root=/r", "create"])).unwrap();
        assert_eq!(
            a,
            s(&[
                "--platform=systrap",
                "--network=sandbox",
                "--overlay2=none",
                "--directfs=false",
                "--root=/r",
                "create"
            ])
        );
        let k = Cfg {
            platform: "kvm".into(),
            ..Cfg::default()
        };
        assert_eq!(runsc_argv(&k, &[]).unwrap()[0], "--platform=kvm");
    }

    #[test]
    fn forbidden_flags_rejected() {
        for bad in [
            "--directfs=true",
            "--directfs",
            "--network=host",
            "--net-raw",
            "--ignore-cgroups",
            "--allow-flag-override",
            "--host-uds=all",
            "--host-fifo=open",
            "--nvproxy=true",
            "--tpuproxy",
            "--TESTONLY-unsafe-nonroot",
            "--debug",
            "--strace",
        ] {
            let c = Cfg {
                extra: s(&[bad]),
                ..Cfg::default()
            };
            assert!(runsc_argv(&c, &[]).is_err(), "{bad} accepted");
        }
        assert!(runsc_argv(
            &Cfg {
                platform: "foo".into(),
                ..Cfg::default()
            },
            &[]
        )
        .is_err());
        assert!(runsc_argv(
            &Cfg {
                overlay2: "--net-raw".into(),
                ..Cfg::default()
            },
            &[]
        )
        .is_err());
        // --debug-log is not --debug
        assert!(runsc_argv(
            &Cfg {
                extra: s(&["--debug-log=/x"]),
                ..Cfg::default()
            },
            &[]
        )
        .is_ok());
    }

    #[test]
    fn drop_in_toml_shape() {
        assert_eq!(
            drop_in_toml(Path::new("/s/gvisor/1/runsc-ct")).unwrap(),
            "[engine.runtimes]\nct-runsc = [\"/s/gvisor/1/runsc-ct\"]\n"
        );
    }

    #[test]
    fn drop_in_toml_rejects_bad_paths() {
        use std::os::unix::ffi::OsStrExt;
        assert!(drop_in_toml(Path::new(std::ffi::OsStr::from_bytes(b"/s/\xff/runsc-ct"))).is_err());
        assert!(drop_in_toml(Path::new("/s/a\nb/runsc-ct")).is_err());
        assert!(drop_in_toml(Path::new("/s/a\u{7}b")).is_err());
    }

    #[test]
    fn podman_args_forbidden_rejected_both_forms() {
        for bad in [
            &["--network=host", "create"][..],
            &["--network", "host", "create"],
            &["--ignore-cgroups", "create"],
            &["--net-raw=true", "create"],
            &["--allow-flag-override", "run"],
            &["--root=/r", "--platform=kvm", "create"],
            &["--root", "/r", "--overlay2", "none", "create"],
            &["--debug", "create"],
            &["--host-uds=all", "create"],
            &["--TESTONLY-unsafe-nonroot", "create"],
        ] {
            assert!(check_podman_args(&s(bad)).is_err(), "{bad:?} accepted");
        }
    }

    #[test]
    fn podman_args_benign_globals_pass() {
        assert!(check_podman_args(&s(&[
            "--root=/r",
            "--log=/l",
            "--log-format=json",
            "--systemd-cgroup",
            "create",
            "--bundle",
            "/b",
            "id"
        ]))
        .is_ok());
        assert!(check_podman_args(&s(&[
            "--root",
            "/r",
            "--log",
            "/l",
            "--log-format",
            "json",
            "--debug-log=/x/",
            "start",
            "id"
        ]))
        .is_ok());
        // allow-list (G2b): subcommand flags outside the list are rejected too
        assert!(check_podman_args(&s(&["create", "--net-raw"])).is_err());
    }

    #[test]
    fn sys_bind_replaced_by_sysfs() {
        let cfg = br#"{"mounts":[{"destination":"/proc","type":"proc","source":"proc"},{"destination":"/sys","type":"bind","source":"/sys","options":["rbind","ro"]}],"process":{"args":["sh"]}}"#;
        let out: serde_json::Value = serde_json::from_slice(&rw(cfg).unwrap().unwrap()).unwrap();
        assert_eq!(
            out["mounts"][1],
            serde_json::json!({"destination":"/sys","type":"sysfs","source":"sysfs","options":["ro","nosuid","noexec","nodev"]})
        );
        assert_eq!(out["mounts"][0]["type"], "proc");
        assert_eq!(out["process"]["args"][0], "sh");
        // already sysfs or no /sys mount: untouched
        assert!(rw(&serde_json::to_vec(&out).unwrap()).unwrap().is_none());
        assert!(rw(b"x").is_err());
        assert!(rw(br#"{"mounts":5}"#).is_err());
    }

    #[test]
    fn dmi_product_name_masked_idempotent() {
        let dmi = serde_json::json!({"destination":"/sys/devices/virtual/dmi/id/product_name","type":"bind","source":"/dev/null","options":["bind","ro"]});
        for cfg in [&br#"{"mounts":[]}"#[..], br#"{"process":{}}"#] {
            let once = rw(cfg).unwrap().unwrap();
            let v: serde_json::Value = serde_json::from_slice(&once).unwrap();
            assert_eq!(v["mounts"], serde_json::json!([dmi]));
            assert!(
                rw(&once).unwrap().is_none(),
                "second pass must change nothing"
            );
        }
        // a user-supplied mount on the same path is replaced by ours (last)
        let evil = br#"{"mounts":[{"destination":"/sys/devices/virtual/dmi/id/product_name","type":"bind","source":"/etc/passwd"},{"destination":"/x","type":"tmpfs"}]}"#;
        let v: serde_json::Value = serde_json::from_slice(&rw(evil).unwrap().unwrap()).unwrap();
        assert_eq!(
            v["mounts"],
            serde_json::json!([{"destination":"/x","type":"tmpfs"}, dmi])
        );
    }

    #[test]
    fn host_cgroup_bind_replaced_by_cgroup_mount() {
        let cfg = br#"{"mounts":[{"destination":"/sys/fs/cgroup","type":"bind","source":"/sys/fs/cgroup","options":["rbind"]},{"destination":"/sys","type":"sysfs","source":"sysfs"}]}"#;
        let out: serde_json::Value = serde_json::from_slice(&rw(cfg).unwrap().unwrap()).unwrap();
        assert_eq!(
            out["mounts"][0],
            serde_json::json!({"destination":"/sys/fs/cgroup","type":"cgroup","source":"cgroup","options":["ro","nosuid","noexec","nodev"]})
        );
        assert_eq!(out["mounts"][1]["type"], "sysfs");
        // a proper cgroup mount is left alone
        let ok =
            br#"{"mounts":[{"destination":"/sys/fs/cgroup","type":"cgroup","source":"cgroup"}]}"#;
        let v: serde_json::Value = serde_json::from_slice(&rw(ok).unwrap().unwrap()).unwrap();
        assert_eq!(v["mounts"][0]["type"], "cgroup");
        assert_eq!(v["mounts"].as_array().unwrap().len(), 2); // + the DMI mask only
    }

    #[test]
    fn cmd_extracts_create_and_delete() {
        assert_eq!(
            check_podman_args(&s(&["create", "--bundle", "/b", "--pid-file", "/p", "id1"]))
                .unwrap(),
            Cmd::Create {
                bundle: PathBuf::from("/b")
            }
        );
        assert_eq!(
            check_podman_args(&s(&["delete", "--force", "id1"])).unwrap(),
            Cmd::Other
        );
        assert_eq!(
            check_podman_args(&s(&["start", "id1"])).unwrap(),
            Cmd::Other
        );
    }

    #[test]
    fn no_ignore_cgroups_ever_added() {
        assert!(!runsc_argv(&Cfg::default(), &s(&["create", "x"]))
            .unwrap()
            .iter()
            .any(|f| f.contains("cgroup")));
        assert!(runsc_argv(
            &Cfg {
                extra: s(&["--ignore-cgroups"]),
                ..Cfg::default()
            },
            &[]
        )
        .is_err());
    }

    #[test]
    fn allow_list_accepts_exact_podman_calls() {
        for ok in [
            &["create", "--bundle", "/b", "--pid-file", "/p", "id1"][..],
            &[
                "create",
                "--bundle=/b",
                "--pid-file=/p",
                "--console-socket",
                "/s",
                "id1",
            ],
            &["start", "id1"],
            &[
                "exec",
                "--pid-file",
                "/p",
                "--process",
                "/q",
                "--detach",
                "id1",
            ],
            &["exec", "--pid-file", "/p", "id1", "ls", "-la", "--net-raw"],
            &["kill", "id1", "15"],
            &["delete", "--force", "id1"],
            &["state", "id1"],
        ] {
            assert!(check_podman_args(&s(ok)).is_ok(), "{ok:?} rejected");
        }
    }

    #[test]
    fn allow_list_rejects_everything_else() {
        for bad in [
            &["pause", "id1"][..],
            &["run", "--bundle", "/b", "id1"],
            &["create", "--net-raw", "--bundle", "/b", "id1"],
            &["create", "--bundle", "/b", "--root", "/x", "id1"],
            &["create", "--bundle", "/b"],
            &[
                "create",
                "--bundle",
                "/b",
                "--pid-file",
                "/p",
                "id1",
                "extra",
            ],
            &["start", "--foo", "id1"],
            &["start"],
            &["delete", "--ignore-cgroups", "id1"],
            &["kill", "id1", "15", "x"],
            &["state", "--root=/x", "id1"],
            &[],
            &["--root=/r"],
        ] {
            assert!(check_podman_args(&s(bad)).is_err(), "{bad:?} accepted");
        }
    }

    #[test]
    fn wrapper_detected_by_argv0() {
        assert!(is_wrapper("/s/gvisor/1/runsc-ct"));
        assert!(!is_wrapper("/usr/bin/ctnode"));
    }
}
