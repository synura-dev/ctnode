//! Capabilities and seccomp profile of a crun-direct sandbox: the rootless podman defaults.
//!
//! `seccomp_default.json` is a verbatim copy of `/usr/share/containers/seccomp.json`
//! (Debian `golang-github-containers-common` 0.66.0+ds2-3), 17525 bytes,
//! sha256 `886ae167646b7e5db381ecf7c31e6de720a8e8da15cf3202fe1f67f424af2b75`.
//! Like podman it lets a sandbox nest (`unshare`/`clone` with `CLONE_NEWUSER`, `mount` in the nested
//! userns, `keyctl`, `ptrace`); the kernel's capability checks still apply.
//!
//! `noNewPrivileges` stays on (unlike podman): `su`/`sudo` from a non-root user cannot gain root.

use serde_json::{json, Map, Value};

/// Granted only when the sandbox has its own user namespace (`CapEff` 0x800405fb), so they never
/// apply to the host; `build_oci_spec` gives none otherwise.
pub const DEFAULT_CAPS: [&str; 11] = [
    "CAP_CHOWN",
    "CAP_DAC_OVERRIDE",
    "CAP_FOWNER",
    "CAP_FSETID",
    "CAP_KILL",
    "CAP_NET_BIND_SERVICE",
    "CAP_SETFCAP",
    "CAP_SETGID",
    "CAP_SETPCAP",
    "CAP_SETUID",
    "CAP_SYS_CHROOT",
];

const PODMAN_PROFILE: &str = include_str!("seccomp_default.json");

/// Whether `crun --version` output says it was built with seccomp support.
pub fn crun_has_seccomp(version_output: &str) -> bool {
    version_output.split_whitespace().any(|w| w == "+SECCOMP")
}

fn strings<'a>(v: &'a Value, key: &str) -> impl Iterator<Item = &'a str> {
    v[key].as_array().into_iter().flatten().filter_map(Value::as_str)
}

/// The containers-common profile as OCI `linux.seccomp`, filtered by `caps` and `arch`
/// (`std::env::consts::ARCH` names) the way podman does it.
pub fn oci_profile(caps: &[&str], arch: &str) -> Result<Value, String> {
    let (goarch, scmp) = match arch {
        "x86_64" => ("amd64", "SCMP_ARCH_X86_64"),
        "aarch64" => ("arm64", "SCMP_ARCH_AARCH64"),
        other => return Err(format!("no seccomp profile for arch {other}")),
    };
    let src: Value = serde_json::from_str(PODMAN_PROFILE).map_err(|e| e.to_string())?;

    let mut architectures = vec![scmp];
    for entry in src["archMap"].as_array().into_iter().flatten() {
        if entry["architecture"] == scmp {
            architectures.extend(strings(entry, "subArchitectures"));
        }
    }

    let mut syscalls = Vec::new();
    for rule in src["syscalls"].as_array().ok_or("profile without syscalls")? {
        let (inc, exc) = (&rule["includes"], &rule["excludes"]);
        let excluded = strings(exc, "arches").any(|a| a == goarch) || strings(exc, "caps").any(|c| caps.contains(&c));
        let wrong_arch = inc["arches"].as_array().is_some_and(|a| !a.is_empty() && !a.iter().any(|a| a == goarch));
        let missing_cap = !strings(inc, "caps").all(|c| caps.contains(&c));
        if excluded || wrong_arch || missing_cap {
            continue;
        }
        let mut out = Map::new();
        for key in ["names", "action", "errnoRet", "args"] {
            let v = &rule[key];
            if !v.is_null() && v.as_array().is_none_or(|a| !a.is_empty()) {
                out.insert(key.into(), v.clone());
            }
        }
        syscalls.push(Value::Object(out));
    }

    Ok(json!({
        "defaultAction": src["defaultAction"],
        "defaultErrnoRet": src["defaultErrnoRet"],
        "architectures": architectures,
        "syscalls": syscalls,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Actions of every rule naming `name`.
    fn actions(p: &Value, name: &str) -> Vec<String> {
        p["syscalls"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|r| strings(r, "names").any(|n| n == name))
            .map(|r| r["action"].as_str().unwrap().to_string())
            .collect()
    }

    #[test]
    fn embedded_profile_is_the_podman_file() {
        use sha2::Digest;
        assert_eq!(PODMAN_PROFILE.len(), 17525);
        let digest: String = sha2::Sha256::digest(PODMAN_PROFILE.as_bytes()).iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(digest, "886ae167646b7e5db381ecf7c31e6de720a8e8da15cf3202fe1f67f424af2b75");
    }

    #[test]
    fn profile_blocks_what_podman_blocks_and_allows_nesting() {
        for arch in ["x86_64", "aarch64"] {
            let p = oci_profile(&DEFAULT_CAPS, arch).unwrap();
            assert_eq!(p["defaultAction"], "SCMP_ACT_ERRNO");
            assert_eq!(p["defaultErrnoRet"], 38);
            for name in [
                "kexec_load", "add_key", "request_key", "bpf", "perf_event_open", "open_by_handle_at",
                "init_module", "finit_module", "delete_module", "clock_settime", "acct",
            ] {
                assert!(!actions(&p, name).iter().any(|a| a == "SCMP_ACT_ALLOW"), "{arch}: {name} allowed");
            }
            for name in [
                "read", "write", "chown", "setuid", "setgid", "chroot", "clone", "clone3", "unshare",
                "mount", "umount2", "pivot_root", "keyctl", "ptrace",
            ] {
                assert_eq!(actions(&p, name), ["SCMP_ACT_ALLOW"], "{arch}: {name}");
            }
        }
    }

    #[test]
    fn filtered_profile_keeps_argument_filters_and_refusals() {
        for arch in ["x86_64", "aarch64"] {
            let p = oci_profile(&DEFAULT_CAPS, arch).unwrap();
            let rules = |name: &str| -> Vec<Value> {
                p["syscalls"].as_array().unwrap().iter().filter(|r| strings(r, "names").any(|n| n == name)).cloned().collect()
            };
            for name in ["personality", "socket"] {
                let found = rules(name);
                assert!(!found.is_empty(), "{arch}: {name}");
                for r in found {
                    assert!(r["args"].as_array().is_some_and(|a| !a.is_empty()), "{arch}: {name} lost args: {r}");
                }
            }
            let denied: Vec<Value> = rules("socket").into_iter().filter(|r| r["action"] == "SCMP_ACT_ERRNO").collect();
            assert_eq!(denied.len(), 1, "{arch}");
            assert_eq!(denied[0]["errnoRet"], 22, "{arch}");
            for name in ["userfaultfd", "vmsplice", "swapon", "iopl", "ioperm", "kcmp", "quotactl", "syscall"] {
                assert_eq!(actions(&p, name), ["SCMP_ACT_ERRNO"], "{arch}: {name}");
            }
            // both rules are in the podman file
            assert_eq!(actions(&p, "setns"), ["SCMP_ACT_ALLOW", "SCMP_ACT_ERRNO"], "{arch}: setns");
        }
    }

    #[test]
    fn profile_follows_caps_and_arch() {
        let none = oci_profile(&[], "x86_64").unwrap();
        assert_eq!(actions(&none, "chroot"), ["SCMP_ACT_ERRNO"]);
        assert_eq!(actions(&none, "arch_prctl"), ["SCMP_ACT_ALLOW"]);
        assert_eq!(none["architectures"], json!(["SCMP_ARCH_X86_64", "SCMP_ARCH_X86", "SCMP_ARCH_X32"]));
        let arm = oci_profile(&[], "aarch64").unwrap();
        assert!(actions(&arm, "arch_prctl").is_empty());
        assert_eq!(arm["architectures"], json!(["SCMP_ARCH_AARCH64", "SCMP_ARCH_ARM"]));
        assert!(oci_profile(&[], "mips").is_err());
    }

    #[test]
    fn seccomp_support_is_read_from_crun_features() {
        assert!(crun_has_seccomp("crun version 1.21\n+SYSTEMD +CAP +SECCOMP +EBPF\n"));
        assert!(!crun_has_seccomp("crun version 1.21\n+SYSTEMD +CAP -SECCOMP +EBPF\n"));
        assert!(!crun_has_seccomp(""));
    }
}
