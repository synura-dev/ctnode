//! Built-in profiles (Task T4, SH design 5.4 + D9). The resolver treats 0 / empty as
//! "unlimited" at the node, so every profile sets non-zero memory and disk.
use super::{Egress, NodeCaps, Profile, ProfileName, Resources};
use crate::isolation::IsolationLevel;

fn res(cpus: f64, memory: &str, disk: &str) -> Resources {
    Resources {
        cpus: Some(cpus),
        memory: Some(memory.into()),
        disk: Some(disk.into()),
        ..Default::default()
    }
}

fn profile(
    name: ProfileName,
    default_resources: Resources,
    max_resources: Resources,
    allow_ports: bool,
    egress: Egress,
    runtime_prefs: &[&str],
    min_isolation: IsolationLevel,
) -> Profile {
    Profile {
        name,
        default_resources,
        max_resources,
        allow_ports,
        allow_public_bind: false,
        egress,
        runtime_prefs: runtime_prefs.iter().map(|s| s.to_string()).collect(),
        min_isolation,
    }
}

// shortcut: max disk values are proposals pending Q9.
/// All built-in profiles. Egress is never `direct` (needs hostinet policy).
pub fn builtin() -> Vec<Profile> {
    use IsolationLevel::{Gvisor, Microvm};
    vec![
        profile(
            ProfileName::Web,
            res(0.5, "256MiB", "1GiB"),
            res(2.0, "2GiB", "10GiB"),
            true,
            Egress::Allowlist,
            &["ct-runsc"],
            Gvisor,
        ),
        profile(
            ProfileName::Db,
            res(1.0, "512MiB", "5GiB"),
            res(4.0, "8GiB", "50GiB"),
            false,
            Egress::None,
            &["ct-runsc"],
            Gvisor,
        ),
        profile(
            ProfileName::Dev,
            res(1.0, "1GiB", "5GiB"),
            res(4.0, "8GiB", "50GiB"),
            true,
            Egress::Allowlist,
            &["ct-runsc"],
            Gvisor,
        ),
        profile(
            ProfileName::Job,
            res(1.0, "512MiB", "2GiB"),
            res(4.0, "8GiB", "20GiB"),
            false,
            Egress::Allowlist,
            &["runsc-direct", "ct-runsc"],
            Gvisor,
        ),
        // vm: D13, never runs in v0.1; values only keep the invariants (non-zero, not direct).
        profile(
            ProfileName::Vm,
            res(1.0, "1GiB", "5GiB"),
            res(4.0, "8GiB", "50GiB"),
            false,
            Egress::None,
            &["firecracker"],
            Microvm,
        ),
    ]
}

pub fn get(name: ProfileName) -> Profile {
    builtin()
        .into_iter()
        .find(|p| p.name == name)
        .expect("builtin profile")
}

/// Whether this node can serve the profile; `Err` carries a stable reason code.
pub fn available(p: &Profile, caps: &NodeCaps) -> Result<(), &'static str> {
    if p.name == ProfileName::Vm {
        return Err("profile_unavailable"); // D13: vm never runs in v0.1
    }
    if p.min_isolation == IsolationLevel::Microvm && !caps.kvm {
        return Err("kvm_required");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn size_ok(s: &Option<String>) -> bool {
        let s = s.as_deref().unwrap_or("");
        let n: String = s.chars().take_while(|c| c.is_ascii_digit()).collect();
        n.parse::<u64>().map(|v| v > 0).unwrap_or(false)
    }

    #[test]
    fn all_builtins_present_and_roundtrip() {
        let all = builtin();
        assert_eq!(all.len(), 5);
        for p in &all {
            let j = serde_json::to_string(p).unwrap();
            assert_eq!(&serde_json::from_str::<Profile>(&j).unwrap(), p);
            assert!(!p.runtime_prefs.is_empty());
        }
    }

    #[test]
    fn default_memory_disk_never_zero_or_empty() {
        for p in builtin() {
            for r in [&p.default_resources, &p.max_resources] {
                assert!(size_ok(&r.memory), "{:?} memory", p.name);
                assert!(size_ok(&r.disk), "{:?} disk", p.name);
                assert!(r.cpus.unwrap_or(0.0) > 0.0, "{:?} cpus", p.name);
            }
        }
    }

    #[test]
    fn no_profile_egress_direct() {
        assert!(builtin().iter().all(|p| p.egress != Egress::Direct));
    }

    #[test]
    fn default_min_isolation_gvisor_except_vm() {
        for p in builtin() {
            let want = if p.name == ProfileName::Vm {
                IsolationLevel::Microvm
            } else {
                IsolationLevel::Gvisor
            };
            assert_eq!(p.min_isolation, want, "{:?}", p.name);
        }
    }

    #[test]
    fn runtime_prefs_use_real_runtime_names() {
        for p in builtin().iter().filter(|p| p.name != ProfileName::Vm) {
            for n in &p.runtime_prefs {
                assert!(
                    ["ct-runsc", "runsc-direct"].contains(&n.as_str()),
                    "{:?} {n}",
                    p.name
                );
            }
        }
    }

    #[test]
    fn vm_always_unavailable() {
        let vm = get(ProfileName::Vm);
        for kvm in [false, true] {
            let caps = NodeCaps {
                kvm,
                ..Default::default()
            };
            assert!(available(&vm, &caps).is_err());
        }
    }

    #[test]
    fn available_follows_kvm_for_microvm_floor() {
        let mut p = get(ProfileName::Web);
        let no = NodeCaps::default();
        let yes = NodeCaps {
            kvm: true,
            ..Default::default()
        };
        assert!(available(&p, &no).is_ok());
        p.min_isolation = IsolationLevel::Microvm;
        assert_eq!(available(&p, &no), Err("kvm_required"));
        assert!(available(&p, &yes).is_ok());
    }
}
