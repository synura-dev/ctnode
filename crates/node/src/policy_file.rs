//! `policy.toml`: the owner's hard ceilings (self-host). Missing default file = safe default; anything else wrong = fail closed.
use crate::recipe::NodeRecipe;
use ctcommon::isolation::IsolationLevel;
use ctcommon::sbspec::{Policy, Trust};
use std::path::{Path, PathBuf};

/// Values `allow_unsafe` may hold. `hostinet` is accepted for `sbspec` direct-egress checks,
/// but `NodeRecipe` / runtime enforcement does not yet support it; loading it emits a warning.
const UNSAFE_KNOWN: [&str; 2] = ["crun", "hostinet"];

#[derive(Debug, PartialEq, Eq)]
pub struct PolicyError {
    /// Stable code: policy_unreadable | policy_perm | policy_invalid | policy_unsafe_unknown.
    pub code: &'static str,
    pub file: PathBuf,
    pub line: Option<usize>,
    pub msg: String,
}

impl std::fmt::Display for PolicyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code, self.file.display())?;
        if let Some(l) = self.line {
            write!(f, ":{l}")?;
        }
        write!(f, ": {}", self.msg)
    }
}

impl std::error::Error for PolicyError {}

#[derive(Debug, PartialEq)]
pub struct Loaded {
    pub policy: Policy,
    /// None = no file, built-in default.
    pub source: Option<PathBuf>,
    /// Non-fatal notes (deprecated legacy file); callers log them.
    pub warnings: Vec<String>,
}

pub fn default_path(config_dir: &Path) -> PathBuf {
    config_dir.join("policy.toml")
}

/// Policy file size cap (a real one is a few hundred bytes).
const MAX_POLICY_BYTES: u64 = 1024 * 1024;

/// `explicit` = the user passed `--policy`: a missing file is then an error, not the default.
/// One open (O_NOFOLLOW), every check on that fd, read from that same fd (no check/use gap).
pub fn load(path: &Path, explicit: bool) -> Result<Loaded, PolicyError> {
    use std::io::Read;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let err = |code, line, msg: String| PolicyError {
        code,
        file: path.to_path_buf(),
        line,
        msg,
    };
    let mut f = match std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
    {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && !explicit => {
            return Ok(Loaded {
                policy: Policy::default(),
                source: None,
                warnings: vec![],
            })
        }
        Err(e) => return Err(err("policy_unreadable", None, e.to_string())),
    };
    let md = f
        .metadata()
        .map_err(|e| err("policy_unreadable", None, e.to_string()))?;
    if !md.is_file() {
        return Err(err("policy_unreadable", None, "not a regular file".into()));
    }
    if md.len() > MAX_POLICY_BYTES {
        return Err(err(
            "policy_unreadable",
            None,
            "file too big (>1 MiB)".into(),
        ));
    }
    // same owner/mode rule as the state base: another user must not be able to loosen the owner's floor
    let euid = unsafe { libc::geteuid() };
    if md.uid() != euid || md.mode() & 0o022 != 0 {
        return Err(err(
            "policy_perm",
            None,
            "not owned by us or group/other-writable (chmod 600)".into(),
        ));
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    if crate::runtime_ext::check_state_base(parent).is_err() {
        return Err(err(
            "policy_perm",
            None,
            "parent dir not owned by us or group/other-writable".into(),
        ));
    }
    let mut s = String::new();
    (&mut f)
        .take(MAX_POLICY_BYTES + 1)
        .read_to_string(&mut s)
        .map_err(|e| err("policy_unreadable", None, e.to_string()))?;
    if s.len() as u64 > MAX_POLICY_BYTES {
        return Err(err(
            "policy_unreadable",
            None,
            "file too big (>1 MiB)".into(),
        ));
    }
    let policy: Policy = toml::from_str(&s).map_err(|e| {
        let line = e
            .span()
            .map(|r| s[..r.start.min(s.len())].matches('\n').count() + 1);
        err("policy_invalid", line, e.message().to_string())
    })?;
    if let Some(bad) = policy
        .allow_unsafe
        .iter()
        .find(|v| !UNSAFE_KNOWN.contains(&v.as_str()))
    {
        return Err(err(
            "policy_unsafe_unknown",
            None,
            format!("allow_unsafe: unknown value {bad:?} (known: crun, hostinet)"),
        ));
    }
    let crun = policy.allow_unsafe.iter().any(|v| v == "crun");
    if policy.min_isolation == IsolationLevel::None && !crun {
        return Err(err(
            "policy_invalid",
            None,
            "min_isolation \"none\" requires allow_unsafe to contain \"crun\"".into(),
        ));
    }
    if policy.min_isolation == IsolationLevel::Microvm && crun {
        return Err(err(
            "policy_invalid",
            None,
            "min_isolation \"microvm\" contradicts allow_unsafe \"crun\" (crun is below microvm)"
                .into(),
        ));
    }
    let mut warnings = vec![];
    if policy.allow_unsafe.iter().any(|v| v == "hostinet") {
        warnings.push(
            "allow_unsafe contains \"hostinet\", which is parsed for sbspec direct-egress checks but not yet supported/enforced by the runtime"
                .to_string(),
        );
    }
    validate_gpu(&policy, crun).map_err(|m| err("policy_invalid", None, m))?;
    Ok(Loaded {
        policy,
        source: Some(path.to_path_buf()),
        warnings,
    })
}

/// `load`, then the self-host extras: no policy file but a legacy `<state>/standalone.toml` -> mapped to a Policy
/// (+ deprecated warning); empty `max_resources` -> per-sandbox caps from this machine (`AutoLimits`).
pub fn load_effective(
    path: &Path,
    explicit: bool,
    state_dir: &Path,
) -> Result<Loaded, PolicyError> {
    load_effective_with(
        path,
        explicit,
        state_dir,
        &crate::standalone::Machine::detect(state_dir),
    )
}

pub(crate) fn load_effective_with(
    path: &Path,
    explicit: bool,
    state_dir: &Path,
    m: &crate::standalone::Machine,
) -> Result<Loaded, PolicyError> {
    let mut l = load(path, explicit)?;
    if l.source.is_none() {
        let legacy = state_dir.join("standalone.toml");
        if let Some(p) = crate::standalone::legacy_policy(state_dir).map_err(|msg| PolicyError {
            code: "policy_invalid",
            file: legacy.clone(),
            line: None,
            msg,
        })? {
            l.warnings.push(format!(
                "{} is deprecated: move its limits to policy.toml (mapped to a policy for now)",
                legacy.display()
            ));
            l.policy = p;
            l.source = Some(legacy);
        }
    }
    crate::standalone::fill_auto_caps(&mut l.policy.max_resources, m);
    Ok(l)
}

/// Policy -> runtime gate. `max_resources` is not here: it goes to the resolver (`sbspec::resolve`) from `Loaded.policy`.
pub fn apply(p: &Policy, r: &mut NodeRecipe) {
    r.min_isolation = p.min_isolation;
    r.allow_unsafe_crun = p.allow_unsafe.iter().any(|v| v == "crun");
    r.gpu.devices = p.gpu.devices.clone();
    r.gpu.vram_reserve_mb = p.gpu.vram_reserve_mb;
    r.gpu.ctx_overhead_mb = p.gpu.ctx_overhead_mb.min(4096); // clamp 0..=4096
    r.gpu.opts = p.gpu.optimizations.iter().filter_map(|o| gpu_opt(o)).collect();
}

fn gpu_opt(s: &str) -> Option<crate::gpu::GpuOpt> {
    use crate::gpu::GpuOpt as O;
    match s {
        "jit_cache" => Some(O::JitCache),
        "lazy" => Some(O::Lazy),
        "keeper" => Some(O::Keeper),
        "admission" => Some(O::Admission),
        _ => None,
    }
}

use crate::gpu::gpu_device_ok;

fn validate_gpu(p: &Policy, crun: bool) -> Result<(), String> {
    if let Some(bad) = p.gpu.devices.iter().find(|d| !gpu_device_ok(d)) {
        return Err(format!(
            "gpu.devices: invalid CDI device {bad:?} (want nvidia.com/gpu=<index>)"
        ));
    }
    if let Some(bad) = p.gpu.optimizations.iter().find(|o| gpu_opt(o).is_none()) {
        return Err(format!(
            "gpu.optimizations: unknown value {bad:?} (known: jit_cache, lazy, keeper, admission)"
        ));
    }
    if !p.gpu.devices.is_empty() && !crun {
        return Err("gpu.devices requires allow_unsafe to contain \"crun\"".into());
    }
    Ok(())
}

pub fn summary(l: &Loaded) -> String {
    let p = &l.policy;
    let src = l
        .source
        .as_ref()
        .map_or("built-in default".to_string(), |s| s.display().to_string());
    let trust = match p.trust {
        Trust::Project => "project",
        Trust::Owner => "owner",
        Trust::Both => "both",
    };
    format!(
        "policy: min_isolation={:?} allow_unsafe={:?} trust={trust} extension_keys={}{} source={src}\n",
        p.min_isolation,
        p.allow_unsafe,
        p.extension_keys.len(),
        if p.trust != Trust::Both && !p.extension_keys.is_empty() {
            " (ignored: trust is not both)"
        } else {
            ""
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use ctcommon::isolation::IsolationLevel as L;
    use std::os::unix::fs::PermissionsExt;

    fn file(body: &str, mode: u32) -> (tempfile::TempDir, PathBuf) {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("policy.toml");
        std::fs::write(&p, body).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
        (d, p)
    }

    #[test]
    fn missing_default_file_is_safe_default() {
        let d = tempfile::tempdir().unwrap();
        let l = load(&default_path(d.path()), false).unwrap();
        assert_eq!(l.source, None);
        assert_eq!(l.policy.min_isolation, L::Gvisor);
        assert_eq!(l.policy.trust, Trust::Project);
        assert!(l.policy.allow_unsafe.is_empty());
    }

    #[test]
    fn missing_explicit_file_is_error() {
        let d = tempfile::tempdir().unwrap();
        assert_eq!(
            load(&d.path().join("x.toml"), true).unwrap_err().code,
            "policy_unreadable"
        );
    }

    #[test]
    fn corrupt_unknown_field_wrong_type_fail_closed_with_line() {
        let (_d, p) = file("trust = \"project\"\nmin_isolation = [", 0o600);
        let e = load(&p, false).unwrap_err();
        assert_eq!((e.code, e.line), ("policy_invalid", Some(2)));
        let (_d, p) = file("# c\nbogus = 1\n", 0o600);
        let e = load(&p, false).unwrap_err();
        assert_eq!((e.code, e.line), ("policy_invalid", Some(2)));
        let (_d, p) = file("allow_unsafe = \"crun\"\n", 0o600);
        assert_eq!(load(&p, false).unwrap_err().code, "policy_invalid");
        let (_d, p) = file("allow_unsafe = [\"typo\"]\n", 0o600);
        assert_eq!(load(&p, false).unwrap_err().code, "policy_unsafe_unknown");
        assert!(load(&p, false)
            .unwrap_err()
            .to_string()
            .contains("policy_unsafe_unknown"));
    }

    #[test]
    fn group_or_other_writable_refused() {
        for m in [0o620, 0o602, 0o666] {
            let (_d, p) = file("", m);
            assert_eq!(load(&p, false).unwrap_err().code, "policy_perm", "{m:o}");
        }
        let (_d, p) = file("", 0o644);
        assert!(load(&p, false).is_ok());
    }

    #[test]
    fn allow_crun_selects_crun_with_unsafe_label_and_floor_refuses() {
        let (_d, p) = file(
            "allow_unsafe = [\"crun\", \"hostinet\"]\nextension_keys = [\"k\"]\n",
            0o600,
        );
        let l = load(&p, false).unwrap();
        let mut r = NodeRecipe {
            gvisor_ready: false,
            ..NodeRecipe::default()
        };
        assert_eq!(
            crate::spec::select_runtime(&r).unwrap_err(),
            "isolation_below_floor"
        );
        apply(&l.policy, &mut r);
        let sel = crate::spec::select_runtime(&r).unwrap();
        assert_eq!(sel.name, "crun");
        let mut cs = serde_json::json!({"labels": {}});
        assert!(crate::spec::mark_unsafe(&mut cs, &sel));
        assert_eq!(cs["labels"]["ct.unsafe"], "crun");
        assert!(summary(&l).contains("ignored"));

        let (_d, p) = file("min_isolation = \"microvm\"\n", 0o600);
        let mut r = NodeRecipe {
            gvisor_ready: true,
            ..NodeRecipe::default()
        };
        apply(&load(&p, false).unwrap().policy, &mut r);
        assert_eq!(
            crate::spec::select_runtime(&r).unwrap_err(),
            "isolation_below_floor"
        );
    }

    #[test]
    fn none_needs_crun_and_microvm_contradicts_crun() {
        let (_d, p) = file("min_isolation = \"none\"\n", 0o600);
        let e = load(&p, false).unwrap_err();
        assert_eq!(e.code, "policy_invalid");
        assert!(e.msg.contains("crun"), "{}", e.msg);
        let (_d, p) = file(
            "min_isolation = \"none\"\nallow_unsafe = [\"crun\"]\n",
            0o600,
        );
        assert_eq!(load(&p, false).unwrap().policy.min_isolation, L::None);
        let (_d, p) = file(
            "min_isolation = \"microvm\"\nallow_unsafe = [\"crun\"]\n",
            0o600,
        );
        let e = load(&p, false).unwrap_err();
        assert_eq!(e.code, "policy_invalid");
        assert!(e.msg.contains("contradicts"), "{}", e.msg);
    }

    #[test]
    fn every_level_parses_and_userns_error_names_the_values() {
        for (v, want, extra) in [
            ("none", L::None, "allow_unsafe = [\"crun\"]\n"),
            ("userns-container", L::UsernsContainer, ""),
            ("gvisor", L::Gvisor, ""),
            ("microvm", L::Microvm, ""),
        ] {
            let (_d, p) = file(&format!("min_isolation = \"{v}\"\n{extra}"), 0o600);
            assert_eq!(load(&p, false).unwrap().policy.min_isolation, want, "{v}");
        }
        let (_d, p) = file("min_isolation = \"userns\"\n", 0o600);
        let e = load(&p, false).unwrap_err();
        assert_eq!(e.code, "policy_invalid");
        for name in ["none", "userns-container", "gvisor", "microvm"] {
            assert!(e.msg.contains(name), "{name} missing in {}", e.msg);
        }
    }

    #[test]
    fn symlink_dir_and_oversize_refused() {
        let (d, p) = file("", 0o600);
        let link = d.path().join("l.toml");
        std::os::unix::fs::symlink(&p, &link).unwrap();
        assert_eq!(load(&link, false).unwrap_err().code, "policy_unreadable");
        let sub = d.path().join("dir.toml");
        std::fs::create_dir(&sub).unwrap();
        assert_eq!(load(&sub, false).unwrap_err().code, "policy_unreadable");
        let big = format!("# {}\n", "x".repeat(2 * 1024 * 1024));
        let (_d, p) = file(&big, 0o600);
        let e = load(&p, false).unwrap_err();
        assert_eq!(e.code, "policy_unreadable");
        assert!(e.msg.contains("too big"), "{}", e.msg);
    }

    #[test]
    fn writable_parent_dir_refused() {
        let (d, p) = file("", 0o600);
        std::fs::set_permissions(d.path(), std::fs::Permissions::from_mode(0o777)).unwrap();
        assert_eq!(load(&p, false).unwrap_err().code, "policy_perm");
        std::fs::set_permissions(d.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    }

    fn machine() -> crate::standalone::Machine {
        crate::standalone::Machine {
            mem: 16 << 30,
            cpus: 8.0,
            disk: 500 << 30,
            pids: 100_000,
        }
    }

    #[test]
    fn empty_max_resources_filled_from_auto_limits_owner_values_kept() {
        let d = tempfile::tempdir().unwrap();
        let l = load_effective_with(&default_path(d.path()), false, d.path(), &machine()).unwrap();
        let r = &l.policy.max_resources;
        assert!(r.cpus.is_some() && r.memory.is_some() && r.disk.is_some());
        assert!(l.warnings.is_empty());
        let (_d, p) = file("[max_resources]\nmemory = \"300MiB\"\n", 0o600);
        let l = load_effective_with(&p, false, _d.path(), &machine()).unwrap();
        assert_eq!(l.policy.max_resources.memory.as_deref(), Some("300MiB"));
        assert!(l.policy.max_resources.cpus.is_some());
    }

    #[test]
    fn legacy_standalone_toml_maps_to_policy_with_deprecation() {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(
            d.path().join("standalone.toml"),
            "max_cpus = 1.5\nmax_memory_bytes = 1073741824\nimages = [\"docker.io/library/*\"]\n",
        )
        .unwrap();
        let l = load_effective_with(&default_path(d.path()), false, d.path(), &machine()).unwrap();
        assert_eq!(l.policy.max_resources.cpus, Some(1.5));
        assert_eq!(l.policy.max_resources.memory.as_deref(), Some("1024MiB"));
        assert!(l.policy.max_resources.disk.is_some(), "auto-filled");
        assert_eq!(l.policy.image_allowlist, ["docker.io/library/*"]);
        assert!(l.warnings.iter().any(|w| w.contains("deprecated")));
        // policy.toml wins: legacy file ignored
        let p = d.path().join("policy.toml");
        std::fs::write(&p, "").unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
        let l = load_effective_with(&p, false, d.path(), &machine()).unwrap();
        assert!(l.warnings.is_empty());
        assert_ne!(l.policy.max_resources.cpus, Some(1.5));
        // corrupt legacy file fails closed
        std::fs::remove_file(&p).unwrap();
        std::fs::write(d.path().join("standalone.toml"), "max_sandboxes = [").unwrap();
        let e =
            load_effective_with(&default_path(d.path()), false, d.path(), &machine()).unwrap_err();
        assert_eq!(e.code, "policy_invalid");
    }

    #[test]
    fn no_policy_file_leaves_recipe_gate_unchanged() {
        let d = tempfile::tempdir().unwrap();
        let before = NodeRecipe::default();
        let mut r = NodeRecipe::default();
        apply(
            &load(&default_path(d.path()), false).unwrap().policy,
            &mut r,
        );
        assert_eq!(r.min_isolation, before.min_isolation);
        assert_eq!(r.allow_unsafe_crun, before.allow_unsafe_crun);
    }

    #[test]
    fn hostinet_emits_unsupported_warning() {
        let (_d, p) = file("allow_unsafe = [\"hostinet\"]\n", 0o600);
        let l = load(&p, false).unwrap();
        assert!(
            l.warnings
                .iter()
                .any(|w| w.contains("hostinet") && w.contains("not yet supported")),
            "{:?}",
            l.warnings
        );
        let (_d, p) = file("allow_unsafe = [\"crun\"]\n", 0o600);
        let l = load(&p, false).unwrap();
        assert!(l.warnings.is_empty(), "{:?}", l.warnings);
    }
}

#[cfg(test)]
mod gpu_policy_tests {
    use super::*;
    use crate::gpu::GpuOpt;
    use std::os::unix::fs::PermissionsExt;

    fn load_str(body: &str) -> Result<Loaded, PolicyError> {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("policy.toml");
        std::fs::write(&p, body).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
        load(&p, false)
    }

    const CRUN: &str = "allow_unsafe = [\"crun\"]\n";

    #[test]
    fn devices_require_crun() {
        let e = load_str("[gpu]\ndevices = [\"nvidia.com/gpu=0\"]\n").unwrap_err();
        assert_eq!(e.code, "policy_invalid");
        let ok = format!("{CRUN}[gpu]\ndevices = [\"nvidia.com/gpu=0\", \"nvidia.com/gpu=1\"]\n");
        assert!(load_str(&ok).is_ok());
        // empty devices need nothing
        assert!(load_str("[gpu]\nvram_reserve_mb = 100\n").is_ok());
    }

    #[test]
    fn bad_device_names_rejected() {
        for d in [
            "/dev/nvidia0",
            "nvidia.com/gpu=0;x",
            "nvidia.com/gpu=",
            "nvidia.com/gpu=-1",
            "nvidia.com/gpu=all",
            "x/y=0",
            "",
        ] {
            let e = load_str(&format!("{CRUN}[gpu]\ndevices = [{d:?}]\n")).unwrap_err();
            assert_eq!(e.code, "policy_invalid", "{d}");
        }
    }

    #[test]
    fn unknown_optimization_rejected() {
        let e = load_str("[gpu]\noptimizations = [\"lazy\", \"turbo\"]\n").unwrap_err();
        assert_eq!(e.code, "policy_invalid");
    }

    #[test]
    fn ctx_overhead_default_copied_and_clamped() {
        let mut r = NodeRecipe::default();
        apply(&load_str(&format!("{CRUN}[gpu]\ndevices = [\"nvidia.com/gpu=0\"]\n")).unwrap().policy, &mut r);
        assert_eq!(r.gpu.ctx_overhead_mb, 192);
        apply(&load_str(&format!("{CRUN}[gpu]\nctx_overhead_mb = 256\n")).unwrap().policy, &mut r);
        assert_eq!(r.gpu.ctx_overhead_mb, 256);
        apply(&load_str(&format!("{CRUN}[gpu]\nctx_overhead_mb = 999999\n")).unwrap().policy, &mut r);
        assert_eq!(r.gpu.ctx_overhead_mb, 4096);
    }

    #[test]
    fn apply_copies_gpu_to_recipe() {
        let body = format!("{CRUN}[gpu]\ndevices = [\"nvidia.com/gpu=0\"]\nvram_reserve_mb = 512\noptimizations = [\"lazy\", \"admission\"]\n");
        let l = load_str(&body).unwrap();
        let mut r = NodeRecipe::default();
        apply(&l.policy, &mut r);
        assert_eq!(r.gpu.devices, vec!["nvidia.com/gpu=0".to_string()]);
        assert_eq!(r.gpu.vram_reserve_mb, 512);
        let want: std::collections::BTreeSet<GpuOpt> =
            [GpuOpt::Lazy, GpuOpt::Admission].into_iter().collect();
        assert_eq!(r.gpu.opts, want);
        assert!(r.gpu.ext.is_none());
    }

    #[test]
    fn default_policy_gpu_off() {
        let mut r = NodeRecipe::default();
        apply(&Policy::default(), &mut r);
        assert!(r.gpu.devices.is_empty());
    }
}
