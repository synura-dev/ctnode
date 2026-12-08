//! `policy.toml`: the owner's hard ceilings (self-host). Missing default file = safe default; anything else wrong = fail closed.
use crate::recipe::NodeRecipe;
use ctcommon::sbspec::{Policy, Trust};
use std::path::{Path, PathBuf};

/// Values `allow_unsafe` may hold. `hostinet` is parsed and kept, but nothing consumes it yet.
// TODO(T8): NodeRecipe has no host-network field; wire `hostinet` when the resolver gets one (no behaviour invented here).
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
}

pub fn default_path(config_dir: &Path) -> PathBuf {
    config_dir.join("policy.toml")
}

/// `explicit` = the user passed `--policy`: a missing file is then an error, not the default.
pub fn load(path: &Path, explicit: bool) -> Result<Loaded, PolicyError> {
    let err = |code, line, msg: String| PolicyError {
        code,
        file: path.to_path_buf(),
        line,
        msg,
    };
    let md = match std::fs::metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && !explicit => {
            return Ok(Loaded {
                policy: Policy::default(),
                source: None,
            })
        }
        Err(e) => return Err(err("policy_unreadable", None, e.to_string())),
    };
    if !md.is_file() {
        return Err(err("policy_unreadable", None, "not a regular file".into()));
    }
    // same owner/mode rule as the state base: another user must not be able to loosen the owner's floor
    crate::runtime_ext::check_state_base(path).map_err(|_| {
        err(
            "policy_perm",
            None,
            "not owned by us or group/other-writable (chmod 600)".into(),
        )
    })?;
    let s =
        std::fs::read_to_string(path).map_err(|e| err("policy_unreadable", None, e.to_string()))?;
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
    Ok(Loaded {
        policy,
        source: Some(path.to_path_buf()),
    })
}

/// Policy -> runtime gate. `max_resources` is not here: it goes to the resolver (`sbspec::resolve`) from `Loaded.policy`.
pub fn apply(p: &Policy, r: &mut NodeRecipe) {
    r.min_isolation = p.min_isolation;
    r.allow_unsafe_crun = p.allow_unsafe.iter().any(|v| v == "crun");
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
}
