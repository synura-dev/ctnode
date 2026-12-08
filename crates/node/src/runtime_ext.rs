//! RuntimeRegistry (Task R1): load `[runtime]` of an extension manifest, verify, copy, probe, register.
//! Fail closed: bad sig/sha/args or a failed probe means the runtime is NOT registered (never downgraded).
use crate::ext_host::verify_bytes_signature;
use ctcommon::isolation::{IsolationLevel, IsolationProbe, RuntimeDecl, RuntimeKind, RUNTIME_KIND_UNSUPPORTED};
use sha2::{Digest, Sha256};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

/// Error codes for doctor + audit.
pub const E_KIND: &str = RUNTIME_KIND_UNSUPPORTED;
pub const E_DECL: &str = "runtime_decl_invalid";
pub const E_SIG: &str = "runtime_sig_invalid";
pub const E_SHA: &str = "runtime_sha_mismatch";
pub const E_ARGS: &str = "runtime_args_forbidden";
pub const E_IO: &str = "runtime_io";
pub const E_PROBE: &str = "runtime_probe_failed";

/// Exact flags / prefixes a runtime extension may never pass (the core owns network, debug and test switches).
pub const FORBIDDEN_ARG_PREFIXES: &[&str] = &[
    "--network",          // --network=host / none etc: the core owns the sandbox network
    "--host-uds",         // host unix socket access
    "--host-fifo",
    "--debug-log",        // would write outside the state dir
    "--log=",
    "--log-fd",
    "--panic-log",
    "--profile",          // pprof files to host paths
    "--TESTONLY",         // --TESTONLY-*: test switches that weaken isolation
    "--testonly",
    "--overlay2",         // rootfs overlay is chosen by the core (recipe gvisor cfg)
    "--file-access=shared",
    "--rootless=false",
    "--ignore-cgroups",
    "--directfs=true",
];

/// Returns the first forbidden arg, if any. Matching is case-insensitive and also catches `--flag value` splits via the flag part.
pub fn forbidden_arg(args: &[String]) -> Option<&str> {
    args.iter().map(String::as_str).find(|a| {
        let a = a.to_ascii_lowercase();
        FORBIDDEN_ARG_PREFIXES.iter().any(|p| a.starts_with(&p.to_ascii_lowercase()))
    })
}

/// A runtime that passed load + probe.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegisteredRuntime {
    pub name: String,
    pub path: PathBuf,
    pub args: Vec<String>,
    pub verified: IsolationLevel,
}

#[derive(Default)]
pub struct RuntimeRegistry {
    runtimes: Vec<RegisteredRuntime>,
    /// (runtime name, error code) for doctor + audit; rejected runtimes are listed here only.
    rejected: Vec<(String, String)>,
}

impl RuntimeRegistry {
    pub fn runtimes(&self) -> &[RegisteredRuntime] {
        &self.runtimes
    }
    pub fn rejected(&self) -> &[(String, String)] {
        &self.rejected
    }
    /// Highest verified level (runtime name, level), if any.
    pub fn best(&self) -> Option<(String, IsolationLevel)> {
        self.runtimes.iter().max_by_key(|r| r.verified).map(|r| (r.name.clone(), r.verified))
    }

    /// Fold the registry into the recipe gate used by `check_create`.
    pub fn apply(&self, r: &mut crate::recipe::NodeRecipe) {
        r.isolation_verified = self.best();
    }

    /// Load one runtime declared by an extension living in `ext_dir`.
    /// Steps: validate -> read binary once (no symlink) -> sha256 -> minisign -> copy to `<state>/runtimes/<name>/<sha>/` (0500) -> probe.
    /// On probe failure the runtime is rejected whole (the verdict's `verified` may only equal the declared level).
    pub async fn load(
        &mut self,
        decl: &RuntimeDecl,
        ext_dir: &Path,
        pubkey: &str,
        state_dir: &Path,
        probe: &dyn IsolationProbe,
    ) -> Result<(), String> {
        match self.try_load(decl, ext_dir, pubkey, state_dir, probe).await {
            Ok(r) => {
                self.runtimes.push(r);
                Ok(())
            }
            Err(code) => {
                self.rejected.push((decl.name.clone(), code.clone()));
                Err(code)
            }
        }
    }

    async fn try_load(
        &self,
        decl: &RuntimeDecl,
        ext_dir: &Path,
        pubkey: &str,
        state_dir: &Path,
        probe: &dyn IsolationProbe,
    ) -> Result<RegisteredRuntime, String> {
        if decl.kind != RuntimeKind::Oci {
            return Err(E_KIND.into());
        }
        decl.validate().map_err(|_| E_DECL.to_string())?;
        if !name_ok(&decl.name) || decl.binary.contains('/') || decl.sig.contains('/') {
            return Err(E_DECL.into());
        }
        if forbidden_arg(&decl.args).is_some() {
            return Err(E_ARGS.into());
        }
        let (_f, bytes) = crate::ext_host::open_and_read_binary(&ext_dir.join(&decl.binary)).map_err(|_| E_IO.to_string())?;
        let sha = hex(&Sha256::digest(&bytes));
        if !sha.eq_ignore_ascii_case(decl.sha256.trim()) {
            return Err(E_SHA.into());
        }
        verify_bytes_signature(&bytes, &ext_dir.join(&decl.sig), pubkey).map_err(|_| E_SIG.to_string())?;
        // Copy from the verified in-memory bytes (no TOCTOU against the extension dir).
        let dir = state_dir.join("runtimes").join(&decl.name).join(&sha);
        std::fs::create_dir_all(&dir).map_err(|_| E_IO.to_string())?;
        let path = dir.join(&decl.binary);
        crate::gvisor::write_atomic(&path, &bytes, 0o500).map_err(|_| E_IO.to_string())?;
        let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o500));
        let v = probe.probe(decl).await;
        match v.verified {
            // never accept a level above the declaration, never downgrade: anything short of declared is a rejection
            Some(l) if l == decl.isolation => {
                Ok(RegisteredRuntime { name: decl.name.clone(), path, args: decl.args.clone(), verified: l })
            }
            _ => Err(v.codes.first().cloned().unwrap_or_else(|| E_PROBE.into())),
        }
    }
}

fn name_ok(n: &str) -> bool {
    !n.is_empty() && n.len() <= 63 && n.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use ctcommon::isolation::{ProbeVerdict, RuntimeCaps};

    // Signed fixture shared with ext_host tests: payload b"hello ctmgr extension\n".
    struct P(Option<IsolationLevel>, &'static str);
    #[async_trait::async_trait]
    impl IsolationProbe for P {
        async fn probe(&self, d: &RuntimeDecl) -> ProbeVerdict {
            ProbeVerdict { runtime: d.name.clone(), declared: d.isolation, verified: self.0, codes: vec![self.1.into()] }
        }
    }

    fn decl(args: &[&str], iso: IsolationLevel) -> RuntimeDecl {
        RuntimeDecl {
            kind: RuntimeKind::Oci,
            name: "ct-fake".into(),
            binary: "rt".into(),
            sig: "rt.minisig".into(),
            sha256: String::new(),
            args: args.iter().map(|s| s.to_string()).collect(),
            isolation: iso,
            caps: RuntimeCaps::default(),
        }
    }

    #[test]
    fn forbidden_args_are_listed() {
        for bad in ["--network=host", "--debug-log=/tmp/x", "--TESTONLY-unsafe-nonroot", "--testonly-x", "--overlay2=root:self"] {
            assert!(forbidden_arg(&[bad.into()]).is_some(), "{bad}");
        }
        assert!(forbidden_arg(&["--platform=systrap".into()]).is_none());
    }

    const PK: &str = "RWQBAgMEBQYHCHm1Vi6P5lT5QHixEuipi6eQH4U65pW+1+DjkQutBJZk";
    const WRONG_PK: &str = "RWQREhMUFRYXGOfxYqEL7FWa/qGV5NzoS2lWjV0ssJY+tEbAaF4rF/Lw";
    const PAYLOAD: &[u8] = b"hello ctmgr extension\n";
    const SIG: &str = "untrusted comment: ctmgr test sig\nRUQBAgMEBQYHCB93WU2c46thr8w4fNq66iAs47sOqyWrWoB8vJ7Cs33sRGTS0PuW4AJjzZIsaN5RWrp+pvW2uWlZKU38WdOyLgA=\ntrusted comment: test-unit\nQiUZB4w+XhGWH2MEwZf6CCkdFAJJt3jBeaYfmfQ87On4bTkDcj6ucyVHoOqp4yj+YNBBiNT6d6mBo0sgMQcJBg==\n";

    fn signed_dir() -> (tempfile::TempDir, RuntimeDecl) {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join("rt"), PAYLOAD).unwrap();
        std::fs::write(d.path().join("rt.minisig"), SIG).unwrap();
        let mut decl = decl(&["--platform=systrap"], IsolationLevel::Gvisor);
        decl.sha256 = hex(&Sha256::digest(PAYLOAD));
        (d, decl)
    }

    #[tokio::test]
    async fn good_runtime_is_copied_0500_and_registered() {
        let (d, decl) = signed_dir();
        let st = tempfile::tempdir().unwrap();
        let mut reg = RuntimeRegistry::default();
        reg.load(&decl, d.path(), PK, st.path(), &P(Some(IsolationLevel::Gvisor), "")).await.unwrap();
        let r = &reg.runtimes()[0];
        assert!(r.path.starts_with(st.path().join("runtimes/ct-fake")) && r.path.to_string_lossy().contains(&decl.sha256));
        assert_eq!(std::fs::metadata(&r.path).unwrap().permissions().mode() & 0o777, 0o500);
        assert_eq!(reg.best(), Some(("ct-fake".into(), IsolationLevel::Gvisor)));
    }

    #[tokio::test]
    async fn bad_sig_or_sha_not_registered() {
        let (d, decl) = signed_dir();
        let st = tempfile::tempdir().unwrap();
        let mut reg = RuntimeRegistry::default();
        let ok = P(Some(IsolationLevel::Gvisor), "");
        assert_eq!(reg.load(&decl, d.path(), WRONG_PK, st.path(), &ok).await.unwrap_err(), E_SIG);
        let mut bad = decl.clone();
        bad.sha256 = "00".repeat(32);
        assert_eq!(reg.load(&bad, d.path(), PK, st.path(), &ok).await.unwrap_err(), E_SHA);
        std::fs::write(d.path().join("rt"), b"tampered").unwrap();
        assert!(reg.load(&decl, d.path(), PK, st.path(), &ok).await.is_err());
        assert!(reg.runtimes().is_empty() && !st.path().join("runtimes").exists());
    }

    /// Fake extension declares gvisor but the canary sees crun: dropped whole, create refused.
    #[tokio::test]
    async fn declared_gvisor_but_canary_sees_crun_is_dropped_and_create_refused() {
        let (d, decl) = signed_dir();
        let st = tempfile::tempdir().unwrap();
        let mut reg = RuntimeRegistry::default();
        let e = reg.load(&decl, d.path(), PK, st.path(), &P(None, "probe_leak_meminfo")).await.unwrap_err();
        assert_eq!(e, "probe_leak_meminfo");
        assert_eq!(reg.rejected()[0], ("ct-fake".to_string(), e));
        // a lower verified level is not a silent downgrade either
        assert!(reg.load(&decl, d.path(), PK, st.path(), &P(Some(IsolationLevel::UsernsContainer), "")).await.is_err());
        assert!(reg.runtimes().is_empty());
        let mut r = crate::recipe::NodeRecipe::default();
        reg.apply(&mut r);
        let s: ctcommon::SandboxSpec = serde_json::from_value(serde_json::json!({"key":"u1-a","image":"alpine","cpus":0.5,"cpu_weight":50,"memory_bytes":536870912u64,"swap_bytes":1073741824u64,"pids":512,"nofile":4096,"disk_bytes":2147483648u64,"egress":"proxy_allowlist","labels":{}})).unwrap();
        assert_eq!(crate::spec::check_create(&s, &r).unwrap_err(), "isolation_below_floor");
    }

    #[tokio::test]
    async fn forbidden_args_and_kind_not_registered() {
        let tmp = std::env::temp_dir().join(format!("rt-ext-{}", rand::random::<u32>()));
        std::fs::create_dir_all(&tmp).unwrap();
        let mut reg = RuntimeRegistry::default();
        let d = decl(&["--network=host"], IsolationLevel::Gvisor);
        assert_eq!(reg.load(&d, &tmp, "k", &tmp, &P(Some(IsolationLevel::Gvisor), "")).await.unwrap_err(), E_ARGS);
        let mut d = decl(&[], IsolationLevel::Gvisor);
        d.kind = RuntimeKind::Driver;
        assert_eq!(reg.load(&d, &tmp, "k", &tmp, &P(Some(IsolationLevel::Gvisor), "")).await.unwrap_err(), E_KIND);
        let d = decl(&[], IsolationLevel::None);
        assert_eq!(reg.load(&d, &tmp, "k", &tmp, &P(Some(IsolationLevel::Gvisor), "")).await.unwrap_err(), E_DECL);
        assert!(reg.runtimes().is_empty() && reg.best().is_none() && reg.rejected().len() == 3);
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
