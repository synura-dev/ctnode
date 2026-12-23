//! RuntimeRegistry (Task R1): load `[runtime]` of an extension manifest, verify, copy, probe, register.
//! Fail closed: bad sig/sha/args or a failed probe means the runtime is NOT registered (never downgraded).
use crate::ext_host::verify_bytes_signature;
use ctcommon::isolation::{
    IsolationLevel, IsolationProbe, RuntimeCaps, RuntimeDecl, RuntimeKind,
    RUNTIME_KIND_UNSUPPORTED,
};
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
pub const E_KVM: &str = "runtime_kvm_unavailable";

/// Whitelist: the only arg form accepted is exactly `--platform=<value>` with these values.
/// runsc uses Go `flag` (`-x`, `--x v`, `--x=v` all parse), so anything else, including split forms, is refused.
pub const ALLOWED_PLATFORMS: &[&str] = &["systrap", "kvm", "ptrace"];

/// Returns the first arg outside the whitelist, if any.
pub fn forbidden_arg(args: &[String]) -> Option<&str> {
    args.iter()
        .map(String::as_str)
        .find(|a| match a.strip_prefix("--platform=") {
            Some(v) => !ALLOWED_PLATFORMS.contains(&v),
            None => true,
        })
}

/// A runtime that passed load + probe.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegisteredRuntime {
    pub name: String,
    pub path: PathBuf,
    pub args: Vec<String>,
    pub verified: IsolationLevel,
    pub kind: RuntimeKind,
    pub caps: RuntimeCaps,
}

pub struct RuntimeRegistry {
    runtimes: Vec<RegisteredRuntime>,
    /// (runtime name, error code) for doctor + audit; rejected runtimes are listed here only.
    rejected: Vec<(String, String)>,
    /// Source extension of each `rejected` entry (same index); a success clears only its own source's entries.
    rejected_src: Vec<String>,
    /// KVM device path checked when `decl.caps.needs_kvm` is true (overridable in tests).
    kvm_device: PathBuf,
}

impl Default for RuntimeRegistry {
    fn default() -> Self {
        Self {
            runtimes: Vec::new(),
            rejected: Vec::new(),
            rejected_src: Vec::new(),
            kvm_device: PathBuf::from(crate::kvm::DEFAULT_KVM_DEVICE),
        }
    }
}

impl RuntimeRegistry {
    #[cfg(test)]
    pub(crate) fn from_runtimes(runtimes: Vec<RegisteredRuntime>) -> Self {
        Self {
            runtimes,
            ..Default::default()
        }
    }
    pub fn with_kvm_device(mut self, device: PathBuf) -> Self {
        self.kvm_device = device;
        self
    }
    pub fn runtimes(&self) -> &[RegisteredRuntime] {
        &self.runtimes
    }
    pub fn rejected(&self) -> &[(String, String)] {
        &self.rejected
    }
    /// Highest verified level (runtime name, level), if any.
    pub fn best(&self) -> Option<(String, IsolationLevel)> {
        self.runtimes
            .iter()
            .max_by_key(|r| r.verified)
            .map(|r| (r.name.clone(), r.verified))
    }

    /// Load one runtime declared by an extension living in `ext_dir`.
    /// `trusted_keys`: minisign pubkeys configured by the node owner (NEVER taken from the manifest; empty = nothing registers).
    /// Steps: validate -> read binary once (no symlink) -> sha256 -> minisign vs trusted keys -> copy to `<state>/runtimes/<name>/<sha>/` (0500) -> probe the copy.
    /// On probe failure the copy is removed and the runtime rejected whole (the verdict's `verified` may only equal the declared level).
    pub async fn load(
        &mut self,
        decl: &RuntimeDecl,
        ext_dir: &Path,
        trusted_keys: &[String],
        state_dir: &Path,
        probe: &dyn IsolationProbe,
    ) -> Result<(), String> {
        self.load_from("", decl, ext_dir, trusted_keys, state_dir, probe)
            .await
    }

    /// `load` with the name of the extension that declared the runtime (scopes rejected-entry clearing).
    pub async fn load_from(
        &mut self,
        source: &str,
        decl: &RuntimeDecl,
        ext_dir: &Path,
        trusted_keys: &[String],
        state_dir: &Path,
        probe: &dyn IsolationProbe,
    ) -> Result<(), String> {
        let drop_rej = |s: &mut Self, keep: &dyn Fn(&str, &str, &str) -> bool| {
            let (rej, src): (Vec<_>, Vec<_>) = std::mem::take(&mut s.rejected)
                .into_iter()
                .zip(std::mem::take(&mut s.rejected_src))
                .filter(|((n, c), z)| keep(n, c, z))
                .unzip();
            s.rejected = rej;
            s.rejected_src = src;
        };
        match self
            .try_load(decl, ext_dir, trusted_keys, state_dir, probe)
            .await
        {
            Ok(r) => {
                // latest declaration of a name wins (path embeds the sha, so a new sha must replace the old record too)
                self.runtimes.retain(|x| x.name != r.name);
                drop_rej(self, &|n, _, z| !(n == r.name && z == source));
                self.runtimes.push(r);
                Ok(())
            }
            Err(code) => {
                // fail closed: a name whose latest declaration does not verify keeps no registered record
                self.runtimes.retain(|x| x.name != decl.name);
                drop_rej(self, &|n, c, z| {
                    !(n == decl.name && c == code && z == source)
                });
                self.rejected.push((decl.name.clone(), code.clone()));
                self.rejected_src.push(source.to_string());
                Err(code)
            }
        }
    }

    async fn try_load(
        &self,
        decl: &RuntimeDecl,
        ext_dir: &Path,
        trusted_keys: &[String],
        state_dir: &Path,
        probe: &dyn IsolationProbe,
    ) -> Result<RegisteredRuntime, String> {
        decl.validate().map_err(|_| E_DECL.to_string())?;
        if !name_ok(&decl.name)
            || decl.name == crate::gvisor::RUNTIME_NAME
            || decl.binary.contains('/')
            || decl.sig.contains('/')
        {
            return Err(E_DECL.into());
        }
        match decl.kind {
            RuntimeKind::Oci => {
                if forbidden_arg(&decl.args).is_some() {
                    return Err(E_ARGS.into());
                }
            }
            RuntimeKind::Driver => {
                if !decl.args.is_empty() {
                    return Err(E_ARGS.into());
                }
            }
        }
        if decl.caps.needs_kvm
            && crate::kvm::ensure_kvm_ready(&self.kvm_device, &decl.name).is_err()
        {
            return Err(E_KVM.into());
        }
        let (_f, bytes) = crate::ext_host::open_and_read_binary(&ext_dir.join(&decl.binary))
            .map_err(|_| E_IO.to_string())?;
        let sha = hex(&Sha256::digest(&bytes));
        if !sha.eq_ignore_ascii_case(decl.sha256.trim()) {
            return Err(E_SHA.into());
        }
        let sig = ext_dir.join(&decl.sig);
        if !trusted_keys
            .iter()
            .any(|k| verify_bytes_signature(&bytes, &sig, k).is_ok())
        {
            return Err(E_SIG.into());
        }
        // Copy from the verified in-memory bytes (no TOCTOU against the extension dir).
        let dir = state_dir.join("runtimes").join(&decl.name).join(&sha);
        std::fs::create_dir_all(&dir).map_err(|_| E_IO.to_string())?;
        let path = dir.join(&decl.binary);
        // idempotent reload: an existing copy with the right sha is kept (dir is 0500, rewriting would EACCES)
        let same = crate::ext_host::open_and_read_binary(&path)
            .is_ok_and(|(_, b)| hex(&Sha256::digest(&b)) == sha);
        if !same {
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))
                .map_err(|_| E_IO.to_string())?;
            let w = crate::gvisor::write_atomic(&path, &bytes, 0o500);
            let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o500));
            w.map_err(|_| E_IO.to_string())?;
        }
        let v = probe.probe(decl, &path, &decl.args).await;
        match v.verified {
            // never accept a level above the declaration, never downgrade: anything short of declared is a rejection
            Some(l) if l == decl.isolation => Ok(RegisteredRuntime {
                name: decl.name.clone(),
                path,
                args: decl.args.clone(),
                verified: l,
                kind: decl.kind,
                caps: decl.caps.clone(),
            }),
            _ => {
                let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
                let _ = std::fs::remove_dir_all(&dir);
                Err(v.codes.first().cloned().unwrap_or_else(|| E_PROBE.into()))
            }
        }
    }
}

/// Startup/doctor entry: load every `[runtime]` declared by the loaded extensions (one registry, same trusted keys).
/// A runtime that fails is recorded in `rejected()`; the others and the node are unaffected.
pub async fn load_extension_runtimes(
    exts: &[crate::ext_host::LoadedExtension],
    ext_dir: &Path,
    trusted_keys: &[String],
    state_dir: &Path,
    probe: &dyn IsolationProbe,
) -> RuntimeRegistry {
    let mut reg = RuntimeRegistry::default();
    for (e, d) in exts
        .iter()
        .filter_map(|e| e.runtime.as_ref().map(|d| (e, d)))
    {
        if let Err(code) = reg
            .load_from(&e.name, d, ext_dir, trusted_keys, state_dir, probe)
            .await
        {
            tracing::warn!("runtime {}: {code}; not registered", d.name);
        }
    }
    reg
}

impl RuntimeRegistry {
    /// Doctor lines: verified runtimes (name, declared, verified, short sha) then rejected ones (name, code).
    /// A runtime is registered only when verified == declared, so the two levels agree by construction.
    pub fn report(&self) -> String {
        let lvl = |l: IsolationLevel| {
            serde_json::to_string(&l)
                .unwrap_or_default()
                .trim_matches('"')
                .to_string()
        };
        let mut out = String::new();
        for r in &self.runtimes {
            let sha = r
                .path
                .parent()
                .and_then(|p| p.file_name())
                .map(|n| n.to_string_lossy().chars().take(12).collect::<String>())
                .unwrap_or_default();
            out += &format!(
                "runtime ok: {} declared={} verified={} sha={sha}\n",
                r.name,
                lvl(r.verified),
                lvl(r.verified)
            );
        }
        for (n, c) in &self.rejected {
            out += &format!("warning: runtime rejected: {n} ({c})\n");
        }
        out
    }
}

/// `base` must be ours and closed to group/other: otherwise another user could swap or pre-create entries under it.
pub fn check_state_base(base: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::MetadataExt;
    let md = std::fs::metadata(base)?;
    if md.uid() != unsafe { libc::geteuid() } || md.mode() & 0o022 != 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "state dir not owned by us or group/other-writable",
        ));
    }
    Ok(())
}

/// Create the doctor's throwaway dir under `base` (0700, exclusive: an existing path, symlink included, is an error).
/// The name is unpredictable, so another local user cannot pre-create it.
pub fn make_doctor_dir(base: &Path, name: &str) -> std::io::Result<PathBuf> {
    use std::os::unix::fs::DirBuilderExt;
    check_state_base(base)?;
    let p = base.join(name);
    std::fs::DirBuilder::new().mode(0o700).create(&p)?;
    Ok(p)
}

/// Remove `.doctor-<pid>-*` dirs under `base` whose pid is dead (a killed doctor left them). Symlinks are never followed.
/// Refuses (Err, nothing touched) when `base` fails `check_state_base`.
pub fn clean_stale_doctor_dirs(base: &Path) -> std::io::Result<()> {
    check_state_base(base)?;
    let Ok(rd) = std::fs::read_dir(base) else {
        return Ok(());
    };
    for e in rd.flatten() {
        let n = e.file_name().to_string_lossy().into_owned();
        let Some(pid) = n
            .strip_prefix(".doctor-")
            .and_then(|r| r.split('-').next())
            .and_then(|p| p.parse::<i32>().ok())
        else {
            continue;
        };
        // kill(pid, 0): ESRCH = dead; EPERM = alive (other user)
        let dead = unsafe { libc::kill(pid, 0) } != 0
            && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH);
        if dead {
            remove_state_tree(&e.path());
        }
    }
    Ok(())
}

/// `.doctor-<pid>-<random>` (random part from the rand crate).
pub fn doctor_dir_name() -> String {
    format!(
        ".doctor-{}-{:016x}",
        std::process::id(),
        rand::random::<u64>()
    )
}

/// Remove a runtimes state tree (copies are 0500, so make them writable first). Used for the doctor's throwaway state dir.
/// Never follows symlinks: a symlink root is left alone, symlinks inside are neither chmodded nor followed.
pub fn remove_state_tree(root: &Path) {
    fn open_up(p: &Path) {
        let Ok(md) = std::fs::symlink_metadata(p) else {
            return;
        };
        if !md.is_dir() {
            return;
        }
        // fchmodat(NOFOLLOW): a path swapped for a symlink after the check above is not followed
        if let Ok(c) = std::ffi::CString::new(p.as_os_str().as_encoded_bytes()) {
            if unsafe {
                libc::fchmodat(libc::AT_FDCWD, c.as_ptr(), 0o700, libc::AT_SYMLINK_NOFOLLOW)
            } != 0
            {
                let e = std::io::Error::last_os_error();
                // EOPNOTSUPP on a symlink is expected (never followed); everything else is worth a line
                if !(e.raw_os_error() == Some(libc::EOPNOTSUPP) && md.file_type().is_symlink()) {
                    tracing::warn!("state tree chmod {}: {e}", p.display());
                }
            }
        }
        if let Ok(rd) = std::fs::read_dir(p) {
            for e in rd.flatten() {
                open_up(&e.path());
            }
        }
    }
    if !std::fs::symlink_metadata(root).is_ok_and(|m| m.is_dir()) {
        return;
    }
    open_up(root);
    if let Err(e) = std::fs::remove_dir_all(root) {
        tracing::warn!("state tree remove {}: {e}", root.display());
    }
}

/// Make sure the pinned canary image exists locally (pull by digest, bounded). Returns a doctor line.
/// Probe time never pulls (`--pull=never`), so doctor is where the image arrives.
pub async fn ensure_canary_image(
    exec: &dyn crate::gvisor::level_probe::Exec,
    prefix: &[String],
    image: &str,
    pull_secs: u64,
) -> String {
    let argv = |tail: &[&str]| {
        prefix
            .iter()
            .cloned()
            .chain(tail.iter().map(|s| s.to_string()))
            .collect::<Vec<_>>()
    };
    match exec.exec(&argv(&["image", "exists", image]), 30).await {
        Ok((Some(0), _)) => return format!("canary image ok: {image}\n"),
        Ok((Some(1), _)) => {}
        Ok((c, _)) => {
            return format!(
                "warning: canary image check failed (exit {c:?}); run `podman pull {image}`\n"
            )
        }
        Err(e) => {
            return format!("warning: canary image check failed ({e}); run `podman pull {image}`\n")
        }
    }
    match exec
        .exec(&argv(&["pull", "--quiet", image]), pull_secs)
        .await
    {
        Ok((Some(0), _)) => format!("canary image pulled: {image}\n"),
        Ok((c, _)) => {
            format!("warning: canary image pull failed (exit {c:?}); run `podman pull {image}`\n")
        }
        Err(e) => format!("warning: canary image pull failed ({e}); run `podman pull {image}`\n"),
    }
}

/// Real probe dispatching `RuntimeKind::Oci` to `PodmanCanary` (lean build: runsc-direct canary) and `RuntimeKind::Driver` to `DriverCanary`.
pub struct RealProbe {
    #[cfg(feature = "runtime-podman")]
    oci: crate::gvisor::level_probe::LevelProbe<crate::gvisor::level_probe::PodmanCanary>,
    #[cfg(not(feature = "runtime-podman"))]
    oci: DirectOciProbe,
    driver: crate::gvisor::level_probe::LevelProbe<crate::gvisor::level_probe::DriverCanary>,
}

#[async_trait::async_trait]
impl IsolationProbe for RealProbe {
    async fn probe(
        &self,
        decl: &RuntimeDecl,
        bin: &Path,
        args: &[String],
    ) -> ctcommon::isolation::ProbeVerdict {
        match decl.kind {
            RuntimeKind::Oci => self.oci.probe(decl, bin, args).await,
            RuntimeKind::Driver => self.driver.probe(decl, bin, args).await,
        }
    }
}

/// OCI canary without podman: the verified runtime is driven as runsc on a local rootfs (nothing is pulled).
#[cfg(any(test, not(feature = "runtime-podman")))]
struct RunscCanary {
    rootfs_dir: PathBuf,
    platform: Option<String>,
}

/// Rootfs directory the canary needs (`busybox`, the name `criteria::DEFAULT_IMAGE` resolves to).
#[cfg(any(test, not(feature = "runtime-podman")))]
const CANARY_ROOTFS: &str = "busybox";

#[cfg(any(test, not(feature = "runtime-podman")))]
#[async_trait::async_trait]
impl crate::gvisor::level_probe::LevelCanary for RunscCanary {
    async fn run(&self, bin: &Path, script: &str) -> Result<String, String> {
        use crate::gvisor::probe::criteria;
        use ctcommon::runtime::Runtime;
        use std::os::unix::fs::DirBuilderExt;
        let id = format!("ct-probe-{:016x}", rand::random::<u64>());
        let dir = std::env::temp_dir().join(format!("ctnode-oci-{id}"));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&dir)
            .map_err(|e| format!("create probe dir: {e}"))?;
        let mut cfg = crate::runsc_direct::RunscDirectCfg::new(dir.clone(), self.rootfs_dir.clone());
        cfg.runsc_bin = bin.to_path_buf();
        cfg.platform = self.platform.clone();
        let drv = crate::runsc_direct::RunscDirectDriver::new(cfg);
        let spec = ctcommon::limits::SandboxSpec {
            key: id.clone(),
            image: criteria::DEFAULT_IMAGE.into(),
            cpus: criteria::CANARY_CPUS,
            cpu_weight: 50,
            memory_bytes: criteria::MEM_LIMIT,
            swap_bytes: 0,
            pids: criteria::PIDS_LIMIT,
            nofile: 1024,
            disk_bytes: 0,
            egress: ctcommon::limits::EgressPolicy::ProxyAllowlist,
            egress_allow: vec![],
            labels: Default::default(),
            data: None,
            cpuset_cpus: None,
            io_weight: None,
            nice: None,
            gui: None,
            gpu: None,
            secrets: vec![],
        };
        let res = async {
            drv.create(&spec).await.map_err(|e| e.to_string())?;
            let out = drv
                .exec(
                    &id,
                    ctcommon::runtime::ExecReq {
                        argv: vec!["sh".into(), "-c".into(), script.into()],
                        workdir: None,
                        env: vec![],
                        timeout_secs: criteria::FORK_SECS,
                        cap: 0,
                    },
                )
                .await
                .map_err(|e| e.to_string());
            let _ = drv.remove(&id, true).await;
            match out {
                Ok(o) if o.exit_code == Some(0) => {
                    Ok(String::from_utf8_lossy(&o.stdout).into_owned())
                }
                Ok(o) => Err(format!("canary exit {:?}", o.exit_code)),
                Err(e) => Err(e),
            }
        }
        .await;
        let _ = std::fs::remove_dir_all(&dir);
        res
    }
}

#[cfg(any(test, not(feature = "runtime-podman")))]
struct DirectOciProbe {
    /// `CTNODE_ROOTFS_DIR`; None = `<state>/rootfs`, derived from the verified copy's path.
    rootfs_dir: Option<PathBuf>,
    host: crate::gvisor::level_probe::HostFacts,
}

#[cfg(any(test, not(feature = "runtime-podman")))]
#[async_trait::async_trait]
impl IsolationProbe for DirectOciProbe {
    async fn probe(
        &self,
        decl: &RuntimeDecl,
        bin: &Path,
        args: &[String],
    ) -> ctcommon::isolation::ProbeVerdict {
        let refuse = |code: &str| ctcommon::isolation::ProbeVerdict {
            runtime: decl.name.clone(),
            declared: decl.isolation,
            verified: None,
            codes: vec![code.into()],
        };
        // shortcut: arbitrary OCI runtimes do not run without podman yet; only the runsc CLI (gVisor level).
        if decl.isolation != IsolationLevel::Gvisor || crate::kvm::is_kvm_runtime_name(&decl.name) {
            return refuse("needs_podman");
        }
        // `<state>/runtimes/<name>/<sha>/<binary>`
        let rootfs_dir = self
            .rootfs_dir
            .clone()
            .or_else(|| bin.ancestors().nth(4).map(|s| s.join("rootfs")));
        let Some(rootfs_dir) = rootfs_dir.filter(|d| d.join(CANARY_ROOTFS).is_dir()) else {
            tracing::warn!(
                "runtime {}: canary rootfs `{CANARY_ROOTFS}` missing in <state>/rootfs (or CTNODE_ROOTFS_DIR); nothing is pulled",
                decl.name
            );
            return refuse(crate::gvisor::level_probe::C_IMAGE_MISSING);
        };
        crate::gvisor::level_probe::LevelProbe {
            canary: RunscCanary {
                rootfs_dir,
                platform: crate::runsc_direct::platform_arg(args),
            },
            host: self.host.clone(),
        }
        .probe(decl, bin, args)
        .await
    }
}

/// The real probe: canary container via local podman (lean build: runsc) for OCI, or `DriverCanary` for external drivers.
pub fn real_probe() -> RealProbe {
    let host = crate::gvisor::level_probe::HostFacts::read();
    RealProbe {
        #[cfg(feature = "runtime-podman")]
        oci: crate::gvisor::level_probe::LevelProbe {
            canary: crate::gvisor::level_probe::PodmanCanary::new(
                vec!["podman".into()],
                crate::gvisor::probe::criteria::DEFAULT_IMAGE.into(),
            ),
            host: host.clone(),
        },
        #[cfg(not(feature = "runtime-podman"))]
        oci: DirectOciProbe {
            rootfs_dir: std::env::var_os("CTNODE_ROOTFS_DIR").map(PathBuf::from),
            host: host.clone(),
        },
        driver: crate::gvisor::level_probe::LevelProbe {
            canary: crate::gvisor::level_probe::DriverCanary::default(),
            host,
        },
    }
}

fn name_ok(n: &str) -> bool {
    !n.is_empty()
        && n.len() <= 63
        && n.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use ctcommon::isolation::{ProbeVerdict, RuntimeCaps};

    // Signed fixture shared with ext_host tests: payload b"hello ctmgr extension\n".
    struct P(Option<IsolationLevel>, &'static str);
    #[async_trait::async_trait]
    impl IsolationProbe for P {
        async fn probe(&self, d: &RuntimeDecl, _bin: &Path, _args: &[String]) -> ProbeVerdict {
            ProbeVerdict {
                runtime: d.name.clone(),
                declared: d.isolation,
                verified: self.0,
                codes: vec![self.1.into()],
            }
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

    fn tk(k: &str) -> Vec<String> {
        vec![k.to_string()]
    }

    /// Fake runsc whose `exec` prints `evidence`; every call is appended to `<dir>/calls`.
    fn evidence_runsc(dir: &Path, evidence: &str) -> PathBuf {
        let p = dir.join("runsc");
        let body = format!(
            "#!/bin/sh\necho \"$*\" >> '{}'\ncase \" $* \" in *' exec '*) printf '{}';; esac\n",
            dir.join("calls").display(),
            evidence
        );
        std::fs::write(&p, body).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        p
    }

    const GVISOR_EVIDENCE: &str =
        "MEMTOTAL_KB=65536\\nNPROC=2\\nCPUINFO=2\\nDMI=\\nSENTRY=3\\n";

    #[tokio::test]
    async fn direct_oci_probe_runs_canary_through_runsc_without_podman() {
        let d = tempfile::tempdir().unwrap();
        let rootfs = d.path().join("rootfs");
        std::fs::create_dir_all(rootfs.join("busybox")).unwrap();
        let bin = evidence_runsc(d.path(), GVISOR_EVIDENCE);
        let probe = DirectOciProbe {
            rootfs_dir: Some(rootfs),
            host: Default::default(),
        };
        let gv = decl(&[], IsolationLevel::Gvisor);
        let v = probe.probe(&gv, &bin, &[]).await;
        assert_eq!(v.verified, Some(IsolationLevel::Gvisor), "{v:?}");
        let calls = std::fs::read_to_string(d.path().join("calls")).unwrap();
        for c in [" create ", " start ", " exec ", " delete "] {
            assert!(calls.contains(c), "{c}: {calls}");
        }
    }

    #[tokio::test]
    async fn direct_oci_probe_fails_closed() {
        let d = tempfile::tempdir().unwrap();
        let rootfs = d.path().join("rootfs");
        std::fs::create_dir_all(&rootfs).unwrap();
        let bin = evidence_runsc(d.path(), GVISOR_EVIDENCE);
        let probe = DirectOciProbe {
            rootfs_dir: Some(rootfs.clone()),
            host: Default::default(),
        };
        // no local canary rootfs: nothing is pulled, nothing runs
        let gv = decl(&[], IsolationLevel::Gvisor);
        let v = probe.probe(&gv, &bin, &[]).await;
        assert_eq!((v.verified, v.codes), (None, tk("probe_image_missing")));
        // below gVisor (or not a runsc level): refused without running the binary
        std::fs::create_dir_all(rootfs.join("busybox")).unwrap();
        for iso in [IsolationLevel::UsernsContainer, IsolationLevel::Microvm] {
            let v = probe.probe(&decl(&[], iso), &bin, &[]).await;
            assert_eq!((v.verified, v.codes), (None, tk("needs_podman")));
        }
        assert!(!d.path().join("calls").exists());
        // canary without gVisor evidence: never verified at the declared level
        let weak = evidence_runsc(d.path(), "SENTRY=0\\n");
        assert_eq!(probe.probe(&gv, &weak, &[]).await.verified, None);
        std::fs::write(&weak, "#!/bin/sh\nexit 1\n").unwrap();
        let v = probe.probe(&gv, &weak, &[]).await;
        assert_eq!((v.verified, v.codes), (None, tk("probe_run_failed")));
    }

    #[test]
    fn args_are_whitelisted_only_platform_eq_form() {
        for bad in [
            "--network=host",
            "-network=host",
            "--log",
            "--log=/x",
            "-log=/x",
            "--debug-log=/tmp/x",
            "--file-access",
            "--file-access=shared",
            "--TESTONLY-unsafe-nonroot",
            "-TESTONLY-unsafe-nonroot",
            "--overlay2=root:self",
            "--platform",
            "-platform=kvm",
            "--platform=host",
            "--platform=",
            "--platform=systrap ",
            "--Platform=kvm",
            "x",
            "",
        ] {
            assert!(forbidden_arg(&[bad.into()]).is_some(), "{bad}");
        }
        // split forms: the value token of `--log /x` is itself refused
        assert!(forbidden_arg(&["--platform=kvm".into(), "--log".into(), "/x".into()]).is_some());
        for ok in ["--platform=systrap", "--platform=kvm", "--platform=ptrace"] {
            assert!(forbidden_arg(&[ok.into()]).is_none(), "{ok}");
        }
        assert!(forbidden_arg(&[]).is_none());
    }

    #[tokio::test]
    async fn bypass_forms_are_refused_at_load() {
        let (d, decl0) = signed_dir();
        let st = tempfile::tempdir().unwrap();
        let mut reg = RuntimeRegistry::default();
        for args in [
            &["-network=host"][..],
            &["--log", "/x"],
            &["--file-access", "shared"],
            &["-TESTONLY-unsafe-nonroot"],
        ] {
            let mut dd = decl0.clone();
            dd.args = args.iter().map(|s| s.to_string()).collect();
            assert_eq!(
                reg.load(
                    &dd,
                    d.path(),
                    &tk(PK),
                    st.path(),
                    &P(Some(IsolationLevel::Gvisor), "")
                )
                .await
                .unwrap_err(),
                E_ARGS,
                "{args:?}"
            );
        }
        assert!(reg.runtimes().is_empty());
    }

    #[tokio::test]
    async fn valid_signature_by_untrusted_key_or_no_trust_list_is_not_registered() {
        let (d, decl) = signed_dir();
        let st = tempfile::tempdir().unwrap();
        let mut reg = RuntimeRegistry::default();
        let ok = P(Some(IsolationLevel::Gvisor), "");
        // PK signed the payload (valid) but is not in the owner's trusted list
        assert_eq!(
            reg.load(&decl, d.path(), &tk(WRONG_PK), st.path(), &ok)
                .await
                .unwrap_err(),
            E_SIG
        );
        // no configured source -> empty list -> fail closed
        assert_eq!(
            reg.load(&decl, d.path(), &[], st.path(), &ok)
                .await
                .unwrap_err(),
            E_SIG
        );
        assert!(reg.runtimes().is_empty() && !st.path().join("runtimes").exists());
        // trusted among several keys works
        reg.load(
            &decl,
            d.path(),
            &[WRONG_PK.to_string(), PK.to_string()],
            st.path(),
            &ok,
        )
        .await
        .unwrap();
    }

    /// Probe sees the verified copy (path + filtered args); tampering the ext dir afterwards changes nothing it sees.
    type Seen = Option<(PathBuf, Vec<u8>, Vec<String>)>;
    struct Spy(std::sync::Mutex<Seen>, PathBuf);
    #[async_trait::async_trait]
    impl IsolationProbe for Spy {
        async fn probe(&self, d: &RuntimeDecl, bin: &Path, args: &[String]) -> ProbeVerdict {
            std::fs::write(&self.1, b"swapped after verify").unwrap();
            *self.0.lock().unwrap() = Some((
                bin.to_path_buf(),
                std::fs::read(bin).unwrap(),
                args.to_vec(),
            ));
            ProbeVerdict {
                runtime: d.name.clone(),
                declared: d.isolation,
                verified: Some(d.isolation),
                codes: vec![],
            }
        }
    }

    #[tokio::test]
    async fn probe_gets_verified_copy_not_ext_dir() {
        let (d, decl) = signed_dir();
        let st = tempfile::tempdir().unwrap();
        let spy = Spy(Default::default(), d.path().join("rt"));
        let mut reg = RuntimeRegistry::default();
        reg.load(&decl, d.path(), &tk(PK), st.path(), &spy)
            .await
            .unwrap();
        let (bin, content, args) = spy.0.lock().unwrap().clone().unwrap();
        assert!(bin.starts_with(st.path()) && !bin.starts_with(d.path()));
        assert_eq!(content, PAYLOAD);
        assert_eq!(args, vec!["--platform=systrap".to_string()]);
        assert_eq!(reg.runtimes()[0].path, bin);
    }

    #[tokio::test]
    async fn reload_is_idempotent_under_real_0500_perms() {
        let (d, decl) = signed_dir();
        let st = tempfile::tempdir().unwrap();
        let ok = P(Some(IsolationLevel::Gvisor), "");
        let mut reg = RuntimeRegistry::default();
        reg.load(&decl, d.path(), &tk(PK), st.path(), &ok)
            .await
            .unwrap();
        reg.load(&decl, d.path(), &tk(PK), st.path(), &ok)
            .await
            .unwrap();
        let dir = reg.runtimes()[0].path.parent().unwrap().to_path_buf();
        assert_eq!(
            std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777,
            0o500
        );
        assert_eq!(reg.runtimes().len(), 1, "reload must replace, not append");
        assert_eq!(std::fs::read(&reg.runtimes()[0].path).unwrap(), PAYLOAD);
        // restore perms so tempdir cleanup works
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    }

    struct FakeExec(
        std::sync::Mutex<Vec<String>>,
        Vec<Result<(Option<i32>, String), String>>,
    );
    #[async_trait::async_trait]
    impl crate::gvisor::level_probe::Exec for FakeExec {
        async fn exec(&self, argv: &[String], _secs: u64) -> Result<(Option<i32>, String), String> {
            let mut l = self.0.lock().unwrap();
            l.push(argv.join(" "));
            self.1[l.len() - 1].clone()
        }
    }

    #[tokio::test]
    async fn doctor_pulls_missing_canary_image_and_reports_runtimes() {
        let pre = vec!["podman".to_string()];
        let fx = FakeExec(
            Default::default(),
            vec![Ok((Some(1), String::new())), Ok((Some(0), String::new()))],
        );
        let l = ensure_canary_image(&fx, &pre, "img@sha256:ab", 5).await;
        assert!(l.contains("pulled"), "{l}");
        assert_eq!(
            *fx.0.lock().unwrap(),
            vec![
                "podman image exists img@sha256:ab",
                "podman pull --quiet img@sha256:ab"
            ]
        );
        let fx = FakeExec(
            Default::default(),
            vec![Ok((Some(1), String::new())), Err("timeout".into())],
        );
        let l = ensure_canary_image(&fx, &pre, "img@sha256:ab", 5).await;
        assert!(
            l.contains("pull failed") && l.contains("podman pull img@sha256:ab"),
            "{l}"
        );

        let (d, decl) = signed_dir();
        let st = tempfile::tempdir().unwrap();
        let mut reg = RuntimeRegistry::default();
        reg.load(
            &decl,
            d.path(),
            &tk(PK),
            st.path(),
            &P(Some(IsolationLevel::Gvisor), ""),
        )
        .await
        .unwrap();
        let mut bad = decl.clone();
        bad.name = "ct-bad".into();
        reg.load(&bad, d.path(), &tk(WRONG_PK), st.path(), &P(None, ""))
            .await
            .unwrap_err();
        let r = reg.report();
        assert!(
            r.contains(&format!(
                "runtime ok: ct-fake declared=gvisor verified=gvisor sha={}",
                &decl.sha256[..12]
            )),
            "{r}"
        );
        assert!(
            r.contains("runtime rejected: ct-bad (runtime_sig_invalid)"),
            "{r}"
        );
        for r in reg.runtimes() {
            let _ = std::fs::set_permissions(
                r.path.parent().unwrap(),
                std::fs::Permissions::from_mode(0o700),
            );
        }
    }

    #[tokio::test]
    async fn failed_probe_removes_copy_and_reserved_name_is_refused() {
        let (d, decl) = signed_dir();
        let st = tempfile::tempdir().unwrap();
        let mut reg = RuntimeRegistry::default();
        reg.load(&decl, d.path(), &tk(PK), st.path(), &P(None, "probe_x"))
            .await
            .unwrap_err();
        let rt = st.path().join("runtimes/ct-fake");
        assert!(
            std::fs::read_dir(&rt)
                .map(|mut i| i.next().is_none())
                .unwrap_or(true),
            "copy left behind"
        );
        let mut dd = decl.clone();
        dd.name = crate::gvisor::RUNTIME_NAME.into();
        assert_eq!(
            reg.load(
                &dd,
                d.path(),
                &tk(PK),
                st.path(),
                &P(Some(IsolationLevel::Gvisor), "")
            )
            .await
            .unwrap_err(),
            E_DECL
        );
        assert!(!st
            .path()
            .join("runtimes")
            .join(crate::gvisor::RUNTIME_NAME)
            .exists());
    }

    #[tokio::test]
    async fn same_name_different_sha_replaces_old_record() {
        let (d, decl) = signed_dir();
        let st = tempfile::tempdir().unwrap();
        let mut reg = RuntimeRegistry::default();
        // an older record of the same name from a previous sha
        reg.runtimes.push(RegisteredRuntime {
            name: "ct-fake".into(),
            path: st.path().join("runtimes/ct-fake/oldsha/rt"),
            args: vec![],
            verified: IsolationLevel::Gvisor,
            kind: RuntimeKind::Oci,
            caps: RuntimeCaps::default(),
        });
        reg.load(
            &decl,
            d.path(),
            &tk(PK),
            st.path(),
            &P(Some(IsolationLevel::Gvisor), ""),
        )
        .await
        .unwrap();
        assert_eq!(reg.runtimes().len(), 1, "{:?}", reg.runtimes());
        assert!(reg.runtimes()[0]
            .path
            .to_string_lossy()
            .contains(&decl.sha256));
        let _ = std::fs::set_permissions(
            reg.runtimes()[0].path.parent().unwrap(),
            std::fs::Permissions::from_mode(0o700),
        );
    }

    #[tokio::test]
    async fn probe_failing_after_earlier_success_drops_record_and_copy() {
        let (d, decl) = signed_dir();
        let st = tempfile::tempdir().unwrap();
        let mut reg = RuntimeRegistry::default();
        reg.load(
            &decl,
            d.path(),
            &tk(PK),
            st.path(),
            &P(Some(IsolationLevel::Gvisor), ""),
        )
        .await
        .unwrap();
        let dir = reg.runtimes()[0].path.parent().unwrap().to_path_buf();
        reg.load(&decl, d.path(), &tk(PK), st.path(), &P(None, "probe_x"))
            .await
            .unwrap_err();
        assert!(
            reg.runtimes().is_empty(),
            "stale record kept: {:?}",
            reg.runtimes()
        );
        assert!(!dir.exists(), "copy still on disk");
        assert_eq!(
            reg.rejected(),
            &[("ct-fake".to_string(), "probe_x".to_string())]
        );
    }

    #[tokio::test]
    async fn success_clears_only_rejections_of_its_own_source() {
        let (d, decl) = signed_dir();
        let st = tempfile::tempdir().unwrap();
        let mut reg = RuntimeRegistry::default();
        reg.load_from(
            "other-ext",
            &decl,
            d.path(),
            &[],
            st.path(),
            &P(Some(IsolationLevel::Gvisor), ""),
        )
        .await
        .unwrap_err();
        reg.load_from(
            "mine",
            &decl,
            d.path(),
            &tk(PK),
            st.path(),
            &P(Some(IsolationLevel::Gvisor), ""),
        )
        .await
        .unwrap();
        assert_eq!(
            reg.rejected(),
            &[("ct-fake".to_string(), E_SIG.to_string())],
            "other extension's rejection must stay"
        );
        let _ = std::fs::set_permissions(
            reg.runtimes()[0].path.parent().unwrap(),
            std::fs::Permissions::from_mode(0o700),
        );
    }

    pub(crate) const PK: &str = "RWQBAgMEBQYHCHm1Vi6P5lT5QHixEuipi6eQH4U65pW+1+DjkQutBJZk";
    const WRONG_PK: &str = "RWQREhMUFRYXGOfxYqEL7FWa/qGV5NzoS2lWjV0ssJY+tEbAaF4rF/Lw";
    pub(crate) const PAYLOAD: &[u8] = b"hello ctmgr extension\n";
    pub(crate) const SIG: &str = "untrusted comment: ctmgr test sig\nRUQBAgMEBQYHCB93WU2c46thr8w4fNq66iAs47sOqyWrWoB8vJ7Cs33sRGTS0PuW4AJjzZIsaN5RWrp+pvW2uWlZKU38WdOyLgA=\ntrusted comment: test-unit\nQiUZB4w+XhGWH2MEwZf6CCkdFAJJt3jBeaYfmfQ87On4bTkDcj6ucyVHoOqp4yj+YNBBiNT6d6mBo0sgMQcJBg==\n";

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
        reg.load(
            &decl,
            d.path(),
            &tk(PK),
            st.path(),
            &P(Some(IsolationLevel::Gvisor), ""),
        )
        .await
        .unwrap();
        let r = &reg.runtimes()[0];
        assert!(
            r.path.starts_with(st.path().join("runtimes/ct-fake"))
                && r.path.to_string_lossy().contains(&decl.sha256)
        );
        assert_eq!(
            std::fs::metadata(&r.path).unwrap().permissions().mode() & 0o777,
            0o500
        );
        assert_eq!(reg.best(), Some(("ct-fake".into(), IsolationLevel::Gvisor)));
    }

    #[tokio::test]
    async fn bad_sig_or_sha_not_registered() {
        let (d, decl) = signed_dir();
        let st = tempfile::tempdir().unwrap();
        let mut reg = RuntimeRegistry::default();
        let ok = P(Some(IsolationLevel::Gvisor), "");
        assert_eq!(
            reg.load(&decl, d.path(), &tk(WRONG_PK), st.path(), &ok)
                .await
                .unwrap_err(),
            E_SIG
        );
        let mut bad = decl.clone();
        bad.sha256 = "00".repeat(32);
        assert_eq!(
            reg.load(&bad, d.path(), &tk(PK), st.path(), &ok)
                .await
                .unwrap_err(),
            E_SHA
        );
        std::fs::write(d.path().join("rt"), b"tampered").unwrap();
        assert!(reg
            .load(&decl, d.path(), &tk(PK), st.path(), &ok)
            .await
            .is_err());
        assert!(reg.runtimes().is_empty() && !st.path().join("runtimes").exists());
    }

    /// Fake extension declares gvisor but the canary sees crun: dropped whole, create refused.
    #[tokio::test]
    async fn declared_gvisor_but_canary_sees_crun_is_dropped_and_create_refused() {
        let (d, decl) = signed_dir();
        let st = tempfile::tempdir().unwrap();
        let mut reg = RuntimeRegistry::default();
        let e = reg
            .load(
                &decl,
                d.path(),
                &tk(PK),
                st.path(),
                &P(None, "probe_leak_meminfo"),
            )
            .await
            .unwrap_err();
        assert_eq!(e, "probe_leak_meminfo");
        assert_eq!(reg.rejected()[0], ("ct-fake".to_string(), e));
        // a lower verified level is not a silent downgrade either
        assert!(reg
            .load(
                &decl,
                d.path(),
                &tk(PK),
                st.path(),
                &P(Some(IsolationLevel::UsernsContainer), "")
            )
            .await
            .is_err());
        assert!(reg.runtimes().is_empty());
        let r = crate::recipe::NodeRecipe {
            ext_runtimes: reg.runtimes().to_vec(),
            runtime_prefs: vec!["ct-fake".into()],
            ..Default::default()
        };
        let s: ctcommon::SandboxSpec = serde_json::from_value(serde_json::json!({"key":"u1-a","image":"alpine","cpus":0.5,"cpu_weight":50,"memory_bytes":536870912u64,"swap_bytes":1073741824u64,"pids":512,"nofile":4096,"disk_bytes":2147483648u64,"egress":"proxy_allowlist","labels":{}})).unwrap();
        assert_eq!(
            crate::spec::check_create(&s, &r).unwrap_err(),
            "isolation_below_floor"
        );
    }

    #[test]
    fn remove_state_tree_does_not_follow_symlinks() {
        use std::os::unix::fs::symlink;
        let out = tempfile::tempdir().unwrap();
        std::fs::write(out.path().join("keep"), "x").unwrap();
        std::fs::set_permissions(out.path(), std::fs::Permissions::from_mode(0o550)).unwrap();
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        // (1) root is a symlink to an outside dir
        let base = tempfile::tempdir().unwrap();
        let link = base.path().join("root");
        symlink(out.path(), &link).unwrap();
        remove_state_tree(&link);
        assert_eq!(mode(out.path()), 0o550);
        assert!(out.path().join("keep").exists());
        // (2) a symlink inside the tree
        let root = base.path().join("tree");
        std::fs::create_dir(&root).unwrap();
        symlink(out.path(), root.join("l")).unwrap();
        remove_state_tree(&root);
        assert!(!root.exists());
        assert_eq!(mode(out.path()), 0o550);
        assert!(out.path().join("keep").exists());
        std::fs::set_permissions(out.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    }

    #[test]
    fn make_doctor_dir_refuses_group_other_writable_base() {
        let base = tempfile::tempdir().unwrap();
        std::fs::set_permissions(base.path(), std::fs::Permissions::from_mode(0o770)).unwrap();
        assert!(make_doctor_dir(base.path(), "d").is_err());
        std::fs::set_permissions(base.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(make_doctor_dir(base.path(), "d").is_ok());
    }

    #[test]
    fn clean_stale_doctor_dirs_removes_only_dead_pids() {
        let base = tempfile::tempdir().unwrap();
        let dead = base.path().join(".doctor-999999999-aa");
        let live = base
            .path()
            .join(format!(".doctor-{}-bb", std::process::id()));
        let other = base.path().join("keep");
        for d in [&dead, &live, &other] {
            std::fs::create_dir_all(d.join("sub")).unwrap();
        }
        std::fs::set_permissions(dead.join("sub"), std::fs::Permissions::from_mode(0o500)).unwrap();
        clean_stale_doctor_dirs(base.path()).unwrap();
        assert!(!dead.exists() && live.exists() && other.exists());
    }

    #[test]
    fn clean_stale_doctor_dirs_skips_group_other_writable_base() {
        let base = tempfile::tempdir().unwrap();
        let dead = base.path().join(".doctor-999999999-aa");
        std::fs::create_dir_all(&dead).unwrap();
        std::fs::set_permissions(base.path(), std::fs::Permissions::from_mode(0o770)).unwrap();
        assert!(clean_stale_doctor_dirs(base.path()).is_err());
        assert!(dead.exists());
    }

    #[test]
    fn make_doctor_dir_is_exclusive() {
        let base = tempfile::tempdir().unwrap();
        let p = make_doctor_dir(base.path(), "d1").unwrap();
        assert_eq!(
            std::fs::metadata(&p).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert!(make_doctor_dir(base.path(), "d1").is_err());
        let out = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink(out.path(), base.path().join("d2")).unwrap();
        assert!(make_doctor_dir(base.path(), "d2").is_err());
        assert_ne!(doctor_dir_name(), doctor_dir_name());
    }

    #[tokio::test]
    async fn forbidden_args_and_driver_kvm_checks() {
        let (d, mut decl0) = signed_dir();
        let st = tempfile::tempdir().unwrap();
        let missing_kvm = st.path().join("no-kvm");
        let fake_kvm = st.path().join("fake-kvm");
        std::fs::write(&fake_kvm, b"").unwrap();

        let mut reg = RuntimeRegistry::default().with_kvm_device(missing_kvm.clone());
        let bad_oci = decl(&["--network=host"], IsolationLevel::Gvisor);
        assert_eq!(
            reg.load(
                &bad_oci,
                d.path(),
                &tk(PK),
                st.path(),
                &P(Some(IsolationLevel::Gvisor), "")
            )
            .await
            .unwrap_err(),
            E_ARGS
        );

        // Driver with non-empty args -> rejected with E_ARGS
        decl0.kind = RuntimeKind::Driver;
        decl0.isolation = IsolationLevel::Microvm;
        decl0.args = vec!["--platform=kvm".into()];
        assert_eq!(
            reg.load(
                &decl0,
                d.path(),
                &tk(PK),
                st.path(),
                &P(Some(IsolationLevel::Microvm), "")
            )
            .await
            .unwrap_err(),
            E_ARGS
        );

        // Driver with needs_kvm=true and missing /dev/kvm -> rejected with E_KVM
        decl0.args.clear();
        decl0.caps.needs_kvm = true;
        assert_eq!(
            reg.load(
                &decl0,
                d.path(),
                &tk(PK),
                st.path(),
                &P(Some(IsolationLevel::Microvm), "")
            )
            .await
            .unwrap_err(),
            E_KVM
        );

        // Driver with needs_kvm=true and accessible /dev/kvm -> accepted
        let mut reg_ok = RuntimeRegistry::default().with_kvm_device(fake_kvm);
        reg_ok
            .load(
                &decl0,
                d.path(),
                &tk(PK),
                st.path(),
                &P(Some(IsolationLevel::Microvm), ""),
            )
            .await
            .unwrap();
        assert_eq!(reg_ok.runtimes().len(), 1);
        assert_eq!(reg_ok.runtimes()[0].kind, RuntimeKind::Driver);
        assert!(reg_ok.runtimes()[0].caps.needs_kvm);
        assert_eq!(reg_ok.runtimes()[0].verified, IsolationLevel::Microvm);
        let _ = std::fs::set_permissions(
            reg_ok.runtimes()[0].path.parent().unwrap(),
            std::fs::Permissions::from_mode(0o700),
        );

        let none_decl = decl(&[], IsolationLevel::None);
        assert_eq!(
            reg.load(
                &none_decl,
                d.path(),
                &tk(PK),
                st.path(),
                &P(Some(IsolationLevel::Gvisor), "")
            )
            .await
            .unwrap_err(),
            E_DECL
        );
        assert!(reg.runtimes().is_empty() && reg.best().is_none() && reg.rejected().len() == 3);
    }
}
