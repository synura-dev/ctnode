//! Core-owned `IsolationProbe`: runs a canary with the copied runtime binary and checks the evidence
//! for the DECLARED level only. Never trusts `decl.args`/manifest text; only what the guest prints.
//! Not wired into core/local yet (R1b-2).
use super::probe::{criteria, parse_leaks};
use ctcommon::isolation::{IsolationLevel, IsolationProbe, ProbeVerdict, RuntimeDecl};
use std::path::Path;

pub const C_UNSUPPORTED: &str = "probe_unsupported_level";
pub const C_RUN: &str = "probe_run_failed";
pub const C_GVISOR: &str = "probe_gvisor_evidence";
pub const C_USERNS: &str = "probe_userns_evidence";
pub const C_MICROVM: &str = "probe_microvm_evidence";

/// One script, KEY=value lines: guest facts used by every level's check.
pub const EVIDENCE_SCRIPT: &str =
    "echo MEMTOTAL_KB=$(awk '/^MemTotal:/{print $2}' /proc/meminfo); \
echo NPROC=$(nproc 2>/dev/null); echo CPUINFO=$(grep -c '^processor' /proc/cpuinfo); \
echo DMI=$(cat /sys/class/dmi/id/product_name 2>/dev/null); \
echo SENTRY=$(dmesg 2>/dev/null | grep -ci gvisor); \
echo KERNEL=$(uname -r); \
echo HYPERVISOR=$(grep -ow hypervisor /proc/cpuinfo | head -n1); \
echo UIDMAP=$(tr -s ' \\t\\n' ' ' </proc/self/uid_map); \
echo NSPID=$(readlink /proc/self/ns/pid); echo NSUSER=$(readlink /proc/self/ns/user)";

/// Runs the evidence script in a canary container whose OCI runtime is `bin`. Err = could not run.
#[async_trait::async_trait]
pub trait LevelCanary: Send + Sync {
    async fn run(&self, bin: &Path, script: &str) -> Result<String, String>;
}

/// Host facts compared against the guest (fake in tests).
#[derive(Clone, Debug, Default)]
pub struct HostFacts {
    pub uid_map: String,
    pub ns_pid: String,
    pub ns_user: String,
    pub kernel_release: String,
}

impl HostFacts {
    pub fn read() -> Self {
        let rd = |p: &str| {
            std::fs::read_to_string(p)
                .unwrap_or_default()
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ")
        };
        let ln = |p: &str| {
            std::fs::read_link(p)
                .map(|x| x.to_string_lossy().into_owned())
                .unwrap_or_default()
        };
        Self {
            uid_map: rd("/proc/self/uid_map"),
            ns_pid: ln("/proc/self/ns/pid"),
            ns_user: ln("/proc/self/ns/user"),
            kernel_release: rd("/proc/sys/kernel/osrelease"),
        }
    }
}

fn kv<'a>(out: &'a str, key: &str) -> Option<&'a str> {
    out.lines()
        .rev()
        .find_map(|l| l.trim().strip_prefix(key)?.strip_prefix('='))
        .map(str::trim)
}

/// gVisor: sentry marker in guest dmesg AND no mem/cpu leak. DMI is NOT part of the level (info leak a wrapper masks, a bare runsc shows the host model).
pub fn gvisor_ok(out: &str) -> bool {
    let sentry = kv(out, "SENTRY")
        .and_then(|s| s.parse::<u32>().ok())
        .is_some_and(|n| n > 0);
    sentry
        && parse_leaks(out, criteria::MEM_LIMIT, criteria::CANARY_CPUS)
            .iter()
            .all(|c| *c == "leak-dmi")
}

/// userns-container: guest uid map, pid ns and user ns all differ from the host's (non-empty = measurable).
pub fn userns_ok(out: &str, h: &HostFacts) -> bool {
    let differs = |key: &str, host: &str| kv(out, key).is_some_and(|g| !g.is_empty() && g != host);
    differs("UIDMAP", &h.uid_map) && differs("NSPID", &h.ns_pid) && differs("NSUSER", &h.ns_user)
}

/// microvm: guest CPU advertises `hypervisor`, guest kernel differs from host, AND no mem/cpu leak.
pub fn microvm_ok(out: &str, h: &HostFacts) -> bool {
    let hyp = kv(out, "HYPERVISOR") == Some("hypervisor");
    let kernel_differs =
        kv(out, "KERNEL").is_some_and(|k| !k.is_empty() && k != h.kernel_release);
    hyp && kernel_differs
        && parse_leaks(out, criteria::MEM_LIMIT, criteria::CANARY_CPUS)
            .iter()
            .all(|c| *c == "leak-dmi")
}

pub struct LevelProbe<C: LevelCanary> {
    pub canary: C,
    pub host: HostFacts,
}

#[async_trait::async_trait]
impl<C: LevelCanary> IsolationProbe for LevelProbe<C> {
    async fn probe(&self, decl: &RuntimeDecl, bin: &Path, _args: &[String]) -> ProbeVerdict {
        let mk = |verified, code: &str| ProbeVerdict {
            runtime: decl.name.clone(),
            declared: decl.isolation,
            verified,
            codes: vec![code.to_string()],
        };
        let out = match self.canary.run(bin, EVIDENCE_SCRIPT).await {
            Ok(o) => o,
            Err(_) => return mk(None, C_RUN),
        };
        let (m, g, u) = (
            microvm_ok(&out, &self.host),
            gvisor_ok(&out),
            userns_ok(&out, &self.host),
        );
        match decl.isolation {
            IsolationLevel::Microvm if m => ProbeVerdict {
                codes: vec![],
                ..mk(Some(IsolationLevel::Microvm), "")
            },
            // fail-closed: never downgrade Microvm
            IsolationLevel::Microvm => mk(None, C_MICROVM),
            IsolationLevel::Gvisor if g => ProbeVerdict {
                codes: vec![],
                ..mk(Some(IsolationLevel::Gvisor), "")
            },
            // declared gvisor, only userns evidence: report the lower level (registry rejects it)
            IsolationLevel::Gvisor if u => mk(Some(IsolationLevel::UsernsContainer), C_GVISOR),
            IsolationLevel::Gvisor => mk(None, C_GVISOR),
            IsolationLevel::UsernsContainer if u || g => ProbeVerdict {
                codes: vec![],
                ..mk(Some(IsolationLevel::UsernsContainer), "")
            },
            _ => mk(None, C_USERNS),
        }
    }
}

pub const C_IMAGE_MISSING: &str = "probe_image_missing";

/// Runs one argv with a deadline. Ok((exit code, stdout)); Err = spawn failure or timeout ("timeout").
#[async_trait::async_trait]
pub trait Exec: Send + Sync {
    async fn exec(&self, argv: &[String], secs: u64) -> Result<(Option<i32>, String), String>;
}

pub struct RealExec;

#[async_trait::async_trait]
impl Exec for RealExec {
    async fn exec(&self, argv: &[String], secs: u64) -> Result<(Option<i32>, String), String> {
        let (exe, rest) = argv.split_first().ok_or("empty argv")?;
        let mut c = tokio::process::Command::new(exe);
        c.args(rest).kill_on_drop(true);
        let o = tokio::time::timeout(std::time::Duration::from_secs(secs), c.output())
            .await
            .map_err(|_| "timeout".to_string())?
            .map_err(|e| e.to_string())?;
        Ok((
            o.status.code(),
            String::from_utf8_lossy(&o.stdout).into_owned(),
        ))
    }
}

/// Real canary: `<prefix> run --rm --pull=never --name ctnode-probe-<rand> --runtime <bin> ... sh -c <script>`.
/// `prefix` is normally `["podman"]` (IT: `podman exec <ctr> podman --root ...`). The image must already be
/// present (doctor/install pulls it): a missing image is `probe_image_missing`, never a pull at probe time.
/// A timeout only kills the podman client (the container lives on under conmon), so the named container is
/// removed with `rm -f` on every failure path.
pub struct PodmanCanary<E: Exec = RealExec> {
    pub prefix: Vec<String>,
    pub image: String,
    pub exec: E,
}

impl PodmanCanary<RealExec> {
    pub fn new(prefix: Vec<String>, image: String) -> Self {
        Self {
            prefix,
            image,
            exec: RealExec,
        }
    }
}

impl<E: Exec> PodmanCanary<E> {
    fn argv(&self, tail: &[&str]) -> Vec<String> {
        self.prefix
            .iter()
            .cloned()
            .chain(tail.iter().map(|s| s.to_string()))
            .collect()
    }

    /// Args of the canary `run` (testable without podman).
    pub fn run_args(&self, name: &str, bin: &Path, script: &str) -> Vec<String> {
        let mem = criteria::MEM_LIMIT.to_string();
        let mut a = self.argv(&[
            "run",
            "--rm",
            "--pull=never",
            "--name",
            name,
            "--network",
            "none",
            "--cap-drop=all",
            "--read-only",
            "--security-opt",
            "no-new-privileges",
            "--pids-limit",
            "64",
            "--memory",
            &mem,
            "--cpus",
            "1",
            "--runtime",
        ]);
        a.push(bin.to_string_lossy().into_owned());
        a.extend([self.image.clone(), "sh".into(), "-c".into(), script.into()]);
        a
    }

    pub async fn run_named(
        &self,
        name: &str,
        secs: u64,
        bin: &Path,
        script: &str,
    ) -> Result<String, String> {
        if self.prefix.is_empty() {
            return Err("empty podman prefix".into());
        }
        match self
            .exec
            .exec(&self.argv(&["image", "exists", &self.image]), 30)
            .await
        {
            Ok((Some(0), _)) => {}
            Ok((Some(1), _)) => {
                return Err(format!(
                    "{C_IMAGE_MISSING}: run `podman pull {}` (ctnode doctor/install pulls it)",
                    self.image
                ));
            }
            Ok((c, _)) => return Err(format!("image check exit {c:?}")),
            Err(e) => return Err(e),
        }
        let res = self
            .exec
            .exec(&self.run_args(name, bin, script), secs)
            .await;
        let out = match res {
            Ok((Some(0), o)) => return Ok(o),
            Ok((c, _)) => Err(format!("exit {c:?}")),
            Err(e) => Err(e),
        };
        let _ = self.exec.exec(&self.argv(&["rm", "-f", name]), 10).await;
        out
    }
}

#[async_trait::async_trait]
impl<E: Exec> LevelCanary for PodmanCanary<E> {
    async fn run(&self, bin: &Path, script: &str) -> Result<String, String> {
        let name = format!("ctnode-probe-{:016x}", rand::random::<u64>());
        self.run_named(&name, criteria::FORK_SECS, bin, script)
            .await
    }
}

/// Canary for `RuntimeKind::Driver`: spawns the verified driver binary on a throwaway `0700`
/// Unix socket, runs `driver.hello` + `driver.probe_canary`, then shuts down and cleans up.
pub struct DriverCanary {
    pub timeout_secs: u64,
}

impl Default for DriverCanary {
    fn default() -> Self {
        Self {
            timeout_secs: criteria::FORK_SECS,
        }
    }
}

#[async_trait::async_trait]
impl LevelCanary for DriverCanary {
    async fn run(&self, bin: &Path, script: &str) -> Result<String, String> {
        use std::os::unix::fs::DirBuilderExt;
        let dir = std::env::temp_dir().join(format!(
            "ctnode-drv-probe-{}-{:016x}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&dir)
            .map_err(|e| format!("create driver probe dir: {e}"))?;
        let sock = dir.join("probe.sock");
        let state = dir.join("state");
        let res = async {
            let drv = crate::socket_driver::SocketDriver::spawn(
                bin,
                sock,
                &state,
                None,
                std::time::Duration::from_secs(10),
            )
            .await
            .map_err(|e| e.to_string())?;
            let out = drv
                .probe_canary(
                    criteria::MEM_LIMIT,
                    criteria::CANARY_CPUS as f64,
                    script,
                    self.timeout_secs,
                )
                .await
                .map_err(|e| e.to_string());
            let _ = drv.shutdown(2).await;
            drop(drv);
            match out {
                Ok(o) if o.exit_code == Some(0) => Ok(o.stdout),
                Ok(o) => Err(format!("driver probe exit {:?}", o.exit_code)),
                Err(e) => Err(e),
            }
        }
        .await;
        let _ = std::fs::remove_dir_all(&dir);
        res
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ctcommon::isolation::{RuntimeCaps, RuntimeKind};

    struct Fake(Result<String, String>);
    #[async_trait::async_trait]
    impl LevelCanary for Fake {
        async fn run(&self, _: &Path, _: &str) -> Result<String, String> {
            self.0.clone()
        }
    }

    const CRUN: &str = "MEMTOTAL_KB=65000000\nNPROC=16\nCPUINFO=16\nDMI=Latitude\nSENTRY=0\nUIDMAP=0 1000 1\nNSPID=pid:[4026532800]\nNSUSER=user:[4026532799]\n";
    const GV: &str = "MEMTOTAL_KB=65536\nNPROC=2\nCPUINFO=2\nDMI=\nSENTRY=3\nUIDMAP=0 0 4294967295\nNSPID=pid:[4026532801]\nNSUSER=user:[4026532802]\n";

    fn host() -> HostFacts {
        HostFacts {
            uid_map: "0 0 4294967295".into(),
            ns_pid: "pid:[4026531836]".into(),
            ns_user: "user:[4026531837]".into(),
            kernel_release: "6.8.0-host".into(),
        }
    }
    fn decl(l: IsolationLevel) -> RuntimeDecl {
        RuntimeDecl {
            kind: RuntimeKind::Oci,
            name: "r".into(),
            binary: "b".into(),
            sig: "s".into(),
            sha256: "x".into(),
            args: vec![],
            isolation: l,
            caps: RuntimeCaps::default(),
        }
    }
    async fn run(out: Result<String, String>, l: IsolationLevel) -> ProbeVerdict {
        LevelProbe {
            canary: Fake(out),
            host: host(),
        }
        .probe(&decl(l), Path::new("/x"), &[])
        .await
    }

    #[tokio::test]
    async fn gvisor_like_is_gvisor() {
        let v = run(Ok(GV.into()), IsolationLevel::Gvisor).await;
        assert_eq!(v.verified, Some(IsolationLevel::Gvisor));
        assert!(v.codes.is_empty());
    }

    #[tokio::test]
    async fn crun_like_declaring_gvisor_is_lowered_not_gvisor() {
        let v = run(Ok(CRUN.into()), IsolationLevel::Gvisor).await;
        assert_eq!(v.verified, Some(IsolationLevel::UsernsContainer)); // userns evidence only
        assert_eq!(v.codes, vec![C_GVISOR]);
    }

    #[tokio::test]
    async fn no_evidence_at_all_is_none() {
        // host-identical guest: same maps/ns, host memory, no sentry
        let out = "MEMTOTAL_KB=65000000\nNPROC=16\nCPUINFO=16\nDMI=x\nSENTRY=0\nUIDMAP=0 0 4294967295\nNSPID=pid:[4026531836]\nNSUSER=user:[4026531837]\n";
        assert_eq!(
            run(Ok(out.into()), IsolationLevel::Gvisor).await.verified,
            None
        );
        assert_eq!(
            run(Ok(out.into()), IsolationLevel::UsernsContainer)
                .await
                .verified,
            None
        );
    }

    #[tokio::test]
    async fn spoofed_sentry_marker_with_leaks_is_rejected() {
        let out = CRUN.replace("SENTRY=0", "SENTRY=9");
        let v = run(Ok(out), IsolationLevel::Gvisor).await;
        assert_ne!(v.verified, Some(IsolationLevel::Gvisor));
    }

    #[tokio::test]
    async fn bare_runsc_showing_host_dmi_is_still_gvisor() {
        let out = GV.replace("DMI=\n", "DMI=TUF Gaming\n");
        assert_eq!(
            run(Ok(out), IsolationLevel::Gvisor).await.verified,
            Some(IsolationLevel::Gvisor)
        );
    }

    #[tokio::test]
    async fn clean_resources_without_sentry_marker_is_not_gvisor() {
        let out = GV.replace("SENTRY=3", "SENTRY=0");
        assert_ne!(
            run(Ok(out), IsolationLevel::Gvisor).await.verified,
            Some(IsolationLevel::Gvisor)
        );
    }

    #[tokio::test]
    async fn userns_declared_passes_with_userns_evidence() {
        assert_eq!(
            run(Ok(CRUN.into()), IsolationLevel::UsernsContainer)
                .await
                .verified,
            Some(IsolationLevel::UsernsContainer)
        );
    }

    #[tokio::test]
    async fn microvm_evidence_and_fail_closed() {
        // Valid microVM evidence: HYPERVISOR=hypervisor + clean mem/cpu
        let vm = "MEMTOTAL_KB=65536\nNPROC=1\nCPUINFO=1\nDMI=QEMU\nSENTRY=0\nKERNEL=6.6.0-microvm\nHYPERVISOR=hypervisor\nUIDMAP=0 0 4294967295\nNSPID=pid:[4026531836]\nNSUSER=user:[4026531837]\n";
        let v = run(Ok(vm.into()), IsolationLevel::Microvm).await;
        assert_eq!(v.verified, Some(IsolationLevel::Microvm));
        assert!(v.codes.is_empty());

        // Missing HYPERVISOR (e.g. gVisor output) -> fail-closed None + C_MICROVM
        let v = run(Ok(GV.into()), IsolationLevel::Microvm).await;
        assert_eq!((v.verified, v.codes), (None, vec![C_MICROVM.to_string()]));

        // Spoofed HYPERVISOR with host memory leak -> fail-closed None + C_MICROVM
        let spoof = format!("{CRUN}HYPERVISOR=hypervisor\n");
        let v = run(Ok(spoof), IsolationLevel::Microvm).await;
        assert_eq!((v.verified, v.codes), (None, vec![C_MICROVM.to_string()]));

        // Same kernel as host (e.g. container running on a VM host) -> fail-closed None + C_MICROVM
        let same_kernel = vm.replace("KERNEL=6.6.0-microvm", "KERNEL=6.8.0-host");
        let v = run(Ok(same_kernel), IsolationLevel::Microvm).await;
        assert_eq!((v.verified, v.codes), (None, vec![C_MICROVM.to_string()]));

        // Run failure
        let v = run(Err("boom".into()), IsolationLevel::Gvisor).await;
        assert_eq!((v.verified, v.codes), (None, vec![C_RUN.to_string()]));
    }

    /// Fake runner: records argvs; `image exists` -> `exists`; the `run` argv -> `run_res`.
    struct Rec {
        calls: std::sync::Mutex<Vec<Vec<String>>>,
        exists: i32,
        run_res: Result<(Option<i32>, String), String>,
    }
    #[async_trait::async_trait]
    impl Exec for Rec {
        async fn exec(&self, argv: &[String], _: u64) -> Result<(Option<i32>, String), String> {
            self.calls.lock().unwrap().push(argv.to_vec());
            if argv.iter().any(|a| a == "exists") {
                return Ok((Some(self.exists), String::new()));
            }
            if argv.iter().any(|a| a == "rm") {
                return Ok((Some(0), String::new()));
            }
            self.run_res.clone()
        }
    }
    fn canary(exists: i32, run_res: Result<(Option<i32>, String), String>) -> PodmanCanary<Rec> {
        PodmanCanary {
            prefix: vec!["podman".into()],
            image: criteria::DEFAULT_IMAGE.into(),
            exec: Rec {
                calls: Default::default(),
                exists,
                run_res,
            },
        }
    }

    #[test]
    fn image_is_pinned_by_digest_and_never_pulled() {
        assert!(
            criteria::DEFAULT_IMAGE.contains("@sha256:")
                && !criteria::DEFAULT_IMAGE.contains(":1.36")
        );
        let c = canary(0, Ok((Some(0), String::new())));
        let a = c.run_args("ctnode-probe-x", Path::new("/rt"), "true");
        for want in [
            "--pull=never",
            "--cap-drop=all",
            "--read-only",
            "no-new-privileges",
            "--network",
            "none",
            "--pids-limit",
        ] {
            assert!(a.iter().any(|x| x == want), "missing {want}: {a:?}");
        }
        assert!(a
            .windows(2)
            .any(|w| w[0] == "--name" && w[1] == "ctnode-probe-x"));
        assert!(a.iter().any(|x| x.contains("@sha256:")));
    }

    #[tokio::test]
    async fn missing_image_is_clear_error_without_run() {
        let c = canary(1, Ok((Some(0), String::new())));
        let e = c
            .run_named("ctnode-probe-x", 5, Path::new("/rt"), "true")
            .await
            .unwrap_err();
        assert!(
            e.starts_with(C_IMAGE_MISSING) && e.contains("podman pull") && e.contains("@sha256:"),
            "{e}"
        );
        assert!(!c
            .exec
            .calls
            .lock()
            .unwrap()
            .iter()
            .any(|a| a.iter().any(|x| x == "run")));
    }

    #[tokio::test]
    async fn timeout_or_failure_removes_named_container() {
        for r in [Err("timeout".to_string()), Ok((Some(125), String::new()))] {
            let c = canary(0, r);
            assert!(c
                .run_named("ctnode-probe-x", 1, Path::new("/rt"), "true")
                .await
                .is_err());
            let calls = c.exec.calls.lock().unwrap();
            let last = calls.last().unwrap();
            assert_eq!(&last[last.len() - 3..], ["rm", "-f", "ctnode-probe-x"]);
        }
        // success: no rm
        let c = canary(0, Ok((Some(0), "OUT".into())));
        assert_eq!(
            c.run_named("ctnode-probe-x", 1, Path::new("/rt"), "true")
                .await
                .unwrap(),
            "OUT"
        );
        assert!(!c
            .exec
            .calls
            .lock()
            .unwrap()
            .iter()
            .any(|a| a.iter().any(|x| x == "rm")));
    }

    /// Real timeout (same env as `it_real_probe`): after a 1s deadline on `sleep 60` the named container must be gone.
    #[tokio::test]
    #[ignore]
    async fn it_timeout_leaves_no_container() {
        let (Ok(pre), Ok(bin), Ok(img)) = (
            std::env::var("CTNODE_IT_PODMAN_PREFIX"),
            std::env::var("CTNODE_IT_BIN"),
            std::env::var("CTNODE_IT_IMAGE"),
        ) else {
            return;
        };
        let c = PodmanCanary::new(pre.split_whitespace().map(str::to_string).collect(), img);
        let r = c
            .run_named("ctnode-probe-ittimeout", 1, Path::new(&bin), "sleep 60")
            .await;
        assert_eq!(r, Err("timeout".to_string()));
    }

    /// Real run (R1b-1). Env: CTNODE_IT_PODMAN_PREFIX (space-separated), CTNODE_IT_BIN, CTNODE_IT_DECL, CTNODE_IT_EXPECT (gvisor|userns-container|none).
    #[tokio::test]
    #[ignore]
    async fn it_real_probe() {
        let (Ok(pre), Ok(bin), Ok(exp)) = (
            std::env::var("CTNODE_IT_PODMAN_PREFIX"),
            std::env::var("CTNODE_IT_BIN"),
            std::env::var("CTNODE_IT_EXPECT"),
        ) else {
            return;
        };
        let level: IsolationLevel = serde_json::from_str(&format!(
            "\"{}\"",
            std::env::var("CTNODE_IT_DECL").unwrap_or("gvisor".into())
        ))
        .unwrap();
        // host facts = the namespace podman itself runs in; in the shared IT container that is inside it (CTNODE_IT_HOST_EXEC)
        let host = match std::env::var("CTNODE_IT_HOST_EXEC") {
            Err(_) => HostFacts::read(),
            Ok(x) => {
                let a: Vec<&str> = x.split_whitespace().collect();
                let o = std::process::Command::new(a[0]).args(&a[1..]).args(["sh", "-c",
                    "echo UIDMAP=$(tr -s ' \\t\\n' ' ' </proc/self/uid_map); echo NSPID=$(readlink /proc/self/ns/pid); echo NSUSER=$(readlink /proc/self/ns/user)"]).output().unwrap();
                let t = String::from_utf8_lossy(&o.stdout).into_owned();
                let g = |k| kv(&t, k).unwrap_or("").to_string();
                HostFacts {
                    uid_map: g("UIDMAP"),
                    ns_pid: g("NSPID"),
                    ns_user: g("NSUSER"),
                    kernel_release: String::new(),
                }
            }
        };
        let image = std::env::var("CTNODE_IT_IMAGE").unwrap_or(criteria::DEFAULT_IMAGE.into());
        let p = LevelProbe {
            canary: PodmanCanary::new(pre.split_whitespace().map(str::to_string).collect(), image),
            host,
        };
        let v = p.probe(&decl(level), Path::new(&bin), &[]).await;
        eprintln!("IT verdict: {v:?}");
        let got = v
            .verified
            .map(|l| {
                serde_json::to_string(&l)
                    .unwrap()
                    .trim_matches('"')
                    .to_string()
            })
            .unwrap_or("none".into());
        assert_eq!(got, exp);
    }
}
