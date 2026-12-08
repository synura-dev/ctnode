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

/// One script, KEY=value lines: guest facts used by every level's check.
pub const EVIDENCE_SCRIPT: &str = "echo MEMTOTAL_KB=$(awk '/^MemTotal:/{print $2}' /proc/meminfo); \
echo NPROC=$(nproc 2>/dev/null); echo CPUINFO=$(grep -c '^processor' /proc/cpuinfo); \
echo DMI=$(cat /sys/class/dmi/id/product_name 2>/dev/null); \
echo SENTRY=$(dmesg 2>/dev/null | grep -ci gvisor); \
echo UIDMAP=$(tr -s ' \\t' ' ' </proc/self/uid_map | head -1); \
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
}

impl HostFacts {
    pub fn read() -> Self {
        let rd = |p: &str| std::fs::read_to_string(p).unwrap_or_default().split_whitespace().collect::<Vec<_>>().join(" ");
        let ln = |p: &str| std::fs::read_link(p).map(|x| x.to_string_lossy().into_owned()).unwrap_or_default();
        Self { uid_map: rd("/proc/self/uid_map"), ns_pid: ln("/proc/self/ns/pid"), ns_user: ln("/proc/self/ns/user") }
    }
}

fn kv<'a>(out: &'a str, key: &str) -> Option<&'a str> {
    out.lines().rev().find_map(|l| l.trim().strip_prefix(key)?.strip_prefix('=')).map(str::trim)
}

/// gVisor: sentry marker in guest dmesg AND no mem/cpu leak. DMI is NOT part of the level (info leak a wrapper masks, a bare runsc shows the host model).
pub fn gvisor_ok(out: &str) -> bool {
    let sentry = kv(out, "SENTRY").and_then(|s| s.parse::<u32>().ok()).is_some_and(|n| n > 0);
    sentry && parse_leaks(out, criteria::MEM_LIMIT, criteria::CANARY_CPUS).iter().all(|c| *c == "leak-dmi")
}

/// userns-container: guest uid map, pid ns and user ns all differ from the host's (non-empty = measurable).
pub fn userns_ok(out: &str, h: &HostFacts) -> bool {
    let differs = |key: &str, host: &str| kv(out, key).is_some_and(|g| !g.is_empty() && g != host);
    differs("UIDMAP", &h.uid_map) && differs("NSPID", &h.ns_pid) && differs("NSUSER", &h.ns_user)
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
        if decl.isolation == IsolationLevel::Microvm {
            // shortcut: no real microvm runtime yet; kernel/hypervisor evidence is added with the first one.
            return mk(None, C_UNSUPPORTED);
        }
        let out = match self.canary.run(bin, EVIDENCE_SCRIPT).await {
            Ok(o) => o,
            Err(_) => return mk(None, C_RUN),
        };
        let (g, u) = (gvisor_ok(&out), userns_ok(&out, &self.host));
        match decl.isolation {
            IsolationLevel::Gvisor if g => ProbeVerdict { codes: vec![], ..mk(Some(IsolationLevel::Gvisor), "") },
            // declared gvisor, only userns evidence: report the lower level (registry rejects it)
            IsolationLevel::Gvisor if u => mk(Some(IsolationLevel::UsernsContainer), C_GVISOR),
            IsolationLevel::Gvisor => mk(None, C_GVISOR),
            IsolationLevel::UsernsContainer if u || g => ProbeVerdict { codes: vec![], ..mk(Some(IsolationLevel::UsernsContainer), "") },
            _ => mk(None, C_USERNS),
        }
    }
}

/// Real canary: `<prefix> run --rm --runtime <bin> ... sh -c <script>`. `prefix` is normally `["podman"]`
/// (IT: `podman exec <ctr> podman --root ...`). Deadline-bounded; the container is removed by `--rm`.
pub struct PodmanCanary {
    pub prefix: Vec<String>,
    pub image: String,
}

#[async_trait::async_trait]
impl LevelCanary for PodmanCanary {
    async fn run(&self, bin: &Path, script: &str) -> Result<String, String> {
        let (exe, pre) = self.prefix.split_first().ok_or("empty podman prefix")?;
        let mem = format!("{}", criteria::MEM_LIMIT);
        let mut c = tokio::process::Command::new(exe);
        c.args(pre)
            .args(["run", "--rm", "--network", "none", "--memory", &mem, "--cpus", "1", "--runtime"])
            .arg(bin)
            .args([&self.image, "sh", "-c", script])
            .kill_on_drop(true);
        let o = tokio::time::timeout(std::time::Duration::from_secs(criteria::PULL_SECS + criteria::LEAK_SECS), c.output())
            .await
            .map_err(|_| "timeout".to_string())?
            .map_err(|e| e.to_string())?;
        if !o.status.success() {
            return Err(format!("exit {:?}", o.status.code()));
        }
        Ok(String::from_utf8_lossy(&o.stdout).into_owned())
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
        HostFacts { uid_map: "0 0 4294967295".into(), ns_pid: "pid:[4026531836]".into(), ns_user: "user:[4026531837]".into() }
    }
    fn decl(l: IsolationLevel) -> RuntimeDecl {
        RuntimeDecl { kind: RuntimeKind::Oci, name: "r".into(), binary: "b".into(), sig: "s".into(), sha256: "x".into(),
            args: vec![], isolation: l, caps: RuntimeCaps::default() }
    }
    async fn run(out: Result<String, String>, l: IsolationLevel) -> ProbeVerdict {
        LevelProbe { canary: Fake(out), host: host() }.probe(&decl(l), Path::new("/x"), &[]).await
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
        assert_eq!(run(Ok(out.into()), IsolationLevel::Gvisor).await.verified, None);
        assert_eq!(run(Ok(out.into()), IsolationLevel::UsernsContainer).await.verified, None);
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
        assert_eq!(run(Ok(out), IsolationLevel::Gvisor).await.verified, Some(IsolationLevel::Gvisor));
    }

    #[tokio::test]
    async fn clean_resources_without_sentry_marker_is_not_gvisor() {
        let out = GV.replace("SENTRY=3", "SENTRY=0");
        assert_ne!(run(Ok(out), IsolationLevel::Gvisor).await.verified, Some(IsolationLevel::Gvisor));
    }

    #[tokio::test]
    async fn userns_declared_passes_with_userns_evidence() {
        assert_eq!(run(Ok(CRUN.into()), IsolationLevel::UsernsContainer).await.verified, Some(IsolationLevel::UsernsContainer));
    }

    #[tokio::test]
    async fn microvm_unsupported_and_run_failure() {
        let v = run(Ok(GV.into()), IsolationLevel::Microvm).await;
        assert_eq!((v.verified, v.codes), (None, vec![C_UNSUPPORTED.to_string()]));
        let v = run(Err("boom".into()), IsolationLevel::Gvisor).await;
        assert_eq!((v.verified, v.codes), (None, vec![C_RUN.to_string()]));
    }

    /// Real run (R1b-1). Env: CTNODE_IT_PODMAN_PREFIX (space-separated), CTNODE_IT_BIN, CTNODE_IT_DECL, CTNODE_IT_EXPECT (gvisor|userns-container|none).
    #[tokio::test]
    #[ignore]
    async fn it_real_probe() {
        let (Ok(pre), Ok(bin), Ok(exp)) = (std::env::var("CTNODE_IT_PODMAN_PREFIX"), std::env::var("CTNODE_IT_BIN"), std::env::var("CTNODE_IT_EXPECT")) else {
            return;
        };
        let level: IsolationLevel = serde_json::from_str(&format!("\"{}\"", std::env::var("CTNODE_IT_DECL").unwrap_or("gvisor".into()))).unwrap();
        // host facts = the namespace podman itself runs in; in the shared IT container that is inside it (CTNODE_IT_HOST_EXEC)
        let host = match std::env::var("CTNODE_IT_HOST_EXEC") {
            Err(_) => HostFacts::read(),
            Ok(x) => {
                let a: Vec<&str> = x.split_whitespace().collect();
                let o = std::process::Command::new(a[0]).args(&a[1..]).args(["sh", "-c",
                    "echo UIDMAP=$(tr -s ' \\t' ' ' </proc/self/uid_map | head -1); echo NSPID=$(readlink /proc/self/ns/pid); echo NSUSER=$(readlink /proc/self/ns/user)"]).output().unwrap();
                let t = String::from_utf8_lossy(&o.stdout).into_owned();
                let g = |k| kv(&t, k).unwrap_or("").to_string();
                HostFacts { uid_map: g("UIDMAP"), ns_pid: g("NSPID"), ns_user: g("NSUSER") }
            }
        };
        let image = std::env::var("CTNODE_IT_IMAGE").unwrap_or(criteria::DEFAULT_IMAGE.into());
        let p = LevelProbe { canary: PodmanCanary { prefix: pre.split_whitespace().map(str::to_string).collect(), image }, host };
        let v = p.probe(&decl(level), Path::new(&bin), &[]).await;
        eprintln!("IT verdict: {v:?}");
        let got = v.verified.map(|l| serde_json::to_string(&l).unwrap().trim_matches('"').to_string()).unwrap_or("none".into());
        assert_eq!(got, exp);
    }
}
