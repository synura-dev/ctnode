//! Node side: LocalPodman runtime, egress proxy, sandbox drivers and local frontends.
pub mod agent;
pub(crate) mod core;
pub use crate::core::{resolve_runsc_bin, usable_ext_level, MultiDriverRuntime};
pub mod crun_direct;
pub mod disk_quota;
pub mod driver;
pub mod egress;
pub(crate) mod events;
pub mod export;
pub mod ext_host;
pub mod ext_mgr;
pub(crate) mod front;
pub mod gpu;
pub mod guards;
pub mod gvisor;
pub mod hostmem;
pub mod install;
pub mod kvm;
pub mod layout;
#[cfg(feature = "runtime-podman")]
pub mod local;
pub mod lock;
pub mod mcp_token;
pub mod monitor;
pub mod net;
pub mod oneshot;
pub mod paths;
pub mod pkgcache;
#[cfg(feature = "runtime-podman")]
pub mod podman;
pub mod policy_file;
pub mod publish;
pub mod publish_fwd;
pub mod quota_helper;
pub mod recipe;
pub mod runsc_direct;
pub mod runtime_ext;
pub mod secrets;
pub mod serve;
pub mod socket_driver;
pub mod spec;
pub(crate) mod standalone;
pub use standalone::{compute_auto_limits, doctor_pids_warning, legacy_state_lines, AutoLimits};
pub mod telemetry;
pub mod updater;
pub mod wire;
pub mod workshift;
pub mod xfer;

/// Release channel; `channel-stable` builds offer only the verified runtime (crun-direct).
pub const CHANNEL: &str = if cfg!(feature = "channel-stable") {
    "stable"
} else {
    "dev"
};

/// Why `runtime` is refused on `channel` (None = offered). gVisor is refused at run time: cfg-gating it is too wide.
pub(crate) fn channel_refusal(channel: &str, runtime: &str) -> Option<String> {
    (channel == "stable" && matches!(runtime, "podman" | "gvisor" | "ct-runsc" | "runsc-direct"))
        .then(|| format!("runtime {runtime} is not in the stable channel (crun only); use a dev build"))
}

#[cfg(test)]
mod channel_tests {
    use super::channel_refusal;

    #[test]
    fn stable_refuses_unverified_runtimes_only() {
        for r in ["podman", "gvisor", "ct-runsc", "runsc-direct"] {
            assert!(channel_refusal("stable", r).unwrap().contains(r));
            assert!(channel_refusal("dev", r).is_none());
        }
        for r in ["crun", "crun-direct"] {
            assert!(channel_refusal("stable", r).is_none());
        }
    }
}
