//! Shared contract between server and node: plan limits, sandbox spec, `Runtime` trait, node protocol.
pub mod app_runner;
pub mod isolation;
pub mod limits;
pub mod proto;
pub mod roles;
pub mod runtime;
pub mod sbspec;
pub mod storage;

pub use app_runner::{AppError, AppLimits, AppRequest, AppResponse, AppRunner};
pub use limits::{
    seed_default, validate_cpuset_cpus, validate_egress_allow, validate_io_weight, validate_nice,
    EgressPolicy, GpuSpec, GuiSpec, PlanLimits, SandboxSpec, LEGACY_KEYS, MIN_CPUS, MIN_DISK, MIN_MEMORY,
};
pub use roles::{
    capability_tags, has_role, roles_from_features, tier_from_features, NodeRole, NodeTier,
};
pub use runtime::{
    ExecOut, ExecReq, NodeCapacity, ResourceUpdate, RtError, RtResult, Runtime, SandboxInfo,
    SandboxState,
};
