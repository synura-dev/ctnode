//! Types shared by ctnode: plan limits, sandbox spec, `Runtime` trait, local RPC ops.
pub mod app_runner;
pub mod isolation;
pub mod limits;
pub mod proto;
pub mod runtime;
pub mod sbspec;

pub use app_runner::{AppError, AppLimits, AppRequest, AppResponse, AppRunner};
pub use limits::{
    allocate_loopback_port, seed_default, validate_ports, validate_ports_with_policy,
    validate_volumes, PortMap, PortPolicy, VolumeMount, MAX_PORTS,
    validate_cpuset_cpus, validate_egress_allow, validate_io_weight, validate_nice,
    EgressPolicy, GpuSpec, GuiSpec, PlanLimits, SandboxSpec, LEGACY_KEYS, MIN_CPUS, MIN_DISK, MIN_MEMORY,
};
pub use runtime::{
    ExecOut, ExecReq, NodeCapacity, ResourceUpdate, RtError, RtResult, Runtime, SandboxInfo,
    SandboxState,
};
