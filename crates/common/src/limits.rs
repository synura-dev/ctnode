use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};

const MIB: u64 = 1 << 20;
const GIB: u64 = 1 << 30;
const TIB: u64 = 1 << 40;

/// Smallest sandbox a pool may hand out (a defaulted size below this is "plan pool exhausted").
pub const MIN_CPUS: f64 = 0.1;
pub const MIN_MEMORY: u64 = 64 * MIB;
pub const MIN_DISK: u64 = 256 * MIB;

/// Parse an integer size with optional binary suffix (`K`/`M`/`G`/`T`, case-insensitive) into bytes.
/// Returns `None` on invalid syntax or `u64` overflow.
pub fn parse_binary_size(s: &str) -> Option<u64> {
    let s = s.trim();
    let (num, mul) = match s.chars().last() {
        Some('K' | 'k') => (&s[..s.len() - 1], 1u64 << 10),
        Some('M' | 'm') => (&s[..s.len() - 1], MIB),
        Some('G' | 'g') => (&s[..s.len() - 1], GIB),
        Some('T' | 't') => (&s[..s.len() - 1], TIB),
        _ => (s, 1),
    };
    let n: u64 = num.parse().ok()?;
    n.checked_mul(mul)
}

/// A plan = one FIXED resource pool per account ("túi chung"): `cpus`/`memory`/`disk` are account totals shared by up to
/// `max_sandboxes` sandboxes; each sandbox picks its size inside what is left. No hidden higher ceiling, no "unlimited".
/// `swap` is per sandbox (extra over its memory; hidden from customer views). Old rows (`*_default`/`*_max`/`total_*`)
/// still load: see `PlanLimitsIn`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "PlanLimitsIn")]
pub struct PlanLimits {
    pub max_sandboxes: u32,
    #[serde(serialize_with = "crate::runtime::finite_f64::serialize")]
    pub cpus: f64,
    /// bytes, account total
    pub memory: u64,
    /// bytes, account total (each sandbox's share is enforced by the node monitor)
    pub disk: u64,
    /// bytes per sandbox, memory.swap.max
    pub swap: u64,
    pub cpu_weight: u32, // 1..=10000
    pub pids: u32,
    pub nofile: u32,
    pub persistent_allowed: bool,
    pub idle_sleep_secs: u64, // > 0 (validated)
    pub ttl_secs: u64,        // ephemeral lifetime since last activity
    pub egress: EgressPolicy,
    pub terminal: bool,
}

/// Stored/JSON shape: the pool fields, plus the legacy per-sandbox keys of old rows (read only, never written).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PlanLimitsIn {
    max_sandboxes: u32,
    cpus: Option<f64>,
    memory: Option<u64>,
    disk: Option<u64>,
    swap: Option<u64>,
    cpu_weight: u32,
    pids: u32,
    nofile: u32,
    persistent_allowed: bool,
    idle_sleep_secs: u64,
    ttl_secs: u64,
    egress: EgressPolicy,
    /// absent in old plan rows = false
    #[serde(default)]
    terminal: bool,
    // legacy (pre-pool) keys
    cpus_default: Option<f64>,
    cpus_max: Option<f64>,
    memory_default: Option<u64>,
    memory_max: Option<u64>,
    swap_default: Option<u64>,
    swap_max: Option<u64>,
    disk_default: Option<u64>,
    disk_max: Option<u64>,
    total_cpus_max: Option<f64>,
    total_memory_max: Option<u64>,
    total_disk_max: Option<u64>,
}

/// Keys of the pre-pool model: read from stored rows/patches only, refused on new writes.
pub const LEGACY_KEYS: &[&str] = &[
    "cpus_default",
    "cpus_max",
    "memory_default",
    "memory_max",
    "swap_default",
    "swap_max",
    "disk_default",
    "disk_max",
    "total_cpus_max",
    "total_memory_max",
    "total_disk_max",
];

/// Old -> pool: the old real cap was min(`total_*`, `max_sandboxes x *_max`) over the caps present (`total_*` 0 = unlimited).
pub fn legacy_pool_cpus(n: u32, total: Option<f64>, max: Option<f64>) -> Option<f64> {
    let caps = [
        total.filter(|t| *t > 0.0),
        max.map(|m| f64::from(n) * m).filter(|x| *x > 0.0),
    ];
    caps.into_iter().flatten().reduce(f64::min)
}

pub fn legacy_pool_bytes(n: u32, total: Option<u64>, max: Option<u64>) -> Option<u64> {
    let caps = [
        total.filter(|t| *t > 0),
        max.map(|m| u64::from(n).saturating_mul(m))
            .filter(|x| *x > 0),
    ];
    caps.into_iter().flatten().min()
}

impl TryFrom<PlanLimitsIn> for PlanLimits {
    type Error = String;
    fn try_from(i: PlanLimitsIn) -> Result<Self, String> {
        let n = i.max_sandboxes;
        let cpus = i
            .cpus
            .or_else(|| legacy_pool_cpus(n, i.total_cpus_max, i.cpus_max))
            .ok_or("missing field `cpus`")?;
        let memory = i
            .memory
            .or_else(|| legacy_pool_bytes(n, i.total_memory_max, i.memory_max))
            .ok_or("missing field `memory`")?;
        let disk = i
            .disk
            .or_else(|| legacy_pool_bytes(n, i.total_disk_max, i.disk_max))
            .ok_or("missing field `disk`")?;
        // dropped: there is no per-sandbox default/ceiling any more
        let _ = (i.cpus_default, i.memory_default, i.disk_default, i.swap_max);
        Ok(PlanLimits {
            max_sandboxes: n,
            cpus,
            memory,
            disk,
            swap: i.swap.or(i.swap_default).unwrap_or(0),
            cpu_weight: i.cpu_weight,
            pids: i.pids,
            nofile: i.nofile,
            persistent_allowed: i.persistent_allowed,
            idle_sleep_secs: i.idle_sleep_secs,
            ttl_secs: i.ttl_secs,
            egress: i.egress,
            terminal: i.terminal,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EgressPolicy {
    ProxyAllowlist,
    Direct,
    /// No network at all: an own netns with only `lo`.
    None,
}

impl EgressPolicy {
    /// Spelling in `meta.json` and node labels.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Direct => "direct",
            Self::ProxyAllowlist => "proxy_allowlist",
            Self::None => "none",
        }
    }

    /// Inverse of `as_str`; `proxy` is the allowlist spelling of the `ct.egress` label.
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "direct" => Some(Self::Direct),
            "proxy_allowlist" | "proxy" => Some(Self::ProxyAllowlist),
            "none" => Some(Self::None),
            _ => None,
        }
    }
}

/// Kernel-side ceilings: pid_max is 4194304 on 64-bit Linux; 1048576 is the usual hard nofile ceiling.
const MAX_PIDS: u32 = 4_194_304;
const MAX_NOFILE: u32 = 1_048_576;

impl PlanLimits {
    /// The pool fits one minimal sandbox; sane upper bounds; weight range; positive values.
    pub fn validate(&self) -> Result<(), String> {
        if self.max_sandboxes == 0 {
            return Err("max_sandboxes must be > 0".into());
        }
        if !(self.cpus.is_finite() && self.cpus >= MIN_CPUS) {
            return Err(format!("cpus must be >= {MIN_CPUS}"));
        }
        if self.cpus > 4096.0 {
            return Err("cpus must be <= 4096".into());
        }
        if !(1..=10000).contains(&self.cpu_weight) {
            return Err("cpu_weight must be 1..=10000".into());
        }
        if self.memory < MIN_MEMORY || self.disk < MIN_DISK {
            return Err("memory must be >= 64 MiB and disk >= 256 MiB".into());
        }
        if self.memory > 16 * TIB || self.swap > TIB {
            return Err("memory must be <= 16 TiB and swap <= 1 TiB".into());
        }
        if self.disk > 256 * TIB {
            return Err("disk must be <= 256 TiB".into());
        }
        if self.ttl_secs == 0 || self.idle_sleep_secs == 0 {
            return Err("ttl_secs/idle_sleep_secs must be > 0".into());
        }
        if self.pids == 0 || self.nofile == 0 {
            return Err("pids/nofile must be > 0".into());
        }
        if self.pids > MAX_PIDS || self.nofile > MAX_NOFILE {
            return Err(format!(
                "pids must be <= {MAX_PIDS} and nofile <= {MAX_NOFILE}"
            ));
        }
        Ok(())
    }
}

/// Node-side label gate: user labels may not use the `ct.` namespace (managed-container markers), except `ct.test.run`.
pub fn validate_labels(labels: &BTreeMap<String, String>) -> Result<(), String> {
    match labels
        .keys()
        .find(|k| k.starts_with("ct.") && k.as_str() != "ct.test.run")
    {
        Some(k) => Err(format!("label key {k:?} not allowed")),
        None => Ok(()),
    }
}

/// Mirrors the server `egress.allowlist` setting rule (Kind::Hosts): lowercase hostnames `[a-z0-9.-]`,
/// >= 2 labels (each 1..=63, no edge `-`), TLD has a letter (so no IP literals), no `*`.
pub fn validate_egress_allow(v: &[String]) -> Result<(), String> {
    if v.len() > 256 {
        return Err("egress_allow: max 256 entries".into());
    }
    for s in v {
        let labels: Vec<&str> = s.split('.').collect();
        let ok = s.len() <= 253
            && labels.len() >= 2
            && labels.iter().all(|l| {
                !l.is_empty()
                    && l.len() <= 63
                    && !l.starts_with('-')
                    && !l.ends_with('-')
                    && l.bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            })
            && labels
                .last()
                .is_some_and(|t| t.bytes().any(|b| b.is_ascii_lowercase()));
        if !ok {
            return Err(format!("egress_allow: invalid hostname {s:?}"));
        }
    }
    Ok(())
}

/// The shared default limits = the free tier (until payments exist). Admin edits the stored `plans.default` row.
pub fn seed_default() -> PlanLimits {
    PlanLimits {
        max_sandboxes: 1,
        cpus: 0.5,
        memory: 512 * MIB,
        disk: 2 * GIB,
        swap: 0,
        cpu_weight: 50,
        pids: 512,
        nofile: 4096,
        persistent_allowed: false,
        idle_sleep_secs: 900,
        ttl_secs: 86400,
        egress: EgressPolicy::ProxyAllowlist,
        terminal: false,
    }
}

/// Validate `cpuset_cpus`: non-empty, <= 128 chars, comma-separated `a` or `a-b` (`a <= b`).
pub fn validate_cpuset_cpus(s: &str) -> Result<(), String> {
    if s.is_empty() || s.len() > 128 {
        return Err(format!(
            "invalid cpuset_cpus {s:?}: must be 1..=128 chars of [0-9,-]"
        ));
    }
    let parse_cpu = |p: &str| -> Option<u32> {
        (!p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
            .then(|| p.parse::<u32>().ok())
            .flatten()
    };
    for part in s.split(',') {
        let ok = match part.split_once('-') {
            Some((a, b)) => match (parse_cpu(a), parse_cpu(b)) {
                (Some(lo), Some(hi)) => lo <= hi,
                _ => false,
            },
            None => parse_cpu(part).is_some(),
        };
        if !ok {
            return Err(format!(
                "invalid cpuset_cpus {s:?}: expected comma-separated CPU ids or ranges a-b (a <= b)"
            ));
        }
    }
    Ok(())
}

/// Validate `io_weight`: 1..=10000.
pub fn validate_io_weight(w: u16) -> Result<(), String> {
    if !(1..=10000).contains(&w) {
        return Err(format!("io_weight must be 1..=10000 (got {w})"));
    }
    Ok(())
}

/// Validate `nice`: -20..=19.
pub fn validate_nice(n: i8) -> Result<(), String> {
    if !(-20..=19).contains(&n) {
        return Err(format!("nice must be -20..=19 (got {n})"));
    }
    Ok(())
}

const MIN_GUI_SHM: u64 = 16 * MIB;
const MAX_GUI_SHM: u64 = 2 * GIB;

fn validate_gui_socket(name: &str, prefix: &str, path: &str) -> Result<(), String> {
    if path.len() > 256 {
        return Err(format!("{name}: path length must be <= 256"));
    }
    if path.contains("..")
        || path.contains('\0')
        || path.contains('\n')
        || path.contains('\r')
        || path.contains(':')
    {
        return Err(format!("{name}: socket path contains forbidden characters"));
    }
    let Some(rest) = path.strip_prefix("/run/user/") else {
        return Err(format!(
            "{name}: socket path must be under /run/user/<uid>/{prefix}*"
        ));
    };
    let Some((uid, sock)) = rest.split_once('/') else {
        return Err(format!(
            "{name}: socket path must be under /run/user/<uid>/{prefix}*"
        ));
    };
    if uid.is_empty() || !uid.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("{name}: invalid numeric uid in socket path"));
    }
    if sock.contains('/') {
        return Err(format!(
            "{name}: socket must be directly under /run/user/<uid>/"
        ));
    }
    let Some(suffix) = sock.strip_prefix(prefix) else {
        return Err(format!(
            "{name}: socket filename must start with {prefix:?}"
        ));
    };
    if suffix.is_empty()
        || !suffix
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        return Err(format!(
            "{name}: socket suffix must be non-empty [A-Za-z0-9-]"
        ));
    }
    Ok(())
}

/// Opt-in desktop GUI capability (local non-gVisor profiles only).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct GuiSpec {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wayland_socket: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pipewire_socket: Option<String>,
    #[serde(default)]
    pub dri_render: bool,
    #[serde(default)]
    pub fonts_ro: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shm_size_bytes: Option<u64>,
}

impl GuiSpec {
    pub fn validate(&self) -> Result<(), String> {
        if let Some(ref p) = self.wayland_socket {
            validate_gui_socket("wayland_socket", "wayland-", p)?;
        }
        if let Some(ref p) = self.pipewire_socket {
            validate_gui_socket("pipewire_socket", "pipewire-", p)?;
        }
        if let Some(sz) = self.shm_size_bytes {
            if !(MIN_GUI_SHM..=MAX_GUI_SHM).contains(&sz) {
                return Err(format!(
                    "shm_size_bytes must be within 16 MiB..=2 GiB (got {sz})"
                ));
            }
        }
        Ok(())
    }
}

/// Opt-in NVIDIA GPU capability (local crun profile only; off unless requested).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct GpuSpec {
    /// VRAM the sandbox asks for (MB); the node checks the range and free VRAM.
    pub gpu_mem_mb: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SandboxSpec {
    /// Registry key == podman container name, e.g. "u12-foo" (valid_container).
    pub key: String,
    pub image: String,
    #[serde(serialize_with = "crate::runtime::finite_f64::serialize")]
    pub cpus: f64,
    pub cpu_weight: u32,
    pub memory_bytes: u64,
    pub swap_bytes: u64,
    pub pids: u32,
    pub nofile: u32,
    pub disk_bytes: u64,
    pub egress: EgressPolicy,
    /// Hostnames the proxy allows for this sandbox (server fills from settings; ignored for Direct).
    #[serde(default)]
    pub egress_allow: Vec<String>,
    /// Extra labels. The node rejects keys starting `ct.` except `ct.test.run` (see `validate_labels`).
    /// The OCI runtime is node-only (NodeRecipe); the server never chooses it.
    pub labels: BTreeMap<String, String>,
    /// Optional cgroup cpuset.cpus (e.g. "0-1,4").
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpuset_cpus: Option<String>,
    /// Optional cgroup io.weight / blkio weight (1..=10000).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub io_weight: Option<u16>,
    /// Optional process nice value (-20..=19).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nice: Option<i8>,
    /// Optional opt-in desktop GUI capability (refused on gVisor).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gui: Option<GuiSpec>,
    /// Optional opt-in NVIDIA GPU capability (refused unless node policy + signed ext allow it).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gpu: Option<GpuSpec>,
    /// Secret names resolved from the node secret store and mounted read-only at `/run/secrets/<NAME>`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub secrets: Vec<String>,
    /// Host TCP ports published into the sandbox.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ports: Vec<PortMap>,
    /// Extra host bind mounts outside rootfs upperdir (not counted by disk_meter).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub volumes: Vec<VolumeMount>,
    /// Optional PID 1 command; when `Some` and non-empty, overrides the default init script.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entrypoint: Option<Vec<String>>,
}

/// Extra host bind mount attached to a sandbox outside its rootfs upperdir.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VolumeMount {
    pub host_path: std::path::PathBuf,
    pub container_path: String,
    #[serde(default)]
    pub readonly: bool,
}

const FORBIDDEN_VOLUME_PREFIXES: &[&str] = &["/proc", "/sys", "/dev", "/run", "/etc"];
const FORBIDDEN_HOST_PREFIXES: &[&str] = &[
    "/etc", "/proc", "/sys", "/dev", "/root", "/boot", "/var/run", "/run",
    "/var/lib/ctnode", "/usr", "/bin", "/sbin", "/lib", "/lib64",
];
const FORBIDDEN_HOST_EXACT: &[&str] = &["/", "/var", "/var/lib"];
const FORBIDDEN_HOST_COMPONENTS: &[&str] = &[".ssh", ".gnupg", ".aws", ".config", "secrets"];

fn is_forbidden_host_prefix(canon: &std::path::Path) -> Option<&'static str> {
    FORBIDDEN_HOST_PREFIXES
        .iter()
        .copied()
        .find(|p| canon.starts_with(p))
}

fn canonical_or_raw(p: std::path::PathBuf) -> std::path::PathBuf {
    std::fs::canonicalize(&p).unwrap_or(p)
}

fn forbidden_ctnode_dirs_from(
    get_env: impl Fn(&str) -> Option<std::ffi::OsString>,
) -> Vec<std::path::PathBuf> {
    let mut dirs = Vec::new();
    let abs_env = |k: &str| {
        get_env(k)
            .map(std::path::PathBuf::from)
            .filter(|p| p.is_absolute())
    };
    for k in ["CTNODE_STATE", "CTNODE_STATE_DIR", "CTNODE_CONFIG_DIR"] {
        if let Some(p) = abs_env(k) {
            dirs.push(canonical_or_raw(p));
        }
    }
    for k in ["XDG_STATE_HOME", "XDG_DATA_HOME", "XDG_CONFIG_HOME"] {
        if let Some(p) = abs_env(k) {
            dirs.push(canonical_or_raw(p.join("ctnode")));
        }
    }
    if let Some(home) = abs_env("HOME") {
        dirs.push(canonical_or_raw(home.join(".config")));
        dirs.push(canonical_or_raw(home.join(".local/share/ctnode")));
        dirs.push(canonical_or_raw(home.join(".local/state/ctnode")));
    }
    dirs
}

fn dynamic_forbidden_ctnode_dirs() -> Vec<std::path::PathBuf> {
    forbidden_ctnode_dirs_from(|k| std::env::var_os(k))
}

fn has_forbidden_ctnode_subpath(canon: &std::path::Path) -> Option<&'static str> {
    let segs: Vec<&str> = canon
        .components()
        .filter_map(|c| match c {
            std::path::Component::Normal(s) => s.to_str(),
            _ => None,
        })
        .collect();
    for w in segs.windows(3) {
        if w == [".local", "share", "ctnode"] {
            return Some(".local/share/ctnode");
        }
        if w == [".local", "state", "ctnode"] {
            return Some(".local/state/ctnode");
        }
    }
    None
}
pub const MAX_VOLUMES: usize = 16;
pub const MAX_ENTRYPOINT_ARGS: usize = 64;

/// Validate custom volume mounts fail-closed:
/// - At most `MAX_VOLUMES` entries.
/// - `host_path` must be absolute, contain no `.`/`..`, exist, match `canonicalize()` (no symlink escape),
///   be a regular file or directory (no FIFO/socket/device), and not target sensitive host paths or `.ssh`/`.gnupg`/`.aws`/`secrets`.
/// - `container_path` must be absolute, clean (no `//`, `/./`, `.`, `..`, NUL), not duplicate,
///   and not target `/`, `/proc`, `/sys`, `/dev`, `/run`, or `/etc` (or anything under them).
pub fn validate_volumes(volumes: &[VolumeMount]) -> Result<Vec<std::path::PathBuf>, String> {
    validate_volumes_with_forbidden(volumes, &dynamic_forbidden_ctnode_dirs())
}

fn validate_volumes_with_forbidden(
    volumes: &[VolumeMount],
    forbidden_dirs: &[std::path::PathBuf],
) -> Result<Vec<std::path::PathBuf>, String> {
    if volumes.len() > MAX_VOLUMES {
        return Err(format!("too many volumes (max {MAX_VOLUMES})"));
    }
    let mut canonical_hosts = Vec::with_capacity(volumes.len());
    let mut seen_dst = std::collections::HashSet::with_capacity(volumes.len());
    for v in volumes {
        if !v.host_path.is_absolute() {
            return Err(format!("volume host_path must be absolute: {:?}", v.host_path));
        }
        if v.host_path.components().any(|c| {
            matches!(
                c,
                std::path::Component::ParentDir | std::path::Component::CurDir
            )
        }) {
            return Err(format!(
                "volume host_path must not contain '.' or '..': {:?}",
                v.host_path
            ));
        }
        let canon = std::fs::canonicalize(&v.host_path)
            .map_err(|e| format!("volume host_path {:?} invalid: {e}", v.host_path))?;
        if canon != v.host_path {
            return Err(format!(
                "volume host_path {:?} must not traverse symlinks",
                v.host_path
            ));
        }
        let meta = std::fs::symlink_metadata(&canon)
            .map_err(|e| format!("volume host_path {:?} stat failed: {e}", v.host_path))?;
        if !(meta.is_file() || meta.is_dir()) {
            return Err(format!(
                "volume host_path {:?} must be a regular file or directory",
                v.host_path
            ));
        }
        if FORBIDDEN_HOST_EXACT.iter().any(|p| canon == std::path::Path::new(p)) {
            return Err(format!("volume host_path {:?} is forbidden", v.host_path));
        }
        if canon.starts_with("/home") && canon.components().count() < 4 {
            return Err(format!(
                "volume host_path {:?} must be a subdirectory under /home/<user>/",
                v.host_path
            ));
        }
        if let Some(forbidden) = is_forbidden_host_prefix(&canon) {
            return Err(format!(
                "volume host_path {:?} is forbidden (under {forbidden})",
                v.host_path
            ));
        }
        if let Some(sub) = has_forbidden_ctnode_subpath(&canon) {
            return Err(format!(
                "volume host_path {:?} is forbidden (under {sub})",
                v.host_path
            ));
        }
        for forbidden_dir in forbidden_dirs {
            if canon.starts_with(forbidden_dir) {
                return Err(format!(
                    "volume host_path {:?} is forbidden (under {})",
                    v.host_path,
                    forbidden_dir.display()
                ));
            }
        }
        for comp in canon.components() {
            if let std::path::Component::Normal(seg) = comp {
                if let Some(s) = seg.to_str() {
                    if FORBIDDEN_HOST_COMPONENTS.contains(&s) {
                        return Err(format!(
                            "volume host_path {:?} contains forbidden component {s:?}",
                            v.host_path
                        ));
                    }
                }
            }
        }
        let dst = v.container_path.as_str();
        if !dst.starts_with('/') || dst.contains('\0') {
            return Err(format!("volume container_path must be absolute: {dst:?}"));
        }
        if dst.contains("//") {
            return Err(format!(
                "volume container_path must not contain '//': {dst:?}"
            ));
        }
        if dst.split('/').any(|seg| seg == ".." || seg == ".") {
            return Err(format!(
                "volume container_path must not contain '.' or '..': {dst:?}"
            ));
        }
        let norm = dst.trim_end_matches('/');
        if norm.is_empty() {
            return Err("volume container_path must not be '/'".into());
        }
        for forbidden in FORBIDDEN_VOLUME_PREFIXES {
            if norm == *forbidden || norm.starts_with(&format!("{forbidden}/")) {
                return Err(format!(
                    "volume container_path {dst:?} is forbidden (under {forbidden})"
                ));
            }
        }
        if !seen_dst.insert(norm.to_string()) {
            return Err(format!("duplicate volume container_path: {dst:?}"));
        }
        canonical_hosts.push(canon);
    }
    Ok(canonical_hosts)
}

/// Most ports one sandbox may publish.
pub const MAX_PORTS: usize = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PortMap {
    pub host: u16,
    pub container: u16,
    #[serde(default = "loopback")]
    pub bind: IpAddr,
}

fn loopback() -> IpAddr {
    Ipv4Addr::LOCALHOST.into()
}

impl std::str::FromStr for PortMap {
    type Err = String;

    /// `HOST:SB` or `BIND:HOST:SB` (`[::1]:HOST:SB`). Syntax only; see `validate_ports`.
    fn from_str(s: &str) -> Result<Self, String> {
        let bad = || format!("invalid port {s:?} (want HOST:SB or BIND:HOST:SB)");
        let mut it = s.rsplitn(3, ':');
        let container = it.next().and_then(|p| p.parse().ok()).ok_or_else(bad)?;
        let host = it.next().and_then(|p| p.parse().ok()).ok_or_else(bad)?;
        let bind = match it.next() {
            None => loopback(),
            Some(a) => a
                .strip_prefix('[')
                .and_then(|a| a.strip_suffix(']'))
                .unwrap_or(a)
                .parse()
                .map_err(|_| bad())?,
        };
        Ok(Self { host, container, bind })
    }
}

/// Node-level policy for published host ports.
/// By default only loopback binds are allowed (`allow_public_bind: false`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortPolicy {
    pub allow_public_bind: bool,
    pub public_port_range: Option<(u16, u16)>,
}

/// Bind an ephemeral TCP port on `127.0.0.1:0` and return the assigned port (`>= 1024`).
/// Best-effort: the listener is dropped before returning because `pasta` accepts a port number
/// via CLI flag rather than an inherited socket fd.
pub fn allocate_loopback_port() -> Result<u16, String> {
    let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .map_err(|e| format!("allocate loopback port: {e}"))?;
    let port = listener
        .local_addr()
        .map_err(|e| format!("allocate loopback port: {e}"))?
        .port();
    if port < 1024 {
        return Err(format!("allocated loopback port {port} is < 1024"));
    }
    Ok(port)
}

/// Daemon-side rules for the published ports of one sandbox, using the default loopback-only policy.
pub fn validate_ports(ports: &[PortMap]) -> Result<(), String> {
    validate_ports_with_policy(ports, &PortPolicy::default())
}

/// Daemon-side rules for the published ports of one sandbox under an explicit `PortPolicy`.
pub fn validate_ports_with_policy(ports: &[PortMap], policy: &PortPolicy) -> Result<(), String> {
    if ports.len() > MAX_PORTS {
        return Err(format!("too many ports (max {MAX_PORTS})"));
    }
    for (i, p) in ports.iter().enumerate() {
        if p.host < 1024 {
            return Err(format!("host port {} must be >= 1024", p.host));
        }
        if p.container == 0 {
            return Err("sandbox port must not be 0".into());
        }
        if ports[..i].iter().any(|q| q.host == p.host) {
            return Err(format!("host port {} published twice", p.host));
        }
        if !p.bind.is_loopback() {
            if !policy.allow_public_bind {
                return Err("public bind is not supported; use 127.0.0.1".into());
            }
            if let Some((lo, hi)) = policy.public_port_range {
                if lo < 1024 || lo > hi {
                    return Err(format!(
                        "invalid public_port_range {lo}..={hi} (must satisfy 1024 <= lo <= hi)"
                    ));
                }
                if p.host < lo || p.host > hi {
                    return Err(format!(
                        "public host port {} must be within {lo}..={hi}",
                        p.host
                    ));
                }
            }
        }
    }
    Ok(())
}

impl SandboxSpec {
    pub fn validate(&self) -> Result<(), String> {
        if let Some(ref gui) = self.gui {
            gui.validate()?;
            if let Some(shm) = gui.shm_size_bytes {
                if shm > self.memory_bytes {
                    return Err(format!(
                        "gui.shm_size_bytes ({shm}) must be <= memory_bytes ({})",
                        self.memory_bytes
                    ));
                }
            }
        }
        if !self.volumes.is_empty() {
            validate_volumes(&self.volumes)?;
        }
        if let Some(ref ep) = self.entrypoint {
            if ep.len() > MAX_ENTRYPOINT_ARGS {
                return Err(format!("entrypoint too many args (max {MAX_ENTRYPOINT_ARGS})"));
            }
            if ep.first().is_some_and(|a| a.is_empty()) {
                return Err("entrypoint[0] must not be empty".into());
            }
            if ep.iter().any(|a| a.contains('\0')) {
                return Err("entrypoint args must not contain NUL".into());
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn egress_none_round_trips_and_unknown_is_refused() {
        let e: super::EgressPolicy = serde_json::from_str("\"none\"").expect("none is a policy");
        assert_eq!(serde_json::to_string(&e).unwrap(), "\"none\"");
        assert!(serde_json::from_str::<super::EgressPolicy>("\"open\"").is_err());
    }

    use super::*;

    /// Test-only larger plan (the old pro tier as a pool) for bounds checks.
    fn seed_pro() -> PlanLimits {
        PlanLimits {
            max_sandboxes: 2,
            cpus: 8.0,
            cpu_weight: 100,
            memory: 16 * GIB,
            swap: 8 * GIB,
            pids: 4096,
            nofile: 65536,
            disk: 100 * GIB,
            persistent_allowed: true,
            idle_sleep_secs: 3600,
            ttl_secs: 604800,
            egress: EgressPolicy::Direct,
            terminal: true,
        }
    }

    #[test]
    fn seed_default_matches_free_tier() {
        let f = seed_default();
        assert_eq!(
            (f.max_sandboxes, f.cpus, f.memory, f.disk, f.swap),
            (1, 0.5, 512 << 20, 2 << 30, 0)
        );
        assert_eq!((f.cpu_weight, f.pids, f.nofile), (50, 512, 4096));
        assert!(!f.persistent_allowed);
        assert_eq!((f.idle_sleep_secs, f.ttl_secs), (900, 86400));
        assert_eq!(f.egress, EgressPolicy::ProxyAllowlist);
    }

    #[test]
    fn validate_bounds() {
        let bad = |f: &dyn Fn(&mut PlanLimits)| {
            let mut p = seed_pro();
            f(&mut p);
            assert!(p.validate().is_err());
        };
        bad(&|p| p.cpus = 4097.0);
        bad(&|p| p.cpus = f64::INFINITY);
        bad(&|p| p.cpus = f64::NAN);
        bad(&|p| p.cpus = 0.05);
        bad(&|p| p.memory = MIN_MEMORY - 1);
        bad(&|p| p.disk = MIN_DISK - 1);
        bad(&|p| p.memory = 16 * TIB + 1);
        bad(&|p| p.swap = TIB + 1);
        bad(&|p| p.disk = 256 * TIB + 1);
        bad(&|p| p.ttl_secs = 0);
        bad(&|p| p.idle_sleep_secs = 0);
        bad(&|p| p.max_sandboxes = 0);
        bad(&|p| p.cpu_weight = 0);
        bad(&|p| p.cpu_weight = 10001);
        bad(&|p| p.pids = 0);
        bad(&|p| p.pids = 4_194_305);
        bad(&|p| p.nofile = 1_048_577);
        let mut p = seed_pro();
        (p.cpus, p.memory, p.disk) = (MIN_CPUS, MIN_MEMORY, MIN_DISK);
        p.validate().unwrap();
    }

    #[test]
    fn legacy_cap_is_the_min_of_total_and_slots() {
        assert_eq!(legacy_pool_cpus(1, Some(1.0), Some(0.5)), Some(0.5));
        assert_eq!(legacy_pool_cpus(4, Some(1.0), Some(0.5)), Some(1.0));
        assert_eq!(legacy_pool_cpus(2, Some(0.0), Some(0.5)), Some(1.0)); // total 0 = unlimited
        assert_eq!(legacy_pool_bytes(2, Some(10), Some(3)), Some(6));
        assert_eq!(legacy_pool_bytes(2, Some(4), None), Some(4));
        let mut v = serde_json::to_value(seed_default()).unwrap();
        let o = v.as_object_mut().unwrap();
        o.remove("cpus");
        o.insert("cpus_max".into(), 0.5.into());
        o.insert("total_cpus_max".into(), 1.0.into());
        assert_eq!(serde_json::from_value::<PlanLimits>(v).unwrap().cpus, 0.5);
    }

    #[test]
    fn old_rows_migrate_to_pool() {
        // total_* set (> 0) wins
        let old = serde_json::json!({"max_sandboxes": 1, "cpus_default": 0.5, "cpus_max": 0.5, "cpu_weight": 50, "memory_default": 536870912u64,
            "memory_max": 536870912u64, "swap_default": 0, "swap_max": 0, "pids": 512, "nofile": 4096, "disk_default": 2147483648u64,
            "disk_max": 2147483648u64, "persistent_allowed": false, "idle_sleep_secs": 900, "ttl_secs": 86400, "egress": "proxy_allowlist",
            "terminal": false, "total_cpus_max": 0.5, "total_memory_max": 536870912u64, "total_disk_max": 2147483648u64});
        assert_eq!(
            serde_json::from_value::<PlanLimits>(old.clone()).unwrap(),
            seed_default()
        );
        // total_* = 0 (unlimited) or absent -> max_sandboxes x *_max; swap_default -> swap
        let mut v = old.clone();
        for (k, x) in [
            ("max_sandboxes", serde_json::json!(3)),
            ("cpus_max", 2.0.into()),
            ("memory_max", (1u64 << 30).into()),
            ("disk_max", (10u64 << 30).into()),
            ("swap_default", (1u64 << 20).into()),
            ("swap_max", (1u64 << 30).into()),
            ("total_cpus_max", 0.0.into()),
            ("total_memory_max", 0.into()),
        ] {
            v[k] = x;
        }
        v.as_object_mut().unwrap().remove("total_disk_max");
        let p: PlanLimits = serde_json::from_value(v).unwrap();
        assert_eq!(
            (p.cpus, p.memory, p.disk, p.swap),
            (6.0, 3 << 30, 30 << 30, 1 << 20)
        );
        // idempotent: the new shape round-trips and never writes a legacy key
        let s = serde_json::to_value(&p).unwrap();
        assert!(LEGACY_KEYS.iter().all(|k| s.get(*k).is_none()), "{s}");
        assert_eq!(serde_json::from_value::<PlanLimits>(s).unwrap(), p);
        // neither a pool key nor a legacy source -> error
        let mut v = serde_json::to_value(seed_default()).unwrap();
        v.as_object_mut().unwrap().remove("cpus");
        assert!(serde_json::from_value::<PlanLimits>(v).is_err());
    }

    #[test]
    fn terminal_flag_defaults_false_and_seeds() {
        assert!(!seed_default().terminal);
        assert!(seed_pro().terminal);
        let mut v = serde_json::to_value(seed_pro()).unwrap();
        v.as_object_mut().unwrap().remove("terminal");
        let old: PlanLimits = serde_json::from_value(v).unwrap();
        assert!(!old.terminal);
    }

    #[test]
    fn seed_validate_ok() {
        seed_default().validate().unwrap();
        seed_pro().validate().unwrap();
    }

    #[test]
    fn plan_json_rejects_unknown_field_and_negative() {
        let mut v = serde_json::to_value(seed_default()).unwrap();
        assert_eq!(
            serde_json::from_value::<PlanLimits>(v.clone()).unwrap(),
            seed_default()
        );
        v["memory"] = (-1).into();
        assert!(serde_json::from_value::<PlanLimits>(v.clone()).is_err());
        v["memory"] = 1.into();
        v["bogus"] = 1.into();
        assert!(serde_json::from_value::<PlanLimits>(v).is_err());
    }

    #[test]
    fn labels_validation() {
        let l = |k: &str| BTreeMap::from([(k.to_string(), "v".to_string())]);
        assert!(validate_labels(&l("app")).is_ok());
        assert!(validate_labels(&l("ct.test.run")).is_ok());
        assert!(validate_labels(&l("ct.managed")).is_err());
        assert!(validate_labels(&l("ct.")).is_err());
        assert!(validate_labels(&BTreeMap::new()).is_ok());
    }

    fn pm(host: u16, bind: &str) -> PortMap {
        PortMap { host, container: 8080, bind: bind.parse().unwrap() }
    }

    #[test]
    fn ports_roundtrip_and_default_empty() {
        let mut v = serde_json::json!({"key":"k","image":"i","cpus":1.0,"cpu_weight":1,"memory_bytes":1,"swap_bytes":0,"pids":1,"nofile":1,"disk_bytes":1,"egress":"direct","labels":{}});
        let old: SandboxSpec = serde_json::from_value(v.clone()).unwrap();
        assert!(old.ports.is_empty());
        assert!(serde_json::to_value(&old).unwrap().get("ports").is_none());
        v["ports"] = serde_json::json!([{"host":18080,"container":8080,"bind":"127.0.0.1"}]);
        let s: SandboxSpec = serde_json::from_value(v.clone()).unwrap();
        assert_eq!(s.ports, vec![pm(18080, "127.0.0.1")]);
        assert_eq!(serde_json::to_value(&s).unwrap()["ports"], v["ports"]);
        let d: PortMap = serde_json::from_str(r#"{"host":2000,"container":80}"#).unwrap();
        assert!(d.bind.is_loopback());
    }

    #[test]
    fn ports_privileged_or_zero_rejected() {
        assert!(validate_ports(&[pm(1024, "127.0.0.1")]).is_ok());
        assert!(validate_ports(&[pm(1023, "127.0.0.1")]).is_err());
        let zero = PortMap { container: 0, ..pm(2000, "127.0.0.1") };
        assert!(validate_ports(&[zero]).is_err());
    }

    #[test]
    fn ports_duplicate_host_rejected() {
        assert!(validate_ports(&[pm(2000, "127.0.0.1"), pm(2000, "::1")]).is_err());
    }

    #[test]
    fn ports_more_than_16_rejected() {
        let v: Vec<PortMap> = (0..17).map(|i| pm(2000 + i, "127.0.0.1")).collect();
        assert!(validate_ports(&v[..16]).is_ok());
        assert!(validate_ports(&v).is_err());
    }

    #[test]
    fn ports_public_bind_rejected() {
        for b in ["0.0.0.0", "::", "192.168.1.2"] {
            assert_eq!(
                validate_ports(&[pm(2000, b)]).unwrap_err(),
                "public bind is not supported; use 127.0.0.1",
                "{b}"
            );
        }
        assert!(validate_ports(&[pm(2000, "::1")]).is_ok());
    }

    #[test]
    fn ports_public_bind_opt_in_and_range() {
        let open = PortPolicy {
            allow_public_bind: true,
            public_port_range: None,
        };
        assert!(validate_ports_with_policy(&[pm(2000, "0.0.0.0")], &open).is_ok());
        assert!(validate_ports_with_policy(&[pm(1023, "0.0.0.0")], &open).is_err());

        let ranged = PortPolicy {
            allow_public_bind: true,
            public_port_range: Some((20000, 20010)),
        };
        assert!(validate_ports_with_policy(&[pm(20000, "0.0.0.0")], &ranged).is_ok());
        assert!(validate_ports_with_policy(&[pm(20010, "0.0.0.0")], &ranged).is_ok());
        assert!(validate_ports_with_policy(&[pm(19999, "0.0.0.0")], &ranged).is_err());
        assert!(validate_ports_with_policy(&[pm(20011, "0.0.0.0")], &ranged).is_err());
        // Loopback binds are not restricted to public_port_range.
        assert!(validate_ports_with_policy(&[pm(8080, "127.0.0.1")], &ranged).is_ok());

        // Invalid ranges (lo > hi or lo < 1024) are rejected for public binds.
        let inverted = PortPolicy {
            allow_public_bind: true,
            public_port_range: Some((20010, 20000)),
        };
        assert!(validate_ports_with_policy(&[pm(20005, "0.0.0.0")], &inverted).is_err());
        let privileged_lo = PortPolicy {
            allow_public_bind: true,
            public_port_range: Some((80, 20000)),
        };
        assert!(validate_ports_with_policy(&[pm(2000, "0.0.0.0")], &privileged_lo).is_err());

        // allow_public_bind: false still blocks public binds even when public_port_range is set.
        let disabled_with_range = PortPolicy {
            allow_public_bind: false,
            public_port_range: Some((20000, 20010)),
        };
        assert!(validate_ports_with_policy(&[pm(20005, "0.0.0.0")], &disabled_with_range).is_err());
    }

    #[test]
    fn allocate_loopback_port_returns_unprivileged_port() {
        let port = allocate_loopback_port().expect("ephemeral loopback port");
        assert!(port >= 1024, "expected port >= 1024, got {port}");
    }

    #[test]
    fn spec_has_no_oci_runtime() {
        let v = serde_json::json!({"key":"k","image":"i","cpus":1.0,"cpu_weight":1,"memory_bytes":1,"swap_bytes":0,"pids":1,"nofile":1,"disk_bytes":1,"egress":"direct","labels":{},"oci_runtime":"runsc"});
        assert!(serde_json::from_value::<SandboxSpec>(v).is_err());
    }

    #[test]
    fn spec_roundtrip_and_deny_unknown() {
        let s = SandboxSpec {
            ports: vec![],
            key: "u1-a".into(),
            image: "alpine".into(),
            cpus: 0.5,
            cpu_weight: 50,
            memory_bytes: 1,
            swap_bytes: 2,
            pids: 3,
            nofile: 4,
            disk_bytes: 5,
            egress: EgressPolicy::Direct,
            egress_allow: vec!["example.com".into()],
            labels: [("ct.test.run".to_string(), "x".to_string())].into(),
            cpuset_cpus: Some("0-1".into()),
            io_weight: Some(500),
            nice: Some(5),
            gui: None,
            gpu: None,
            secrets: vec![],
            volumes: vec![],
            entrypoint: None,
        };
        let j = serde_json::to_string(&s).unwrap();
        assert_eq!(serde_json::from_str::<SandboxSpec>(&j).unwrap(), s);
        let mut v = serde_json::to_value(&s).unwrap();
        v["bogus"] = 1.into();
        assert!(serde_json::from_value::<SandboxSpec>(v).is_err());
    }

    #[test]
    fn spec_with_data_mount_is_rejected() {
        let e = serde_json::from_value::<SandboxSpec>(serde_json::json!({"key": "l-a", "image": "i", "cpus": 0.5, "cpu_weight": 1,
            "memory_bytes": 1, "swap_bytes": 0, "pids": 1, "nofile": 1, "disk_bytes": 1, "egress": "direct", "labels": {},
            "data": {"vol_id": "0123456789abcdef0123456789abcdef", "quota_bytes": 1}}))
        .unwrap_err();
        assert!(e.to_string().contains("unknown field `data`"), "{e}");
    }

    #[test]
    fn egress_allow_defaults_when_missing() {
        let s: SandboxSpec = serde_json::from_value(serde_json::json!({"key": "k", "image": "i", "cpus": 0.5, "cpu_weight": 1,
            "memory_bytes": 1, "swap_bytes": 0, "pids": 1, "nofile": 1, "disk_bytes": 1, "egress": "direct", "labels": {}}))
        .unwrap();
        assert!(s.egress_allow.is_empty());
        assert_eq!(s.cpuset_cpus, None);
        assert_eq!(s.io_weight, None);
        assert_eq!(s.nice, None);
        assert_eq!(s.gui, None);
    }

    fn base_json() -> serde_json::Value {
        serde_json::json!({"key": "k", "image": "i", "cpus": 0.5, "cpu_weight": 1,
            "memory_bytes": 1, "swap_bytes": 0, "pids": 1, "nofile": 1, "disk_bytes": 1, "egress": "direct", "labels": {}})
    }

    #[test]
    fn gpu_spec_absent_parses_as_none() {
        let s: SandboxSpec = serde_json::from_value(base_json()).unwrap();
        assert_eq!(s.gpu, None);
        assert!(!serde_json::to_string(&s).unwrap().contains("gpu"));
    }

    #[test]
    fn gpu_spec_parses_and_roundtrips() {
        let mut v = base_json();
        v["gpu"] = serde_json::json!({"gpu_mem_mb": 512});
        let s: SandboxSpec = serde_json::from_value(v).unwrap();
        let g = GpuSpec {
            gpu_mem_mb: 512,
            device: None,
        };
        assert_eq!(s.gpu, Some(g));
        let j = serde_json::to_string(&s).unwrap();
        assert_eq!(serde_json::from_str::<SandboxSpec>(&j).unwrap(), s);
    }

    #[test]
    fn gpu_spec_rejects_unknown_field() {
        let mut v = base_json();
        v["gpu"] = serde_json::json!({"gpu_mem_mb": 512, "bogus": 1});
        assert!(serde_json::from_value::<SandboxSpec>(v).is_err());
    }

    #[test]
    fn gui_spec_serde_and_validation() {
        let g = GuiSpec {
            wayland_socket: Some("/run/user/1000/wayland-0".into()),
            pipewire_socket: Some("/run/user/1000/pipewire-0".into()),
            dri_render: true,
            fonts_ro: true,
            shm_size_bytes: Some(64 * MIB),
        };
        g.validate().unwrap();
        let j = serde_json::to_string(&g).unwrap();
        assert_eq!(serde_json::from_str::<GuiSpec>(&j).unwrap(), g);

        // backward-compat: empty object deserializes to default
        assert_eq!(
            serde_json::from_str::<GuiSpec>("{}").unwrap(),
            GuiSpec::default()
        );
        // deny_unknown_fields
        assert!(serde_json::from_str::<GuiSpec>(r#"{"unknown":1}"#).is_err());

        // invalid socket paths
        for bad in [
            "/tmp/wayland-0",
            "/run/user/",
            "run/user/1000/wayland-0",
            "/run/user/1000/../etc/passwd",
            "/run/user/1000/way\0land",
            "/run/user/1000/way:land",
            "/run/user/1000/wayland-0\n",
            "/run/user/1000/wayland-0\r",
            "/run/user/1000/podman/podman.sock",
            "/run/user/1000/bus",
            "/run/user/abc/wayland-0",
            "/run/user/1000/wayland-",
            "/run/user/1000/pipewire-0",
            &format!("/run/user/1000/wayland-{}", "a".repeat(250)),
        ] {
            let x = GuiSpec {
                wayland_socket: Some(bad.into()),
                ..Default::default()
            };
            assert!(x.validate().is_err(), "wayland_socket should fail: {bad}");
        }
        for bad in [
            "/tmp/pipewire-0",
            "/run/user/1000/podman/podman.sock",
            "/run/user/1000/bus",
            "/run/user/1000/wayland-0",
            "/run/user/1000/pipewire-",
            "/run/user/1000/pipewire-0\n",
        ] {
            let y = GuiSpec {
                pipewire_socket: Some(bad.into()),
                ..Default::default()
            };
            assert!(y.validate().is_err(), "pipewire_socket should fail: {bad}");
        }

        // SandboxSpec::validate checks shm_size_bytes <= memory_bytes
        let mut s: SandboxSpec = serde_json::from_value(serde_json::json!({
            "key": "l-gui", "image": "i", "cpus": 0.5, "cpu_weight": 1,
            "memory_bytes": 64 * MIB, "swap_bytes": 0, "pids": 1, "nofile": 1,
            "disk_bytes": 1, "egress": "direct", "labels": {}
        }))
        .unwrap();
        s.gui = Some(GuiSpec {
            shm_size_bytes: Some(64 * MIB),
            ..Default::default()
        });
        assert!(s.validate().is_ok());
        s.gui.as_mut().unwrap().shm_size_bytes = Some(128 * MIB);
        assert!(s.validate().is_err());

        // shm_size_bytes bounds
        assert!(GuiSpec {
            shm_size_bytes: Some(16 * MIB),
            ..Default::default()
        }
        .validate()
        .is_ok());
        assert!(GuiSpec {
            shm_size_bytes: Some(2 * GIB),
            ..Default::default()
        }
        .validate()
        .is_ok());
        assert!(GuiSpec {
            shm_size_bytes: Some(16 * MIB - 1),
            ..Default::default()
        }
        .validate()
        .is_err());
        assert!(GuiSpec {
            shm_size_bytes: Some(2 * GIB + 1),
            ..Default::default()
        }
        .validate()
        .is_err());
    }

    #[test]
    fn extra_resource_validators() {
        assert!(validate_cpuset_cpus("0").is_ok());
        assert!(validate_cpuset_cpus("0-3,5,7-8").is_ok());
        assert!(validate_cpuset_cpus("2-2").is_ok());
        for bad in [
            "", "0 1", "a", "0:1", "0;1", ",", "-", "0-", "-1", "0,,1", "5-2", "0-1-2", "+0",
        ] {
            assert!(validate_cpuset_cpus(bad).is_err(), "{bad}");
        }
        let too_long = "0,".repeat(65);
        assert!(validate_cpuset_cpus(&too_long).is_err());
        assert!(validate_io_weight(1).is_ok());
        assert!(validate_io_weight(10000).is_ok());
        assert!(validate_io_weight(0).is_err());
        assert!(validate_io_weight(10001).is_err());
        assert!(validate_nice(-20).is_ok());
        assert!(validate_nice(0).is_ok());
        assert!(validate_nice(19).is_ok());
        assert!(validate_nice(-21).is_err());
        assert!(validate_nice(20).is_err());
    }

    #[test]
    fn egress_allow_validation() {
        let v = |x: &[&str]| {
            validate_egress_allow(&x.iter().map(|s| s.to_string()).collect::<Vec<_>>())
        };
        assert!(v(&[]).is_ok());
        assert!(v(&["github.com", "a-b.registry.npmjs.org", "x1.io"]).is_ok());
        for bad in [
            "localhost",
            "GitHub.com",
            "*.github.com",
            "1.2.3.4",
            "a..com",
            "-a.com",
            "a-.com",
            "a.com.",
            "a b.com",
            "a.123",
            "",
            "a_b.com",
        ] {
            assert!(v(&[bad]).is_err(), "{bad}");
        }
        assert!(v(&[&format!("{}.com", "a".repeat(64))]).is_err());
        assert!(v(&[&format!("{0}.{0}.{0}.{0}.com", "a".repeat(62))]).is_err()); // > 253
        let many: Vec<String> = (0..257).map(|i| format!("h{i}.com")).collect();
        assert!(validate_egress_allow(&many).is_err());
        assert!(validate_egress_allow(&many[..256]).is_ok());
    }

    #[test]
    fn volumes_validation_fail_closed() {
        let dir = std::env::temp_dir().join(format!("ctnode-vol-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let real_dir = std::fs::canonicalize(&dir).unwrap();
        let link_path = real_dir.join("link");
        let target_dir = real_dir.join("target");
        std::fs::create_dir_all(&target_dir).unwrap();
        std::os::unix::fs::symlink(&target_dir, &link_path).unwrap();

        // valid rw & ro
        assert!(validate_volumes(&[
            VolumeMount {
                host_path: target_dir.clone(),
                container_path: "/data".into(),
                readonly: false,
            },
            VolumeMount {
                host_path: real_dir.clone(),
                container_path: "/mnt/ro".into(),
                readonly: true,
            },
        ])
        .is_ok());

        // relative host_path
        assert!(validate_volumes(&[VolumeMount {
            host_path: std::path::PathBuf::from("relative/path"),
            container_path: "/data".into(),
            readonly: false,
        }])
        .is_err());

        // non-existent host_path
        assert!(validate_volumes(&[VolumeMount {
            host_path: real_dir.join("does-not-exist"),
            container_path: "/data".into(),
            readonly: false,
        }])
        .is_err());

        // symlink escape
        assert!(validate_volumes(&[VolumeMount {
            host_path: link_path.clone(),
            container_path: "/data".into(),
            readonly: false,
        }])
        .is_err());

        // forbidden container_paths & traversal
        for bad_dst in [
            "/",
            "/proc",
            "/proc/1",
            "/sys",
            "/dev",
            "/run",
            "/run/secrets",
            "/run/secrets/db",
            "/etc",
            "/etc/passwd",
            "//etc",
            "/./run/secrets",
            "relative",
            "/data/../etc",
            "/data/./sub",
        ] {
            assert!(
                validate_volumes(&[VolumeMount {
                    host_path: target_dir.clone(),
                    container_path: bad_dst.into(),
                    readonly: false,
                }])
                .is_err(),
                "expected {bad_dst} to be rejected"
            );
        }

        // forbidden host_path (.ssh, /etc)
        let ssh_dir = real_dir.join(".ssh");
        std::fs::create_dir_all(&ssh_dir).unwrap();
        assert!(validate_volumes(&[VolumeMount {
            host_path: ssh_dir,
            container_path: "/data".into(),
            readonly: true,
        }])
        .is_err());
        assert!(validate_volumes(&[VolumeMount {
            host_path: std::path::PathBuf::from("/etc"),
            container_path: "/data".into(),
            readonly: true,
        }])
        .is_err());
        for bad_host in ["/home", "/var", "/var/lib", "/usr"] {
            if std::path::Path::new(bad_host).exists() {
                assert!(
                    validate_volumes(&[VolumeMount {
                        host_path: std::path::PathBuf::from(bad_host),
                        container_path: "/data".into(),
                        readonly: true,
                    }])
                    .is_err(),
                    "expected host_path {bad_host} to be rejected"
                );
            }
        }
        if let Ok(rd) = std::fs::read_dir("/home") {
            if let Some(entry) = rd.flatten().find(|e| e.path().is_dir()) {
                assert!(
                    validate_volumes(&[VolumeMount {
                        host_path: entry.path(),
                        container_path: "/data".into(),
                        readonly: true,
                    }])
                    .is_err(),
                    "expected /home/<user> {:?} to be rejected",
                    entry.path()
                );
            }
        }

        // max volumes cap
        let too_many: Vec<VolumeMount> = (0..=MAX_VOLUMES)
            .map(|i| VolumeMount {
                host_path: target_dir.clone(),
                container_path: format!("/mnt/v{i}"),
                readonly: true,
            })
            .collect();
        assert!(validate_volumes(&too_many).is_err());

        // duplicate container_path
        assert!(validate_volumes(&[
            VolumeMount {
                host_path: target_dir.clone(),
                container_path: "/data".into(),
                readonly: false,
            },
            VolumeMount {
                host_path: real_dir.clone(),
                container_path: "/data/".into(),
                readonly: true,
            },
        ])
        .is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn volumes_reject_ctnode_state_and_config_dirs() {
        let base = std::env::temp_dir().join(format!("ctnode-vol-sec-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let cases = [
            base.join(".config"),
            base.join(".config/ctnode"),
            base.join(".config/ctnode/nested"),
            base.join(".local/share/ctnode"),
            base.join(".local/share/ctnode/secrets"),
            base.join(".local/state/ctnode"),
        ];
        for p in &cases {
            std::fs::create_dir_all(p).unwrap();
            let canon = std::fs::canonicalize(p).unwrap();
            assert!(
                validate_volumes(&[VolumeMount {
                    host_path: canon.clone(),
                    container_path: "/data".into(),
                    readonly: true,
                }])
                .is_err(),
                "expected forbidden host_path to be rejected: {canon:?}"
            );
        }
        assert_eq!(
            is_forbidden_host_prefix(std::path::Path::new("/var/lib/ctnode")),
            Some("/var/lib/ctnode")
        );
        assert_eq!(
            is_forbidden_host_prefix(std::path::Path::new("/var/lib/ctnode/mcp-tokens.json")),
            Some("/var/lib/ctnode")
        );
        if std::path::Path::new("/var/lib/ctnode").exists() {
            assert!(validate_volumes(&[VolumeMount {
                host_path: std::path::PathBuf::from("/var/lib/ctnode"),
                container_path: "/data".into(),
                readonly: true,
            }])
            .is_err());
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn dynamic_forbidden_dirs_reads_ctnode_state_and_canonicalizes_symlink() {
        let base = std::env::temp_dir().join(format!("ctnode-vol-dyn-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let real_state = base.join("real-state");
        let sub = real_state.join("data");
        let link_state = base.join("link-state");
        std::fs::create_dir_all(&sub).unwrap();
        std::os::unix::fs::symlink(&real_state, &link_state).unwrap();
        let canon_real = std::fs::canonicalize(&real_state).unwrap();
        let canon_sub = std::fs::canonicalize(&sub).unwrap();

        let dirs = forbidden_ctnode_dirs_from(|k| {
            (k == "CTNODE_STATE").then(|| link_state.as_os_str().to_os_string())
        });
        assert!(dirs.contains(&canon_real), "expected {canon_real:?} in {dirs:?}");
        assert!(
            validate_volumes_with_forbidden(
                &[VolumeMount {
                    host_path: canon_sub,
                    container_path: "/data".into(),
                    readonly: true,
                }],
                &dirs,
            )
            .is_err(),
            "volume under real target of symlinked CTNODE_STATE must be rejected"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn sandbox_spec_backward_compat_defaults() {
        let raw = r#"{
            "key":"l-a","image":"alpine","cpus":0.5,"cpu_weight":50,
            "memory_bytes":536870912,"swap_bytes":0,"pids":512,"nofile":4096,
            "disk_bytes":2147483648,"egress":"proxy_allowlist","labels":{}
        }"#;
        let spec: SandboxSpec = serde_json::from_str(raw).unwrap();
        assert!(spec.volumes.is_empty());
        assert!(spec.entrypoint.is_none());
        assert!(spec.validate().is_ok());
    }
}
