use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};

pub const DEFAULT_CPUS: f64 = 1.0;
pub const DEFAULT_MEM_BYTES: u64 = 512 * 1024 * 1024;
pub const DEFAULT_DISK_BYTES: u64 = 1024 * 1024 * 1024;
pub const DEFAULT_BACKOFF_SECS: u64 = 2;
pub const MAX_BACKOFF_SECS: u64 = 60;
const MIN_MEMORY_BYTES: u64 = 64 * 1024 * 1024;
const MIN_DISK_BYTES: u64 = 256 * 1024 * 1024;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RestartPolicy {
    No,
    #[default]
    OnFailure,
    Always,
}

impl RestartPolicy {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::No => "no",
            Self::OnFailure => "on-failure",
            Self::Always => "always",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HealthcheckSpec {
    pub cmd: Vec<String>,
    #[serde(default = "default_health_interval")]
    pub interval_secs: u64,
    #[serde(default = "default_health_retries")]
    pub retries: u32,
}

fn default_health_interval() -> u64 {
    15
}

fn default_health_retries() -> u32 {
    3
}

fn default_backoff_secs() -> u64 {
    DEFAULT_BACKOFF_SECS
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum PortMapSpec {
    Short(String),
    Full {
        host: u16,
        container: u16,
        #[serde(default = "default_loopback")]
        bind: IpAddr,
    },
}

fn default_loopback() -> IpAddr {
    IpAddr::V4(Ipv4Addr::LOCALHOST)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortMap {
    pub host: u16,
    pub container: u16,
    pub bind: IpAddr,
}

impl PortMapSpec {
    pub fn resolve(&self) -> Result<PortMap, String> {
        match self {
            Self::Full {
                host,
                container,
                bind,
            } => {
                if *host == 0 || *container == 0 {
                    return Err("port numbers must be > 0".into());
                }
                Ok(PortMap {
                    host: *host,
                    container: *container,
                    bind: *bind,
                })
            }
            Self::Short(s) => {
                let bad = || format!("invalid port {s:?} (want HOST:CONTAINER or BIND:HOST:CONTAINER)");
                let mut it = s.rsplitn(3, ':');
                let container: u16 = it.next().and_then(|p| p.parse().ok()).ok_or_else(bad)?;
                let host: u16 = it.next().and_then(|p| p.parse().ok()).ok_or_else(bad)?;
                let bind: IpAddr = match it.next() {
                    None => default_loopback(),
                    Some(a) => a
                        .strip_prefix('[')
                        .and_then(|x| x.strip_suffix(']'))
                        .unwrap_or(a)
                        .parse()
                        .map_err(|_| bad())?,
                };
                if host == 0 || container == 0 {
                    return Err("port numbers must be > 0".into());
                }
                Ok(PortMap {
                    host,
                    container,
                    bind,
                })
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VolumeMountSpec {
    pub host_path: PathBuf,
    pub container_path: String,
    #[serde(default)]
    pub readonly: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceManifest {
    pub name: String,
    pub image: String,
    #[serde(default)]
    pub entrypoint: Option<Vec<String>>,
    #[serde(default)]
    pub ports: Vec<PortMapSpec>,
    #[serde(default)]
    pub volumes: Vec<VolumeMountSpec>,
    #[serde(default)]
    pub secrets: Vec<String>,
    #[serde(default)]
    pub egress: Option<Vec<String>>,
    #[serde(default)]
    pub disk_bytes: Option<u64>,
    #[serde(default)]
    pub disk: Option<u64>,
    #[serde(default)]
    pub cpus: Option<f64>,
    #[serde(default)]
    pub mem_bytes: Option<u64>,
    #[serde(default)]
    pub mem_mb: Option<u64>,
    #[serde(default)]
    pub restart: RestartPolicy,
    #[serde(default = "default_backoff_secs")]
    pub restart_backoff_secs: u64,
    #[serde(default)]
    pub max_restarts: Option<u32>,
    #[serde(default)]
    pub healthcheck: Option<HealthcheckSpec>,
}

impl ServiceManifest {
    pub fn parse_toml(raw: &str) -> Result<Self, String> {
        let m: Self = toml::from_str(raw).map_err(|e| format!("invalid TOML: {e}"))?;
        m.validate()?;
        Ok(m)
    }

    pub fn effective_disk_bytes(&self) -> Result<u64, String> {
        match (self.disk_bytes, self.disk) {
            (Some(a), Some(b)) if a != b => {
                Err("conflicting `disk_bytes` and `disk` fields".into())
            }
            (Some(v), _) | (None, Some(v)) => Ok(v),
            (None, None) => Ok(DEFAULT_DISK_BYTES),
        }
    }

    pub fn effective_mem_bytes(&self) -> Result<u64, String> {
        match (self.mem_bytes, self.mem_mb) {
            (Some(_), Some(_)) => Err("specify either `mem_bytes` or `mem_mb`, not both".into()),
            (Some(b), None) => Ok(b),
            (None, Some(mb)) => mb
                .checked_mul(1024 * 1024)
                .ok_or_else(|| "mem_mb overflow".into()),
            (None, None) => Ok(DEFAULT_MEM_BYTES),
        }
    }

    pub fn effective_cpus(&self) -> f64 {
        self.cpus.unwrap_or(DEFAULT_CPUS)
    }

    pub fn resolved_ports(&self) -> Result<Vec<PortMap>, String> {
        self.ports.iter().map(PortMapSpec::resolve).collect()
    }

    pub fn sandbox_key(&self) -> String {
        format!("l-{}", self.name)
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.name.is_empty()
            || self.name.len() > 24
            || !self
                .name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err(format!(
                "invalid service name {:?}: must be 1..=24 chars of [a-z0-9-]",
                self.name
            ));
        }
        if self.image.trim().is_empty()
            || self.image.contains('\0')
            || self.image.chars().any(char::is_whitespace)
        {
            return Err(format!("invalid image {:?}", self.image));
        }
        if let Some(ep) = &self.entrypoint {
            if ep.is_empty() || ep.len() > 64 {
                return Err("entrypoint must have 1..=64 entries when set".into());
            }
            if ep.iter().any(|a| a.contains('\0')) {
                return Err("entrypoint entries must not contain NUL".into());
            }
        }
        let _ = self.resolved_ports()?;
        for v in &self.volumes {
            if !v.host_path.is_absolute() {
                return Err(format!(
                    "volume host_path must be absolute: {}",
                    v.host_path.display()
                ));
            }
            if !v.container_path.starts_with('/') || v.container_path.contains('\0') {
                return Err(format!(
                    "volume container_path must be absolute without NUL: {:?}",
                    v.container_path
                ));
            }
        }
        for s in &self.secrets {
            if s.is_empty() || s.contains('\0') || s.contains('/') {
                return Err(format!("invalid secret name {s:?}"));
            }
        }
        let cpus = self.effective_cpus();
        if !cpus.is_finite() || cpus <= 0.0 {
            return Err(format!("cpus must be finite and > 0 (got {cpus})"));
        }
        let mem = self.effective_mem_bytes()?;
        if mem < MIN_MEMORY_BYTES {
            return Err(format!("memory must be >= {MIN_MEMORY_BYTES} bytes"));
        }
        let disk = self.effective_disk_bytes()?;
        if disk < MIN_DISK_BYTES {
            return Err(format!("disk must be >= {MIN_DISK_BYTES} bytes"));
        }
        if self.restart_backoff_secs == 0 || self.restart_backoff_secs > MAX_BACKOFF_SECS {
            return Err(format!(
                "restart_backoff_secs must be in 1..={MAX_BACKOFF_SECS}"
            ));
        }
        if let Some(hc) = &self.healthcheck {
            if hc.cmd.is_empty() || hc.cmd.len() > 64 {
                return Err("healthcheck.cmd must have 1..=64 entries".into());
            }
            if hc.cmd.iter().any(|a| a.contains('\0')) {
                return Err("healthcheck.cmd must not contain NUL".into());
            }
            if hc.interval_secs == 0 {
                return Err("healthcheck.interval_secs must be >= 1".into());
            }
            if hc.retries == 0 {
                return Err("healthcheck.retries must be >= 1".into());
            }
        }
        Ok(())
    }

    /// Build a JSON payload matching `ctcommon::SandboxSpec`.
    pub fn to_sandbox_spec(&self) -> Result<Value, String> {
        let ports = self.resolved_ports()?;
        let (egress, egress_allow): (&str, Vec<String>) = match &self.egress {
            None => ("none", Vec::new()),
            Some(list) if list.len() == 1 && (list[0] == "*" || list[0] == "direct") => {
                ("direct", Vec::new())
            }
            Some(list) if list.is_empty() => ("none", Vec::new()),
            Some(list) => ("proxy_allowlist", list.clone()),
        };
        let mut labels = BTreeMap::new();
        labels.insert("service.name".to_string(), self.name.clone());
        labels.insert("service.managed_by".to_string(), "ext-service".to_string());

        let mut obj = json!({
            "key": self.name,
            "image": self.image,
            "cpus": self.effective_cpus(),
            "cpu_weight": 100u32,
            "memory_bytes": self.effective_mem_bytes()?,
            "swap_bytes": 0u64,
            "pids": 256u32,
            "nofile": 1024u32,
            "disk_bytes": self.effective_disk_bytes()?,
            "egress": egress,
            "egress_allow": egress_allow,
            "labels": labels,
            "secrets": self.secrets,
            "ports": ports,
            "volumes": self.volumes,
        });
        if let Some(ep) = &self.entrypoint {
            obj["entrypoint"] = json!(ep);
        }
        Ok(obj)
    }
}

pub fn load_manifests(dir: &Path) -> Result<Vec<ServiceManifest>, String> {
    if !dir.exists() {
        return Ok(Vec::new());
    }
    let mut paths: Vec<PathBuf> = fs::read_dir(dir)
        .map_err(|e| format!("read dir {}: {e}", dir.display()))?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("toml"))
        .collect();
    paths.sort();

    let mut out = Vec::with_capacity(paths.len());
    let mut seen = HashSet::new();
    for p in paths {
        let raw = fs::read_to_string(&p)
            .map_err(|e| format!("read {}: {e}", p.display()))?;
        let m = ServiceManifest::parse_toml(&raw)
            .map_err(|e| format!("{}: {e}", p.display()))?;
        if !seen.insert(m.name.clone()) {
            return Err(format!("duplicate service name {:?} in {}", m.name, p.display()));
        }
        out.push(m);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_valid_manifest_and_build_spec() {
        let raw = r#"
name = "web-api"
image = "alpine:3.20"
entrypoint = ["/bin/sh", "-c", "sleep 3600"]
ports = ["8080:80", { host = 8443, container = 443, bind = "127.0.0.1" }]
secrets = ["API_KEY"]
egress = ["api.example.com"]
cpus = 0.5
mem_mb = 256
disk = 536870912
restart = "always"
restart_backoff_secs = 4
max_restarts = 5

[[volumes]]
host_path = "/srv/data"
container_path = "/data"
readonly = true

[healthcheck]
cmd = ["true"]
interval_secs = 10
retries = 2
"#;
        let m = ServiceManifest::parse_toml(raw).expect("valid manifest");
        assert_eq!(m.name, "web-api");
        assert_eq!(m.restart, RestartPolicy::Always);
        assert_eq!(m.effective_mem_bytes().unwrap(), 256 * 1024 * 1024);
        assert_eq!(m.effective_disk_bytes().unwrap(), 536_870_912);
        let spec = m.to_sandbox_spec().expect("spec");
        assert_eq!(spec["key"], "web-api");
        assert_eq!(spec["egress"], "proxy_allowlist");
        assert_eq!(spec["egress_allow"][0], "api.example.com");
        assert_eq!(spec["ports"].as_array().unwrap().len(), 2);
        assert_eq!(spec["volumes"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn reject_invalid_manifests_fail_closed() {
        // Unknown field
        assert!(ServiceManifest::parse_toml("name = \"a\"\nimage = \"alpine\"\nbogus = 1\n").is_err());
        // Bad name (uppercase, underscore, or > 24 chars)
        assert!(ServiceManifest::parse_toml("name = \"Bad Name!\"\nimage = \"alpine\"\n").is_err());
        assert!(ServiceManifest::parse_toml("name = \"bad_name\"\nimage = \"alpine\"\n").is_err());
        assert!(ServiceManifest::parse_toml("name = \"aaaaaaaaaaaaaaaaaaaaaaaaa\"\nimage = \"alpine\"\n").is_err());
        // Below MIN_MEMORY (64 MiB) or MIN_DISK (256 MiB)
        assert!(ServiceManifest::parse_toml("name = \"a\"\nimage = \"alpine\"\nmem_mb = 32\n").is_err());
        assert!(ServiceManifest::parse_toml("name = \"a\"\nimage = \"alpine\"\ndisk_bytes = 67108864\n").is_err());
        // Conflicting mem_bytes and mem_mb
        assert!(ServiceManifest::parse_toml(
            "name = \"a\"\nimage = \"alpine\"\nmem_bytes = 67108864\nmem_mb = 64\n"
        )
        .is_err());
        // Backoff out of range
        assert!(ServiceManifest::parse_toml(
            "name = \"a\"\nimage = \"alpine\"\nrestart_backoff_secs = 120\n"
        )
        .is_err());
        // Empty healthcheck cmd
        assert!(ServiceManifest::parse_toml(
            "name = \"a\"\nimage = \"alpine\"\n[healthcheck]\ncmd = []\ninterval_secs = 5\nretries = 1\n"
        )
        .is_err());
        // Relative volume path
        assert!(ServiceManifest::parse_toml(
            "name = \"a\"\nimage = \"alpine\"\n[[volumes]]\nhost_path = \"rel/dir\"\ncontainer_path = \"/data\"\n"
        )
        .is_err());
    }
}
