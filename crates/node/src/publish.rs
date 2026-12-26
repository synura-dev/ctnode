//! Thin publish registry for exposing sandbox ports via built-in or extension providers.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use ctcommon::{allocate_loopback_port, validate_ports_with_policy, PortMap, PortPolicy};
use serde::{Deserialize, Serialize};

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

fn next_endpoint_id(prefix: &str) -> String {
    let seq = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    format!("{prefix}-{seq}")
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn format_http_url(bind: IpAddr, port: u16) -> String {
    match bind {
        IpAddr::V4(v4) => format!("http://{v4}:{port}"),
        IpAddr::V6(v6) => format!("http://[{v6}]:{port}"),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PublishSpec {
    pub provider: String,
    pub sandbox_id: String,
    pub target_port: u16,
    pub bind: Option<IpAddr>,
    pub host_port: Option<u16>,
    pub ttl_secs: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PublishedEndpoint {
    pub id: String,
    pub sandbox_id: String,
    pub provider: String,
    pub url: String,
    pub target_port: u16,
    pub expires_at: Option<u64>,
}

pub trait PublishProvider: Send + Sync {
    fn name(&self) -> &str;
    fn open(&self, spec: &PublishSpec) -> Result<PublishedEndpoint, String>;
    fn close(&self, endpoint_id: &str) -> Result<(), String>;
    fn status(&self, endpoint_id: &str) -> Result<Option<PublishedEndpoint>, String>;
}

pub struct LoopbackProvider {
    endpoints: RwLock<HashMap<String, PublishedEndpoint>>,
}

impl LoopbackProvider {
    pub fn new() -> Self {
        Self {
            endpoints: RwLock::new(HashMap::new()),
        }
    }
}

impl Default for LoopbackProvider {
    fn default() -> Self {
        Self::new()
    }
}

impl PublishProvider for LoopbackProvider {
    fn name(&self) -> &str {
        "loopback"
    }

    fn open(&self, spec: &PublishSpec) -> Result<PublishedEndpoint, String> {
        if spec.target_port == 0 {
            return Err("target_port must not be 0".into());
        }
        let bind = spec.bind.unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));
        if !bind.is_loopback() {
            return Err(format!("loopback provider requires loopback bind, got {bind}"));
        }
        let host_port = match spec.host_port {
            Some(p) if p < 1024 => return Err(format!("host port {p} must be >= 1024")),
            Some(p) => p,
            None => allocate_loopback_port()?,
        };
        let url = format_http_url(bind, host_port);
        let endpoint = PublishedEndpoint {
            id: next_endpoint_id("loopback"),
            sandbox_id: spec.sandbox_id.clone(),
            provider: self.name().to_string(),
            url: url.clone(),
            target_port: spec.target_port,
            expires_at: None,
        };
        let mut eps = self
            .endpoints
            .write()
            .unwrap_or_else(|e| e.into_inner());
        if eps.values().any(|ep| ep.url == url) {
            return Err(format!("duplicate bind/host_port already published: {bind}:{host_port}"));
        }
        eps.insert(endpoint.id.clone(), endpoint.clone());
        Ok(endpoint)
    }

    fn close(&self, endpoint_id: &str) -> Result<(), String> {
        self.endpoints
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .remove(endpoint_id);
        Ok(())
    }

    fn status(&self, endpoint_id: &str) -> Result<Option<PublishedEndpoint>, String> {
        Ok(self
            .endpoints
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(endpoint_id)
            .cloned())
    }
}

pub struct PublicProvider {
    policy: PortPolicy,
    endpoints: RwLock<HashMap<String, PublishedEndpoint>>,
}

impl PublicProvider {
    pub fn new(policy: PortPolicy) -> Self {
        Self {
            policy,
            endpoints: RwLock::new(HashMap::new()),
        }
    }
}

impl PublishProvider for PublicProvider {
    fn name(&self) -> &str {
        "public"
    }

    fn open(&self, spec: &PublishSpec) -> Result<PublishedEndpoint, String> {
        let bind = spec.bind.unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
        let host_port = spec
            .host_port
            .ok_or_else(|| "public provider requires explicit host_port".to_string())?;
        let pm = PortMap {
            host: host_port,
            container: spec.target_port,
            bind,
        };
        validate_ports_with_policy(&[pm], &self.policy)?;

        let url = format_http_url(bind, host_port);
        let endpoint = PublishedEndpoint {
            id: next_endpoint_id("public"),
            sandbox_id: spec.sandbox_id.clone(),
            provider: self.name().to_string(),
            url: url.clone(),
            target_port: spec.target_port,
            expires_at: None,
        };
        let mut eps = self
            .endpoints
            .write()
            .unwrap_or_else(|e| e.into_inner());
        if eps.values().any(|ep| ep.url == url) {
            return Err(format!("duplicate bind/host_port already published: {bind}:{host_port}"));
        }
        eps.insert(endpoint.id.clone(), endpoint.clone());
        Ok(endpoint)
    }

    fn close(&self, endpoint_id: &str) -> Result<(), String> {
        self.endpoints
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .remove(endpoint_id);
        Ok(())
    }

    fn status(&self, endpoint_id: &str) -> Result<Option<PublishedEndpoint>, String> {
        Ok(self
            .endpoints
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(endpoint_id)
            .cloned())
    }
}

pub struct PublishRegistry {
    providers: RwLock<HashMap<String, Arc<dyn PublishProvider>>>,
    endpoints: RwLock<HashMap<String, PublishedEndpoint>>,
}

impl PublishRegistry {
    pub fn new(port_policy: PortPolicy) -> Self {
        let mut providers: HashMap<String, Arc<dyn PublishProvider>> = HashMap::new();
        let loopback: Arc<dyn PublishProvider> = Arc::new(LoopbackProvider::new());
        let public: Arc<dyn PublishProvider> = Arc::new(PublicProvider::new(port_policy));
        providers.insert(loopback.name().to_string(), loopback);
        providers.insert(public.name().to_string(), public);
        Self {
            providers: RwLock::new(providers),
            endpoints: RwLock::new(HashMap::new()),
        }
    }

    pub fn register(&self, provider: Arc<dyn PublishProvider>) -> Result<(), String> {
        let name = provider.name();
        if name == "loopback" || name == "public" {
            return Err(format!("cannot overwrite built-in publish provider: {name}"));
        }
        let mut providers = self
            .providers
            .write()
            .unwrap_or_else(|e| e.into_inner());
        if providers.contains_key(name) {
            return Err(format!("publish provider already registered: {name}"));
        }
        providers.insert(name.to_string(), provider);
        Ok(())
    }

    pub fn providers(&self) -> Vec<String> {
        let mut names: Vec<String> = self
            .providers
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .keys()
            .cloned()
            .collect();
        names.sort();
        names
    }

    pub fn open(&self, spec: PublishSpec) -> Result<PublishedEndpoint, String> {
        let provider = self
            .providers
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(&spec.provider)
            .cloned()
            .ok_or_else(|| format!("unknown publish provider: {}", spec.provider))?;

        let mut endpoint = provider.open(&spec)?;
        if endpoint.expires_at.is_none() {
            if let Some(ttl) = spec.ttl_secs {
                endpoint.expires_at = Some(now_unix_secs().saturating_add(ttl));
            }
        }
        self.endpoints
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(endpoint.id.clone(), endpoint.clone());
        Ok(endpoint)
    }

    pub fn close(&self, endpoint_id: &str) -> Result<(), String> {
        let tracked = self
            .endpoints
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(endpoint_id)
            .cloned()
            .ok_or_else(|| format!("unknown published endpoint: {endpoint_id}"))?;

        let provider = self
            .providers
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(&tracked.provider)
            .cloned()
            .ok_or_else(|| format!("unknown publish provider: {}", tracked.provider))?;

        provider.close(endpoint_id)?;
        self.endpoints
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .remove(endpoint_id);
        Ok(())
    }

    pub fn status(&self, endpoint_id: &str) -> Result<Option<PublishedEndpoint>, String> {
        let tracked = self
            .endpoints
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(endpoint_id)
            .cloned();

        let Some(tracked) = tracked else {
            return Ok(None);
        };

        let provider = self
            .providers
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(&tracked.provider)
            .cloned()
            .ok_or_else(|| format!("unknown publish provider: {}", tracked.provider))?;

        match provider.status(endpoint_id)? {
            Some(mut ep) => {
                if ep.expires_at.is_none() {
                    ep.expires_at = tracked.expires_at;
                }
                Ok(Some(ep))
            }
            None => Ok(None),
        }
    }

    pub fn list_for_sandbox(&self, sandbox_id: &str) -> Vec<PublishedEndpoint> {
        let mut list: Vec<PublishedEndpoint> = self
            .endpoints
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .filter(|ep| ep.sandbox_id == sandbox_id)
            .cloned()
            .collect();
        list.sort_by(|a, b| a.id.cmp(&b.id));
        list
    }

    pub fn close_for_sandbox(&self, sandbox_id: &str) -> Vec<String> {
        let ids: Vec<String> = self
            .endpoints
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .filter(|ep| ep.sandbox_id == sandbox_id)
            .map(|ep| ep.id.clone())
            .collect();

        let mut closed = Vec::new();
        for id in ids {
            if self.close(&id).is_ok() {
                closed.push(id);
            }
        }
        closed.sort();
        closed
    }

    pub fn reap_expired(&self, now_secs: u64) -> Vec<String> {
        let ids: Vec<String> = self
            .endpoints
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .filter(|ep| ep.expires_at.is_some_and(|exp| exp <= now_secs))
            .map(|ep| ep.id.clone())
            .collect();

        let mut reaped = Vec::new();
        for id in ids {
            if self.close(&id).is_ok() {
                reaped.push(id);
            }
        }
        reaped.sort();
        reaped
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MockTunnelProvider {
        endpoints: RwLock<HashMap<String, PublishedEndpoint>>,
    }

    impl MockTunnelProvider {
        fn new() -> Self {
            Self {
                endpoints: RwLock::new(HashMap::new()),
            }
        }
    }

    impl PublishProvider for MockTunnelProvider {
        fn name(&self) -> &str {
            "tunnel"
        }

        fn open(&self, spec: &PublishSpec) -> Result<PublishedEndpoint, String> {
            let id = next_endpoint_id("tunnel");
            let ep = PublishedEndpoint {
                id: id.clone(),
                sandbox_id: spec.sandbox_id.clone(),
                provider: "tunnel".into(),
                url: format!("https://{id}.example.invalid"),
                target_port: spec.target_port,
                expires_at: None,
            };
            self.endpoints.write().unwrap().insert(id, ep.clone());
            Ok(ep)
        }

        fn close(&self, endpoint_id: &str) -> Result<(), String> {
            self.endpoints.write().unwrap().remove(endpoint_id);
            Ok(())
        }

        fn status(&self, endpoint_id: &str) -> Result<Option<PublishedEndpoint>, String> {
            Ok(self.endpoints.read().unwrap().get(endpoint_id).cloned())
        }
    }

    #[test]
    fn loopback_allocates_unprivileged_port_and_returns_valid_endpoint() {
        let reg = PublishRegistry::new(PortPolicy::default());
        assert_eq!(reg.providers(), vec!["loopback", "public"]);

        let ep = reg
            .open(PublishSpec {
                provider: "loopback".into(),
                sandbox_id: "sb-1".into(),
                target_port: 8080,
                bind: None,
                host_port: None,
                ttl_secs: None,
            })
            .expect("loopback open should succeed");

        assert_eq!(ep.sandbox_id, "sb-1");
        assert_eq!(ep.provider, "loopback");
        assert_eq!(ep.target_port, 8080);
        let port_str = ep
            .url
            .strip_prefix("http://127.0.0.1:")
            .expect("url should start with http://127.0.0.1:");
        let port: u16 = port_str.parse().expect("port should be u16");
        assert!(port >= 1024, "allocated port {port} should be >= 1024");
        assert_eq!(reg.status(&ep.id).unwrap(), Some(ep));
    }

    #[test]
    fn public_provider_respects_port_policy_and_range() {
        let closed_reg = PublishRegistry::new(PortPolicy::default());
        let spec = PublishSpec {
            provider: "public".into(),
            sandbox_id: "sb-pub".into(),
            target_port: 3000,
            bind: Some(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
            host_port: Some(20005),
            ttl_secs: None,
        };
        assert!(closed_reg.open(spec.clone()).is_err());

        let ranged_reg = PublishRegistry::new(PortPolicy {
            allow_public_bind: true,
            public_port_range: Some((20000, 20010)),
        });
        let ep = ranged_reg.open(spec).expect("in-range public port should succeed");
        assert_eq!(ep.url, "http://0.0.0.0:20005");

        let out_of_range = PublishSpec {
            provider: "public".into(),
            sandbox_id: "sb-pub".into(),
            target_port: 3000,
            bind: Some(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
            host_port: Some(20011),
            ttl_secs: None,
        };
        assert!(ranged_reg.open(out_of_range).is_err());
    }

    #[test]
    fn custom_provider_lifecycle_open_status_list_and_close_for_sandbox() {
        let reg = PublishRegistry::new(PortPolicy::default());
        reg.register(Arc::new(MockTunnelProvider::new())).unwrap();
        assert_eq!(reg.providers(), vec!["loopback", "public", "tunnel"]);

        let ep1 = reg
            .open(PublishSpec {
                provider: "tunnel".into(),
                sandbox_id: "sb-a".into(),
                target_port: 8000,
                bind: None,
                host_port: None,
                ttl_secs: None,
            })
            .unwrap();
        let ep2 = reg
            .open(PublishSpec {
                provider: "tunnel".into(),
                sandbox_id: "sb-a".into(),
                target_port: 9000,
                bind: None,
                host_port: None,
                ttl_secs: None,
            })
            .unwrap();
        let ep_other = reg
            .open(PublishSpec {
                provider: "tunnel".into(),
                sandbox_id: "sb-b".into(),
                target_port: 7000,
                bind: None,
                host_port: None,
                ttl_secs: None,
            })
            .unwrap();

        assert_eq!(reg.status(&ep1.id).unwrap(), Some(ep1.clone()));
        assert_eq!(reg.list_for_sandbox("sb-a").len(), 2);

        let closed = reg.close_for_sandbox("sb-a");
        assert_eq!(closed.len(), 2);
        assert!(closed.contains(&ep1.id));
        assert!(closed.contains(&ep2.id));
        assert!(reg.list_for_sandbox("sb-a").is_empty());
        assert_eq!(reg.status(&ep1.id).unwrap(), None);
        assert_eq!(reg.status(&ep_other.id).unwrap(), Some(ep_other));
    }

    #[test]
    fn reap_expired_closes_only_expired_endpoints() {
        let reg = PublishRegistry::new(PortPolicy::default());
        reg.register(Arc::new(MockTunnelProvider::new())).unwrap();

        let short = reg
            .open(PublishSpec {
                provider: "tunnel".into(),
                sandbox_id: "sb-ttl".into(),
                target_port: 8080,
                bind: None,
                host_port: None,
                ttl_secs: Some(10),
            })
            .unwrap();
        let long = reg
            .open(PublishSpec {
                provider: "tunnel".into(),
                sandbox_id: "sb-ttl".into(),
                target_port: 8081,
                bind: None,
                host_port: None,
                ttl_secs: Some(3600),
            })
            .unwrap();
        let permanent = reg
            .open(PublishSpec {
                provider: "tunnel".into(),
                sandbox_id: "sb-ttl".into(),
                target_port: 8082,
                bind: None,
                host_port: None,
                ttl_secs: None,
            })
            .unwrap();

        let cutoff = short.expires_at.expect("short should have expires_at") + 1;
        let reaped = reg.reap_expired(cutoff);
        assert_eq!(reaped, vec![short.id.clone()]);
        assert_eq!(reg.status(&short.id).unwrap(), None);
        assert_eq!(reg.status(&long.id).unwrap(), Some(long));
        assert_eq!(reg.status(&permanent.id).unwrap(), Some(permanent));
    }

    struct FailingCloseProvider {
        name: String,
        endpoints: RwLock<HashMap<String, PublishedEndpoint>>,
    }

    impl FailingCloseProvider {
        fn new(name: &str) -> Self {
            Self {
                name: name.to_string(),
                endpoints: RwLock::new(HashMap::new()),
            }
        }
    }

    impl PublishProvider for FailingCloseProvider {
        fn name(&self) -> &str {
            &self.name
        }

        fn open(&self, spec: &PublishSpec) -> Result<PublishedEndpoint, String> {
            let id = next_endpoint_id(&self.name);
            let ep = PublishedEndpoint {
                id: id.clone(),
                sandbox_id: spec.sandbox_id.clone(),
                provider: self.name.clone(),
                url: format!("https://{id}.example.invalid"),
                target_port: spec.target_port,
                expires_at: None,
            };
            self.endpoints.write().unwrap().insert(id, ep.clone());
            Ok(ep)
        }

        fn close(&self, _endpoint_id: &str) -> Result<(), String> {
            Err("close failed".into())
        }

        fn status(&self, endpoint_id: &str) -> Result<Option<PublishedEndpoint>, String> {
            Ok(self.endpoints.read().unwrap().get(endpoint_id).cloned())
        }
    }

    #[test]
    fn register_rejects_builtin_and_duplicate_names() {
        let reg = PublishRegistry::new(PortPolicy::default());
        assert!(reg.register(Arc::new(FailingCloseProvider::new("loopback"))).is_err());
        assert!(reg.register(Arc::new(FailingCloseProvider::new("public"))).is_err());
        reg.register(Arc::new(MockTunnelProvider::new())).unwrap();
        assert!(reg.register(Arc::new(MockTunnelProvider::new())).is_err());
    }

    #[test]
    fn close_error_retains_endpoint_in_registry() {
        let reg = PublishRegistry::new(PortPolicy::default());
        reg.register(Arc::new(FailingCloseProvider::new("flaky")))
            .unwrap();
        let ep = reg
            .open(PublishSpec {
                provider: "flaky".into(),
                sandbox_id: "sb-flaky".into(),
                target_port: 8080,
                bind: None,
                host_port: None,
                ttl_secs: None,
            })
            .unwrap();
        assert!(reg.close(&ep.id).is_err());
        assert_eq!(reg.status(&ep.id).unwrap(), Some(ep.clone()));
        assert_eq!(reg.list_for_sandbox("sb-flaky"), vec![ep]);
    }

    #[test]
    fn duplicate_host_port_rejected_for_loopback_and_public() {
        let reg = PublishRegistry::new(PortPolicy {
            allow_public_bind: true,
            public_port_range: Some((20000, 20010)),
        });
        let lb_spec = PublishSpec {
            provider: "loopback".into(),
            sandbox_id: "sb-1".into(),
            target_port: 8080,
            bind: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            host_port: Some(18080),
            ttl_secs: None,
        };
        let ep1 = reg.open(lb_spec.clone()).unwrap();
        assert!(reg.open(lb_spec.clone()).is_err());
        reg.close(&ep1.id).unwrap();
        reg.open(lb_spec).unwrap();

        let pub_spec = PublishSpec {
            provider: "public".into(),
            sandbox_id: "sb-2".into(),
            target_port: 3000,
            bind: Some(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
            host_port: Some(20005),
            ttl_secs: None,
        };
        let ep2 = reg.open(pub_spec.clone()).unwrap();
        assert!(reg.open(pub_spec.clone()).is_err());
        reg.close(&ep2.id).unwrap();
        reg.open(pub_spec).unwrap();
    }
}
