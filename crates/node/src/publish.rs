//! Thin publish registry for exposing sandbox ports via built-in or extension providers.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use ctcommon::{allocate_loopback_port, validate_ports_with_policy, PortMap, PortPolicy};
use serde::{Deserialize, Serialize};
use tokio::sync::RwLock;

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

fn extract_bind_port(url_str: &str) -> Option<(IpAddr, u16)> {
    let u = url::Url::parse(url_str).ok()?;
    let port = u.port()?;
    let ip = match u.host()? {
        url::Host::Ipv4(v4) => IpAddr::V4(v4),
        url::Host::Ipv6(v6) => IpAddr::V6(v6),
        url::Host::Domain(_) => return None,
    };
    Some((ip, port))
}

fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(IpAddr::V6(v6)),
        v4 => v4,
    }
}

fn endpoints_conflict(a: &str, b: &str) -> bool {
    if a == b {
        return true;
    }
    let (Some((ip_a, port_a)), Some((ip_b, port_b))) = (extract_bind_port(a), extract_bind_port(b))
    else {
        return false;
    };
    if port_a != port_b {
        return false;
    }
    let (ip_a, ip_b) = (normalize_ip(ip_a), normalize_ip(ip_b));
    ip_a == ip_b || ip_a.is_unspecified() || ip_b.is_unspecified()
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

#[async_trait::async_trait]
pub trait PublishProvider: Send + Sync {
    fn name(&self) -> &str;
    async fn open(&self, spec: &PublishSpec) -> Result<PublishedEndpoint, String>;
    async fn close(&self, endpoint_id: &str) -> Result<(), String>;
    async fn status(&self, ep: &PublishedEndpoint) -> Result<Option<PublishedEndpoint>, String> {
        Ok(Some(ep.clone()))
    }
}

// shortcut: port-allocation/policy metadata provider only (no real TCP forwarder bound yet; rootless crun-direct uses pasta -t).
#[derive(Default)]
pub struct LoopbackProvider;

impl LoopbackProvider {
    pub fn new() -> Self {
        Self
    }
}

#[async_trait::async_trait]
impl PublishProvider for LoopbackProvider {
    fn name(&self) -> &str {
        "loopback"
    }

    async fn open(&self, spec: &PublishSpec) -> Result<PublishedEndpoint, String> {
        if spec.target_port == 0 {
            return Err("target_port must not be 0".into());
        }
        let bind = spec.bind.unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));
        if !bind.is_loopback() {
            return Err(format!(
                "loopback provider requires loopback bind, got {bind}"
            ));
        }
        let host_port = match spec.host_port {
            Some(p) if p < 1024 => return Err(format!("host port {p} must be >= 1024")),
            Some(p) => p,
            None => allocate_loopback_port()?,
        };
        Ok(PublishedEndpoint {
            id: next_endpoint_id("loopback"),
            sandbox_id: spec.sandbox_id.clone(),
            provider: self.name().to_string(),
            url: format_http_url(bind, host_port),
            target_port: spec.target_port,
            expires_at: None,
        })
    }

    async fn close(&self, _endpoint_id: &str) -> Result<(), String> {
        Ok(())
    }
}

// shortcut: port-allocation/policy metadata provider only (no real TCP forwarder bound yet; rootless crun-direct uses pasta -t).
pub struct PublicProvider {
    policy: PortPolicy,
}

impl PublicProvider {
    pub fn new(policy: PortPolicy) -> Self {
        Self { policy }
    }
}

#[async_trait::async_trait]
impl PublishProvider for PublicProvider {
    fn name(&self) -> &str {
        "public"
    }

    async fn open(&self, spec: &PublishSpec) -> Result<PublishedEndpoint, String> {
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

        Ok(PublishedEndpoint {
            id: next_endpoint_id("public"),
            sandbox_id: spec.sandbox_id.clone(),
            provider: self.name().to_string(),
            url: format_http_url(bind, host_port),
            target_port: spec.target_port,
            expires_at: None,
        })
    }

    async fn close(&self, _endpoint_id: &str) -> Result<(), String> {
        Ok(())
    }
}

#[derive(Default)]
struct ClosingState {
    active: HashMap<String, usize>,
    epoch: HashMap<String, u64>,
}

pub struct ClosingGuard<'a> {
    closing: &'a std::sync::Mutex<ClosingState>,
    sandbox_id: String,
}

impl Drop for ClosingGuard<'_> {
    fn drop(&mut self) {
        let mut state = self.closing.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(count) = state.active.get_mut(&self.sandbox_id) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                state.active.remove(&self.sandbox_id);
            }
        }
    }
}

pub struct PublishRegistry {
    providers: RwLock<HashMap<String, Arc<dyn PublishProvider>>>,
    endpoints: RwLock<HashMap<String, PublishedEndpoint>>,
    closing: std::sync::Mutex<ClosingState>,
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
            closing: std::sync::Mutex::new(ClosingState::default()),
        }
    }

    pub async fn register(&self, provider: Arc<dyn PublishProvider>) -> Result<(), String> {
        let name = provider.name();
        if name == "loopback" || name == "public" {
            return Err(format!("cannot overwrite built-in publish provider: {name}"));
        }
        let mut providers = self.providers.write().await;
        if providers.contains_key(name) {
            return Err(format!("publish provider already registered: {name}"));
        }
        providers.insert(name.to_string(), provider);
        Ok(())
    }

    pub async fn providers(&self) -> Vec<String> {
        let mut names: Vec<String> = self.providers.read().await.keys().cloned().collect();
        names.sort();
        names
    }

    pub async fn open(&self, spec: PublishSpec) -> Result<PublishedEndpoint, String> {
        let provider = self
            .providers
            .read()
            .await
            .get(&spec.provider)
            .cloned()
            .ok_or_else(|| format!("unknown publish provider: {}", spec.provider))?;

        let start_epoch = {
            let state = self.closing.lock().unwrap_or_else(|e| e.into_inner());
            if state.active.contains_key(&spec.sandbox_id) {
                return Err("sandbox is closing".into());
            }
            state.epoch.get(&spec.sandbox_id).copied().unwrap_or(0)
        };

        {
            let eps = self.endpoints.read().await;
            let count = eps
                .values()
                .filter(|ep| ep.sandbox_id == spec.sandbox_id)
                .count();
            if count >= ctcommon::MAX_PORTS {
                return Err(format!(
                    "too many published ports for sandbox (max {})",
                    ctcommon::MAX_PORTS
                ));
            }
        }

        let mut endpoint = provider.open(&spec).await?;
        let rollback_err = {
            let mut eps = self.endpoints.write().await;
            let is_closing_or_staled = {
                let state = self.closing.lock().unwrap_or_else(|e| e.into_inner());
                state.active.contains_key(&spec.sandbox_id)
                    || state.epoch.get(&spec.sandbox_id).copied().unwrap_or(0) != start_epoch
            };
            let count = eps
                .values()
                .filter(|ep| ep.sandbox_id == spec.sandbox_id)
                .count();
            if is_closing_or_staled {
                Some("sandbox is closing".into())
            } else if count >= ctcommon::MAX_PORTS {
                Some(format!(
                    "too many published ports for sandbox (max {})",
                    ctcommon::MAX_PORTS
                ))
            } else if eps
                .values()
                .any(|existing| endpoints_conflict(&existing.url, &endpoint.url))
            {
                Some(format!(
                    "duplicate or conflicting bind/host_port already published: {}",
                    endpoint.url
                ))
            } else {
                if endpoint.expires_at.is_none() {
                    if let Some(ttl) = spec.ttl_secs {
                        endpoint.expires_at = Some(now_unix_secs().saturating_add(ttl));
                    }
                }
                eps.insert(endpoint.id.clone(), endpoint.clone());
                None
            }
        };
        if let Some(err) = rollback_err {
            let _ = provider.close(&endpoint.id).await;
            return Err(err);
        }
        Ok(endpoint)
    }

    pub async fn close(&self, endpoint_id: &str) -> Result<(), String> {
        let tracked = self
            .endpoints
            .read()
            .await
            .get(endpoint_id)
            .cloned()
            .ok_or_else(|| format!("unknown published endpoint: {endpoint_id}"))?;

        let provider = self
            .providers
            .read()
            .await
            .get(&tracked.provider)
            .cloned()
            .ok_or_else(|| format!("unknown publish provider: {}", tracked.provider))?;

        provider.close(endpoint_id).await?;
        self.endpoints.write().await.remove(endpoint_id);
        Ok(())
    }

    pub async fn close_for_sandbox_endpoint(
        &self,
        sandbox_id: &str,
        endpoint_id: &str,
    ) -> Result<(), String> {
        let tracked = self
            .endpoints
            .read()
            .await
            .get(endpoint_id)
            .cloned()
            .ok_or_else(|| format!("unknown published endpoint: {endpoint_id}"))?;
        if tracked.sandbox_id != sandbox_id {
            return Err("endpoint does not belong to sandbox".into());
        }

        let provider = self
            .providers
            .read()
            .await
            .get(&tracked.provider)
            .cloned()
            .ok_or_else(|| format!("unknown publish provider: {}", tracked.provider))?;

        provider.close(endpoint_id).await?;
        self.endpoints.write().await.remove(endpoint_id);
        Ok(())
    }

    pub async fn status(&self, endpoint_id: &str) -> Result<Option<PublishedEndpoint>, String> {
        let tracked = self.endpoints.read().await.get(endpoint_id).cloned();
        let Some(tracked) = tracked else {
            return Ok(None);
        };

        let provider = self
            .providers
            .read()
            .await
            .get(&tracked.provider)
            .cloned()
            .ok_or_else(|| format!("unknown publish provider: {}", tracked.provider))?;

        match provider.status(&tracked).await? {
            Some(mut ep) => {
                if ep.expires_at.is_none() {
                    ep.expires_at = tracked.expires_at;
                }
                Ok(Some(ep))
            }
            None => Ok(None),
        }
    }

    pub async fn list_for_sandbox(&self, sandbox_id: &str) -> Vec<PublishedEndpoint> {
        let mut list: Vec<PublishedEndpoint> = self
            .endpoints
            .read()
            .await
            .values()
            .filter(|ep| ep.sandbox_id == sandbox_id)
            .cloned()
            .collect();
        list.sort_by(|a, b| a.id.cmp(&b.id));
        list
    }

    async fn close_matching<F>(&self, predicate: F) -> Vec<String>
    where
        F: Fn(&PublishedEndpoint) -> bool,
    {
        let targets: Vec<(String, String)> = self
            .endpoints
            .read()
            .await
            .values()
            .filter(|ep| predicate(ep))
            .map(|ep| (ep.id.clone(), ep.provider.clone()))
            .collect();

        let mut closed = Vec::new();
        for (id, provider_name) in targets {
            let provider = self.providers.read().await.get(&provider_name).cloned();
            if let Some(provider) = provider {
                if provider.close(&id).await.is_ok()
                    && self.endpoints.write().await.remove(&id).is_some()
                {
                    closed.push(id);
                }
            }
        }
        closed.sort();
        closed
    }

    pub fn begin_closing(&self, sandbox_id: &str) -> ClosingGuard<'_> {
        let mut state = self.closing.lock().unwrap_or_else(|e| e.into_inner());
        *state.active.entry(sandbox_id.to_string()).or_insert(0) += 1;
        let epoch = state.epoch.entry(sandbox_id.to_string()).or_insert(0);
        *epoch = epoch.wrapping_add(1);
        ClosingGuard {
            closing: &self.closing,
            sandbox_id: sandbox_id.to_string(),
        }
    }

    pub async fn close_for_sandbox(&self, sandbox_id: &str) -> Vec<String> {
        self.close_matching(|ep| ep.sandbox_id == sandbox_id).await
    }

    pub async fn on_sandbox_stopped(&self, sandbox_id: &str) -> Vec<String> {
        let _guard = self.begin_closing(sandbox_id);
        let closed = self.close_for_sandbox(sandbox_id).await;
        drop(_guard);
        let remaining = self.list_for_sandbox(sandbox_id).await;
        if !remaining.is_empty() {
            tracing::warn!(
                sandbox = sandbox_id,
                remaining = remaining.len(),
                "some published endpoints failed to close"
            );
        }
        closed
    }

    pub async fn reap_expired(&self, now_secs: u64) -> Vec<String> {
        self.close_matching(|ep| ep.expires_at.is_some_and(|exp| exp <= now_secs))
            .await
    }

    pub fn spawn_reaper(
        self: &Arc<Self>,
        interval: std::time::Duration,
    ) -> tokio::task::AbortHandle {
        let weak = Arc::downgrade(self);
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                ticker.tick().await;
                let Some(reg) = weak.upgrade() else {
                    break;
                };
                let _ = reg.reap_expired(now_unix_secs()).await;
            }
        })
        .abort_handle()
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

    #[async_trait::async_trait]
    impl PublishProvider for MockTunnelProvider {
        fn name(&self) -> &str {
            "tunnel"
        }

        async fn open(&self, spec: &PublishSpec) -> Result<PublishedEndpoint, String> {
            let id = next_endpoint_id("tunnel");
            let ep = PublishedEndpoint {
                id: id.clone(),
                sandbox_id: spec.sandbox_id.clone(),
                provider: "tunnel".into(),
                url: format!("https://{id}.example.invalid"),
                target_port: spec.target_port,
                expires_at: None,
            };
            self.endpoints.write().await.insert(id, ep.clone());
            Ok(ep)
        }

        async fn close(&self, endpoint_id: &str) -> Result<(), String> {
            self.endpoints.write().await.remove(endpoint_id);
            Ok(())
        }

        async fn status(&self, ep: &PublishedEndpoint) -> Result<Option<PublishedEndpoint>, String> {
            Ok(self.endpoints.read().await.get(&ep.id).cloned())
        }
    }

    #[tokio::test]
    async fn loopback_allocates_unprivileged_port_and_returns_valid_endpoint() {
        let reg = PublishRegistry::new(PortPolicy::default());
        assert_eq!(reg.providers().await, vec!["loopback", "public"]);

        let ep = reg
            .open(PublishSpec {
                provider: "loopback".into(),
                sandbox_id: "sb-1".into(),
                target_port: 8080,
                bind: None,
                host_port: None,
                ttl_secs: None,
            })
            .await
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
        assert_eq!(reg.status(&ep.id).await.unwrap(), Some(ep));
    }

    #[tokio::test]
    async fn public_provider_respects_port_policy_and_range() {
        let closed_reg = PublishRegistry::new(PortPolicy::default());
        let spec = PublishSpec {
            provider: "public".into(),
            sandbox_id: "sb-pub".into(),
            target_port: 3000,
            bind: Some(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
            host_port: Some(20005),
            ttl_secs: None,
        };
        assert!(closed_reg.open(spec.clone()).await.is_err());

        let ranged_reg = PublishRegistry::new(PortPolicy {
            allow_public_bind: true,
            public_port_range: Some((20000, 20010)),
        });
        let ep = ranged_reg
            .open(spec)
            .await
            .expect("in-range public port should succeed");
        assert_eq!(ep.url, "http://0.0.0.0:20005");

        let out_of_range = PublishSpec {
            provider: "public".into(),
            sandbox_id: "sb-pub".into(),
            target_port: 3000,
            bind: Some(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
            host_port: Some(20011),
            ttl_secs: None,
        };
        assert!(ranged_reg.open(out_of_range).await.is_err());
    }

    #[tokio::test]
    async fn custom_provider_lifecycle_open_status_list_and_close_for_sandbox() {
        let reg = PublishRegistry::new(PortPolicy::default());
        reg.register(Arc::new(MockTunnelProvider::new()))
            .await
            .unwrap();
        assert_eq!(reg.providers().await, vec!["loopback", "public", "tunnel"]);

        let ep1 = reg
            .open(PublishSpec {
                provider: "tunnel".into(),
                sandbox_id: "sb-a".into(),
                target_port: 8000,
                bind: None,
                host_port: None,
                ttl_secs: None,
            })
            .await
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
            .await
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
            .await
            .unwrap();

        assert_eq!(reg.status(&ep1.id).await.unwrap(), Some(ep1.clone()));
        assert_eq!(reg.list_for_sandbox("sb-a").await.len(), 2);

        let closed = reg.close_for_sandbox("sb-a").await;
        assert_eq!(closed.len(), 2);
        assert!(closed.contains(&ep1.id));
        assert!(closed.contains(&ep2.id));
        assert!(reg.list_for_sandbox("sb-a").await.is_empty());
        assert_eq!(reg.status(&ep1.id).await.unwrap(), None);
        assert_eq!(reg.status(&ep_other.id).await.unwrap(), Some(ep_other));
    }

    #[tokio::test]
    async fn reap_expired_closes_only_expired_endpoints() {
        let reg = PublishRegistry::new(PortPolicy::default());
        reg.register(Arc::new(MockTunnelProvider::new()))
            .await
            .unwrap();

        let short = reg
            .open(PublishSpec {
                provider: "tunnel".into(),
                sandbox_id: "sb-ttl".into(),
                target_port: 8080,
                bind: None,
                host_port: None,
                ttl_secs: Some(10),
            })
            .await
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
            .await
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
            .await
            .unwrap();

        let cutoff = short.expires_at.expect("short should have expires_at") + 1;
        let reaped = reg.reap_expired(cutoff).await;
        assert_eq!(reaped, vec![short.id.clone()]);
        assert_eq!(reg.status(&short.id).await.unwrap(), None);
        assert_eq!(reg.status(&long.id).await.unwrap(), Some(long));
        assert_eq!(reg.status(&permanent.id).await.unwrap(), Some(permanent));
    }

    struct FailingCloseProvider {
        name: String,
    }

    impl FailingCloseProvider {
        fn new(name: &str) -> Self {
            Self {
                name: name.to_string(),
            }
        }
    }

    #[async_trait::async_trait]
    impl PublishProvider for FailingCloseProvider {
        fn name(&self) -> &str {
            &self.name
        }

        async fn open(&self, spec: &PublishSpec) -> Result<PublishedEndpoint, String> {
            let id = next_endpoint_id(&self.name);
            Ok(PublishedEndpoint {
                id: id.clone(),
                sandbox_id: spec.sandbox_id.clone(),
                provider: self.name.clone(),
                url: format!("https://{id}.example.invalid"),
                target_port: spec.target_port,
                expires_at: None,
            })
        }

        async fn close(&self, _endpoint_id: &str) -> Result<(), String> {
            Err("close failed".into())
        }
    }

    #[tokio::test]
    async fn register_rejects_builtin_and_duplicate_names() {
        let reg = PublishRegistry::new(PortPolicy::default());
        assert!(reg
            .register(Arc::new(FailingCloseProvider::new("loopback")))
            .await
            .is_err());
        assert!(reg
            .register(Arc::new(FailingCloseProvider::new("public")))
            .await
            .is_err());
        reg.register(Arc::new(MockTunnelProvider::new()))
            .await
            .unwrap();
        assert!(reg
            .register(Arc::new(MockTunnelProvider::new()))
            .await
            .is_err());
    }

    #[tokio::test]
    async fn close_error_retains_endpoint_in_registry() {
        let reg = PublishRegistry::new(PortPolicy::default());
        reg.register(Arc::new(FailingCloseProvider::new("flaky")))
            .await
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
            .await
            .unwrap();
        assert!(reg.close(&ep.id).await.is_err());
        assert_eq!(reg.status(&ep.id).await.unwrap(), Some(ep.clone()));
        assert_eq!(reg.list_for_sandbox("sb-flaky").await, vec![ep]);
    }

    #[tokio::test]
    async fn duplicate_and_cross_provider_port_conflicts_rejected() {
        let reg = PublishRegistry::new(PortPolicy {
            allow_public_bind: true,
            public_port_range: Some((20000, 20010)),
        });
        let lb_spec = PublishSpec {
            provider: "loopback".into(),
            sandbox_id: "sb-1".into(),
            target_port: 8080,
            bind: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            host_port: Some(20005),
            ttl_secs: None,
        };
        let pub_spec = PublishSpec {
            provider: "public".into(),
            sandbox_id: "sb-2".into(),
            target_port: 3000,
            bind: Some(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
            host_port: Some(20005),
            ttl_secs: None,
        };

        // loopback 127.0.0.1:20005 blocks both duplicate loopback and public 0.0.0.0:20005
        let ep1 = reg.open(lb_spec.clone()).await.unwrap();
        assert!(reg.open(lb_spec.clone()).await.is_err());
        assert!(reg.open(pub_spec.clone()).await.is_err());
        reg.close(&ep1.id).await.unwrap();

        // public 0.0.0.0:20005 blocks both duplicate public and loopback 127.0.0.1:20005
        let ep2 = reg.open(pub_spec.clone()).await.unwrap();
        assert!(reg.open(pub_spec.clone()).await.is_err());
        assert!(reg.open(lb_spec.clone()).await.is_err());
        reg.close(&ep2.id).await.unwrap();

        // after close, loopback can open again
        reg.open(lb_spec).await.unwrap();
    }

    #[tokio::test]
    async fn ipv4_mapped_ipv6_conflict_rejected() {
        let reg = PublishRegistry::new(PortPolicy {
            allow_public_bind: true,
            public_port_range: Some((20000, 20010)),
        });
        let mapped_unspec: IpAddr = "::ffff:0.0.0.0".parse().unwrap();
        let pub_ep = reg
            .open(PublishSpec {
                provider: "public".into(),
                sandbox_id: "sb-v6".into(),
                target_port: 3000,
                bind: Some(mapped_unspec),
                host_port: Some(20005),
                ttl_secs: None,
            })
            .await
            .unwrap();
        let lb_res = reg
            .open(PublishSpec {
                provider: "loopback".into(),
                sandbox_id: "sb-v4".into(),
                target_port: 3000,
                bind: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
                host_port: Some(20005),
                ttl_secs: None,
            })
            .await;
        assert!(lb_res.is_err(), "expected IPv4-mapped IPv6 unspecified to conflict with 127.0.0.1");
        reg.close(&pub_ep.id).await.unwrap();
    }

    #[tokio::test]
    async fn max_ports_per_sandbox_enforced() {
        let reg = PublishRegistry::new(PortPolicy::default());
        reg.register(Arc::new(MockTunnelProvider::new()))
            .await
            .unwrap();
        for i in 0..ctcommon::MAX_PORTS {
            reg.open(PublishSpec {
                provider: "tunnel".into(),
                sandbox_id: "sb-max".into(),
                target_port: 8000 + i as u16,
                bind: None,
                host_port: None,
                ttl_secs: None,
            })
            .await
            .unwrap();
        }
        let err = reg
            .open(PublishSpec {
                provider: "tunnel".into(),
                sandbox_id: "sb-max".into(),
                target_port: 9000,
                bind: None,
                host_port: None,
                ttl_secs: None,
            })
            .await
            .unwrap_err();
        assert!(err.contains("too many published ports"), "{err}");
    }

    #[tokio::test]
    async fn close_for_sandbox_endpoint_rejects_foreign_sandbox() {
        let reg = PublishRegistry::new(PortPolicy::default());
        let ep = reg
            .open(PublishSpec {
                provider: "loopback".into(),
                sandbox_id: "sb-owner".into(),
                target_port: 8080,
                bind: None,
                host_port: None,
                ttl_secs: None,
            })
            .await
            .unwrap();
        let err = reg
            .close_for_sandbox_endpoint("sb-other", &ep.id)
            .await
            .unwrap_err();
        assert!(err.contains("does not belong to sandbox"), "{err}");
        assert_eq!(reg.status(&ep.id).await.unwrap(), Some(ep.clone()));
        reg.close_for_sandbox_endpoint("sb-owner", &ep.id)
            .await
            .unwrap();
        assert_eq!(reg.status(&ep.id).await.unwrap(), None);
    }

    #[tokio::test]
    async fn spawn_reaper_cleans_expired_endpoints_and_aborts_cleanly() {
        let reg = Arc::new(PublishRegistry::new(PortPolicy::default()));
        reg.register(Arc::new(MockTunnelProvider::new()))
            .await
            .unwrap();

        let expired = reg
            .open(PublishSpec {
                provider: "tunnel".into(),
                sandbox_id: "sb-reaper".into(),
                target_port: 8080,
                bind: None,
                host_port: None,
                ttl_secs: Some(0),
            })
            .await
            .unwrap();
        let active = reg
            .open(PublishSpec {
                provider: "tunnel".into(),
                sandbox_id: "sb-reaper".into(),
                target_port: 8081,
                bind: None,
                host_port: None,
                ttl_secs: Some(3600),
            })
            .await
            .unwrap();

        let handle = reg.spawn_reaper(std::time::Duration::from_millis(20));
        tokio::time::sleep(std::time::Duration::from_millis(80)).await;

        assert_eq!(reg.status(&expired.id).await.unwrap(), None);
        assert_eq!(reg.status(&active.id).await.unwrap(), Some(active));

        handle.abort();
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        assert!(handle.is_finished());
    }

    #[tokio::test]
    async fn open_rejected_while_sandbox_closing() {
        let reg = PublishRegistry::new(PortPolicy::default());
        let spec = PublishSpec {
            provider: "loopback".into(),
            sandbox_id: "sb-closing".into(),
            target_port: 8080,
            bind: None,
            host_port: None,
            ttl_secs: None,
        };

        let g1 = reg.begin_closing("sb-closing");
        let g2 = reg.begin_closing("sb-closing");
        let err = reg.open(spec.clone()).await.unwrap_err();
        assert!(err.contains("sandbox is closing"), "{err}");

        drop(g1);
        let err = reg.open(spec.clone()).await.unwrap_err();
        assert!(err.contains("sandbox is closing"), "{err}");

        drop(g2);
        let ep = reg.open(spec).await.expect("open should succeed after closing finishes");
        assert_eq!(ep.sandbox_id, "sb-closing");
    }

    #[tokio::test]
    async fn on_sandbox_stopped_closes_endpoints_and_releases_guard() {
        let reg = PublishRegistry::new(PortPolicy::default());
        reg.register(Arc::new(MockTunnelProvider::new()))
            .await
            .unwrap();

        let ep1 = reg
            .open(PublishSpec {
                provider: "tunnel".into(),
                sandbox_id: "sb-stop".into(),
                target_port: 8080,
                bind: None,
                host_port: None,
                ttl_secs: None,
            })
            .await
            .unwrap();
        let ep2 = reg
            .open(PublishSpec {
                provider: "tunnel".into(),
                sandbox_id: "sb-stop".into(),
                target_port: 8081,
                bind: None,
                host_port: None,
                ttl_secs: None,
            })
            .await
            .unwrap();
        let keep = reg
            .open(PublishSpec {
                provider: "tunnel".into(),
                sandbox_id: "sb-keep".into(),
                target_port: 8082,
                bind: None,
                host_port: None,
                ttl_secs: None,
            })
            .await
            .unwrap();

        let closed = reg.on_sandbox_stopped("sb-stop").await;
        assert_eq!(closed.len(), 2);
        assert!(closed.contains(&ep1.id));
        assert!(closed.contains(&ep2.id));
        assert!(reg.list_for_sandbox("sb-stop").await.is_empty());
        assert_eq!(reg.status(&keep.id).await.unwrap(), Some(keep));

        // Guard released: opening a new endpoint for the same sandbox_id succeeds.
        let reopened = reg
            .open(PublishSpec {
                provider: "tunnel".into(),
                sandbox_id: "sb-stop".into(),
                target_port: 8083,
                bind: None,
                host_port: None,
                ttl_secs: None,
            })
            .await
            .expect("open should succeed after on_sandbox_stopped");
        assert_eq!(reopened.sandbox_id, "sb-stop");
    }
}
