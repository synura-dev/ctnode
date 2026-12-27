//! Proxy/firewall wiring: live sandbox table (source IP -> key -> per-sandbox allowlist), the nft
//! ruleset (proxy port open on the INPUT chain), the `Egress` gate used by `LocalPodman`, applier command.
//! Every state change + render + apply happens under ONE lock (`Egress.st`), so concurrent creates
//! cannot overwrite each other's ruleset.
use crate::egress::{
    allowlist::Allowlist,
    nft,
    proxy::{PolicyLookup, SourcePolicy},
};
#[cfg(feature = "runtime-podman")]
use crate::local::LocalPodman;
use crate::net::names;
use crate::recipe::NodeRecipe;
use anyhow::{bail, Context, Result};
#[cfg(feature = "runtime-podman")]
use ctcommon::Runtime;
use ctcommon::EgressPolicy;
use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, RwLock};
use std::time::Duration;
use tokio::io::AsyncWriteExt;

#[derive(Clone, Default)]
struct Inner {
    by_ip: HashMap<IpAddr, String>,
    by_key: HashMap<String, (EgressPolicy, Arc<Allowlist>)>,
}

/// Live view of the node's sandboxes for the proxy (`PolicyLookup`).
#[derive(Default)]
pub struct SandboxTable {
    inner: RwLock<Inner>,
}

impl SandboxTable {
    pub fn set(&self, key: &str, p: EgressPolicy, allow: &[String]) {
        self.inner
            .write()
            .unwrap()
            .by_key
            .insert(key.into(), (p, Arc::new(Allowlist::new(allow))));
    }
    pub fn bind(&self, key: &str, ip: IpAddr) {
        let mut g = self.inner.write().unwrap();
        g.by_ip.retain(|_, k| k != key);
        g.by_ip.insert(ip, key.into());
    }
    pub fn forget(&self, key: &str) {
        let mut g = self.inner.write().unwrap();
        g.by_key.remove(key);
        g.by_ip.retain(|_, k| k != key);
    }
    pub fn has_direct(&self) -> bool {
        self.inner
            .read()
            .unwrap()
            .by_key
            .values()
            .any(|(p, _)| *p == EgressPolicy::Direct)
    }
}

impl PolicyLookup for SandboxTable {
    fn policy_for(&self, peer: IpAddr) -> Option<EgressPolicy> {
        let g = self.inner.read().unwrap();
        let k = g.by_ip.get(&peer)?;
        // unknown policy = the stricter proxy allowlist
        Some(
            g.by_key
                .get(k)
                .map(|v| v.0)
                .unwrap_or(EgressPolicy::ProxyAllowlist),
        )
    }
    fn source_policy(&self, src: IpAddr) -> Option<SourcePolicy> {
        let g = self.inner.read().unwrap();
        let key = g.by_ip.get(&src)?.clone();
        // per-sandbox list only; Direct or unknown = empty (deny all through the proxy)
        let allow = match g.by_key.get(&key) {
            Some((EgressPolicy::ProxyAllowlist, a)) => a.clone(),
            Some((EgressPolicy::Direct | EgressPolicy::None, _)) | None => Arc::new(Allowlist::default()),
        };
        Some(SourcePolicy { key, allow })
    }
}

fn mask(ip: IpAddr, len: u8) -> IpAddr {
    match ip {
        IpAddr::V4(a) => {
            let m = if len == 0 {
                0
            } else {
                u32::MAX << (32 - len.min(32) as u32)
            };
            IpAddr::V4(Ipv4Addr::from(u32::from(a) & m))
        }
        IpAddr::V6(a) => {
            let m = if len == 0 {
                0
            } else {
                u128::MAX << (128 - len.min(128) as u32)
            };
            IpAddr::V6(Ipv6Addr::from(u128::from(a) & m))
        }
    }
}

/// "10.89.7.0/24" -> (10.89.7.0, 24)
pub fn parse_subnet(s: &str) -> Option<(IpAddr, u8)> {
    let (ip, len) = s.split_once('/')?;
    let (ip, len): (IpAddr, u8) = (ip.parse().ok()?, len.parse().ok()?);
    let max = if ip.is_ipv4() { 32 } else { 128 };
    (len <= max).then(|| (mask(ip, len), len))
}

/// nft text for the node netns. Sandboxes may reach ONLY the proxy port on the node: the renderer's
/// input chain drops everything from sandbox subnets, so an accept for `tcp dport <proxy>` is put before each drop.
pub fn ruleset(
    recipe: &NodeRecipe,
    host_public: &[IpAddr],
    subnets: &[(IpAddr, u8, Option<String>)],
    pkgcache_port: Option<u16>,
) -> String {
    let r = nft::render(&recipe.blocked_ports, host_public, subnets);
    let (head, tail) = r
        .split_once("  chain input {")
        .expect("render has an input chain");
    let mut o = format!("table inet ctnode {{}}\ndelete table inet ctnode\n{head}  chain input {{");
    for line in tail.split_inclusive('\n') {
        let t = line.trim_end();
        let ts = t.trim_start();
        if (ts.starts_with("ip saddr ")
            || ts.starts_with("ip6 saddr ")
            || ts.starts_with("iifname "))
            && t.ends_with(" drop")
        {
            o += &format!(
                "{} tcp dport {} accept\n",
                &t[..t.len() - 5],
                recipe.proxy_port
            );
            if let Some(port) = pkgcache_port {
                o += &format!("{} tcp dport {port} accept\n", &t[..t.len() - 5]);
            }
        }
        o += line;
    }
    o
}

#[async_trait::async_trait]
pub trait Applier: Send + Sync {
    async fn apply(&self, text: &str) -> Result<()>;
}

/// Runs `cmd` (argv) with the ruleset on stdin.
pub struct CmdApplier(pub Vec<String>);
#[async_trait::async_trait]
impl Applier for CmdApplier {
    async fn apply(&self, text: &str) -> Result<()> {
        let (prog, args) = self.0.split_first().context("empty egress_apply_cmd")?;
        let mut c = tokio::process::Command::new(prog)
            .args(args)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true)
            .spawn()?;
        c.stdin
            .take()
            .context("stdin")?
            .write_all(text.as_bytes())
            .await?;
        let o = tokio::time::timeout(Duration::from_secs(20), c.wait_with_output())
            .await
            .context("egress apply timeout")??;
        if !o.status.success() {
            bail!(
                "egress apply failed: {}",
                String::from_utf8_lossy(&o.stderr).trim()
            );
        }
        Ok(())
    }
}

/// Probes whether `bin` (`nft`) can manage netfilter tables (e.g. `CAP_NET_ADMIN` is present).
pub fn probe_nft_apply_cmd_with(bin: &str, timeout: Duration) -> Option<Vec<String>> {
    use std::process::{Command, Stdio};
    use std::time::Instant;

    let mut child = match Command::new(bin)
        .args(["list", "tables"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    {
        Ok(c) => c,
        Err(e) => {
            tracing::info!(bin, err = %e, "nft auto-probe skipped: binary unavailable");
            return None;
        }
    };

    let deadline = Instant::now().checked_add(timeout);
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break s,
            Ok(None) if deadline.is_some_and(|d| Instant::now() < d) => {
                std::thread::sleep(Duration::from_millis(25))
            }
            Ok(None) => {
                let _ = child.kill();
                let _ = child.wait();
                tracing::warn!(
                    bin,
                    timeout_ms = timeout.as_millis() as u64,
                    "nft auto-probe timed out"
                );
                return None;
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                tracing::warn!(bin, err = %e, "nft auto-probe wait failed");
                return None;
            }
        }
    };

    if status.success() {
        tracing::info!(bin, "nft auto-probe succeeded; enabling table inet ctnode");
        return Some(vec![bin.into(), "-f".into(), "-".into()]);
    }

    tracing::info!(bin, status = %status, "nft auto-probe unavailable");
    None
}

/// Resolves the egress applier command: explicit config wins without probing; otherwise auto-probes
/// `bin` unless `disable_autoprobe` is set.
pub fn resolve_egress_apply_cmd_with(
    explicit: Option<Vec<String>>,
    disable_autoprobe: bool,
    bin: &str,
    timeout: Duration,
) -> Option<Vec<String>> {
    if let Some(cmd) = explicit {
        return Some(cmd);
    }
    if disable_autoprobe {
        tracing::info!("nft auto-probe disabled");
        return None;
    }
    probe_nft_apply_cmd_with(bin, timeout)
}

/// Resolves the egress applier command using the default `nft` binary.
pub fn resolve_egress_apply_cmd(
    explicit: Option<Vec<String>>,
    disable_autoprobe: bool,
) -> Option<Vec<String>> {
    resolve_egress_apply_cmd_with(explicit, disable_autoprobe, "nft", Duration::from_secs(3))
}

/// Outbound-route local addresses (v4/v6) of this node: the proxy refuses to connect to them.
/// shortcut: behind NAT the real public IP is unknown; the node-visible address is used.
pub fn detect_host_public() -> Vec<IpAddr> {
    let mut v = vec![];
    for (bind, peer) in [
        ("0.0.0.0:0", "8.8.8.8:80"),
        ("[::]:0", "[2001:4860:4860::8888]:80"),
    ] {
        if let Ok(s) = std::net::UdpSocket::bind(bind) {
            if s.connect(peer).is_ok() {
                if let Ok(a) = s.local_addr() {
                    v.push(a.ip());
                }
            }
        }
    }
    v
}

#[derive(Default)]
struct St {
    /// Proxy port not held by this process: render the ruleset without its accept.
    proxy_closed: bool,
    pkgcache_port: Option<u16>,
    subnets: BTreeMap<String, (IpAddr, u8, Option<String>)>,
    /// networks added in this process (gateway IP for `Gate::verify`)
    nets: HashMap<String, NetRef>,
    last: String,
    /// `rebuild_from` succeeded: `subnets` mirrors the running containers, so a ruleset rendered from it is safe to apply
    rebuilt: bool,
    applier: Option<Arc<dyn Applier>>,
}

/// What `rebuild` found on a managed container (limits survive a lost limits.json).
#[derive(Debug, Clone, PartialEq)]
pub struct Found {
    pub key: String,
    pub disk_bytes: Option<u64>,
    pub free: bool,
}

/// Proves the rules just applied act on the netns that really holds the sandbox gateway (ctmgr-0026).
pub trait NetCheck: Send + Sync {
    fn check(&self, net: &NetRef) -> Result<()>;
}

/// The gateway IP is a local address of THIS netns only if the bridge lives here, i.e. where `nft` ran.
struct BindGateway;
impl NetCheck for BindGateway {
    fn check(&self, net: &NetRef) -> Result<()> {
        let gw = net.gateway.context("network reports no gateway")?;
        std::net::UdpSocket::bind((gw, 0))
            .map(drop)
            .with_context(|| format!("gateway {gw} is not a local address of this netns"))
    }
}

pub struct Egress {
    st: tokio::sync::Mutex<St>,
    pub table: Arc<SandboxTable>,
    recipe: NodeRecipe,
    host_public: Arc<RwLock<Vec<IpAddr>>>,
    check: Arc<dyn NetCheck>,
}

impl Egress {
    pub fn new(
        recipe: NodeRecipe,
        host_public: Arc<RwLock<Vec<IpAddr>>>,
        applier: Option<Arc<dyn Applier>>,
    ) -> Self {
        let st = St {
            applier,
            ..Default::default()
        };
        Self {
            st: tokio::sync::Mutex::new(st),
            table: Default::default(),
            recipe,
            host_public,
            check: Arc::new(BindGateway),
        }
    }

    /// Replaces the post-apply netns self-check (tests).
    pub fn with_check(mut self, c: Arc<dyn NetCheck>) -> Self {
        self.check = c;
        self
    }

    /// Installs or replaces the applier (used when auto-probing `nft` lazily during `net()`).
    pub async fn set_applier(&self, applier: Option<Arc<dyn Applier>>) {
        self.st.lock().await.applier = applier;
    }

    /// True when an egress applier is currently installed.
    pub async fn has_applier(&self) -> bool {
        self.st.lock().await.applier.is_some()
    }

    /// render + apply under the caller's lock. `force` re-applies even if the text is unchanged.
    /// Fail-closed for `Direct` sandboxes when no applier is configured; empty / `ProxyAllowlist`-only
    /// nodes without `nft` remain allowed.
    async fn push(&self, st: &mut St, force: bool) -> Result<()> {
        if let Some(text) = self
            .push_subnets(st, &st.subnets, self.table.has_direct(), force)
            .await?
        {
            st.last = text;
        }
        Ok(())
    }

    async fn push_subnets(
        &self,
        st: &St,
        subnets_map: &BTreeMap<String, (IpAddr, u8, Option<String>)>,
        has_direct: bool,
        force: bool,
    ) -> Result<Option<String>> {
        let Some(a) = st.applier.clone() else {
            // self-host: sandbox networks sit on a gateway where every 0.0.0.0 listener is reachable (ctmgr-0026);
            // without the INPUT guard no sandbox network may exist (fail closed)
            if self.recipe.gateway_guard && !subnets_map.is_empty() {
                bail!("gateway-guard: nft INPUT guard unavailable (no applier)");
            }
            if has_direct {
                bail!("egress applier not configured (nft unavailable)");
            }
            return Ok(None);
        };
        let subnets: Vec<_> = subnets_map.values().cloned().collect();
        // the iifname drop needs the bridge name: without it the guard would miss IPv6 link-local (fail closed)
        if self.recipe.gateway_guard
            && subnets
                .iter()
                .any(|s| !s.2.as_deref().is_some_and(nft::valid_ifname))
        {
            bail!("gateway-guard: sandbox network bridge unknown (missing ct.bridge label and network inspect found no network_interface; recreate the sandbox)");
        }
        let mut text = ruleset(
            &self.recipe,
            &self.host_public.read().unwrap().clone(),
            &subnets,
            st.pkgcache_port,
        );
        if st.proxy_closed {
            let accept = format!(" tcp dport {} accept", self.recipe.proxy_port);
            text = text.split_inclusive('\n').filter(|l| !l.trim_end().ends_with(&accept)).collect();
        }
        if force || st.last != text {
            a.apply(&text).await?;
            return Ok(Some(text));
        }
        Ok(None)
    }

    /// Accept rules for the proxy port, only while this process listens on it.
    #[cfg(any(test, feature = "runtime-podman"))]
    pub async fn set_proxy_open(&self, open: bool) {
        self.st.lock().await.proxy_closed = !open;
    }

    /// The package cache listener we own. Unset = no accept rule: whoever else holds that port gets nothing.
    #[cfg(any(test, feature = "runtime-podman"))]
    pub async fn set_pkgcache_port(&self, port: Option<u16>) {
        self.st.lock().await.pkgcache_port = port;
    }

    #[cfg(test)]
    pub(crate) async fn pkgcache_port(&self) -> Option<u16> {
        self.st.lock().await.pkgcache_port
    }

    /// Re-applies the current ruleset (periodic; recovers flushed rules).
    pub async fn resync(&self) -> Result<()> {
        let mut st = self.st.lock().await;
        self.push(&mut st, true).await
    }

    #[cfg(feature = "runtime-podman")]
    /// Startup: re-learn subnets, policies, allowlists, IPs from managed containers (labels `ct.*`), then apply ONCE.
    /// Any list/inspect failure is an error and nothing is applied (existing kernel rules stay).
    pub async fn rebuild(&self, lp: &LocalPodman) -> Result<Vec<Found>> {
        let mut items = vec![];
        for s in lp.list().await.map_err(|e| anyhow::anyhow!("list: {e}"))? {
            let mut v = lp
                .podman()
                .inspect(&s.id)
                .await
                .with_context(|| format!("inspect {}", s.key))?;
            let missing_bridge = v
                .pointer("/Config/Labels/ct.bridge")
                .and_then(|x| x.as_str())
                .is_none_or(str::is_empty);
            let missing_gateway = v
                .pointer("/Config/Labels/ct.gateway")
                .and_then(|x| x.as_str())
                .is_none_or(str::is_empty);
            if self.recipe.gateway_guard && (missing_bridge || missing_gateway) {
                let net_name = names(&s.key).0;
                match lp.podman().network_inspect(&net_name).await {
                    Ok(nv) => {
                        if missing_bridge {
                            if let Some(iface) = nv
                                .get("network_interface")
                                .and_then(|x| x.as_str())
                                .filter(|x| !x.is_empty())
                            {
                                v["Config"]["Labels"]["ct.bridge"] = serde_json::json!(iface);
                            } else {
                                tracing::warn!(
                                    "egress rebuild {}: missing ct.bridge and network {net_name} has no network_interface",
                                    s.key
                                );
                            }
                        }
                        if missing_gateway {
                            if let Some(gw) = nv
                                .pointer("/subnets/0/gateway")
                                .and_then(|x| x.as_str())
                                .filter(|x| !x.is_empty())
                            {
                                v["Config"]["Labels"]["ct.gateway"] = serde_json::json!(gw);
                            } else {
                                tracing::warn!(
                                    "egress rebuild {}: missing ct.gateway and network {net_name} has no gateway",
                                    s.key
                                );
                            }
                        }
                    }
                    Err(e) => {
                        tracing::warn!(
                            "egress rebuild {}: missing ct.bridge/ct.gateway and network inspect {net_name} failed: {e:#}",
                            s.key
                        );
                    }
                }
            }
            items.push((s.key, v));
        }
        self.rebuild_from(items).await
    }

    /// `items`: (key, podman inspect JSON).
    pub async fn rebuild_from(
        &self,
        items: Vec<(String, serde_json::Value)>,
    ) -> Result<Vec<Found>> {
        let mut st = self.st.lock().await;
        let mut next_subnets = st.subnets.clone();
        let mut next_nets = st.nets.clone();
        let mut table_updates: BTreeMap<String, (EgressPolicy, Arc<Allowlist>, Option<IpAddr>)> =
            BTreeMap::new();
        let mut found = vec![];
        for (key, v) in items {
            let l = |k: &str| {
                v.pointer(&format!("/Config/Labels/{k}"))
                    .and_then(|x| x.as_str())
                    .map(str::to_string)
            };
            let policy = match l("ct.egress").as_deref().and_then(EgressPolicy::parse) {
                // unknown or missing label = the stricter-than-direct proxy allowlist
                p => p.unwrap_or(EgressPolicy::ProxyAllowlist),
            };
            let allow: Vec<String> = l("ct.allow")
                .map(|a| {
                    a.split(',')
                        .filter(|x| !x.is_empty())
                        .map(str::to_string)
                        .collect()
                })
                .unwrap_or_default();
            if let Some(sn) = l("ct.subnet").and_then(|s| parse_subnet(&s)) {
                let bridge = l("ct.bridge");
                let gateway = l("ct.gateway").and_then(|g| g.parse().ok());
                next_subnets.insert(key.clone(), (sn.0, sn.1, bridge.clone()));
                next_nets.insert(
                    key.clone(),
                    NetRef {
                        subnet: sn,
                        bridge,
                        gateway,
                    },
                );
            }
            let net = v
                .pointer(&format!(
                    "/NetworkSettings/Networks/{}/IPAddress",
                    names(&key).0
                ))
                .and_then(|x| x.as_str());
            let ip: Option<IpAddr> = net.and_then(|x| x.parse().ok());
            let prev_ip = table_updates.get(&key).and_then(|t| t.2);
            table_updates.insert(
                key.clone(),
                (policy, Arc::new(Allowlist::new(&allow)), ip.or(prev_ip)),
            );
            found.push(Found {
                key,
                disk_bytes: l("ct.disk").and_then(|d| d.parse().ok()),
                free: policy == EgressPolicy::ProxyAllowlist,
            });
        }
        let (next_has_direct, prev_table) = {
            let cur = self.table.inner.read().unwrap();
            let has_direct = cur
                .by_key
                .iter()
                .any(|(k, (p, _))| !table_updates.contains_key(k) && *p == EgressPolicy::Direct)
                || table_updates
                    .values()
                    .any(|(p, _, _)| *p == EgressPolicy::Direct);
            let prev: HashMap<String, _> = table_updates
                .iter()
                .map(|(k, (_, _, ip))| {
                    let prev_key = cur.by_key.get(k).cloned();
                    let prev_ip = cur
                        .by_ip
                        .iter()
                        .find_map(|(&addr, owner)| (owner == k).then_some(addr));
                    let prev_ip_owner = ip.and_then(|addr| cur.by_ip.get(&addr).cloned());
                    (k.clone(), (prev_key, prev_ip, prev_ip_owner))
                })
                .collect();
            (has_direct, prev)
        };
        let applied = self
            .push_subnets(&st, &next_subnets, next_has_direct, true)
            .await?;
        // Only commit state after apply/push succeeds so failed rebuilds never leave half-applied tables.
        st.subnets = next_subnets;
        st.nets = next_nets;
        if let Some(text) = applied {
            st.last = text;
        }
        {
            let mut cur = self.table.inner.write().unwrap();
            for (key, (policy, allow, ip)) in table_updates {
                let (prev_key, prev_ip, prev_ip_owner) =
                    prev_table.get(&key).cloned().unwrap_or((None, None, None));
                let key_unchanged = match (prev_key, cur.by_key.get(&key)) {
                    (None, None) => true,
                    (Some((pp, pa)), Some((cp, ca))) => pp == *cp && Arc::ptr_eq(&pa, ca),
                    _ => false,
                };
                if key_unchanged {
                    cur.by_key.insert(key.clone(), (policy, allow));
                }
                if let Some(ip) = ip {
                    let cur_ip = cur
                        .by_ip
                        .iter()
                        .find_map(|(&addr, owner)| (owner == &key).then_some(addr));
                    if cur_ip == prev_ip && cur.by_ip.get(&ip) == prev_ip_owner.as_ref() {
                        cur.by_ip.retain(|_, owner| owner != &key);
                        cur.by_ip.insert(ip, key);
                    }
                }
            }
        }
        st.rebuilt = true;
        Ok(found)
    }
}

/// A managed sandbox network as the gate needs it: subnet, bridge interface (for the `iifname` INPUT drop) and gateway IP.
#[derive(Debug, Clone)]
pub struct NetRef {
    pub subnet: (IpAddr, u8),
    pub bridge: Option<String>,
    pub gateway: Option<IpAddr>,
}

/// Node-side egress filter hook. The sandbox network's subnet is registered (and the host rules applied)
/// BEFORE the container is started; any error means: do not start.
#[async_trait::async_trait]
pub trait Gate: Send + Sync {
    async fn add(
        &self,
        key: &str,
        net: NetRef,
        egress: EgressPolicy,
        allow: &[String],
    ) -> Result<(), String>;
    /// After the container started (the bridge exists only now): the rules must act on the netns holding the gateway.
    async fn verify(&self, _key: &str) -> Result<(), String> {
        Ok(())
    }
    /// Re-applies the rules; must succeed before a (re)start.
    async fn ready(&self, key: &str) -> Result<(), String>;
    /// Container address after start (proxy source lookup).
    async fn bind(&self, key: &str, ip: IpAddr);
    async fn remove(&self, key: &str) -> Result<(), String>;
}

#[async_trait::async_trait]
impl Gate for Egress {
    async fn add(
        &self,
        key: &str,
        net: NetRef,
        egress: EgressPolicy,
        allow: &[String],
    ) -> Result<(), String> {
        let mut st = self.st.lock().await;
        st.subnets
            .insert(key.into(), (net.subnet.0, net.subnet.1, net.bridge.clone()));
        self.table.set(key, egress, allow);
        st.nets.insert(key.into(), net);
        if let Err(e) = self.push(&mut st, false).await {
            st.nets.remove(key);
            st.subnets.remove(key);
            self.table.forget(key);
            let m = format!("{e:#}");
            return Err(
                if self.recipe.gateway_guard && !m.starts_with("gateway-guard") {
                    format!("gateway-guard: {m}")
                } else {
                    m
                },
            );
        }
        Ok(())
    }
    /// The bridge (and its gateway address) only exists once the first container is up; from then on it must be a
    /// local address of THIS netns, i.e. the netns the applied INPUT rules act on. Else the guard guards nothing.
    async fn verify(&self, key: &str) -> Result<(), String> {
        if !self.recipe.gateway_guard {
            return Ok(());
        }
        let st = self.st.lock().await;
        let Some(net) = st.nets.get(key) else {
            return Err("gateway-guard: no network state for the sandbox".into());
        };
        self.check
            .check(net)
            .map_err(|e| format!("gateway-guard: {e:#}"))
    }
    async fn ready(&self, key: &str) -> Result<(), String> {
        let mut st = self.st.lock().await;
        if !st.subnets.contains_key(key) {
            return Err(format!("no egress state for {key} (no ct.subnet label: container predates egress labels, recreate it)"));
        }
        // Only push rules here: the bridge/gateway may not exist while the container is stopped.
        // Callers (LocalPodman::start) run podman init -> verify() -> podman start when gateway_guard is on.
        self.push(&mut st, true).await.map_err(|e| format!("{e:#}"))
    }
    async fn bind(&self, key: &str, ip: IpAddr) {
        self.table.bind(key, ip);
    }
    async fn remove(&self, key: &str) -> Result<(), String> {
        let mut st = self.st.lock().await;
        st.subnets.remove(key);
        st.nets.remove(key);
        self.table.forget(key); // immediately, even if the apply below fails
        if !st.rebuilt {
            // state not learned from the containers: the ruleset would miss every other sandbox (fail open)
            return Err("egress not rebuilt: refusing to apply a ruleset from empty state".into());
        }
        self.push(&mut st, false)
            .await
            .map_err(|e| format!("{e:#}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    #[test]
    fn sandboxes_reach_only_the_proxy_port() {
        let mut r = NodeRecipe {
            proxy_port: 3128,
            ..Default::default()
        };
        r.pkg_cache.enabled = true;
        let s = ruleset(&r, &[], &[("10.89.7.0".parse().unwrap(), 24, None)], Some(3129));
        let acc = s
            .find("ip saddr 10.89.7.0/24 tcp dport 3128 accept")
            .expect("accept");
        let drop = s.rfind("ip saddr 10.89.7.0/24 drop").expect("drop");
        assert!(acc < drop && s.find("chain input").unwrap() < acc);
        assert!(s.starts_with("table inet ctnode {}\ndelete table inet ctnode\n"));
        // cache enabled: 3129 accepted too, still before the drop
        let acc2 = s
            .find("ip saddr 10.89.7.0/24 tcp dport 3129 accept")
            .expect("cache accept");
        assert!(acc2 < drop);
        // cache not listening (even if enabled): only the proxy port
        let s = ruleset(&r, &[], &[("10.89.7.0".parse().unwrap(), 24, None)], None);
        assert!(s.contains("tcp dport 3128 accept") && !s.contains("3129"));
    }

    #[test]
    fn table_per_sandbox_allowlist() {
        let t = SandboxTable::default();
        t.set("k1", EgressPolicy::ProxyAllowlist, &["pypi.org".into()]);
        t.set("k2", EgressPolicy::Direct, &["pypi.org".into()]);
        t.set("k3", EgressPolicy::ProxyAllowlist, &["npmjs.org".into()]);
        t.bind("k1", "10.89.7.2".parse().unwrap());
        t.bind("k2", "10.89.8.2".parse().unwrap());
        t.bind("k3", "10.89.9.2".parse().unwrap());
        let p = t.source_policy("10.89.7.2".parse().unwrap()).unwrap();
        assert_eq!(p.key, "k1");
        assert!(p.allow.allows("pypi.org") && !p.allow.allows("npmjs.org"));
        assert!(t
            .source_policy("10.89.9.2".parse().unwrap())
            .unwrap()
            .allow
            .allows("npmjs.org"));
        assert!(!t
            .source_policy("10.89.8.2".parse().unwrap())
            .unwrap()
            .allow
            .allows("pypi.org"));
        assert!(t.source_policy("10.89.99.9".parse().unwrap()).is_none());
        t.forget("k1");
        assert!(t.policy_for("10.89.7.2".parse().unwrap()).is_none());
    }

    #[test]
    fn parse_subnet_masks() {
        assert_eq!(
            parse_subnet("10.89.7.5/24"),
            Some(("10.89.7.0".parse().unwrap(), 24))
        );
        assert!(parse_subnet("10.0.0.0/33").is_none() && parse_subnet("x/1").is_none());
    }

    fn nr(sub: &str) -> NetRef {
        let ip: Ipv4Addr = sub.parse().unwrap();
        NetRef {
            subnet: (IpAddr::V4(ip), 24),
            bridge: Some("br0".into()),
            gateway: Some(IpAddr::V4(Ipv4Addr::from(u32::from(ip) + 1))),
        }
    }

    /// Fake self-check: passes or fails.
    struct Chk(bool);
    impl NetCheck for Chk {
        fn check(&self, _: &NetRef) -> Result<()> {
            if self.0 {
                Ok(())
            } else {
                bail!("not local")
            }
        }
    }

    struct Rec {
        calls: Mutex<Vec<String>>,
        delay: bool,
        fail: bool,
    }
    #[async_trait::async_trait]
    impl Applier for Rec {
        async fn apply(&self, text: &str) -> Result<()> {
            if self.delay {
                // a snapshot without k2 (taken before the second add) lands late: only an unserialized apply can end on it
                let ms = if text.contains("10.89.2.0") { 10 } else { 150 };
                tokio::time::sleep(Duration::from_millis(ms)).await;
            }
            if self.fail {
                bail!("boom");
            }
            self.calls.lock().unwrap().push(text.to_string());
            Ok(())
        }
    }

    #[tokio::test]
    async fn concurrent_adds_final_ruleset_has_both() {
        let rec = Arc::new(Rec {
            calls: Default::default(),
            delay: true,
            fail: false,
        });
        let eg = Arc::new(Egress::new(
            NodeRecipe::default(),
            Default::default(),
            Some(rec.clone()),
        ));
        let (a, b) = (eg.clone(), eg.clone());
        let (r1, r2) = tokio::join!(
            async move {
                a.add("k1", nr("10.89.1.0"), EgressPolicy::Direct, &[])
                    .await
            },
            async move {
                b.add("k2", nr("10.89.2.0"), EgressPolicy::Direct, &[])
                    .await
            },
        );
        r1.unwrap();
        r2.unwrap();
        let last = rec.calls.lock().unwrap().last().cloned().unwrap();
        assert!(
            last.contains("10.89.1.0/24") && last.contains("10.89.2.0/24"),
            "{last}"
        );
    }

    #[tokio::test]
    async fn rebuild_from_leaves_subnets_and_table_unchanged_on_push_failure() {
        let rec = Arc::new(Rec {
            calls: Default::default(),
            delay: false,
            fail: true,
        });
        let eg = Egress::new(NodeRecipe::default(), Default::default(), Some(rec));
        assert!(eg
            .rebuild_from(vec![("k1".into(), labelled("10.89.1.0/24"))])
            .await
            .is_err());
        let st = eg.st.lock().await;
        assert!(st.subnets.is_empty());
        assert!(st.nets.is_empty());
        assert!(!st.rebuilt);
        drop(st);
        assert!(!eg.table.has_direct());
        assert!(eg.table.policy_for("10.89.1.2".parse().unwrap()).is_none());
    }

    #[tokio::test]
    async fn failed_apply_rolls_back_and_remove_forgets_ip() {
        let rec = Arc::new(Rec {
            calls: Default::default(),
            delay: false,
            fail: true,
        });
        let eg = Egress::new(NodeRecipe::default(), Default::default(), Some(rec));
        assert!(eg
            .add("k1", nr("10.89.1.0"), EgressPolicy::Direct, &[])
            .await
            .is_err());
        assert!(
            eg.ready("k1").await.is_err(),
            "no state kept after failed add"
        );
        eg.table.set("k2", EgressPolicy::Direct, &[]);
        eg.table.bind("k2", "10.89.2.2".parse().unwrap());
        assert!(eg.remove("k2").await.is_err());
        assert!(
            eg.table.policy_for("10.89.2.2".parse().unwrap()).is_none(),
            "by_ip cleared although apply failed"
        );
    }

    #[tokio::test]
    async fn cache_port_is_accepted_only_after_the_cache_bound() {
        let rec = Arc::new(Rec {
            calls: Default::default(),
            delay: false,
            fail: false,
        });
        let eg = Egress::new(NodeRecipe::default(), Default::default(), Some(rec.clone()));
        eg.add("k1", nr("10.89.1.0"), EgressPolicy::Direct, &[])
            .await
            .unwrap();
        let last = || rec.calls.lock().unwrap().last().cloned().unwrap();
        assert!(!last().contains("tcp dport 3129"), "{}", last());
        eg.set_pkgcache_port(Some(3129)).await;
        eg.resync().await.unwrap();
        assert!(last().contains("iifname \"br0\" tcp dport 3129 accept"), "{}", last());
    }

    #[tokio::test]
    async fn remove_before_rebuild_never_applies_a_ruleset() {
        let rec = Arc::new(Rec {
            calls: Default::default(),
            delay: false,
            fail: false,
        });
        let eg = Egress::new(NodeRecipe::default(), Default::default(), Some(rec.clone()));
        assert!(eg.remove("k1").await.unwrap_err().contains("not rebuilt"));
        assert!(
            rec.calls.lock().unwrap().is_empty(),
            "nothing applied from empty state"
        );
        eg.rebuild_from(vec![("k1".into(), labelled("10.89.1.0/24"))])
            .await
            .unwrap();
        eg.remove("k1").await.unwrap(); // after a rebuild the normal path applies
        assert_eq!(rec.calls.lock().unwrap().len(), 2);
    }

    fn labelled(sub: &str) -> serde_json::Value {
        serde_json::json!({"Config":{"Labels":{"ct.egress":"direct","ct.disk":"1024","ct.allow":"a.org,b.org","ct.subnet":sub}},
            "NetworkSettings":{"Networks":{ names("k1").0: {"IPAddress":"10.89.1.2"}}}})
    }

    #[cfg(feature = "runtime-podman")]
    #[tokio::test]
    async fn startup_never_applies_empty_over_running() {
        let rec = Arc::new(Rec {
            calls: Default::default(),
            delay: false,
            fail: false,
        });
        let eg = Egress::new(NodeRecipe::default(), Default::default(), Some(rec.clone()));
        let found = eg
            .rebuild_from(vec![("k1".into(), labelled("10.89.1.0/24"))])
            .await
            .unwrap();
        let calls = rec.calls.lock().unwrap().clone();
        assert_eq!(calls.len(), 1, "exactly one apply");
        assert!(
            calls[0].contains("10.89.1.0/24"),
            "first apply already has the running sandbox: {}",
            calls[0]
        );
        assert_eq!(
            (found[0].key.as_str(), found[0].disk_bytes, found[0].free),
            ("k1", Some(1024), false)
        );
        // rebuild failure (runtime unreachable): no apply at all
        let rec2 = Arc::new(Rec {
            calls: Default::default(),
            delay: false,
            fail: false,
        });
        let eg2 = Egress::new(
            NodeRecipe::default(),
            Default::default(),
            Some(rec2.clone()),
        );
        let lp = LocalPodman::new("/nonexistent/podman.sock".into(), NodeRecipe::default());
        assert!(eg2.rebuild(&lp).await.is_err());
        assert!(
            rec2.calls.lock().unwrap().is_empty(),
            "no apply when rebuild fails"
        );
    }

    #[tokio::test]
    async fn gateway_guard_refuses_networked_sandbox_without_input_filter() {
        let guarded = || NodeRecipe {
            gateway_guard: true,
            ..Default::default()
        };
        let sn = || nr("10.89.1.0");
        let ok = || Arc::new(Chk(true));
        // self-host: ProxyAllowlist sandbox + no nft applier -> its network would see every 0.0.0.0 listener on the gateway
        let eg = Egress::new(guarded(), Default::default(), None).with_check(ok());
        eg.rebuild_from(vec![])
            .await
            .expect("no sandbox, nothing to guard");
        let e = eg
            .add("k", sn(), EgressPolicy::ProxyAllowlist, &[])
            .await
            .unwrap_err();
        assert!(e.starts_with("gateway-guard"), "{e}");
        // applier that fails -> same refusal
        let eg = Egress::new(
            guarded(),
            Default::default(),
            Some(Arc::new(Rec {
                calls: Default::default(),
                delay: false,
                fail: true,
            })),
        )
        .with_check(ok());
        let e = eg
            .add("k", sn(), EgressPolicy::ProxyAllowlist, &[])
            .await
            .unwrap_err();
        assert!(e.starts_with("gateway-guard"), "{e}");
        // applier ok -> input drop BY BRIDGE (covers IPv6 link-local) with proxy accept is applied
        let rec = Arc::new(Rec {
            calls: Default::default(),
            delay: false,
            fail: false,
        });
        let eg = Egress::new(guarded(), Default::default(), Some(rec.clone())).with_check(ok());
        eg.add("k", sn(), EgressPolicy::ProxyAllowlist, &[])
            .await
            .unwrap();
        let t = rec.calls.lock().unwrap().join("");
        assert!(
            t.contains("iifname \"br0\" drop")
                && t.contains("iifname \"br0\" tcp dport 3128 accept")
                && !t.contains("saddr 10.89.1.0/24 drop"),
            "{t}"
        );
        // hosted default (guard off) keeps the old behavior
        let eg = Egress::new(NodeRecipe::default(), Default::default(), None);
        eg.add("k", sn(), EgressPolicy::ProxyAllowlist, &[])
            .await
            .unwrap();
    }

    /// TB-1: no bridge name known (network response lacked it) -> guard fails closed, nothing applied.
    #[tokio::test]
    async fn gateway_guard_fails_closed_without_bridge_name() {
        let rec = Arc::new(Rec {
            calls: Default::default(),
            delay: false,
            fail: false,
        });
        let eg = Egress::new(
            NodeRecipe {
                gateway_guard: true,
                ..Default::default()
            },
            Default::default(),
            Some(rec.clone()),
        )
        .with_check(Arc::new(Chk(true)));
        let mut n = nr("10.89.1.0");
        n.bridge = None;
        let e = eg
            .add("k", n, EgressPolicy::ProxyAllowlist, &[])
            .await
            .unwrap_err();
        assert!(
            e.starts_with("gateway-guard") && e.contains("bridge"),
            "{e}"
        );
        assert!(rec.calls.lock().unwrap().is_empty(), "nothing applied");
        // hosted (no guard): old saddr fallback still works
        let eg = Egress::new(NodeRecipe::default(), Default::default(), Some(rec.clone()));
        let mut n = nr("10.89.1.0");
        n.bridge = None;
        eg.add("k", n, EgressPolicy::ProxyAllowlist, &[])
            .await
            .unwrap();
        assert!(rec
            .calls
            .lock()
            .unwrap()
            .join("")
            .contains("ip saddr 10.89.1.0/24 drop"));
    }

    /// TB-2: after the container started, the gateway must be local to this netns (where the rules were applied).
    #[tokio::test]
    async fn gateway_guard_refuses_when_gateway_not_in_this_netns() {
        let rec = Arc::new(Rec {
            calls: Default::default(),
            delay: false,
            fail: false,
        });
        let guarded = || NodeRecipe {
            gateway_guard: true,
            ..Default::default()
        };
        let eg = Egress::new(guarded(), Default::default(), Some(rec.clone()))
            .with_check(Arc::new(Chk(false)));
        eg.add("k", nr("10.89.1.0"), EgressPolicy::ProxyAllowlist, &[])
            .await
            .unwrap();
        let e = eg.verify("k").await.unwrap_err();
        assert!(e.starts_with("gateway-guard"), "{e}");
        assert!(
            eg.verify("unknown")
                .await
                .unwrap_err()
                .starts_with("gateway-guard"),
            "no state = refuse"
        );
        let eg = Egress::new(guarded(), Default::default(), Some(rec.clone()))
            .with_check(Arc::new(Chk(true)));
        eg.add("k", nr("10.89.1.0"), EgressPolicy::ProxyAllowlist, &[])
            .await
            .unwrap();
        eg.verify("k").await.expect("gateway local");
        // hosted (no guard) never checks
        let eg = Egress::new(NodeRecipe::default(), Default::default(), Some(rec.clone()))
            .with_check(Arc::new(Chk(false)));
        eg.verify("k").await.unwrap();
        // real check: an address that is certainly not local fails, loopback passes
        let mut n = nr("10.89.1.0");
        n.gateway = Some("203.0.113.77".parse().unwrap());
        assert!(BindGateway.check(&n).is_err());
        n.gateway = Some("127.0.0.1".parse().unwrap());
        assert!(BindGateway.check(&n).is_ok());
        n.gateway = None;
        assert!(
            BindGateway.check(&n).is_err(),
            "no gateway reported -> fail closed"
        );
    }

    /// Thấp-5: guard on, no applier, subnet already known -> rebuild_from and ready both fail closed.
    #[tokio::test]
    async fn gateway_guard_rebuild_and_ready_fail_closed_without_applier() {
        let guarded = || NodeRecipe {
            gateway_guard: true,
            ..Default::default()
        };
        let eg = Egress::new(guarded(), Default::default(), None);
        let e = eg
            .rebuild_from(vec![("k1".into(), labelled("10.89.1.0/24"))])
            .await
            .unwrap_err();
        assert!(format!("{e:#}").starts_with("gateway-guard"), "{e:#}");
        // subnet already known (state learned earlier), applier gone: ready refuses a (re)start
        let rec = Arc::new(Rec {
            calls: Default::default(),
            delay: false,
            fail: false,
        });
        let eg =
            Egress::new(guarded(), Default::default(), Some(rec)).with_check(Arc::new(Chk(true)));
        eg.add("k1", nr("10.89.1.0"), EgressPolicy::ProxyAllowlist, &[])
            .await
            .unwrap();
        eg.set_applier(None).await;
        let e = eg.ready("k1").await.unwrap_err();
        assert!(e.starts_with("gateway-guard"), "{e}");
        // a container labelled with its bridge rebuilds into the iifname rule
        let rec = Arc::new(Rec {
            calls: Default::default(),
            delay: false,
            fail: false,
        });
        let eg = Egress::new(guarded(), Default::default(), Some(rec.clone()));
        let mut v = labelled("10.89.1.0/24");
        v["Config"]["Labels"]["ct.bridge"] = serde_json::json!("podman9");
        eg.rebuild_from(vec![("k1".into(), v)]).await.unwrap();
        assert!(rec
            .calls
            .lock()
            .unwrap()
            .join("")
            .contains("iifname \"podman9\" drop"));
        // Thấp-2: rebuild_from restores ct.gateway; ready() only pushes rules (safe while stopped), verify() checks locality
        let mut v2 = labelled("10.89.1.0/24");
        v2["Config"]["Labels"]["ct.bridge"] = serde_json::json!("podman9");
        v2["Config"]["Labels"]["ct.gateway"] = serde_json::json!("10.89.1.1");
        let eg_bad = Egress::new(guarded(), Default::default(), Some(rec.clone()))
            .with_check(Arc::new(Chk(false)));
        eg_bad
            .rebuild_from(vec![("k1".into(), v2.clone())])
            .await
            .unwrap();
        eg_bad
            .ready("k1")
            .await
            .expect("ready pushes rules before bridge exists");
        let e = eg_bad.verify("k1").await.unwrap_err();
        assert!(e.starts_with("gateway-guard"), "{e}");
        let eg_ok = Egress::new(guarded(), Default::default(), Some(rec.clone()))
            .with_check(Arc::new(Chk(true)));
        eg_ok.rebuild_from(vec![("k1".into(), v2)]).await.unwrap();
        eg_ok
            .verify("k1")
            .await
            .expect("verify passes when gateway check succeeds");
        // Thấp-3: missing ct.bridge gives a clear hint mentioning ct.bridge and network inspect
        let eg_nob = Egress::new(guarded(), Default::default(), Some(rec));
        let e = eg_nob
            .rebuild_from(vec![("k1".into(), labelled("10.89.1.0/24"))])
            .await
            .unwrap_err();
        let msg = format!("{e:#}");
        assert!(
            msg.contains("ct.bridge") && msg.contains("network inspect"),
            "{msg}"
        );
    }

    #[tokio::test]
    async fn egress_without_applier_fails_closed() {
        let eg = Egress::new(NodeRecipe::default(), Default::default(), None);
        // 0 sandboxes or ProxyAllowlist-only: allowed without nft applier
        eg.rebuild_from(vec![])
            .await
            .expect("empty rebuild_from allowed without applier");
        eg.add(
            "k-proxy",
            nr("10.89.1.0"),
            EgressPolicy::ProxyAllowlist,
            &[],
        )
        .await
        .expect("ProxyAllowlist add allowed without applier");
        eg.resync()
            .await
            .expect("resync with ProxyAllowlist-only allowed without applier");

        // Direct egress sandbox: must fail closed without applier
        assert!(
            eg.add("k-direct", nr("10.89.2.0"), EgressPolicy::Direct, &[])
                .await
                .is_err(),
            "Direct add must fail closed without applier"
        );
        let eg_direct = Egress::new(NodeRecipe::default(), Default::default(), None);
        assert!(
            eg_direct
                .rebuild_from(vec![("k1".into(), labelled("10.89.1.0/24"))])
                .await
                .is_err(),
            "rebuild_from with Direct sandbox must fail closed without applier"
        );
    }

    #[tokio::test]
    async fn rebuild_restores_subnet_allowlist_and_limits() {
        let rec = Arc::new(Rec {
            calls: Default::default(),
            delay: false,
            fail: false,
        });
        let eg = Egress::new(NodeRecipe::default(), Default::default(), Some(rec));
        let f = eg
            .rebuild_from(vec![("k1".into(), labelled("10.89.1.0/24"))])
            .await
            .unwrap();
        assert_eq!((f[0].disk_bytes, f[0].free), (Some(1024), false));
        eg.ready("k1").await.unwrap(); // subnet known again
        assert!(eg.ready("nope").await.unwrap_err().contains("ct.subnet"));
        let p = eg
            .table
            .source_policy("10.89.1.2".parse().unwrap())
            .unwrap();
        assert_eq!(p.key, "k1");
    }

    #[tokio::test]
    async fn rebuild_from_preserves_concurrent_table_updates() {
        struct GateApplier {
            entered: tokio::sync::Notify,
            release: tokio::sync::Notify,
        }
        #[async_trait::async_trait]
        impl Applier for GateApplier {
            async fn apply(&self, _text: &str) -> Result<()> {
                self.entered.notify_one();
                self.release.notified().await;
                Ok(())
            }
        }

        let applier = Arc::new(GateApplier {
            entered: tokio::sync::Notify::new(),
            release: tokio::sync::Notify::new(),
        });
        let eg = Arc::new(Egress::new(
            NodeRecipe::default(),
            Default::default(),
            Some(applier.clone()),
        ));

        let eg_task = eg.clone();
        let handle = tokio::spawn(async move {
            eg_task
                .rebuild_from(vec![("k1".into(), labelled("10.89.1.0/24"))])
                .await
        });
        applier.entered.notified().await;

        // Concurrent updates while push_subnets().await is in flight:
        // k2 is unrelated; k1 overlaps rebuild_from's item list.
        eg.table
            .set("k2", EgressPolicy::ProxyAllowlist, &["example.com".into()]);
        eg.table.bind("k2", "10.89.2.2".parse().unwrap());
        eg.table
            .set("k1", EgressPolicy::ProxyAllowlist, &["only.example".into()]);
        eg.table.bind("k1", "10.89.1.99".parse().unwrap());

        applier.release.notify_one();
        handle.await.unwrap().unwrap();

        let p2 = eg
            .table
            .source_policy("10.89.2.2".parse().unwrap())
            .expect("k2 binding preserved");
        assert_eq!(p2.key, "k2");
        assert!(p2.allow.allows("example.com"));
        assert_eq!(
            eg.table.policy_for("10.89.2.2".parse().unwrap()),
            Some(EgressPolicy::ProxyAllowlist)
        );

        let p1 = eg
            .table
            .source_policy("10.89.1.99".parse().unwrap())
            .expect("k1 concurrent bind preserved");
        assert_eq!(p1.key, "k1");
        assert!(p1.allow.allows("only.example") && !p1.allow.allows("a.org"));
        assert!(eg
            .table
            .source_policy("10.89.1.2".parse().unwrap())
            .is_none());
    }

    #[cfg(unix)]
    fn write_fake_bin(name: &str, body: &str) -> std::path::PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let p = std::env::temp_dir().join(format!("ctnode-test-{name}-{}", std::process::id()));
        std::fs::write(&p, body).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        p
    }

    #[test]
    fn resolve_egress_apply_cmd_explicit_and_disabled() {
        let explicit = Some(vec!["/custom/nft".into(), "-f".into(), "-".into()]);
        assert_eq!(
            resolve_egress_apply_cmd_with(
                explicit.clone(),
                false,
                "/nonexistent-nft-bin",
                Duration::from_secs(1)
            ),
            explicit
        );
        // explicit wins even when disable_autoprobe is true
        assert_eq!(
            resolve_egress_apply_cmd_with(
                explicit.clone(),
                true,
                "/nonexistent-nft-bin",
                Duration::from_secs(1)
            ),
            explicit
        );
        assert_eq!(
            resolve_egress_apply_cmd_with(
                None,
                true,
                "/nonexistent-nft-bin",
                Duration::from_secs(1)
            ),
            None
        );
    }

    #[cfg(unix)]
    #[test]
    fn resolve_egress_apply_cmd_probes_binary() {
        let ok_bin = write_fake_bin("nft-ok", "#!/bin/sh\nexit 0\n");
        let fail_bin = write_fake_bin(
            "nft-fail",
            "#!/bin/sh\necho 'permission denied' >&2\nexit 1\n",
        );
        let slow_bin = write_fake_bin("nft-slow", "#!/bin/sh\nsleep 5\n");

        let ok_str = ok_bin.to_string_lossy().into_owned();
        assert_eq!(
            resolve_egress_apply_cmd_with(None, false, &ok_str, Duration::from_secs(2)),
            Some(vec![ok_str, "-f".into(), "-".into()])
        );
        assert_eq!(
            resolve_egress_apply_cmd_with(
                None,
                false,
                &fail_bin.to_string_lossy(),
                Duration::from_secs(2)
            ),
            None
        );
        assert_eq!(
            resolve_egress_apply_cmd_with(
                None,
                false,
                "/nonexistent/ctnode-missing-nft",
                Duration::from_secs(2)
            ),
            None
        );

        let started = std::time::Instant::now();
        assert_eq!(
            resolve_egress_apply_cmd_with(
                None,
                false,
                &slow_bin.to_string_lossy(),
                Duration::from_millis(100)
            ),
            None
        );
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "timeout probe took {:?}",
            started.elapsed()
        );

        let _ = std::fs::remove_file(ok_bin);
        let _ = std::fs::remove_file(fail_bin);
        let _ = std::fs::remove_file(slow_bin);
    }
}
