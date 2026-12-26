use crate::admin::{AdminApi, SandboxEntry};
use crate::manifest::{RestartPolicy, ServiceManifest, MAX_BACKOFF_SECS};
use serde::Serialize;
use std::collections::BTreeMap;
use std::time::{Duration, Instant};

/// Compute exponential backoff delay in seconds: `min(base * 2^(attempt - 1), MAX_BACKOFF_SECS)`.
pub fn backoff_delay_secs(base_secs: u64, attempt: u32) -> u64 {
    if attempt == 0 {
        return 0;
    }
    let shift = attempt.saturating_sub(1).min(16);
    base_secs
        .saturating_mul(1u64 << shift)
        .min(MAX_BACKOFF_SECS)
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ServicePhase {
    Pending,
    Running,
    Stopped,
    Backoff,
    Unhealthy,
    CrashLoop,
    Failed,
}

#[derive(Clone, Debug)]
pub struct ServiceRuntime {
    pub manifest: ServiceManifest,
    pub desired_up: bool,
    pub sandbox_id: Option<String>,
    pub phase: ServicePhase,
    pub restarts: u32,
    pub consecutive_health_failures: u32,
    pub next_retry_at: Option<Instant>,
    pub last_healthcheck_at: Option<Instant>,
    pub last_error: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct ServiceStatusView {
    pub name: String,
    pub image: String,
    pub desired_up: bool,
    pub sandbox_id: Option<String>,
    pub phase: ServicePhase,
    pub restart_policy: &'static str,
    pub restarts: u32,
    pub consecutive_health_failures: u32,
    pub last_error: Option<String>,
}

impl ServiceRuntime {
    fn new(manifest: ServiceManifest) -> Self {
        Self {
            manifest,
            desired_up: true,
            sandbox_id: None,
            phase: ServicePhase::Pending,
            restarts: 0,
            consecutive_health_failures: 0,
            next_retry_at: None,
            last_healthcheck_at: None,
            last_error: None,
        }
    }

    pub fn view(&self) -> ServiceStatusView {
        ServiceStatusView {
            name: self.manifest.name.clone(),
            image: self.manifest.image.clone(),
            desired_up: self.desired_up,
            sandbox_id: self.sandbox_id.clone(),
            phase: self.phase.clone(),
            restart_policy: self.manifest.restart.as_str(),
            restarts: self.restarts,
            consecutive_health_failures: self.consecutive_health_failures,
            last_error: self.last_error.clone(),
        }
    }

    fn record_restart_attempt(&mut self, now: Instant) -> bool {
        if let Some(max) = self.manifest.max_restarts {
            if self.restarts >= max {
                self.phase = ServicePhase::CrashLoop;
                self.next_retry_at = None;
                return false;
            }
        }
        self.restarts = self.restarts.saturating_add(1);
        let delay = backoff_delay_secs(self.manifest.restart_backoff_secs, self.restarts);
        self.next_retry_at = Some(now + Duration::from_secs(delay));
        true
    }
}

pub struct ServiceManager<A: AdminApi> {
    admin: A,
    services: BTreeMap<String, ServiceRuntime>,
}

impl<A: AdminApi> ServiceManager<A> {
    pub fn new(admin: A, manifests: Vec<ServiceManifest>) -> Self {
        let mut services = BTreeMap::new();
        for m in manifests {
            services.insert(m.name.clone(), ServiceRuntime::new(m));
        }
        Self { admin, services }
    }

    pub fn list(&self) -> Vec<ServiceStatusView> {
        self.services.values().map(ServiceRuntime::view).collect()
    }

    pub fn status(&self, name: &str) -> Result<ServiceStatusView, String> {
        self.services
            .get(name)
            .map(ServiceRuntime::view)
            .ok_or_else(|| format!("unknown service: {name}"))
    }

    pub fn up(&mut self, name: &str, now: Instant) -> Result<ServiceStatusView, String> {
        let rt = self
            .services
            .get_mut(name)
            .ok_or_else(|| format!("unknown service: {name}"))?;
        rt.desired_up = true;
        rt.restarts = 0;
        rt.consecutive_health_failures = 0;
        rt.next_retry_at = None;
        rt.last_error = None;
        let sb_key = rt.manifest.sandbox_key();
        let existing = self.admin.sandbox_inspect(&sb_key)?;
        reconcile_one(&self.admin, rt, existing.as_ref(), now);
        Ok(rt.view())
    }

    pub fn down(&mut self, name: &str) -> Result<ServiceStatusView, String> {
        let rt = self
            .services
            .get_mut(name)
            .ok_or_else(|| format!("unknown service: {name}"))?;
        rt.desired_up = false;
        rt.next_retry_at = None;
        rt.consecutive_health_failures = 0;
        let sb_key = rt.manifest.sandbox_key();
        if let Some(sb) = self.admin.sandbox_inspect(&sb_key)? {
            rt.sandbox_id = Some(sb.id.clone());
            if is_running(&sb.state) {
                self.admin.sandbox_stop(&sb.id, 10)?;
            }
        }
        rt.phase = ServicePhase::Stopped;
        rt.last_error = None;
        Ok(rt.view())
    }

    pub fn restart(&mut self, name: &str, now: Instant) -> Result<ServiceStatusView, String> {
        let rt = self
            .services
            .get_mut(name)
            .ok_or_else(|| format!("unknown service: {name}"))?;
        rt.desired_up = true;
        rt.restarts = 0;
        rt.consecutive_health_failures = 0;
        rt.next_retry_at = None;
        rt.last_error = None;
        let sb_key = rt.manifest.sandbox_key();
        if let Some(sb) = self.admin.sandbox_inspect(&sb_key)? {
            rt.sandbox_id = Some(sb.id.clone());
            if is_running(&sb.state) {
                self.admin.sandbox_stop(&sb.id, 10)?;
            }
            self.admin.sandbox_start(&sb.id)?;
            rt.phase = ServicePhase::Running;
            rt.last_healthcheck_at = Some(now);
        } else {
            reconcile_one(&self.admin, rt, None, now);
        }
        Ok(rt.view())
    }

    pub fn reconcile_once(&mut self, now: Instant) -> Result<(), String> {
        let list = self.admin.sandbox_list()?;
        let by_key: BTreeMap<String, SandboxEntry> = list
            .into_iter()
            .map(|e| (e.key.clone(), e))
            .collect();
        for rt in self.services.values_mut() {
            let entry = by_key.get(&rt.manifest.sandbox_key());
            reconcile_one(&self.admin, rt, entry, now);
        }
        Ok(())
    }
}

fn is_running(state: &str) -> bool {
    state.eq_ignore_ascii_case("running")
}

fn reconcile_one<A: AdminApi>(
    admin: &A,
    rt: &mut ServiceRuntime,
    existing: Option<&SandboxEntry>,
    now: Instant,
) {
    if !rt.desired_up {
        if let Some(sb) = existing {
            rt.sandbox_id = Some(sb.id.clone());
            if is_running(&sb.state) {
                if let Err(e) = admin.sandbox_stop(&sb.id, 10) {
                    rt.last_error = Some(e);
                    return;
                }
            }
        }
        rt.phase = ServicePhase::Stopped;
        return;
    }

    match existing {
        None => {
            if let Some(until) = rt.next_retry_at {
                if now < until {
                    rt.phase = ServicePhase::Backoff;
                    return;
                }
            }
            let spec = match rt.manifest.to_sandbox_spec() {
                Ok(s) => s,
                Err(e) => {
                    rt.phase = ServicePhase::Failed;
                    rt.last_error = Some(e);
                    return;
                }
            };
            match admin.sandbox_create(spec) {
                Ok(id) => {
                    rt.sandbox_id = Some(id.clone());
                    match admin.sandbox_start(&id) {
                        Ok(()) => {
                            rt.phase = ServicePhase::Running;
                            rt.consecutive_health_failures = 0;
                            rt.last_error = None;
                            rt.last_healthcheck_at = Some(now);
                        }
                        Err(e) => {
                            rt.last_error = Some(e);
                            if rt.record_restart_attempt(now) {
                                rt.phase = ServicePhase::Backoff;
                            }
                        }
                    }
                }
                Err(e) => {
                    rt.last_error = Some(e);
                    if rt.record_restart_attempt(now) {
                        rt.phase = ServicePhase::Backoff;
                    }
                }
            }
        }
        Some(sb) if is_running(&sb.state) => {
            rt.sandbox_id = Some(sb.id.clone());
            rt.phase = ServicePhase::Running;
            let Some(hc) = rt.manifest.healthcheck.clone() else {
                return;
            };
            let due = rt
                .last_healthcheck_at
                .map(|t| now.duration_since(t) >= Duration::from_secs(hc.interval_secs))
                .unwrap_or(true);
            if !due {
                return;
            }
            rt.last_healthcheck_at = Some(now);
            let exec_timeout = hc.interval_secs.clamp(1, 10);
            let exec_res = admin.sandbox_exec(&sb.id, &hc.cmd, exec_timeout);
            let healthy = matches!(
                exec_res,
                Ok(ref r) if r.exit_code == 0 && !r.timed_out
            );
            if healthy {
                rt.consecutive_health_failures = 0;
                rt.last_error = None;
                rt.phase = ServicePhase::Running;
            } else {
                rt.consecutive_health_failures = rt.consecutive_health_failures.saturating_add(1);
                rt.last_error = Some(match exec_res {
                    Ok(r) => format!("healthcheck failed (exit={}, timed_out={})", r.exit_code, r.timed_out),
                    Err(e) => format!("healthcheck exec error: {e}"),
                });
                if rt.consecutive_health_failures >= hc.retries {
                    rt.phase = ServicePhase::Unhealthy;
                    if let Err(e) = admin.sandbox_stop(&sb.id, 10) {
                        rt.last_error = Some(format!("healthcheck stop failed: {e}"));
                        if rt.record_restart_attempt(now) {
                            rt.phase = ServicePhase::Backoff;
                        }
                        return;
                    }
                    rt.consecutive_health_failures = 0;
                    if rt.manifest.restart != RestartPolicy::No {
                        if rt.record_restart_attempt(now) {
                            rt.phase = ServicePhase::Backoff;
                        }
                    }
                }
            }
        }
        Some(sb) => {
            rt.sandbox_id = Some(sb.id.clone());
            if rt.manifest.restart == RestartPolicy::No {
                rt.phase = ServicePhase::Stopped;
                return;
            }
            if let Some(until) = rt.next_retry_at {
                if now < until {
                    rt.phase = ServicePhase::Backoff;
                    return;
                }
            }
            if !rt.record_restart_attempt(now) {
                return;
            }
            match admin.sandbox_start(&sb.id) {
                Ok(()) => {
                    rt.phase = ServicePhase::Running;
                    rt.consecutive_health_failures = 0;
                    rt.last_error = None;
                    rt.last_healthcheck_at = Some(now);
                }
                Err(e) => {
                    rt.last_error = Some(e);
                    rt.phase = ServicePhase::Backoff;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::admin::ExecResult;
    use std::sync::{Arc, Mutex};

    #[derive(Default)]
    struct MockState {
        sandboxes: BTreeMap<String, SandboxEntry>,
        create_calls: u32,
        start_calls: u32,
        stop_calls: u32,
        exec_exit_code: i32,
    }

    #[derive(Clone, Default)]
    struct MockAdmin {
        inner: Arc<Mutex<MockState>>,
    }

    impl MockAdmin {
        fn set_state(&self, name: &str, state: &str) {
            let key = if name.starts_with("l-") {
                name.to_string()
            } else {
                format!("l-{name}")
            };
            let mut g = self.inner.lock().unwrap();
            if let Some(e) = g.sandboxes.get_mut(&key) {
                e.state = state.to_string();
            }
        }
        fn set_exec_exit(&self, code: i32) {
            self.inner.lock().unwrap().exec_exit_code = code;
        }
        fn counts(&self) -> (u32, u32, u32) {
            let g = self.inner.lock().unwrap();
            (g.create_calls, g.start_calls, g.stop_calls)
        }
    }

    impl AdminApi for MockAdmin {
        fn sandbox_list(&self) -> Result<Vec<SandboxEntry>, String> {
            Ok(self.inner.lock().unwrap().sandboxes.values().cloned().collect())
        }
        fn sandbox_create(&self, spec: serde_json::Value) -> Result<String, String> {
            let raw_key = spec["key"].as_str().unwrap();
            let key = if raw_key.starts_with("l-") {
                raw_key.to_string()
            } else {
                format!("l-{raw_key}")
            };
            let id = format!("sb-{key}");
            let mut g = self.inner.lock().unwrap();
            g.create_calls += 1;
            g.sandboxes.insert(
                key.clone(),
                SandboxEntry {
                    id: id.clone(),
                    key,
                    state: "created".into(),
                },
            );
            Ok(id)
        }
        fn sandbox_start(&self, id: &str) -> Result<(), String> {
            let mut g = self.inner.lock().unwrap();
            g.start_calls += 1;
            for e in g.sandboxes.values_mut() {
                if e.id == id {
                    e.state = "running".into();
                }
            }
            Ok(())
        }
        fn sandbox_stop(&self, id: &str, _timeout_secs: u64) -> Result<(), String> {
            let mut g = self.inner.lock().unwrap();
            g.stop_calls += 1;
            for e in g.sandboxes.values_mut() {
                if e.id == id {
                    e.state = "stopped".into();
                }
            }
            Ok(())
        }
        fn sandbox_exec(
            &self,
            _id: &str,
            _argv: &[String],
            _timeout_secs: u64,
        ) -> Result<ExecResult, String> {
            let code = self.inner.lock().unwrap().exec_exit_code;
            Ok(ExecResult {
                exit_code: code,
                timed_out: false,
            })
        }
    }

    #[test]
    fn exponential_backoff_clamps_at_max() {
        assert_eq!(backoff_delay_secs(2, 0), 0);
        assert_eq!(backoff_delay_secs(2, 1), 2);
        assert_eq!(backoff_delay_secs(2, 2), 4);
        assert_eq!(backoff_delay_secs(2, 3), 8);
        assert_eq!(backoff_delay_secs(2, 6), 60);
        assert_eq!(backoff_delay_secs(2, 100), 60);
    }

    #[test]
    fn reconcile_create_running_crash_restart_and_backoff() {
        let manifest = ServiceManifest::parse_toml(
            r#"
name = "worker"
image = "alpine:3.20"
restart = "on-failure"
restart_backoff_secs = 2
max_restarts = 2
"#,
        )
        .unwrap();
        let mock = MockAdmin::default();
        let mut mgr = ServiceManager::new(mock.clone(), vec![manifest]);
        let t0 = Instant::now();

        // 1. Create & start
        mgr.reconcile_once(t0).unwrap();
        assert_eq!(mgr.status("worker").unwrap().phase, ServicePhase::Running);
        assert_eq!(mock.counts(), (1, 1, 0));

        // 2. Crash -> immediate 1st restart (sets 2s backoff for next crash)
        mock.set_state("worker", "exited");
        mgr.reconcile_once(t0 + Duration::from_secs(1)).unwrap();
        let st = mgr.status("worker").unwrap();
        assert_eq!(st.phase, ServicePhase::Running);
        assert_eq!(st.restarts, 1);
        assert_eq!(mock.counts(), (1, 2, 0));

        // 3. Crash again within backoff window -> stays in Backoff, no start call
        mock.set_state("worker", "exited");
        mgr.reconcile_once(t0 + Duration::from_secs(2)).unwrap();
        assert_eq!(mgr.status("worker").unwrap().phase, ServicePhase::Backoff);
        assert_eq!(mock.counts(), (1, 2, 0));

        // 4. After backoff window -> 2nd restart
        mgr.reconcile_once(t0 + Duration::from_secs(4)).unwrap();
        assert_eq!(mgr.status("worker").unwrap().phase, ServicePhase::Running);
        assert_eq!(mgr.status("worker").unwrap().restarts, 2);
        assert_eq!(mock.counts(), (1, 3, 0));

        // 5. Crash again after max_restarts=2 -> CrashLoop
        mock.set_state("worker", "exited");
        mgr.reconcile_once(t0 + Duration::from_secs(20)).unwrap();
        assert_eq!(mgr.status("worker").unwrap().phase, ServicePhase::CrashLoop);
        assert_eq!(mock.counts(), (1, 3, 0));
    }

    #[test]
    fn healthcheck_consecutive_failures_trigger_stop_and_backoff() {
        let manifest = ServiceManifest::parse_toml(
            r#"
name = "api"
image = "alpine:3.20"
restart = "always"
restart_backoff_secs = 2

[healthcheck]
cmd = ["test", "-f", "/ready"]
interval_secs = 5
retries = 2
"#,
        )
        .unwrap();
        let mock = MockAdmin::default();
        mock.set_exec_exit(1);
        let mut mgr = ServiceManager::new(mock.clone(), vec![manifest]);
        let t0 = Instant::now();

        mgr.reconcile_once(t0).unwrap();
        assert_eq!(mgr.status("api").unwrap().phase, ServicePhase::Running);

        // 1st failure
        mgr.reconcile_once(t0 + Duration::from_secs(6)).unwrap();
        assert_eq!(mgr.status("api").unwrap().consecutive_health_failures, 1);
        assert_eq!(mock.counts().2, 0);

        // 2nd failure -> hits retries=2 -> stops sandbox and enters Backoff
        mgr.reconcile_once(t0 + Duration::from_secs(12)).unwrap();
        assert_eq!(mgr.status("api").unwrap().phase, ServicePhase::Backoff);
        assert_eq!(mock.counts().2, 1);
    }
}
