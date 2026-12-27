//! Extension lifecycle, Android-lite permissions, and settings persistence (`<state_dir>/ext-state/<id>.json`).

use ctcommon::app_runner::AppRunner;

use crate::ext_host::{
    is_valid_permission, validate_extension_name, ExtensionRegistry, LoadedExtension, SettingField,
    UnixSocketAppRunner,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::BTreeMap;
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

pub(crate) type AdminChannelSpawner =
    Arc<dyn Fn(String, tokio::net::UnixStream) + Send + Sync>;

const MAX_LOG_LINES: usize = 200;

/// Persisted state for one extension (`<state_dir>/ext-state/<ext_id>.json`).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct ExtState {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub granted_permissions: Vec<String>,
    #[serde(default)]
    pub config: Map<String, Value>,
}

/// Snapshot of an extension returned by `ExtensionManager::list` / `get`.
#[derive(Clone, Debug, Serialize)]
pub struct ExtInfo {
    pub id: String,
    pub kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    pub enabled: bool,
    pub status: String,
    pub pid: Option<u32>,
    pub uptime_secs: Option<u64>,
    pub has_binary: bool,
    pub features: Vec<String>,
    pub requested_permissions: Vec<String>,
    pub granted_permissions: Vec<String>,
    pub settings: Vec<SettingField>,
    pub config: Map<String, Value>,
}

#[derive(Clone, Debug)]
struct DiscoveredCliExt {
    id: String,
    path: PathBuf,
}

type RunnerSlot = Arc<tokio::sync::Mutex<Option<UnixSocketAppRunner>>>;

async fn shutdown_slot(slot: &RunnerSlot) {
    if let Some(mut runner) = slot.lock().await.take() {
        runner.shutdown();
    }
}

struct RunningExt {
    /// Own lock so a probe never holds the map; `None` once shut down (dropped right there, never later by a probe).
    runner: RunnerSlot,
    pid: u32,
    started_at: Instant,
}

pub struct ExtensionManager {
    state_dir: PathBuf,
    registry: ExtensionRegistry,
    runners: tokio::sync::Mutex<BTreeMap<String, RunningExt>>,
    ext_locks: Mutex<BTreeMap<String, Arc<tokio::sync::Mutex<()>>>>,
    logs: Mutex<BTreeMap<String, Vec<String>>>,
    start_failed: Mutex<std::collections::BTreeSet<String>>,
    cli_search_dirs: Option<Vec<PathBuf>>,
    admin_spawner: Mutex<Option<AdminChannelSpawner>>,
}

impl ExtensionManager {
    pub fn new(state_dir: PathBuf, registry: ExtensionRegistry) -> Self {
        Self {
            state_dir,
            registry,
            runners: tokio::sync::Mutex::new(BTreeMap::new()),
            ext_locks: Mutex::new(BTreeMap::new()),
            logs: Mutex::new(BTreeMap::new()),
            start_failed: Mutex::default(),
            cli_search_dirs: None,
            admin_spawner: Mutex::new(None),
        }
    }

    pub(crate) fn set_admin_spawner(&self, spawner: AdminChannelSpawner) {
        if let Ok(mut guard) = self.admin_spawner.lock() {
            *guard = Some(spawner);
        }
    }

    #[cfg(test)]
    pub(crate) fn with_cli_search_dirs(mut self, dirs: Vec<PathBuf>) -> Self {
        self.cli_search_dirs = Some(dirs);
        self
    }

    pub fn registry(&self) -> &ExtensionRegistry {
        &self.registry
    }

    fn ext_state_dir(&self) -> PathBuf {
        self.state_dir.join("ext-state")
    }

    fn state_path(&self, id: &str) -> PathBuf {
        self.ext_state_dir().join(format!("{id}.json"))
    }

    fn socket_dir(&self) -> PathBuf {
        self.state_dir.join("ext-sock")
    }

    fn find_ext(&self, id: &str) -> Result<&LoadedExtension, String> {
        validate_extension_name(id).map_err(|e| format!("invalid ext id: {e}"))?;
        self.registry
            .extensions()
            .iter()
            .find(|e| e.name == id)
            .ok_or_else(|| format!("extension not found: {id}"))
    }

    pub fn load_state(&self, id: &str) -> Result<ExtState, String> {
        let path = self.state_path(id);
        match std::fs::read_to_string(&path) {
            Ok(raw) => serde_json::from_str(&raw)
                .map_err(|e| format!("corrupt ext state {}: {e}", path.display())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(ExtState::default()),
            Err(e) => Err(format!("read ext state {}: {e}", path.display())),
        }
    }

    fn ext_known(&self, id: &str) -> bool {
        self.find_ext(id).is_ok()
            || (id.starts_with("ctnode-") && self.discover_cli_exts().iter().any(|c| c.id == id))
    }

    fn ext_lock(&self, id: &str) -> Option<Arc<tokio::sync::Mutex<()>>> {
        if !self.ext_known(id) {
            return None;
        }
        let mut map = self.ext_locks.lock().unwrap_or_else(|e| e.into_inner());
        Some(
            map.entry(id.to_string())
                .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
                .clone(),
        )
    }

    pub fn save_state(&self, id: &str, state: &ExtState) -> Result<(), String> {
        static TMP_SEQ: AtomicU64 = AtomicU64::new(0);
        let dir = self.ext_state_dir();
        std::fs::create_dir_all(&dir)
            .map_err(|e| format!("create ext-state dir {}: {e}", dir.display()))?;
        let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
        let path = self.state_path(id);
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp = dir.join(format!(".{id}.json.tmp.{}.{seq}", std::process::id()));
        let body = serde_json::to_vec_pretty(state)
            .map_err(|e| format!("serialize ext state: {e}"))?;
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)
            .map_err(|e| format!("create {}: {e}", tmp.display()))?;
        let write_res = f.write_all(&body).and_then(|()| f.sync_all());
        drop(f);
        if let Err(e) = write_res {
            let _ = std::fs::remove_file(&tmp);
            return Err(format!("write {}: {e}", tmp.display()));
        }
        if let Err(e) = std::fs::rename(&tmp, &path) {
            let _ = std::fs::remove_file(&tmp);
            return Err(format!(
                "rename {} -> {}: {e}",
                tmp.display(),
                path.display()
            ));
        }
        Ok(())
    }

    fn push_log(&self, id: &str, msg: impl Into<String>) {
        if let Ok(mut map) = self.logs.lock() {
            let buf = map.entry(id.to_string()).or_default();
            buf.push(msg.into());
            if buf.len() > MAX_LOG_LINES {
                let excess = buf.len() - MAX_LOG_LINES;
                buf.drain(0..excess);
            }
        }
    }

    fn mask_config(ext: &LoadedExtension, cfg: &Map<String, Value>) -> Map<String, Value> {
        let mut out = cfg.clone();
        for f in &ext.settings {
            if f.secret && out.contains_key(&f.key) {
                out.insert(f.key.clone(), Value::String("***".into()));
            }
        }
        out
    }

    fn default_cli_search_dirs() -> Vec<PathBuf> {
        let mut dirs = Vec::new();
        if let Ok(home) = std::env::var("HOME") {
            let home = PathBuf::from(home);
            dirs.push(home.join(".local/share/ctnode/extensions"));
            if let Ok(exe) = std::env::current_exe() {
                if let Some(parent) = exe.parent() {
                    dirs.push(parent.to_path_buf());
                }
            }
            dirs.push(home.join(".local/bin"));
        } else if let Ok(exe) = std::env::current_exe() {
            if let Some(parent) = exe.parent() {
                dirs.push(parent.to_path_buf());
            }
        }
        dirs
    }

    fn discover_cli_exts(&self) -> Vec<DiscoveredCliExt> {
        let dirs = self
            .cli_search_dirs
            .clone()
            .unwrap_or_else(Self::default_cli_search_dirs);
        let mut seen = std::collections::HashSet::new();
        let mut v1_names = std::collections::HashSet::new();
        for ext in self.registry.extensions() {
            v1_names.insert(ext.name.clone());
            seen.insert(ext.name.clone());
        }
        let mut out = Vec::new();
        for dir in dirs {
            let Ok(entries) = std::fs::read_dir(&dir) else {
                continue;
            };
            let mut names: Vec<(String, PathBuf)> = entries
                .flatten()
                .filter_map(|e| {
                    let name = e.file_name().into_string().ok()?;
                    if !name.starts_with("ctnode-") || name.ends_with(".d") {
                        return None;
                    }
                    let path = e.path();
                    let meta = std::fs::metadata(&path).ok()?;
                    if !meta.is_file() || (meta.permissions().mode() & 0o111 == 0) {
                        return None;
                    }
                    Some((name, path))
                })
                .collect();
            names.sort_by(|a, b| a.0.cmp(&b.0));
            for (name, path) in names {
                if seen.contains(&name) {
                    continue;
                }
                if let Some(short) = name.strip_prefix("ctnode-") {
                    if v1_names.contains(short) {
                        continue;
                    }
                }
                seen.insert(name.clone());
                out.push(DiscoveredCliExt { id: name, path });
            }
        }
        out
    }

    fn load_cli_state(&self, id: &str) -> Result<ExtState, String> {
        let path = self.state_path(id);
        match std::fs::read_to_string(&path) {
            Ok(raw) => serde_json::from_str(&raw)
                .map_err(|e| format!("corrupt ext state {}: {e}", path.display())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(ExtState {
                enabled: true,
                granted_permissions: Vec::new(),
                config: Map::new(),
            }),
            Err(e) => Err(format!("read ext state {}: {e}", path.display())),
        }
    }

    fn build_cli_info(&self, cli: &DiscoveredCliExt) -> Result<ExtInfo, String> {
        let state = self.load_cli_state(&cli.id)?;
        let status = if state.enabled {
            "enabled".to_string()
        } else {
            "disabled".to_string()
        };
        Ok(ExtInfo {
            id: cli.id.clone(),
            kind: "cli".to_string(),
            path: Some(cli.path.display().to_string()),
            enabled: state.enabled,
            status,
            pid: None,
            uptime_secs: None,
            has_binary: true,
            features: Vec::new(),
            requested_permissions: Vec::new(),
            granted_permissions: state.granted_permissions,
            settings: Vec::new(),
            config: state.config,
        })
    }

    async fn build_info(&self, ext: &LoadedExtension) -> Result<ExtInfo, String> {
        let state = self.load_state(&ext.name)?;
        let runners = self.runners.lock().await;
        let (status, pid, uptime_secs) = match runners.get(&ext.name) {
            Some(r) => (
                "running".to_string(),
                Some(r.pid),
                Some(r.started_at.elapsed().as_secs()),
            ),
            None => (
                if state.enabled && ext.binary_path.is_none() {
                    "enabled".to_string()
                } else {
                    "stopped".to_string()
                },
                None,
                None,
            ),
        };
        Ok(ExtInfo {
            id: ext.name.clone(),
            kind: "v1".to_string(),
            path: ext.binary_path.as_ref().map(|p| p.display().to_string()),
            enabled: state.enabled,
            status,
            pid,
            uptime_secs,
            has_binary: ext.binary_path.is_some(),
            features: ext.features.clone(),
            requested_permissions: ext.permissions.clone(),
            granted_permissions: state.granted_permissions,
            settings: ext.settings.clone(),
            config: Self::mask_config(ext, &state.config),
        })
    }

    pub async fn list(&self) -> Vec<ExtInfo> {
        let mut out = Vec::with_capacity(self.registry.extensions().len());
        for ext in self.registry.extensions() {
            if let Ok(info) = self.build_info(ext).await {
                out.push(info);
            }
        }
        for cli in self.discover_cli_exts() {
            if let Ok(info) = self.build_cli_info(&cli) {
                out.push(info);
            }
        }
        out
    }

    pub async fn get(&self, id: &str) -> Result<ExtInfo, String> {
        if let Ok(ext) = self.find_ext(id) {
            return self.build_info(ext).await;
        }
        if let Some(cli) = self.discover_cli_exts().into_iter().find(|c| c.id == id) {
            return self.build_cli_info(&cli);
        }
        Err(format!("extension not found: {id}"))
    }

    fn mark_start_failed(&self, id: &str, failed: bool) {
        let mut set = self.start_failed.lock().unwrap_or_else(|e| e.into_inner());
        if failed {
            set.insert(id.to_string());
        } else {
            set.remove(id);
        }
    }

    async fn start_runner(&self, ext: &LoadedExtension) -> Result<(), String> {
        let res = self.spawn_runner(ext).await;
        // a failed restart may leave the previous child running; its own health covers it
        let down = res.is_err() && !self.runners.lock().await.contains_key(&ext.name);
        self.mark_start_failed(&ext.name, down);
        res
    }

    async fn spawn_runner(&self, ext: &LoadedExtension) -> Result<(), String> {
        let Some(spec) = ext.to_spec(&self.socket_dir()) else {
            return Ok(());
        };
        std::fs::create_dir_all(self.socket_dir())
            .map_err(|e| format!("create ext-sock dir: {e}"))?;
        let spawner = self
            .admin_spawner
            .lock()
            .ok()
            .and_then(|g| g.clone());
        let (runner, host_admin_stream) = if spawner.is_some() {
            let (host_std, child_std) = std::os::unix::net::UnixStream::pair()
                .map_err(|e| format!("create admin socketpair for {}: {e}", ext.name))?;
            host_std
                .set_nonblocking(true)
                .map_err(|e| format!("set_nonblocking admin socket for {}: {e}", ext.name))?;
            let host_stream = tokio::net::UnixStream::from_std(host_std)
                .map_err(|e| format!("tokio admin socket for {}: {e}", ext.name))?;
            let runner = UnixSocketAppRunner::start_with_admin(spec, Some(child_std))
                .await
                .map_err(|e| format!("start extension {}: {e}", ext.name))?;
            (runner, Some(host_stream))
        } else {
            let runner = UnixSocketAppRunner::start(spec)
                .await
                .map_err(|e| format!("start extension {}: {e}", ext.name))?;
            (runner, None)
        };
        if let (Some(spawner), Some(host_stream)) = (spawner, host_admin_stream) {
            spawner(ext.name.clone(), host_stream);
        }
        let pid = runner.child_pid();
        let mut runners = self.runners.lock().await;
        if let Some(old) = runners.remove(&ext.name) {
            shutdown_slot(&old.runner).await;
        }
        runners.insert(
            ext.name.clone(),
            RunningExt {
                runner: Arc::new(tokio::sync::Mutex::new(Some(runner))),
                pid,
                started_at: Instant::now(),
            },
        );
        self.push_log(&ext.name, format!("started (pid={pid})"));
        Ok(())
    }

    async fn stop_runner(&self, id: &str) {
        self.mark_start_failed(id, false);
        let mut runners = self.runners.lock().await;
        if let Some(old) = runners.remove(id) {
            let pid = old.pid;
            shutdown_slot(&old.runner).await;
            self.push_log(id, format!("stopped (pid={pid})"));
        }
    }

    pub async fn set_enabled(&self, id: &str, enabled: bool) -> Result<ExtInfo, String> {
        let Some(lock) = self.ext_lock(id) else {
            return Err(format!("extension not found: {id}"));
        };
        let _guard = lock.lock().await;
        if let Ok(ext) = self.find_ext(id) {
            let mut state = self.load_state(id)?;
            state.enabled = enabled;
            self.save_state(id, &state)?;
            if enabled {
                if ext.binary_path.is_some() {
                    self.start_runner(ext).await?;
                } else {
                    self.push_log(id, "enabled (declarative)");
                }
            } else {
                self.stop_runner(id).await;
                if ext.binary_path.is_none() {
                    self.push_log(id, "disabled");
                }
            }
            return self.build_info(ext).await;
        }
        if let Some(cli) = self.discover_cli_exts().into_iter().find(|c| c.id == id) {
            let mut state = self.load_cli_state(id)?;
            state.enabled = enabled;
            self.save_state(id, &state)?;
            self.push_log(id, if enabled { "enabled (cli)" } else { "disabled (cli)" });
            return self.build_cli_info(&cli);
        }
        Err(format!("extension not found: {id}"))
    }

    pub fn require_permission(&self, ext_id: &str, perm: &str) -> Result<(), String> {
        if !is_valid_permission(perm) {
            return Err(format!("invalid permission: {perm}"));
        }
        let ext = self.find_ext(ext_id)?;
        if !ext.permissions.iter().any(|p| p == perm) {
            return Err(format!(
                "permission denied: extension {ext_id} does not declare {perm}"
            ));
        }
        let state = self.load_state(ext_id)?;
        if !state.enabled {
            return Err(format!(
                "permission denied: extension {ext_id} is disabled"
            ));
        }
        if !state.granted_permissions.iter().any(|p| p == perm) {
            return Err(format!(
                "permission denied: extension {ext_id} lacks {perm}"
            ));
        }
        Ok(())
    }

    pub async fn set_permissions(
        &self,
        id: &str,
        perms: Vec<String>,
    ) -> Result<ExtInfo, String> {
        let ext = self.find_ext(id)?;
        let Some(lock) = self.ext_lock(id) else {
            return Err(format!("extension not found: {id}"));
        };
        let _guard = lock.lock().await;
        let mut deduped = Vec::with_capacity(perms.len());
        for p in perms {
            if !is_valid_permission(&p) {
                return Err(format!("invalid permission: {p}"));
            }
            if !ext.permissions.iter().any(|r| r == &p) {
                return Err(format!(
                    "permission {p} is not requested by extension {id}"
                ));
            }
            if !deduped.contains(&p) {
                deduped.push(p);
            }
        }
        let mut state = self.load_state(id)?;
        state.granted_permissions = deduped;
        self.save_state(id, &state)?;
        self.push_log(id, "permissions updated");
        let is_running = self.runners.lock().await.contains_key(id);
        if is_running {
            self.start_runner(ext).await?;
        }
        self.build_info(ext).await
    }

    pub async fn set_config(
        &self,
        id: &str,
        config: Map<String, Value>,
    ) -> Result<ExtInfo, String> {
        let ext = self.find_ext(id)?;
        let Some(lock) = self.ext_lock(id) else {
            return Err(format!("extension not found: {id}"));
        };
        let _guard = lock.lock().await;
        let mut state = self.load_state(id)?;
        state.config = config;
        self.save_state(id, &state)?;
        self.push_log(id, "config updated");
        let is_running = self.runners.lock().await.contains_key(id);
        if is_running {
            self.start_runner(ext).await?;
        }
        self.build_info(ext).await
    }

    pub async fn restart(&self, id: &str) -> Result<ExtInfo, String> {
        let ext = self.find_ext(id)?;
        let Some(lock) = self.ext_lock(id) else {
            return Err(format!("extension not found: {id}"));
        };
        let _guard = lock.lock().await;
        self.stop_runner(id).await;
        let state = self.load_state(id)?;
        if state.enabled && ext.binary_path.is_some() {
            self.start_runner(ext).await?;
        } else {
            self.push_log(id, "restarted");
        }
        self.build_info(ext).await
    }

    pub fn logs(&self, id: &str, tail: usize) -> Result<Vec<String>, String> {
        let _ = self.find_ext(id)?;
        let map = self
            .logs
            .lock()
            .map_err(|_| "logs lock poisoned".to_string())?;
        let Some(buf) = map.get(id) else {
            return Ok(Vec::new());
        };
        let n = if tail == 0 || tail >= buf.len() {
            buf.len()
        } else {
            tail
        };
        Ok(buf[buf.len() - n..].to_vec())
    }

    /// Health of every extension that should have a child: `Some(reason)` if it exited or failed to start.
    pub(crate) async fn probe_children(&self) -> Vec<(String, Option<String>)> {
        let mut out: Vec<_> = self
            .start_failed
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .map(|id| (id.clone(), Some("failed to start".to_string())))
            .collect();
        // snapshot, then probe unlocked (each probe is bounded to 500 ms by `health`)
        let slots: Vec<(String, RunnerSlot)> = self
            .runners
            .lock()
            .await
            .iter()
            .map(|(id, r)| (id.clone(), r.runner.clone()))
            .collect();
        for (id, slot) in slots {
            let reason = match slot.lock().await.as_ref() {
                // the error is exit status or connect failure, never child output
                Some(runner) => runner.health().await.err().map(|e| e.to_string()),
                None => continue,
            };
            // stopped or replaced while probing: the result is about a child nobody wants
            let current = self.runners.lock().await;
            if current.get(&id).is_some_and(|r| Arc::ptr_eq(&r.runner, &slot)) {
                out.push((id, reason));
            }
        }
        out
    }

}

/// Helper for tests or callers needing a registry from an explicit list of extensions.
#[cfg(test)]
pub(crate) fn test_manager(state_dir: &std::path::Path, exts: Vec<LoadedExtension>) -> ExtensionManager {
    ExtensionManager::new(
        state_dir.to_path_buf(),
        ExtensionRegistry::from_loaded_for_test(exts),
    )
    .with_cli_search_dirs(Vec::new())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ctcommon::app_runner::AppLimits;
    use serde_json::json;
    use std::collections::BTreeMap;

    fn sample_ext(name: &str) -> LoadedExtension {
        LoadedExtension {
            name: name.into(),
            features: vec![format!("ext:{name}")],
            ro_mounts: vec![],
            env: BTreeMap::new(),
            binary_path: None,
            sig_path: None,
            pubkey: None,
            limits: AppLimits::default(),
            startup_timeout_ms: 2000,
            runtime: None,
            gpu: None,
            permissions: vec!["sandbox:read".into(), "egress:read".into()],
            settings: vec![
                SettingField {
                    key: "bind_addr".into(),
                    label: "Bind Address".into(),
                    field_type: "string".into(),
                    default: Some(json!("127.0.0.1:8787")),
                    options: vec![],
                    secret: false,
                },
                SettingField {
                    key: "api_token".into(),
                    label: "API Token".into(),
                    field_type: "string".into(),
                    default: None,
                    options: vec![],
                    secret: true,
                },
            ],
        }
    }

    #[tokio::test]
    async fn state_permissions_settings_and_masking() {
        let td = tempfile::tempdir().unwrap();
        let mgr = test_manager(td.path(), vec![sample_ext("demo")]);

        let list = mgr.list().await;
        assert_eq!(list.len(), 1);
        assert!(!list[0].enabled);
        assert_eq!(list[0].status, "stopped");
        assert!(list[0].granted_permissions.is_empty());

        // Enable
        let info = mgr.set_enabled("demo", true).await.unwrap();
        assert!(info.enabled);
        assert_eq!(info.status, "enabled");

        // Reject unrequested permission
        assert!(mgr
            .set_permissions("demo", vec!["admin".into()])
            .await
            .is_err());
        // Reject unknown permission
        assert!(mgr
            .set_permissions("demo", vec!["bogus:perm".into()])
            .await
            .is_err());

        // Grant valid requested permission
        let info = mgr
            .set_permissions("demo", vec!["sandbox:read".into(), "sandbox:read".into()])
            .await
            .unwrap();
        assert_eq!(info.granted_permissions, vec!["sandbox:read"]);

        // Set config with secret field -> masked in response, persisted on disk
        let mut cfg = Map::new();
        cfg.insert("bind_addr".into(), json!("127.0.0.1:9000"));
        cfg.insert("api_token".into(), json!("s3cr3t"));
        let info = mgr.set_config("demo", cfg).await.unwrap();
        assert_eq!(info.config.get("bind_addr"), Some(&json!("127.0.0.1:9000")));
        assert_eq!(info.config.get("api_token"), Some(&json!("***")));

        // Verify persisted file has real secret and mode 0600
        let raw = mgr.load_state("demo").unwrap();
        assert_eq!(raw.config.get("api_token"), Some(&json!("s3cr3t")));
        let meta = std::fs::metadata(td.path().join("ext-state/demo.json")).unwrap();
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);

        // Logs contain lifecycle entries
        let logs = mgr.logs("demo", 10).unwrap();
        assert!(logs.len() >= 3);

        // Disable
        let info = mgr.set_enabled("demo", false).await.unwrap();
        assert!(!info.enabled);
        assert_eq!(info.status, "stopped");
    }

    #[tokio::test]
    async fn probe_children_reports_failed_start_until_disabled() {
        let td = tempfile::tempdir().unwrap();
        let mut ext = sample_ext("demo");
        ext.binary_path = Some(td.path().join("missing-bin"));
        ext.sig_path = Some(td.path().join("missing-sig"));
        ext.pubkey = Some("x".into());
        let mgr = test_manager(td.path(), vec![ext]);
        assert!(mgr.probe_children().await.is_empty());

        assert!(mgr.set_enabled("demo", true).await.is_err());
        assert_eq!(
            mgr.probe_children().await,
            vec![("demo".to_string(), Some("failed to start".to_string()))]
        );

        mgr.set_enabled("demo", false).await.unwrap();
        assert!(mgr.probe_children().await.is_empty());
    }

    #[tokio::test]
    async fn cli_extension_discovery_and_dedup() {
        let td = tempfile::tempdir().unwrap();
        let dir1 = td.path().join("share-exts");
        let dir2 = td.path().join("bin");
        std::fs::create_dir_all(&dir1).unwrap();
        std::fs::create_dir_all(&dir2).unwrap();

        let make_exec = |p: &std::path::Path| {
            std::fs::write(p, "#!/bin/sh\nexit 0\n").unwrap();
            std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o755)).unwrap();
        };

        // Executable CLI exts
        make_exec(&dir1.join("ctnode-ui"));
        make_exec(&dir2.join("ctnode-ui")); // duplicate of dir1
        make_exec(&dir2.join("ctnode-app"));
        make_exec(&dir2.join("ctnode-demo")); // collides with v1 "demo"
        make_exec(&dir2.join("ctnode-ui.d")); // cargo dep file should be ignored
        // Non-executable should be ignored
        std::fs::write(dir2.join("ctnode-nonexec"), "nope").unwrap();
        std::fs::set_permissions(dir2.join("ctnode-nonexec"), std::fs::Permissions::from_mode(0o644)).unwrap();

        let mgr = test_manager(td.path(), vec![sample_ext("demo")])
            .with_cli_search_dirs(vec![dir1.clone(), dir2.clone()]);

        let list = mgr.list().await;
        let ids: Vec<&str> = list.iter().map(|e| e.id.as_str()).collect();
        assert_eq!(ids, vec!["demo", "ctnode-ui", "ctnode-app"]);

        let ui = mgr.get("ctnode-ui").await.unwrap();
        assert_eq!(ui.kind, "cli");
        assert!(ui.enabled);
        assert_eq!(ui.status, "enabled");
        assert_eq!(ui.path.as_deref(), Some(dir1.join("ctnode-ui").to_str().unwrap()));

        let ui_disabled = mgr.set_enabled("ctnode-ui", false).await.unwrap();
        assert!(!ui_disabled.enabled);
        assert_eq!(ui_disabled.status, "disabled");
    }

    #[tokio::test]
    async fn require_permission_fail_closed() {
        let td = tempfile::tempdir().unwrap();
        let mgr = test_manager(td.path(), vec![sample_ext("demo")]);

        // Unknown extension and invalid permission fail closed
        assert!(mgr.require_permission("missing", "sandbox:read").is_err());
        assert!(mgr.require_permission("demo", "bogus:perm").is_err());
        // Not declared by extension
        assert!(mgr.require_permission("demo", "admin").is_err());
        // Declared but not yet granted -> denied
        assert!(mgr.require_permission("demo", "sandbox:read").is_err());

        // Grant sandbox:read while disabled -> still denied (enabled=false fails closed)
        mgr.set_permissions("demo", vec!["sandbox:read".into()])
            .await
            .unwrap();
        assert!(mgr.require_permission("demo", "sandbox:read").is_err());

        // Enable extension -> granted sandbox:read allowed; ungranted egress:read still denied
        mgr.set_enabled("demo", true).await.unwrap();
        assert!(mgr.require_permission("demo", "sandbox:read").is_ok());
        assert!(mgr.require_permission("demo", "egress:read").is_err());

        // Disable extension while permission remains granted -> denied again
        mgr.set_enabled("demo", false).await.unwrap();
        assert!(mgr.require_permission("demo", "sandbox:read").is_err());

        // Re-enable and revoke -> denied again
        mgr.set_enabled("demo", true).await.unwrap();
        mgr.set_permissions("demo", vec![]).await.unwrap();
        assert!(mgr.require_permission("demo", "sandbox:read").is_err());
    }

    #[tokio::test]
    async fn ext_lock_ignores_unknown_ids() {
        let td = tempfile::tempdir().unwrap();
        let mgr = test_manager(td.path(), vec![sample_ext("demo")]);

        for bogus in ["missing", "ctnode-missing", "../evil", ""] {
            assert!(mgr.ext_lock(bogus).is_none());
            assert!(mgr.set_enabled(bogus, true).await.is_err());
            assert!(mgr.set_permissions(bogus, vec![]).await.is_err());
            assert!(mgr.set_config(bogus, Map::new()).await.is_err());
            assert!(mgr.restart(bogus).await.is_err());
        }
        assert!(mgr.ext_locks.lock().unwrap().is_empty());

        assert!(mgr.ext_lock("demo").is_some());
        assert_eq!(mgr.ext_locks.lock().unwrap().len(), 1);
    }
}
