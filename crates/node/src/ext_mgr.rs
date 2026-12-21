//! Extension lifecycle, Android-lite permissions, and settings persistence (`<state_dir>/ext-state/<id>.json`).

use crate::ext_host::{
    is_valid_permission, validate_extension_name, ExtensionRegistry, LoadedExtension, SettingField,
    UnixSocketAppRunner,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::Instant;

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

struct RunningExt {
    runner: UnixSocketAppRunner,
    started_at: Instant,
}

pub struct ExtensionManager {
    state_dir: PathBuf,
    registry: ExtensionRegistry,
    runners: tokio::sync::Mutex<BTreeMap<String, RunningExt>>,
    logs: Mutex<BTreeMap<String, Vec<String>>>,
}

impl ExtensionManager {
    pub fn new(state_dir: PathBuf, registry: ExtensionRegistry) -> Self {
        Self {
            state_dir,
            registry,
            runners: tokio::sync::Mutex::new(BTreeMap::new()),
            logs: Mutex::new(BTreeMap::new()),
        }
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

    pub fn save_state(&self, id: &str, state: &ExtState) -> Result<(), String> {
        let dir = self.ext_state_dir();
        std::fs::create_dir_all(&dir)
            .map_err(|e| format!("create ext-state dir {}: {e}", dir.display()))?;
        let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
        let path = self.state_path(id);
        let tmp = dir.join(format!(".{id}.json.tmp.{}", std::process::id()));
        let body = serde_json::to_vec_pretty(state)
            .map_err(|e| format!("serialize ext state: {e}"))?;
        std::fs::write(&tmp, body).map_err(|e| format!("write {}: {e}", tmp.display()))?;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("chmod {}: {e}", tmp.display()))?;
        std::fs::rename(&tmp, &path)
            .map_err(|e| format!("rename {} -> {}: {e}", tmp.display(), path.display()))?;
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

    async fn build_info(&self, ext: &LoadedExtension) -> Result<ExtInfo, String> {
        let state = self.load_state(&ext.name)?;
        let runners = self.runners.lock().await;
        let (status, pid, uptime_secs) = match runners.get(&ext.name) {
            Some(r) => (
                "running".to_string(),
                Some(r.runner.child_pid()),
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
        out
    }

    pub async fn get(&self, id: &str) -> Result<ExtInfo, String> {
        let ext = self.find_ext(id)?;
        self.build_info(ext).await
    }

    async fn start_runner(&self, ext: &LoadedExtension) -> Result<(), String> {
        let Some(spec) = ext.to_spec(&self.socket_dir()) else {
            return Ok(());
        };
        std::fs::create_dir_all(self.socket_dir())
            .map_err(|e| format!("create ext-sock dir: {e}"))?;
        let runner = UnixSocketAppRunner::start(spec)
            .await
            .map_err(|e| format!("start extension {}: {e}", ext.name))?;
        let pid = runner.child_pid();
        let mut runners = self.runners.lock().await;
        if let Some(mut old) = runners.remove(&ext.name) {
            old.runner.shutdown();
        }
        runners.insert(
            ext.name.clone(),
            RunningExt {
                runner,
                started_at: Instant::now(),
            },
        );
        self.push_log(&ext.name, format!("started (pid={pid})"));
        Ok(())
    }

    async fn stop_runner(&self, id: &str) {
        let mut runners = self.runners.lock().await;
        if let Some(mut old) = runners.remove(id) {
            let pid = old.runner.child_pid();
            old.runner.shutdown();
            self.push_log(id, format!("stopped (pid={pid})"));
        }
    }

    pub async fn set_enabled(&self, id: &str, enabled: bool) -> Result<ExtInfo, String> {
        let ext = self.find_ext(id)?;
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
        self.build_info(ext).await
    }

    pub async fn set_permissions(
        &self,
        id: &str,
        perms: Vec<String>,
    ) -> Result<ExtInfo, String> {
        let ext = self.find_ext(id)?;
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

    pub async fn shutdown_all(&self) {
        let mut runners = self.runners.lock().await;
        for (_, mut r) in std::mem::take(&mut *runners) {
            r.runner.shutdown();
        }
    }
}

/// Helper for tests or callers needing a registry from an explicit list of extensions.
#[cfg(test)]
pub(crate) fn test_manager(state_dir: &std::path::Path, exts: Vec<LoadedExtension>) -> ExtensionManager {
    ExtensionManager::new(
        state_dir.to_path_buf(),
        ExtensionRegistry::from_loaded_for_test(exts),
    )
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
}
