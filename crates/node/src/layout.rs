//! Standardized 3-layer directory layout for `ctnode` v2:
//! - Layer 1 (immutable shared store): `store/runtimes`, `store/blobs/sha256`, `store/packages`, `extensions`
//! - Layer 2 (per-sandbox persistent state): `sandboxes/<id>/{data,ext-state/<ext>,upper}`, `state.db`
//! - Layer 3 (cache & ephemeral runtime): `cache/{downloads,shaders/<driver>}`, `$XDG_RUNTIME_DIR/ctnode`

use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};
use std::io;
use std::path::{Path, PathBuf};

pub const CURRENT_LAYOUT_VERSION: u32 = 3;

#[derive(Debug, Serialize, Deserialize)]
struct LayoutMeta {
    version: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HomeLayout {
    pub home_dir: PathBuf,
    pub cache_dir: PathBuf,
    pub runtime_dir: PathBuf,
}

/// Validates a single path segment to prevent path traversal and invalid names.
pub fn validate_segment(seg: &str) -> Result<()> {
    if seg.is_empty() || seg.len() > 128 {
        bail!("layout: invalid segment length: {seg:?}");
    }
    if !seg.as_bytes()[0].is_ascii_alphanumeric() {
        bail!("layout: segment must start with alphanumeric: {seg:?}");
    }
    if seg.contains("..") || seg.contains('/') || seg.contains('\\') || seg.contains('\0') {
        bail!("layout: path traversal or separator in segment: {seg:?}");
    }
    if !seg
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        bail!("layout: invalid character in segment: {seg:?}");
    }
    Ok(())
}

impl HomeLayout {
    pub fn new(home_dir: PathBuf, cache_dir: PathBuf, runtime_dir: PathBuf) -> Self {
        Self {
            home_dir,
            cache_dir,
            runtime_dir,
        }
    }

    /// Resolves the 3-layer layout from environment variables:
    /// - `home_dir`: `CTNODE_HOME` or `~/.local/share/ctnode`
    /// - `cache_dir`: `CTNODE_CACHE_DIR` or `<home_dir>/cache`
    /// - `runtime_dir`: `$XDG_RUNTIME_DIR/ctnode` or `/tmp/ctnode-<uid>`
    pub fn from_env() -> Self {
        let home_dir = std::env::var_os("CTNODE_HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                let base = std::env::var_os("HOME")
                    .filter(|v| !v.is_empty())
                    .map(PathBuf::from)
                    .unwrap_or_else(|| PathBuf::from("/tmp"));
                base.join(".local/share/ctnode")
            });

        let cache_dir = std::env::var_os("CTNODE_CACHE_DIR")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| home_dir.join("cache"));

        let runtime_dir = std::env::var_os("XDG_RUNTIME_DIR")
            .filter(|v| !v.is_empty())
            .map(|v| PathBuf::from(v).join("ctnode"))
            .unwrap_or_else(|| {
                let uid = unsafe { libc::geteuid() };
                PathBuf::from(format!("/tmp/ctnode-{uid}"))
            });

        Self {
            home_dir,
            cache_dir,
            runtime_dir,
        }
    }

    pub fn home_dir(&self) -> &Path {
        &self.home_dir
    }

    pub fn cache_dir(&self) -> &Path {
        &self.cache_dir
    }

    pub fn runtime_dir(&self) -> &Path {
        &self.runtime_dir
    }

    // Layer 1: Shared immutable store
    pub fn runtime_version_dir(&self, name: &str, version: &str) -> Result<PathBuf> {
        validate_segment(name)?;
        validate_segment(version)?;
        Ok(self.home_dir.join("store/runtimes").join(name).join(version))
    }

    pub fn blobs_dir(&self) -> PathBuf {
        self.home_dir.join("store/blobs/sha256")
    }

    pub fn images_dir(&self) -> PathBuf {
        self.home_dir.join("store/images")
    }

    pub fn image_layers_dir(&self) -> PathBuf {
        self.images_dir().join("layers")
    }

    pub fn image_refs_dir(&self) -> PathBuf {
        self.images_dir().join("refs")
    }

    pub fn volumes_dir(&self) -> PathBuf {
        self.home_dir.join("volumes")
    }

    pub fn packages_dir(&self) -> PathBuf {
        self.home_dir.join("store/packages")
    }

    pub fn extension_dir(&self, name: &str, version: &str) -> Result<PathBuf> {
        validate_segment(name)?;
        validate_segment(version)?;
        Ok(self.home_dir.join("extensions").join(name).join(version))
    }

    // Layer 2: Per-sandbox persistent state
    pub fn sandbox_dir(&self, id: &str) -> Result<PathBuf> {
        validate_segment(id)?;
        Ok(self.home_dir.join("sandboxes").join(id))
    }

    pub fn sandbox_data_dir(&self, id: &str) -> Result<PathBuf> {
        Ok(self.sandbox_dir(id)?.join("data"))
    }

    pub fn sandbox_ext_state_dir(&self, id: &str, ext: &str) -> Result<PathBuf> {
        validate_segment(ext)?;
        Ok(self.sandbox_dir(id)?.join("ext-state").join(ext))
    }

    pub fn sandbox_upper_dir(&self, id: &str) -> Result<PathBuf> {
        Ok(self.sandbox_dir(id)?.join("upper"))
    }

    pub fn state_db_path(&self) -> PathBuf {
        self.home_dir.join("state.db")
    }

    pub fn layout_meta_path(&self) -> PathBuf {
        self.home_dir.join("layout.json")
    }

    /// Idempotently migrates `$CTNODE_HOME` up to `CURRENT_LAYOUT_VERSION` (v1 -> v2 -> v3).
    /// Never overwrites an existing destination path.
    pub fn migrate_if_needed(&self) -> io::Result<u32> {
        let meta_path = self.layout_meta_path();
        let current_ver = std::fs::read_to_string(&meta_path)
            .ok()
            .and_then(|s| serde_json::from_str::<LayoutMeta>(&s).ok())
            .map(|m| m.version)
            .unwrap_or(1);

        if current_ver >= CURRENT_LAYOUT_VERSION {
            return Ok(current_ver);
        }

        self.ensure_base_dirs()
            .map_err(|e| io::Error::other(e.to_string()))?;

        // v1 -> v2: move shared runtimes into store/runtimes/
        if current_ver < 2 {
            let moves = [
                (
                    self.home_dir.join("runtimes/gvisor"),
                    self.home_dir.join("store/runtimes/gvisor"),
                ),
                (
                    self.home_dir.join("apps/runtimes/wine"),
                    self.home_dir.join("store/runtimes/wine"),
                ),
                (
                    self.home_dir.join("apps/runtimes/dxvk"),
                    self.home_dir.join("store/runtimes/dxvk"),
                ),
                (
                    self.home_dir.join("apps/runtimes/tools"),
                    self.home_dir.join("store/runtimes/tools"),
                ),
            ];
            for (src, dst) in moves {
                if src.exists() && !dst.exists() {
                    if let Some(parent) = dst.parent() {
                        std::fs::create_dir_all(parent)?;
                    }
                    let _ = std::fs::rename(&src, &dst);
                }
            }
            let _ = std::fs::remove_dir(self.home_dir.join("runtimes"));
            let _ = std::fs::remove_dir(self.home_dir.join("apps/runtimes"));
        }

        // v2 -> v3: collapse legacy apps/ into sandboxes/ and cache/
        if current_ver < 3 {
            self.migrate_v2_to_v3()?;
        }

        let tmp = self
            .home_dir
            .join(format!("layout.json.tmp.{}", std::process::id()));
        let payload = format!("{{\"version\": {CURRENT_LAYOUT_VERSION}}}\n");
        std::fs::write(&tmp, payload)?;
        std::fs::rename(&tmp, &meta_path)?;
        Ok(CURRENT_LAYOUT_VERSION)
    }

    fn migrate_v2_to_v3(&self) -> io::Result<()> {
        let apps_dir = self.home_dir.join("apps");
        if !apps_dir.is_dir() {
            return Ok(());
        }

        // 1. apps/data/<name> -> sandboxes/<name>/data
        let apps_data = apps_dir.join("data");
        if let Ok(rd) = std::fs::read_dir(&apps_data) {
            for entry in rd.flatten() {
                let name = entry.file_name();
                let dst = self.home_dir.join("sandboxes").join(&name).join("data");
                if !dst.exists() {
                    if let Some(parent) = dst.parent() {
                        std::fs::create_dir_all(parent)?;
                    }
                    let _ = std::fs::rename(entry.path(), &dst);
                }
            }
        }

        // 2. apps/bins/<name> -> sandboxes/<name>/ext-state/app/bin
        let apps_bins = apps_dir.join("bins");
        if let Ok(rd) = std::fs::read_dir(&apps_bins) {
            for entry in rd.flatten() {
                let name = entry.file_name();
                let dst = self
                    .home_dir
                    .join("sandboxes")
                    .join(&name)
                    .join("ext-state/app/bin");
                if !dst.exists() {
                    if let Some(parent) = dst.parent() {
                        std::fs::create_dir_all(parent)?;
                    }
                    let _ = std::fs::rename(entry.path(), &dst);
                }
            }
        }

        // 3. apps/downloads/* -> cache/downloads/
        let apps_dl = apps_dir.join("downloads");
        let cache_dl = self.downloads_dir();
        if let Ok(rd) = std::fs::read_dir(&apps_dl) {
            std::fs::create_dir_all(&cache_dl)?;
            for entry in rd.flatten() {
                let dst = cache_dl.join(entry.file_name());
                if !dst.exists() {
                    let _ = std::fs::rename(entry.path(), &dst);
                }
            }
        }

        // 4. apps/registry.json -> sandboxes/app-registry.json (with path rewrites)
        let old_reg = apps_dir.join("registry.json");
        let new_reg = self.home_dir.join("sandboxes/app-registry.json");
        if old_reg.is_file() && !new_reg.exists() {
            if let Ok(raw) = std::fs::read_to_string(&old_reg) {
                let rewritten = rewrite_v2_app_paths(&raw);
                if let Some(parent) = new_reg.parent() {
                    std::fs::create_dir_all(parent)?;
                }
                let tmp = new_reg.with_extension("json.tmp");
                std::fs::write(&tmp, rewritten)?;
                std::fs::rename(&tmp, &new_reg)?;
                let _ = std::fs::remove_file(&old_reg);
            }
        }

        // 5. Rewrite Icon= paths in ~/.local/share/applications/ctnode-app-*.desktop
        if let Some(apps_desktop_dir) = desktop_applications_dir() {
            if let Ok(rd) = std::fs::read_dir(&apps_desktop_dir) {
                for entry in rd.flatten() {
                    let fname = entry.file_name();
                    let Some(s) = fname.to_str() else { continue };
                    if s.starts_with("ctnode-app-") && s.ends_with(".desktop") {
                        let path = entry.path();
                        if let Ok(content) = std::fs::read_to_string(&path) {
                            if content.contains("/apps/bins/") || content.contains("/apps/data/") {
                                let updated = rewrite_v2_app_paths(&content);
                                let tmp = path.with_extension("desktop.tmp");
                                if std::fs::write(&tmp, updated).is_ok() {
                                    let _ = std::fs::rename(&tmp, &path);
                                }
                            }
                        }
                    }
                }
            }
        }

        // 6. Clean up empty legacy directories
        for sub in ["data", "bins", "downloads", "runtime", "runtimes"] {
            let _ = std::fs::remove_dir(apps_dir.join(sub));
        }
        let _ = std::fs::remove_dir(&apps_dir);
        Ok(())
    }

    // Layer 3: Cache & ephemeral runtime
    pub fn downloads_dir(&self) -> PathBuf {
        self.cache_dir.join("downloads")
    }

    pub fn shaders_dir(&self, driver: &str) -> Result<PathBuf> {
        validate_segment(driver)?;
        Ok(self.cache_dir.join("shaders").join(driver))
    }

    /// Creates all base directories across the 3 layers.
    pub fn ensure_base_dirs(&self) -> Result<()> {
        let dirs = [
            self.home_dir.join("store/runtimes"),
            self.blobs_dir(),
            self.image_layers_dir(),
            self.image_refs_dir(),
            self.packages_dir(),
            self.volumes_dir(),
            self.home_dir.join("extensions"),
            self.home_dir.join("sandboxes"),
            self.downloads_dir(),
            self.cache_dir.join("shaders"),
            self.runtime_dir.clone(),
        ];
        for dir in dirs {
            std::fs::create_dir_all(&dir)?;
        }
        Ok(())
    }
}

fn desktop_applications_dir() -> Option<PathBuf> {
    if let Some(xdg) = std::env::var_os("XDG_DATA_HOME").filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(xdg).join("applications"));
    }
    std::env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .map(|h| PathBuf::from(h).join(".local/share/applications"))
}

/// Rewrites legacy `/apps/data/<name>`, `/apps/bins/<name>`, and `/apps/downloads/`
/// path segments to the v3 3-layer layout.
pub fn rewrite_v2_app_paths(input: &str) -> String {
    fn rewrite_prefix(s: &str, needle: &str, suffix: &str) -> String {
        let mut out = String::with_capacity(s.len());
        let mut rest = s;
        while let Some(pos) = rest.find(needle) {
            out.push_str(&rest[..pos]);
            let after = &rest[pos + needle.len()..];
            let end = after
                .find(|c: char| matches!(c, '/' | '"' | '\'' | '\n' | '\r' | ' ' | '\t'))
                .unwrap_or(after.len());
            let name = &after[..end];
            if !name.is_empty() {
                out.push_str("/sandboxes/");
                out.push_str(name);
                out.push_str(suffix);
                rest = &after[end..];
            } else {
                out.push_str(needle);
                rest = after;
            }
        }
        out.push_str(rest);
        out
    }

    let step1 = rewrite_prefix(input, "/apps/data/", "/data");
    let step2 = rewrite_prefix(&step1, "/apps/bins/", "/ext-state/app/bin");
    step2.replace("/apps/downloads/", "/cache/downloads/")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layout_paths_and_ensure_base_dirs() {
        let tmp = tempfile::tempdir().unwrap();
        let layout = HomeLayout::new(
            tmp.path().join("home"),
            tmp.path().join("cache"),
            tmp.path().join("run"),
        );
        layout.ensure_base_dirs().unwrap();

        assert!(layout.blobs_dir().is_dir());
        assert!(layout.images_dir().is_dir());
        assert!(layout.image_layers_dir().is_dir());
        assert!(layout.image_refs_dir().is_dir());
        assert!(layout.volumes_dir().is_dir());
        assert!(layout.packages_dir().is_dir());
        assert!(layout.downloads_dir().is_dir());
        assert!(layout.runtime_dir().is_dir());

        assert_eq!(layout.images_dir(), tmp.path().join("home/store/images"));
        assert_eq!(
            layout.image_layers_dir(),
            tmp.path().join("home/store/images/layers")
        );
        assert_eq!(
            layout.image_refs_dir(),
            tmp.path().join("home/store/images/refs")
        );
        assert_eq!(layout.volumes_dir(), tmp.path().join("home/volumes"));

        assert_eq!(
            layout.runtime_version_dir("crun", "1.18").unwrap(),
            tmp.path().join("home/store/runtimes/crun/1.18")
        );
        assert_eq!(
            layout.extension_dir("gpu", "0.2.0").unwrap(),
            tmp.path().join("home/extensions/gpu/0.2.0")
        );
        assert_eq!(
            layout.sandbox_data_dir("sb-1").unwrap(),
            tmp.path().join("home/sandboxes/sb-1/data")
        );
        assert_eq!(
            layout.sandbox_ext_state_dir("sb-1", "net").unwrap(),
            tmp.path().join("home/sandboxes/sb-1/ext-state/net")
        );
        assert_eq!(
            layout.sandbox_upper_dir("sb-1").unwrap(),
            tmp.path().join("home/sandboxes/sb-1/upper")
        );
        assert_eq!(
            layout.shaders_dir("mesa").unwrap(),
            tmp.path().join("cache/shaders/mesa")
        );
        assert_eq!(layout.state_db_path(), tmp.path().join("home/state.db"));
    }

    #[test]
    fn layout_rejects_path_traversal() {
        let tmp = tempfile::tempdir().unwrap();
        let layout = HomeLayout::new(
            tmp.path().join("home"),
            tmp.path().join("cache"),
            tmp.path().join("run"),
        );

        for bad in ["", ".", "..", "../etc", "a/b", "a\\b", "-leading", "a..b"] {
            assert!(layout.sandbox_dir(bad).is_err(), "should reject {bad:?}");
            assert!(
                layout.runtime_version_dir(bad, "1.0").is_err(),
                "should reject {bad:?}"
            );
            assert!(
                layout.shaders_dir(bad).is_err(),
                "should reject {bad:?}"
            );
        }
    }

    #[test]
    fn migrate_v1_to_v2_moves_runtimes_and_is_idempotent() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        let layout = HomeLayout::new(
            home.clone(),
            tmp.path().join("cache"),
            tmp.path().join("run"),
        );

        std::fs::create_dir_all(home.join("runtimes/gvisor")).unwrap();
        std::fs::write(home.join("runtimes/gvisor/runsc"), b"runsc-bin").unwrap();
        std::fs::create_dir_all(home.join("apps/runtimes/wine/current/bin")).unwrap();
        std::fs::write(home.join("apps/runtimes/wine/current/bin/wine"), b"wine-bin").unwrap();
        std::fs::create_dir_all(home.join("apps/runtimes/dxvk/current/x64")).unwrap();
        std::fs::write(home.join("apps/runtimes/dxvk/current/x64/d3d11.dll"), b"dll").unwrap();
        std::fs::create_dir_all(home.join("apps/runtimes/tools")).unwrap();
        std::fs::write(home.join("apps/runtimes/tools/7zz"), b"7zz-bin").unwrap();

        assert_eq!(layout.migrate_if_needed().unwrap(), CURRENT_LAYOUT_VERSION);
        assert!(home.join("store/runtimes/gvisor/runsc").is_file());
        assert!(home.join("store/runtimes/wine/current/bin/wine").is_file());
        assert!(home.join("store/runtimes/dxvk/current/x64/d3d11.dll").is_file());
        assert!(home.join("store/runtimes/tools/7zz").is_file());
        assert!(!home.join("runtimes").exists());
        assert!(!home.join("apps/runtimes").exists());
        assert!(layout.layout_meta_path().is_file());

        // Idempotent second call
        assert_eq!(layout.migrate_if_needed().unwrap(), CURRENT_LAYOUT_VERSION);
    }

    #[test]
    fn migrate_does_not_overwrite_existing_dest() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        let layout = HomeLayout::new(
            home.clone(),
            tmp.path().join("cache"),
            tmp.path().join("run"),
        );

        std::fs::create_dir_all(home.join("apps/runtimes/tools")).unwrap();
        std::fs::write(home.join("apps/runtimes/tools/7zz"), b"old").unwrap();
        std::fs::create_dir_all(home.join("store/runtimes/tools")).unwrap();
        std::fs::write(home.join("store/runtimes/tools/7zz"), b"new").unwrap();

        assert_eq!(layout.migrate_if_needed().unwrap(), CURRENT_LAYOUT_VERSION);
        assert_eq!(
            std::fs::read(home.join("store/runtimes/tools/7zz")).unwrap(),
            b"new"
        );
        assert!(home.join("apps/runtimes/tools/7zz").is_file());
    }

    #[test]
    fn migrate_v2_to_v3_collapses_apps_dir() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        let cache = tmp.path().join("cache");
        let layout = HomeLayout::new(home.clone(), cache.clone(), tmp.path().join("run"));

        std::fs::create_dir_all(&home).unwrap();
        std::fs::write(layout.layout_meta_path(), "{\"version\": 2}\n").unwrap();
        std::fs::create_dir_all(home.join("apps/data/demo")).unwrap();
        std::fs::write(home.join("apps/data/demo/state.txt"), b"ok").unwrap();
        std::fs::create_dir_all(home.join("apps/bins/demo")).unwrap();
        std::fs::write(home.join("apps/bins/demo/demo-bin"), b"elf").unwrap();
        std::fs::create_dir_all(home.join("apps/downloads")).unwrap();
        std::fs::write(home.join("apps/downloads/demo.tar.gz"), b"gz").unwrap();
        std::fs::create_dir_all(home.join("apps/runtime")).unwrap();
        std::fs::write(
            home.join("apps/registry.json"),
            r#"{"apps":{"demo":{"data_dir":"/x/apps/data/demo","binary_path":"/x/apps/bins/demo/demo-bin"}}}"#,
        )
        .unwrap();

        assert_eq!(layout.migrate_if_needed().unwrap(), 3);
        assert!(home.join("sandboxes/demo/data/state.txt").is_file());
        assert!(home.join("sandboxes/demo/ext-state/app/bin/demo-bin").is_file());
        assert!(cache.join("downloads/demo.tar.gz").is_file());
        assert!(!home.join("apps").exists());

        let reg = std::fs::read_to_string(home.join("sandboxes/app-registry.json")).unwrap();
        assert!(reg.contains("/x/sandboxes/demo/data"));
        assert!(reg.contains("/x/sandboxes/demo/ext-state/app/bin/demo-bin"));
    }
}
