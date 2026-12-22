//! Standardized 3-layer directory layout for `ctnode` v2:
//! - Layer 1 (immutable shared store): `store/runtimes`, `store/blobs/sha256`, `store/packages`, `extensions`
//! - Layer 2 (per-sandbox persistent state): `sandboxes/<id>/{data,ext-state/<ext>,upper}`, `state.db`
//! - Layer 3 (cache & ephemeral runtime): `cache/{downloads,shaders/<driver>}`, `$XDG_RUNTIME_DIR/ctnode`

use anyhow::{bail, Result};
use std::path::{Path, PathBuf};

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
            self.packages_dir(),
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
        assert!(layout.packages_dir().is_dir());
        assert!(layout.downloads_dir().is_dir());
        assert!(layout.runtime_dir().is_dir());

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
}
