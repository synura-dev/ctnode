//! Pull-through package cache: shared types contract (spec 2026-12-02-pkg-cache-design.md §3-§6).
pub mod metrics;
pub mod rewrite;
pub mod routes;
pub mod server;
pub mod store;
pub mod upstream;
pub mod verify;

pub use server::serve_bound;

use serde::Deserialize;

// Host upstream: nguồn duy nhất cho routes, rewrite, upstream.
pub const NPM_HOST: &str = "registry.npmjs.org";
pub const PYPI_HOST: &str = "pypi.org";
pub const PYFILES_HOST: &str = "files.pythonhosted.org";
pub const CRATES_INDEX_HOST: &str = "index.crates.io";
pub const CRATES_DL_HOST: &str = "static.crates.io";
pub const NODE_HOST: &str = "nodejs.org";
pub const PBS_HOST: &str = "github.com";
pub const APT_HOST: &str = "deb.debian.org";
pub const APT_SEC_HOST: &str = "security.debian.org";
pub const GOPROXY_HOST: &str = "proxy.golang.org";
/// GitHub release asset redirect (chỉ route pbs).
pub const GH_ASSET_HOSTS: [&str; 2] = [
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
];

/// Host (cổng 443) upstream được chạm tới (gồm redirect) cho một registry.
pub fn allow_hosts(reg: Registry) -> Vec<String> {
    let v: &[&str] = match reg {
        Registry::Npm => &[NPM_HOST],
        Registry::Pypi => &[PYPI_HOST, PYFILES_HOST],
        Registry::Crates => &[CRATES_INDEX_HOST, CRATES_DL_HOST],
        Registry::Node => &[NODE_HOST],
        Registry::Pbs => &[PBS_HOST, GH_ASSET_HOSTS[0], GH_ASSET_HOSTS[1]],
        Registry::Apt => &[APT_HOST, APT_SEC_HOST],
        Registry::Go => &[GOPROXY_HOST],
    };
    v.iter().map(|s| s.to_string()).collect()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Registry {
    Npm,
    Pypi,
    Crates,
    Node,
    Pbs,
    Apt,
    Go,
}

impl Registry {
    /// Tên dùng cho log/metrics và cho `PkgCacheCfg::routes`.
    pub fn as_str(&self) -> &'static str {
        match self {
            Registry::Npm => "npm",
            Registry::Pypi => "pypi",
            Registry::Crates => "crates",
            Registry::Node => "node",
            Registry::Pbs => "pbs",
            Registry::Apt => "apt",
            Registry::Go => "go",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Class {
    Meta { ttl_secs: u64 },
    Blob,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerifyHint {
    None,
    NpmIntegrity { pkg: String, file: String },
    PypiFile { filename: String },
    CrateCksum { name: String, vers: String },
    NodeShasums { version: String, file: String },
    PbsSums { tag: String, asset: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Route {
    pub reg: Registry,
    pub upstream: url::Url,
    pub class: Class,
    pub verify: VerifyHint,
    /// Biến thể Accept đã chuẩn hoá; "" nếu không có.
    pub variant: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RouteErr {
    NotFound,
    Method,
    Redirect(String),
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, default)]
pub struct PkgCacheCfg {
    pub enabled: bool,
    pub port: u16,
    pub dir: String,
    pub max_bytes: u64,
    pub min_free_pct: u8,
    pub max_object_bytes: u64,
    pub max_meta_bytes: u64,
    pub max_upstream: usize,
    pub routes: Vec<String>,
}

impl Default for PkgCacheCfg {
    fn default() -> Self {
        Self {
            enabled: true,
            port: 3129,
            dir: "/var/lib/containers/ctnode/pkgcache".into(),
            max_bytes: 10 * 1024 * 1024 * 1024,
            min_free_pct: 10,
            max_object_bytes: 1024 * 1024 * 1024,
            max_meta_bytes: 128 * 1024 * 1024,
            max_upstream: 32,
            routes: ["npm", "pypi", "crates", "node", "pbs", "apt", "go"]
                .map(String::from)
                .to_vec(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn cfg_defaults() {
        let c = PkgCacheCfg::default();
        assert!(c.enabled);
        assert_eq!(c.port, 3129);
        assert_eq!(c.max_bytes, 10 * 1024 * 1024 * 1024);
        assert_eq!(c.routes.len(), 7);
        assert_eq!(Registry::Apt.as_str(), "apt");
        assert_eq!(Registry::Go.as_str(), "go");
    }
}
