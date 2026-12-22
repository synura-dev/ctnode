//! Rootless user-namespace UID/GID mapping (`/etc/subuid`, `/etc/subgid`, `newuidmap`/`newgidmap`)
//! and rootless directory cleanup helper for `CrunDirectDriver`.

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;

/// A single sub-ID range parsed from `/etc/subuid` or `/etc/subgid`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SubIdRange {
    pub start: u32,
    pub count: u32,
}

/// OCI runtime spec Linux ID mapping entry (`linux.uidMappings` / `linux.gidMappings`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct OciIdMapping {
    #[serde(rename = "containerID")]
    pub container_id: u32,
    #[serde(rename = "hostID")]
    pub host_id: u32,
    pub size: u32,
}

/// Result mode of UID/GID mapping resolution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IdMapMode {
    /// Full multi-UID mapping (`0 -> euid` + `1.. -> subuid`) backed by `newuidmap`/`newgidmap`.
    MultiUid,
    /// Fallback 1-1 mapping (`0 -> euid/egid`, `size: 1`) when subid ranges or helper binaries are missing.
    SingleUidFallback { reason: String },
}

/// Computed UID/GID mapping plan for an OCI container.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdMapPlan {
    pub mode: IdMapMode,
    pub uid_mappings: Vec<OciIdMapping>,
    pub gid_mappings: Vec<OciIdMapping>,
    pub newuidmap_bin: Option<PathBuf>,
    pub newgidmap_bin: Option<PathBuf>,
}

impl IdMapPlan {
    pub fn is_multi_uid(&self) -> bool {
        matches!(self.mode, IdMapMode::MultiUid)
    }

    pub fn oci_uid_mappings_json(&self) -> Value {
        json!(self.uid_mappings)
    }

    pub fn oci_gid_mappings_json(&self) -> Value {
        json!(self.gid_mappings)
    }

    /// Human-readable status line for `ctnode doctor`.
    pub fn doctor_line(&self) -> String {
        match &self.mode {
            IdMapMode::MultiUid => {
                let uid_count: u64 = self.uid_mappings.iter().map(|m| u64::from(m.size)).sum();
                let gid_count: u64 = self.gid_mappings.iter().map(|m| u64::from(m.size)).sum();
                format!(
                    "uidmap: ok (multi-uid: uids={uid_count}, gids={gid_count}, newuidmap={}, newgidmap={})",
                    self.newuidmap_bin
                        .as_deref()
                        .map(|p| p.display().to_string())
                        .unwrap_or_else(|| "none".into()),
                    self.newgidmap_bin
                        .as_deref()
                        .map(|p| p.display().to_string())
                        .unwrap_or_else(|| "none".into()),
                )
            }
            IdMapMode::SingleUidFallback { reason } => {
                format!("uidmap: warn (fallback 1-1 single-uid; multi-user DBs may fail): {reason}")
            }
        }
    }
}

/// Parse `/etc/subuid` or `/etc/subgid` content for ranges belonging to `user` or numeric `uid`.
pub fn parse_subid_ranges(content: &str, user: &str, uid: u32) -> Vec<SubIdRange> {
    let uid_str = uid.to_string();
    let mut out = Vec::new();
    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.split(':');
        let Some(who) = parts.next() else { continue };
        let Some(start_s) = parts.next() else { continue };
        let Some(count_s) = parts.next() else { continue };
        if who != user && who != uid_str {
            continue;
        }
        let Ok(start) = start_s.trim().parse::<u32>() else {
            continue;
        };
        let Ok(count) = count_s.trim().parse::<u32>() else {
            continue;
        };
        if count == 0 {
            continue;
        }
        out.push(SubIdRange { start, count });
    }
    out
}

fn find_binary(env_var: &str, fallbacks: &[&str], name: &str) -> Option<PathBuf> {
    if let Some(v) = std::env::var_os(env_var) {
        let p = PathBuf::from(v);
        if !p.as_os_str().is_empty() && p.is_file() {
            return Some(p);
        }
    }
    for fb in fallbacks {
        let p = PathBuf::from(fb);
        if p.is_file() {
            return Some(p);
        }
    }
    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let candidate = dir.join(name);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

/// Detect `newuidmap` binary via `CTNODE_NEWUIDMAP_BIN`, standard paths, or `PATH`.
pub fn detect_newuidmap_bin() -> Option<PathBuf> {
    find_binary(
        "CTNODE_NEWUIDMAP_BIN",
        &["/usr/bin/newuidmap", "/usr/local/bin/newuidmap"],
        "newuidmap",
    )
}

/// Detect `newgidmap` binary via `CTNODE_NEWGIDMAP_BIN`, standard paths, or `PATH`.
pub fn detect_newgidmap_bin() -> Option<PathBuf> {
    find_binary(
        "CTNODE_NEWGIDMAP_BIN",
        &["/usr/bin/newgidmap", "/usr/local/bin/newgidmap"],
        "newgidmap",
    )
}

fn subtract_interval(intervals: Vec<(u64, u64)>, cut_start: u64, cut_end: u64) -> Vec<(u64, u64)> {
    let mut out = Vec::with_capacity(intervals.len() + 1);
    for (s, e) in intervals {
        if cut_end <= s || cut_start >= e {
            out.push((s, e));
        } else {
            if s < cut_start {
                out.push((s, cut_start));
            }
            if cut_end < e {
                out.push((cut_end, e));
            }
        }
    }
    out
}

fn expand_mappings(host_root_id: u32, ranges: &[SubIdRange]) -> Vec<OciIdMapping> {
    let mut mappings = Vec::with_capacity(1 + ranges.len());
    mappings.push(OciIdMapping {
        container_id: 0,
        host_id: host_root_id,
        size: 1,
    });
    let mut mapped_host: Vec<(u64, u64)> = vec![(
        u64::from(host_root_id),
        u64::from(host_root_id) + 1,
    )];
    let mut next_container_id: u32 = 1;

    for r in ranges {
        if r.count == 0 {
            continue;
        }
        let clamped_host_count = r.count.min(u32::MAX.saturating_sub(r.start));
        if clamped_host_count == 0 {
            continue;
        }
        let mut pieces = vec![(
            u64::from(r.start),
            u64::from(r.start) + u64::from(clamped_host_count),
        )];
        for &(ms, me) in &mapped_host {
            pieces = subtract_interval(pieces, ms, me);
            if pieces.is_empty() {
                break;
            }
        }
        for (s, e) in pieces {
            let avail_c = u32::MAX.saturating_sub(next_container_id);
            if avail_c == 0 {
                return mappings;
            }
            let piece_len = (e - s).min(u64::from(avail_c)) as u32;
            if piece_len == 0 {
                continue;
            }
            mappings.push(OciIdMapping {
                container_id: next_container_id,
                host_id: s as u32,
                size: piece_len,
            });
            mapped_host.push((s, s + u64::from(piece_len)));
            next_container_id = next_container_id.saturating_add(piece_len);
        }
    }
    mappings
}

/// Pure builder for `IdMapPlan` (injected inputs for deterministic unit tests).
pub fn build_id_map_plan(
    euid: u32,
    egid: u32,
    user: &str,
    subuid_content: Option<&str>,
    subgid_content: Option<&str>,
    newuidmap_bin: Option<PathBuf>,
    newgidmap_bin: Option<PathBuf>,
) -> IdMapPlan {
    let subuids = subuid_content
        .map(|c| parse_subid_ranges(c, user, euid))
        .unwrap_or_default();
    let subgids = subgid_content
        .map(|c| parse_subid_ranges(c, user, euid))
        .unwrap_or_default();

    let mut missing = Vec::new();
    if newuidmap_bin.is_none() {
        missing.push("newuidmap binary not found".to_string());
    }
    if newgidmap_bin.is_none() {
        missing.push("newgidmap binary not found".to_string());
    }
    if subuids.is_empty() {
        missing.push(format!("no /etc/subuid range for {user} (uid {euid})"));
    }
    if subgids.is_empty() {
        missing.push(format!("no /etc/subgid range for {user} (uid {euid})"));
    }

    if missing.is_empty() {
        IdMapPlan {
            mode: IdMapMode::MultiUid,
            uid_mappings: expand_mappings(euid, &subuids),
            gid_mappings: expand_mappings(egid, &subgids),
            newuidmap_bin,
            newgidmap_bin,
        }
    } else {
        IdMapPlan {
            mode: IdMapMode::SingleUidFallback {
                reason: missing.join("; "),
            },
            uid_mappings: vec![OciIdMapping {
                container_id: 0,
                host_id: euid,
                size: 1,
            }],
            gid_mappings: vec![OciIdMapping {
                container_id: 0,
                host_id: egid,
                size: 1,
            }],
            newuidmap_bin,
            newgidmap_bin,
        }
    }
}

/// Detect the UID/GID mapping plan for the current process user.
pub fn detect_id_map_plan() -> IdMapPlan {
    let euid = unsafe { libc::geteuid() };
    let egid = unsafe { libc::getegid() };
    let user = crate::paths::resolve_user(
        std::env::var("USER").ok().as_deref(),
        std::env::var("LOGNAME").ok().as_deref(),
        euid,
    );
    let subuid = std::fs::read_to_string("/etc/subuid").ok();
    let subgid = std::fs::read_to_string("/etc/subgid").ok();
    build_id_map_plan(
        euid,
        egid,
        &user,
        subuid.as_deref(),
        subgid.as_deref(),
        detect_newuidmap_bin(),
        detect_newgidmap_bin(),
    )
}

/// Remove a directory tree, falling back to a rootless user-namespace `rm -rf` helper
/// (`unshare --user --map-auto` or `podman unshare`) if `std::fs::remove_dir_all` fails
/// with `PermissionDenied` (`EACCES`/`EPERM`) due to files owned by subordinate UIDs.
pub fn remove_dir_all_rootless(path: &Path) -> io::Result<()> {
    match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) if e.kind() != io::ErrorKind::PermissionDenied => return Err(e),
        _ => {}
    }

    let first_err = match std::fs::remove_dir_all(path) {
        Ok(()) => return Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => e,
        Err(e) => return Err(e),
    };

    // Attempt 1: util-linux `unshare --user --map-auto -- rm -rf -- <path>`
    if let Some(unshare) = find_binary(
        "CTNODE_UNSHARE_BIN",
        &["/usr/bin/unshare", "/usr/local/bin/unshare"],
        "unshare",
    ) {
        if let Ok(status) = Command::new(&unshare)
            .arg("--user")
            .arg("--map-auto")
            .arg("--")
            .arg("rm")
            .arg("-rf")
            .arg("--")
            .arg(path)
            .status()
        {
            if status.success() && !path.exists() {
                return Ok(());
            }
        }
    }

    // Attempt 2: `podman unshare -- rm -rf -- <path>`
    if let Some(podman) = find_binary(
        "CTNODE_PODMAN_BIN",
        &["/usr/bin/podman", "/usr/local/bin/podman"],
        "podman",
    ) {
        if let Ok(status) = Command::new(&podman)
            .arg("unshare")
            .arg("--")
            .arg("rm")
            .arg("-rf")
            .arg("--")
            .arg(path)
            .status()
        {
            if status.success() && !path.exists() {
                return Ok(());
            }
        }
    }

    Err(first_err)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_subid_matches_username_and_uid() {
        let content = "\
# comment
alice:100000:65536
bob:165536:65536
1000:231072:1000
alice:bad:100
alice:300000:0
";
        let ranges = parse_subid_ranges(content, "alice", 1000);
        assert_eq!(
            ranges,
            vec![
                SubIdRange {
                    start: 100000,
                    count: 65536
                },
                SubIdRange {
                    start: 231072,
                    count: 1000
                },
            ]
        );
    }

    #[test]
    fn build_plan_multi_uid_when_subid_and_helpers_present() {
        let plan = build_id_map_plan(
            1000,
            1000,
            "alice",
            Some("alice:100000:65536\n"),
            Some("alice:100000:65536\n"),
            Some(PathBuf::from("/usr/bin/newuidmap")),
            Some(PathBuf::from("/usr/bin/newgidmap")),
        );

        assert!(plan.is_multi_uid());
        assert_eq!(
            plan.uid_mappings,
            vec![
                OciIdMapping {
                    container_id: 0,
                    host_id: 1000,
                    size: 1
                },
                OciIdMapping {
                    container_id: 1,
                    host_id: 100000,
                    size: 65536
                },
            ]
        );
        assert_eq!(plan.gid_mappings, plan.uid_mappings);

        let j = plan.oci_uid_mappings_json();
        assert_eq!(j[0]["containerID"], 0);
        assert_eq!(j[0]["hostID"], 1000);
        assert_eq!(j[0]["size"], 1);
        assert_eq!(j[1]["containerID"], 1);
        assert_eq!(j[1]["hostID"], 100000);
        assert_eq!(j[1]["size"], 65536);

        assert!(plan.doctor_line().contains("uidmap: ok"));
    }

    #[test]
    fn build_plan_fallback_when_missing_subid_or_binary() {
        let plan = build_id_map_plan(
            1000,
            1001,
            "alice",
            None,
            Some("alice:100000:65536\n"),
            None,
            Some(PathBuf::from("/usr/bin/newgidmap")),
        );

        assert!(!plan.is_multi_uid());
        assert_eq!(
            plan.uid_mappings,
            vec![OciIdMapping {
                container_id: 0,
                host_id: 1000,
                size: 1
            }]
        );
        assert_eq!(
            plan.gid_mappings,
            vec![OciIdMapping {
                container_id: 0,
                host_id: 1001,
                size: 1
            }]
        );
        let line = plan.doctor_line();
        assert!(line.contains("uidmap: warn"));
        assert!(line.contains("newuidmap"));
        assert!(line.contains("/etc/subuid"));
    }

    #[test]
    fn expand_mappings_deduplicates_overlaps_excludes_euid_and_clamps_u32_max() {
        let ranges = vec![
            // Contains euid 1000 -> must split around 1000
            SubIdRange {
                start: 998,
                count: 5,
            },
            // Overlaps previous [998..1003) -> only [1003..1005) should remain
            SubIdRange {
                start: 1001,
                count: 4,
            },
            // Near u32::MAX -> must clamp to u32::MAX - start = 2
            SubIdRange {
                start: u32::MAX - 2,
                count: 100,
            },
        ];
        let mappings = expand_mappings(1000, &ranges);
        assert_eq!(
            mappings,
            vec![
                OciIdMapping {
                    container_id: 0,
                    host_id: 1000,
                    size: 1
                },
                OciIdMapping {
                    container_id: 1,
                    host_id: 998,
                    size: 2
                },
                OciIdMapping {
                    container_id: 3,
                    host_id: 1001,
                    size: 2
                },
                OciIdMapping {
                    container_id: 5,
                    host_id: 1003,
                    size: 2
                },
                OciIdMapping {
                    container_id: 7,
                    host_id: u32::MAX - 2,
                    size: 2
                },
            ]
        );
    }

    #[test]
    fn remove_dir_all_rootless_handles_normal_and_missing_dirs() {
        let tmp = tempfile::tempdir().unwrap();
        let target = tmp.path().join("vol");
        std::fs::create_dir_all(target.join("nested")).unwrap();
        std::fs::write(target.join("nested/file.txt"), b"hello").unwrap();

        remove_dir_all_rootless(&target).unwrap();
        assert!(!target.exists());

        // Idempotent on missing path
        remove_dir_all_rootless(&target).unwrap();
    }
}
