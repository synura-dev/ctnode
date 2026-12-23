//! Direct operational helpers for `CrunDirectDriver`:
//! - cgroup v2 stats reader (`/proc/<pid>/cgroup` + `/sys/fs/cgroup/...`)
//! - safe directory disk usage calculator (no symlink traversal)
//! - `console.log` tail reader
//! - `/data` volume snapshot & restore (tar + gzip, with zstd decode fallback)
//! - safe tar extraction (`archive_put_tar`) with path traversal & symlink escape guards
//! - `XferStore` for `xfer_put_*` / `xfer_get_*` / `xfer_close` directly on `bundle/work/`

use ctcommon::runtime::{RtError, RtResult};
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use flate2::Compression;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

/// Default maximum unpacked bytes for `archive_put_tar` (256 MiB).
pub const DEFAULT_ARCHIVE_MAX_BYTES: u64 = 256 * 1024 * 1024;
/// Default maximum bytes for snapshot/restore when caller passes 0 (512 MiB).
pub const DEFAULT_SNAPSHOT_MAX_BYTES: u64 = 512 * 1024 * 1024;
/// Maximum bytes read from the tail of `console.log` (4 MiB).
const MAX_LOG_READ_BYTES: u64 = 4 * 1024 * 1024;
/// Maximum concurrent `XferStore` sessions.
const MAX_XFER_SESSIONS: usize = 64;
/// Idle TTL for `XferStore` sessions before sweeping.
const XFER_SESSION_TTL: std::time::Duration = std::time::Duration::from_secs(30 * 60);

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

// ---------------------------------------------------------------------------
// 1. Cgroup v2 stats
// ---------------------------------------------------------------------------

/// Parse a cgroup v2 directory (`memory.current`, `memory.max`, `cpu.stat`, `pids.current`)
/// into a JSON stats object.
pub fn read_cgroup_stats_from_dir(cg_dir: &Path, pid: u32, id: &str) -> Value {
    let mem_current = read_u64_file(&cg_dir.join("memory.current"));
    let mem_max_raw = fs::read_to_string(cg_dir.join("memory.max")).ok();
    let mem_limit = mem_max_raw
        .as_deref()
        .map(str::trim)
        .and_then(|s| if s == "max" { None } else { s.parse::<u64>().ok() });
    let pids_current = read_u64_file(&cg_dir.join("pids.current"));

    let mut cpu_usage_usec: Option<u64> = None;
    let mut cpu_user_usec: Option<u64> = None;
    let mut cpu_system_usec: Option<u64> = None;
    let mut nr_throttled: Option<u64> = None;
    let mut throttled_usec: Option<u64> = None;

    if let Ok(cpu_stat) = fs::read_to_string(cg_dir.join("cpu.stat")) {
        for line in cpu_stat.lines() {
            let mut parts = line.split_whitespace();
            let (Some(k), Some(v)) = (parts.next(), parts.next()) else {
                continue;
            };
            let Ok(val) = v.parse::<u64>() else {
                continue;
            };
            match k {
                "usage_usec" => cpu_usage_usec = Some(val),
                "user_usec" => cpu_user_usec = Some(val),
                "system_usec" => cpu_system_usec = Some(val),
                "nr_throttled" => nr_throttled = Some(val),
                "throttled_usec" => throttled_usec = Some(val),
                _ => {}
            }
        }
    }

    let available = mem_current.is_some() || cpu_usage_usec.is_some() || pids_current.is_some();

    json!({
        "id": id,
        "pid": pid,
        "available": available,
        "memory_usage": mem_current.unwrap_or(0),
        "memory_limit": mem_limit,
        "pids_current": pids_current.unwrap_or(0),
        "cpu_usage_usec": cpu_usage_usec.unwrap_or(0),
        "cpu_user_usec": cpu_user_usec.unwrap_or(0),
        "cpu_system_usec": cpu_system_usec.unwrap_or(0),
        "cpu_nr_throttled": nr_throttled.unwrap_or(0),
        "cpu_throttled_usec": throttled_usec.unwrap_or(0),
    })
}

/// Read cgroup v2 stats for a container process `pid` by inspecting `/proc/<pid>/cgroup`.
/// Falls back cleanly to a zeroed JSON object with `"available": false` if unreadable.
pub fn read_cgroup_stats(pid: u32, id: &str) -> Value {
    if pid == 0 {
        return empty_stats(pid, id);
    }
    let proc_cg = PathBuf::from(format!("/proc/{pid}/cgroup"));
    let Ok(content) = fs::read_to_string(&proc_cg) else {
        return empty_stats(pid, id);
    };
    let Some(rel) = parse_cgroup_v2_path(&content) else {
        return empty_stats(pid, id);
    };
    let cg_dir = Path::new("/sys/fs/cgroup").join(rel.trim_start_matches('/'));
    if !cg_dir.is_dir() {
        return empty_stats(pid, id);
    }
    read_cgroup_stats_from_dir(&cg_dir, pid, id)
}

fn parse_cgroup_v2_path(proc_cgroup: &str) -> Option<&str> {
    for line in proc_cgroup.lines() {
        if let Some(rest) = line.strip_prefix("0::") {
            let trimmed = rest.trim();
            if !trimmed.is_empty() {
                return Some(trimmed);
            }
        }
    }
    None
}

fn read_u64_file(path: &Path) -> Option<u64> {
    fs::read_to_string(path).ok()?.trim().parse::<u64>().ok()
}

fn empty_stats(pid: u32, id: &str) -> Value {
    json!({
        "id": id,
        "pid": pid,
        "available": false,
        "memory_usage": 0,
        "memory_limit": Value::Null,
        "pids_current": 0,
        "cpu_usage_usec": 0,
        "cpu_user_usec": 0,
        "cpu_system_usec": 0,
        "cpu_nr_throttled": 0,
        "cpu_throttled_usec": 0,
    })
}

// ---------------------------------------------------------------------------
// 3. Log tailing
// ---------------------------------------------------------------------------

/// Read `path` (capped to the last `MAX_LOG_READ_BYTES`) and return the last `tail` lines if `tail` is `Some(n)`.
pub fn tail_log_bytes(path: &Path, tail: Option<usize>) -> io::Result<Vec<u8>> {
    let mut f = File::open(path)?;
    let len = f.metadata()?.len();
    if len > MAX_LOG_READ_BYTES {
        f.seek(SeekFrom::Start(len - MAX_LOG_READ_BYTES))?;
    }
    let mut data = Vec::with_capacity(len.min(MAX_LOG_READ_BYTES) as usize);
    f.take(MAX_LOG_READ_BYTES).read_to_end(&mut data)?;
    Ok(last_lines(data, tail))
}

/// The last `tail` lines of `data` (None = all of it).
fn last_lines(data: Vec<u8>, tail: Option<usize>) -> Vec<u8> {
    let Some(n) = tail else {
        return data;
    };
    if n == 0 || data.is_empty() {
        return Vec::new();
    }

    // Walk backwards counting '\n'. Ignore a single trailing '\n' so `tail=1`
    // on "a\nb\n" returns "b\n".
    let end = if data.last() == Some(&b'\n') {
        data.len() - 1
    } else {
        data.len()
    };
    let mut newlines = 0usize;
    let mut start = 0usize;
    for i in (0..end).rev() {
        if data[i] == b'\n' {
            newlines += 1;
            if newlines == n {
                start = i + 1;
                break;
            }
        }
    }
    data[start..].to_vec()
}

/// Where `rotate_log` keeps the previous part of `path`.
fn rotated(path: &Path) -> PathBuf {
    path.with_extension("log.1")
}

/// Copy-truncate of a log its writer holds open with O_APPEND: once over `cap` bytes, the last `cap` bytes
/// replace the one old copy and the file restarts empty. It is emptied even when the copy fails (full disk).
pub fn rotate_log(path: &Path, cap: u64) -> io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let opened = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path);
    let mut f = match opened {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    let len = f.metadata()?.len();
    if len <= cap {
        return Ok(());
    }
    let tmp = path.with_extension("log.tmp");
    let copied = (|| {
        f.seek(SeekFrom::Start(len - cap))?;
        io::copy(&mut (&mut f).take(cap), &mut File::create(&tmp)?)?;
        fs::rename(&tmp, rotated(path))
    })();
    if copied.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    f.set_len(0)?;
    copied
}

/// `tail_log_bytes` over the old copy followed by the live log.
pub fn tail_rotated_log(path: &Path, tail: Option<usize>) -> io::Result<Vec<u8>> {
    let live = tail_log_bytes(path, None)?;
    let mut data = match tail_log_bytes(&rotated(path), None) {
        Ok(old) => old,
        Err(e) if e.kind() == io::ErrorKind::NotFound => Vec::new(),
        Err(e) => return Err(e),
    };
    let keep = (MAX_LOG_READ_BYTES as usize).saturating_sub(live.len());
    data.drain(..data.len().saturating_sub(keep));
    data.extend(live);
    Ok(last_lines(data, tail))
}

// ---------------------------------------------------------------------------
// 4. Safe tar extraction & volume snapshot/restore
// ---------------------------------------------------------------------------

/// Validate a relative path from an archive or transfer request:
/// rejects empty paths, absolute paths, prefixes, and `..` components.
fn sanitize_rel_path(raw: &Path) -> RtResult<PathBuf> {
    let mut clean = PathBuf::new();
    for comp in raw.components() {
        match comp {
            Component::Normal(c) => clean.push(c),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(RtError::Rejected(format!(
                    "path traversal rejected: {}",
                    raw.display()
                )));
            }
        }
    }
    Ok(clean)
}

/// Ensure `target` lies strictly within `canon_root` and no existing ancestor
/// inside `canon_root` is a symlink (checked via `symlink_metadata`, never following symlinks).
fn verify_within_root(canon_root: &Path, target: &Path) -> RtResult<()> {
    let rel = target.strip_prefix(canon_root).map_err(|_| {
        RtError::Rejected(format!("path escapes root: {}", target.display()))
    })?;
    let comps: Vec<_> = rel.components().collect();
    let mut cur = canon_root.to_path_buf();
    for (idx, comp) in comps.iter().enumerate() {
        match comp {
            Component::Normal(c) => cur.push(c),
            Component::CurDir => continue,
            _ => {
                return Err(RtError::Rejected(format!(
                    "path traversal rejected: {}",
                    target.display()
                )));
            }
        }
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() && idx + 1 < comps.len() {
                    return Err(RtError::Rejected(format!(
                        "symlink ancestor rejected: {}",
                        cur.display()
                    )));
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => break,
            Err(e) => {
                return Err(RtError::Other(format!("stat {}: {e}", cur.display())));
            }
        }
    }
    Ok(())
}

/// Normalize a logical path (resolving `.` and `..`) without touching the filesystem.
fn normalize_lexical(path: &Path) -> Option<PathBuf> {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(_) | Component::RootDir => out.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::Normal(c) => out.push(c),
            Component::ParentDir => {
                if !out.pop() {
                    return None;
                }
            }
        }
    }
    Some(out)
}

/// Safely extract a tar stream into `dest_dir`, blocking `..`, absolute paths,
/// symlink/hardlink escapes, special device nodes, and enforcing `max_bytes`.
fn unpack_tar_safe<R: Read>(reader: R, dest_dir: &Path, max_bytes: u64) -> RtResult<u64> {
    fs::create_dir_all(dest_dir)
        .map_err(|e| RtError::Other(format!("create dest dir {}: {e}", dest_dir.display())))?;
    let canon_root = fs::canonicalize(dest_dir)
        .map_err(|e| RtError::Other(format!("canonicalize dest dir {}: {e}", dest_dir.display())))?;

    let mut archive = tar::Archive::new(reader);
    let entries = archive
        .entries()
        .map_err(|e| RtError::Rejected(format!("invalid tar archive: {e}")))?;

    let mut total_unpacked: u64 = 0;

    for entry_res in entries {
        let mut entry =
            entry_res.map_err(|e| RtError::Rejected(format!("invalid tar entry: {e}")))?;
        let entry_path = entry
            .path()
            .map_err(|e| RtError::Rejected(format!("invalid tar entry path: {e}")))?
            .into_owned();
        let rel = sanitize_rel_path(&entry_path)?;
        if rel.as_os_str().is_empty() {
            continue;
        }

        let target = canon_root.join(&rel);
        verify_within_root(&canon_root, &target)?;

        let entry_type = entry.header().entry_type();
        match entry_type {
            tar::EntryType::Directory => {
                if let Ok(m) = fs::symlink_metadata(&target) {
                    if m.file_type().is_symlink() {
                        return Err(RtError::Rejected(format!(
                            "directory entry collides with symlink: {}",
                            rel.display()
                        )));
                    }
                }
                fs::create_dir_all(&target).map_err(|e| {
                    RtError::Other(format!("create dir {}: {e}", target.display()))
                })?;
            }
            tar::EntryType::Regular | tar::EntryType::Continuous => {
                let size = entry.size();
                if max_bytes > 0 && total_unpacked.saturating_add(size) > max_bytes {
                    return Err(RtError::Rejected(format!(
                        "archive exceeds max unpacked size ({max_bytes} bytes)"
                    )));
                }
                if let Some(parent) = target.parent() {
                    fs::create_dir_all(parent).map_err(|e| {
                        RtError::Other(format!("create parent {}: {e}", parent.display()))
                    })?;
                    verify_within_root(&canon_root, parent)?;
                }
                // Remove existing symlink at target to avoid writing through it.
                if let Ok(m) = fs::symlink_metadata(&target) {
                    if m.file_type().is_symlink() {
                        let _ = fs::remove_file(&target);
                    }
                }
                let mut out = File::create(&target).map_err(|e| {
                    RtError::Other(format!("create file {}: {e}", target.display()))
                })?;
                let mut written: u64 = 0;
                let mut buf = [0u8; 16 * 1024];
                loop {
                    let n = entry.read(&mut buf).map_err(|e| {
                        RtError::Rejected(format!("read tar entry {}: {e}", rel.display()))
                    })?;
                    if n == 0 {
                        break;
                    }
                    written = written.saturating_add(n as u64);
                    total_unpacked = total_unpacked.saturating_add(n as u64);
                    if max_bytes > 0 && total_unpacked > max_bytes {
                        let _ = fs::remove_file(&target);
                        return Err(RtError::Rejected(format!(
                            "archive exceeds max unpacked size ({max_bytes} bytes)"
                        )));
                    }
                    out.write_all(&buf[..n]).map_err(|e| {
                        RtError::Other(format!("write file {}: {e}", target.display()))
                    })?;
                }
                let _ = written;
                #[cfg(unix)]
                if let Ok(mode) = entry.header().mode() {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = fs::set_permissions(&target, fs::Permissions::from_mode(mode & 0o777));
                }
            }
            tar::EntryType::Symlink => {
                let link_name = entry
                    .link_name()
                    .map_err(|e| RtError::Rejected(format!("invalid symlink target: {e}")))?
                    .ok_or_else(|| RtError::Rejected("symlink missing target".into()))?
                    .into_owned();
                if link_name.is_absolute() {
                    return Err(RtError::Rejected(format!(
                        "absolute symlink rejected: {}",
                        link_name.display()
                    )));
                }
                let parent = target.parent().unwrap_or(&canon_root);
                let resolved = normalize_lexical(&parent.join(&link_name)).ok_or_else(|| {
                    RtError::Rejected(format!(
                        "symlink escapes root: {}",
                        link_name.display()
                    ))
                })?;
                if !resolved.starts_with(&canon_root) {
                    return Err(RtError::Rejected(format!(
                        "symlink escapes root: {}",
                        link_name.display()
                    )));
                }
                fs::create_dir_all(parent).map_err(|e| {
                    RtError::Other(format!("create parent {}: {e}", parent.display()))
                })?;
                verify_within_root(&canon_root, parent)?;
                if fs::symlink_metadata(&target).is_ok() {
                    let _ = fs::remove_file(&target);
                }
                #[cfg(unix)]
                std::os::unix::fs::symlink(&link_name, &target).map_err(|e| {
                    RtError::Other(format!("create symlink {}: {e}", target.display()))
                })?;
            }
            tar::EntryType::Link => {
                let link_name = entry
                    .link_name()
                    .map_err(|e| RtError::Rejected(format!("invalid hardlink target: {e}")))?
                    .ok_or_else(|| RtError::Rejected("hardlink missing target".into()))?
                    .into_owned();
                let link_rel = sanitize_rel_path(&link_name)?;
                let link_target = canon_root.join(&link_rel);
                verify_within_root(&canon_root, &link_target)?;
                if let Some(parent) = target.parent() {
                    fs::create_dir_all(parent).map_err(|e| {
                        RtError::Other(format!("create parent {}: {e}", parent.display()))
                    })?;
                    verify_within_root(&canon_root, parent)?;
                }
                if fs::symlink_metadata(&target).is_ok() {
                    let _ = fs::remove_file(&target);
                }
                fs::hard_link(&link_target, &target).map_err(|e| {
                    RtError::Other(format!("create hardlink {}: {e}", target.display()))
                })?;
            }
            tar::EntryType::GNULongName
            | tar::EntryType::GNULongLink
            | tar::EntryType::XHeader
            | tar::EntryType::XGlobalHeader => {}
            other => {
                return Err(RtError::Rejected(format!(
                    "unsupported tar entry type: {other:?}"
                )));
            }
        }
    }

    Ok(total_unpacked)
}

/// Safely unpack raw tar bytes into `dest_dir` with `DEFAULT_ARCHIVE_MAX_BYTES` cap.
pub fn archive_put_tar(dest_dir: &Path, tar_bytes: &[u8]) -> RtResult<u64> {
    archive_put_tar_capped(dest_dir, tar_bytes, DEFAULT_ARCHIVE_MAX_BYTES)
}

/// Safely unpack raw tar bytes into `dest_dir` with an explicit byte cap.
pub fn archive_put_tar_capped(dest_dir: &Path, tar_bytes: &[u8], max_bytes: u64) -> RtResult<u64> {
    unpack_tar_safe(tar_bytes, dest_dir, max_bytes)
}

struct CappedWriter {
    inner: Vec<u8>,
    max: u64,
    exceeded: bool,
}

impl Write for CappedWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.inner.len() as u64 + buf.len() as u64 > self.max {
            self.exceeded = true;
            return Err(io::Error::other("snapshot exceeds max size"));
        }
        self.inner.extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Snapshot a `/data` volume directory into a compressed tar archive (gzip via `flate2`,
/// since `ruzstd` is decoder-only). Enforces `max_bytes` (or `DEFAULT_SNAPSHOT_MAX_BYTES` if 0)
/// incrementally while compressing.
pub fn data_snapshot_tar_zstd(data_dir: &Path, max_bytes: u64) -> RtResult<Vec<u8>> {
    if !data_dir.is_dir() {
        return Err(RtError::NotFound);
    }
    let effective_max = if max_bytes == 0 {
        DEFAULT_SNAPSHOT_MAX_BYTES
    } else {
        max_bytes
    };
    let writer = CappedWriter {
        inner: Vec::new(),
        max: effective_max,
        exceeded: false,
    };
    let encoder = GzEncoder::new(writer, Compression::fast());
    let mut builder = tar::Builder::new(encoder);
    builder.follow_symlinks(false);
    if let Err(e) = builder.append_dir_all(".", data_dir) {
        if e.to_string().contains("snapshot exceeds max size") {
            return Err(RtError::Rejected(format!(
                "snapshot exceeds max size ({effective_max})"
            )));
        }
        return Err(RtError::Other(format!("snapshot tar pack: {e}")));
    }
    let encoder = builder.into_inner().map_err(|e| {
        if e.to_string().contains("snapshot exceeds max size") {
            RtError::Rejected(format!("snapshot exceeds max size ({effective_max})"))
        } else {
            RtError::Other(format!("snapshot tar finish: {e}"))
        }
    })?;
    let capped = encoder.finish().map_err(|e| {
        if e.to_string().contains("snapshot exceeds max size") {
            RtError::Rejected(format!("snapshot exceeds max size ({effective_max})"))
        } else {
            RtError::Other(format!("snapshot gzip finish: {e}"))
        }
    })?;
    if capped.exceeded || capped.inner.len() as u64 > effective_max {
        return Err(RtError::Rejected(format!(
            "snapshot exceeds max size ({} > {effective_max})",
            capped.inner.len()
        )));
    }
    Ok(capped.inner)
}

/// Restore a `/data` volume directory from a compressed tar archive (supports gzip and zstd).
/// Unpacks into a sibling temp directory and swaps atomically so `data_dir` is never corrupted
/// on mid-stream error. Blocks path traversal and symlink escapes, and enforces `unpacked_max`
/// (defaulting to `DEFAULT_SNAPSHOT_MAX_BYTES` if 0).
pub fn data_restore_tar_zstd(
    data_dir: &Path,
    archive_bytes: &[u8],
    unpacked_max: u64,
) -> RtResult<u64> {
    let effective_max = if unpacked_max == 0 {
        DEFAULT_SNAPSHOT_MAX_BYTES
    } else {
        unpacked_max
    };
    let Some(parent) = data_dir.parent() else {
        return Err(RtError::Rejected("data_dir has no parent".into()));
    };
    fs::create_dir_all(parent)
        .map_err(|e| RtError::Other(format!("create data parent {}: {e}", parent.display())))?;
    let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp_dir = parent.join(format!(".restore.{}.{seq}.tmp", std::process::id()));
    let backup_dir = parent.join(format!(".restore.{}.{seq}.bak", std::process::id()));

    let unpack_res = if archive_bytes.len() >= 4 && archive_bytes[..4] == [0x28, 0xB5, 0x2F, 0xFD] {
        let dec = ruzstd::decoding::StreamingDecoder::new(archive_bytes)
            .map_err(|e| RtError::Rejected(format!("invalid zstd stream: {e}")))?;
        unpack_tar_safe(dec, &tmp_dir, effective_max)
    } else {
        let dec = GzDecoder::new(archive_bytes);
        unpack_tar_safe(dec, &tmp_dir, effective_max)
    };

    let unpacked = match unpack_res {
        Ok(n) => n,
        Err(e) => {
            let _ = fs::remove_dir_all(&tmp_dir);
            return Err(e);
        }
    };

    let had_existing = fs::symlink_metadata(data_dir).is_ok();
    if had_existing {
        if let Err(e) = fs::rename(data_dir, &backup_dir) {
            let _ = fs::remove_dir_all(&tmp_dir);
            return Err(RtError::Other(format!("move old data_dir aside: {e}")));
        }
    }
    if let Err(e) = fs::rename(&tmp_dir, data_dir) {
        if had_existing {
            let _ = fs::rename(&backup_dir, data_dir);
        }
        let _ = fs::remove_dir_all(&tmp_dir);
        return Err(RtError::Other(format!("swap restored data_dir: {e}")));
    }
    if had_existing {
        let _ = fs::remove_dir_all(&backup_dir);
    }
    Ok(unpacked)
}

// ---------------------------------------------------------------------------
// 5. XferStore (direct file/archive transfer on bundle/work/)
// ---------------------------------------------------------------------------

struct PutSession {
    tmp_path: PathBuf,
    next_seq: u32,
    written: u64,
    max: u64,
    last_active: std::time::Instant,
}

struct GetSession {
    path: PathBuf,
    size: u64,
    delete_on_close: bool,
    last_active: std::time::Instant,
}

enum XferSession {
    Put(PutSession),
    Get(GetSession),
}

impl XferSession {
    fn is_expired(&self, now: std::time::Instant) -> bool {
        let t = match self {
            XferSession::Put(s) => s.last_active,
            XferSession::Get(s) => s.last_active,
        };
        now.saturating_duration_since(t) > XFER_SESSION_TTL
    }

    fn cleanup(&self) {
        match self {
            XferSession::Put(s) => {
                let _ = fs::remove_file(&s.tmp_path);
            }
            XferSession::Get(s) => {
                if s.delete_on_close {
                    let _ = fs::remove_file(&s.path);
                }
            }
        }
    }
}

/// In-memory table of active `xfer_put_*` / `xfer_get_*` sessions for `CrunDirectDriver`,
/// staging temporary files in `staging_dir` and committing atomically into `bundle/work/`.
pub struct XferStore {
    staging_dir: PathBuf,
    sessions: Mutex<HashMap<String, XferSession>>,
}

impl XferStore {
    pub fn new(staging_dir: PathBuf) -> Self {
        Self {
            staging_dir,
            sessions: Mutex::new(HashMap::new()),
        }
    }

    fn sweep_expired(map: &mut HashMap<String, XferSession>) {
        let now = std::time::Instant::now();
        let expired: Vec<String> = map
            .iter()
            .filter(|(_, s)| s.is_expired(now))
            .map(|(k, _)| k.clone())
            .collect();
        for k in expired {
            if let Some(s) = map.remove(&k) {
                s.cleanup();
            }
        }
    }

    fn next_tmp_path(&self, prefix: &str) -> RtResult<PathBuf> {
        fs::create_dir_all(&self.staging_dir).map_err(|e| {
            RtError::Other(format!(
                "create xfer staging dir {}: {e}",
                self.staging_dir.display()
            ))
        })?;
        let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        Ok(self
            .staging_dir
            .join(format!(".{prefix}.{}.{seq}.tmp", std::process::id())))
    }

    /// Resolve `rel_path` strictly inside `work_dir` (blocking `..`, absolute paths, symlink escapes).
    fn resolve_work_path(work_dir: &Path, rel_path: &str) -> RtResult<(PathBuf, PathBuf)> {
        fs::create_dir_all(work_dir)
            .map_err(|e| RtError::Other(format!("create work_dir {}: {e}", work_dir.display())))?;
        let canon_work = fs::canonicalize(work_dir).map_err(|e| {
            RtError::Other(format!("canonicalize work_dir {}: {e}", work_dir.display()))
        })?;
        let trimmed = rel_path.trim_start_matches('/');
        let rel = sanitize_rel_path(Path::new(trimmed))?;
        let target = if rel.as_os_str().is_empty() {
            canon_work.clone()
        } else {
            canon_work.join(&rel)
        };
        verify_within_root(&canon_work, &target)?;
        Ok((canon_work, target))
    }

    pub fn put_open(&self, xfer: &str, max: u64) -> RtResult<()> {
        if xfer.is_empty() {
            return Err(RtError::Rejected("empty xfer id".into()));
        }
        let tmp_path = self.next_tmp_path("put")?;
        File::create(&tmp_path)
            .map_err(|e| RtError::Other(format!("create xfer tmp {}: {e}", tmp_path.display())))?;
        let mut map = self.sessions.lock().unwrap();
        Self::sweep_expired(&mut map);
        if map.len() >= MAX_XFER_SESSIONS {
            let _ = fs::remove_file(&tmp_path);
            return Err(RtError::Rejected("too many active xfer sessions".into()));
        }
        if map.contains_key(xfer) {
            let _ = fs::remove_file(&tmp_path);
            return Err(RtError::Rejected(format!("xfer already open: {xfer}")));
        }
        map.insert(
            xfer.to_string(),
            XferSession::Put(PutSession {
                tmp_path,
                next_seq: 0,
                written: 0,
                max,
                last_active: std::time::Instant::now(),
            }),
        );
        Ok(())
    }

    pub fn put_chunk(&self, xfer: &str, seq: u32, data: &[u8]) -> RtResult<()> {
        let mut map = self.sessions.lock().unwrap();
        let Some(XferSession::Put(sess)) = map.get_mut(xfer) else {
            return Err(RtError::NotFound);
        };
        if seq != sess.next_seq {
            return Err(RtError::Rejected(format!(
                "xfer chunk out of order: expected {}, got {seq}",
                sess.next_seq
            )));
        }
        let new_total = sess.written.saturating_add(data.len() as u64);
        if sess.max > 0 && new_total > sess.max {
            let max = sess.max;
            if let Some(s) = map.remove(xfer) {
                s.cleanup();
            }
            return Err(RtError::Rejected(format!(
                "xfer exceeds max size ({new_total} > {max})"
            )));
        }
        let write_res = OpenOptions::new()
            .append(true)
            .open(&sess.tmp_path)
            .and_then(|mut f| f.write_all(data));
        if let Err(e) = write_res {
            if let Some(s) = map.remove(xfer) {
                s.cleanup();
            }
            return Err(RtError::Other(format!("write xfer chunk: {e}")));
        }
        sess.written = new_total;
        sess.next_seq = sess.next_seq.saturating_add(1);
        sess.last_active = std::time::Instant::now();
        Ok(())
    }

    pub fn put_commit(
        &self,
        xfer: &str,
        work_dir: &Path,
        rel_path: &str,
        archive: bool,
        unpacked_max: u64,
    ) -> RtResult<(u64, u64)> {
        let sess = {
            let mut map = self.sessions.lock().unwrap();
            match map.remove(xfer) {
                Some(XferSession::Put(s)) => s,
                Some(other) => {
                    map.insert(xfer.to_string(), other);
                    return Err(RtError::Rejected("xfer is not a put session".into()));
                }
                None => return Err(RtError::NotFound),
            }
        };

        let result = (|| -> RtResult<(u64, u64)> {
            let (canon_work, target) = Self::resolve_work_path(work_dir, rel_path)?;
            if archive {
                let f = File::open(&sess.tmp_path)
                    .map_err(|e| RtError::Other(format!("open xfer tmp: {e}")))?;
                let unpacked = unpack_tar_safe(f, &target, unpacked_max)?;
                Ok((sess.written, unpacked))
            } else {
                if target == canon_work {
                    return Err(RtError::Rejected("cannot overwrite work root as file".into()));
                }
                if let Some(parent) = target.parent() {
                    fs::create_dir_all(parent).map_err(|e| {
                        RtError::Other(format!("create parent {}: {e}", parent.display()))
                    })?;
                    verify_within_root(&canon_work, parent)?;
                }
                // Atomic rename into target: if staging_dir is on another filesystem,
                // copy to a sibling temp file in target's parent and rename atomically.
                match fs::rename(&sess.tmp_path, &target) {
                    Ok(()) => Ok((sess.written, sess.written)),
                    Err(_) => {
                        let parent = target.parent().unwrap_or(&canon_work);
                        let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
                        let sibling =
                            parent.join(format!(".xfer.commit.{}.{seq}.tmp", std::process::id()));
                        fs::copy(&sess.tmp_path, &sibling).map_err(|e| {
                            let _ = fs::remove_file(&sibling);
                            RtError::Other(format!("copy xfer tmp to work: {e}"))
                        })?;
                        fs::rename(&sibling, &target).map_err(|e| {
                            let _ = fs::remove_file(&sibling);
                            RtError::Other(format!("atomic rename xfer target: {e}"))
                        })?;
                        Ok((sess.written, sess.written))
                    }
                }
            }
        })();

        let _ = fs::remove_file(&sess.tmp_path);
        result
    }

    pub fn get_open(
        &self,
        xfer: &str,
        work_dir: &Path,
        rel_path: &str,
        archive: bool,
        max: u64,
    ) -> RtResult<u64> {
        if xfer.is_empty() {
            return Err(RtError::Rejected("empty xfer id".into()));
        }
        let (_, target) = Self::resolve_work_path(work_dir, rel_path)?;
        if !target.exists() {
            return Err(RtError::NotFound);
        }

        let (path, size, delete_on_close) = if archive {
            let tmp_path = self.next_tmp_path("get")?;
            let f = File::create(&tmp_path).map_err(|e| {
                RtError::Other(format!("create xfer get tmp {}: {e}", tmp_path.display()))
            })?;
            let mut builder = tar::Builder::new(f);
            builder.follow_symlinks(false);
            let pack_res = if target.is_dir() {
                builder.append_dir_all(".", &target)
            } else {
                let name = target
                    .file_name()
                    .ok_or_else(|| RtError::Rejected("invalid file name".into()))?;
                builder.append_path_with_name(&target, name)
            };
            if let Err(e) = pack_res.and_then(|()| builder.finish()) {
                let _ = fs::remove_file(&tmp_path);
                return Err(RtError::Other(format!("pack xfer get tar: {e}")));
            }
            let sz = fs::metadata(&tmp_path).map(|m| m.len()).unwrap_or(0);
            if max > 0 && sz > max {
                let _ = fs::remove_file(&tmp_path);
                return Err(RtError::Rejected(format!(
                    "xfer get archive exceeds max size ({sz} > {max})"
                )));
            }
            (tmp_path, sz, true)
        } else {
            let meta = fs::symlink_metadata(&target)
                .map_err(|e| RtError::Other(format!("stat {}: {e}", target.display())))?;
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(RtError::Rejected("xfer get target is not a regular file".into()));
            }
            let sz = meta.len();
            if max > 0 && sz > max {
                return Err(RtError::Rejected(format!(
                    "xfer get file exceeds max size ({sz} > {max})"
                )));
            }
            (target, sz, false)
        };

        let mut map = self.sessions.lock().unwrap();
        Self::sweep_expired(&mut map);
        if map.len() >= MAX_XFER_SESSIONS {
            if delete_on_close {
                let _ = fs::remove_file(&path);
            }
            return Err(RtError::Rejected("too many active xfer sessions".into()));
        }
        if map.contains_key(xfer) {
            if delete_on_close {
                let _ = fs::remove_file(&path);
            }
            return Err(RtError::Rejected(format!("xfer already open: {xfer}")));
        }
        map.insert(
            xfer.to_string(),
            XferSession::Get(GetSession {
                path,
                size,
                delete_on_close,
                last_active: std::time::Instant::now(),
            }),
        );
        Ok(size)
    }

    pub fn get_read(&self, xfer: &str, offset: u64, len: u32) -> RtResult<Vec<u8>> {
        let (path, size) = {
            let map = self.sessions.lock().unwrap();
            match map.get(xfer) {
                Some(XferSession::Get(s)) => (s.path.clone(), s.size),
                Some(_) => return Err(RtError::Rejected("xfer is not a get session".into())),
                None => return Err(RtError::NotFound),
            }
        };
        if offset >= size || len == 0 {
            return Ok(Vec::new());
        }
        let to_read = (len as u64).min(size - offset) as usize;
        let mut f = File::open(&path)
            .map_err(|e| RtError::Other(format!("open xfer get file: {e}")))?;
        f.seek(SeekFrom::Start(offset))
            .map_err(|e| RtError::Other(format!("seek xfer get file: {e}")))?;
        let mut buf = vec![0u8; to_read];
        let mut total = 0;
        while total < to_read {
            let n = f
                .read(&mut buf[total..])
                .map_err(|e| RtError::Other(format!("read xfer get file: {e}")))?;
            if n == 0 {
                break;
            }
            total += n;
        }
        buf.truncate(total);
        Ok(buf)
    }

    pub fn close(&self, xfer: &str) -> RtResult<()> {
        let removed = self.sessions.lock().unwrap().remove(xfer);
        if let Some(sess) = removed {
            match sess {
                XferSession::Put(s) => {
                    let _ = fs::remove_file(&s.tmp_path);
                }
                XferSession::Get(s) => {
                    if s.delete_on_close {
                        let _ = fs::remove_file(&s.path);
                    }
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cgroup_stats_parses_v2_files_and_falls_back_cleanly() {
        let tmp = tempfile::tempdir().unwrap();
        fs::write(tmp.path().join("memory.current"), "1048576\n").unwrap();
        fs::write(tmp.path().join("memory.max"), "4194304\n").unwrap();
        fs::write(tmp.path().join("pids.current"), "7\n").unwrap();
        fs::write(
            tmp.path().join("cpu.stat"),
            "usage_usec 12345\nuser_usec 10000\nsystem_usec 2345\nnr_throttled 2\nthrottled_usec 500\n",
        )
        .unwrap();

        let v = read_cgroup_stats_from_dir(tmp.path(), 42, "sb-1");
        assert_eq!(v["id"], "sb-1");
        assert_eq!(v["pid"], 42);
        assert_eq!(v["available"], true);
        assert_eq!(v["memory_usage"], 1048576);
        assert_eq!(v["memory_limit"], 4194304);
        assert_eq!(v["pids_current"], 7);
        assert_eq!(v["cpu_usage_usec"], 12345);
        assert_eq!(v["cpu_user_usec"], 10000);
        assert_eq!(v["cpu_system_usec"], 2345);
        assert_eq!(v["cpu_nr_throttled"], 2);
        assert_eq!(v["cpu_throttled_usec"], 500);

        // Fallback on non-existent pid
        let fallback = read_cgroup_stats(0, "sb-missing");
        assert_eq!(fallback["available"], false);
        assert_eq!(fallback["memory_usage"], 0);
        assert!(fallback["memory_limit"].is_null());
    }

    #[test]
    fn tail_log_bytes_handles_none_zero_and_n_lines() {
        let tmp = tempfile::tempdir().unwrap();
        let log = tmp.path().join("console.log");
        fs::write(&log, b"line1\nline2\nline3\nline4\n").unwrap();

        assert_eq!(
            tail_log_bytes(&log, None).unwrap(),
            b"line1\nline2\nline3\nline4\n"
        );
        assert_eq!(tail_log_bytes(&log, Some(0)).unwrap(), b"");
        assert_eq!(tail_log_bytes(&log, Some(1)).unwrap(), b"line4\n");
        assert_eq!(tail_log_bytes(&log, Some(2)).unwrap(), b"line3\nline4\n");
        assert_eq!(
            tail_log_bytes(&log, Some(10)).unwrap(),
            b"line1\nline2\nline3\nline4\n"
        );
    }

    #[test]
    fn rotate_log_keeps_one_capped_copy_and_the_writer_goes_on() {
        use std::io::Write;
        let tmp = tempfile::tempdir().unwrap();
        let log = tmp.path().join("console.log");
        let mut w = fs::OpenOptions::new().create(true).append(true).open(&log).unwrap();
        w.write_all(b"aaaa\nbbbb\n").unwrap();
        rotate_log(&log, 100).unwrap();
        assert!(!tmp.path().join("console.log.1").exists(), "under the cap");
        rotate_log(&log, 5).unwrap();
        assert_eq!(fs::read(tmp.path().join("console.log.1")).unwrap(), b"bbbb\n");
        w.write_all(b"cccc\n").unwrap();
        assert_eq!(fs::read(&log).unwrap(), b"cccc\n", "O_APPEND writer restarts at 0");
        assert_eq!(tail_rotated_log(&log, None).unwrap(), b"bbbb\ncccc\n");
        assert_eq!(tail_rotated_log(&log, Some(1)).unwrap(), b"cccc\n");
        rotate_log(&tmp.path().join("missing"), 5).unwrap();
    }

    fn make_tar(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut b = tar::Builder::new(Vec::new());
        for (name, data) in entries {
            let mut h = tar::Header::new_gnu();
            h.set_size(data.len() as u64);
            h.set_mode(0o644);
            h.set_cksum();
            b.append_data(&mut h, name, *data).unwrap();
        }
        b.into_inner().unwrap()
    }

    #[test]
    fn data_snapshot_and_restore_roundtrip_and_security() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("src_data");
        let dst = tmp.path().join("dst_data");
        fs::create_dir_all(src.join("nested")).unwrap();
        fs::write(src.join("hello.txt"), b"hello world").unwrap();
        fs::write(src.join("nested/num.txt"), b"12345").unwrap();

        let snap = data_snapshot_tar_zstd(&src, 1024 * 1024).unwrap();
        assert!(!snap.is_empty());

        // Max bytes enforcement on snapshot
        assert!(data_snapshot_tar_zstd(&src, 4).is_err());

        let unpacked = data_restore_tar_zstd(&dst, &snap, 1024 * 1024).unwrap();
        assert_eq!(unpacked, 16);
        assert_eq!(fs::read(dst.join("hello.txt")).unwrap(), b"hello world");
        assert_eq!(fs::read(dst.join("nested/num.txt")).unwrap(), b"12345");

        // Unpacked max enforcement on restore
        let dst2 = tmp.path().join("dst_data2");
        assert!(data_restore_tar_zstd(&dst2, &snap, 5).is_err());
    }

    #[test]
    fn archive_put_tar_blocks_traversal_and_symlink_escape() {
        let tmp = tempfile::tempdir().unwrap();
        let dest = tmp.path().join("dest");

        // Valid tar
        let ok_tar = make_tar(&[("a/b.txt", b"ok")]);
        let n = archive_put_tar(&dest, &ok_tar).unwrap();
        assert_eq!(n, 2);
        assert_eq!(fs::read(dest.join("a/b.txt")).unwrap(), b"ok");

        // Path traversal tar (`../escape.txt`)
        let mut bad_buf = Vec::new();
        {
            let mut h = tar::Header::new_gnu();
            h.set_size(3);
            h.set_mode(0o644);
            let path_bytes = b"../escape.txt";
            h.as_gnu_mut().unwrap().name[..path_bytes.len()].copy_from_slice(path_bytes);
            h.set_cksum();
            bad_buf.extend_from_slice(h.as_bytes());
            bad_buf.extend_from_slice(b"bad");
            bad_buf.resize(bad_buf.len() + (512 - 3), 0);
            bad_buf.resize(bad_buf.len() + 1024, 0);
        }
        assert!(archive_put_tar(&dest, &bad_buf).is_err());
        assert!(!tmp.path().join("escape.txt").exists());

        // Symlink escape tar
        let mut sym_tar = tar::Builder::new(Vec::new());
        let mut h = tar::Header::new_gnu();
        h.set_entry_type(tar::EntryType::Symlink);
        h.set_size(0);
        h.set_mode(0o777);
        sym_tar
            .append_link(&mut h, "esc", "../../etc/passwd")
            .unwrap();
        let sym_bytes = sym_tar.into_inner().unwrap();
        assert!(archive_put_tar(&dest, &sym_bytes).is_err());
    }

    #[test]
    fn xfer_store_put_get_archive_and_traversal_guards() {
        let tmp = tempfile::tempdir().unwrap();
        let staging = tmp.path().join("staging");
        let work = tmp.path().join("work");
        fs::create_dir_all(&work).unwrap();
        let store = XferStore::new(staging.clone());

        // Put single file (chunked + atomic commit)
        store.put_open("x1", 1024).unwrap();
        store.put_chunk("x1", 0, b"hello ").unwrap();
        store.put_chunk("x1", 1, b"xfer!").unwrap();
        // Out-of-order seq rejected
        assert!(store.put_chunk("x1", 5, b"!").is_err());
        let (written, unpacked) = store
            .put_commit("x1", &work, "sub/file.txt", false, 1024)
            .unwrap();
        assert_eq!((written, unpacked), (11, 11));
        assert_eq!(fs::read(work.join("sub/file.txt")).unwrap(), b"hello xfer!");

        // Get single file
        let sz = store
            .get_open("g1", &work, "sub/file.txt", false, 1024)
            .unwrap();
        assert_eq!(sz, 11);
        assert_eq!(store.get_read("g1", 0, 5).unwrap(), b"hello");
        assert_eq!(store.get_read("g1", 5, 100).unwrap(), b" xfer!");
        assert_eq!(store.get_read("g1", 11, 10).unwrap(), b"");
        store.close("g1").unwrap();
        assert!(store.get_read("g1", 0, 5).is_err());

        // Put archive & get archive
        let tar_bytes = make_tar(&[("dir/k.txt", b"val")]);
        store.put_open("x2", 64 * 1024).unwrap();
        store.put_chunk("x2", 0, &tar_bytes).unwrap();
        let (_, unp) = store
            .put_commit("x2", &work, "unpacked", true, 64 * 1024)
            .unwrap();
        assert_eq!(unp, 3);
        assert_eq!(fs::read(work.join("unpacked/dir/k.txt")).unwrap(), b"val");

        let gsz = store
            .get_open("g2", &work, "unpacked", true, 64 * 1024)
            .unwrap();
        assert!(gsz > 0);
        let all = store.get_read("g2", 0, gsz as u32).unwrap();
        assert_eq!(all.len() as u64, gsz);
        store.close("g2").unwrap();

        // Path traversal rejected on put_commit and get_open
        store.put_open("x3", 1024).unwrap();
        store.put_chunk("x3", 0, b"nope").unwrap();
        assert!(store
            .put_commit("x3", &work, "../escape.txt", false, 1024)
            .is_err());
        assert!(!tmp.path().join("escape.txt").exists());
        assert!(store
            .get_open("g3", &work, "../escape.txt", false, 1024)
            .is_err());

        // Close cleans up abandoned put temp file
        store.put_open("x4", 1024).unwrap();
        store.put_chunk("x4", 0, b"temp").unwrap();
        store.close("x4").unwrap();
        let leftover: Vec<_> = fs::read_dir(&staging)
            .unwrap()
            .flatten()
            .collect();
        assert!(leftover.is_empty(), "temp files should be cleaned on close");
    }
}
