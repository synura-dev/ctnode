//! Direct operational helpers for `CrunDirectDriver`:
//! - cgroup v2 stats reader (`/proc/<pid>/cgroup` + `/sys/fs/cgroup/...`)
//! - safe directory disk usage calculator (no symlink traversal)
//! - `console.log` tail reader
//! - safe tar extraction (`archive_put_tar`) with path traversal & symlink escape guards
//! - `XferStore` for `xfer_put_*` / `xfer_get_*` / `xfer_close` directly on `bundle/work/`

use ctcommon::runtime::{RtError, RtResult};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::ffi::{CString, OsStr};
use std::fs::{self, File, OpenOptions};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::FileExt;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

/// Default maximum unpacked bytes for `archive_put_tar` (256 MiB).
pub const DEFAULT_ARCHIVE_MAX_BYTES: u64 = 256 * 1024 * 1024;
/// Maximum number of entries allowed in a single tar extraction (blocks 0-byte tar bombs).
pub const DEFAULT_ARCHIVE_MAX_ENTRIES: u64 = 100_000;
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

// ---------------------------------------------------------------------------
// fd-anchored filesystem access. The sandbox owns everything under `work/` and can swap any component for a
// symlink at any time, so nothing there is checked by name and then used by name: each step is an openat2 on the
// previous fd that refuses symlinks. A kernel without openat2 returns ENOSYS and the operation fails.
// ---------------------------------------------------------------------------

/// Deepest directory tree `xfer_get` packs (one open fd and one stack frame per level).
const MAX_PACK_DEPTH: usize = 128;

#[repr(C)]
struct OpenHow {
    flags: u64,
    mode: u64,
    resolve: u64,
}

fn cstr(s: &OsStr) -> io::Result<CString> {
    CString::new(s.as_bytes()).map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))
}

fn cvt(rc: libc::c_long) -> io::Result<libc::c_long> {
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(rc)
    }
}

/// Open the single component `name` of `dir`; a symlink is ELOOP (with `O_PATH|O_NOFOLLOW`: the link itself).
fn open_at(dir: &File, name: &OsStr, flags: libc::c_int, mode: u32) -> io::Result<File> {
    let name = cstr(name)?;
    let how = OpenHow {
        flags: (flags | libc::O_CLOEXEC) as u64,
        mode: mode as u64,
        resolve: libc::RESOLVE_BENEATH | libc::RESOLVE_NO_SYMLINKS | libc::RESOLVE_NO_MAGICLINKS,
    };
    // SAFETY: `name` and `how` outlive the call; the size is that of `how`.
    let fd = cvt(unsafe {
        libc::syscall(
            libc::SYS_openat2,
            dir.as_raw_fd(),
            name.as_ptr(),
            &how as *const OpenHow,
            std::mem::size_of::<OpenHow>(),
        )
    })?;
    // SAFETY: a fresh fd that nothing else owns.
    Ok(unsafe { File::from_raw_fd(fd as libc::c_int) })
}

/// Walk the absolute `path` from `/` without following any symlink, optionally creating missing directories.
fn open_dir(path: &Path, create: bool) -> io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;
    let flags = libc::O_PATH | libc::O_DIRECTORY;
    let mut cur = OpenOptions::new().read(true).custom_flags(flags).open("/")?;
    for comp in path.components() {
        let name = match comp {
            Component::RootDir => continue,
            Component::Normal(c) => c,
            _ => return Err(io::Error::from_raw_os_error(libc::EINVAL)),
        };
        cur = match open_at(&cur, name, flags, 0) {
            Err(e) if create && e.kind() == io::ErrorKind::NotFound => {
                let c = cstr(name)?;
                // SAFETY: valid fd and NUL-terminated name.
                let made = cvt(unsafe { libc::mkdirat(cur.as_raw_fd(), c.as_ptr(), 0o777) }.into());
                match made {
                    Err(e) if e.kind() != io::ErrorKind::AlreadyExists => return Err(e),
                    _ => open_at(&cur, name, flags, 0)?,
                }
            }
            r => r?,
        };
    }
    Ok(cur)
}

/// Open the parent directory of `path`; also returns the final component.
fn open_parent(path: &Path, create: bool) -> io::Result<(File, &OsStr)> {
    let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
        return Err(io::Error::from_raw_os_error(libc::EINVAL));
    };
    Ok((open_dir(parent, create)?, name))
}

fn unlink_at(dir: &File, name: &OsStr) -> io::Result<()> {
    let name = cstr(name)?;
    // SAFETY: valid fd and NUL-terminated name.
    cvt(unsafe { libc::unlinkat(dir.as_raw_fd(), name.as_ptr(), 0) }.into()).map(drop)
}

fn read_link_at(dir: &File, name: &OsStr) -> io::Result<PathBuf> {
    let name = cstr(name)?;
    let mut buf = vec![0u8; libc::PATH_MAX as usize];
    // SAFETY: valid fd and name; the length is that of `buf`.
    let n = unsafe {
        libc::readlinkat(dir.as_raw_fd(), name.as_ptr(), buf.as_mut_ptr().cast(), buf.len())
    };
    buf.truncate(cvt(n as libc::c_long)? as usize);
    Ok(PathBuf::from(std::ffi::OsString::from_vec(buf)))
}

/// Open for reading the inode an `O_PATH` fd holds; only for regular files and directories.
fn reopen(f: &File) -> io::Result<File> {
    File::open(format!("/proc/self/fd/{}", f.as_raw_fd()))
}

/// Take one entry's share of the archive `budget`: header, long-name record and padded content.
fn charge(budget: &mut u64, path: &Path, link: Option<&Path>, len: u64) -> io::Result<()> {
    let mut cost = 512 + len.next_multiple_of(512);
    for name in [Some(path), link].into_iter().flatten() {
        let n = name.as_os_str().len() as u64;
        // longer than the header field: GNU adds a second header plus the name
        if n > 100 {
            cost += 512 + (n + 1).next_multiple_of(512);
        }
    }
    *budget = budget
        .checked_sub(cost)
        .ok_or_else(|| io::Error::other("archive exceeds max size"))?;
    Ok(())
}

fn fs_err(what: &str, path: &Path, e: io::Error) -> RtError {
    match e.raw_os_error() {
        Some(libc::ENOENT) => RtError::NotFound,
        Some(libc::ELOOP | libc::ENOTDIR | libc::EXDEV) => {
            RtError::Rejected(format!("symlink or non-directory rejected: {}", path.display()))
        }
        _ => RtError::Other(format!("{what} {}: {e}", path.display())),
    }
}

/// Append the entries of the open directory `dir` under `prefix`. Symlinks are stored as links, never followed.
fn pack_dir<W: Write>(
    tar: &mut tar::Builder<W>,
    dir: &File,
    prefix: &Path,
    depth: usize,
    budget: &mut u64,
) -> io::Result<()> {
    if depth > MAX_PACK_DEPTH {
        return Err(io::Error::other("directory tree too deep"));
    }
    // /proc/self/fd lists the directory this fd holds, whatever its name points to now
    let names = fs::read_dir(format!("/proc/self/fd/{}", dir.as_raw_fd()))?
        .map(|e| e.map(|e| e.file_name()))
        .collect::<io::Result<Vec<_>>>()?;
    for name in names {
        pack_entry(tar, dir, &name, &prefix.join(&name), depth, budget)?;
    }
    Ok(())
}

fn pack_entry<W: Write>(
    tar: &mut tar::Builder<W>,
    dir: &File,
    name: &OsStr,
    as_path: &Path,
    depth: usize,
    budget: &mut u64,
) -> io::Result<()> {
    let mut header = tar::Header::new_gnu();
    // look before opening: a fifo or device must never be opened
    let node = open_at(dir, name, libc::O_PATH | libc::O_NOFOLLOW, 0)?;
    let meta = node.metadata()?;
    header.set_metadata(&meta);
    if meta.is_symlink() {
        let link = read_link_at(dir, name)?;
        charge(budget, as_path, Some(&link), 0)?;
        tar.append_link(&mut header, as_path, link)?;
    } else if meta.is_dir() {
        charge(budget, as_path, None, 0)?;
        tar.append_data(&mut header, as_path, io::empty())?;
        pack_dir(tar, &reopen(&node)?, as_path, depth + 1, budget)?;
    } else if meta.is_file() {
        let len = meta.len();
        charge(budget, as_path, None, len)?;
        // exactly `len` bytes even if the file changes under us, or the tar stream would be corrupt
        let file = reopen(&node)?;
        tar.append_data(&mut header, as_path, file.chain(io::repeat(0)).take(len))?;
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
/// symlink/hardlink escapes, special device nodes, and enforcing `max_bytes` and `DEFAULT_ARCHIVE_MAX_ENTRIES`.
fn unpack_tar_safe<R: Read>(reader: R, dest_dir: &Path, max_bytes: u64) -> RtResult<u64> {
    unpack_tar_safe_capped(reader, dest_dir, max_bytes, DEFAULT_ARCHIVE_MAX_ENTRIES)
}

fn unpack_tar_safe_capped<R: Read>(
    reader: R,
    dest_dir: &Path,
    max_bytes: u64,
    max_entries: u64,
) -> RtResult<u64> {
    // not canonicalized: callers pass a resolved path, and a symlink swapped in since then must fail
    let canon_root = std::path::absolute(dest_dir)
        .map_err(|e| RtError::Other(format!("dest dir {}: {e}", dest_dir.display())))?;
    open_dir(&canon_root, true).map_err(|e| fs_err("create dest dir", &canon_root, e))?;

    let mut archive = tar::Archive::new(reader);
    let entries = archive
        .entries()
        .map_err(|e| RtError::Rejected(format!("invalid tar archive: {e}")))?;

    let mut total_unpacked: u64 = 0;
    let mut entry_count: u64 = 0;

    for entry_res in entries {
        entry_count = entry_count.saturating_add(1);
        if max_entries > 0 && entry_count > max_entries {
            return Err(RtError::Rejected(format!(
                "archive exceeds max entry count ({max_entries})"
            )));
        }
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

        let entry_type = entry.header().entry_type();
        match entry_type {
            tar::EntryType::Directory => {
                open_dir(&target, true).map_err(|e| fs_err("create dir", &target, e))?;
            }
            tar::EntryType::Regular | tar::EntryType::Continuous => {
                let size = entry.size();
                if max_bytes > 0 && total_unpacked.saturating_add(size) > max_bytes {
                    return Err(RtError::Rejected(format!(
                        "archive exceeds max unpacked size ({max_bytes} bytes)"
                    )));
                }
                let (parent, name) =
                    open_parent(&target, true).map_err(|e| fs_err("create parent of", &target, e))?;
                // O_NONBLOCK: a FIFO planted at the target must fail, not hang
                let flags =
                    libc::O_WRONLY | libc::O_CREAT | libc::O_TRUNC | libc::O_NOFOLLOW | libc::O_NONBLOCK;
                let mut out = match open_at(&parent, name, flags, 0o666) {
                    // replace an existing symlink instead of writing through it
                    Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
                        unlink_at(&parent, name).and_then(|()| open_at(&parent, name, flags, 0o666))
                    }
                    r => r,
                }
                .map_err(|e| fs_err("create file", &target, e))?;
                let mut buf = [0u8; 16 * 1024];
                loop {
                    let n = entry.read(&mut buf).map_err(|e| {
                        RtError::Rejected(format!("read tar entry {}: {e}", rel.display()))
                    })?;
                    if n == 0 {
                        break;
                    }
                    total_unpacked = total_unpacked.saturating_add(n as u64);
                    if max_bytes > 0 && total_unpacked > max_bytes {
                        let _ = unlink_at(&parent, name);
                        return Err(RtError::Rejected(format!(
                            "archive exceeds max unpacked size ({max_bytes} bytes)"
                        )));
                    }
                    out.write_all(&buf[..n]).map_err(|e| {
                        RtError::Other(format!("write file {}: {e}", target.display()))
                    })?;
                }
                if let Ok(mode) = entry.header().mode() {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = out.set_permissions(fs::Permissions::from_mode(mode & 0o777));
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
                let (dir, name) =
                    open_parent(&target, true).map_err(|e| fs_err("create parent of", &target, e))?;
                let _ = unlink_at(&dir, name);
                let (from, to) = cstr(link_name.as_os_str())
                    .and_then(|f| Ok((f, cstr(name)?)))
                    .map_err(|e| fs_err("create symlink", &target, e))?;
                // SAFETY: valid fd and NUL-terminated strings.
                cvt(unsafe { libc::symlinkat(from.as_ptr(), dir.as_raw_fd(), to.as_ptr()) }.into())
                    .map_err(|e| fs_err("create symlink", &target, e))?;
            }
            tar::EntryType::Link => {
                let link_name = entry
                    .link_name()
                    .map_err(|e| RtError::Rejected(format!("invalid hardlink target: {e}")))?
                    .ok_or_else(|| RtError::Rejected("hardlink missing target".into()))?
                    .into_owned();
                let link_target = canon_root.join(sanitize_rel_path(&link_name)?);
                let (src_dir, src) = open_parent(&link_target, false)
                    .map_err(|e| fs_err("open hardlink source", &link_target, e))?;
                let (dir, name) =
                    open_parent(&target, true).map_err(|e| fs_err("create parent of", &target, e))?;
                let _ = unlink_at(&dir, name);
                let (from, to) = cstr(src)
                    .and_then(|f| Ok((f, cstr(name)?)))
                    .map_err(|e| fs_err("create hardlink", &target, e))?;
                // SAFETY: valid fds and names; flags 0 links a symlink itself, not what it points to.
                cvt(unsafe {
                    libc::linkat(src_dir.as_raw_fd(), from.as_ptr(), dir.as_raw_fd(), to.as_ptr(), 0)
                }
                .into())
                .map_err(|e| fs_err("create hardlink", &target, e))?;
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
    /// Opened and checked by `get_open`; reads never go back to the path.
    file: Arc<File>,
    size: u64,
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
        if let XferSession::Put(s) = self {
            let _ = fs::remove_file(&s.tmp_path);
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

    /// Join `rel_path` under `work_dir`, blocking `..`; symlinks are refused when the result is opened.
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
        Ok((canon_work, target))
    }

    pub fn put_open(&self, xfer: &str, max: u64) -> RtResult<()> {
        use std::os::unix::fs::OpenOptionsExt;
        if xfer.is_empty() {
            return Err(RtError::Rejected("empty xfer id".into()));
        }
        {
            let mut map = self.sessions.lock().unwrap();
            Self::sweep_expired(&mut map);
            if map.len() >= MAX_XFER_SESSIONS {
                return Err(RtError::Rejected("too many active xfer sessions".into()));
            }
            if map.contains_key(xfer) {
                return Err(RtError::Rejected(format!("xfer already open: {xfer}")));
            }
        }
        let tmp_path = self.next_tmp_path("put")?;
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp_path)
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
                Self::move_into(&sess.tmp_path, &target)
                    .map_err(|e| fs_err("write xfer target", &target, e))?;
                Ok((sess.written, sess.written))
            }
        })();

        let _ = fs::remove_file(&sess.tmp_path);
        result
    }

    /// Move `tmp` onto `target`, replacing (never following) whatever is at the final name.
    fn move_into(tmp: &Path, target: &Path) -> io::Result<()> {
        let (dir, name) = open_parent(target, true)?;
        let (from, to) = (cstr(tmp.as_os_str())?, cstr(name)?);
        let rename = |from_fd: libc::c_int, from: &CString| {
            // SAFETY: valid fds and NUL-terminated names.
            cvt(unsafe { libc::renameat(from_fd, from.as_ptr(), dir.as_raw_fd(), to.as_ptr()) }.into())
        };
        match rename(libc::AT_FDCWD, &from) {
            Err(e) if e.raw_os_error() == Some(libc::EXDEV) => {}
            r => return r.map(drop),
        }
        // staging_dir on another filesystem: copy to a sibling, then rename atomically
        let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let sibling = format!(".xfer.commit.{}.{seq}.tmp", std::process::id());
        let sibling = OsStr::new(&sibling);
        let flags = libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL;
        let mut out = open_at(&dir, sibling, flags, 0o666)?;
        let res = File::open(tmp)
            .and_then(|mut f| io::copy(&mut f, &mut out))
            .and_then(|_| rename(dir.as_raw_fd(), &cstr(sibling)?));
        if res.is_err() {
            let _ = unlink_at(&dir, sibling);
        }
        res.map(drop)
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
        {
            let mut map = self.sessions.lock().unwrap();
            Self::sweep_expired(&mut map);
            if map.len() >= MAX_XFER_SESSIONS {
                return Err(RtError::Rejected("too many active xfer sessions".into()));
            }
            if map.contains_key(xfer) {
                return Err(RtError::Rejected(format!("xfer already open: {xfer}")));
            }
        }
        let (canon_work, target) = Self::resolve_work_path(work_dir, rel_path)?;
        let open_err = |e| fs_err("open xfer get target", &target, e);
        // the work root has a host-only parent, so it is a plain component of its own walk
        let (dir, name) = open_parent(&target, false).map_err(open_err)?;
        let node = open_at(&dir, name, libc::O_PATH | libc::O_NOFOLLOW, 0).map_err(open_err)?;
        let meta = node.metadata().map_err(open_err)?;
        if meta.is_symlink() {
            return Err(open_err(io::Error::from_raw_os_error(libc::ELOOP)));
        }
        // anything else (fifo, device, socket) stays unopened
        let source = if meta.is_dir() || meta.is_file() {
            reopen(&node).map_err(open_err)?
        } else {
            node
        };

        let (file, size) = if archive {
            let tmp_path = self.next_tmp_path("get")?;
            let tmp = OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .open(&tmp_path)
                .map_err(|e| {
                    RtError::Other(format!("create xfer get tmp {}: {e}", tmp_path.display()))
                })?;
            // unlinked at once: the session holds the fd, so nothing is left to clean up
            let _ = fs::remove_file(&tmp_path);
            let mut builder = tar::Builder::new(&tmp);
            let mut budget = if max > 0 { max } else { u64::MAX };
            let pack_res = if meta.is_dir() {
                pack_dir(&mut builder, &source, Path::new(""), 0, &mut budget)
            } else if target == canon_work {
                Err(io::Error::other("work root is not a directory"))
            } else {
                pack_entry(&mut builder, &dir, name, Path::new(name), 0, &mut budget)
            };
            pack_res
                .and_then(|()| builder.finish())
                .map_err(|e| RtError::Other(format!("pack xfer get tar: {e}")))?;
            drop(builder);
            let sz = tmp
                .metadata()
                .map_err(|e| RtError::Other(format!("stat xfer get tar: {e}")))?
                .len();
            if max > 0 && sz > max {
                return Err(RtError::Rejected(format!(
                    "xfer get archive exceeds max size ({sz} > {max})"
                )));
            }
            (tmp, sz)
        } else {
            if !meta.is_file() {
                return Err(RtError::Rejected("xfer get target is not a regular file".into()));
            }
            let sz = meta.len();
            if max > 0 && sz > max {
                return Err(RtError::Rejected(format!(
                    "xfer get file exceeds max size ({sz} > {max})"
                )));
            }
            (source, sz)
        };

        let mut map = self.sessions.lock().unwrap();
        Self::sweep_expired(&mut map);
        if map.len() >= MAX_XFER_SESSIONS {
            return Err(RtError::Rejected("too many active xfer sessions".into()));
        }
        if map.contains_key(xfer) {
            return Err(RtError::Rejected(format!("xfer already open: {xfer}")));
        }
        map.insert(
            xfer.to_string(),
            XferSession::Get(GetSession {
                file: Arc::new(file),
                size,
                last_active: std::time::Instant::now(),
            }),
        );
        Ok(size)
    }

    pub fn get_read(&self, xfer: &str, offset: u64, len: u32) -> RtResult<Vec<u8>> {
        let (file, size) = {
            let map = self.sessions.lock().unwrap();
            match map.get(xfer) {
                Some(XferSession::Get(s)) => (s.file.clone(), s.size),
                Some(_) => return Err(RtError::Rejected("xfer is not a get session".into())),
                None => return Err(RtError::NotFound),
            }
        };
        if offset >= size || len == 0 {
            return Ok(Vec::new());
        }
        let to_read = (len as u64).min(size - offset) as usize;
        let mut buf = vec![0u8; to_read];
        let mut total = 0;
        while total < to_read {
            let n = file
                .read_at(&mut buf[total..], offset + total as u64)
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
            sess.cleanup();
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

    /// A secret outside `work`, and an open store over an empty `work`.
    fn swap_fixture() -> (tempfile::TempDir, PathBuf, PathBuf, XferStore) {
        let tmp = tempfile::tempdir().unwrap();
        let (work, host) = (tmp.path().join("work"), tmp.path().join("host"));
        fs::create_dir_all(&work).unwrap();
        fs::create_dir_all(&host).unwrap();
        fs::write(host.join("secret"), b"TOPSECRET").unwrap();
        let store = XferStore::new(tmp.path().join("staging"));
        (tmp, work, host, store)
    }

    #[test]
    fn xfer_get_read_ignores_symlink_swapped_in_after_open() {
        let (_tmp, work, host, store) = swap_fixture();
        fs::write(work.join("f"), b"harmless!").unwrap();
        store.get_open("g", &work, "f", false, 64).unwrap();
        fs::remove_file(work.join("f")).unwrap();
        std::os::unix::fs::symlink(host.join("secret"), work.join("f")).unwrap();
        assert_eq!(store.get_read("g", 0, 64).unwrap(), b"harmless!");
    }

    #[test]
    fn xfer_archive_ops_do_not_follow_a_symlinked_target() {
        let (_tmp, work, host, store) = swap_fixture();
        std::os::unix::fs::symlink(&host, work.join("d")).unwrap();
        let got = store.get_open("g", &work, "d", true, 0).is_ok();

        let mut tar = tar::Builder::new(Vec::new());
        let mut h = tar::Header::new_gnu();
        h.set_size(3);
        h.set_mode(0o644);
        tar.append_data(&mut h, "pwn", &b"pwn"[..]).unwrap();
        let tar = tar.into_inner().unwrap();

        store.put_open("p", 0).unwrap();
        store.put_chunk("p", 0, &tar).unwrap();
        let put = store.put_commit("p", &work, "d", true, 0).is_ok();
        // the dest dir of archive_put, swapped after the driver resolved it
        let ap = archive_put_tar(&work.join("d"), &tar).is_ok();
        assert_eq!(
            (got, put, ap, host.join("pwn").exists()),
            (false, false, false, false),
            "(get packed host dir, put unpacked through link, archive_put followed link, host written)"
        );
    }

    #[test]
    fn xfer_get_archive_keeps_nested_files_and_links_as_links() {
        let (_tmp, work, host, store) = swap_fixture();
        fs::create_dir_all(work.join("a/b")).unwrap();
        fs::write(work.join("a/b/f"), b"val").unwrap();
        std::os::unix::fs::symlink(&host, work.join("a/out")).unwrap();
        let n = store.get_open("g", &work, "a", true, 0).unwrap();
        let data = store.get_read("g", 0, n as u32).unwrap();
        let mut seen = Vec::new();
        for e in tar::Archive::new(&data[..]).entries().unwrap() {
            let e = e.unwrap();
            let p = e.path().unwrap().display().to_string();
            seen.push((p.trim_end_matches('/').to_string(), e.header().entry_type()));
        }
        seen.retain(|(p, _)| p != "." && !p.is_empty());
        seen.sort_by(|a, b| a.0.cmp(&b.0));
        use tar::EntryType as T;
        let want = [("b", T::Directory), ("b/f", T::Regular), ("out", T::Symlink)];
        assert_eq!(seen, want.map(|(p, t)| (p.to_string(), t)));
    }

    #[test]
    fn move_into_does_not_copy_after_a_non_exdev_rename_error() {
        let tmp = tempfile::tempdir().unwrap();
        let (src, dst) = (tmp.path().join("src"), tmp.path().join("dst"));
        fs::write(&src, b"x").unwrap();
        // renaming a file onto a directory is EISDIR
        fs::create_dir_all(dst.join("d")).unwrap();
        File::open(&dst)
            .unwrap()
            .set_modified(std::time::UNIX_EPOCH)
            .unwrap();
        assert!(XferStore::move_into(&src, &dst.join("d")).is_err());
        // a copy fallback would have created and removed a sibling in `dst`
        assert_eq!(
            fs::metadata(&dst).unwrap().modified().unwrap(),
            std::time::UNIX_EPOCH
        );
    }

    #[test]
    fn pack_budget_counts_tar_headers() {
        let tmp = tempfile::tempdir().unwrap();
        for i in 0..8 {
            File::create(tmp.path().join(format!("empty{i}"))).unwrap();
        }
        let dir = open_dir(&fs::canonicalize(tmp.path()).unwrap(), false).unwrap();
        let mut tar = tar::Builder::new(Vec::new());
        let mut budget = 2048;
        let res = pack_dir(&mut tar, &dir, Path::new(""), 0, &mut budget);
        assert!(res.is_err(), "8 headers must not fit in 2048 bytes");
    }

    #[test]
    fn xfer_get_never_opens_a_fifo_for_reading() {
        let (_tmp, work, _host, store) = swap_fixture();
        let fifo = work.join("p");
        let c = cstr(fifo.as_os_str()).unwrap();
        // SAFETY: NUL-terminated path.
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        // blocks until somebody opens the fifo for reading
        let path = fifo.clone();
        let writer = std::thread::spawn(move || OpenOptions::new().write(true).open(path));
        std::thread::sleep(std::time::Duration::from_millis(100));
        store.get_open("dir", &work, "", true, 0).unwrap();
        store.get_open("one", &work, "p", true, 0).unwrap();
        assert!(store.get_open("raw", &work, "p", false, 0).is_err());
        std::thread::sleep(std::time::Duration::from_millis(100));
        let opened = writer.is_finished();
        let _reader = File::open(&fifo).unwrap();
        writer.join().unwrap().unwrap();
        assert!(!opened, "the fifo was opened for reading");
    }

    #[test]
    fn unpack_tar_safe_enforces_entry_cap() {
        let tmp = tempfile::tempdir().unwrap();
        let dest = tmp.path().join("dest");
        let entries: Vec<(String, &[u8])> = (0..6)
            .map(|i| (format!("f{i}.txt"), &b""[..]))
            .collect();
        let refs: Vec<(&str, &[u8])> = entries.iter().map(|(n, d)| (n.as_str(), *d)).collect();
        let tar_bytes = make_tar(&refs);
        let err = unpack_tar_safe_capped(&tar_bytes[..], &dest, 0, 5).unwrap_err();
        assert!(
            matches!(err, RtError::Rejected(ref m) if m.contains("max entry count")),
            "{err:?}"
        );
        assert_eq!(
            unpack_tar_safe_capped(&tar_bytes[..], &dest, 0, 6).unwrap(),
            0
        );
    }

    #[test]
    fn put_open_uses_0600_and_get_open_checks_cap_before_packing() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let staging = tmp.path().join("staging");
        let work = tmp.path().join("work");
        fs::create_dir_all(&work).unwrap();
        fs::write(work.join("data.txt"), b"hello").unwrap();
        let store = XferStore::new(staging.clone());

        store.put_open("mode-check", 1024).unwrap();
        let entry = fs::read_dir(&staging).unwrap().next().unwrap().unwrap();
        let mode = entry.metadata().unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        store.close("mode-check").unwrap();

        for i in 0..MAX_XFER_SESSIONS {
            store.put_open(&format!("s{i}"), 16).unwrap();
        }
        // Even an unreadable/non-existent target path must hit the session cap first.
        let err = store
            .get_open("overflow", &work, "does-not-exist", true, 1024)
            .unwrap_err();
        assert!(
            matches!(err, RtError::Rejected(ref m) if m.contains("too many active xfer sessions")),
            "{err:?}"
        );
        for i in 0..MAX_XFER_SESSIONS {
            store.close(&format!("s{i}")).unwrap();
        }
    }
}
