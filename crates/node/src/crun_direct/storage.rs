//! OverlayFS rootfs mount, RAM-ephemeral upperdir, and layer `flock` protection for `CrunDirectDriver`.
//!
//! - Prefers kernel rootless `overlayfs` (`userxattr`, Linux >= 5.11) and falls back to `fuse-overlayfs`.
//! - Supports two `upperdir` modes:
//!   - `UpperMode::Disk`: `<bundle_dir>/upper` + `<bundle_dir>/ovl_work`.
//!   - `UpperMode::RamEphemeral { max_bytes }`: mounts a size-capped `tmpfs` at `<bundle_dir>/ram`
//!     holding `upper/` + `ovl_work/`, with `commit_upper_to_dir` for commit-on-success.
//! - Holds shared `flock(LOCK_SH)` on `<layer>.use.lock` while mounted so GC (`try_lock_layer_gc`
//!   with `LOCK_EX | LOCK_NB`) never deletes an in-use layer.
//! - `unmount_and_cleanup(bundle_dir)` idempotently unmounts `rootfs` and `ram` (falling back to
//!   `MNT_DETACH` on `EBUSY`) so errors never leave orphan mounts.

use anyhow::{anyhow, bail, Context, Result};
use std::ffi::{CString, OsString};
use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::io::AsRawFd;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const FUSE_MOUNT_TIMEOUT: Duration = Duration::from_secs(5);
const FUSE_PID_FILE: &str = "fuse-overlayfs.pid";

/// Selected overlayfs mount backend.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OverlayBackend {
    /// Kernel `overlay` filesystem (`userxattr` enabled for rootless userns on Linux >= 5.11).
    KernelOverlay { userxattr: bool },
    /// Userspace `fuse-overlayfs` binary fallback.
    FuseOverlayfs { bin: PathBuf },
}

/// Upperdir storage policy for a sandbox rootfs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpperMode {
    /// Persistent upperdir on disk (`<bundle_dir>/upper` + `<bundle_dir>/ovl_work`).
    Disk,
    /// Ephemeral `tmpfs` upperdir mounted at `<bundle_dir>/ram` with a strict size cap.
    RamEphemeral { max_bytes: u64 },
}

impl Default for UpperMode {
    fn default() -> Self {
        Self::Disk
    }
}

/// Configuration for mounting a sandbox rootfs.
#[derive(Debug, Clone)]
pub struct RootfsMountCfg {
    pub bundle_dir: PathBuf,
    /// Lower layer directories ordered from top-most layer to base layer.
    pub lowerdirs: Vec<PathBuf>,
    pub upper_mode: UpperMode,
    /// Optional explicit backend override; when `None`, auto-detects kernel overlay -> fuse-overlayfs.
    pub backend: Option<OverlayBackend>,
}

/// Statistics returned by [`commit_upper_to_dir`].
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct CommitStats {
    pub files_copied: u64,
    pub dirs_created: u64,
    pub symlinks_created: u64,
    pub bytes_copied: u64,
}

/// Shared `flock(LOCK_SH)` guard held on all mounted lower layers.
/// Automatically released when dropped.
#[derive(Debug)]
pub struct LayerUseLock {
    _files: Vec<File>,
}

/// Exclusive non-blocking `flock(LOCK_EX | LOCK_NB)` guard used by GC before deleting a layer.
#[derive(Debug)]
pub struct LayerGcLock {
    _file: File,
}

/// Active overlayfs rootfs mount guard.
/// Calling [`RootfsMount::unmount`] cleanly tears down mounts and releases layer locks;
/// `Drop` performs best-effort cleanup if `unmount` was not called.
#[derive(Debug)]
pub struct RootfsMount {
    bundle_dir: PathBuf,
    merged_dir: PathBuf,
    upper_dir: PathBuf,
    work_dir: PathBuf,
    ram_dir: Option<PathBuf>,
    backend: OverlayBackend,
    _layer_locks: LayerUseLock,
    unmounted: bool,
}

impl RootfsMount {
    pub fn merged_dir(&self) -> &Path {
        &self.merged_dir
    }

    pub fn upper_dir(&self) -> &Path {
        &self.upper_dir
    }

    pub fn work_dir(&self) -> &Path {
        &self.work_dir
    }

    pub fn ram_dir(&self) -> Option<&Path> {
        self.ram_dir.as_deref()
    }

    pub fn backend(&self) -> &OverlayBackend {
        &self.backend
    }

    /// Commit changes from this mount's `upper_dir` into `dest_dir` (e.g. commit-on-success for RAM-upper).
    pub fn commit_upper_to(&self, dest_dir: &Path) -> Result<CommitStats> {
        commit_upper_to_dir(&self.upper_dir, dest_dir)
    }

    /// Cleanly unmount `rootfs` and `ram` tmpfs (if any), and release all layer locks.
    pub fn unmount(mut self) -> Result<()> {
        self.unmounted = true;
        unmount_and_cleanup(&self.bundle_dir)
    }
}

impl Drop for RootfsMount {
    fn drop(&mut self) {
        if !self.unmounted {
            let _ = unmount_and_cleanup(&self.bundle_dir);
        }
    }
}

/// Returns the `.use.lock` path for a given layer directory (sibling file `<layer_dir>.use.lock`).
pub fn layer_use_lock_path(layer_dir: &Path) -> Result<PathBuf> {
    let name = layer_dir
        .file_name()
        .ok_or_else(|| anyhow!("layer path has no file name: {}", layer_dir.display()))?;
    let mut lock_name = name.to_os_string();
    lock_name.push(".use.lock");
    match layer_dir.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => Ok(parent.join(lock_name)),
        _ => Ok(PathBuf::from(lock_name)),
    }
}

impl LayerUseLock {
    /// Acquire `LOCK_SH` on every layer directory in deterministic sorted order.
    pub fn acquire_shared(lowerdirs: &[PathBuf]) -> Result<Self> {
        if lowerdirs.is_empty() {
            bail!("storage: lowerdirs must not be empty");
        }
        let mut lock_paths: Vec<PathBuf> = lowerdirs
            .iter()
            .map(|p| layer_use_lock_path(p))
            .collect::<Result<Vec<_>>>()?;
        lock_paths.sort();
        lock_paths.dedup();

        let mut files = Vec::with_capacity(lock_paths.len());
        for lock_path in lock_paths {
            if let Some(parent) = lock_path.parent() {
                if !parent.as_os_str().is_empty() {
                    fs::create_dir_all(parent).with_context(|| {
                        format!("create lock parent dir: {}", parent.display())
                    })?;
                }
            }
            let file = OpenOptions::new()
                .create(true)
                .read(true)
                .write(true)
                .open(&lock_path)
                .with_context(|| format!("open layer use lock: {}", lock_path.display()))?;
            let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_SH) };
            if rc != 0 {
                return Err(io::Error::last_os_error()).with_context(|| {
                    format!("flock(LOCK_SH) failed on {}", lock_path.display())
                });
            }
            files.push(file);
        }
        Ok(Self { _files: files })
    }
}

/// Attempt to acquire an exclusive non-blocking GC lock (`LOCK_EX | LOCK_NB`) on a layer.
/// Returns `Ok(None)` if any active mount currently holds `LOCK_SH` (GC must skip this layer).
pub fn try_lock_layer_gc(layer_dir: &Path) -> Result<Option<LayerGcLock>> {
    let lock_path = layer_use_lock_path(layer_dir)?;
    if let Some(parent) = lock_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .with_context(|| format!("create lock parent dir: {}", parent.display()))?;
        }
    }
    let file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .open(&lock_path)
        .with_context(|| format!("open layer gc lock: {}", lock_path.display()))?;
    let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if rc != 0 {
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EWOULDBLOCK)
            || err.raw_os_error() == Some(libc::EAGAIN)
        {
            return Ok(None);
        }
        return Err(err)
            .with_context(|| format!("flock(LOCK_EX|LOCK_NB) failed on {}", lock_path.display()));
    }
    Ok(Some(LayerGcLock { _file: file }))
}

/// Parse a Linux kernel release string (e.g. `"6.8.0-45-generic"`) into `(major, minor)`.
pub fn parse_kernel_version(release: &str) -> Option<(u32, u32)> {
    let mut parts = release.trim().split('.');
    let major: u32 = parts.next()?.parse().ok()?;
    let minor_raw = parts.next()?;
    let minor_digits: String = minor_raw
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    let minor: u32 = minor_digits.parse().ok()?;
    Some((major, minor))
}

/// Linux >= 5.11 supports rootless `overlayfs` with `userxattr`.
pub fn kernel_version_supports_userxattr(major: u32, minor: u32) -> bool {
    (major, minor) >= (5, 11)
}

/// Check if the running kernel supports `overlay` filesystem with `userxattr` (Linux >= 5.11).
pub fn kernel_supports_userxattr_overlay() -> bool {
    let Ok(release) = fs::read_to_string("/proc/sys/kernel/osrelease") else {
        return false;
    };
    let Some((major, minor)) = parse_kernel_version(&release) else {
        return false;
    };
    if !kernel_version_supports_userxattr(major, minor) {
        return false;
    }
    if let Ok(filesystems) = fs::read_to_string("/proc/filesystems") {
        if !filesystems
            .lines()
            .any(|line| line.split_whitespace().last() == Some("overlay"))
        {
            return false;
        }
    }
    true
}

/// Detect `fuse-overlayfs` binary via `CTNODE_FUSE_OVERLAYFS_BIN`, standard paths, or `PATH`.
pub fn detect_fuse_overlayfs_bin() -> Option<PathBuf> {
    if let Some(v) = std::env::var_os("CTNODE_FUSE_OVERLAYFS_BIN") {
        let p = PathBuf::from(v);
        if !p.as_os_str().is_empty() && p.is_file() {
            return Some(p);
        }
    }
    for fb in [
        "/usr/bin/fuse-overlayfs",
        "/usr/local/bin/fuse-overlayfs",
    ] {
        let p = PathBuf::from(fb);
        if p.is_file() {
            return Some(p);
        }
    }
    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let candidate = dir.join("fuse-overlayfs");
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

/// Pure backend selector: prefers kernel `overlayfs` when available, otherwise `fuse-overlayfs`.
pub fn select_backend(
    kernel_overlay_ok: bool,
    rootless: bool,
    fuse_bin: Option<PathBuf>,
) -> Result<OverlayBackend> {
    if kernel_overlay_ok {
        return Ok(OverlayBackend::KernelOverlay {
            userxattr: rootless,
        });
    }
    if let Some(bin) = fuse_bin {
        return Ok(OverlayBackend::FuseOverlayfs { bin });
    }
    bail!(
        "storage: neither kernel overlayfs (Linux >= 5.11) nor fuse-overlayfs is available"
    )
}

/// Auto-detect the best available overlayfs backend on this host.
pub fn detect_backend() -> Result<OverlayBackend> {
    let rootless = unsafe { libc::geteuid() } != 0;
    select_backend(
        kernel_supports_userxattr_overlay(),
        rootless,
        detect_fuse_overlayfs_bin(),
    )
}

/// Escape special characters (`\`, `:`, `,`) in a path for overlayfs mount options.
pub fn escape_overlay_path(path: &Path) -> Result<String> {
    let s = path
        .to_str()
        .ok_or_else(|| anyhow!("storage: non-UTF-8 path in overlay option: {}", path.display()))?;
    if s.is_empty() || s.contains('\0') || s.contains('\n') || s.contains('\r') {
        bail!("storage: invalid control character or empty path: {s:?}");
    }
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' | ':' | ',' => {
                out.push('\\');
                out.push(ch);
            }
            _ => out.push(ch),
        }
    }
    Ok(out)
}

/// Build the `-o` mount options string for kernel `overlayfs`.
pub fn build_overlay_mount_options(
    lowerdirs: &[PathBuf],
    upperdir: &Path,
    workdir: &Path,
    userxattr: bool,
) -> Result<String> {
    if lowerdirs.is_empty() {
        bail!("storage: lowerdirs must not be empty");
    }
    let mut escaped_lowers = Vec::with_capacity(lowerdirs.len());
    for dir in lowerdirs {
        escaped_lowers.push(escape_overlay_path(dir)?);
    }
    let lower = escaped_lowers.join(":");
    let upper = escape_overlay_path(upperdir)?;
    let work = escape_overlay_path(workdir)?;
    let mut opts = format!("lowerdir={lower},upperdir={upper},workdir={work}");
    if userxattr {
        opts.push_str(",userxattr");
    }
    Ok(opts)
}

/// Build CLI arguments for `fuse-overlayfs`.
pub fn build_fuse_overlayfs_args(
    lowerdirs: &[PathBuf],
    upperdir: &Path,
    workdir: &Path,
    merged: &Path,
) -> Result<Vec<OsString>> {
    let opts = build_overlay_mount_options(lowerdirs, upperdir, workdir, false)?;
    Ok(vec![
        OsString::from("-o"),
        OsString::from(opts),
        merged.as_os_str().to_os_string(),
    ])
}

/// Build mount options string for an ephemeral `tmpfs` upperdir.
pub fn build_tmpfs_mount_options(max_bytes: u64) -> Result<String> {
    if max_bytes == 0 {
        bail!("storage: tmpfs max_bytes must be > 0");
    }
    Ok(format!("size={max_bytes},mode=0755"))
}

fn path_to_cstring(path: &Path) -> Result<CString> {
    CString::new(path.as_os_str().as_bytes())
        .map_err(|_| anyhow!("storage: path contains interior NUL: {}", path.display()))
}

fn mount_tmpfs(target: &Path, max_bytes: u64) -> Result<()> {
    let opts = build_tmpfs_mount_options(max_bytes)?;
    let src = CString::new("tmpfs").unwrap();
    let fstype = CString::new("tmpfs").unwrap();
    let c_target = path_to_cstring(target)?;
    let c_opts = CString::new(opts).map_err(|_| anyhow!("storage: invalid tmpfs opts"))?;
    let flags = libc::MS_NOSUID | libc::MS_NODEV;
    let rc = unsafe {
        libc::mount(
            src.as_ptr(),
            c_target.as_ptr(),
            fstype.as_ptr(),
            flags,
            c_opts.as_ptr() as *const libc::c_void,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error())
            .with_context(|| format!("mount tmpfs at {}", target.display()));
    }
    Ok(())
}

fn mount_kernel_overlay(
    lowerdirs: &[PathBuf],
    upperdir: &Path,
    workdir: &Path,
    merged: &Path,
    userxattr: bool,
) -> Result<()> {
    let opts = build_overlay_mount_options(lowerdirs, upperdir, workdir, userxattr)?;
    let src = CString::new("overlay").unwrap();
    let fstype = CString::new("overlay").unwrap();
    let c_target = path_to_cstring(merged)?;
    let c_opts = CString::new(opts).map_err(|_| anyhow!("storage: invalid overlay opts"))?;
    let rc = unsafe {
        libc::mount(
            src.as_ptr(),
            c_target.as_ptr(),
            fstype.as_ptr(),
            0,
            c_opts.as_ptr() as *const libc::c_void,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error())
            .with_context(|| format!("mount kernel overlayfs at {}", merged.display()));
    }
    Ok(())
}

fn mount_fuse_overlayfs(
    bin: &Path,
    bundle_dir: &Path,
    lowerdirs: &[PathBuf],
    upperdir: &Path,
    workdir: &Path,
    merged: &Path,
) -> Result<()> {
    let args = build_fuse_overlayfs_args(lowerdirs, upperdir, workdir, merged)?;
    let mut child = Command::new(bin)
        .args(&args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("spawn fuse-overlayfs: {}", bin.display()))?;

    let deadline = Instant::now() + FUSE_MOUNT_TIMEOUT;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                if !status.success() {
                    let mut err_msg = String::new();
                    if let Some(mut stderr) = child.stderr.take() {
                        let _ = io::Read::read_to_string(&mut stderr, &mut err_msg);
                    }
                    bail!(
                        "fuse-overlayfs exited with {status}: {}",
                        err_msg.trim()
                    );
                }
                return Ok(());
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    let pid = child.id();
                    let _ = fs::write(bundle_dir.join(FUSE_PID_FILE), pid.to_string());
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = fs::remove_file(bundle_dir.join(FUSE_PID_FILE));
                    bail!(
                        "fuse-overlayfs timed out after {}s",
                        FUSE_MOUNT_TIMEOUT.as_secs()
                    );
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(e) => bail!("wait fuse-overlayfs: {e}"),
        }
    }
}

/// Mount an overlayfs rootfs into `<bundle_dir>/rootfs`.
///
/// On any failure after partial setup (e.g. `ram` tmpfs mounted but overlay mount fails),
/// automatically runs [`unmount_and_cleanup`] so no orphan mounts remain.
pub fn mount_rootfs(cfg: &RootfsMountCfg) -> Result<RootfsMount> {
    if cfg.lowerdirs.is_empty() {
        bail!("storage: lowerdirs must not be empty");
    }
    for dir in &cfg.lowerdirs {
        if !dir.is_dir() {
            bail!("storage: lowerdir does not exist or is not a directory: {}", dir.display());
        }
    }

    let backend = match &cfg.backend {
        Some(b) => b.clone(),
        None => detect_backend()?,
    };

    let layer_locks = LayerUseLock::acquire_shared(&cfg.lowerdirs)?;

    let merged_dir = cfg.bundle_dir.join("rootfs");
    fs::create_dir_all(&merged_dir)
        .with_context(|| format!("create merged rootfs dir: {}", merged_dir.display()))?;

    let (upper_dir, work_dir, ram_dir) = match cfg.upper_mode {
        UpperMode::Disk => {
            let upper = cfg.bundle_dir.join("upper");
            let work = cfg.bundle_dir.join("ovl_work");
            fs::create_dir_all(&upper)
                .with_context(|| format!("create upper dir: {}", upper.display()))?;
            fs::create_dir_all(&work)
                .with_context(|| format!("create ovl_work dir: {}", work.display()))?;
            (upper, work, None)
        }
        UpperMode::RamEphemeral { max_bytes } => {
            let ram = cfg.bundle_dir.join("ram");
            fs::create_dir_all(&ram)
                .with_context(|| format!("create ram tmpfs dir: {}", ram.display()))?;
            if let Err(e) = mount_tmpfs(&ram, max_bytes) {
                let _ = unmount_and_cleanup(&cfg.bundle_dir);
                return Err(e);
            }
            let upper = ram.join("upper");
            let work = ram.join("ovl_work");
            if let Err(e) = fs::create_dir_all(&upper).and_then(|_| fs::create_dir_all(&work)) {
                let _ = unmount_and_cleanup(&cfg.bundle_dir);
                return Err(e).with_context(|| "create upper/ovl_work inside ram tmpfs");
            }
            (upper, work, Some(ram))
        }
    };

    let mount_res = match &backend {
        OverlayBackend::KernelOverlay { userxattr } => {
            mount_kernel_overlay(&cfg.lowerdirs, &upper_dir, &work_dir, &merged_dir, *userxattr)
        }
        OverlayBackend::FuseOverlayfs { bin } => mount_fuse_overlayfs(
            bin,
            &cfg.bundle_dir,
            &cfg.lowerdirs,
            &upper_dir,
            &work_dir,
            &merged_dir,
        ),
    };

    if let Err(e) = mount_res {
        let _ = unmount_and_cleanup(&cfg.bundle_dir);
        return Err(e);
    }

    Ok(RootfsMount {
        bundle_dir: cfg.bundle_dir.clone(),
        merged_dir,
        upper_dir,
        work_dir,
        ram_dir,
        backend,
        _layer_locks: layer_locks,
        unmounted: false,
    })
}

fn unescape_mountinfo_path(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 3 < bytes.len() {
            if let Ok(oct) = std::str::from_utf8(&bytes[i + 1..i + 4]) {
                if let Ok(val) = u8::from_str_radix(oct, 8) {
                    out.push(val as char);
                    i += 4;
                    continue;
                }
            }
        }
        out.push(bytes[i] as char);
        i += 1;
    }
    out
}

/// Check `/proc/self/mountinfo` to determine whether `target` is currently a mountpoint.
fn is_mountpoint(target: &Path) -> bool {
    let Ok(canon) = fs::canonicalize(target) else {
        return false;
    };
    let Ok(canon_str) = canon.to_str().ok_or(()) else {
        return false;
    };
    let Ok(content) = fs::read_to_string("/proc/self/mountinfo") else {
        return true; // fail-open: attempt umount if mountinfo unavailable
    };
    for line in content.lines() {
        let mut fields = line.split(' ');
        // mountinfo fields: 0:id 1:parent_id 2:major:minor 3:root 4:mount_point
        if let Some(mp) = fields.nth(4) {
            if unescape_mountinfo_path(mp) == canon_str {
                return true;
            }
        }
    }
    false
}

fn try_umount_target(target: &Path) -> Result<()> {
    if !target.exists() || !is_mountpoint(target) {
        return Ok(());
    }
    let c_target = path_to_cstring(target)?;
    let rc = unsafe { libc::umount2(c_target.as_ptr(), 0) };
    if rc == 0 {
        return Ok(());
    }
    let err = io::Error::last_os_error();
    match err.raw_os_error() {
        Some(libc::EINVAL) | Some(libc::ENOENT) => return Ok(()),
        Some(libc::EBUSY) => {
            let rc2 = unsafe { libc::umount2(c_target.as_ptr(), libc::MNT_DETACH) };
            if rc2 == 0 {
                return Ok(());
            }
            let err2 = io::Error::last_os_error();
            if matches!(err2.raw_os_error(), Some(libc::EINVAL) | Some(libc::ENOENT)) {
                return Ok(());
            }
            return Err(err2).with_context(|| {
                format!("umount2(MNT_DETACH) failed for {}", target.display())
            });
        }
        Some(libc::EPERM) => {
            // Rootless FUSE mounts may require fusermount3 / fusermount -u -z.
            for tool in ["fusermount3", "fusermount"] {
                if let Ok(status) = Command::new(tool)
                    .args(["-u", "-z"])
                    .arg(target)
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status()
                {
                    if status.success() {
                        return Ok(());
                    }
                }
            }
            return Err(err).with_context(|| format!("umount2 failed for {}", target.display()));
        }
        _ => return Err(err).with_context(|| format!("umount2 failed for {}", target.display())),
    }
}

/// Idempotently unmount `<bundle_dir>/rootfs` and `<bundle_dir>/ram` (with `MNT_DETACH` fallback
/// if busy) and stop any tracked `fuse-overlayfs` helper process.
pub fn unmount_and_cleanup(bundle_dir: &Path) -> Result<()> {
    let pid_file = bundle_dir.join(FUSE_PID_FILE);
    if let Ok(raw) = fs::read_to_string(&pid_file) {
        if let Ok(pid) = raw.trim().parse::<libc::pid_t>() {
            if pid > 0 {
                unsafe {
                    libc::kill(pid, libc::SIGTERM);
                }
            }
        }
        let _ = fs::remove_file(&pid_file);
    }

    let mut first_err: Option<anyhow::Error> = None;
    let rootfs = bundle_dir.join("rootfs");
    if let Err(e) = try_umount_target(&rootfs) {
        first_err = Some(e);
    }
    let ram = bundle_dir.join("ram");
    if let Err(e) = try_umount_target(&ram) {
        if first_err.is_none() {
            first_err = Some(e);
        }
    }

    if let Some(e) = first_err {
        return Err(e);
    }
    Ok(())
}

/// Safely commit files, directories, and symlinks from `upper_dir` into `dest_dir`.
///
/// - Never follows symlinks inside `upper_dir` (recreates symlinks verbatim).
/// - Rejects any relative path component containing `..`, root dir, or prefix.
/// - Refuses to write through an existing symlink inside `dest_dir` (replaces the symlink instead).
pub fn commit_upper_to_dir(upper_dir: &Path, dest_dir: &Path) -> Result<CommitStats> {
    if !upper_dir.is_dir() {
        bail!(
            "storage: upper_dir does not exist or is not a directory: {}",
            upper_dir.display()
        );
    }
    fs::create_dir_all(dest_dir)
        .with_context(|| format!("create commit dest_dir: {}", dest_dir.display()))?;

    let mut stats = CommitStats::default();
    commit_dir_recursive(upper_dir, upper_dir, dest_dir, &mut stats)?;
    Ok(stats)
}

fn validate_relative_path(rel: &Path) -> Result<()> {
    for comp in rel.components() {
        match comp {
            Component::Normal(_) => {}
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                bail!(
                    "storage: unsafe path component in commit_upper_to_dir: {}",
                    rel.display()
                );
            }
        }
    }
    Ok(())
}

fn commit_dir_recursive(
    base_upper: &Path,
    cur_upper: &Path,
    dest_root: &Path,
    stats: &mut CommitStats,
) -> Result<()> {
    for entry in fs::read_dir(cur_upper)
        .with_context(|| format!("read upper dir: {}", cur_upper.display()))?
    {
        let entry = entry?;
        let src_path = entry.path();
        let rel = src_path
            .strip_prefix(base_upper)
            .with_context(|| format!("strip prefix on {}", src_path.display()))?;
        validate_relative_path(rel)?;

        let dst_path = dest_root.join(rel);
        let meta = fs::symlink_metadata(&src_path)
            .with_context(|| format!("lstat {}", src_path.display()))?;
        let ftype = meta.file_type();

        // If destination already exists as a symlink, remove it so we never follow it outside dest_root.
        if let Ok(dst_meta) = fs::symlink_metadata(&dst_path) {
            if dst_meta.file_type().is_symlink() {
                fs::remove_file(&dst_path)
                    .with_context(|| format!("remove existing symlink {}", dst_path.display()))?;
            }
        }

        if ftype.is_symlink() {
            let link_target = fs::read_link(&src_path)
                .with_context(|| format!("read_link {}", src_path.display()))?;
            if let Ok(dst_meta) = fs::symlink_metadata(&dst_path) {
                if dst_meta.is_dir() {
                    fs::remove_dir_all(&dst_path)?;
                } else {
                    fs::remove_file(&dst_path)?;
                }
            }
            std::os::unix::fs::symlink(&link_target, &dst_path).with_context(|| {
                format!(
                    "create symlink {} -> {}",
                    dst_path.display(),
                    link_target.display()
                )
            })?;
            stats.symlinks_created += 1;
        } else if ftype.is_dir() {
            if let Ok(dst_meta) = fs::symlink_metadata(&dst_path) {
                if !dst_meta.is_dir() {
                    fs::remove_file(&dst_path)?;
                }
            }
            fs::create_dir_all(&dst_path)
                .with_context(|| format!("create dir {}", dst_path.display()))?;
            let mode = meta.permissions().mode() & 0o7777;
            let _ = fs::set_permissions(&dst_path, fs::Permissions::from_mode(mode));
            stats.dirs_created += 1;
            commit_dir_recursive(base_upper, &src_path, dest_root, stats)?;
        } else if ftype.is_file() {
            if let Ok(dst_meta) = fs::symlink_metadata(&dst_path) {
                if dst_meta.is_dir() {
                    fs::remove_dir_all(&dst_path)?;
                }
            }
            let copied = fs::copy(&src_path, &dst_path).with_context(|| {
                format!("copy {} -> {}", src_path.display(), dst_path.display())
            })?;
            let mode = meta.permissions().mode() & 0o7777;
            let _ = fs::set_permissions(&dst_path, fs::Permissions::from_mode(mode));
            stats.files_copied += 1;
            stats.bytes_copied += copied;
        }
        // Special files (char devices such as overlayfs whiteouts 0/0, FIFOs, sockets) are skipped
        // in plain userspace copy since creating device nodes requires CAP_MKNOD.
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn parse_kernel_version_and_userxattr_threshold() {
        assert_eq!(parse_kernel_version("5.10.99-lts"), Some((5, 10)));
        assert_eq!(parse_kernel_version("5.11.0"), Some((5, 11)));
        assert_eq!(parse_kernel_version("6.8.0-45-generic\n"), Some((6, 8)));
        assert_eq!(parse_kernel_version("invalid"), None);

        assert!(!kernel_version_supports_userxattr(5, 10));
        assert!(kernel_version_supports_userxattr(5, 11));
        assert!(kernel_version_supports_userxattr(6, 1));
    }

    #[test]
    fn select_backend_prefers_kernel_then_fuse() {
        let b = select_backend(true, true, Some(PathBuf::from("/usr/bin/fuse-overlayfs")))
            .expect("kernel overlay");
        assert_eq!(b, OverlayBackend::KernelOverlay { userxattr: true });

        let b_root = select_backend(true, false, None).expect("kernel root overlay");
        assert_eq!(b_root, OverlayBackend::KernelOverlay { userxattr: false });

        let b_fuse = select_backend(false, true, Some(PathBuf::from("/usr/bin/fuse-overlayfs")))
            .expect("fuse fallback");
        assert_eq!(
            b_fuse,
            OverlayBackend::FuseOverlayfs {
                bin: PathBuf::from("/usr/bin/fuse-overlayfs")
            }
        );

        assert!(select_backend(false, true, None).is_err());
    }

    #[test]
    fn escape_overlay_path_handles_colon_comma_backslash() {
        let p = Path::new("/tmp/a:b,c\\d/layer");
        let escaped = escape_overlay_path(p).expect("escape");
        assert_eq!(escaped, "/tmp/a\\:b\\,c\\\\d/layer");
    }

    #[test]
    fn build_overlay_mount_options_and_fuse_args() {
        let lowers = vec![
            PathBuf::from("/store/layers/top:1"),
            PathBuf::from("/store/layers/base"),
        ];
        let upper = PathBuf::from("/bundle/upper");
        let work = PathBuf::from("/bundle/ovl_work");
        let merged = PathBuf::from("/bundle/rootfs");

        let kernel_opts =
            build_overlay_mount_options(&lowers, &upper, &work, true).expect("kernel opts");
        assert_eq!(
            kernel_opts,
            "lowerdir=/store/layers/top\\:1:/store/layers/base,upperdir=/bundle/upper,workdir=/bundle/ovl_work,userxattr"
        );

        let fuse_args =
            build_fuse_overlayfs_args(&lowers, &upper, &work, &merged).expect("fuse args");
        assert_eq!(
            fuse_args,
            vec![
                OsString::from("-o"),
                OsString::from(
                    "lowerdir=/store/layers/top\\:1:/store/layers/base,upperdir=/bundle/upper,workdir=/bundle/ovl_work"
                ),
                OsString::from("/bundle/rootfs"),
            ]
        );

        assert!(build_overlay_mount_options(&[], &upper, &work, true).is_err());
    }

    #[test]
    fn build_tmpfs_mount_options_validates_size() {
        assert_eq!(
            build_tmpfs_mount_options(64 * 1024 * 1024).expect("tmpfs opts"),
            "size=67108864,mode=0755"
        );
        assert!(build_tmpfs_mount_options(0).is_err());
    }

    #[test]
    fn layer_use_lock_blocks_gc_until_dropped() {
        let tmp = TempDir::new().expect("tempdir");
        let layer1 = tmp.path().join("sha256-aaa");
        let layer2 = tmp.path().join("sha256-bbb");
        fs::create_dir_all(&layer1).unwrap();
        fs::create_dir_all(&layer2).unwrap();

        let use_lock = LayerUseLock::acquire_shared(&[layer1.clone(), layer2.clone()])
            .expect("acquire shared");

        // Another shared lock (second sandbox using same layer) must succeed.
        let use_lock2 = LayerUseLock::acquire_shared(&[layer1.clone()]).expect("second shared");

        // GC exclusive non-blocking lock must see EWOULDBLOCK -> Ok(None).
        assert!(try_lock_layer_gc(&layer1).expect("gc try").is_none());
        assert!(try_lock_layer_gc(&layer2).expect("gc try").is_none());

        drop(use_lock);
        // layer1 still locked by use_lock2; layer2 is now free for GC.
        assert!(try_lock_layer_gc(&layer1).expect("gc try").is_none());
        let gc2 = try_lock_layer_gc(&layer2).expect("gc try");
        assert!(gc2.is_some());
        drop(gc2);

        drop(use_lock2);
        let gc1 = try_lock_layer_gc(&layer1).expect("gc try");
        assert!(gc1.is_some());
    }

    #[test]
    fn commit_upper_to_dir_copies_files_dirs_symlinks_safely() {
        let tmp = TempDir::new().expect("tempdir");
        let upper = tmp.path().join("upper");
        let dest = tmp.path().join("dest");
        let outside = tmp.path().join("outside");
        fs::create_dir_all(upper.join("etc/conf.d")).unwrap();
        fs::create_dir_all(&dest).unwrap();
        fs::create_dir_all(&outside).unwrap();

        fs::write(upper.join("etc/conf.d/app.conf"), b"port=8080\n").unwrap();
        std::os::unix::fs::symlink("/bin/busybox", upper.join("etc/sh")).unwrap();

        // Plant a malicious symlink in dest pointing outside; commit_upper_to_dir must replace it,
        // NOT write into `outside`.
        fs::create_dir_all(dest.join("etc")).unwrap();
        std::os::unix::fs::symlink(outside.join("pwned"), dest.join("etc/conf.d")).unwrap();

        let stats = commit_upper_to_dir(&upper, &dest).expect("commit");
        assert_eq!(stats.files_copied, 1);
        assert_eq!(stats.dirs_created, 2);
        assert_eq!(stats.symlinks_created, 1);
        assert_eq!(stats.bytes_copied, 10);

        assert_eq!(
            fs::read_to_string(dest.join("etc/conf.d/app.conf")).unwrap(),
            "port=8080\n"
        );
        assert_eq!(
            fs::read_link(dest.join("etc/sh")).unwrap(),
            PathBuf::from("/bin/busybox")
        );
        assert!(!outside.join("pwned").exists());
    }

    #[test]
    fn unmount_and_cleanup_is_idempotent_on_unmounted_bundle() {
        let tmp = TempDir::new().expect("tempdir");
        let bundle = tmp.path().join("bundle-1");
        fs::create_dir_all(bundle.join("rootfs")).unwrap();
        fs::create_dir_all(bundle.join("ram")).unwrap();

        unmount_and_cleanup(&bundle).expect("idempotent cleanup 1");
        unmount_and_cleanup(&bundle).expect("idempotent cleanup 2");
    }
}
