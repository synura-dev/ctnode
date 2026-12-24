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
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::io::AsRawFd;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

static COMMIT_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

const FUSE_MOUNT_TIMEOUT: Duration = Duration::from_secs(5);
const FUSE_PID_FILE: &str = "fuse-overlayfs.pid";

/// Longest option string the kernel takes (one page, NUL included).
const MOUNT_DATA_MAX: usize = 4095;

/// Everything [`apply_in_child`] needs, built before `spawn`: the child may not allocate.
#[derive(Debug)]
pub struct OverlayPlan {
    merged: CString,
    /// Common parent of the lowers: they are named relative to it, so many layers fit in a page.
    lower_base: Option<CString>,
    opts: CString,
    ram: Option<RamPlan>,
}

#[derive(Debug)]
struct RamPlan {
    dir: CString,
    upper: CString,
    work: CString,
    opts: CString,
}

impl OverlayPlan {
    /// `lowerdirs` go top-most first. Makes the mount point and the upper directories.
    pub fn new(bundle: &Path, lowerdirs: &[PathBuf], upper_mode: UpperMode) -> Result<Self> {
        if !kernel_supports_userxattr_overlay() {
            bail!("storage: overlayfs in a user namespace needs Linux >= 5.11");
        }
        if lowerdirs.is_empty() {
            bail!("storage: lowerdirs must not be empty");
        }
        if let Some(dir) = lowerdirs.iter().find(|d| !d.is_dir()) {
            bail!("storage: lowerdir does not exist or is not a directory: {}", dir.display());
        }
        let mkdir = |d: &Path| {
            fs::create_dir_all(d).with_context(|| format!("create {}", d.display()))
        };
        let merged = bundle.join("rootfs");
        mkdir(&merged)?;
        let (upper, work, ram) = match upper_mode {
            UpperMode::Disk => {
                let (upper, work) = (bundle.join("upper"), bundle.join("ovl_work"));
                mkdir(&upper)?;
                mkdir(&work)?;
                (upper, work, None)
            }
            UpperMode::RamEphemeral { max_bytes } => {
                let dir = bundle.join("ram");
                mkdir(&dir)?;
                let (upper, work) = (dir.join("upper"), dir.join("ovl_work"));
                let ram = RamPlan {
                    opts: CString::new(build_tmpfs_mount_options(max_bytes)?)?,
                    dir: path_to_cstring(&dir)?,
                    upper: path_to_cstring(&upper)?,
                    work: path_to_cstring(&work)?,
                };
                (upper, work, Some(ram))
            }
        };
        let base = lowerdirs[0]
            .parent()
            .filter(|b| !b.as_os_str().is_empty())
            .filter(|b| lowerdirs.iter().all(|d| d.parent() == Some(*b) && d.file_name().is_some()));
        let named: Vec<PathBuf> = lowerdirs
            .iter()
            .map(|d| match (base, d.file_name()) {
                (Some(_), Some(name)) => PathBuf::from(name),
                _ => d.clone(),
            })
            .collect();
        let opts = build_overlay_mount_options(&named, &upper, &work, true)?;
        if opts.len() > MOUNT_DATA_MAX {
            bail!("storage: image has too many layers for one overlay mount ({})", lowerdirs.len());
        }
        Ok(Self {
            merged: path_to_cstring(&merged)?,
            lower_base: base.map(path_to_cstring).transpose()?,
            opts: CString::new(opts)?,
            ram,
        })
    }
}

/// Mount the sandbox rootfs in a mount namespace of its own. For `pre_exec`, after `setns` into
/// the sandbox's user namespace: only syscalls, nothing is allocated, logged or locked. The mounts
/// die with the container and the host never sees them.
pub fn apply_in_child(plan: &OverlayPlan) -> io::Result<()> {
    fn ok(rc: libc::c_int) -> io::Result<()> {
        if rc == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }
    // SAFETY: plain syscalls on NUL-terminated strings owned by `plan` or static.
    unsafe {
        ok(libc::unshare(libc::CLONE_NEWNS))?;
        // private first: nothing mounted below may propagate to the host
        ok(libc::mount(
            std::ptr::null(),
            c"/".as_ptr(),
            std::ptr::null(),
            libc::MS_REC | libc::MS_PRIVATE,
            std::ptr::null(),
        ))?;
        if let Some(ram) = &plan.ram {
            ok(libc::mount(
                c"tmpfs".as_ptr(),
                ram.dir.as_ptr(),
                c"tmpfs".as_ptr(),
                libc::MS_NOSUID | libc::MS_NODEV,
                ram.opts.as_ptr().cast(),
            ))?;
            ok(libc::mkdir(ram.upper.as_ptr(), 0o755))?;
            ok(libc::mkdir(ram.work.as_ptr(), 0o755))?;
        }
        if let Some(base) = &plan.lower_base {
            ok(libc::chdir(base.as_ptr()))?;
        }
        ok(libc::mount(
            c"overlay".as_ptr(),
            plan.merged.as_ptr(),
            c"overlay".as_ptr(),
            libc::MS_NODEV,
            plan.opts.as_ptr().cast(),
        ))?;
        ok(libc::chdir(c"/".as_ptr()))
    }
}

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
    /// If unmounting fails, returns `Err((self, err))` so `_layer_locks` remain held.
    pub fn unmount(mut self) -> std::result::Result<(), (Self, anyhow::Error)> {
        match unmount_and_cleanup(&self.bundle_dir) {
            Ok(()) => {
                self.unmounted = true;
                Ok(())
            }
            Err(e) => Err((self, e)),
        }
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

fn is_mount_permission_denied(err: &anyhow::Error) -> bool {
    err.chain()
        .filter_map(|cause| cause.downcast_ref::<io::Error>())
        .any(|io_err| matches!(io_err.raw_os_error(), Some(libc::EPERM) | Some(libc::EACCES)))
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

    let mut backend = match &cfg.backend {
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
            match mount_kernel_overlay(&cfg.lowerdirs, &upper_dir, &work_dir, &merged_dir, *userxattr) {
                Ok(()) => Ok(()),
                Err(e) if is_mount_permission_denied(&e) => {
                    if let Some(bin) = detect_fuse_overlayfs_bin() {
                        let fuse_res = mount_fuse_overlayfs(
                            &bin,
                            &cfg.bundle_dir,
                            &cfg.lowerdirs,
                            &upper_dir,
                            &work_dir,
                            &merged_dir,
                        )
                        .with_context(|| {
                            format!(
                                "fallback to fuse-overlayfs ({}) after kernel overlayfs permission error: {e:#}",
                                bin.display()
                            )
                        });
                        if fuse_res.is_ok() {
                            backend = OverlayBackend::FuseOverlayfs { bin };
                        }
                        fuse_res
                    } else {
                        Err(e).context(
                            "kernel overlayfs mount denied (rootless without CAP_SYS_ADMIN) and fuse-overlayfs was not found on PATH; install fuse-overlayfs or set CTNODE_FUSE_OVERLAYFS_BIN",
                        )
                    }
                }
                Err(e) => Err(e),
            }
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
    let mut out = Vec::with_capacity(s.len());
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\'
            && i + 3 < bytes.len()
            && bytes[i + 1..i + 4]
                .iter()
                .all(|b| (b'0'..=b'7').contains(b))
        {
            if let Ok(oct) = std::str::from_utf8(&bytes[i + 1..i + 4]) {
                if let Ok(val) = u8::from_str_radix(oct, 8) {
                    out.push(val);
                    i += 4;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Check `/proc/self/mountinfo` to determine whether `target` is currently a mountpoint.
/// Refuses to follow symlinks.
fn is_mountpoint(target: &Path) -> bool {
    match fs::symlink_metadata(target) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return false;
            }
        }
        Err(e) if e.raw_os_error() == Some(libc::ENOTCONN) => return true,
        Err(_) => return false,
    }
    let Ok(canon) = fs::canonicalize(target) else {
        return false;
    };
    let Some(canon_str) = canon.to_str() else {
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

fn try_fusermount(target: &Path) -> bool {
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
                return true;
            }
        }
    }
    false
}

fn try_umount_target(target: &Path) -> Result<()> {
    match fs::symlink_metadata(target) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                bail!(
                    "storage: refusing to unmount symlink target: {}",
                    target.display()
                );
            }
            if !is_mountpoint(target) {
                return Ok(());
            }
        }
        Err(e) if e.raw_os_error() == Some(libc::ENOTCONN) => {
            if try_fusermount(target) {
                return Ok(());
            }
            let c_target = path_to_cstring(target)?;
            let rc = unsafe { libc::umount2(c_target.as_ptr(), libc::MNT_DETACH) };
            if rc == 0 {
                return Ok(());
            }
            let err2 = io::Error::last_os_error();
            if matches!(err2.raw_os_error(), Some(libc::EINVAL) | Some(libc::ENOENT)) {
                return Ok(());
            }
            return Err(err2).with_context(|| {
                format!("detach stale ENOTCONN mountpoint {}", target.display())
            });
        }
        Err(_) => return Ok(()),
    }
    let c_target = path_to_cstring(target)?;
    let rc = unsafe { libc::umount2(c_target.as_ptr(), 0) };
    if rc == 0 {
        return Ok(());
    }
    let err = io::Error::last_os_error();
    match err.raw_os_error() {
        Some(libc::EINVAL) | Some(libc::ENOENT) => Ok(()),
        Some(libc::EBUSY) => {
            let rc2 = unsafe { libc::umount2(c_target.as_ptr(), libc::MNT_DETACH) };
            if rc2 == 0 {
                return Ok(());
            }
            let err2 = io::Error::last_os_error();
            if matches!(err2.raw_os_error(), Some(libc::EINVAL) | Some(libc::ENOENT)) {
                return Ok(());
            }
            if try_fusermount(target) {
                return Ok(());
            }
            Err(err2).with_context(|| {
                format!("umount2(MNT_DETACH) failed for {}", target.display())
            })
        }
        Some(libc::EPERM) => {
            if try_fusermount(target) {
                return Ok(());
            }
            Err(err).with_context(|| format!("umount2 failed for {}", target.display()))
        }
        _ => Err(err).with_context(|| format!("umount2 failed for {}", target.display())),
    }
}

/// Idempotently unmount `<bundle_dir>/rootfs` and `<bundle_dir>/ram` (with `MNT_DETACH` /
/// `fusermount3 -uz` fallback). Never unmounts symlinks and never kills unvalidated PIDs.
pub fn unmount_and_cleanup(bundle_dir: &Path) -> Result<()> {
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

    let pid_file = bundle_dir.join(FUSE_PID_FILE);
    let _ = fs::remove_file(&pid_file);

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

fn remove_existing_dest(dst_path: &Path) -> Result<()> {
    if let Ok(dst_meta) = fs::symlink_metadata(dst_path) {
        if dst_meta.file_type().is_dir() {
            fs::remove_dir_all(dst_path)
                .with_context(|| format!("remove existing dir {}", dst_path.display()))?;
        } else {
            fs::remove_file(dst_path)
                .with_context(|| format!("remove existing entry {}", dst_path.display()))?;
        }
    }
    Ok(())
}

fn copy_file_atomic(src_path: &Path, dst_path: &Path, mode: u32) -> Result<u64> {
    let parent = dst_path
        .parent()
        .ok_or_else(|| anyhow!("storage: dst_path has no parent: {}", dst_path.display()))?;
    let seq = COMMIT_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!(".ctnode-commit-{}-{seq}.tmp", std::process::id()));

    let res = (|| -> Result<u64> {
        let mut src = File::open(src_path)
            .with_context(|| format!("open src file {}", src_path.display()))?;
        let mut tmp = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)
            .with_context(|| format!("create temp file {}", tmp_path.display()))?;
        let copied = io::copy(&mut src, &mut tmp)
            .with_context(|| format!("copy {} -> {}", src_path.display(), tmp_path.display()))?;
        drop(tmp);
        let safe_mode = mode & 0o0777;
        let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(safe_mode));
        fs::rename(&tmp_path, dst_path).with_context(|| {
            format!("rename {} -> {}", tmp_path.display(), dst_path.display())
        })?;
        Ok(copied)
    })();

    if res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    res
}

fn is_opaque_dir(path: &Path) -> bool {
    let Ok(c_path) = path_to_cstring(path) else {
        return false;
    };
    for attr in [
        b"trusted.overlay.opaque\0".as_slice(),
        b"user.overlay.opaque\0".as_slice(),
    ] {
        let mut buf = [0u8; 8];
        let n = unsafe {
            libc::lgetxattr(
                c_path.as_ptr(),
                attr.as_ptr() as *const libc::c_char,
                buf.as_mut_ptr() as *mut libc::c_void,
                buf.len(),
            )
        };
        if n == 1 && buf[0] == b'y' {
            return true;
        }
    }
    false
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

        if ftype.is_char_device()
            && libc::major(meta.rdev()) == 0
            && libc::minor(meta.rdev()) == 0
        {
            // OverlayFS whiteout (char device 0/0): delete corresponding entry in dest_dir.
            remove_existing_dest(&dst_path)?;
        } else if ftype.is_symlink() {
            let link_target = fs::read_link(&src_path)
                .with_context(|| format!("read_link {}", src_path.display()))?;
            remove_existing_dest(&dst_path)?;
            std::os::unix::fs::symlink(&link_target, &dst_path).with_context(|| {
                format!(
                    "create symlink {} -> {}",
                    dst_path.display(),
                    link_target.display()
                )
            })?;
            stats.symlinks_created += 1;
        } else if ftype.is_dir() {
            if is_opaque_dir(&src_path) {
                remove_existing_dest(&dst_path)?;
            } else if let Ok(dst_meta) = fs::symlink_metadata(&dst_path) {
                if dst_meta.file_type().is_symlink() || !dst_meta.is_dir() {
                    fs::remove_file(&dst_path)?;
                } else {
                    // Ensure existing directory is writable while committing children.
                    let _ = fs::set_permissions(&dst_path, fs::Permissions::from_mode(0o700));
                }
            }
            fs::create_dir_all(&dst_path)
                .with_context(|| format!("create dir {}", dst_path.display()))?;
            stats.dirs_created += 1;
            commit_dir_recursive(base_upper, &src_path, dest_root, stats)?;
            let safe_mode = meta.permissions().mode() & 0o0777;
            let _ = fs::set_permissions(&dst_path, fs::Permissions::from_mode(safe_mode));
        } else if ftype.is_file() {
            if let Ok(dst_meta) = fs::symlink_metadata(&dst_path) {
                if dst_meta.is_dir() {
                    fs::remove_dir_all(&dst_path)?;
                }
            }
            let copied = copy_file_atomic(&src_path, &dst_path, meta.permissions().mode())?;
            stats.files_copied += 1;
            stats.bytes_copied += copied;
        }
        // Other special files (non-whiteout devices, FIFOs, sockets) are skipped without
        // disturbing existing entries at dst_path.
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
    fn overlay_plan_names_lowers_relative_to_their_store_and_escapes() {
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path();
        let (top, low) = (base.join("layers/a:1"), base.join("layers/b,2"));
        fs::create_dir_all(&top).unwrap();
        fs::create_dir_all(&low).unwrap();
        let bundle = base.join("bundle");
        let plan = OverlayPlan::new(&bundle, &[top.clone(), low], UpperMode::Disk).unwrap();
        let b = bundle.display();
        assert_eq!(
            plan.opts.to_str().unwrap(),
            format!("lowerdir=a\\:1:b\\,2,upperdir={b}/upper,workdir={b}/ovl_work,userxattr")
        );
        assert_eq!(plan.lower_base, Some(path_to_cstring(&base.join("layers")).unwrap()));
        assert!(bundle.join("rootfs").is_dir() && bundle.join("upper").is_dir());
        assert!(plan.ram.is_none());

        let other = base.join("other");
        fs::create_dir_all(&other).unwrap();
        let ram = UpperMode::RamEphemeral { max_bytes: 4096 };
        let plan = OverlayPlan::new(&bundle, &[top, other], ram).unwrap();
        assert!(plan.lower_base.is_none());
        assert_eq!(plan.ram.unwrap().opts.to_str().unwrap(), "size=4096,mode=0755");
        assert!(OverlayPlan::new(&bundle, &[base.join("gone")], UpperMode::Disk).is_err());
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

    #[test]
    fn unmount_and_cleanup_refuses_symlink_targets() {
        let tmp = TempDir::new().expect("tempdir");
        let bundle = tmp.path().join("bundle-sym");
        fs::create_dir_all(&bundle).unwrap();
        std::os::unix::fs::symlink("/", bundle.join("rootfs")).unwrap();
        assert!(!is_mountpoint(&bundle.join("rootfs")));
        assert!(unmount_and_cleanup(&bundle).is_err());

        let bundle2 = tmp.path().join("bundle-sym-ram");
        fs::create_dir_all(bundle2.join("rootfs")).unwrap();
        std::os::unix::fs::symlink("/", bundle2.join("ram")).unwrap();
        assert!(!is_mountpoint(&bundle2.join("ram")));
        assert!(unmount_and_cleanup(&bundle2).is_err());
    }

    #[test]
    fn unescape_mountinfo_path_preserves_utf8_and_rejects_non_octal() {
        // Space (\040) and UTF-8 multi-byte "việt" preserved intact.
        assert_eq!(
            unescape_mountinfo_path("/mnt/thư\\040mục/việt"),
            "/mnt/thư mục/việt"
        );
        // Non-octal escape like \+07 or \089 must not be decoded.
        assert_eq!(
            unescape_mountinfo_path("/mnt/a\\+07b\\089c"),
            "/mnt/a\\+07b\\089c"
        );
    }

    #[test]
    fn commit_upper_to_dir_handles_readonly_dir_strips_setuid_and_preserves_hardlink() {
        let tmp = TempDir::new().expect("tempdir");
        let upper = tmp.path().join("upper");
        let dest = tmp.path().join("dest");
        let outside = tmp.path().join("outside");
        fs::create_dir_all(upper.join("ro_dir")).unwrap();
        fs::create_dir_all(&dest).unwrap();
        fs::create_dir_all(&outside).unwrap();

        // File inside a 0o555 read-only directory with setuid bit (0o4755).
        let src_file = upper.join("ro_dir/tool");
        fs::write(&src_file, b"new-content").unwrap();
        fs::set_permissions(&src_file, fs::Permissions::from_mode(0o4755)).unwrap();
        fs::set_permissions(upper.join("ro_dir"), fs::Permissions::from_mode(0o555)).unwrap();

        // Pre-existing hardlink in dest pointing to outside/anchor; atomic rename must NOT
        // overwrite outside/anchor.
        let anchor = outside.join("anchor");
        fs::write(&anchor, b"original-anchor").unwrap();
        fs::create_dir_all(dest.join("ro_dir")).unwrap();
        fs::hard_link(&anchor, dest.join("ro_dir/tool")).unwrap();

        let stats = commit_upper_to_dir(&upper, &dest).expect("commit ro_dir");
        assert_eq!(stats.files_copied, 1);
        assert_eq!(stats.dirs_created, 1);

        // Restore write bit on upper/ro_dir so TempDir cleanup succeeds cleanly.
        let _ = fs::set_permissions(upper.join("ro_dir"), fs::Permissions::from_mode(0o755));
        let _ = fs::set_permissions(dest.join("ro_dir"), fs::Permissions::from_mode(0o755));

        assert_eq!(fs::read_to_string(dest.join("ro_dir/tool")).unwrap(), "new-content");
        assert_eq!(fs::read_to_string(&anchor).unwrap(), "original-anchor");

        let dst_mode = fs::symlink_metadata(dest.join("ro_dir/tool"))
            .unwrap()
            .permissions()
            .mode()
            & 0o7777;
        assert_eq!(dst_mode, 0o0755, "setuid bit must be stripped");
    }

    #[test]
    fn is_mount_permission_denied_matches_eperm_and_eacces() {
        let eperm = anyhow::Error::new(io::Error::from_raw_os_error(libc::EPERM))
            .context("mount kernel overlayfs");
        let eacces = anyhow::Error::new(io::Error::from_raw_os_error(libc::EACCES))
            .context("mount kernel overlayfs");
        let einval = anyhow::Error::new(io::Error::from_raw_os_error(libc::EINVAL))
            .context("mount kernel overlayfs");

        assert!(is_mount_permission_denied(&eperm));
        assert!(is_mount_permission_denied(&eacces));
        assert!(!is_mount_permission_denied(&einval));
    }

    #[test]
    fn mount_rootfs_disk_falls_back_to_fuse_overlayfs_when_rootless() {
        if detect_fuse_overlayfs_bin().is_none() {
            return;
        }
        let tmp = TempDir::new().expect("tempdir");
        let lower = tmp.path().join("lower");
        let bundle = tmp.path().join("bundle");
        fs::create_dir_all(&lower).unwrap();
        fs::write(lower.join("hello.txt"), b"from-lower\n").unwrap();

        let cfg = RootfsMountCfg {
            bundle_dir: bundle.clone(),
            lowerdirs: vec![lower],
            upper_mode: UpperMode::Disk,
            backend: None,
        };
        let mount = mount_rootfs(&cfg).expect("mount_rootfs with UpperMode::Disk");
        assert_eq!(
            fs::read_to_string(mount.merged_dir().join("hello.txt")).unwrap(),
            "from-lower\n"
        );
        fs::write(mount.merged_dir().join("written.txt"), b"from-upper\n").unwrap();
        assert_eq!(
            fs::read_to_string(mount.upper_dir().join("written.txt")).unwrap(),
            "from-upper\n"
        );
        mount.unmount().map_err(|(_, e)| e).expect("unmount rootfs");
        assert!(!is_mountpoint(&bundle.join("rootfs")));
    }
}
