//! OverlayFS rootfs mount plan, RAM-ephemeral upperdir, and layer `flock` protection for `CrunDirectDriver`.
//!
//! - Kernel `overlayfs` with `userxattr` (Linux >= 5.11), mounted inside the sandbox's user namespace
//!   by [`apply_in_child`]; there is no host mount and no fallback.
//! - Two `upperdir` modes:
//!   - `UpperMode::Disk`: `<bundle_dir>/upper` + `<bundle_dir>/ovl_work`.
//!   - `UpperMode::RamEphemeral { max_bytes }`: a size-capped `tmpfs` at `<bundle_dir>/ram` holding
//!     `upper/` + `ovl_work/`, visible to the sandbox only and **lost when it stops** (Linux >= 6.6).
//! - Holds shared `flock(LOCK_SH)` on `<layer>.use.lock` while in use so GC (`try_lock_layer_gc`
//!   with `LOCK_EX | LOCK_NB`) never deletes an in-use layer.
//! - `unmount_and_cleanup(bundle_dir)` removes the host mounts left by a bundle of an older ctnode.

use anyhow::{anyhow, bail, Context, Result};
use std::ffi::CString;
use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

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
                // overlayfs `userxattr` needs `user.*` xattrs on the upper: tmpfs has them since 6.6
                if !kernel_release().is_some_and(|v| v >= (6, 6)) {
                    bail!("storage: the RAM upper needs Linux >= 6.6");
                }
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

/// Upperdir storage policy for a sandbox rootfs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpperMode {
    /// Persistent upperdir on disk (`<bundle_dir>/upper` + `<bundle_dir>/ovl_work`).
    Disk,
    /// `tmpfs` upperdir at `<bundle_dir>/ram`, mounted in the sandbox's mount namespace with a strict
    /// size cap: everything written to the rootfs is lost when the sandbox stops.
    RamEphemeral { max_bytes: u64 },
}

impl Default for UpperMode {
    fn default() -> Self {
        Self::Disk
    }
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

fn kernel_release() -> Option<(u32, u32)> {
    parse_kernel_version(&fs::read_to_string("/proc/sys/kernel/osrelease").ok()?)
}

/// Check if the running kernel supports `overlay` filesystem with `userxattr` (Linux >= 5.11).
pub fn kernel_supports_userxattr_overlay() -> bool {
    let Some((major, minor)) = kernel_release() else {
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

/// Build mount options string for an ephemeral `tmpfs` upperdir.
pub fn build_tmpfs_mount_options(max_bytes: u64) -> Result<String> {
    if max_bytes == 0 {
        bail!("storage: tmpfs max_bytes must be > 0");
    }
    // one inode per 4 KiB of `size`: empty files cost kernel memory that `size=` does not count
    let inodes = (max_bytes / 4096).clamp(4096, 1 << 20);
    Ok(format!("size={max_bytes},mode=0755,nr_inodes={inodes}"))
}

fn path_to_cstring(path: &Path) -> Result<CString> {
    CString::new(path.as_os_str().as_bytes())
        .map_err(|_| anyhow!("storage: path contains interior NUL: {}", path.display()))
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

/// For bundles of an older ctnode: idempotently unmount `<bundle_dir>/rootfs` and `<bundle_dir>/ram` (with `MNT_DETACH` /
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

    if let Some(e) = first_err {
        return Err(e);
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
    fn escape_overlay_path_handles_colon_comma_backslash() {
        let p = Path::new("/tmp/a:b,c\\d/layer");
        let escaped = escape_overlay_path(p).expect("escape");
        assert_eq!(escaped, "/tmp/a\\:b\\,c\\\\d/layer");
    }

    #[test]
    fn build_overlay_mount_options_lists_layers_and_userxattr() {
        let lowers = vec![
            PathBuf::from("/store/layers/top:1"),
            PathBuf::from("/store/layers/base"),
        ];
        let upper = PathBuf::from("/bundle/upper");
        let work = PathBuf::from("/bundle/ovl_work");
        let kernel_opts =
            build_overlay_mount_options(&lowers, &upper, &work, true).expect("kernel opts");
        assert_eq!(
            kernel_opts,
            "lowerdir=/store/layers/top\\:1:/store/layers/base,upperdir=/bundle/upper,workdir=/bundle/ovl_work,userxattr"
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
        assert_eq!(plan.ram.unwrap().opts.to_str().unwrap(), "size=4096,mode=0755,nr_inodes=4096");
        assert!(OverlayPlan::new(&bundle, &[base.join("gone")], UpperMode::Disk).is_err());
    }

    #[test]
    fn build_tmpfs_mount_options_validates_size() {
        assert_eq!(
            build_tmpfs_mount_options(64 * 1024 * 1024).expect("tmpfs opts"),
            "size=67108864,mode=0755,nr_inodes=16384"
        );
        assert!(build_tmpfs_mount_options(0).is_err());
    }

    #[test]
    fn tmpfs_inodes_scale_with_size_within_bounds() {
        let inodes = |bytes| {
            let opts = build_tmpfs_mount_options(bytes).unwrap();
            let v = opts.split(',').find_map(|o| o.strip_prefix("nr_inodes="));
            v.expect("nr_inodes").parse::<u64>().unwrap()
        };
        assert_eq!(inodes(1), 4096);
        assert_eq!(inodes(1 << 30), 1 << 18);
        assert_eq!(inodes(u64::MAX), 1 << 20);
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
}
