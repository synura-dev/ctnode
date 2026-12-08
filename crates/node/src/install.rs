//! `ctnode install` / `ctnode uninstall`: run as the current user; one-time sudo only to delegate cgroup controllers.
//! Pure decisions (controllers -> missing, plan) + injected `Runner` so tests never touch sudo or /etc.
use anyhow::{anyhow, bail, Result};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

/// Controllers gVisor limits need delegated to the user manager.
pub const NEED: [&str; 5] = ["cpu", "cpuset", "io", "memory", "pids"];
/// First line of the delegate drop-in; uninstall only removes files carrying it.
pub const MARKER: &str = "# ctnode-managed: ctnode install";
/// Pre-rename marker (written by ctmgr-era installs): still recognised so uninstall can remove those files.
pub const LEGACY_MARKER: &str = "# ctmgr-managed: ctnode install";

/// True when a file's first line is one of our markers (current or pre-rename).
pub fn is_marker(first: Option<&str>) -> bool {
    first == Some(MARKER) || first == Some(LEGACY_MARKER)
}

/// Runs one privileged `sh -c <script>` (production: `sudo sh -c`).
pub trait Runner {
    fn sudo_sh(&self, script: &str) -> Result<()>;
}

pub struct SudoRunner;
impl Runner for SudoRunner {
    fn sudo_sh(&self, script: &str) -> Result<()> {
        let st = std::process::Command::new("sudo")
            .args(["sh", "-c", script])
            .status()?;
        if st.success() {
            Ok(())
        } else {
            bail!("sudo sh failed: {st}")
        }
    }
}

/// Paths that tests redirect into a tempdir.
pub struct Paths {
    /// .../user@UID.service/cgroup.controllers
    pub controllers: PathBuf,
    /// /etc/systemd/system/user@UID.service.d/delegate.conf
    pub delegate: PathBuf,
    pub uid: u32,
}

impl Paths {
    pub fn for_uid(uid: u32) -> Self {
        Paths {
            uid,
            controllers: format!(
                "/sys/fs/cgroup/user.slice/user-{uid}.slice/user@{uid}.service/cgroup.controllers"
            )
            .into(),
            delegate: format!("/etc/systemd/system/user@{uid}.service.d/ctnode-delegate.conf")
                .into(),
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Delegation {
    AlreadyOk,
    Applied,
    /// Drop-in is in place but user@UID.service is not running: cannot verify yet.
    PendingLogin,
}

/// Needed controllers absent from a `cgroup.controllers` text.
pub fn missing(have: &str) -> Vec<&'static str> {
    let have: Vec<&str> = have.split_whitespace().collect();
    NEED.into_iter().filter(|c| !have.contains(c)).collect()
}

/// None = file absent (user@UID.service not running).
fn read_controllers(p: &Paths) -> Option<String> {
    std::fs::read_to_string(&p.controllers).ok()
}

/// Preferred first: a re-login re-reads the unit; `restart user@` kills every process of the user.
pub fn relogin_hint(uid: u32) -> String {
    format!("log out and back in (preferred); `sudo systemctl restart user@{uid}.service` also works but kills ALL your processes")
}

pub fn pending_hint(uid: u32) -> String {
    format!(
        "user@{uid}.service is not running, so controllers cannot be verified yet: log in to a systemd session, or run `loginctl enable-linger $USER`; then re-run `ctnode install`"
    )
}

fn delegate_content() -> String {
    format!("{MARKER}\n[Service]\nDelegate={}\n", NEED.join(" "))
}

/// Delegate controllers if missing: at most ONE sudo call; none when already delegated or our drop-in is already in place.
/// Only `ctnode-delegate.conf` is ever written (systemd merges `Delegate=`); an admin's `delegate.conf` is never touched.
pub fn ensure_delegation(p: &Paths, r: &dyn Runner) -> Result<Delegation> {
    let miss = read_controllers(p).as_deref().map(missing);
    if miss.as_ref().is_some_and(|m| m.is_empty()) {
        return Ok(Delegation::AlreadyOk);
    }
    if !std::fs::read_to_string(&p.delegate).is_ok_and(|s| s == delegate_content()) {
        let dir = p
            .delegate
            .parent()
            .ok_or_else(|| anyhow!("bad delegate path"))?;
        eprintln!(
            "cgroup controllers [{}] are not delegated to your user manager; gVisor needs them for sandbox limits.\n\
             Running ONE sudo command to write {} and reload systemd.",
            miss.as_ref().map_or_else(|| NEED.join(" "), |m| m.join(" ")),
            p.delegate.display()
        );
        let script = format!(
            "mkdir -p '{d}' && printf '%s' '{c}' > '{f}' && systemctl daemon-reload",
            d = dir.display(),
            c = delegate_content(),
            f = p.delegate.display()
        );
        r.sudo_sh(&script)?;
    }
    match read_controllers(p).as_deref().map(missing) {
        None => Ok(Delegation::PendingLogin),
        Some(m) if m.is_empty() => Ok(Delegation::Applied),
        Some(m) => bail!(
            "controllers still missing: {}. {} then re-run `ctnode install` (user@{}.service)",
            m.join(" "),
            relogin_hint(p.uid),
            p.uid
        ),
    }
}

/// Remove OUR drop-in only if it exists and carries `MARKER`. Returns whether a sudo call removed it.
pub fn remove_delegation(p: &Paths, r: &dyn Runner) -> Result<bool> {
    // current name + pre-rename `ctmgr-delegate.conf` (same directory); each only when it carries our marker
    let legacy = p.delegate.with_file_name("ctmgr-delegate.conf");
    let ours: Vec<&PathBuf> = [&p.delegate, &legacy]
        .into_iter()
        .filter(|f| std::fs::read_to_string(f).is_ok_and(|s| is_marker(s.lines().next())))
        .collect();
    if ours.is_empty() {
        return Ok(false);
    }
    let dir = p
        .delegate
        .parent()
        .ok_or_else(|| anyhow!("bad delegate path"))?;
    let files = ours
        .iter()
        .map(|f| format!("'{}'", f.display()))
        .collect::<Vec<_>>()
        .join(" ");
    r.sudo_sh(&format!(
        "rm -f {files} && rmdir --ignore-fail-on-non-empty '{d}' && systemctl daemon-reload",
        d = dir.display()
    ))?;
    Ok(true)
}

/// Host-only command: refuse inside a container (the node container installs its own runtime at startup).
pub fn check_host(in_container: bool) -> Result<()> {
    if in_container {
        bail!("`ctnode install/uninstall` is a HOST command; you are inside a container. Run it on the host as a normal user");
    }
    Ok(())
}

/// True when running inside a podman/docker container.
pub fn in_container() -> bool {
    let markers = [
        "/run/.containerenv",
        "/.dockerenv",
        "/run/systemd/container",
    ]
    .map(|p| Path::new(p).exists());
    // unreadable /proc/1/environ (not root) is ignored
    container_from(
        &markers,
        std::fs::read("/proc/1/environ")
            .ok()
            .map(|b| String::from_utf8_lossy(&b).into_owned())
            .as_deref(),
    )
}

/// Pure part of `in_container`: any marker file present, or `container=` in PID 1's environment.
pub fn container_from(markers: &[bool], pid1_environ: Option<&str>) -> bool {
    markers.iter().any(|&m| m)
        || pid1_environ.is_some_and(|e| e.split('\0').any(|v| v.starts_with("container=")))
}

/// `ctnode install` (host, current user): delegate controllers (one sudo at most). Runtime/drop-in/cache are
/// installed by the node container at startup, so nothing else is written here.
/// shortcut: rootful/system-service mode (`--system`) not implemented.
pub fn install(p: &Paths, r: &dyn Runner, in_container: bool) -> Result<Delegation> {
    check_host(in_container)?;
    ensure_delegation(p, r)
}

pub const NEXT_STEP: &str = "next: run deploy/v2/join-node.sh to start the node container";
pub const PURGE_HINT: &str = "node container, Quadlet unit and volume are NOT removed; remove them yourself (systemctl --user disable --now <unit>; podman rm -f <node>; podman volume rm <vol>)";

/// `ctnode uninstall` (host): remove the marked delegate drop-in (one sudo). Returns whether it was removed.
/// shortcut: no `--purge` flag yet; container/Quadlet/volume removal is only printed (`PURGE_HINT`).
pub fn uninstall(p: &Paths, r: &dyn Runner, in_container: bool) -> Result<bool> {
    check_host(in_container)?;
    remove_delegation(p, r)
}

// ---- opt-in hard disk cap: loop-mounted XFS (prjquota) + root quota helper service ----
pub const QUOTA_SERVICE: &str = "ctnode-quota.service";
pub const QUOTA_BIN: &str = "/usr/local/libexec/ctnode/ctnode";
pub const UNIT_DIR: &str = "/etc/systemd/system";

/// "50G" / "500M" / "1T" / plain bytes (binary multiples). Min 64 MiB (XFS needs room).
pub fn parse_size(s: &str) -> Result<u64> {
    let s = s.trim();
    let (num, mul) = match s.chars().last() {
        Some('K' | 'k') => (&s[..s.len() - 1], 1u64 << 10),
        Some('M' | 'm') => (&s[..s.len() - 1], 1 << 20),
        Some('G' | 'g') => (&s[..s.len() - 1], 1 << 30),
        Some('T' | 't') => (&s[..s.len() - 1], 1 << 40),
        _ => (s, 1),
    };
    let n: u64 = num
        .parse()
        .map_err(|_| anyhow!("bad size {s:?} (use e.g. 50G)"))?;
    let b = n
        .checked_mul(mul)
        .ok_or_else(|| anyhow!("size too large"))?;
    if b < 64 << 20 {
        bail!("size must be at least 64M");
    }
    Ok(b)
}

/// systemd path escaping (`systemd-escape -p`) for `.mount` unit names.
pub fn escape_path(p: &str) -> String {
    let t = p.trim_matches('/');
    if t.is_empty() {
        return "-".into();
    }
    let mut o = String::new();
    for (i, c) in t.chars().enumerate() {
        match c {
            '/' => o.push('-'),
            c if c.is_ascii_alphanumeric() || c == '_' || c == ':' || (c == '.' && i > 0) => {
                o.push(c)
            }
            c => o.push_str(&format!("\\x{:02x}", c as u32)),
        }
    }
    o
}

#[derive(Debug, Clone)]
pub struct DiskOpts {
    pub size_bytes: u64,
    pub image: PathBuf,
    pub mountpoint: PathBuf,
    /// directory under the mountpoint handed to the node user (the helper's --root)
    pub subdir: String,
    pub socket: PathBuf,
    pub uid: u32,
    pub gid: u32,
    /// set by `prepare_disk`; `Grow` adds the online extend steps to the install script
    pub plan: DiskPlan,
}

/// What a (re-)run of `install --disk-quota` does to the image.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiskPlan {
    Create,
    Grow { from: u64 },
    Noop,
    Refuse { current: u64 },
}

/// Pure decision: `current` = existing image apparent size (None: no image yet).
pub fn plan_disk(current: Option<u64>, want: u64) -> DiskPlan {
    match current {
        None => DiskPlan::Create,
        Some(c) if want > c => DiskPlan::Grow { from: c },
        Some(c) if want == c => DiskPlan::Noop,
        Some(c) => DiskPlan::Refuse { current: c },
    }
}

/// Free space to keep on the host fs after growing: max(5 GiB, 5% of the fs).
pub fn reserve_bytes(fs_total: u64) -> u64 {
    (5u64 << 30).max(fs_total / 20)
}

/// Err(message) when the extra `need` bytes (+ reserve) do not fit in `avail`.
pub fn check_space(need: u64, avail: u64, fs_total: u64, dir: &Path) -> Result<()> {
    let r = reserve_bytes(fs_total);
    if avail < need.saturating_add(r) {
        bail!("not enough free space on {}: need {} MiB to grow + {} MiB reserve, only {} MiB free (pick a smaller --disk-size or free space)", dir.display(), need >> 20, r >> 20, avail >> 20);
    }
    Ok(())
}

pub const DISK_TOOLS: [(&str, &str); 5] = [
    ("mkfs.xfs", "xfsprogs"),
    ("xfs_growfs", "xfsprogs"),
    ("losetup", "util-linux"),
    ("fallocate", "util-linux"),
    ("findmnt", "util-linux"),
];

/// Message for missing tools (None: all present). Names the package to install.
pub fn missing_tools_message(missing: &[&str]) -> Option<String> {
    if missing.is_empty() {
        return None;
    }
    let mut pk: Vec<&str> = DISK_TOOLS
        .iter()
        .filter(|(t, _)| missing.contains(t))
        .map(|(_, p)| *p)
        .collect();
    pk.dedup();
    Some(format!(
        "missing tools: {} (install: {}, e.g. apt install {} / dnf install {})",
        missing.join(", "),
        pk.join(" + "),
        pk.join(" "),
        pk.join(" ")
    ))
}

pub fn refuse_message(current: u64, want: u64) -> String {
    format!("--disk-size {} MiB is smaller than the existing image ({} MiB); XFS cannot shrink. To go smaller: ctnode uninstall --purge-data, then install again", want >> 20, current >> 20)
}

fn tool_found(t: &str) -> bool {
    let path = std::env::var("PATH").unwrap_or_default();
    let found = path
        .split(':')
        .chain(["/usr/local/sbin", "/usr/sbin", "/sbin"])
        .any(|d| !d.is_empty() && Path::new(d).join(t).is_file());
    found
}

fn fs_space(dir: &Path) -> Option<(u64, u64)> {
    let mut d = dir;
    while !d.exists() {
        d = d.parent()?;
    }
    let c = std::ffi::CString::new(d.to_str()?).ok()?;
    let mut v: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(c.as_ptr(), &mut v) } != 0 {
        return None;
    }
    let fr = v.f_frsize as u64;
    Some((v.f_bavail as u64 * fr, v.f_blocks as u64 * fr))
}

/// The image is preallocated (never overcommits the host): `need` bytes + reserve must be free on its filesystem.
fn space_ok(o: &DiskOpts, need: u64) -> Result<()> {
    let dir = o.image.parent().unwrap_or(Path::new("/"));
    match fs_space(dir) {
        Some((avail, total)) => check_space(need, avail, total, dir),
        None => bail!(
            "cannot read free space of {} (statvfs failed); refusing to preallocate blindly",
            dir.display()
        ),
    }
}

/// Preflight (no change made): tools, shrink refusal, free space for the growth. Sets `o.plan`.
pub fn prepare_disk(o: &mut DiskOpts, in_container: bool) -> Result<()> {
    check_host(in_container)?;
    o.validate()?;
    let missing: Vec<&str> = DISK_TOOLS
        .iter()
        .map(|(t, _)| *t)
        .filter(|t| !tool_found(t))
        .collect();
    if let Some(m) = missing_tools_message(&missing) {
        bail!(m);
    }
    let md = std::fs::metadata(&o.image).ok();
    let (plan, need) = plan_and_need(
        md.as_ref().map(|m| m.len()),
        md.as_ref().map_or(0, |m| m.blocks() * 512),
        o.size_bytes,
    );
    o.plan = plan;
    match plan {
        DiskPlan::Refuse { current } => bail!(refuse_message(current, o.size_bytes)),
        _ if need > 0 => space_ok(o, need)?,
        _ => {}
    }
    Ok(())
}

/// Pure: plan on the APPARENT size (st_blocks can exceed it on ext4: extent metadata), and charge free space for what is
/// not yet really allocated: want - min(allocated, apparent). A sparse image of the right size is Noop but still needs
/// its holes filled (the script runs fallocate whenever the image exists).
pub fn plan_and_need(apparent: Option<u64>, allocated: u64, want: u64) -> (DiskPlan, u64) {
    let plan = plan_disk(apparent, want);
    let need = match (plan, apparent) {
        (DiskPlan::Create, _) => want,
        (DiskPlan::Refuse { .. }, _) => 0,
        (_, a) => want.saturating_sub(allocated.min(a.unwrap_or(0))),
    };
    (plan, need)
}

impl DiskOpts {
    pub fn new(size_bytes: u64, uid: u32, gid: u32) -> Self {
        DiskOpts {
            size_bytes,
            image: "/var/lib/ctnode/disk.img".into(),
            mountpoint: "/var/lib/ctnode/disk".into(),
            subdir: "node".into(),
            socket: crate::quota_helper::DEFAULT_SOCKET.into(),
            uid,
            gid,
            plan: DiskPlan::Create,
        }
    }
    pub fn mount_unit(&self) -> String {
        format!("{}.mount", escape_path(&self.mountpoint.to_string_lossy()))
    }
    pub fn root(&self) -> PathBuf {
        self.mountpoint.join(&self.subdir)
    }
    /// Paths go into single-quoted sh and unit files: refuse anything that could break out.
    pub fn validate(&self) -> Result<()> {
        for p in [
            self.image.to_string_lossy(),
            self.mountpoint.to_string_lossy(),
            self.socket.to_string_lossy(),
            self.subdir.as_str().into(),
        ] {
            if p.is_empty()
                || !p
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || "/._-".contains(c))
            {
                bail!("unsupported characters in {p:?} (allowed: letters digits / . _ -)");
            }
        }
        if !self.image.is_absolute()
            || !self.mountpoint.is_absolute()
            || !self.socket.is_absolute()
            || self.subdir.contains('/')
            || self.subdir.starts_with('.')
        {
            bail!("image/mount/socket must be absolute paths and subdir a plain name");
        }
        // the unit has a fixed RuntimeDirectory=ctnode-quota: a socket elsewhere would leave the helper unable to start
        if self.socket.components().any(|c| c.as_os_str() == "..")
            || self.socket.parent() != Some(Path::new("/run/ctnode-quota"))
        {
            bail!("socket must be directly under /run/ctnode-quota/");
        }
        Ok(())
    }
}

pub fn mount_unit_text(o: &DiskOpts) -> String {
    format!(
        "{MARKER}\n[Unit]\nDescription=ctnode node storage (XFS prjquota on loop image)\n\n[Mount]\nWhat={}\nWhere={}\nType=xfs\nOptions=loop,prjquota\n\n[Install]\nWantedBy=multi-user.target\n",
        o.image.display(),
        o.mountpoint.display()
    )
}

/// Root-owned record of the effective install options, read back by `uninstall` (flags are not repeated there).
pub const DISK_CONF: &str = "/etc/ctnode/disk-quota.conf";

pub fn disk_conf_text(o: &DiskOpts) -> String {
    format!(
        "{MARKER}\nimage={}\nmount={}\nsubdir={}\nsocket={}\n",
        o.image.display(),
        o.mountpoint.display(),
        o.subdir,
        o.socket.display()
    )
}

/// Options recorded by `install` (None: no/foreign/invalid file -> caller falls back to defaults). Size/uid/gid are not needed to uninstall.
pub fn load_disk_opts(conf: &Path) -> Option<DiskOpts> {
    let t = std::fs::read_to_string(conf).ok()?;
    let mut l = t.lines();
    if !is_marker(l.next()) {
        return None;
    }
    let mut o = DiskOpts::new(0, 0, 0);
    for line in l {
        match line.split_once('=')? {
            ("image", v) => o.image = v.into(),
            ("mount", v) => o.mountpoint = v.into(),
            ("subdir", v) => o.subdir = v.into(),
            ("socket", v) => o.socket = v.into(),
            _ => {}
        }
    }
    // The socket rule (fixed RuntimeDirectory) only matters at install time: an older conf with another socket must
    // still let uninstall find the custom mount/image, so fall back to the default socket instead of rejecting.
    let sock = std::mem::replace(&mut o.socket, crate::quota_helper::DEFAULT_SOCKET.into());
    o.validate().ok()?;
    o.socket = sock;
    if o.validate().is_err() {
        o.socket = crate::quota_helper::DEFAULT_SOCKET.into();
    }
    Some(o)
}

/// Turn on direct I/O for the loop device backing `mp` (avoids the double page cache: XFS + backing file). Best effort:
/// the caller makes failure non-fatal (`ExecStartPre=-`). Escaped for a double-quoted systemd command.
pub fn loop_direct_io_cmd(mp: &str) -> String {
    let c = format!("dev=$(df --output=source '{mp}' | tail -n1); case \"$dev\" in /dev/loop*) losetup --direct-io=on \"$dev\";; esac");
    c.replace('$', "$$").replace('"', "\\\"")
}

/// Helper unit. Hardening (the helper is ROOT and parses input from the node user's socket):
/// - CapabilityBoundingSet is only what the ioctls/syscalls need: CAP_SYS_ADMIN (quotactl Q_XSETQLIM), CAP_DAC_READ_SEARCH
///   (open/list sandbox-owned trees of any mode), CAP_FOWNER (FS_IOC_FSSETXATTR on files owned by sandbox subuids),
///   CAP_CHOWN (socket group change in `serve`). CAP_DAC_OVERRIDE is NOT granted: the helper only opens O_RDONLY and
///   never writes file data (shortcut: unverified on a real host; re-add it if a set fails with EACCES).
/// - ProtectSystem=strict + ReadWritePaths (mount + socket dir): nothing else is writable. PrivateNetwork + AF_UNIX only.
/// - LimitNOFILE/CPUQuota/IOWeight bound a walk storm; Restart=always with no start limit: a crash must never leave the
///   node without its cap helper (the node fails closed on create meanwhile).
pub fn service_unit_text(o: &DiskOpts) -> String {
    let sock_dir = o
        .socket
        .parent()
        .unwrap_or(Path::new("/run"))
        .display()
        .to_string();
    format!(
        "{MARKER}\n[Unit]\nDescription=ctnode disk quota helper\nRequires={m}\nAfter={m}\nStartLimitIntervalSec=0\n\n[Service]\nExecStartPre=-/bin/sh -c \"{dio}\"\nExecStart={QUOTA_BIN} quota-helper --root {r} --socket {s} --group {g} --allow-uid {u}\nRuntimeDirectory=ctnode-quota\nRuntimeDirectoryMode=0755\nRestart=always\nRestartSec=2\nNoNewPrivileges=yes\nProtectSystem=strict\nReadWritePaths={mp} {sd}\nProtectHome=yes\nPrivateNetwork=yes\nRestrictAddressFamilies=AF_UNIX\nCapabilityBoundingSet=CAP_SYS_ADMIN CAP_DAC_READ_SEARCH CAP_FOWNER CAP_CHOWN\nLimitNOFILE=1024\nMemoryMax=256M\nCPUQuota=50%\nIOWeight=50\n\n[Install]\nWantedBy=multi-user.target\n",
        dio = loop_direct_io_cmd(&o.mountpoint.to_string_lossy()),
        m = o.mount_unit(),
        r = o.root().display(),
        s = o.socket.display(),
        g = o.gid,
        u = o.uid,
        mp = o.mountpoint.display(),
        sd = sock_dir,
    )
}

/// The ONE privileged script for `install --disk-quota`: image, mkfs, units, helper binary (root-owned copy: a root
/// service must never exec a user-writable file), start.
pub fn disk_install_script(o: &DiskOpts, unit_dir: &Path, exe: &Path) -> String {
    let (mu, mf) = (o.mount_unit(), unit_dir.join(o.mount_unit()));
    let sf = unit_dir.join(QUOTA_SERVICE);
    let bin_dir = Path::new(QUOTA_BIN).parent().unwrap().display().to_string();
    // Grow: allocate the extra space first (fallocate: the host cannot overcommit). Whenever the image already exists
    // (Grow and Noop: Noop recovers a half-done grow), once mounted refresh the loop device and grow XFS online (both
    // idempotent). The device comes from the mount itself (findmnt, first line only: a stacked mount prints several),
    // never `losetup -j` (may name another loop). Last, the helper restarts: a re-run may have replaced its binary/unit.
    let pre = if matches!(o.plan, DiskPlan::Grow { .. } | DiskPlan::Noop) {
        format!("fallocate -l {} '{}'; ", o.size_bytes, o.image.display())
    } else {
        String::new()
    };
    let post = if matches!(o.plan, DiskPlan::Grow { .. } | DiskPlan::Noop) {
        format!(
            "; dev=$(findmnt -no SOURCE '{mp}' | head -n1 || true); case \"$dev\" in /dev/loop*) ;; *) echo \"ctnode: {mp} is not mounted from a loop device: '$dev'\" >&2; exit 1;; esac; losetup -c \"$dev\"; xfs_growfs '{mp}'; systemctl restart '{svc}'",
            mp = o.mountpoint.display(),
            svc = QUOTA_SERVICE
        )
    } else {
        String::new()
    };
    format!(
        "set -e; mkdir -p '{imgd}' '{mp}' '{bd}'; {pre}[ -e '{img}' ] || fallocate -l {sz} '{img}'; \
         blkid -p '{img}' >/dev/null 2>&1 || mkfs.xfs -q '{img}'; \
         install -m 0755 -o root -g root '{exe}' '{bin}'; \
         printf '%s' '{mt}' > '{mf}'; printf '%s' '{st}' > '{sf}'; systemctl daemon-reload; \
         systemctl enable --now '{mu}'; mkdir -p '{root}'; chown {uid}:{gid} '{root}'; \
         mkdir -p '{confd}'; printf '%s' '{conf}' > '{conff}'; chmod 0644 '{conff}'; \
         systemctl enable --now '{svc}'{post}",
        confd = Path::new(DISK_CONF).parent().unwrap().display(),
        conf = disk_conf_text(o),
        conff = DISK_CONF,
        imgd = o.image.parent().unwrap_or(Path::new("/")).display(),
        mp = o.mountpoint.display(),
        bd = bin_dir,
        img = o.image.display(),
        sz = o.size_bytes,
        exe = exe.display(),
        bin = QUOTA_BIN,
        mt = mount_unit_text(o),
        st = service_unit_text(o),
        mf = mf.display(),
        sf = sf.display(),
        root = o.root().display(),
        uid = o.uid,
        gid = o.gid,
        svc = QUOTA_SERVICE,
    )
}

fn has_marker(p: &Path) -> bool {
    std::fs::read_to_string(p).is_ok_and(|s| is_marker(s.lines().next()))
}

/// Script removing exactly our marked units (+ helper binary, + image with `purge`). None when nothing of ours exists.
pub fn disk_uninstall_script(o: &DiskOpts, unit_dir: &Path, purge: bool) -> Option<String> {
    let (mf, sf) = (unit_dir.join(o.mount_unit()), unit_dir.join(QUOTA_SERVICE));
    let (mine_m, mine_s) = (has_marker(&mf), has_marker(&sf));
    if !mine_m && !mine_s {
        return None;
    }
    let mut s = String::from("set +e; ");
    if mine_s {
        s += &format!(
            "systemctl disable --now '{QUOTA_SERVICE}'; rm -f '{}' '{QUOTA_BIN}'; rmdir '{}'; ",
            sf.display(),
            Path::new(QUOTA_BIN).parent().unwrap().display()
        );
    }
    if mine_m {
        s += &format!(
            "systemctl disable --now '{}'; rm -f '{}'; ",
            o.mount_unit(),
            mf.display()
        );
    }
    s += &format!("rm -f '{DISK_CONF}'; ");
    if purge {
        s += &format!("rm -f '{}'; ", o.image.display());
    }
    s += "systemctl daemon-reload";
    Some(s)
}

/// `install --disk-quota`: one sudo.
pub fn install_disk(
    o: &DiskOpts,
    unit_dir: &Path,
    exe: &Path,
    r: &dyn Runner,
    in_container: bool,
) -> Result<()> {
    check_host(in_container)?;
    o.validate()?;
    if !exe
        .to_string_lossy()
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || "/._-".contains(c))
    {
        bail!(
            "unsupported characters in executable path {}",
            exe.display()
        );
    }
    if let DiskPlan::Grow { from } = o.plan {
        eprintln!(
            "Growing {} from {} to {} MiB online (no unmount).",
            o.image.display(),
            from >> 20,
            o.size_bytes >> 20
        );
    }
    eprintln!("Running ONE sudo command: create {} ({} bytes, preallocated), XFS, mount at {}, start {QUOTA_SERVICE}.", o.image.display(), o.size_bytes, o.mountpoint.display());
    r.sudo_sh(&disk_install_script(o, unit_dir, exe))
}

/// Returns whether anything was removed (a sudo call happened).
pub fn uninstall_disk(
    o: &DiskOpts,
    unit_dir: &Path,
    purge: bool,
    r: &dyn Runner,
    in_container: bool,
) -> Result<bool> {
    check_host(in_container)?;
    match disk_uninstall_script(o, unit_dir, purge) {
        Some(s) => r.sudo_sh(&s).map(|_| true),
        None => Ok(false),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    #[derive(Default)]
    struct Fake {
        calls: RefCell<Vec<String>>,
        /// on sudo: write this into `controllers` / remove `delegate` like the real system would
        grant: Option<(PathBuf, String)>,
        rm: Option<PathBuf>,
    }
    impl Runner for Fake {
        fn sudo_sh(&self, s: &str) -> Result<()> {
            self.calls.borrow_mut().push(s.to_string());
            if let Some((f, c)) = &self.grant {
                std::fs::write(f, c)?;
            }
            if let Some(f) = &self.rm {
                std::fs::remove_file(f)?;
            }
            Ok(())
        }
    }

    fn paths(t: &Path) -> Paths {
        Paths {
            controllers: t.join("cgroup.controllers"),
            delegate: t.join("d/ctnode-delegate.conf"),
            uid: 1000,
        }
    }

    #[test]
    fn missing_lists_absent_controllers() {
        assert!(missing("cpu cpuset io memory pids\n").is_empty());
        assert_eq!(missing("memory pids"), vec!["cpu", "cpuset", "io"]);
        assert_eq!(missing(""), NEED.to_vec());
    }

    #[test]
    fn enough_controllers_means_zero_sudo() {
        let t = tempfile::tempdir().unwrap();
        let p = paths(t.path());
        std::fs::write(&p.controllers, "cpu cpuset io memory pids hugetlb\n").unwrap();
        let f = Fake::default();
        assert_eq!(ensure_delegation(&p, &f).unwrap(), Delegation::AlreadyOk);
        assert!(f.calls.borrow().is_empty());
    }

    #[test]
    fn missing_controllers_means_exactly_one_sudo_then_recheck() {
        let t = tempfile::tempdir().unwrap();
        let p = paths(t.path());
        std::fs::write(&p.controllers, "memory pids\n").unwrap();
        let f = Fake {
            grant: Some((p.controllers.clone(), "cpu cpuset io memory pids".into())),
            ..Default::default()
        };
        assert_eq!(ensure_delegation(&p, &f).unwrap(), Delegation::Applied);
        let c = f.calls.borrow();
        assert_eq!(c.len(), 1);
        assert!(
            c[0].contains("Delegate=cpu cpuset io memory pids"),
            "{}",
            c[0]
        );
        assert!(
            c[0].contains(MARKER)
                && c[0].contains("daemon-reload")
                && c[0].contains(p.delegate.to_str().unwrap()),
            "{}",
            c[0]
        );
        drop(c);
        // idempotent: second run needs no sudo
        assert_eq!(ensure_delegation(&p, &f).unwrap(), Delegation::AlreadyOk);
        assert_eq!(f.calls.borrow().len(), 1);
    }

    #[test]
    fn still_missing_after_sudo_is_a_clear_error() {
        let t = tempfile::tempdir().unwrap();
        let p = paths(t.path());
        std::fs::write(&p.controllers, "memory\n").unwrap();
        let e = ensure_delegation(&p, &Fake::default()).unwrap_err();
        let s = format!("{e:#}");
        assert!(
            s.contains("cpu") && s.contains("pids") && s.contains("user@"),
            "{s}"
        );
    }

    #[test]
    fn remove_delegation_only_with_marker() {
        let t = tempfile::tempdir().unwrap();
        let p = paths(t.path());
        std::fs::create_dir_all(p.delegate.parent().unwrap()).unwrap();
        let f = Fake::default();
        assert!(!remove_delegation(&p, &f).unwrap(), "absent file");
        std::fs::write(&p.delegate, "[Service]\nDelegate=yes\n").unwrap();
        assert!(!remove_delegation(&p, &f).unwrap(), "foreign file");
        assert!(f.calls.borrow().is_empty());
        std::fs::write(&p.delegate, delegate_content()).unwrap();
        let f = Fake {
            rm: Some(p.delegate.clone()),
            ..Default::default()
        };
        assert!(remove_delegation(&p, &f).unwrap());
        assert_eq!(f.calls.borrow().len(), 1);
        assert!(f.calls.borrow()[0].contains("daemon-reload"));
        assert!(!remove_delegation(&p, &f).unwrap(), "second run is a no-op");
        assert_eq!(f.calls.borrow().len(), 1);
    }

    #[test]
    fn own_dropin_name_and_foreign_delegate_conf_untouched() {
        assert!(Paths::for_uid(1000)
            .delegate
            .ends_with("user@1000.service.d/ctnode-delegate.conf"));
        let t = tempfile::tempdir().unwrap();
        let p = paths(t.path());
        let d = p.delegate.parent().unwrap();
        std::fs::create_dir_all(d).unwrap();
        let foreign = d.join("delegate.conf");
        std::fs::write(&foreign, "[Service]\nDelegate=yes\n").unwrap();
        std::fs::write(&p.controllers, "memory pids\n").unwrap();
        let f = Fake {
            grant: Some((p.controllers.clone(), "cpu cpuset io memory pids".into())),
            ..Default::default()
        };
        ensure_delegation(&p, &f).unwrap();
        assert!(!f.calls.borrow()[0].contains(foreign.to_str().unwrap()));
        assert!(
            !remove_delegation(&p, &f).unwrap(),
            "our file absent -> nothing removed"
        );
        assert_eq!(
            std::fs::read_to_string(&foreign).unwrap(),
            "[Service]\nDelegate=yes\n"
        );
        assert_eq!(f.calls.borrow().len(), 1);
    }

    #[test]
    fn no_controllers_file_user_manager_not_running() {
        let t = tempfile::tempdir().unwrap();
        let p = paths(t.path());
        // not ours yet: one sudo to write it, then pending login
        let f = Fake::default();
        assert_eq!(ensure_delegation(&p, &f).unwrap(), Delegation::PendingLogin);
        assert_eq!(f.calls.borrow().len(), 1);
        // already ours with exact content: zero sudo
        std::fs::create_dir_all(p.delegate.parent().unwrap()).unwrap();
        std::fs::write(&p.delegate, delegate_content()).unwrap();
        let f = Fake::default();
        assert_eq!(ensure_delegation(&p, &f).unwrap(), Delegation::PendingLogin);
        assert!(f.calls.borrow().is_empty());
        assert!(pending_hint(1000).contains("enable-linger"));
    }

    #[test]
    fn container_markers() {
        assert!(container_from(&[], Some("container=podman\0PATH=/x\0")));
        assert!(!container_from(&[], Some("PATH=/x\0")));
        assert!(!container_from(&[], None));
        assert!(container_from(&[true], None));
    }

    #[test]
    fn install_refuses_inside_container_without_sudo() {
        let t = tempfile::tempdir().unwrap();
        let p = paths(t.path());
        let f = Fake::default();
        assert!(install(&p, &f, true).is_err());
        assert!(uninstall(&p, &f, true).is_err());
        assert!(f.calls.borrow().is_empty());
    }

    #[test]
    fn install_host_only_delegates_and_writes_nothing_else() {
        let t = tempfile::tempdir().unwrap();
        let p = paths(t.path());
        std::fs::write(&p.controllers, "cpu cpuset io memory pids\n").unwrap();
        let f = Fake::default();
        assert_eq!(install(&p, &f, false).unwrap(), Delegation::AlreadyOk);
        assert!(f.calls.borrow().is_empty());
        assert_eq!(std::fs::read_dir(t.path()).unwrap().count(), 1);
    }

    #[test]
    fn uninstall_removes_marked_delegate_once_and_is_idempotent() {
        let t = tempfile::tempdir().unwrap();
        let p = paths(t.path());
        std::fs::create_dir_all(p.delegate.parent().unwrap()).unwrap();
        std::fs::write(&p.delegate, delegate_content()).unwrap();
        let f = Fake {
            rm: Some(p.delegate.clone()),
            ..Default::default()
        };
        assert!(uninstall(&p, &f, false).unwrap());
        assert_eq!(f.calls.borrow().len(), 1);
        assert!(f.calls.borrow()[0].contains("rmdir --ignore-fail-on-non-empty"));
        assert!(!uninstall(&p, &f, false).unwrap());
        assert_eq!(f.calls.borrow().len(), 1);
    }

    #[test]
    fn uninstall_also_removes_legacy_ctmgr_named_delegate() {
        let t = tempfile::tempdir().unwrap();
        let p = paths(t.path());
        let old = p.delegate.with_file_name("ctmgr-delegate.conf");
        std::fs::create_dir_all(old.parent().unwrap()).unwrap();
        std::fs::write(&old, format!("{LEGACY_MARKER}\n[Service]\nDelegate=cpu\n")).unwrap();
        let f = Fake {
            rm: Some(old.clone()),
            ..Default::default()
        };
        assert!(uninstall(&p, &f, false).unwrap());
        assert!(!old.exists());
        assert!(f.calls.borrow()[0].contains("ctmgr-delegate.conf"));
        // a foreign file under the old name (no marker) is untouched
        std::fs::write(&old, "[Service]\nDelegate=yes\n").unwrap();
        assert!(!uninstall(&p, &Fake::default(), false).unwrap() && old.exists());
    }

    fn dopts() -> DiskOpts {
        DiskOpts::new(50 << 30, 1000, 1001)
    }

    #[test]
    fn size_and_escape() {
        assert_eq!(parse_size("50G").unwrap(), 50 << 30);
        assert_eq!(parse_size("512m").unwrap(), 512 << 20);
        assert_eq!(parse_size("134217728").unwrap(), 128 << 20);
        for b in ["", "G", "10", "1x", "-5G", "1M", "99999999999T"] {
            assert!(parse_size(b).is_err(), "{b}");
        }
        assert_eq!(escape_path("/var/lib/ctnode/disk"), "var-lib-ctnode-disk");
        assert_eq!(escape_path("/mnt/my-disk"), "mnt-my\\x2ddisk");
        assert_eq!(dopts().mount_unit(), "var-lib-ctnode-disk.mount");
    }

    #[test]
    fn units_carry_marker_and_expected_lines() {
        let o = dopts();
        let (m, s) = (mount_unit_text(&o), service_unit_text(&o));
        assert_eq!(m.lines().next(), Some(MARKER));
        assert_eq!(s.lines().next(), Some(MARKER));
        assert!(
            m.contains("Options=loop,prjquota")
                && m.contains("What=/var/lib/ctnode/disk.img")
                && m.contains("Where=/var/lib/ctnode/disk\n")
        );
        assert!(s.contains("ExecStart=/usr/local/libexec/ctnode/ctnode quota-helper --root /var/lib/ctnode/disk/node --socket /run/ctnode-quota/quota.sock --group 1001 --allow-uid 1000"));
        assert!(s.contains("Requires=var-lib-ctnode-disk.mount"));
    }

    #[test]
    fn plan_and_preflight_math() {
        let g = 1u64 << 30;
        assert_eq!(plan_disk(None, 40 * g), DiskPlan::Create);
        assert_eq!(plan_disk(Some(40 * g), 40 * g), DiskPlan::Noop);
        assert_eq!(
            plan_disk(Some(40 * g), 60 * g),
            DiskPlan::Grow { from: 40 * g }
        );
        assert_eq!(
            plan_disk(Some(40 * g), 20 * g),
            DiskPlan::Refuse { current: 40 * g }
        );
        assert_eq!(reserve_bytes(100 * g), 5 * g);
        assert_eq!(reserve_bytes(1000 * g), 50 * g);
        let d = Path::new("/var/lib/ctnode");
        assert!(check_space(20 * g, 25 * g, 100 * g, d).is_ok());
        assert!(check_space(20 * g, 24 * g, 100 * g, d)
            .unwrap_err()
            .to_string()
            .contains("not enough free space"));
        assert!(check_space(u64::MAX, u64::MAX - 1, 100 * g, d).is_err());
        assert!(missing_tools_message(&[]).is_none());
        let m = missing_tools_message(&["mkfs.xfs", "xfs_growfs"]).unwrap();
        assert!(
            m.contains("xfsprogs")
                && !m.contains("util-linux")
                && m.matches("xfsprogs").count() == 3,
            "{m}"
        );
        assert!(missing_tools_message(&["fallocate", "mkfs.xfs"])
            .unwrap()
            .contains("xfsprogs + util-linux"));
        assert!(refuse_message(40 * g, 20 * g).contains("cannot shrink"));
    }

    #[test]
    fn create_preallocates_and_checks_space() {
        let s = disk_install_script(&dopts(), Path::new(UNIT_DIR), Path::new("/x"));
        assert!(
            s.contains("fallocate -l 53687091200 '/var/lib/ctnode/disk.img'")
                && !s.contains("truncate"),
            "{s}"
        );
        let mut o = dopts();
        o.size_bytes = u64::MAX / 2; // cannot fit any real fs: Create must hit the space check
        o.image = "/var/lib/ctnode-nonexistent-test/disk.img".into();
        let e = space_ok(&o, o.size_bytes).unwrap_err();
        assert!(e.to_string().contains("not enough free space"), "{e}");
        assert!(
            prepare_disk(&mut dopts(), true)
                .unwrap_err()
                .to_string()
                .contains("HOST command"),
            "container check comes first"
        );
    }

    #[test]
    fn grow_script_uses_findmnt_and_noop_recovers() {
        let mut o = dopts();
        o.plan = DiskPlan::Noop;
        let n = disk_install_script(&o, Path::new(UNIT_DIR), Path::new("/x"));
        assert!(
            n.contains("losetup -c") && n.contains("xfs_growfs '/var/lib/ctnode/disk'"),
            "{n}"
        );
        assert_eq!(
            n.matches("fallocate").count(),
            2,
            "Noop fills holes of a sparse image (idempotent): {n}"
        );
        o.plan = DiskPlan::Grow { from: 10 << 30 };
        let g = disk_install_script(&o, Path::new(UNIT_DIR), Path::new("/x"));
        assert_eq!(
            g.matches("fallocate").count(),
            2,
            "Grow adds fallocate: {g}"
        );
        for s in [&n, &g] {
            assert!(
                s.contains("findmnt -no SOURCE '/var/lib/ctnode/disk'")
                    && s.contains("/dev/loop*")
                    && !s.contains("losetup -j"),
                "{s}"
            );
        }
    }

    /// Position of each step per plan: Create has none of the grow steps; Grow/Noop run them in order, helper restart last.
    #[test]
    fn script_steps_per_plan_in_order() {
        let script = |plan| {
            let mut o = dopts();
            o.plan = plan;
            disk_install_script(&o, Path::new(UNIT_DIR), Path::new("/x"))
        };
        let c = script(DiskPlan::Create);
        for absent in ["losetup -c", "xfs_growfs", "systemctl restart", "findmnt"] {
            assert!(!c.contains(absent), "Create must not contain {absent}: {c}");
        }
        assert!(
            c.contains("mkfs.xfs") && c.contains("enable --now 'ctnode-quota.service'"),
            "{c}"
        );
        for plan in [DiskPlan::Grow { from: 10 << 30 }, DiskPlan::Noop] {
            let s = script(plan);
            let at = |p: &str| {
                s.find(p)
                    .unwrap_or_else(|| panic!("{plan:?}: missing {p}: {s}"))
            };
            let steps = [
                at("fallocate -l 53687091200 '/var/lib/ctnode/disk.img'"),
                at("install -m 0755 -o root -g root '/x'"),
                at("enable --now 'ctnode-quota.service'"),
                at("findmnt -no SOURCE '/var/lib/ctnode/disk' | head -n1"),
                at("losetup -c"),
                at("xfs_growfs '/var/lib/ctnode/disk'"),
                at("systemctl restart 'ctnode-quota.service'"),
            ];
            assert!(
                steps.windows(2).all(|w| w[0] < w[1]),
                "{plan:?} order {steps:?}: {s}"
            );
        }
    }

    #[test]
    fn plan_and_need_uses_apparent_for_plan_allocated_for_need() {
        let g = 1u64 << 30;
        assert_eq!(
            plan_and_need(Some(40 * g), 41 * g, 40 * g),
            (DiskPlan::Noop, 0),
            "allocated > apparent is not a shrink"
        );
        assert_eq!(
            plan_and_need(Some(40 * g), 10 * g, 40 * g),
            (DiskPlan::Noop, 30 * g),
            "sparse: holes still to fill"
        );
        assert_eq!(
            plan_and_need(Some(40 * g), 40 * g, 50 * g),
            (DiskPlan::Grow { from: 40 * g }, 10 * g)
        );
        assert_eq!(
            plan_and_need(Some(40 * g), 41 * g, 50 * g),
            (DiskPlan::Grow { from: 40 * g }, 10 * g)
        );
        assert_eq!(plan_and_need(None, 0, 40 * g), (DiskPlan::Create, 40 * g));
        assert_eq!(
            plan_and_need(Some(40 * g), 40 * g, 30 * g),
            (DiskPlan::Refuse { current: 40 * g }, 0)
        );
    }

    #[test]
    fn install_scripts_parse_with_sh() {
        if std::process::Command::new("sh")
            .arg("-c")
            .arg(":")
            .status()
            .is_err()
        {
            return; // no sh here: skip
        }
        for plan in [
            DiskPlan::Create,
            DiskPlan::Grow { from: 10 << 30 },
            DiskPlan::Noop,
        ] {
            let mut o = dopts();
            o.plan = plan;
            let s = disk_install_script(&o, Path::new(UNIT_DIR), Path::new("/x"));
            let r = std::process::Command::new("sh")
                .args(["-n", "-c", &s])
                .output()
                .unwrap();
            assert!(
                r.status.success(),
                "{plan:?}: {} in {s}",
                String::from_utf8_lossy(&r.stderr)
            );
        }
    }

    #[test]
    fn grow_script_extends_online_only_when_growing() {
        let mut o = dopts();
        assert!(
            !disk_install_script(&o, Path::new(UNIT_DIR), Path::new("/x")).contains("xfs_growfs")
        );
        o.plan = DiskPlan::Grow { from: 10 << 30 };
        let s = disk_install_script(&o, Path::new(UNIT_DIR), Path::new("/x"));
        let (a, b, c, d) = (
            s.find("fallocate -l 53687091200 '/var/lib/ctnode/disk.img'"),
            s.find("enable --now 'var-lib-ctnode-disk.mount'"),
            s.find("losetup -c"),
            s.find("xfs_growfs '/var/lib/ctnode/disk'"),
        );
        assert!(a.is_some() && a < b && b < c && c < d, "{s}");
        assert!(!s.contains("umount") && !s.contains("stop"));
    }

    #[test]
    fn disk_install_is_one_sudo_and_validates() {
        let f = Fake::default();
        install_disk(
            &dopts(),
            Path::new(UNIT_DIR),
            Path::new("/home/u/ctnode"),
            &f,
            false,
        )
        .unwrap();
        let c = f.calls.borrow();
        assert_eq!(c.len(), 1);
        for want in [
            "fallocate -l 53687091200",
            "mkfs.xfs",
            "install -m 0755 -o root",
            "systemctl enable --now 'var-lib-ctnode-disk.mount'",
            "chown 1000:1001 '/var/lib/ctnode/disk/node'",
            "ctnode-quota.service",
            MARKER,
        ] {
            assert!(c[0].contains(want), "{want}: {}", c[0]);
        }
        drop(c);
        let mut bad = dopts();
        bad.image = "/tmp/x'; rm -rf /; '".into();
        assert!(install_disk(&bad, Path::new(UNIT_DIR), Path::new("/x"), &f, false).is_err());
        assert!(install_disk(&dopts(), Path::new(UNIT_DIR), Path::new("/x"), &f, true).is_err());
        assert_eq!(f.calls.borrow().len(), 1);
    }

    #[test]
    fn disk_uninstall_only_marked_and_keeps_image_unless_purge() {
        let t = tempfile::tempdir().unwrap();
        let o = dopts();
        let f = Fake::default();
        assert!(
            !uninstall_disk(&o, t.path(), false, &f, false).unwrap(),
            "nothing of ours"
        );
        std::fs::write(
            t.path().join(QUOTA_SERVICE),
            "[Service]\nExecStart=/bin/true\n",
        )
        .unwrap();
        assert!(
            !uninstall_disk(&o, t.path(), true, &f, false).unwrap(),
            "foreign unit untouched"
        );
        assert!(f.calls.borrow().is_empty());
        std::fs::write(t.path().join(QUOTA_SERVICE), service_unit_text(&o)).unwrap();
        std::fs::write(t.path().join(o.mount_unit()), mount_unit_text(&o)).unwrap();
        assert!(uninstall_disk(&o, t.path(), false, &f, false).unwrap());
        let c = f.calls.borrow()[0].clone();
        assert!(
            c.contains("disable --now 'ctnode-quota.service'")
                && c.contains("var-lib-ctnode-disk.mount")
                && !c.contains("disk.img"),
            "{c}"
        );
        assert!(disk_uninstall_script(&o, t.path(), true)
            .unwrap()
            .contains("rm -f '/var/lib/ctnode/disk.img'"));
    }

    #[test]
    fn socket_must_be_under_runtime_dir() {
        assert!(dopts().validate().is_ok());
        for bad in [
            "/run/x/q.sock",
            "/run/ctnode-quota/../x/q.sock",
            "/run/ctnode-quota2/q.sock",
            "/run/ctnode-quota/a/q.sock",
        ] {
            let mut o = dopts();
            o.socket = bad.into();
            assert!(o.validate().is_err(), "{bad}");
        }
    }

    #[test]
    fn loop_direct_io_in_service_unit() {
        let u = service_unit_text(&dopts());
        let pre = u
            .lines()
            .find(|l| l.starts_with("ExecStartPre=-"))
            .expect(&u);
        assert!(
            pre.contains("df --output=source '/var/lib/ctnode/disk' | tail -n1")
                && pre.contains("/dev/loop*")
                && pre.contains("losetup --direct-io=on"),
            "{pre}"
        );
        assert!(
            pre.contains("$$dev") && !pre.replace("$$", "").contains('$'),
            "systemd needs $$: {pre}"
        );
        assert!(
            u.find("After=").unwrap() < u.find("ExecStartPre").unwrap()
                && u.find("ExecStartPre").unwrap() < u.find("ExecStart=").unwrap()
        );
        // no separate script step: enable --now / the final restart start the helper after the mount, running ExecStartPre
        // for every plan; the script carries the unit text, so it has the step too
        assert!(
            disk_install_script(&dopts(), Path::new(UNIT_DIR), Path::new("/x"))
                .contains("losetup --direct-io=on")
        );
    }

    #[test]
    fn helper_unit_is_hardened() {
        let s = service_unit_text(&dopts());
        for want in [
            "NoNewPrivileges=yes",
            "ProtectSystem=strict",
            "ReadWritePaths=/var/lib/ctnode/disk /run/ctnode-quota",
            "ProtectHome=yes",
            "PrivateNetwork=yes",
            "RestrictAddressFamilies=AF_UNIX",
            "CapabilityBoundingSet=CAP_SYS_ADMIN CAP_DAC_READ_SEARCH CAP_FOWNER CAP_CHOWN",
            "LimitNOFILE=1024",
            "CPUQuota=50%",
            "IOWeight=50",
            "Restart=always",
            "RestartSec=2",
            "StartLimitIntervalSec=0",
        ] {
            assert!(s.contains(want), "{want}\n{s}");
        }
        // StartLimitIntervalSec is a [Unit] option
        assert!(s.find("StartLimitIntervalSec").unwrap() < s.find("[Service]").unwrap());
    }

    #[test]
    fn uninstall_uses_the_recorded_install_options() {
        let t = tempfile::tempdir().unwrap();
        let mut o = dopts();
        o.mountpoint = "/srv/ctdisk".into();
        o.image = "/srv/ctdisk.img".into();
        o.subdir = "n2".into();
        o.socket = "/run/ctnode-quota/q2.sock".into(); // custom sockets are only valid under the unit RuntimeDirectory
        assert!(disk_install_script(&o, Path::new(UNIT_DIR), Path::new("/x")).contains(DISK_CONF));
        let p = t.path().join("disk-quota.conf");
        std::fs::write(&p, disk_conf_text(&o)).unwrap();
        let r = load_disk_opts(&p).unwrap();
        assert_eq!(
            (r.mountpoint, r.image, r.subdir, r.socket),
            (o.mountpoint, o.image, o.subdir, o.socket)
        );
        std::fs::write(
            &p,
            format!("{MARKER}\nimage=/srv/ctdisk.img\nmount=/srv/ctdisk\nsocket=/tmp/old.sock\n"),
        )
        .unwrap();
        let r = load_disk_opts(&p).unwrap();
        assert_eq!(
            (r.mountpoint, r.image, r.socket),
            (
                "/srv/ctdisk".into(),
                "/srv/ctdisk.img".into(),
                crate::quota_helper::DEFAULT_SOCKET.into()
            ),
            "old conf with foreign socket still honored"
        );
        std::fs::write(&p, "image=/etc/passwd\n").unwrap();
        assert!(load_disk_opts(&p).is_none(), "no marker");
        std::fs::write(&p, format!("{MARKER}\nimage=/a b\n")).unwrap();
        assert!(load_disk_opts(&p).is_none(), "invalid characters");
        assert!(load_disk_opts(&t.path().join("none")).is_none());
    }
}
