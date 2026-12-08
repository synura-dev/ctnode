//! `ctnode install --mem zram|zswap|both`: opt-in host RAM optimisation (host only; sandbox swap stays 0).
//! Pure planning + script generation; roots are injectable so tests use a fake /proc, /sys, /etc.
use crate::install::{is_marker, Runner, MARKER};
use anyhow::{anyhow, bail, Result};
use std::path::{Path, PathBuf};

pub const ZRAM_UNIT: &str = "ctnode-zram.service";
pub const ZSWAP_UNIT: &str = "ctnode-zswap.service";
pub const STATE_FILE: &str = "/etc/ctnode/mem.conf";
pub const ZSWAP_PREV: &str = "/var/lib/ctnode/zswap.prev";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mem {
    None,
    Zram,
    Zswap,
    Both,
}

impl std::str::FromStr for Mem {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, String> {
        match s {
            "none" => Ok(Mem::None),
            "zram" => Ok(Mem::Zram),
            "zswap" => Ok(Mem::Zswap),
            "both" => Ok(Mem::Both),
            _ => Err(format!("bad --mem {s:?} (none|zram|zswap|both)")),
        }
    }
}

/// Where the host facts and units live; tests point these into a tempdir.
#[derive(Debug, Clone)]
pub struct Roots {
    pub proc: PathBuf,
    pub sys: PathBuf,
    pub unit_dir: PathBuf,
    pub state: PathBuf,
}

impl Roots {
    pub fn real() -> Self {
        Roots {
            proc: "/proc".into(),
            sys: "/sys".into(),
            unit_dir: crate::install::UNIT_DIR.into(),
            state: STATE_FILE.into(),
        }
    }
}

#[derive(Debug, PartialEq)]
pub struct Plan {
    /// (unit name, unit file text) to write and enable, in order
    pub units: Vec<(&'static str, String)>,
    /// human-readable lines: what is installed, skipped, warned
    pub notes: Vec<String>,
}

pub fn mem_total_kib(proc: &Path) -> Option<u64> {
    let s = std::fs::read_to_string(proc.join("meminfo")).ok()?;
    s.lines().find_map(|l| {
        l.strip_prefix("MemTotal:")?
            .trim()
            .trim_end_matches("kB")
            .trim()
            .parse()
            .ok()
    })
}

/// Parse cgroup v2 `memory.current` and `memory.max` into used RAM percentage (0..=100).
/// Returns `None` when `max` is `"max"`, 0, or either value is unparseable.
pub fn parse_cgroup_ram_pct(current: &str, max: &str) -> Option<u8> {
    let cur: u64 = current.trim().parse().ok()?;
    let lim: u64 = max.trim().parse().ok()?;
    if lim == 0 {
        return None;
    }
    Some(((cur as u128 * 100) / lim as u128).min(100) as u8)
}

/// Parse `/proc/meminfo` into used RAM percentage (0..=100).
/// Uses `(MemTotal - MemAvailable) * 100 / MemTotal`, falling back to `MemFree` if `MemAvailable` is absent.
pub fn parse_meminfo_ram_pct(meminfo: &str) -> Option<u8> {
    let mut total: Option<u64> = None;
    let mut avail: Option<u64> = None;
    let mut free: Option<u64> = None;
    for l in meminfo.lines() {
        let parse_kb = |rest: &str| {
            rest.trim()
                .trim_end_matches("kB")
                .trim()
                .parse::<u64>()
                .ok()
        };
        if let Some(r) = l.strip_prefix("MemTotal:") {
            total = parse_kb(r);
        } else if let Some(r) = l.strip_prefix("MemAvailable:") {
            avail = parse_kb(r);
        } else if let Some(r) = l.strip_prefix("MemFree:") {
            free = parse_kb(r);
        }
    }
    let total = total.filter(|&t| t > 0)?;
    let avail = avail.or(free)?;
    let used = total.saturating_sub(avail);
    Some(((used as u128 * 100) / total as u128).min(100) as u8)
}

/// Host/cgroup RAM usage percentage (0..=100) from injectable file reads (for unit tests).
/// Prefers cgroup v2 (`memory.current` / `memory.max` along the process's cgroup hierarchy, taking the highest
/// finite pressure), falling back to `/proc/meminfo`.
pub fn ram_used_pct_from(read: impl Fn(&str) -> Option<String>) -> Option<u8> {
    let rel = read("/proc/self/cgroup").and_then(|s| {
        s.lines()
            .find_map(|l| l.strip_prefix("0::").map(|p| p.trim().to_string()))
    });
    let mut dir = rel.map(|p| p.trim_end_matches('/').to_string());
    let mut cg_pct: Option<u8> = None;
    while let Some(d) = dir {
        let base = format!("/sys/fs/cgroup{d}");
        if let (Some(cur), Some(max)) = (
            read(&format!("{base}/memory.current")),
            read(&format!("{base}/memory.max")),
        ) {
            if let Some(p) = parse_cgroup_ram_pct(&cur, &max) {
                cg_pct = Some(cg_pct.map_or(p, |prev| prev.max(p)));
            }
        }
        dir = d.rsplit_once('/').map(|(h, _)| h.to_string());
    }
    if cg_pct.is_some() {
        return cg_pct;
    }
    read("/proc/meminfo")
        .as_deref()
        .and_then(parse_meminfo_ram_pct)
}

/// Current host/cgroup RAM usage percentage (0..=100).
pub fn ram_used_pct() -> Option<u8> {
    ram_used_pct_from(|p| std::fs::read_to_string(p).ok())
}

/// A zram swap device already in use (any owner).
pub fn zram_present(proc: &Path) -> bool {
    std::fs::read_to_string(proc.join("swaps"))
        .is_ok_and(|s| s.lines().skip(1).any(|l| l.starts_with("/dev/zram")))
}

pub fn zswap_enabled(sys: &Path) -> bool {
    std::fs::read_to_string(sys.join("module/zswap/parameters/enabled"))
        .is_ok_and(|s| matches!(s.trim(), "Y" | "y" | "1"))
}

pub fn zswap_supported(sys: &Path) -> bool {
    sys.join("module/zswap/parameters").is_dir()
}

/// "50%" or a size like "4G"/"2048M"; returns bytes given RAM bytes.
pub fn zram_bytes(spec: &str, ram_bytes: u64) -> Result<u64> {
    let b = match spec.strip_suffix('%') {
        Some(p) => {
            let p: u64 = p.parse().map_err(|_| anyhow!("bad --zram-size {spec:?}"))?;
            if p == 0 || p > 100 {
                bail!("--zram-size percent must be 1..100");
            }
            (ram_bytes as u128 * p as u128 / 100) as u64
        }
        None => crate::install::parse_size(spec)?,
    };
    if b < 64 << 20 {
        bail!("--zram-size too small");
    }
    Ok(b)
}

pub fn zram_unit_text(bytes: u64) -> String {
    format!(
        "{MARKER}\n[Unit]\nDescription=ctnode host zram swap\n\n[Service]\nType=oneshot\nRemainAfterExit=yes\n\
ExecStart=/bin/sh -c 'modprobe zram && D=$(zramctl --find --size {bytes} --algorithm zstd || zramctl --find --size {bytes} --algorithm lz4) && mkswap \"$D\" >/dev/null && swapon -p 100 \"$D\" && echo \"$D\" > /run/ctnode-zram.dev'\n\
ExecStop=/bin/sh -c 'D=$(cat /run/ctnode-zram.dev) && swapoff \"$D\"; zramctl --reset \"$D\"; rm -f /run/ctnode-zram.dev'\n\n[Install]\nWantedBy=multi-user.target\n"
    )
}

pub fn zswap_unit_text() -> String {
    let p = "/sys/module/zswap/parameters";
    format!(
        "{MARKER}\n[Unit]\nDescription=ctnode host zswap\n\n[Service]\nType=oneshot\nRemainAfterExit=yes\n\
ExecStart=/bin/sh -c 'mkdir -p /var/lib/ctnode && for k in enabled compressor zpool max_pool_percent; do echo \"$k=$(cat {p}/$k)\"; done > {ZSWAP_PREV} && (echo zstd > {p}/compressor || echo lz4 > {p}/compressor) ; (echo zsmalloc > {p}/zpool || echo z3fold > {p}/zpool) ; echo 20 > {p}/max_pool_percent && echo Y > {p}/enabled'\n\
ExecStop=/bin/sh -c 'while IFS== read -r k v; do echo \"$v\" > {p}/$k; done < {ZSWAP_PREV}; rm -f {ZSWAP_PREV}'\n\n[Install]\nWantedBy=multi-user.target\n"
    )
}

/// Decide what to install. Existing zram/zswap is never touched ("already present, not managed").
pub fn plan(mem: Mem, r: &Roots, zram_size: &str) -> Result<Plan> {
    let mut p = Plan {
        units: vec![],
        notes: vec![],
    };
    let (want_zram, want_zswap) = (
        matches!(mem, Mem::Zram | Mem::Both),
        matches!(mem, Mem::Zswap | Mem::Both),
    );
    if mem == Mem::Both {
        p.notes.push("warning: zswap in front of zram is redundant (zswap caches pages before they reach swap; with zram as the only swap it just compresses twice); installing both as requested".into());
    }
    if want_zram {
        if zram_present(&r.proc) {
            p.notes.push("zram: already present (swap device /dev/zram* in use), not managed by ctnode; skipped".into());
        } else {
            let ram = mem_total_kib(&r.proc).ok_or_else(|| {
                anyhow!(
                    "cannot read MemTotal from {}",
                    r.proc.join("meminfo").display()
                )
            })? << 10;
            let b = zram_bytes(zram_size, ram)?;
            p.notes.push(format!(
                "zram: install {ZRAM_UNIT} ({} MiB, zstd, priority 100)",
                b >> 20
            ));
            p.units.push((ZRAM_UNIT, zram_unit_text(b)));
        }
    }
    if want_zswap {
        if zswap_enabled(&r.sys) {
            p.notes
                .push("zswap: already present (enabled=Y), not managed by ctnode; skipped".into());
        } else if !zswap_supported(&r.sys) {
            p.notes
                .push("zswap: not supported by this kernel (no /sys/module/zswap); skipped".into());
        } else {
            p.notes.push(format!("zswap: install {ZSWAP_UNIT} (zstd, zsmalloc, max_pool_percent=20; previous values restored on uninstall)"));
            p.units.push((ZSWAP_UNIT, zswap_unit_text()));
        }
    }
    Ok(p)
}

/// State file text: one installed unit name per line (after the marker).
pub fn state_text(units: &[&str]) -> String {
    format!("{MARKER}\n{}\n", units.join("\n"))
}

/// Units listed in a state file (empty if missing/foreign); only known names are honoured.
pub fn load_state(path: &Path) -> Vec<&'static str> {
    let Ok(s) = std::fs::read_to_string(path) else {
        return vec![];
    };
    let mut l = s.lines();
    if !is_marker(l.next()) {
        return vec![];
    }
    let rest: Vec<&str> = l.collect();
    [ZRAM_UNIT, ZSWAP_UNIT]
        .into_iter()
        .filter(|u| rest.contains(u))
        .collect()
}

pub fn install_script(p: &Plan, r: &Roots) -> String {
    let mut s = String::from("set -e\n");
    s += &format!(
        "mkdir -p '{}' '{}'\n",
        r.unit_dir.display(),
        r.state.parent().unwrap_or(Path::new("/")).display()
    );
    for (name, text) in &p.units {
        s += &format!(
            "cat > '{d}/{name}' <<'CTNODE_EOF'\n{text}CTNODE_EOF\n",
            d = r.unit_dir.display()
        );
    }
    // merge with units a previous run installed
    let mut all: Vec<&str> = load_state(&r.state);
    for (n, _) in &p.units {
        if !all.contains(n) {
            all.push(n);
        }
    }
    s += &format!(
        "cat > '{}' <<'CTNODE_EOF'\n{}CTNODE_EOF\n",
        r.state.display(),
        state_text(&all)
    );
    s += "systemctl daemon-reload\n";
    for (n, _) in &p.units {
        s += &format!("systemctl enable --now {n}\n");
    }
    s
}

/// Uninstall script for what the state file lists (None: nothing of ours installed).
pub fn uninstall_script(r: &Roots) -> Option<String> {
    let listed = load_state(&r.state);
    if listed.is_empty() {
        return None;
    }
    let mut s = String::from("set -e\n");
    for u in &listed {
        // only remove unit files that carry our marker
        if std::fs::read_to_string(r.unit_dir.join(u)).is_ok_and(|t| is_marker(t.lines().next())) {
            s += &format!(
                "systemctl disable --now {u} || true\nrm -f '{}/{u}'\n",
                r.unit_dir.display()
            );
        }
    }
    s += &format!("rm -f '{}'\nsystemctl daemon-reload\n", r.state.display());
    Some(s)
}

/// `install --mem`: print the plan; with `dry_run` stop there (script printed, nothing run).
pub fn install(
    mem: Mem,
    r: &Roots,
    zram_size: &str,
    dry_run: bool,
    runner: &dyn Runner,
) -> Result<Plan> {
    let p = plan(mem, r, zram_size)?;
    for n in &p.notes {
        eprintln!("mem: {n}");
    }
    if dry_run {
        if !p.units.is_empty() {
            eprintln!(
                "--- dry-run script (would run as root) ---\n{}",
                install_script(&p, r)
            );
        }
    } else if !p.units.is_empty() {
        runner.sudo_sh(&install_script(&p, r))?;
    }
    Ok(p)
}

/// `uninstall`: remove only what the state file lists. Returns the unit names removed.
pub fn uninstall(r: &Roots, runner: &dyn Runner) -> Result<Vec<&'static str>> {
    let Some(s) = uninstall_script(r) else {
        return Ok(vec![]);
    };
    let listed = load_state(&r.state);
    runner.sudo_sh(&s)?;
    Ok(listed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    struct Rec(RefCell<Vec<String>>);
    impl Runner for Rec {
        fn sudo_sh(&self, s: &str) -> Result<()> {
            self.0.borrow_mut().push(s.into());
            Ok(())
        }
    }

    fn roots(d: &Path, swaps: &str, zswap: Option<&str>) -> Roots {
        let r = Roots {
            proc: d.join("proc"),
            sys: d.join("sys"),
            unit_dir: d.join("etc/systemd/system"),
            state: d.join("etc/ctnode/mem.conf"),
        };
        std::fs::create_dir_all(&r.proc).unwrap();
        std::fs::write(
            r.proc.join("meminfo"),
            "MemTotal:        8388608 kB\nMemFree: 1 kB\n",
        )
        .unwrap();
        std::fs::write(
            r.proc.join("swaps"),
            format!("Filename Type Size Used Priority\n{swaps}"),
        )
        .unwrap();
        if let Some(z) = zswap {
            let p = r.sys.join("module/zswap/parameters");
            std::fs::create_dir_all(&p).unwrap();
            std::fs::write(p.join("enabled"), z).unwrap();
        }
        r
    }

    #[test]
    fn parse_mem() {
        assert_eq!("both".parse::<Mem>().unwrap(), Mem::Both);
        assert!("x".parse::<Mem>().is_err());
    }

    #[test]
    fn zram_size_percent_and_abs() {
        assert_eq!(zram_bytes("50%", 8 << 30).unwrap(), 4 << 30);
        assert_eq!(zram_bytes("2G", 8 << 30).unwrap(), 2 << 30);
        assert!(zram_bytes("0%", 8 << 30).is_err());
        assert!(zram_bytes("101%", 8 << 30).is_err());
    }

    #[test]
    fn none_installs_nothing() {
        let d = tempfile::tempdir().unwrap();
        let p = plan(Mem::None, &roots(d.path(), "", Some("N\n")), "50%").unwrap();
        assert!(p.units.is_empty() && p.notes.is_empty());
    }

    #[test]
    fn zram_fresh_is_half_ram() {
        let d = tempfile::tempdir().unwrap();
        let p = plan(
            Mem::Zram,
            &roots(d.path(), "/swapfile file 1 0 -2\n", None),
            "50%",
        )
        .unwrap();
        assert_eq!(p.units.len(), 1);
        let t = &p.units[0].1;
        assert!(
            t.starts_with(MARKER)
                && t.contains("--size 4294967296")
                && t.contains("zstd")
                && t.contains("lz4")
                && t.contains("swapon -p 100")
        );
        assert!(t.contains("zramctl --reset"));
    }

    #[test]
    fn zram_existing_skipped() {
        let d = tempfile::tempdir().unwrap();
        let p = plan(
            Mem::Zram,
            &roots(d.path(), "/dev/zram0 partition 100 0 100\n", None),
            "50%",
        )
        .unwrap();
        assert!(p.units.is_empty());
        assert!(p.notes[0].contains("already present") && p.notes[0].contains("not managed"));
    }

    #[test]
    fn zswap_enabled_skipped_disabled_installed_unsupported_noted() {
        let d = tempfile::tempdir().unwrap();
        assert!(plan(Mem::Zswap, &roots(d.path(), "", Some("Y\n")), "50%")
            .unwrap()
            .units
            .is_empty());
        let d2 = tempfile::tempdir().unwrap();
        let p = plan(Mem::Zswap, &roots(d2.path(), "", Some("N\n")), "50%").unwrap();
        assert_eq!(p.units[0].0, ZSWAP_UNIT);
        assert!(
            p.units[0].1.contains("max_pool_percent")
                && p.units[0].1.contains("ExecStop")
                && p.units[0].1.contains(ZSWAP_PREV)
        );
        let d3 = tempfile::tempdir().unwrap();
        let p = plan(Mem::Zswap, &roots(d3.path(), "", None), "50%").unwrap();
        assert!(p.units.is_empty() && p.notes[0].contains("not supported"));
    }

    #[test]
    fn both_warns_and_installs_both() {
        let d = tempfile::tempdir().unwrap();
        let p = plan(Mem::Both, &roots(d.path(), "", Some("N\n")), "50%").unwrap();
        assert_eq!(p.units.len(), 2);
        assert!(p.notes[0].starts_with("warning: zswap in front of zram"));
    }

    #[test]
    fn install_then_uninstall_only_ours() {
        let d = tempfile::tempdir().unwrap();
        let r = roots(d.path(), "", Some("N\n"));
        let rec = Rec(RefCell::new(vec![]));
        install(Mem::Both, &r, "50%", false, &rec).unwrap();
        let s = rec.0.borrow()[0].clone();
        assert!(
            s.contains("ctnode-zram.service")
                && s.contains("enable --now ctnode-zswap.service")
                && s.contains(&r.state.display().to_string())
        );
        // simulate the script's writes
        std::fs::create_dir_all(&r.unit_dir).unwrap();
        std::fs::create_dir_all(r.state.parent().unwrap()).unwrap();
        std::fs::write(r.unit_dir.join(ZRAM_UNIT), zram_unit_text(1 << 30)).unwrap();
        std::fs::write(r.unit_dir.join(ZSWAP_UNIT), zswap_unit_text()).unwrap();
        std::fs::write(&r.state, state_text(&[ZRAM_UNIT, ZSWAP_UNIT])).unwrap();
        let rec2 = Rec(RefCell::new(vec![]));
        assert_eq!(uninstall(&r, &rec2).unwrap(), vec![ZRAM_UNIT, ZSWAP_UNIT]);
        let u = rec2.0.borrow()[0].clone();
        assert!(
            u.contains("disable --now ctnode-zram.service")
                && u.contains("rm -f")
                && u.contains("mem.conf")
        );
    }

    #[test]
    fn uninstall_without_state_or_foreign_is_noop() {
        let d = tempfile::tempdir().unwrap();
        let r = roots(d.path(), "", None);
        let rec = Rec(RefCell::new(vec![]));
        assert!(uninstall(&r, &rec).unwrap().is_empty() && rec.0.borrow().is_empty());
        std::fs::create_dir_all(r.state.parent().unwrap()).unwrap();
        std::fs::write(&r.state, "ctnode-zram.service\n").unwrap(); // no marker
        assert!(uninstall(&r, &rec).unwrap().is_empty() && rec.0.borrow().is_empty());
    }

    #[test]
    fn unit_without_marker_not_removed() {
        let d = tempfile::tempdir().unwrap();
        let r = roots(d.path(), "", None);
        std::fs::create_dir_all(&r.unit_dir).unwrap();
        std::fs::create_dir_all(r.state.parent().unwrap()).unwrap();
        std::fs::write(r.unit_dir.join(ZRAM_UNIT), "[Unit]\nuser made\n").unwrap();
        std::fs::write(&r.state, state_text(&[ZRAM_UNIT])).unwrap();
        let s = uninstall_script(&r).unwrap();
        assert!(!s.contains(ZRAM_UNIT));
    }

    #[test]
    fn dry_run_writes_nothing() {
        let d = tempfile::tempdir().unwrap();
        let rec = Rec(RefCell::new(vec![]));
        install(Mem::Zram, &roots(d.path(), "", None), "50%", true, &rec).unwrap();
        assert!(rec.0.borrow().is_empty());
    }

    #[test]
    fn parse_cgroup_ram_pct_cases() {
        assert_eq!(parse_cgroup_ram_pct("750\n", "1000\n"), Some(75));
        assert_eq!(parse_cgroup_ram_pct("0", "1000"), Some(0));
        assert_eq!(parse_cgroup_ram_pct("1200", "1000"), Some(100)); // clamped
        assert_eq!(parse_cgroup_ram_pct("500", "max\n"), None);
        assert_eq!(parse_cgroup_ram_pct("500", "0"), None);
        assert_eq!(parse_cgroup_ram_pct("bad", "1000"), None);
    }

    #[test]
    fn parse_meminfo_ram_pct_cases() {
        let s =
            "MemTotal:       1000000 kB\nMemFree:         100000 kB\nMemAvailable:    250000 kB\n";
        assert_eq!(parse_meminfo_ram_pct(s), Some(75));
        // fallback to MemFree when MemAvailable is absent
        let no_avail = "MemTotal:       1000000 kB\nMemFree:         200000 kB\n";
        assert_eq!(parse_meminfo_ram_pct(no_avail), Some(80));
        // avail > total -> saturates to 0
        let over = "MemTotal:       1000 kB\nMemAvailable:   2000 kB\n";
        assert_eq!(parse_meminfo_ram_pct(over), Some(0));
        // MemTotal == 0 or missing -> None
        assert_eq!(
            parse_meminfo_ram_pct("MemTotal: 0 kB\nMemFree: 0 kB\n"),
            None
        );
        assert_eq!(parse_meminfo_ram_pct("MemFree: 100 kB\n"), None);
    }

    #[test]
    fn ram_used_pct_from_prefers_cgroup_then_meminfo() {
        // cgroup v2 finite limit wins over /proc/meminfo
        let pct = ram_used_pct_from(|p| match p {
            "/proc/self/cgroup" => Some("0::/ctnode.slice\n".into()),
            "/sys/fs/cgroup/ctnode.slice/memory.current" => Some("800\n".into()),
            "/sys/fs/cgroup/ctnode.slice/memory.max" => Some("1000\n".into()),
            "/proc/meminfo" => Some("MemTotal: 1000 kB\nMemAvailable: 900 kB\n".into()),
            _ => None,
        });
        assert_eq!(pct, Some(80));

        // cgroup memory.max == "max" falls back to /proc/meminfo
        let pct = ram_used_pct_from(|p| match p {
            "/proc/self/cgroup" => Some("0::/ctnode.slice\n".into()),
            "/sys/fs/cgroup/ctnode.slice/memory.current" => Some("800\n".into()),
            "/sys/fs/cgroup/ctnode.slice/memory.max" => Some("max\n".into()),
            "/proc/meminfo" => Some("MemTotal: 1000 kB\nMemAvailable: 250 kB\n".into()),
            _ => None,
        });
        assert_eq!(pct, Some(75));

        // neither available -> None
        assert_eq!(ram_used_pct_from(|_| None), None);
    }
}
