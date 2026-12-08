//! Shift the owner of a persistent /work volume when a sandbox is recreated under a different `userns=auto` range.
//! Under runsc (G0 C8) the guest uid N shows up as host uid base+N; a new range makes old files unreadable
//! (uid 65534, EACCES). Before the new container starts, every id inside the old range is moved to the new one.
//! `:U` / idmap mounts were not exercised with runsc in G0, so this is the chosen mechanism.
use serde_json::Value;
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::time::{Duration, Instant};

/// (old_base, new_base) per id kind plus the range size. Ids in `[old, old+size)` move to `new + (id - old)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Shift {
    pub uid: (u32, u32),
    pub gid: (u32, u32),
    pub size: u32,
}

/// Pure range shift: inside `[old_base, old_base+size)` -> same offset from `new_base`; everything else (and any
/// result that does not fit a u32) stays unchanged.
pub fn shift(id: u32, old_base: u32, new_base: u32, size: u32) -> u32 {
    let (id64, old) = (u64::from(id), u64::from(old_base));
    if id64 < old || id64 >= old + u64::from(size) {
        return id;
    }
    u32::try_from(u64::from(new_base) + (id64 - old)).unwrap_or(id)
}

/// `"container:host:size"` (libpod `HostConfig.IDMappings`) -> (host, size); the container side must start at 0.
pub fn parse_map(s: &str) -> Option<(u32, u32)> {
    let mut it = s.split(':');
    let (c, h, n) = (it.next()?, it.next()?, it.next()?);
    if it.next().is_some() || c.parse::<u32>().ok()? != 0 {
        return None;
    }
    Some((h.parse().ok()?, n.parse().ok()?))
}

/// New host base and size of the container's uid/gid range from `podman inspect`, if it has a userns map at all.
pub fn new_range(inspect: &Value) -> Option<((u32, u32), u32)> {
    let one = |k: &str, alt: &str| {
        let a = inspect
            .pointer(&format!("/HostConfig/IDMappings/{k}"))
            .or_else(|| inspect.pointer(&format!("/HostConfig/IDMappings/{alt}")))?
            .as_array()?;
        if a.len() != 1 {
            return None; // several segments: not a single contiguous range
        }
        parse_map(a[0].as_str()?)
    };
    let ((u, un), (g, gn)) = (one("UidMap", "UIDMap")?, one("GidMap", "GIDMap")?);
    (un == gn).then_some(((u, g), un))
}

/// What the marker file says about the volume's ids: settled in one range, or a shift may be half done and files can
/// sit in any of the listed ranges (`(uid_base, gid_base)` each).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Mark {
    Base((u32, u32)),
    Pending(Vec<(u32, u32)>),
}

impl Mark {
    pub fn parse(t: &str) -> Option<Mark> {
        let mut it = t.split_whitespace();
        let kind = it.next()?;
        let n: Vec<u32> = it.map(|x| x.parse().ok()).collect::<Option<_>>()?;
        if n.is_empty() || !n.len().is_multiple_of(2) {
            return None;
        }
        let pairs: Vec<(u32, u32)> = n.chunks(2).map(|c| (c[0], c[1])).collect();
        match (kind, pairs.len()) {
            ("base", 1) => Some(Mark::Base(pairs[0])),
            ("pending", _) => Some(Mark::Pending(pairs)),
            _ => None,
        }
    }
    pub fn render(&self) -> String {
        let j = |v: &[(u32, u32)]| {
            v.iter()
                .map(|(u, g)| format!("{u} {g}"))
                .collect::<Vec<_>>()
                .join(" ")
        };
        match self {
            Mark::Base(b) => format!("base {} {}\n", b.0, b.1),
            Mark::Pending(v) => format!("pending {}\n", j(v)),
        }
    }
}

/// Source ranges that must be moved to `target`: `sources` minus ranges equal to the target (already there).
/// Error when a source overlaps the target (or another source) only partially: an id could not be attributed.
/// Returns the ranges that may hold files after the shift starts: sources + target (the pending list to persist).
pub fn plan(
    sources: &[(u32, u32)],
    target: (u32, u32),
    size: u32,
) -> Result<Vec<(u32, u32)>, String> {
    let part = |a: u32, b: u32| {
        a != b
            && u64::from(a) < u64::from(b) + u64::from(size)
            && u64::from(b) < u64::from(a) + u64::from(size)
    };
    let mut src: Vec<(u32, u32)> = vec![];
    for &s in sources {
        if !src.contains(&s) {
            src.push(s);
        }
    }
    for (i, a) in src.iter().enumerate() {
        if part(a.0, target.0) || part(a.1, target.1) {
            return Err(format!("range {a:?} overlaps target {target:?} partially"));
        }
        if src[i + 1..]
            .iter()
            .any(|b| part(a.0, b.0) || part(a.1, b.1))
        {
            return Err(format!("range {a:?} overlaps another source range"));
        }
    }
    if !src.contains(&target) {
        src.push(target);
    }
    // sources == {target} (or empty): nothing to move
    Ok(if src.iter().all(|s| *s == target) {
        vec![]
    } else {
        src
    })
}

/// Walks `root` (never following symlinks, never leaving root's device) and calls `chown(path, uid, gid)` for every
/// entry whose ids change. The root dir itself is done last, so a timed-out run still shows the old owner.
/// Each id is mapped by the first shift that contains it; an inode with several links is handled once.
/// Past `timeout` -> `TimedOut` error (the caller must not start the sandbox).
pub fn shift_tree(
    root: &Path,
    shifts: &[Shift],
    timeout: Duration,
    chown: &mut dyn FnMut(&Path, u32, u32) -> io::Result<()>,
) -> io::Result<u64> {
    let t0 = Instant::now();
    let tick = || {
        if t0.elapsed() >= timeout {
            Err(io::Error::new(io::ErrorKind::TimedOut, "workshift timeout"))
        } else {
            Ok(())
        }
    };
    let mut n = 0u64;
    let mut seen: std::collections::HashSet<(u64, u64)> = Default::default();
    let mut one = |p: &Path, m: &std::fs::Metadata| -> io::Result<()> {
        if !m.is_dir() && m.nlink() > 1 && !seen.insert((m.dev(), m.ino())) {
            return Ok(()); // another name of an inode we already handled
        }
        let first = |id: u32, f: &dyn Fn(&Shift) -> (u32, u32)| {
            shifts
                .iter()
                .map(|s| shift(id, f(s).0, f(s).1, s.size))
                .find(|&x| x != id)
                .unwrap_or(id)
        };
        let (u, g) = (first(m.uid(), &|s| s.uid), first(m.gid(), &|s| s.gid));
        if (u, g) != (m.uid(), m.gid()) {
            chown(p, u, g)?;
            n += 1;
        }
        Ok(())
    };
    let rm = std::fs::symlink_metadata(root)?;
    if !rm.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "workshift root is not a directory",
        ));
    }
    let dev = rm.dev();
    let mut stack = vec![root.to_path_buf()];
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(&d)? {
            tick()?;
            let p = e?.path();
            let m = std::fs::symlink_metadata(&p)?;
            if m.is_dir() && m.dev() != dev {
                continue; // a mount inside the volume: not ours
            }
            one(&p, &m)?;
            if m.is_dir() {
                stack.push(p);
            }
        }
    }
    tick()?;
    one(root, &rm)?;
    Ok(n)
}

/// Real thing: `lchown` (does not follow a symlink).
pub fn lchown(p: &Path, uid: u32, gid: u32) -> io::Result<()> {
    std::os::unix::fs::lchown(p, Some(uid), Some(gid))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::os::unix::fs::symlink;

    #[test]
    fn shift_maps_range_only() {
        assert_eq!(shift(1001, 1000, 5000, 1024), 5001);
        assert_eq!(shift(1000, 1000, 5000, 1024), 5000);
        assert_eq!(shift(2023, 1000, 5000, 1024), 6023);
        assert_eq!(shift(2024, 1000, 5000, 1024), 2024, "just past the range");
        assert_eq!(shift(999, 1000, 5000, 1024), 999);
        assert_eq!(shift(65534, 1000, 5000, 1024), 65534);
        assert_eq!(shift(u32::MAX, 0, 1, u32::MAX), u32::MAX, "no overflow");
        assert_eq!(
            shift(10, 0, u32::MAX, 100),
            10,
            "result that does not fit stays"
        );
    }

    #[test]
    fn parses_inspect_maps() {
        assert_eq!(parse_map("0:1001:1024"), Some((1001, 1024)));
        assert_eq!(
            parse_map("1:1001:1024"),
            None,
            "container side must start at 0"
        );
        assert_eq!(parse_map("0:x:1"), None);
        assert_eq!(parse_map("0:1:2:3"), None);
        let v = json!({"HostConfig": {"IDMappings": {"UidMap": ["0:2000:1024"], "GidMap": ["0:3000:1024"]}}});
        assert_eq!(new_range(&v), Some(((2000, 3000), 1024)));
        let v = json!({"HostConfig": {"IDMappings": {"UidMap": ["0:2000:1024"], "GidMap": ["0:3000:512"]}}});
        assert_eq!(new_range(&v), None, "uid and gid sizes must agree");
        assert_eq!(new_range(&json!({"HostConfig": {}})), None);
    }

    fn me() -> (u32, u32) {
        let t = tempfile::tempdir().unwrap();
        let f = std::fs::metadata(t.path()).unwrap();
        (f.uid(), f.gid())
    }

    fn run(
        root: &Path,
        s: &Shift,
        t: Duration,
    ) -> (io::Result<u64>, Vec<(std::path::PathBuf, u32, u32)>) {
        run_all(root, &[*s], t)
    }

    fn run_all(
        root: &Path,
        s: &[Shift],
        t: Duration,
    ) -> (io::Result<u64>, Vec<(std::path::PathBuf, u32, u32)>) {
        let mut calls = vec![];
        let r = shift_tree(root, s, t, &mut |p, u, g| {
            calls.push((p.to_path_buf(), u, g));
            Ok(())
        });
        (r, calls)
    }

    #[test]
    fn walks_tree_root_last_skips_unchanged_and_symlink_targets() {
        let (u, g) = me();
        let d = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("secret"), b"x").unwrap();
        let root = d.path().join("data");
        std::fs::create_dir_all(root.join("a/b")).unwrap();
        std::fs::write(root.join("a/b/f"), b"1").unwrap();
        std::fs::write(root.join("top"), b"2").unwrap();
        symlink(outside.path(), root.join("link")).unwrap();
        symlink("/etc/passwd", root.join("a/pw")).unwrap();
        let s = Shift {
            uid: (u, u + 5000),
            gid: (g, g + 7000),
            size: 1,
        };
        let (r, calls) = run(&root, &s, Duration::from_secs(10));
        assert_eq!(r.unwrap() as usize, calls.len());
        assert!(
            calls
                .iter()
                .all(|(p, nu, ng)| p.starts_with(&root) && *nu == u + 5000 && *ng == g + 7000),
            "{calls:?}"
        );
        assert!(
            !calls.iter().any(|(p, _, _)| p.starts_with(outside.path())),
            "never leaves the volume dir: {calls:?}"
        );
        let paths: Vec<_> = calls
            .iter()
            .map(|(p, _, _)| p.strip_prefix(&root).unwrap().to_string_lossy().to_string())
            .collect();
        for want in ["a/b/f", "top", "link", "a/pw", "a/b", "a"] {
            assert!(
                paths.iter().any(|p| p == want),
                "{want} missing in {paths:?}"
            );
        }
        assert_eq!(paths.last().unwrap(), "", "root dir last: {paths:?}");
        // ids outside the range: nothing to do
        let s = Shift {
            uid: (u + 1, u + 9),
            gid: (g + 1, g + 9),
            size: 1,
        };
        let (r, calls) = run(&root, &s, Duration::from_secs(10));
        assert_eq!(r.unwrap(), 0);
        assert!(calls.is_empty());
    }

    #[test]
    fn expired_timeout_is_an_error_and_root_untouched() {
        let (u, g) = me();
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join("f"), b"1").unwrap();
        let s = Shift {
            uid: (u, u + 1),
            gid: (g, g + 1),
            size: 1,
        };
        let (r, calls) = run(d.path(), &s, Duration::ZERO);
        assert_eq!(r.unwrap_err().kind(), io::ErrorKind::TimedOut);
        assert!(
            !calls.iter().any(|(p, _, _)| p == d.path()),
            "root is shifted last: {calls:?}"
        );
    }

    #[test]
    fn chown_error_aborts() {
        let (u, g) = me();
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join("f"), b"1").unwrap();
        let s = Shift {
            uid: (u, u + 1),
            gid: (g, g + 1),
            size: 1,
        };
        let r = shift_tree(d.path(), &[s], Duration::from_secs(5), &mut |_, _, _| {
            Err(io::Error::from(io::ErrorKind::PermissionDenied))
        });
        assert_eq!(r.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
    }

    #[test]
    fn hardlinked_inode_is_handled_once() {
        let (u, g) = me();
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join("a"), b"1").unwrap();
        std::fs::hard_link(d.path().join("a"), d.path().join("b")).unwrap();
        let s = Shift {
            uid: (u, u + 5000),
            gid: (g, g + 5000),
            size: 1,
        };
        let (r, calls) = run(d.path(), &s, Duration::from_secs(5));
        let files = calls.iter().filter(|(p, _, _)| p != d.path()).count();
        assert_eq!(files, 1, "{calls:?}");
        assert_eq!(r.unwrap(), 2, "one inode + root dir");
    }

    #[test]
    fn several_sources_map_to_one_target() {
        let (u, g) = me();
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join("a"), b"1").unwrap();
        // first source does not contain the owner, second does
        let s = [
            Shift {
                uid: (u + 9, u + 5000),
                gid: (g + 9, g + 5000),
                size: 1,
            },
            Shift {
                uid: (u, u + 5000),
                gid: (g, g + 5000),
                size: 1,
            },
        ];
        let (_, calls) = run_all(d.path(), &s, Duration::from_secs(5));
        assert!(
            calls
                .iter()
                .any(|(p, nu, ng)| p.ends_with("a") && *nu == u + 5000 && *ng == g + 5000),
            "{calls:?}"
        );
    }

    #[test]
    fn plan_drops_equal_target_and_rejects_partial_overlap() {
        assert_eq!(
            plan(&[(1000, 1000)], (1000, 1000), 1024).unwrap(),
            vec![],
            "same range: nothing to do"
        );
        let p = plan(&[(1000, 1000), (3000, 3000)], (5000, 5000), 1024).unwrap();
        assert_eq!(
            p,
            vec![(1000, 1000), (3000, 3000), (5000, 5000)],
            "target joins the pending list"
        );
        assert_eq!(
            plan(&[(1000, 1000), (5000, 5000)], (5000, 5000), 1024).unwrap(),
            vec![(1000, 1000), (5000, 5000)]
        );
        assert!(
            plan(&[(1000, 1000)], (1500, 1500), 1024).is_err(),
            "uid overlap"
        );
        assert!(
            plan(&[(1000, 9000)], (20000, 9500), 1024).is_err(),
            "gid overlap"
        );
        assert!(
            plan(&[(1000, 1000), (1100, 5000)], (9000, 9000), 1024).is_err(),
            "sources overlap each other"
        );
    }

    #[test]
    fn mark_roundtrip() {
        for m in [Mark::Base((5, 6)), Mark::Pending(vec![(1, 2), (3, 4)])] {
            assert_eq!(Mark::parse(&m.render()), Some(m));
        }
        for bad in [
            "",
            "garbage",
            "base 1",
            "base 1 2 3 4",
            "pending 1",
            "pending x y",
            "5000 6000",
        ] {
            assert_eq!(Mark::parse(bad), None, "{bad}");
        }
    }

    /// Field names as returned by podman 6.2.1 (G10 e2e: `HostConfig.IDMappings.UidMap/GidMap`); the old
    /// `UIDMap/GIDMap` spelling is still accepted.
    #[test]
    fn new_range_accepts_both_field_spellings() {
        let v = json!({"HostConfig": {"IDMappings": {"UidMap": ["0:2000:1024"], "GidMap": ["0:3000:1024"]}}});
        assert_eq!(new_range(&v), Some(((2000, 3000), 1024)));
        let v = json!({"HostConfig": {"IDMappings": {"UIDMap": ["0:2000:1024"], "GIDMap": ["0:3000:1024"]}}});
        assert_eq!(new_range(&v), Some(((2000, 3000), 1024)));
    }

    #[test]
    fn new_range_rejects_multi_segment_maps() {
        let v = json!({"HostConfig": {"IDMappings": {"UidMap": ["0:2000:512", "512:9000:512"], "GidMap": ["0:3000:1024"]}}});
        assert_eq!(new_range(&v), None);
    }
}
