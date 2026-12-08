//! Streaming tar.gz validator for xfer uploads. Never extracts, never writes to the host.
//! Policy: regular files, dirs and RELATIVE symlinks that stay inside the root are allowed;
//! everything else (abs paths, `..`, hardlinks, devices, fifos, bombs, huge entry counts,
//! truncated/non-gzip input) is rejected with a short static reason.

use std::cell::Cell;
use std::collections::HashSet;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;
use std::rc::Rc;

pub const MAX_ENTRIES: u64 = 100_000;
/// Per-entry allowance for tar headers/padding/long-name records on top of `unpacked_max`.
const PER_ENTRY_OVERHEAD: u64 = 4096;

/// Counts bytes read from the decompressed stream.
struct Counting<R> {
    inner: R,
    n: Rc<Cell<u64>>,
}

impl<R: Read> Read for Counting<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let k = self.inner.read(buf)?;
        self.n.set(self.n.get() + k as u64);
        Ok(k)
    }
}

/// Split into normal components (drops "" and "."); None if absolute, has NUL, or contains "..".
fn clean(p: &[u8]) -> Option<Vec<&[u8]>> {
    if p.first() == Some(&b'/') || p.contains(&0) {
        return None;
    }
    let mut v = Vec::new();
    for c in p.split(|b| *b == b'/') {
        match c {
            b"" | b"." => {}
            b".." => return None,
            _ => v.push(c),
        }
    }
    Some(v)
}

/// Symlink target: relative, no NUL, only leading ".." (no ".." after a name, so lexical
/// resolution is exact even through other links), leading count <= depth of the link's parent.
fn link_ok(target: &[u8], parent_depth: usize) -> bool {
    if target.is_empty() || target[0] == b'/' || target.contains(&0) {
        return false;
    }
    let mut ups = 0usize;
    let mut named = false;
    for c in target.split(|b| *b == b'/') {
        match c {
            b"" | b"." => {}
            b".." if named => return false,
            b".." => ups += 1,
            _ => named = true,
        }
    }
    ups <= parent_depth
}

pub fn validate_targz(path: &Path, unpacked_max: u64) -> Result<u64, &'static str> {
    let mut f = std::fs::File::open(path).map_err(|_| "unreadable")?;
    let mut magic = [0u8; 2];
    if f.read_exact(&mut magic).is_err() || magic != [0x1f, 0x8b] {
        return Err("not_gzip");
    }
    f.seek(SeekFrom::Start(0)).map_err(|_| "unreadable")?;

    let raw = Rc::new(Cell::new(0u64));
    let cap = unpacked_max.saturating_add(MAX_ENTRIES.saturating_mul(PER_ENTRY_OVERHEAD));
    let dec = flate2::read::GzDecoder::new(std::io::BufReader::new(f));
    let limited = Counting {
        inner: dec.take(cap),
        n: raw.clone(),
    };
    let mut ar = tar::Archive::new(limited);

    let mut total = 0u64;
    let mut count = 0u64;
    let mut links: HashSet<Vec<u8>> = HashSet::new();
    // Any I/O error: if we hit the decompression cap it is a bomb, else corrupt/truncated.
    let io_err = |raw: &Cell<u64>| {
        if raw.get() >= cap {
            "too_large"
        } else {
            "bad_gzip_or_tar"
        }
    };
    {
        let entries = ar.entries().map_err(|_| io_err(&raw))?;
        for e in entries {
            let e = e.map_err(|_| io_err(&raw))?;
            count += 1;
            if count > MAX_ENTRIES {
                return Err("too_many_entries");
            }
            let kind = e.header().entry_type();
            let name = e.path_bytes().into_owned();
            let comps = clean(&name).ok_or("bad_path")?;
            // Writing through an earlier symlink could land outside the root.
            let mut prefix: Vec<u8> = Vec::new();
            for c in &comps[..comps.len().saturating_sub(1)] {
                prefix.extend_from_slice(c);
                if links.contains(&prefix) {
                    return Err("path_through_symlink");
                }
                prefix.push(b'/');
            }
            match kind {
                tar::EntryType::Regular | tar::EntryType::Continuous => {
                    total = total.saturating_add(e.header().size().map_err(|_| "bad_header")?);
                }
                tar::EntryType::Directory => {}
                tar::EntryType::Symlink => {
                    let t = e.link_name_bytes().ok_or("bad_symlink")?;
                    if comps.is_empty() || !link_ok(&t, comps.len() - 1) {
                        return Err("bad_symlink");
                    }
                    links.insert(comps.join(&b'/'));
                }
                _ => return Err("bad_entry_type"),
            }
            if total > unpacked_max {
                return Err("too_large");
            }
        }
    }
    // Drain the rest so the gzip CRC/length trailer is verified (catches truncation at the tail).
    let mut rest = ar.into_inner();
    std::io::copy(&mut rest, &mut std::io::sink()).map_err(|_| io_err(&raw))?;
    Ok(total)
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::{write::GzEncoder, Compression};
    use std::io::Write;
    use tar::{Builder, EntryType, Header};

    fn hdr(name: &[u8], kind: EntryType, size: u64, link: Option<&[u8]>) -> Header {
        // Raw name write: tar::Header::set_path refuses `..`/absolute, so poke the old-format field directly.
        let mut h = Header::new_old();
        {
            let o = h.as_old_mut();
            o.name[..name.len()].copy_from_slice(name);
            if let Some(l) = link {
                o.linkname[..l.len()].copy_from_slice(l);
            }
        }
        h.set_entry_type(kind);
        h.set_size(size);
        h.set_mode(0o644);
        h.set_cksum();
        h
    }

    fn gz(b: Builder<Vec<u8>>) -> Vec<u8> {
        let raw = b.into_inner().unwrap();
        let mut e = GzEncoder::new(Vec::new(), Compression::fast());
        e.write_all(&raw).unwrap();
        e.finish().unwrap()
    }

    fn run(bytes: &[u8], max: u64) -> Result<u64, &'static str> {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("a.tgz");
        std::fs::write(&p, bytes).unwrap();
        validate_targz(&p, max)
    }

    fn one(name: &[u8], kind: EntryType, link: Option<&[u8]>) -> Vec<u8> {
        let mut b = Builder::new(Vec::new());
        b.append(&hdr(name, kind, 0, link), &b""[..]).unwrap();
        gz(b)
    }

    #[test]
    fn ok_files_dirs_and_inner_symlink() {
        let mut b = Builder::new(Vec::new());
        b.append(&hdr(b"a/", EntryType::Directory, 0, None), &b""[..])
            .unwrap();
        b.append(&hdr(b"a/f", EntryType::Regular, 5, None), &b"hello"[..])
            .unwrap();
        b.append(&hdr(b"b", EntryType::Regular, 3, None), &b"abc"[..])
            .unwrap();
        b.append(&hdr(b"a/l", EntryType::Symlink, 0, Some(b"../b")), &b""[..])
            .unwrap();
        assert_eq!(run(&gz(b), 1000), Ok(8));
    }

    #[test]
    fn rejects_absolute_path() {
        assert!(run(&one(b"/etc/x", EntryType::Regular, None), 1000).is_err());
    }

    #[test]
    fn rejects_dotdot_escape() {
        assert!(run(&one(b"a/../../x", EntryType::Regular, None), 1000).is_err());
    }

    #[test]
    fn rejects_bare_dotdot() {
        assert!(run(&one(b"..", EntryType::Directory, None), 1000).is_err());
    }

    #[test]
    fn rejects_absolute_symlink() {
        assert!(run(&one(b"l", EntryType::Symlink, Some(b"/etc/passwd")), 1000).is_err());
    }

    #[test]
    fn rejects_escaping_symlink() {
        assert!(run(&one(b"a/l", EntryType::Symlink, Some(b"../../x")), 1000).is_err());
    }

    #[test]
    fn rejects_symlink_with_dotdot_after_name() {
        assert!(run(&one(b"l", EntryType::Symlink, Some(b"a/b/../../..")), 1000).is_err());
    }

    #[test]
    fn rejects_write_through_symlink_dir() {
        let mut b = Builder::new(Vec::new());
        b.append(
            &hdr(b"x/s", EntryType::Symlink, 0, Some(b"../a/b")),
            &b""[..],
        )
        .unwrap();
        b.append(&hdr(b"x/s/m", EntryType::Regular, 0, None), &b""[..])
            .unwrap();
        assert!(run(&gz(b), 1000).is_err());
    }

    #[test]
    fn rejects_pax_global_header() {
        // GNU tar applies a global path/linkpath to later entries, tar-rs ignores it: refuse instead of disagreeing
        assert_eq!(
            run(&one(b"g", EntryType::XGlobalHeader, None), 1000),
            Err("bad_entry_type")
        );
    }

    #[test]
    fn rejects_hardlink() {
        assert!(run(&one(b"h", EntryType::Link, Some(b"f")), 1000).is_err());
    }

    #[test]
    fn rejects_devices_and_fifo() {
        assert!(run(&one(b"c", EntryType::Char, None), 1000).is_err());
        assert!(run(&one(b"b", EntryType::Block, None), 1000).is_err());
        assert!(run(&one(b"p", EntryType::Fifo, None), 1000).is_err());
    }

    #[test]
    fn rejects_gzip_bomb() {
        let mut b = Builder::new(Vec::new());
        let zeros = vec![0u8; 50 * 1024 * 1024];
        b.append(
            &hdr(b"z", EntryType::Regular, zeros.len() as u64, None),
            &zeros[..],
        )
        .unwrap();
        let g = gz(b);
        assert!(g.len() < 1024 * 1024);
        assert_eq!(run(&g, 10 * 1024 * 1024), Err("too_large"));
    }

    #[test]
    fn rejects_too_many_entries() {
        let mut b = Builder::new(Vec::new());
        for i in 0..=MAX_ENTRIES {
            b.append(
                &hdr(format!("f{i}").as_bytes(), EntryType::Regular, 0, None),
                &b""[..],
            )
            .unwrap();
        }
        assert_eq!(run(&gz(b), 1000), Err("too_many_entries"));
    }

    #[test]
    fn rejects_truncated_gzip() {
        let mut b = Builder::new(Vec::new());
        let data = (0..200_000u32)
            .map(|i| (i.wrapping_mul(2654435761) >> 24) as u8)
            .collect::<Vec<_>>();
        b.append(
            &hdr(b"f", EntryType::Regular, data.len() as u64, None),
            &data[..],
        )
        .unwrap();
        let g = gz(b);
        assert!(run(&g[..g.len() / 2], 1 << 30).is_err());
        assert!(run(&g[..g.len() - 4], 1 << 30).is_err());
    }

    #[test]
    fn rejects_non_gzip() {
        assert_eq!(run(b"this is not gzip at all", 1000), Err("not_gzip"));
        assert!(run(b"", 1000).is_err());
    }

    #[test]
    fn rejects_nul_in_name_and_backslash_is_literal() {
        // ustar names are NUL-terminated: "a\0..", is read as "a" (cannot smuggle a NUL past the parser).
        assert_eq!(
            run(&one(b"a\0../../x", EntryType::Regular, None), 1000),
            Ok(0)
        );
        assert!(clean(b"a\0b").is_none());
        // backslash is an ordinary byte on Linux: "..\\x" is a file named that, not an escape.
        assert_eq!(run(&one(b"..\\x", EntryType::Regular, None), 1000), Ok(0));
    }
}
