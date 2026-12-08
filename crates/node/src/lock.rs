//! Exclusive single-instance lock on `<state>/ctnode.lock` (flock, held for the process lifetime).
use anyhow::{bail, Context, Result};
use std::os::unix::fs::OpenOptionsExt; // mode + custom_flags
use std::os::unix::io::AsRawFd;
use std::path::Path;

/// Holds the flock; released when dropped (or the process exits).
#[derive(Debug)]
pub struct StateLock(#[allow(dead_code)] std::fs::File);

impl StateLock {
    /// Non-blocking: a second holder on the same dir fails immediately.
    pub fn acquire(state_dir: &Path) -> Result<StateLock> {
        std::fs::create_dir_all(state_dir)
            .with_context(|| format!("create {}", state_dir.display()))?;
        let path = state_dir.join("ctnode.lock");
        let f = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&path)
            .with_context(|| format!("open {}", path.display()))?;
        if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            let e = std::io::Error::last_os_error();
            if e.kind() == std::io::ErrorKind::WouldBlock {
                bail!(
                    "another ctnode already uses state dir {} (locked {})",
                    state_dir.display(),
                    path.display()
                );
            }
            return Err(e).with_context(|| format!("lock {}", path.display()));
        }
        Ok(StateLock(f))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn second_lock_fails_until_dropped() {
        let d = tempfile::tempdir().unwrap();
        let a = StateLock::acquire(d.path()).unwrap();
        let e = StateLock::acquire(d.path()).unwrap_err();
        assert!(e.to_string().contains("another ctnode"), "{e}");
        let mode = std::fs::metadata(d.path().join("ctnode.lock"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
        drop(a);
        StateLock::acquire(d.path()).unwrap();
    }
}
