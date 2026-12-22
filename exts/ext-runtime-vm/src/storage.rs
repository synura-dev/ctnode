use std::path::Path;
use std::process::Command;

/// Create a qcow2 overlay backed by a read-only base image.
pub fn create_overlay(
    base_img: &Path,
    overlay_path: &Path,
    size_bytes: Option<u64>,
) -> Result<(), String> {
    if !base_img.exists() {
        return Err(format!("base image not found: {}", base_img.display()));
    }
    let mut cmd = Command::new("qemu-img");
    cmd.args(["create", "-f", "qcow2", "-b"])
        .arg(base_img)
        .args(["-F", "qcow2"])
        .arg(overlay_path);
    if let Some(sz) = size_bytes {
        cmd.arg(sz.to_string());
    }
    let out = cmd
        .output()
        .map_err(|e| format!("failed to run qemu-img: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "qemu-img create overlay failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(())
}

/// Create a standalone qcow2 disk (e.g., for persistent `/work`).
pub fn create_disk(disk_path: &Path, size_bytes: u64) -> Result<(), String> {
    let out = Command::new("qemu-img")
        .args(["create", "-f", "qcow2"])
        .arg(disk_path)
        .arg(size_bytes.max(64 * 1024 * 1024).to_string())
        .output()
        .map_err(|e| format!("failed to run qemu-img: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "qemu-img create disk failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(())
}

/// Total allocated bytes for a sandbox directory.
pub fn dir_disk_used(dir: &Path) -> u64 {
    let mut total = 0u64;
    if let Ok(entries) = std::fs::read_dir(dir) {
        for entry in entries.flatten() {
            if let Ok(meta) = entry.metadata() {
                if meta.is_file() {
                    total = total.saturating_add(meta.len());
                }
            }
        }
    }
    total
}

/// Remove sandbox runtime files; preserve `work.qcow2` if `purge_work` is false.
pub fn cleanup_sandbox_dir(dir: &Path, purge_work: bool) -> Result<(), String> {
    if !dir.exists() {
        return Ok(());
    }
    if purge_work {
        std::fs::remove_dir_all(dir)
            .map_err(|e| format!("remove_dir_all {}: {e}", dir.display()))?;
        return Ok(());
    }
    if let Ok(entries) = std::fs::read_dir(dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.file_name().and_then(|n| n.to_str()) == Some("work.qcow2") {
                continue;
            }
            if path.is_dir() {
                let _ = std::fs::remove_dir_all(&path);
            } else {
                let _ = std::fs::remove_file(&path);
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn qcow2_overlay_create_and_cleanup() {
        // Skip if qemu-img is not installed in the test environment
        if Command::new("qemu-img").arg("--version").output().is_err() {
            return;
        }
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().join("base.qcow2");
        let sb_dir = tmp.path().join("sb-1");
        std::fs::create_dir_all(&sb_dir).unwrap();
        let overlay = sb_dir.join("overlay.qcow2");
        let work = sb_dir.join("work.qcow2");

        create_disk(&base, 64 * 1024 * 1024).unwrap();
        create_overlay(&base, &overlay, None).unwrap();
        create_disk(&work, 64 * 1024 * 1024).unwrap();

        assert!(overlay.exists());
        assert!(dir_disk_used(&sb_dir) > 0);

        // cleanup with purge_work=false preserves work.qcow2
        cleanup_sandbox_dir(&sb_dir, false).unwrap();
        assert!(!overlay.exists());
        assert!(work.exists());

        // cleanup with purge_work=true removes directory
        cleanup_sandbox_dir(&sb_dir, true).unwrap();
        assert!(!sb_dir.exists());
    }
}
