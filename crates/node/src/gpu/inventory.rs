//! `nvidia-smi` backed GpuInventory. Any failure -> Err (caller: `gpu_inventory_unavailable`).
use super::{GpuInventory, VramReading};
use std::time::Duration;
use tokio::io::AsyncReadExt;

const MAX_OUT: u64 = 64 * 1024;
const TIMEOUT: Duration = Duration::from_secs(2);
const TIMED_OUT: &str = "nvidia-smi timeout";

fn parse_cap(s: &str) -> Option<(u32, u32)> {
    let (a, b) = s.split_once('.')?;
    Some((a.parse().ok()?, b.parse().ok()?))
}

/// Parse `--query-gpu=index,uuid,memory.total,memory.free[,persistence_mode,compute_cap] --format=csv,noheader,nounits`.
/// Strict: every line must have 4 or 6 fields, numbers only, non-empty uuid; no GPU = Err.
/// UUID is validated but dropped (never logged/audited).
// shortcut: 4-field lines (no persistence/cap columns) fill false/(0,0). In 6-field lines
// persistence "Enabled" -> true, anything else (Disabled, [N/A]) -> false; compute_cap that
// is not "M.m" -> (0,0) = unknown (doctor prints "unknown").
pub fn parse_smi(out: &str) -> Result<Vec<(u32, VramReading)>, String> {
    let mut v = Vec::new();
    for line in out.trim_end_matches('\n').split('\n') {
        let f: Vec<&str> = line.trim_end_matches('\r').split(',').map(str::trim).collect();
        if !(f.len() == 4 || f.len() == 6) || f[1].is_empty() {
            return Err(format!("bad nvidia-smi line: {line:?}"));
        }
        let n = |s: &str| s.parse::<u32>().map_err(|_| format!("bad number {s:?}"));
        v.push((
            n(f[0])?,
            VramReading {
                total_mb: n(f[2])?,
                free_mb: n(f[3])?,
                persistence_enabled: f.get(4).is_some_and(|s| s.eq_ignore_ascii_case("enabled")),
                compute_cap: f.get(5).and_then(|s| parse_cap(s)).unwrap_or((0, 0)),
            },
        ));
    }
    if v.is_empty() || out.trim().is_empty() {
        return Err("no gpu reported".into());
    }
    Ok(v)
}

pub struct NvidiaSmi {
    pub bin: String,
}

impl Default for NvidiaSmi {
    fn default() -> Self {
        Self { bin: "nvidia-smi".into() }
    }
}

impl NvidiaSmi {
    /// 6-column query; older drivers reject `compute_cap`/`persistence_mode` (exit != 0): retry with 4 columns.
    /// A timed-out probe is not retried: it fails closed after one TIMEOUT, not two.
    async fn run(&self) -> Result<String, String> {
        match self.run_query("index,uuid,memory.total,memory.free,persistence_mode,compute_cap").await {
            Ok(s) => Ok(s),
            Err(e) if e != TIMED_OUT => self.run_query("index,uuid,memory.total,memory.free").await,
            Err(e) => Err(e),
        }
    }

    async fn run_query(&self, cols: &str) -> Result<String, String> {
        let mut child = tokio::process::Command::new(&self.bin)
            .args([&format!("--query-gpu={cols}"), "--format=csv,noheader,nounits"])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .map_err(|e| format!("spawn nvidia-smi: {e}"))?;
        let mut so = child.stdout.take().ok_or("no stdout")?.take(MAX_OUT + 1);
        let fut = async {
            let mut buf = Vec::new();
            so.read_to_end(&mut buf).await.map_err(|e| e.to_string())?;
            if buf.len() as u64 > MAX_OUT {
                return Err("nvidia-smi output too large".to_string());
            }
            let st = child.wait().await.map_err(|e| e.to_string())?;
            if !st.success() {
                return Err(format!("nvidia-smi exit {st}"));
            }
            String::from_utf8(buf).map_err(|_| "non-utf8 output".to_string())
        };
        tokio::time::timeout(TIMEOUT, fut).await.map_err(|_| TIMED_OUT.to_string())?
    }
}

#[async_trait::async_trait]
impl GpuInventory for NvidiaSmi {
    async fn read(&self, device_idx: u32) -> Result<VramReading, String> {
        let all = parse_smi(&self.run().await?)?;
        all.into_iter().find(|(i, _)| *i == device_idx).map(|(_, r)| r).ok_or_else(|| format!("gpu {device_idx} not found"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_gpu_real_sample() {
        let v = parse_smi("0, GPU-202ce82d-5ba7-979a-0dcc-26633f73a254, 3072, 3007\n").unwrap();
        assert_eq!(v.len(), 1);
        assert_eq!((v[0].0, v[0].1.total_mb, v[0].1.free_mb), (0, 3072, 3007));
    }
    #[test]
    fn six_field_real_sample() {
        let v = parse_smi("0, GPU-a, 3072, 3007, Disabled, 6.1\n1, GPU-b, 8000, 10, Enabled, 8.9\n").unwrap();
        assert_eq!((v[0].1.persistence_enabled, v[0].1.compute_cap), (false, (6, 1)));
        assert_eq!((v[1].1.persistence_enabled, v[1].1.compute_cap), (true, (8, 9)));
        let v = parse_smi("0, GPU-a, 10, 5, [N/A], [N/A]\n").unwrap();
        assert_eq!((v[0].1.persistence_enabled, v[0].1.compute_cap), (false, (0, 0)));
        assert!(parse_smi("0, GPU-a, 10, 5, Enabled\n").is_err());
    }
    #[test]
    fn many_gpus() {
        let v = parse_smi("0, GPU-a, 8000, 7000\n1, GPU-b, 4000, 10\n").unwrap();
        assert_eq!(v.iter().map(|x| (x.0, x.1.free_mb)).collect::<Vec<_>>(), [(0, 7000), (1, 10)]);
    }
    #[test]
    fn na_empty_garbage_err() {
        assert!(parse_smi("0, GPU-a, [N/A], 100\n").is_err());
        assert!(parse_smi("").is_err());
        assert!(parse_smi("\n").is_err());
        assert!(parse_smi("0, GPU-a, 10, 5\n\n1, GPU-b, 10, 5\n").is_err());
        assert!(parse_smi("garbage").is_err());
        assert!(parse_smi("0, GPU-a, 10\n").is_err());
        assert!(parse_smi("0, , 10, 5\n").is_err());
        assert!(parse_smi("0, GPU-a, -1, 5\n").is_err());
    }

    fn script(body: &str) -> (tempfile::TempDir, NvidiaSmi) {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("smi.sh");
        std::fs::write(&p, format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        let bin = p.to_string_lossy().into_owned();
        (d, NvidiaSmi { bin })
    }

    #[tokio::test]
    async fn read_ok_and_missing_device() {
        let (_d, s) = script("echo '0, GPU-a, 3072, 3007'");
        assert_eq!(s.read(0).await.unwrap().free_mb, 3007);
        assert!(s.read(1).await.is_err());
    }
    #[tokio::test]
    async fn failure_modes_fail_closed() {
        assert!(NvidiaSmi { bin: "/nonexistent/nvidia-smi".into() }.read(0).await.is_err());
        let (_d, s) = script("exit 9");
        assert!(s.read(0).await.is_err());
        let (_d, s) = script("echo junk");
        assert!(s.read(0).await.is_err());
    }
    #[tokio::test]
    async fn six_column_failure_falls_back_to_four() {
        let (_d, s) = script("case \"$1\" in *compute_cap*) exit 2;; esac\necho '0, GPU-a, 3072, 3007'");
        let r = s.read(0).await.unwrap();
        assert_eq!((r.free_mb, r.persistence_enabled, r.compute_cap), (3007, false, (0, 0)));
    }
    // A hung probe must not be retried: the 4-column query here would answer, so a retry turns into Ok.
    #[tokio::test]
    async fn timeout_is_not_retried() {
        let (_d, s) = script("[ \"$1\" = probe ] && exit 0\ncase \"$1\" in *compute_cap*) sleep 10;; esac\necho '0, GPU-a, 3072, 3007'");
        // ETXTBSY (a parallel test forked while the script was open for write) would also reach the retry.
        while std::process::Command::new(&s.bin).arg("probe").status().is_err() {
            std::thread::yield_now();
        }
        assert!(s.read(0).await.unwrap_err().contains("timeout"));
    }
    #[tokio::test]
    async fn timeout_fails_closed() {
        let (_d, s) = script("sleep 10");
        let t = std::time::Instant::now();
        assert!(s.read(0).await.unwrap_err().contains("timeout"));
        assert!(t.elapsed() < Duration::from_secs(5));
    }
}
