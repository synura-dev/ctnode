//! `ctnode serve`: pick frontends from `--mode` and run them over one shared `NodeCore`.
//! A mode that is not selected is never built: no task, no socket, no port, no connection.
use crate::agent::AgentCfg;
use crate::front::Frontend;
use anyhow::Result;
use std::net::SocketAddr;
use std::path::Path;
use tokio_util::sync::CancellationToken;

#[derive(clap::ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Cli,
    Mcp,
    Link,
}

/// Default `--mcp-addr`.
pub const DEFAULT_MCP_ADDR: &str = "127.0.0.1:7801";

/// `ctnode mcp stdio`: MCP over stdin/stdout, forwarded to the running daemon's cli socket.
#[cfg(feature = "front-mcp")]
pub async fn mcp_stdio(state: &Path) -> Result<()> {
    crate::front::mcp::serve_stdio(state).await
}

#[cfg(not(feature = "front-mcp"))]
pub async fn mcp_stdio(_: &Path) -> Result<()> {
    anyhow::bail!("mode mcp not in this build")
}

/// Refuse what must not start: a mode missing from this build.
/// Cheap and side-effect free, so callers run it before anything is joined or locked.
/// `link` may run alongside `cli`/`mcp`: local creates/removes and periodic polling trigger a live
/// capacity refresh via `LiveCapacity` + `NodeCore::gv_changed` so the server sees updated headroom.
pub fn check_modes(modes: &[Mode]) -> Result<()> {
    for m in modes {
        let (name, built) = match m {
            Mode::Cli => ("cli", true),
            Mode::Mcp => ("mcp", cfg!(feature = "front-mcp")),
            Mode::Link => ("link", cfg!(feature = "front-link")),
        };
        if !built {
            anyhow::bail!("mode {name} not in this build");
        }
    }
    Ok(())
}

/// One frontend per mode (in the order given). A mode missing from this build is an error.
pub(crate) fn fronts(
    modes: &[Mode],
    state_dir: &Path,
    mcp_addr: SocketAddr,
) -> Result<Vec<Box<dyn Frontend>>> {
    let _ = (state_dir, mcp_addr); // unused when front-mcp is off
    let mut v: Vec<Box<dyn Frontend>> = Vec::new();
    for m in modes {
        match m {
            Mode::Cli => v.push(Box::new(crate::front::cli::Cli::new(state_dir))),
            #[cfg(feature = "front-mcp")]
            Mode::Mcp => v.push(Box::new(crate::front::mcp::McpFront {
                cfg: crate::front::mcp::McpCfg { bind: mcp_addr },
            })),
            // shortcut: link code is always compiled; front-link only gates the mode
            #[cfg(feature = "front-link")]
            Mode::Link => v.push(Box::new(crate::front::link::Link)),
            #[allow(unreachable_patterns)]
            other => anyhow::bail!(
                "mode {} not in this build",
                format!("{other:?}").to_lowercase()
            ),
        }
    }
    Ok(v)
}

/// The gateway guard refused to start with sandboxes already running: say how to get out (ctmgr-0026).
fn guard_hint(e: anyhow::Error) -> anyhow::Error {
    if format!("{e:#}").contains("gateway-guard") {
        e.context(
            "sandboxes are still running but the nft INPUT guard cannot be applied, so the node refuses to start. \
             Fix: install `nft` and run with CAP_NET_ADMIN (root, or `setcap cap_net_admin+ep`), or remove the old sandboxes \
             (their containers and `ctn-*` networks) and start again",
        )
    } else {
        e
    }
}

/// Build the frontends, start the core, run until `stop` fires or every frontend has ended.
pub async fn serve(
    cfg: AgentCfg,
    modes: &[Mode],
    mcp_addr: SocketAddr,
    stop: CancellationToken,
) -> Result<()> {
    let mut fronts = fronts(modes, &cfg.state_dir, mcp_addr)?;
    fronts.push(Box::new(crate::front::admin::Admin::new(&cfg.state_dir)));
    check_modes(modes)?;
    let local = modes.iter().any(|m| matches!(m, Mode::Cli | Mode::Mcp));
    let core = crate::core::NodeCore::start(cfg).await?;
    core.stop_below_floor().await;
    if local {
        // register the local counter now so a link Hello already excludes it; shortcut: a corrupt standalone.toml leaves it
        // unregistered (creates fail closed anyway) and the server then sees the total
        match core.standalone() {
            Ok(s) => tracing::info!("{}", s.cfg().summary()),
            Err(e) => tracing::warn!("standalone config: {e}"),
        }
        core.start_if_running().await.map_err(guard_hint)?; // sandboxes already running need the proxy now; link is eager
    }
    crate::front::supervise(core, fronts, stop).await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(modes: &[Mode]) -> Vec<&'static str> {
        let a: SocketAddr = DEFAULT_MCP_ADDR.parse().unwrap();
        fronts(modes, Path::new("/tmp/x"), a)
            .unwrap()
            .iter()
            .map(|f| f.name())
            .collect()
    }

    #[test]
    fn guard_failure_gets_a_remedy_other_errors_pass_through() {
        let e = guard_hint(anyhow::anyhow!(
            "gateway-guard: nft INPUT guard unavailable (no applier)"
        ));
        let m = format!("{e:#}");
        assert!(
            m.contains("install `nft`")
                && m.contains("CAP_NET_ADMIN")
                && m.contains("gateway-guard"),
            "{m}"
        );
        assert_eq!(
            format!("{:#}", guard_hint(anyhow::anyhow!("list: boom"))),
            "list: boom"
        );
    }

    #[test]
    fn one_frontend_per_mode() {
        assert_eq!(names(&[Mode::Cli]), ["cli"]);
        assert_eq!(names(&[Mode::Mcp]), ["mcp"]);
        assert_eq!(names(&[Mode::Link]), ["link"]);
        assert_eq!(
            names(&[Mode::Cli, Mode::Mcp, Mode::Link]),
            ["cli", "mcp", "link"]
        );
    }

    #[test]
    fn link_together_with_cli_or_mcp_is_allowed_with_live_capacity_updates() {
        assert!(check_modes(&[Mode::Cli, Mode::Link]).is_ok());
        assert!(check_modes(&[Mode::Mcp, Mode::Link]).is_ok());
        assert!(check_modes(&[Mode::Cli, Mode::Mcp, Mode::Link]).is_ok());
        assert!(check_modes(&[Mode::Cli, Mode::Mcp]).is_ok() && check_modes(&[Mode::Link]).is_ok());
    }

    #[test]
    fn live_capacity_updates_only_on_schedulable_change() {
        let notify = std::sync::Arc::new(tokio::sync::Notify::new());
        let live = crate::agent::LiveCapacity::new(notify);
        let base = ctcommon::NodeCapacity {
            cpus: 4.0,
            memory_bytes: 8 * 1024 * 1024 * 1024,
            disk_bytes: 40 * 1024 * 1024 * 1024,
            ram_used_pct: Some(25),
        };
        live.record(base.clone());
        assert_eq!(live.version(), 0);
        assert_eq!(live.current(), Some(base.clone()));

        // ram_used_pct jitter alone does not bump version
        let jitter = ctcommon::NodeCapacity {
            ram_used_pct: Some(30),
            ..base.clone()
        };
        assert!(!live.update(jitter));
        assert_eq!(live.version(), 0);

        // small free-disk fluctuation (< 256 MiB) does not bump version
        let small_disk = ctcommon::NodeCapacity {
            disk_bytes: base.disk_bytes - 10 * 1024 * 1024,
            ..base.clone()
        };
        assert!(!live.update(small_disk));
        assert_eq!(live.version(), 0);

        // large disk drop (>= 256 MiB) triggers live update
        let big_disk = ctcommon::NodeCapacity {
            disk_bytes: base.disk_bytes - crate::agent::DISK_CHANGE_THRESHOLD_BYTES,
            ..base.clone()
        };
        assert!(live.update(big_disk.clone()));
        assert_eq!(live.version(), 1);
        assert_eq!(live.current(), Some(big_disk.clone()));

        // reducing memory (e.g., local cli/mcp create) triggers live update
        let reduced = ctcommon::NodeCapacity {
            memory_bytes: 6 * 1024 * 1024 * 1024,
            ..big_disk
        };
        assert!(live.update(reduced.clone()));
        assert_eq!(live.version(), 2);
        assert_eq!(live.current(), Some(reduced));
    }
}
