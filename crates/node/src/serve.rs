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

/// Refuse what must not start: a mode missing from this build, and link together with cli/mcp.
/// Cheap and side-effect free, so callers run it before anything is joined or locked.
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
    // shortcut: the capacity subtraction exists (LocalPodman::capacity) but the server reads capacity only at Hello, so a local
    // create while linked could over-commit it. Remove this block once there is a NodeEvent capacity + nodehub applies it.
    if modes.contains(&Mode::Link) && modes.iter().any(|m| matches!(m, Mode::Cli | Mode::Mcp)) {
        anyhow::bail!("link with cli/mcp needs live capacity updates (not yet)");
    }
    Ok(())
}

/// One frontend per mode (in the order given). A mode missing from this build is an error.
pub(crate) fn fronts(modes: &[Mode], state_dir: &Path, mcp_addr: SocketAddr) -> Result<Vec<Box<dyn Frontend>>> {
    let _ = (state_dir, mcp_addr); // unused when front-mcp is off
    let mut v: Vec<Box<dyn Frontend>> = Vec::new();
    for m in modes {
        match m {
            Mode::Cli => v.push(Box::new(crate::front::cli::Cli::new(state_dir))),
            #[cfg(feature = "front-mcp")]
            Mode::Mcp => v.push(Box::new(crate::front::mcp::McpFront { cfg: crate::front::mcp::McpCfg { bind: mcp_addr } })),
            // shortcut: link code is always compiled; front-link only gates the mode
            #[cfg(feature = "front-link")]
            Mode::Link => v.push(Box::new(crate::front::link::Link)),
            #[allow(unreachable_patterns)]
            other => anyhow::bail!("mode {} not in this build", format!("{other:?}").to_lowercase()),
        }
    }
    Ok(v)
}

/// Build the frontends, start the core, run until `stop` fires or every frontend has ended.
pub async fn serve(cfg: AgentCfg, modes: &[Mode], mcp_addr: SocketAddr, stop: CancellationToken) -> Result<()> {
    let fronts = fronts(modes, &cfg.state_dir, mcp_addr)?;
    check_modes(modes)?;
    let local = modes.iter().any(|m| matches!(m, Mode::Cli | Mode::Mcp));
    let core = crate::core::NodeCore::start(cfg).await?;
    if local {
        // register the local counter now so a link Hello already excludes it; shortcut: a corrupt standalone.toml leaves it
        // unregistered (creates fail closed anyway) and the server then sees the total
        match core.standalone() {
            Ok(s) => tracing::info!("{}", s.cfg().summary()),
            Err(e) => tracing::warn!("standalone config: {e}"),
        }
        core.start_if_running().await?; // sandboxes already running need the proxy now; link is eager
    }
    crate::front::supervise(core, fronts, stop).await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(modes: &[Mode]) -> Vec<&'static str> {
        let a: SocketAddr = DEFAULT_MCP_ADDR.parse().unwrap();
        fronts(modes, Path::new("/tmp/x"), a).unwrap().iter().map(|f| f.name()).collect()
    }

    #[test]
    fn one_frontend_per_mode() {
        assert_eq!(names(&[Mode::Cli]), ["cli"]);
        assert_eq!(names(&[Mode::Mcp]), ["mcp"]);
        assert_eq!(names(&[Mode::Link]), ["link"]);
        assert_eq!(names(&[Mode::Cli, Mode::Mcp, Mode::Link]), ["cli", "mcp", "link"]);
    }

    #[test]
    fn link_together_with_cli_or_mcp_is_refused_until_live_capacity_updates() {
        assert!(check_modes(&[Mode::Cli, Mode::Link]).is_err());
        assert!(check_modes(&[Mode::Mcp, Mode::Link]).is_err());
        assert!(check_modes(&[Mode::Cli, Mode::Mcp, Mode::Link]).is_err());
        assert!(check_modes(&[Mode::Cli, Mode::Mcp]).is_ok() && check_modes(&[Mode::Link]).is_ok());
    }
}
