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
/// Cheap and side-effect free, so callers run it before anything is locked.
pub fn check_modes(modes: &[Mode]) -> Result<()> {
    for m in modes {
        let (name, built) = match m {
            Mode::Cli => ("cli", true),
            Mode::Mcp => ("mcp", cfg!(feature = "front-mcp")),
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
    let core = crate::core::NodeCore::start(cfg).await?;
    match core.standalone() {
        Ok(s) => tracing::info!("{}", s.cfg().summary()),
        Err(e) => tracing::warn!("standalone config: {e}"),
    }
    let run = async {
        core.start_if_running().await.map_err(guard_hint)?; // sandboxes already running need the proxy now
        crate::front::supervise(core.clone(), fronts, stop).await
    };
    let ran = run.await;
    core.close_ports().await;
    ran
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
        assert_eq!(names(&[Mode::Cli, Mode::Mcp]), ["cli", "mcp"]);
    }
}
