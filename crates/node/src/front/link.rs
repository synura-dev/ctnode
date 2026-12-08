//! `link` frontend: WS session loop to the server (owner = server). Behaviour identical to the old `agent::run` tail.
use super::{Frontend, Owner};
use crate::agent::{run_loop_with, Backoff};
use crate::core::NodeCore;
use std::sync::Arc;
use tokio_util::sync::CancellationToken;

pub struct Link;

#[async_trait::async_trait]
impl Frontend for Link {
    fn name(&self) -> &'static str {
        "link"
    }
    fn owner(&self) -> Owner {
        Owner::Server
    }
    async fn run(
        self: Box<Self>,
        core: Arc<NodeCore>,
        stop: CancellationToken,
    ) -> anyhow::Result<()> {
        let c = &core;
        // eager, as the old `agent::run`: egress + proxy + pkgcache, gVisor probe (Hello needs the flag), monitor, sweeper
        c.eager().await?;
        let hooks = c.hooks().await?;
        let fut = run_loop_with(
            c.cfg.creds.clone(),
            c.active_runtime(),
            hooks,
            c.outbox.clone(),
            Backoff::default(),
            Some(c.pty.clone()),
            c.cfg.dial.clone(),
        );
        tokio::select! { _ = fut => {}, _ = stop.cancelled() => {} }
        Ok(())
    }
}
