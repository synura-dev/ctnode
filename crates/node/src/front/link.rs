//! `link` frontend: WS session loop to the server (owner = server). Behaviour identical to the old `agent::run` tail,
//! plus a background capacity watcher that triggers a clean idle reconnect when local `cli`/`mcp` usage shifts capacity.
use super::{Frontend, Owner};
use crate::agent::{run_loop_with, watch_capacity, Backoff, LiveCapacity};
use crate::core::NodeCore;
use std::sync::Arc;
use std::time::Duration;
use tokio_util::sync::CancellationToken;

/// Interval between live capacity polls while `--mode link` is connected.
pub const CAPACITY_REFRESH_INTERVAL: Duration = Duration::from_secs(30);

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
        let rt = c.active_runtime();
        let live_cap = LiveCapacity::new(c.gv_changed.clone());
        let cap_stop = stop.child_token();
        let cap_stop_task = cap_stop.clone();
        let cap_task = tokio::spawn(watch_capacity(
            rt.clone(),
            live_cap,
            CAPACITY_REFRESH_INTERVAL,
            cap_stop_task,
        ));
        let fut = run_loop_with(
            c.cfg.creds.clone(),
            rt,
            hooks,
            c.outbox.clone(),
            Backoff::default(),
            Some(c.pty.clone()),
            c.cfg.dial.clone(),
        );
        tokio::select! { _ = fut => {}, _ = stop.cancelled() => {} }
        cap_stop.cancel();
        let _ = cap_task.await;
        Ok(())
    }
}
