//! Hot TCP forwarder independent of `pasta -t`, bridging a local TCP listener
//! to any [`PortConnector`] producing a [`crate::driver::PortStream`].

use crate::driver::PortStream;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::{watch, Semaphore};
use tokio::task::AbortHandle;

const MAX_CONNS: usize = 256;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

#[async_trait::async_trait]
pub trait PortConnector: Send + Sync {
    async fn connect(&self) -> std::io::Result<PortStream>;
}

/// Active TCP forwarder bound to `local_addr`.
/// Aborts its accept loop and cancels active connections on [`Self::close`] or [`Drop`].
pub struct TcpForwarder {
    local_addr: SocketAddr,
    abort: AbortHandle,
    cancel_tx: watch::Sender<bool>,
}

impl TcpForwarder {
    pub async fn start(
        bind: SocketAddr,
        connector: Arc<dyn PortConnector>,
    ) -> std::io::Result<Self> {
        let listener = TcpListener::bind(bind).await?;
        let local_addr = listener.local_addr()?;
        let (cancel_tx, cancel_rx) = watch::channel(false);
        let sem = Arc::new(Semaphore::new(MAX_CONNS));

        let handle = tokio::spawn(async move {
            loop {
                match listener.accept().await {
                    Ok((mut inbound, _peer)) => {
                        let Ok(permit) = Arc::clone(&sem).try_acquire_owned() else {
                            tracing::debug!(
                                max = MAX_CONNS,
                                "publish_fwd: max concurrent connections reached, dropping"
                            );
                            continue;
                        };
                        let connector = Arc::clone(&connector);
                        let mut cancel_rx = cancel_rx.clone();
                        tokio::spawn(async move {
                            let _permit = permit;
                            let mut outbound = tokio::select! {
                                _ = cancel_rx.wait_for(|&v| v) => return,
                                res = tokio::time::timeout(CONNECT_TIMEOUT, connector.connect()) => match res {
                                    Ok(Ok(stream)) => stream,
                                    Ok(Err(e)) => {
                                        tracing::debug!(error = %e, "publish_fwd: upstream connect failed");
                                        return;
                                    }
                                    Err(_) => {
                                        tracing::debug!("publish_fwd: upstream connect timed out");
                                        return;
                                    }
                                }
                            };
                            tokio::select! {
                                _ = cancel_rx.wait_for(|&v| v) => {}
                                _ = tokio::io::copy_bidirectional(&mut inbound, &mut outbound) => {}
                            }
                        });
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, "publish_fwd: accept error");
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                }
            }
        });
        Ok(Self {
            local_addr,
            abort: handle.abort_handle(),
            cancel_tx,
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn close(self) {
        let _ = self.cancel_tx.send(true);
        self.abort.abort();
    }
}

impl Drop for TcpForwarder {
    fn drop(&mut self) {
        let _ = self.cancel_tx.send(true);
        self.abort.abort();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    struct TcpConnector {
        target: SocketAddr,
    }

    #[async_trait::async_trait]
    impl PortConnector for TcpConnector {
        async fn connect(&self) -> std::io::Result<PortStream> {
            let stream = TcpStream::connect(self.target).await?;
            Ok(Box::new(stream))
        }
    }

    #[tokio::test]
    async fn tcp_forwarder_echoes_and_stops_accepting_on_close() {
        let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo_listener.local_addr().unwrap();
        let echo_task = tokio::spawn(async move {
            while let Ok((mut sock, _)) = echo_listener.accept().await {
                tokio::spawn(async move {
                    let (mut r, mut w) = sock.split();
                    let _ = tokio::io::copy(&mut r, &mut w).await;
                });
            }
        });

        let connector = Arc::new(TcpConnector { target: echo_addr });
        let fwd = TcpForwarder::start("127.0.0.1:0".parse().unwrap(), connector)
            .await
            .unwrap();
        let fwd_addr = fwd.local_addr();

        let mut client = TcpStream::connect(fwd_addr).await.unwrap();
        let payload = b"hello hot forwarder";
        client.write_all(payload).await.unwrap();
        let mut buf = vec![0u8; payload.len()];
        client.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, payload);

        // Keep-alive client stays open; close() should terminate both listener and active conn.
        fwd.close();

        let mut eof_buf = [0u8; 1];
        let n = tokio::time::timeout(Duration::from_secs(2), client.read(&mut eof_buf))
            .await
            .expect("active connection should close promptly")
            .unwrap();
        assert_eq!(n, 0, "expected EOF on active connection after close()");

        // Wait briefly for the aborted accept task to drop its TcpListener.
        let mut closed = false;
        for _ in 0..20 {
            if TcpStream::connect(fwd_addr).await.is_err() {
                closed = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(closed, "listener should refuse new connections after close()");

        echo_task.abort();
    }
}
