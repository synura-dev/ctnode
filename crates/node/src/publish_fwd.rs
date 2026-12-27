//! Hot TCP forwarder independent of `pasta -t`, bridging a local TCP listener
//! to any [`PortConnector`] producing a [`crate::driver::PortStream`].

use crate::driver::PortStream;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::task::AbortHandle;

#[async_trait::async_trait]
pub trait PortConnector: Send + Sync {
    async fn connect(&self) -> std::io::Result<PortStream>;
}

/// Active TCP forwarder bound to `local_addr`. Aborts its accept loop on [`Self::close`] or [`Drop`].
pub struct TcpForwarder {
    local_addr: SocketAddr,
    abort: AbortHandle,
}

impl TcpForwarder {
    pub async fn start(
        bind: SocketAddr,
        connector: Arc<dyn PortConnector>,
    ) -> std::io::Result<Self> {
        let listener = TcpListener::bind(bind).await?;
        let local_addr = listener.local_addr()?;
        let handle = tokio::spawn(async move {
            loop {
                match listener.accept().await {
                    Ok((mut inbound, _peer)) => {
                        let connector = Arc::clone(&connector);
                        tokio::spawn(async move {
                            match connector.connect().await {
                                Ok(mut outbound) => {
                                    let _ =
                                        tokio::io::copy_bidirectional(&mut inbound, &mut outbound)
                                            .await;
                                }
                                Err(e) => {
                                    tracing::debug!(error = %e, "publish_fwd: upstream connect failed");
                                }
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
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn close(self) {
        self.abort.abort();
    }
}

impl Drop for TcpForwarder {
    fn drop(&mut self) {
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
        drop(client);

        fwd.close();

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
