//! Hot TCP forwarder independent of `pasta -t`, bridging a local TCP listener
//! to any [`PortConnector`] producing a [`crate::driver::PortStream`].

use crate::driver::PortStream;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpListener;
use tokio::sync::{watch, Semaphore};
use tokio::task::AbortHandle;

const MAX_CONNS: usize = 256;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const IDLE_TIMEOUT: Duration = Duration::from_secs(300);

struct ActivityTrack<S> {
    inner: S,
    last_active_ms: Arc<AtomicU64>,
    start: Instant,
}

impl<S> ActivityTrack<S> {
    fn bump(&self) {
        self.last_active_ms
            .store(self.start.elapsed().as_millis() as u64, Ordering::Relaxed);
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for ActivityTrack<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let this = self.get_mut();
        let poll = Pin::new(&mut this.inner).poll_read(cx, buf);
        if matches!(poll, Poll::Ready(Ok(()))) && buf.filled().len() > before {
            this.bump();
        }
        poll
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for ActivityTrack<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        let poll = Pin::new(&mut this.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = poll {
            if n > 0 {
                this.bump();
            }
        }
        poll
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

async fn wait_idle(last_active_ms: Arc<AtomicU64>, start: Instant, idle: Duration) {
    let idle_ms = idle.as_millis().max(1) as u64;
    loop {
        let last = last_active_ms.load(Ordering::Relaxed);
        let elapsed = start.elapsed().as_millis() as u64;
        let quiet = elapsed.saturating_sub(last);
        if quiet >= idle_ms {
            return;
        }
        tokio::time::sleep(Duration::from_millis(idle_ms - quiet)).await;
    }
}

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
        Self::start_with_idle(bind, connector, IDLE_TIMEOUT).await
    }

    async fn start_with_idle(
        bind: SocketAddr,
        connector: Arc<dyn PortConnector>,
        idle_timeout: Duration,
    ) -> std::io::Result<Self> {
        let listener = TcpListener::bind(bind).await?;
        let local_addr = listener.local_addr()?;
        let (cancel_tx, cancel_rx) = watch::channel(false);
        let sem = Arc::new(Semaphore::new(MAX_CONNS));

        let handle = tokio::spawn(async move {
            loop {
                match listener.accept().await {
                    Ok((inbound, _peer)) => {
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
                            let outbound = tokio::select! {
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
                            let start = Instant::now();
                            let last_active_ms = Arc::new(AtomicU64::new(0));
                            let mut tracked_in = ActivityTrack {
                                inner: inbound,
                                last_active_ms: Arc::clone(&last_active_ms),
                                start,
                            };
                            let mut tracked_out = ActivityTrack {
                                inner: outbound,
                                last_active_ms: Arc::clone(&last_active_ms),
                                start,
                            };
                            tokio::select! {
                                _ = cancel_rx.wait_for(|&v| v) => {}
                                _ = wait_idle(last_active_ms, start, idle_timeout) => {
                                    tracing::debug!(
                                        idle_secs = idle_timeout.as_secs(),
                                        "publish_fwd: closing idle connection"
                                    );
                                }
                                _ = tokio::io::copy_bidirectional(&mut tracked_in, &mut tracked_out) => {}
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

    #[tokio::test]
    async fn tcp_forwarder_closes_idle_conn_and_resets_on_traffic() {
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
        let fwd = TcpForwarder::start_with_idle(
            "127.0.0.1:0".parse().unwrap(),
            connector,
            Duration::from_millis(120),
        )
        .await
        .unwrap();

        let mut client = TcpStream::connect(fwd.local_addr()).await.unwrap();
        let mut buf = [0u8; 4];
        for _ in 0..3 {
            tokio::time::sleep(Duration::from_millis(60)).await;
            client.write_all(b"ping").await.unwrap();
            client.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"ping");
        }

        // Now stay idle past 120ms: forwarder must drop the connection and release the slot.
        let mut eof = [0u8; 1];
        let n = tokio::time::timeout(Duration::from_secs(2), client.read(&mut eof))
            .await
            .expect("idle connection should close")
            .unwrap();
        assert_eq!(n, 0);

        fwd.close();
        echo_task.abort();
    }
}
