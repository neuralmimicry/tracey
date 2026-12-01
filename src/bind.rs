//! Socket binds that wait for a port held by the process being replaced.
//!
//! During a zero-downtime handoff the new core starts while the old one
//! still holds the status port (TCP 48000) and the discovery port (UDP
//! 47990). A single bind attempt failed with `AddrInUse`, and the new core
//! then ran without its status API or discovery (TRACEY-NMSTT-G08). These
//! helpers retry `AddrInUse` until the old process exits, the attempts run
//! out, or shutdown is requested. Any other error is returned at once.

use crate::shutdown::ShutdownListener;
use std::io;
use std::net::SocketAddr;
use std::time::Duration;
use tokio::net::{TcpListener, UdpSocket};

/// How long a bind keeps retrying while the address is in use.
#[derive(Clone, Copy, Debug)]
pub struct BindRetry {
    pub attempts: u32,
    pub delay: Duration,
}

impl BindRetry {
    /// Covers a handoff: the old core exits after the new one reports ready
    /// (`update.handoff_timeout_ms`, default 10 s) plus its shutdown grace.
    pub const HANDOFF: Self = Self {
        attempts: 60,
        delay: Duration::from_millis(500),
    };
}

/// Binds a TCP listener, retrying while the address is in use.
pub async fn bind_tcp(
    addr: SocketAddr,
    retry: BindRetry,
    shutdown: &mut ShutdownListener,
) -> io::Result<TcpListener> {
    retry_in_use(retry, shutdown, &addr.to_string(), || {
        TcpListener::bind(addr)
    })
    .await
}

/// Binds a UDP socket, retrying while the address is in use.
pub async fn bind_udp(
    addr: &str,
    retry: BindRetry,
    shutdown: &mut ShutdownListener,
) -> io::Result<UdpSocket> {
    retry_in_use(retry, shutdown, addr, || UdpSocket::bind(addr.to_string())).await
}

async fn retry_in_use<T, F, Fut>(
    retry: BindRetry,
    shutdown: &mut ShutdownListener,
    label: &str,
    mut bind: F,
) -> io::Result<T>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = io::Result<T>>,
{
    let attempts = retry.attempts.max(1);
    let mut attempt = 1;
    loop {
        match bind().await {
            Ok(socket) => {
                if attempt > 1 {
                    tracing::info!(addr = %label, attempt, "bind succeeded after the address was released");
                }
                return Ok(socket);
            }
            Err(err) if err.kind() == io::ErrorKind::AddrInUse && attempt < attempts => {
                if attempt == 1 {
                    tracing::info!(addr = %label, "address in use; waiting for the previous process to release it");
                }
                tokio::select! {
                    _ = tokio::time::sleep(retry.delay) => {}
                    _ = shutdown.wait() => {
                        return Err(io::Error::new(io::ErrorKind::Interrupted, "shutdown requested while waiting to bind"));
                    }
                }
                attempt += 1;
            }
            Err(err) => return Err(err),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::shutdown::Shutdown;

    const FAST: BindRetry = BindRetry {
        attempts: 40,
        delay: Duration::from_millis(25),
    };

    #[tokio::test]
    async fn tcp_bind_waits_for_the_previous_holder() {
        let holder = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = holder.local_addr().unwrap();
        let (_shutdown, mut listener) = Shutdown::new();
        let release = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(150)).await;
            drop(holder);
        });
        let bound = bind_tcp(addr, FAST, &mut listener)
            .await
            .expect("bind succeeds once the old holder releases the port");
        assert_eq!(bound.local_addr().unwrap(), addr);
        release.await.unwrap();
    }

    #[tokio::test]
    async fn udp_bind_waits_for_the_previous_holder() {
        let holder = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = holder.local_addr().unwrap().to_string();
        let (_shutdown, mut listener) = Shutdown::new();
        let release = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(150)).await;
            drop(holder);
        });
        bind_udp(&addr, FAST, &mut listener)
            .await
            .expect("bind succeeds once the old holder releases the port");
        release.await.unwrap();
    }

    #[tokio::test]
    async fn bind_gives_up_after_the_attempts_and_on_shutdown() {
        let holder = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = holder.local_addr().unwrap();
        let (shutdown, mut listener) = Shutdown::new();
        let few = BindRetry {
            attempts: 3,
            delay: Duration::from_millis(10),
        };
        let err = bind_tcp(addr, few, &mut listener).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AddrInUse);

        shutdown.trigger();
        let err = bind_tcp(addr, FAST, &mut listener).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::Interrupted);
        drop(holder);
    }
}
