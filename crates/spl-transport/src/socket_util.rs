// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 sol pbc

//! Safe TCP dialing, optional host resolution, interface binding, and socket hygiene.

use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::num::NonZeroU32;
use std::sync::Arc;
use std::time::Duration;

use tokio::net::{TcpSocket, TcpStream};

use crate::TransportError;

/// Pluggable host resolver for platforms whose DNS or NAT64 synthesis runs
/// through a native resolver (for example Apple `getaddrinfo(AI_DEFAULT)`).
///
/// The original hostname is always retained separately for TLS SNI and `WebPKI`
/// certificate verification; this trait supplies only candidate [`SocketAddr`]s
/// for TCP dialing.
pub trait HostResolver: Send + Sync + 'static {
    /// Resolve `(host, port)` into ordered candidate socket addresses.
    ///
    /// # Errors
    ///
    /// Returns an I/O error when resolution fails. Returning an error or an
    /// empty vector fails closed without falling back to the system resolver.
    fn resolve(&self, host: &str, port: u16) -> io::Result<Vec<SocketAddr>>;
}

/// Optional per-dial TCP socket behavior.
#[derive(Clone, Default)]
pub struct DialOptions {
    /// Optional OS interface index to pin outbound sockets to (`IP_BOUND_IF` /
    /// `IPV6_BOUND_IF` on Apple targets, `SO_BINDTOIFINDEX` on Linux/Android).
    pub bind_ifindex: Option<NonZeroU32>,
    /// Optional host resolver override.
    pub resolver: Option<Arc<dyn HostResolver>>,
}

impl fmt::Debug for DialOptions {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DialOptions")
            .field("bind_ifindex", &self.bind_ifindex)
            .field("has_resolver", &self.resolver.is_some())
            .finish()
    }
}

/// Apply cross-platform socket hygiene to an established TCP stream.
///
/// Sets `TCP_NODELAY` on every target, and `SO_NOSIGPIPE` on Apple targets
/// where embedded static libraries have no Rust `fn main()` `SIG_IGN` setup.
pub(crate) fn configure_tcp_stream(stream: &TcpStream) {
    let _ = stream.set_nodelay(true);
    // Justified platform `#[cfg]`: Apple staticlib hosts (iOS/macOS Swift apps)
    // do not run Rust's `fn main()` SIGPIPE suppression, so peer close during
    // a socket write delivers fatal `SIGPIPE` unless `SO_NOSIGPIPE` is set.
    #[cfg(target_vendor = "apple")]
    {
        let _ = socket2::SockRef::from(stream).set_nosigpipe(true);
    }
}

/// Apply pre-connect socket options (Darwin `SO_NOSIGPIPE`, optional interface
/// index binding) to a safe [`TcpSocket`] before calling `connect`.
fn configure_tcp_socket(
    socket: &TcpSocket,
    addr: SocketAddr,
    options: &DialOptions,
) -> io::Result<()> {
    // Justified platform `#[cfg]`: Apple staticlib hosts require `SO_NOSIGPIPE`
    // before any I/O on the descriptor.
    #[cfg(target_vendor = "apple")]
    {
        let _ = socket2::SockRef::from(socket).set_nosigpipe(true);
    }

    let Some(ifindex) = options.bind_ifindex else {
        return Ok(());
    };

    // Justified platform `#[cfg]`: `socket2` exposes `IP_BOUND_IF` /
    // `IPV6_BOUND_IF` on Apple and `SO_BINDTOIFINDEX` on Linux/Android, while
    // Windows and other targets lack an equivalent by-index option and must
    // fail closed with `ErrorKind::Unsupported`.
    #[cfg(any(target_vendor = "apple", target_os = "linux", target_os = "android"))]
    {
        let sock_ref = socket2::SockRef::from(socket);
        match addr {
            SocketAddr::V4(_) => sock_ref.bind_device_by_index_v4(Some(ifindex)),
            SocketAddr::V6(_) => sock_ref.bind_device_by_index_v6(Some(ifindex)),
        }
    }

    #[cfg(not(any(target_vendor = "apple", target_os = "linux", target_os = "android")))]
    {
        let _ = (socket, addr, ifindex);
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "interface index binding is unsupported on this target",
        ))
    }
}

/// Dial TCP to `(host, port)` under one shared `timeout` deadline across host
/// resolution and every resolved address.
pub(crate) async fn connect_tcp(
    host: &str,
    port: u16,
    timeout: Duration,
    options: &DialOptions,
) -> Result<TcpStream, TransportError> {
    #[cfg(not(any(target_vendor = "apple", target_os = "linux", target_os = "android")))]
    if options.bind_ifindex.is_some() {
        return Err(TransportError::Io(io::Error::new(
            io::ErrorKind::Unsupported,
            "interface index binding is unsupported on this target",
        )));
    }

    let deadline = tokio::time::Instant::now() + timeout;
    let addrs = resolve_addrs(host, port, deadline, options.resolver.as_ref()).await?;
    if addrs.is_empty() {
        return Err(TransportError::Io(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            format!("no addresses resolved for {host}:{port}"),
        )));
    }

    connect_candidates_with_deadline(host, port, deadline, addrs, |addr, deadline| async move {
        let socket = match addr {
            SocketAddr::V4(_) => TcpSocket::new_v4()?,
            SocketAddr::V6(_) => TcpSocket::new_v6()?,
        };
        configure_tcp_socket(&socket, addr, options)?;
        match tokio::time::timeout_at(deadline, socket.connect(addr)).await {
            Ok(Ok(stream)) => {
                configure_tcp_stream(&stream);
                Ok(stream)
            }
            Ok(Err(err)) => Err(err),
            Err(_) => Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("connect to {host}:{port} timed out"),
            )),
        }
    })
    .await
}

async fn connect_candidates_with_deadline<T, F, Fut>(
    host: &str,
    port: u16,
    deadline: tokio::time::Instant,
    addrs: Vec<SocketAddr>,
    mut dial: F,
) -> Result<T, TransportError>
where
    F: FnMut(SocketAddr, tokio::time::Instant) -> Fut,
    Fut: std::future::Future<Output = io::Result<T>>,
{
    let mut last_err: Option<io::Error> = None;
    for addr in addrs {
        if tokio::time::Instant::now() >= deadline {
            return Err(TransportError::Io(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("connect to {host}:{port} timed out"),
            )));
        }
        match dial(addr, deadline).await {
            Ok(stream) => return Ok(stream),
            Err(err) => {
                if err.kind() == io::ErrorKind::Unsupported {
                    return Err(TransportError::Io(err));
                }
                if err.kind() == io::ErrorKind::TimedOut && tokio::time::Instant::now() >= deadline
                {
                    return Err(TransportError::Io(err));
                }
                last_err = Some(err);
            }
        }
    }

    Err(TransportError::Io(last_err.unwrap_or_else(|| {
        io::Error::new(
            io::ErrorKind::TimedOut,
            format!("connect to {host}:{port} timed out"),
        )
    })))
}

async fn resolve_addrs(
    host: &str,
    port: u16,
    deadline: tokio::time::Instant,
    resolver: Option<&Arc<dyn HostResolver>>,
) -> Result<Vec<SocketAddr>, TransportError> {
    if let Some(resolver) = resolver {
        let resolver = Arc::clone(resolver);
        let host_owned = host.to_string();
        let join = tokio::task::spawn_blocking(move || resolver.resolve(&host_owned, port));
        let addrs = tokio::time::timeout_at(deadline, join)
            .await
            .map_err(|_| {
                TransportError::Io(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("host resolution for {host}:{port} timed out"),
                ))
            })?
            .map_err(|error| {
                TransportError::Io(io::Error::other(format!("host resolver failed: {error}")))
            })??;
        return Ok(addrs);
    }

    let addrs = tokio::time::timeout_at(deadline, tokio::net::lookup_host((host, port)))
        .await
        .map_err(|_| {
            TransportError::Io(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("host resolution for {host}:{port} timed out"),
            ))
        })??;
    Ok(addrs.collect())
}

#[cfg(test)]
#[expect(
    clippy::unwrap_used,
    reason = "unit tests assert setup and timing invariants directly"
)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::atomic::{AtomicUsize, Ordering};

    use tokio::net::TcpListener;

    use super::*;

    struct StaticResolver {
        addrs: io::Result<Vec<SocketAddr>>,
        calls: Arc<AtomicUsize>,
    }

    impl HostResolver for StaticResolver {
        fn resolve(&self, _host: &str, _port: u16) -> io::Result<Vec<SocketAddr>> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            match &self.addrs {
                Ok(v) => Ok(v.clone()),
                Err(e) => Err(io::Error::new(e.kind(), e.to_string())),
            }
        }
    }

    #[tokio::test]
    async fn custom_resolver_dials_supplied_address_and_fails_closed_on_error_or_empty() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accept = tokio::spawn(async move { listener.accept().await.unwrap() });

        let calls = Arc::new(AtomicUsize::new(0));
        let opts = DialOptions {
            bind_ifindex: None,
            resolver: Some(Arc::new(StaticResolver {
                addrs: Ok(vec![addr]),
                calls: Arc::clone(&calls),
            })),
        };
        let stream = connect_tcp(
            "synthetic.invalid",
            addr.port(),
            Duration::from_secs(2),
            &opts,
        )
        .await
        .unwrap();
        assert_eq!(stream.peer_addr().unwrap(), addr);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        let _ = accept.await.unwrap();

        // Empty address vector fails closed (no fallback to system resolver even for "127.0.0.1").
        let empty_opts = DialOptions {
            bind_ifindex: None,
            resolver: Some(Arc::new(StaticResolver {
                addrs: Ok(Vec::new()),
                calls: Arc::new(AtomicUsize::new(0)),
            })),
        };
        let err = connect_tcp(
            "127.0.0.1",
            addr.port(),
            Duration::from_secs(1),
            &empty_opts,
        )
        .await
        .unwrap_err();
        assert!(
            matches!(err, TransportError::Io(e) if e.kind() == io::ErrorKind::AddrNotAvailable)
        );

        // Resolver error fails closed (no fallback to system resolver).
        let err_opts = DialOptions {
            bind_ifindex: None,
            resolver: Some(Arc::new(StaticResolver {
                addrs: Err(io::Error::new(
                    io::ErrorKind::HostUnreachable,
                    "dns blocked",
                )),
                calls: Arc::new(AtomicUsize::new(0)),
            })),
        };
        let err = connect_tcp("127.0.0.1", addr.port(), Duration::from_secs(1), &err_opts)
            .await
            .unwrap_err();
        assert!(matches!(err, TransportError::Io(e) if e.kind() == io::ErrorKind::HostUnreachable));
    }

    #[tokio::test(start_paused = true)]
    async fn four_unreachable_addresses_share_one_single_deadline() {
        let timeout = Duration::from_secs(2);
        let start = tokio::time::Instant::now();
        let deadline = start + timeout;
        let addrs: Vec<SocketAddr> = (1..=4)
            .map(|octet| SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, octet)), 7657))
            .collect();
        let attempts = Arc::new(AtomicUsize::new(0));
        let attempts_ref = Arc::clone(&attempts);

        let err = connect_candidates_with_deadline(
            "four.invalid",
            7657,
            deadline,
            addrs,
            move |_addr, deadline| {
                attempts_ref.fetch_add(1, Ordering::SeqCst);
                async move {
                    // Simulate a stalled SYN that hangs longer than the shared deadline.
                    match tokio::time::timeout_at(
                        deadline,
                        tokio::time::sleep(Duration::from_secs(10)),
                    )
                    .await
                    {
                        Ok(()) => Ok(()),
                        Err(_) => Err(io::Error::new(io::ErrorKind::TimedOut, "stalled")),
                    }
                }
            },
        )
        .await
        .unwrap_err();

        assert!(matches!(err, TransportError::Io(e) if e.kind() == io::ErrorKind::TimedOut));
        assert_eq!(attempts.load(Ordering::SeqCst), 1);
        let elapsed = start.elapsed();
        assert!(
            elapsed >= timeout && elapsed < timeout + Duration::from_millis(50),
            "4 addresses must share one deadline ({timeout:?}), not multiply by 4; elapsed={elapsed:?}"
        );
    }
}
