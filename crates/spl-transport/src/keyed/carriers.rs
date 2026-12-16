// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 sol pbc

//! Persistent mux connections for one SPL/2 traffic generation.
//! See proto/spl2.md, Device and home proof.

use super::{Failure, Generation, RelayDevice, admit_traffic};
use crate::client::{CarrierIo, DialedCarrier};
use std::{
    collections::HashMap,
    io,
    net::SocketAddrV4,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll, Waker},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::TcpStream,
    sync::watch,
    time::{Instant, timeout_at},
};

/// A single route from the locally verified device record.
pub enum CarrierRoute<'a> {
    /// One direct candidate. The caller owns the order of attempts.
    Direct(SocketAddrV4),
    /// The saved origin, journal id and access bundle.
    Relay(RelayDevice<'a>),
}

/// One generation's connections, shared by all its openers. Create a
/// new set only when installing a new generation. Retire the old set
/// before publishing a replacement. Dropping the owner closes all legs.
pub struct Carriers {
    id: [u8; 16],
    retired: watch::Sender<bool>,
    options: Option<crate::DialOptions>,
    // Keep the underlying route interruptible even while a caller
    // holds an unpolled admission future. The outer gate also covers
    // any plaintext buffered by TLS after admission.
    routes: Shared,
    live: Shared,
}

type Shared = Arc<Mutex<Option<Registry>>>;

#[derive(Default)]
struct Registry {
    next: u64,
    legs: HashMap<u64, Leg>,
}

type Dial = Pin<Box<dyn Future<Output = Result<Box<dyn CarrierIo>, Failure>> + Send>>;

enum Transport {
    Connecting(Dial),
    Connected(Box<dyn CarrierIo>),
}

struct Leg {
    io: Transport,
    reader: Option<Waker>,
    writer: Option<Waker>,
}

impl Carriers {
    /// Bind the primary and optional bridges to one approved handle.
    pub fn new(id: [u8; 16]) -> Self {
        Self {
            id,
            retired: watch::channel(false).0,
            options: None,
            routes: Arc::new(Mutex::new(Some(Registry::default()))),
            live: Arc::new(Mutex::new(Some(Registry::default()))),
        }
    }

    pub(crate) fn native(id: [u8; 16], options: crate::DialOptions) -> Self {
        let mut owner = Self::new(id);
        owner.options = Some(options);
        owner
    }

    /// Permanently block new attempts and drop every attached transport.
    pub fn retire(&self) {
        let take = |set: &Shared| {
            set.lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take()
        };
        let live = take(&self.live);
        let routes = take(&self.routes);
        self.retired.send_replace(true);
        for registry in [live, routes].into_iter().flatten() {
            for Leg { io, reader, writer } in registry.legs.into_values() {
                drop(io);
                for wake in reader.into_iter().chain(writer) {
                    wake.wake();
                }
            }
        }
    }

    /// Open a fresh opaque mux connection. Even on reconnect, the caller
    /// must recheck the exact approved record in `confirm` and durably
    /// confirm first traffic before returning true.
    ///
    /// # Errors
    /// Only a matching authenticated revocation retires this generation.
    /// Persist it against the same record. Other failures end this leg.
    pub async fn request_after_admission<F: Future<Output = bool>>(
        &self,
        route: CarrierRoute<'_>,
        generation: Generation<'_>,
        deadline: Instant,
        confirm: impl FnOnce([u8; 16]) -> F,
    ) -> Result<DialedCarrier, Failure> {
        let relay = matches!(route, CarrierRoute::Relay(_));
        let options = self.options.clone();
        let connect: Dial = match route {
            CarrierRoute::Direct(addr) => Box::pin(async move {
                if addr.port() == 0 || !(1..224).contains(&addr.ip().octets()[0]) {
                    return Err(Failure::Unavailable);
                }
                if let Some(options) = options {
                    let stream = crate::socket_util::connect_tcp(
                        &addr.ip().to_string(),
                        addr.port(),
                        deadline.saturating_duration_since(Instant::now()),
                        &options,
                    )
                    .await
                    .map_err(|_| Failure::Unavailable)?;
                    return Ok(Box::new(stream) as Box<dyn CarrierIo>);
                }
                let stream = TcpStream::connect(addr)
                    .await
                    .map_err(|_| Failure::Unavailable)?;
                crate::socket_util::configure_tcp_stream(&stream);
                Ok(Box::new(stream) as Box<dyn CarrierIo>)
            }),
            CarrierRoute::Relay(device) => {
                let dial = device.connect_with_options(options.unwrap_or_default());
                Box::pin(async move { Ok(dial.await? as Box<dyn CarrierIo>) })
            }
        };
        self.open(connect, relay, generation, deadline, confirm)
            .await
    }

    pub(super) async fn open<F: Future<Output = bool>>(
        &self,
        connect: impl Future<Output = Result<Box<dyn CarrierIo>, Failure>> + Send + 'static,
        relay: bool,
        generation: Generation<'_>,
        deadline: Instant,
        confirm: impl FnOnce([u8; 16]) -> F,
    ) -> Result<DialedCarrier, Failure> {
        let mut retired = self.retired.subscribe();
        if generation.id != self.id
            || self
                .live
                .lock()
                .map_err(|_| Failure::Unavailable)?
                .is_none()
            || Instant::now() >= deadline
        {
            return Err(Failure::Unavailable);
        }
        let exchange = async {
            let route = Connection::track(
                &self.routes,
                Transport::Connecting(Box::pin(connect)),
                deadline,
            )?;
            route.connect().await?;
            if Instant::now() >= deadline {
                return Err(Failure::Unavailable);
            }
            admit_traffic(route, generation, deadline, confirm).await
        };
        let verdict = tokio::select! {
            biased;
            _ = retired.changed() => return Err(Failure::Unavailable),
            result = timeout_at(deadline,exchange) => result.map_err(|_|Failure::Unavailable)?,
        };
        // A verified revocation in the last poll must reach the owner
        // even if that poll finished past the admission deadline.
        match verdict {
            Err(Failure::Revoked(id)) if id == self.id => {
                self.retire();
                Err(Failure::Revoked(id))
            }
            Ok(tls) => {
                let stream =
                    Connection::track(&self.live, Transport::Connected(Box::new(tls)), deadline)?;
                Ok(DialedCarrier::keyed(Box::new(stream), relay))
            }
            _ => Err(Failure::Unavailable),
        }
    }
}

impl Drop for Carriers {
    fn drop(&mut self) {
        self.retire();
    }
}

// No task owns a second copy of the socket. Keep each nonblocking poll
// and retirement serialized, including an idle leg awaiting mux handoff.
struct Connection {
    live: Shared,
    key: u64,
}

impl Drop for Connection {
    fn drop(&mut self) {
        let mut guard = self
            .live
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(registry) = guard.as_mut() {
            registry.legs.remove(&self.key);
        }
    }
}

impl Connection {
    fn track(live: &Shared, io: Transport, deadline: Instant) -> Result<Self, Failure> {
        let mut guard = live.lock().map_err(|_| Failure::Unavailable)?;
        let registry = guard.as_mut().ok_or(Failure::Unavailable)?;
        if Instant::now() >= deadline {
            return Err(Failure::Unavailable);
        }
        let key = registry.next;
        registry.next = key.checked_add(1).ok_or(Failure::Unavailable)?;
        registry.legs.insert(
            key,
            Leg {
                io,
                reader: None,
                writer: None,
            },
        );
        Ok(Self {
            live: live.clone(),
            key,
        })
    }

    // The route owns the dial itself, including any socket already
    // negotiating outer TLS. A parked caller cannot keep it alive.
    async fn connect(&self) -> Result<(), Failure> {
        std::future::poll_fn(|cx| {
            let mut guard = self.live.lock().map_err(|_| Failure::Unavailable)?;
            let leg = guard
                .as_mut()
                .and_then(|r| r.legs.get_mut(&self.key))
                .ok_or(Failure::Unavailable)?;
            let Transport::Connecting(dial) = &mut leg.io else {
                return Poll::Ready(Err(Failure::Unavailable));
            };
            let io = std::task::ready!(dial.as_mut().poll(cx)).map_err(|_| Failure::Unavailable)?;
            leg.io = Transport::Connected(io);
            Poll::Ready(Ok(()))
        })
        .await
    }

    fn poll<T>(
        &self,
        cx: &mut Context<'_>,
        reading: bool,
        op: impl FnOnce(Pin<&mut (dyn CarrierIo + 'static)>, &mut Context<'_>) -> Poll<io::Result<T>>,
    ) -> Poll<io::Result<T>> {
        let Ok(mut guard) = self.live.lock() else {
            return Poll::Ready(Err(io::ErrorKind::NotConnected.into()));
        };
        let Some(leg) = guard.as_mut().and_then(|r| r.legs.get_mut(&self.key)) else {
            return Poll::Ready(Err(io::ErrorKind::NotConnected.into()));
        };
        let Transport::Connected(io) = &mut leg.io else {
            return Poll::Ready(Err(io::ErrorKind::NotConnected.into()));
        };
        let result = op(Pin::new(&mut **io), cx);
        let wake = if reading {
            &mut leg.reader
        } else {
            &mut leg.writer
        };
        *wake = result.is_pending().then(|| cx.waker().clone());
        result
    }
}

impl AsyncRead for Connection {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.poll(cx, true, |io, c| io.poll_read(c, buf))
    }
}

impl AsyncWrite for Connection {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.poll(cx, false, |io, c| io.poll_write(c, buf))
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll(cx, false, AsyncWrite::poll_flush)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll(cx, false, AsyncWrite::poll_shutdown)
    }
}
