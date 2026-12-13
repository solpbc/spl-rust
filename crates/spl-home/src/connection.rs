// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 sol pbc

//! Tokio carrier driver for the pure listener mux.

use std::collections::{HashMap, HashSet, VecDeque};
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use rustls::ServerConfig;
use spl_core::frame::{FLAG_PONG, RECOMMENDED_CHUNK};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::mpsc;
use tokio::time::Instant;
use tokio_rustls::TlsAcceptor;

use crate::{
    CarrierClose, CarrierCounts, HomeConfig, HomeError, MAX_STAGED_WRITE_BYTES_PER_STREAM,
    MuxAcceptor, MuxEvent, MuxLimits, MuxOutput, RefusalCounts, ResetReason, carrier_gaps,
};

mod legacy;
pub use legacy::{
    LegacyAdmission, LegacyLeg, LegacyStop, MigrationIdentity, MigrationSource, MigrationStream,
    PendingMigration,
};

const STREAM_LIVE: u8 = 0;
const STREAM_RESET: u8 = 1;
const STREAM_GONE: u8 = 2;

/// Longest a refused carrier waits for its dialer to hang up.
const REFUSAL_LINGER: Duration = Duration::from_secs(2);

/// Close a carrier whose handshake failed so the dialer can read why.
///
/// A dialer writes its first request as soon as its side of a TLS 1.3
/// handshake completes, before this side has checked its certificate. Dropping
/// a socket that still holds those unread bytes resets the connection, and a
/// reset can discard the refusal alert before the dialer, or a relay leg
/// forwarding for it, reads it. So end this side's writes and read until the
/// dialer hangs up, for at most [`REFUSAL_LINGER`].
pub(crate) async fn close_after_refusal<S>(mut io: S)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let _ = tokio::time::timeout(REFUSAL_LINGER, async {
        let _ = io.shutdown().await;
        let mut discard = vec![0u8; 16 * 1024];
        while matches!(io.read(&mut discard).await, Ok(count) if count > 0) {}
    })
    .await;
}

/// Publishes what the driver answered and how it stopped.
///
/// Unlike [`RefusalTally`], which mirrors acceptor-owned state, this is the
/// driver's own: there is nothing to copy, and the reader computes the gap
/// live rather than reading a watermark the driver could only have advanced
/// by answering — which is the thing it stops doing under starvation.
#[derive(Debug)]
struct CarrierTally {
    stopping: AtomicBool,
    started: Instant,
    pings_answered: AtomicU64,
    last_answer_elapsed_ms: AtomicU64,
    longest_completed_gap_ms: AtomicU64,
    close: AtomicU8,
}

impl CarrierTally {
    fn new() -> Self {
        Self {
            stopping: AtomicBool::new(false),
            started: Instant::now(),
            pings_answered: AtomicU64::new(0),
            last_answer_elapsed_ms: AtomicU64::new(0),
            longest_completed_gap_ms: AtomicU64::new(0),
            close: AtomicU8::new(CarrierClose::Open.code()),
        }
    }

    /// Record `answered` control answers that have reached the wire.
    ///
    /// Writes the completed high-water **before** the new last-answer instant,
    /// so a reader racing this sees the older last-answer against the newer
    /// high-water and over-reports rather than under-reports.
    fn record_answers(&self, answered: u64) {
        if answered == 0 {
            return;
        }
        let now_ms = Self::millis(self.started.elapsed());
        let previous = self.last_answer_elapsed_ms.load(Ordering::Relaxed);
        if self.pings_answered.load(Ordering::Relaxed) > 0 {
            let completed = now_ms.saturating_sub(previous);
            self.longest_completed_gap_ms
                .fetch_max(completed, Ordering::Relaxed);
        }
        self.last_answer_elapsed_ms.store(now_ms, Ordering::Relaxed);
        self.pings_answered.fetch_add(answered, Ordering::Relaxed);
    }

    /// First writer wins: the reason the driver stopped for, not a later
    /// consequence of having stopped.
    fn close(&self, reason: CarrierClose) {
        let _ = self.close.compare_exchange(
            CarrierClose::Open.code(),
            reason.code(),
            Ordering::Relaxed,
            Ordering::Relaxed,
        );
    }

    fn snapshot(&self) -> CarrierCounts {
        let pings_answered = self.pings_answered.load(Ordering::Relaxed);
        let (current_gap_ms, longest_gap_ms) = carrier_gaps(
            pings_answered,
            Self::millis(self.started.elapsed()),
            self.last_answer_elapsed_ms.load(Ordering::Relaxed),
            self.longest_completed_gap_ms.load(Ordering::Relaxed),
        );
        CarrierCounts {
            pings_answered,
            current_gap_ms,
            longest_gap_ms,
            close: CarrierClose::from_code(self.close.load(Ordering::Relaxed)),
        }
    }

    fn millis(duration: Duration) -> u64 {
        u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
    }
}

/// Publishes the driver's acceptor tally for a caller on the other side.
#[derive(Debug, Default)]
struct RefusalTally {
    stream_limit: AtomicU64,
    flow_control: AtomicU64,
    protocol: AtomicU64,
    internal: AtomicU64,
}

impl RefusalTally {
    fn publish(&self, counts: RefusalCounts) {
        self.stream_limit
            .store(counts.stream_limit, Ordering::Relaxed);
        self.flow_control
            .store(counts.flow_control, Ordering::Relaxed);
        self.protocol.store(counts.protocol, Ordering::Relaxed);
        self.internal.store(counts.internal, Ordering::Relaxed);
    }

    fn snapshot(&self) -> RefusalCounts {
        RefusalCounts {
            stream_limit: self.stream_limit.load(Ordering::Relaxed),
            flow_control: self.flow_control.load(Ordering::Relaxed),
            protocol: self.protocol.load(Ordering::Relaxed),
            internal: self.internal.load(Ordering::Relaxed),
        }
    }
}

/// One accepted TLS carrier and its listener-owned streams.
pub struct HomeConnection {
    accepts: mpsc::UnboundedReceiver<HomeStream>,
    commands: mpsc::UnboundedSender<DriverCommand>,
    refusals: Arc<RefusalTally>,
    carrier: Arc<CarrierTally>,
}

/// A byte-stream handle for one peer-opened SPL logical stream.
pub struct HomeStream {
    id: u32,
    signals: mpsc::UnboundedReceiver<StreamSignal>,
    commands: mpsc::UnboundedSender<DriverCommand>,
    state: Arc<StreamStatus>,
    read_buffer: VecDeque<u8>,
    read_eof: bool,
    write_shutdown: bool,
}

enum DriverCommand {
    Migrate(Box<legacy::Command>),
    Write { stream_id: u32, bytes: Vec<u8> },
    Consumed { stream_id: u32, bytes: usize },
    Close { stream_id: u32 },
    Cancel { stream_id: u32 },
    Reset { stream_id: u32, reason: ResetReason },
    Wake,
    CloseConnection,
}

enum StreamSignal {
    Data(Vec<u8>),
    ReadEof,
    Reset,
    Gone,
}

struct StreamStatus {
    writable: AtomicBool,
    state: AtomicU8,
    staged_bytes: AtomicUsize,
    write_waker: Mutex<Option<Waker>>,
}

impl StreamStatus {
    fn new() -> Self {
        Self {
            writable: AtomicBool::new(true),
            state: AtomicU8::new(STREAM_LIVE),
            staged_bytes: AtomicUsize::new(0),
            write_waker: Mutex::new(None),
        }
    }

    fn reserve_staging(&self, requested: usize, waker: &Waker) -> usize {
        let mut staged = self.staged_bytes.load(Ordering::Acquire);
        loop {
            let available = MAX_STAGED_WRITE_BYTES_PER_STREAM.saturating_sub(staged);
            if available == 0 {
                if let Ok(mut slot) = self.write_waker.lock() {
                    *slot = Some(waker.clone());
                }
                // Credit can have arrived before registration.
                staged = self.staged_bytes.load(Ordering::Acquire);
                if staged < MAX_STAGED_WRITE_BYTES_PER_STREAM {
                    continue;
                }
                return 0;
            }
            let granted = requested.min(available);
            match self.staged_bytes.compare_exchange_weak(
                staged,
                staged + granted,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return granted,
                Err(current) => staged = current,
            }
        }
    }

    fn release_staging(&self, bytes: usize) {
        let mut staged = self.staged_bytes.load(Ordering::Acquire);
        while let Err(current) = self.staged_bytes.compare_exchange_weak(
            staged,
            staged.saturating_sub(bytes),
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            staged = current;
        }
        if let Ok(mut slot) = self.write_waker.lock()
            && let Some(waker) = slot.take()
        {
            waker.wake();
        }
    }
}

impl HomeConnection {
    /// Complete the inner TLS handshake over an arbitrary asynchronous carrier.
    ///
    /// A refused handshake returns up to 2 s later than the refusal, while the
    /// carrier lingers so the dialer can read why; bound the call accordingly.
    ///
    /// # Errors
    ///
    /// Returns [`HomeError::Tls`] when the handshake fails, or a configuration
    /// error without retaining peer-controlled diagnostics.
    pub async fn accept<S>(io: S, config: HomeConfig) -> Result<Self, HomeError>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (connection, driver) = Self::accept_with_driver(io, config).await?;
        tokio::spawn(driver);
        Ok(connection)
    }

    /// Complete TLS and return the connection with its unstarted carrier driver.
    ///
    /// The caller must poll the returned future for carrier progress. If it runs
    /// that future in a task, it owns retaining and joining the actual task.
    /// Dropping the future before running it releases the carrier.
    /// [`Self::close`] requests closure; it does not join that task.
    ///
    /// # Errors
    ///
    /// Returns the same configuration and TLS errors as [`Self::accept`],
    /// including the same refusal linger before a TLS error returns.
    pub async fn accept_with_driver<S>(
        io: S,
        config: HomeConfig,
    ) -> Result<(Self, impl std::future::Future<Output = ()> + Send + 'static), HomeError>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let limits = config.mux_limits;
        Self::accept_with_server_config_and_driver(io, config.server_config()?, limits).await
    }

    pub(crate) async fn accept_with_server_config<S>(
        io: S,
        server_config: ServerConfig,
        limits: MuxLimits,
    ) -> Result<Self, HomeError>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (connection, driver) =
            Self::accept_with_server_config_and_driver(io, server_config, limits).await?;
        tokio::spawn(driver);
        Ok(connection)
    }

    async fn accept_with_server_config_and_driver<S>(
        io: S,
        server_config: ServerConfig,
        limits: MuxLimits,
    ) -> Result<(Self, impl std::future::Future<Output = ()> + Send + 'static), HomeError>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let server = TlsAcceptor::from(Arc::new(server_config));
        let tls = match server.accept(io).into_fallible().await {
            Ok(tls) => tls,
            Err((_, io)) => {
                close_after_refusal(io).await;
                return Err(HomeError::Tls);
            }
        };
        Self::from_tls(tls, limits)
    }

    pub(crate) fn from_tls<S>(
        tls: tokio_rustls::server::TlsStream<S>,
        limits: MuxLimits,
    ) -> Result<(Self, impl Future<Output = ()> + Send + 'static), HomeError>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let acceptor = MuxAcceptor::new(limits)?;
        let (accept_tx, accept_rx) = mpsc::unbounded_channel();
        let (command_tx, command_rx) = mpsc::unbounded_channel();
        let refusals = Arc::new(RefusalTally::default());
        let carrier = Arc::new(CarrierTally::new());
        let driver = run_driver(
            tls,
            acceptor,
            accept_tx,
            command_tx.clone(),
            command_rx,
            Arc::clone(&refusals),
            Arc::clone(&carrier),
        );
        Ok((
            Self {
                accepts: accept_rx,
                commands: command_tx,
                refusals,
                carrier,
            },
            driver,
        ))
    }

    // Register cancellation before the first poll. Dropping a driver inside
    // a blocked write must still publish a terminal reason and wake streams.
    pub(crate) fn cancellable<D: Future<Output = ()> + Send + 'static>(
        &self,
        driver: D,
        cancel: tokio::sync::oneshot::Receiver<()>,
    ) -> impl Future<Output = ()> + Send + 'static + use<D> {
        struct Closing(Arc<CarrierTally>);
        impl Drop for Closing {
            fn drop(&mut self) {
                self.0.close(CarrierClose::LocalClose);
            }
        }
        let guard = Closing(self.carrier.clone());
        async move {
            let _guard = guard;
            let mut cancel = cancel;
            let mut driver = std::pin::pin!(driver);
            std::future::poll_fn(|cx| {
                if crate::admission::cancelled(&mut cancel, cx) {
                    return Poll::Ready(());
                }
                driver.as_mut().poll(cx)
            })
            .await;
        }
    }

    /// Streams this carrier has refused, by class.
    ///
    /// Read it when a carrier ends, or alongside a peer-reported failure: a
    /// nonzero `stream_limit` is the one refusal a well-behaved peer can
    /// provoke by holding too many concurrent streams, and it is otherwise
    /// invisible on both sides of the link.
    #[must_use]
    pub fn refusals(&self) -> RefusalCounts {
        self.refusals.snapshot()
    }

    /// What this carrier answered, and why its driver stopped.
    ///
    /// Read it when a carrier ends. The gap is computed against the clock at
    /// the moment you ask, so it is meaningful while the driver is stalled as
    /// well as after it has stopped.
    ///
    /// [`CarrierClose::Open`] means the driver has not stopped **yet**, not
    /// that it ended cleanly. A caller that has asked for closure should drain
    /// [`Self::accept_stream`] to `Err` first: that channel closes when the
    /// driver drops its stream sender. Channel closure does not join the driver task
    /// or expose its task failure. Use [`Self::accept_with_driver`] when the
    /// caller needs to own and join that actual task.
    #[must_use]
    pub fn carrier_counts(&self) -> CarrierCounts {
        self.carrier.snapshot()
    }

    /// Wait for the next peer-opened stream.
    ///
    /// # Errors
    ///
    /// Returns [`HomeError::PeerGone`] when the carrier driver has stopped.
    pub async fn accept_stream(&mut self) -> Result<HomeStream, HomeError> {
        self.accepts.recv().await.ok_or(HomeError::PeerGone)
    }

    /// Request orderly closure of the underlying carrier.
    ///
    /// # Errors
    ///
    /// Returns [`HomeError::Closed`] if the carrier driver already stopped.
    pub fn close(&self) -> Result<(), HomeError> {
        self.carrier.stopping.store(true, Ordering::Release);
        self.commands
            .send(DriverCommand::CloseConnection)
            .map_err(|_| HomeError::Closed)
    }
}

impl HomeStream {
    /// Return this logical stream's peer-owned identifier.
    pub fn id(&self) -> u32 {
        self.id
    }

    /// Reset this stream with a classified local failure reason.
    ///
    /// Protocol: `.proto-ref/session.md`, lines 217-226 require a local socket
    /// error to reset its tunnel stream with `INTERNAL_ERROR`.
    ///
    /// # Errors
    ///
    /// Returns [`HomeError::Closed`] when the stream is already closed or its
    /// driver has stopped.
    pub fn reset(&mut self, reason: ResetReason) -> Result<(), HomeError> {
        if self.stream_error().is_some() {
            return Err(HomeError::Closed);
        }
        self.state.writable.store(false, Ordering::Release);
        self.commands
            .send(DriverCommand::Reset {
                stream_id: self.id,
                reason,
            })
            .map_err(|_| HomeError::Closed)?;
        self.write_shutdown = true;
        Ok(())
    }

    fn new(
        id: u32,
        signals: mpsc::UnboundedReceiver<StreamSignal>,
        commands: mpsc::UnboundedSender<DriverCommand>,
        state: Arc<StreamStatus>,
    ) -> Self {
        Self {
            id,
            signals,
            commands,
            state,
            read_buffer: VecDeque::new(),
            read_eof: false,
            write_shutdown: false,
        }
    }

    fn stream_error(&self) -> Option<io::Error> {
        match self.state.state.load(Ordering::Acquire) {
            STREAM_RESET => Some(io::Error::new(
                io::ErrorKind::ConnectionReset,
                "stream reset",
            )),
            STREAM_GONE => Some(io::Error::new(io::ErrorKind::BrokenPipe, "carrier closed")),
            _ => None,
        }
    }

    fn read_error(&self) -> Option<io::Error> {
        match self.state.state.load(Ordering::Acquire) {
            STREAM_RESET => Some(io::Error::new(
                io::ErrorKind::ConnectionReset,
                "stream reset",
            )),
            STREAM_GONE => Some(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "carrier closed",
            )),
            _ => None,
        }
    }
}

#[allow(
    clippy::match_same_arms,
    reason = "both channel closure and an explicit carrier-loss signal map to BrokenPipe"
)]
impl AsyncRead for HomeStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        read_buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            if let Some(error) = self.read_error() {
                self.read_buffer.clear();
                return Poll::Ready(Err(error));
            }
            if !self.read_buffer.is_empty() {
                let count = read_buf.remaining().min(self.read_buffer.len());
                let bytes: Vec<u8> = self.read_buffer.drain(..count).collect();
                read_buf.put_slice(&bytes);
                if self
                    .commands
                    .send(DriverCommand::Consumed {
                        stream_id: self.id,
                        bytes: count,
                    })
                    .is_err()
                {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "carrier closed",
                    )));
                }
                return Poll::Ready(Ok(()));
            }
            if self.read_eof {
                return Poll::Ready(Ok(()));
            }
            match Pin::new(&mut self.signals).poll_recv(context) {
                Poll::Ready(Some(StreamSignal::Data(bytes))) => self.read_buffer.extend(bytes),
                Poll::Ready(Some(StreamSignal::ReadEof)) => self.read_eof = true,
                Poll::Ready(Some(StreamSignal::Reset)) => {
                    self.read_buffer.clear();
                    self.state.state.store(STREAM_RESET, Ordering::Release);
                }
                Poll::Ready(Some(StreamSignal::Gone)) => {
                    self.read_buffer.clear();
                    self.state.state.store(STREAM_GONE, Ordering::Release);
                }
                Poll::Ready(None) => {
                    self.read_buffer.clear();
                    self.state.state.store(STREAM_GONE, Ordering::Release);
                }
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl AsyncWrite for HomeStream {
    fn poll_write(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if let Some(error) = this.stream_error() {
            return Poll::Ready(Err(error));
        }
        if this.write_shutdown {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "stream writer closed",
            )));
        }
        if bytes.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let staged = this.state.reserve_staging(bytes.len(), context.waker());
        if staged == 0 {
            // Closure or reset can race registration of the staging waker.
            return this
                .stream_error()
                .map_or(Poll::Pending, |error| Poll::Ready(Err(error)));
        }
        if this
            .commands
            .send(DriverCommand::Write {
                stream_id: this.id,
                bytes: bytes[..staged].to_vec(),
            })
            .is_err()
        {
            this.state.release_staging(staged);
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "carrier closed",
            )));
        }
        Poll::Ready(Ok(staged))
    }

    fn poll_flush(self: Pin<&mut Self>, _context: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Some(error) = self.stream_error() {
            return Poll::Ready(Err(error));
        }
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _context: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if let Some(error) = this.stream_error() {
            return Poll::Ready(Err(error));
        }
        if !this.write_shutdown {
            this.state.writable.store(false, Ordering::Release);
            this.commands
                .send(DriverCommand::Close { stream_id: this.id })
                .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "carrier closed"))?;
            this.write_shutdown = true;
        }
        Poll::Ready(Ok(()))
    }
}

impl Drop for HomeStream {
    fn drop(&mut self) {
        self.state.writable.store(false, Ordering::Release);
        if !self.write_shutdown {
            let _ = self
                .commands
                .send(DriverCommand::Cancel { stream_id: self.id });
        }
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "the driver keeps its state and command dispatch together to preserve ordering"
)]
async fn run_driver<S>(
    tls: tokio_rustls::server::TlsStream<S>,
    mut acceptor: MuxAcceptor,
    accepts: mpsc::UnboundedSender<HomeStream>,
    command_tx: mpsc::UnboundedSender<DriverCommand>,
    mut commands: mpsc::UnboundedReceiver<DriverCommand>,
    refusals: Arc<RefusalTally>,
    carrier: Arc<CarrierTally>,
) where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (mut reader, mut writer) = tokio::io::split(tls);
    let mut streams = HashMap::new();
    let mut pending = HashMap::<u32, VecDeque<u8>>::new();
    let mut ready = VecDeque::new();
    let mut closing = HashSet::new();
    let mut buffer = [0u8; 8192];

    loop {
        // Publish before parking on the next event, and once more after the
        // loop, so a caller reading a finished carrier sees its final tally.
        refusals.publish(acceptor.refusals());
        tokio::select! {
            biased;
            read = reader.read(&mut buffer) => {
                let Ok(read) = read else {
                    carrier.close(CarrierClose::PeerReadFailed);
                    break;
                };
                if read == 0 {
                    let output = acceptor.finish_eof();
                    let truncated = output
                        .events
                        .iter()
                        .any(|event| matches!(event, MuxEvent::PeerGone { truncated: true }));
                    carrier.close(CarrierClose::PeerEof { truncated });
                    mark_writable_streams(&output, &pending, &mut ready);
                    deliver_output(output, &mut streams, &accepts, &command_tx, &mut writer, &carrier).await;
                    break;
                }
                let Ok(output) = acceptor.feed(&buffer[..read]) else {
                    carrier.close(CarrierClose::AcceptorRefused);
                    break;
                };
                mark_writable_streams(&output, &pending, &mut ready);
                if !deliver_output(output, &mut streams, &accepts, &command_tx, &mut writer, &carrier).await {
                    carrier.close(CarrierClose::WriteFailed);
                    break;
                }
            }
            command = commands.recv() => {
                // Unreachable in practice: run_driver owns a command_tx for its
                // whole body, so this channel cannot close under it. Left as a
                // total match rather than given a reason it could never carry.
                let Some(command) = command else { break; };
                match command {
                    DriverCommand::Write { stream_id, bytes } => {
                        pending.entry(stream_id).or_default().extend(bytes);
                        if !ready.contains(&stream_id) { ready.push_back(stream_id); }
                    }
                    DriverCommand::Consumed { stream_id, bytes } => {
                        let output = match acceptor.consume(stream_id, bytes) {
                            Ok(output) => output,
                            Err(HomeError::Closed) => continue,
                            Err(_) => {
                                carrier.close(CarrierClose::AcceptorRefused);
                                break;
                            }
                        };
                        mark_writable_streams(&output, &pending, &mut ready);
                        if !deliver_output(output, &mut streams, &accepts, &command_tx, &mut writer, &carrier).await {
                            carrier.close(CarrierClose::WriteFailed);
                            break;
                        }
                    }
                    DriverCommand::Close { stream_id } => {
                        closing.insert(stream_id);
                        if !ready.contains(&stream_id) { ready.push_back(stream_id); }
                    }
                    DriverCommand::Cancel { stream_id } => {
                        discard_pending_stream(
                            stream_id,
                            &mut pending,
                            &mut ready,
                            &mut closing,
                            &streams,
                        );
                        match acceptor.reset(stream_id, ResetReason::Cancel) {
                            Ok(output) => {
                                if !deliver_output(output, &mut streams, &accepts, &command_tx, &mut writer, &carrier).await {
                                    carrier.close(CarrierClose::WriteFailed);
                                    break;
                                }
                            }
                            Err(HomeError::Closed) => {}
                            Err(_) => {
                                carrier.close(CarrierClose::AcceptorRefused);
                                break;
                            }
                        }
                    }
                    DriverCommand::Reset { stream_id, reason } => {
                        discard_pending_stream(
                            stream_id,
                            &mut pending,
                            &mut ready,
                            &mut closing,
                            &streams,
                        );
                        match acceptor.reset(stream_id, reason) {
                            Ok(output) => {
                                if !deliver_output(output, &mut streams, &accepts, &command_tx, &mut writer, &carrier).await {
                                    carrier.close(CarrierClose::WriteFailed);
                                    break;
                                }
                            }
                            Err(HomeError::Closed) => {}
                            Err(_) => {
                                carrier.close(CarrierClose::AcceptorRefused);
                                break;
                            }
                        }
                    }
                    DriverCommand::Migrate(request) => {
                        // The two halves are private to this driver. Temporarily
                        // reunite them for this exact connection's exporter.
                        let tls = reader.unsplit(writer);
                        if !request.run(&streams, tls.get_ref().1) {
                            carrier.close(CarrierClose::AcceptorRefused);
                            break;
                        }
                        (reader, writer) = tokio::io::split(tls);
                    }
                    DriverCommand::Wake => {}
                    DriverCommand::CloseConnection => {
                        carrier.close(CarrierClose::LocalClose);
                        break;
                    }
                }
            }
        }
        if !flush_ready(
            &mut acceptor,
            &mut pending,
            &mut ready,
            &mut closing,
            &mut streams,
            &accepts,
            &command_tx,
            &mut writer,
            &carrier,
        )
        .await
        {
            carrier.close(CarrierClose::WriteFailed);
            break;
        }
    }
    refusals.publish(acceptor.refusals());
}

fn mark_writable_streams(
    output: &MuxOutput,
    pending: &HashMap<u32, VecDeque<u8>>,
    ready: &mut VecDeque<u32>,
) {
    for stream_id in output.writable_streams() {
        if pending.contains_key(stream_id) && !ready.contains(stream_id) {
            ready.push_back(*stream_id);
        }
    }
}

fn discard_pending_stream(
    stream_id: u32,
    pending: &mut HashMap<u32, VecDeque<u8>>,
    ready: &mut VecDeque<u32>,
    closing: &mut HashSet<u32>,
    streams: &HashMap<u32, DriverStream>,
) {
    if let Some(queue) = pending.remove(&stream_id)
        && let Some(stream) = streams.get(&stream_id)
    {
        stream.state.release_staging(queue.len());
    }
    ready.retain(|ready_id| *ready_id != stream_id);
    closing.remove(&stream_id);
}

struct DriverStream {
    tx: mpsc::UnboundedSender<StreamSignal>,
    state: Arc<StreamStatus>,
}

impl Drop for DriverStream {
    fn drop(&mut self) {
        self.state.state.store(STREAM_GONE, Ordering::Release);
        self.state.release_staging(0);
        let _ = self.tx.send(StreamSignal::Gone);
    }
}

#[allow(
    clippy::too_many_arguments,
    reason = "the driver state remains local to avoid a second mutable state container"
)]
async fn flush_ready<W>(
    acceptor: &mut MuxAcceptor,
    pending: &mut HashMap<u32, VecDeque<u8>>,
    ready: &mut VecDeque<u32>,
    closing: &mut HashSet<u32>,
    streams: &mut HashMap<u32, DriverStream>,
    accepts: &mpsc::UnboundedSender<HomeStream>,
    command_tx: &mpsc::UnboundedSender<DriverCommand>,
    writer: &mut W,
    carrier: &CarrierTally,
) -> bool
where
    W: AsyncWrite + Unpin,
{
    let rounds = ready.len();
    let mut made_progress = false;
    for _ in 0..rounds {
        let Some(stream_id) = ready.pop_front() else {
            break;
        };
        if streams
            .get(&stream_id)
            .is_some_and(|stream| stream.state.state.load(Ordering::Acquire) != STREAM_LIVE)
        {
            discard_pending_stream(stream_id, pending, ready, closing, streams);
            continue;
        }
        if !pending.contains_key(&stream_id) {
            if closing.remove(&stream_id) {
                let output = match acceptor.close_write(stream_id) {
                    Ok(output) => output,
                    Err(HomeError::Closed) => continue,
                    Err(_) => return false,
                };
                if !deliver_output(output, streams, accepts, command_tx, writer, carrier).await {
                    return false;
                }
            }
            continue;
        }
        let Some(queue) = pending.get_mut(&stream_id) else {
            return false;
        };
        let count = queue.len().min(RECOMMENDED_CHUNK);
        if count == 0 {
            pending.remove(&stream_id);
            if closing.remove(&stream_id) {
                let output = match acceptor.close_write(stream_id) {
                    Ok(output) => output,
                    Err(HomeError::Closed) => continue,
                    Err(_) => return false,
                };
                if !deliver_output(output, streams, accepts, command_tx, writer, carrier).await {
                    return false;
                }
            }
            continue;
        }
        let bytes: Vec<u8> = queue.drain(..count).collect();
        match acceptor.try_send_data(stream_id, bytes.clone()) {
            Ok(Some(output)) => {
                if !deliver_output(output, streams, accepts, command_tx, writer, carrier).await {
                    return false;
                }
                if let Some(stream) = streams.get(&stream_id) {
                    stream.state.release_staging(bytes.len());
                }
                made_progress = true;
                if queue.is_empty() {
                    pending.remove(&stream_id);
                }
                if pending.contains_key(&stream_id) {
                    ready.push_back(stream_id);
                }
                if !pending.contains_key(&stream_id) && closing.remove(&stream_id) {
                    let output = match acceptor.close_write(stream_id) {
                        Ok(output) => output,
                        Err(HomeError::Closed) => continue,
                        Err(_) => return false,
                    };
                    if !deliver_output(output, streams, accepts, command_tx, writer, carrier).await
                    {
                        return false;
                    }
                }
            }
            Ok(None) => {
                for byte in bytes.into_iter().rev() {
                    queue.push_front(byte);
                }
            }
            Err(HomeError::Closed) => {
                discard_pending_stream(stream_id, pending, ready, closing, streams);
            }
            Err(_) => return false,
        }
    }
    if made_progress && !ready.is_empty() {
        tokio::task::yield_now().await;
        if command_tx.send(DriverCommand::Wake).is_err() {
            return false;
        }
    }
    true
}

async fn deliver_output<W>(
    output: MuxOutput,
    streams: &mut HashMap<u32, DriverStream>,
    accepts: &mpsc::UnboundedSender<HomeStream>,
    command_tx: &mpsc::UnboundedSender<DriverCommand>,
    writer: &mut W,
    carrier: &CarrierTally,
) -> bool
where
    W: AsyncWrite + Unpin,
{
    // A control response may stall. Revoke migration eligibility and wake
    // blocked writers as soon as the decoder observes a reset.
    for event in &output.events {
        if let MuxEvent::Reset { stream_id, .. } = event
            && let Some(stream) = streams.get(stream_id)
        {
            stream.state.writable.store(false, Ordering::Release);
            stream.state.state.store(STREAM_RESET, Ordering::Release);
            stream.state.release_staging(0);
        }
    }
    let mut wrote_frame = false;
    // Counted here and not where the acceptor queued them: `frames` is what the
    // writer must send, and encode, write or flush can each still fail. An
    // answer that never reached the wire is not an answer.
    let mut answered = 0_u64;
    for frame in &output.frames {
        let Ok(bytes) = frame.encode() else {
            return false;
        };
        if writer.write_all(&bytes).await.is_err() {
            return false;
        }
        if frame.stream_id == 0 && frame.flags == FLAG_PONG {
            answered += 1;
        }
        wrote_frame = true;
    }
    if wrote_frame && writer.flush().await.is_err() {
        return false;
    }
    carrier.record_answers(answered);
    for event in output.events {
        match event {
            MuxEvent::Opened { stream_id } => {
                let (tx, rx) = mpsc::unbounded_channel();
                let state = Arc::new(StreamStatus::new());
                streams.insert(
                    stream_id,
                    DriverStream {
                        tx,
                        state: state.clone(),
                    },
                );
                if accepts
                    .send(HomeStream::new(stream_id, rx, command_tx.clone(), state))
                    .is_err()
                {
                    // The local owner dropped this connection. The opposite
                    // diagnosis from a dead socket, so it is named separately.
                    carrier.close(CarrierClose::OwnerGone);
                    return false;
                }
            }
            MuxEvent::Data { stream_id, bytes } => {
                if let Some(stream) = streams.get(&stream_id) {
                    let _ = stream.tx.send(StreamSignal::Data(bytes));
                }
            }
            MuxEvent::ReadClosed { stream_id } => {
                if let Some(stream) = streams.get(&stream_id) {
                    let _ = stream.tx.send(StreamSignal::ReadEof);
                }
            }
            MuxEvent::Reset { stream_id, .. } => {
                if let Some(stream) = streams.get(&stream_id) {
                    // A stream opened in this batch was absent in the prepass.
                    stream.state.state.store(STREAM_RESET, Ordering::Release);
                    stream.state.release_staging(0);
                    let _ = stream.tx.send(StreamSignal::Reset);
                }
            }
            MuxEvent::PeerGone { .. } => {}
        }
    }
    true
}

#[cfg(test)]
mod tests {
    #![expect(
        clippy::unwrap_used,
        reason = "driver tests use direct controlled fixture assertions"
    )]

    use super::*;
    use crate::{MAX_STAGED_WRITE_BYTES_PER_STREAM, MuxLimits};
    use spl_core::frame::{FLAG_DATA, Frame, FrameDecoder, RESET_CANCEL};
    use spl_core::mux::INITIAL_WINDOW;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn acceptor_with_streams(ids: &[u32]) -> MuxAcceptor {
        let mut acceptor = MuxAcceptor::new(MuxLimits::default()).unwrap();
        for id in ids {
            acceptor
                .feed(
                    &Frame::new(*id, spl_core::frame::FLAG_OPEN, Vec::new())
                        .encode()
                        .unwrap(),
                )
                .unwrap();
        }
        acceptor
    }

    #[tokio::test]
    async fn shutdown_follows_queued_data_on_the_wire() {
        let mut acceptor = acceptor_with_streams(&[1]);
        let mut pending = HashMap::from([(1, VecDeque::from(vec![1, 2, 3]))]);
        let mut ready = VecDeque::from([1]);
        let mut closing = HashSet::from([1]);
        let mut streams = HashMap::new();
        let (accepts, _) = mpsc::unbounded_channel();
        let (commands, _command_rx) = mpsc::unbounded_channel();
        let (mut writer, mut reader) = tokio::io::duplex(1024);
        assert!(
            flush_ready(
                &mut acceptor,
                &mut pending,
                &mut ready,
                &mut closing,
                &mut streams,
                &accepts,
                &commands,
                &mut writer,
                &CarrierTally::new(),
            )
            .await
        );
        let mut wire = vec![0; 19];
        reader.read_exact(&mut wire).await.unwrap();
        let mut decoder = FrameDecoder::new();
        decoder.feed(&wire);
        let frames = decoder.drain().unwrap();
        assert_eq!(frames[0], Frame::new(1, FLAG_DATA, vec![1, 2, 3]));
        assert_eq!(
            frames[1],
            Frame::new(1, spl_core::frame::FLAG_CLOSE, Vec::new())
        );
    }

    #[tokio::test]
    async fn ready_streams_are_fifo_and_round_robin() {
        let mut acceptor = acceptor_with_streams(&[1, 3]);
        let mut pending = HashMap::from([
            (1, VecDeque::from(vec![1, 2])),
            (3, VecDeque::from(vec![3, 4])),
        ]);
        let mut ready = VecDeque::from([1, 3]);
        let mut closing = HashSet::new();
        let mut streams = HashMap::new();
        let (accepts, _) = mpsc::unbounded_channel();
        let (commands, _) = mpsc::unbounded_channel();
        let (mut writer, mut reader) = tokio::io::duplex(1024);
        assert!(
            flush_ready(
                &mut acceptor,
                &mut pending,
                &mut ready,
                &mut closing,
                &mut streams,
                &accepts,
                &commands,
                &mut writer,
                &CarrierTally::new(),
            )
            .await
        );
        let mut wire = vec![0; 20];
        reader.read_exact(&mut wire).await.unwrap();
        let mut decoder = FrameDecoder::new();
        decoder.feed(&wire);
        assert_eq!(
            decoder.drain().unwrap(),
            vec![
                Frame::new(1, FLAG_DATA, vec![1, 2]),
                Frame::new(3, FLAG_DATA, vec![3, 4]),
            ]
        );
    }

    #[tokio::test]
    async fn credit_blocking_preserves_fifo_payload_order() {
        let mut acceptor = acceptor_with_streams(&[1]);
        for _ in 0..(INITIAL_WINDOW / RECOMMENDED_CHUNK) {
            let _ = acceptor
                .try_send_data(1, vec![0; RECOMMENDED_CHUNK])
                .unwrap();
        }
        let first = vec![b'A'; RECOMMENDED_CHUNK];
        let second = vec![b'B'; 4];
        let mut queued = first.clone();
        queued.extend_from_slice(&second);
        let mut pending = HashMap::from([(1, VecDeque::from(queued))]);
        let mut ready = VecDeque::from([1]);
        let mut closing = HashSet::new();
        let mut streams = HashMap::new();
        let (accepts, _) = mpsc::unbounded_channel();
        let (commands, _command_rx) = mpsc::unbounded_channel();
        let (mut writer, mut reader) = tokio::io::duplex(RECOMMENDED_CHUNK * 2);

        assert!(
            flush_ready(
                &mut acceptor,
                &mut pending,
                &mut ready,
                &mut closing,
                &mut streams,
                &accepts,
                &commands,
                &mut writer,
                &CarrierTally::new(),
            )
            .await
        );
        assert!(
            ready.is_empty(),
            "zero credit must leave the stream not-ready"
        );
        let window = acceptor
            .feed(
                &Frame::window(1, (first.len() + second.len()) as u32)
                    .encode()
                    .unwrap(),
            )
            .unwrap();
        mark_writable_streams(&window, &pending, &mut ready);
        assert_eq!(ready, VecDeque::from([1]));
        assert!(
            flush_ready(
                &mut acceptor,
                &mut pending,
                &mut ready,
                &mut closing,
                &mut streams,
                &accepts,
                &commands,
                &mut writer,
                &CarrierTally::new(),
            )
            .await
        );
        assert!(
            flush_ready(
                &mut acceptor,
                &mut pending,
                &mut ready,
                &mut closing,
                &mut streams,
                &accepts,
                &commands,
                &mut writer,
                &CarrierTally::new(),
            )
            .await
        );

        let mut wire = vec![0; first.len() + second.len() + 2 * spl_core::frame::HEADER_LEN];
        reader.read_exact(&mut wire).await.unwrap();
        let mut decoder = FrameDecoder::new();
        decoder.feed(&wire);
        let payload: Vec<u8> = decoder
            .drain()
            .unwrap()
            .into_iter()
            .flat_map(|frame| frame.payload)
            .collect();
        let mut expected = first;
        expected.extend_from_slice(&second);
        assert_eq!(payload, expected);
    }

    #[tokio::test]
    async fn full_staging_buffer_returns_pending() {
        let (commands, mut command_rx) = mpsc::unbounded_channel();
        let (_, signals) = mpsc::unbounded_channel();
        let state = Arc::new(StreamStatus::new());
        let mut stream = HomeStream::new(1, signals, commands, state);
        assert_eq!(
            stream
                .write(&vec![0; MAX_STAGED_WRITE_BYTES_PER_STREAM])
                .await
                .unwrap(),
            MAX_STAGED_WRITE_BYTES_PER_STREAM
        );
        let command = command_rx.recv().await.unwrap();
        assert!(matches!(command, DriverCommand::Write { .. }));
        let DriverCommand::Write { stream_id, bytes } = command else {
            return;
        };
        let mut acceptor = acceptor_with_streams(&[stream_id]);
        for _ in 0..(INITIAL_WINDOW / RECOMMENDED_CHUNK) {
            let _ = acceptor
                .try_send_data(stream_id, vec![0; RECOMMENDED_CHUNK])
                .unwrap();
        }
        let mut pending = HashMap::from([(stream_id, VecDeque::from(bytes))]);
        let mut ready = VecDeque::from([stream_id]);
        let mut closing = HashSet::new();
        let mut streams = HashMap::new();
        let (accepts, _) = mpsc::unbounded_channel();
        let (mut writer, _) = tokio::io::duplex(1024);
        assert!(
            flush_ready(
                &mut acceptor,
                &mut pending,
                &mut ready,
                &mut closing,
                &mut streams,
                &accepts,
                &stream.commands,
                &mut writer,
                &CarrierTally::new(),
            )
            .await
        );
        assert_eq!(pending[&stream_id].len(), MAX_STAGED_WRITE_BYTES_PER_STREAM);
        assert!(
            ready.is_empty(),
            "zero credit must not self-wake the driver"
        );
        let blocked =
            tokio::time::timeout(std::time::Duration::from_millis(10), stream.write(&[1])).await;
        assert!(
            blocked.is_err(),
            "a full staged stream must backpressure writes"
        );
    }

    #[tokio::test]
    async fn carrier_loss_maps_read_and_write_halves_to_distinct_io_kinds() {
        let (commands, _) = mpsc::unbounded_channel();
        let (_, signals) = mpsc::unbounded_channel();
        let state = Arc::new(StreamStatus::new());
        state.state.store(STREAM_GONE, Ordering::Release);
        let mut stream = HomeStream::new(1, signals, commands, state);
        let mut byte = [0u8; 1];
        assert_eq!(
            stream.read(&mut byte).await.unwrap_err().kind(),
            io::ErrorKind::UnexpectedEof
        );
        assert_eq!(
            stream.write(&byte).await.unwrap_err().kind(),
            io::ErrorKind::BrokenPipe
        );
    }

    #[tokio::test]
    async fn reset_stream_shutdown_returns_connection_reset() {
        let (commands, _command_rx) = mpsc::unbounded_channel();
        let (_, signals) = mpsc::unbounded_channel();
        let state = Arc::new(StreamStatus::new());
        state.state.store(STREAM_RESET, Ordering::Release);
        let mut stream = HomeStream::new(1, signals, commands, state);
        assert_eq!(
            stream.shutdown().await.unwrap_err().kind(),
            io::ErrorKind::ConnectionReset
        );
    }

    #[test]
    fn dropping_a_live_stream_requests_cancel_reset() {
        let (commands, mut receiver) = mpsc::unbounded_channel();
        let (_, signals) = mpsc::unbounded_channel();
        let state = Arc::new(StreamStatus::new());
        drop(HomeStream::new(7, signals, commands, state));
        assert!(matches!(
            receiver.try_recv(),
            Ok(DriverCommand::Cancel { stream_id: 7 })
        ));
        let mut acceptor = acceptor_with_streams(&[7]);
        let output = acceptor.reset(7, ResetReason::Cancel).unwrap();
        assert_eq!(output.frames, vec![Frame::reset(7, RESET_CANCEL)]);
    }

    #[test]
    #[expect(
        clippy::panic,
        reason = "the test needs a precise command-shape failure"
    )]
    fn explicit_internal_reset_encodes_internal_error_not_cancel() {
        let (commands, mut receiver) = mpsc::unbounded_channel();
        let (_, signals) = mpsc::unbounded_channel();
        let state = Arc::new(StreamStatus::new());
        let mut stream = HomeStream::new(1, signals, commands, state);
        stream.reset(ResetReason::InternalError).unwrap();
        let DriverCommand::Reset { stream_id, reason } = receiver.try_recv().unwrap() else {
            panic!("explicit reset must send a reset command");
        };
        let mut acceptor = acceptor_with_streams(&[stream_id]);
        let output = acceptor.reset(stream_id, reason).unwrap();
        assert_eq!(
            output.frames,
            [Frame::reset(1, spl_core::frame::RESET_INTERNAL_ERROR)]
        );
        assert_ne!(
            output.frames,
            [Frame::reset(1, spl_core::frame::RESET_CANCEL)]
        );
    }
}
