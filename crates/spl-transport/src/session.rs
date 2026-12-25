// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 sol pbc

//! Persistent multiplexed session combining direct/relay carrier dialing,
//! streaming HTTP mux streams, optional loopback proxy attachment, keepalive
//! management, background direct upgrade, and non-blocking event delivery.

use std::collections::VecDeque;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use spl_core::bridge::BridgeNames;
use spl_core::http;
use spl_core::mux::PeerResetReason;
use tokio::sync::{Mutex, Notify, mpsc, watch};
use tokio::time::Instant;
use zeroize::Zeroizing;

use crate::client::{DialAttemptRecord, DialedCarrier, TransportClient};
use crate::credential::EndpointAddr;
use crate::handshake::{HandshakeFailure, HandshakeStop, PersistedRefusalState};
use crate::journal_bridge::{
    BridgeExtensions, BridgePolicy, BridgeStartError, CapabilityGate, CarrierOpener,
    JournalBridgeConfig, JournalBridgeHandle, JournalBridgeStatus, LoopbackBinding,
    LoopbackReservation, new_status_with_refusals, persisted_refusal_state,
    start_with_extensions_on_carrier,
};
use crate::journal_bridge_carrier::{
    BodyTx, CarrierObserverEvent, CarrierStatsSnapshot, CarrierTermination, KeepalivePolicy,
    MuxCarrier, MuxCarrierOptions, OpenedStream, RichStreamItem, StreamRx, UpgradeVerdict,
};
use crate::request::SelectedPath;
use crate::{RelayError, TransportError, UnknownJournal};

const MAX_QUEUED_EVENTS: usize = 1024;
const STREAM_WRITE_CHUNK: usize = 64 * 1024;

/// Configuration for constructing an [`SplSession`].
#[derive(Debug, Clone, Copy)]
pub struct SessionConfig {
    /// Keepalive probe cadence and relay enablement.
    pub keepalive: KeepalivePolicy,
    /// When `true`, carrier teardown fails closed on subsequent stream opens
    /// rather than silently redialing; only explicit `connect`,
    /// `request_reconnect`, or `request_upgrade` dials again.
    pub no_redial_on_drop: bool,
    /// Optional persisted refusal tracker seed `(state, now_unix_ms)`.
    pub initial_refusals: Option<(PersistedRefusalState, i64)>,
    /// Bounded timeout for the stream-0 verdict `PING`/`PONG` on direct routes.
    pub direct_verdict_timeout: Duration,
    /// Bounded timeout for the stream-0 verdict `PING`/`PONG` on relay routes.
    pub relay_verdict_timeout: Duration,
}

impl Default for SessionConfig {
    fn default() -> Self {
        Self {
            keepalive: KeepalivePolicy::default(),
            no_redial_on_drop: false,
            initial_refusals: None,
            direct_verdict_timeout: Duration::from_secs(10),
            relay_verdict_timeout: Duration::from_secs(30),
        }
    }
}

/// Configuration for attaching a loopback HTTP proxy onto an existing [`SplSession`].
pub struct SessionBridgeConfig {
    /// Preferred IPv4 loopback port (`0` for ephemeral).
    pub port: u16,
    /// Retry a busy preferred port and fall back to ephemeral `0` when occupied.
    pub preferred_port_fallback: bool,
    /// Retry budget in milliseconds when `preferred_port_fallback` is enabled.
    pub preferred_port_retry_ms: u64,
    /// Bridge cookie and reserved header names.
    pub bridge_names: BridgeNames,
    /// Direct endpoint hosts accepted when rewriting journal redirects.
    pub endpoint_hosts: Vec<String>,
    /// Optional fixed process-scoped capability cookie (wiped on drop; disables `/_bridge/bootstrap`).
    pub fixed_capability: Option<Zeroizing<String>>,
    /// Explicitly disable `/_bridge/bootstrap`.
    pub disable_bootstrap: bool,
    /// Whether the capability gate is enabled.
    pub capability_gate: CapabilityGate,
    /// Optional refusal response header emitted on `403` refusals (for example `X-SPL-Loopback-Refused`).
    pub refusal_header_name: Option<String>,
    /// Stream all upstream responses incrementally instead of buffering non-SSE paths.
    pub stream_all_responses: bool,
    /// Maximum accepted request body length in bytes (64-bit, configurable up to 4 GiB+).
    pub max_request_body_bytes: u64,
}

/// Asynchronous lifecycle, dial, and reset events queued for non-blocking polling.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionEvent {
    /// Carrier connectivity, route, or terminal stop state changed.
    StateChanged {
        /// Whether a carrier is currently live.
        connected: bool,
        /// Active route (`Direct` or `Relay`) when connected.
        route: Option<SelectedPath>,
        /// Active endpoint string (`host:port` or relay origin) when connected.
        endpoint: Option<String>,
        /// Latched terminal refusal stop, if any.
        terminal_reason: Option<HandshakeStop>,
    },
    /// One ordered direct or relay dial attempt.
    AttemptEvent(DialAttemptRecord),
    /// A peer that is not the paired journal answered.
    UnknownJournal(UnknownJournal),
    /// A remote peer reset an active mux stream.
    PeerStreamReset {
        /// Mux stream identifier.
        stream_id: u32,
        /// Full decoded peer reset reason (`0x03 => StreamLimitExceeded`).
        reason: PeerResetReason,
    },
}

/// Point-in-time status snapshot for an [`SplSession`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionStatus {
    /// Whether the session currently holds a live carrier.
    pub connected: bool,
    /// Active route when connected.
    pub route: Option<SelectedPath>,
    /// Active endpoint (`host:port` or relay origin) when connected.
    pub endpoint: Option<String>,
    /// Monotonic counter incremented on every inbound carrier read.
    pub inbound_activity: u64,
    /// Whether this session has suffered teardown/stop/shutdown and should not be reused blindly.
    pub is_poisoned: bool,
    /// Serializable refusal tracker snapshot at `now_unix_ms`.
    pub refusals: PersistedRefusalState,
    /// Last carrier handshake failure, if any.
    pub last_failure: Option<HandshakeFailure>,
    /// Stream and loopback proxy counters.
    pub stats: CarrierStatsSnapshot,
    /// Bound loopback port if a bridge is currently attached.
    pub bridge_port: Option<u16>,
    /// Unknown journals observed by this session's client.
    pub unknown_journals: Vec<UnknownJournal>,
}

/// Details returned when [`SplSession::connect`] succeeds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionConnectInfo {
    /// Route that succeeded.
    pub route: SelectedPath,
    /// Endpoint (`host:port` or relay origin) that succeeded.
    pub endpoint: Option<String>,
}

/// Outcome of [`SplSession::request_upgrade`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionUpgradeResult {
    /// Already connected over direct transport.
    AlreadyDirect,
    /// Direct probe succeeded and replaced the active carrier (old relay drains).
    Upgraded {
        /// Direct endpoint that answered.
        endpoint: Option<String>,
    },
    /// Direct endpoints were unreachable; existing relay carrier remains live.
    Unreachable,
    /// A different journal answered at a direct endpoint; existing relay remains live.
    UnknownJournal(UnknownJournal),
    /// Direct journal returned TLS alert 46; recorded without incrementing refusal count; relay kept.
    CertificateUnknown,
    /// Direct journal returned another refusal alert; relay kept unless `stopped` latched.
    Refused {
        /// Raw TLS alert code when observed.
        alert_code: Option<u8>,
        /// Terminal stop latched if `RefusalsExhausted` was reached.
        stopped: Option<HandshakeStop>,
    },
    /// Direct journal returned TLS alert 49 (`TlsAccessDenied`); stop latched and carrier closed.
    AccessDenied,
}

/// Typed session-level failure carrying exact TLS alert, outer relay, and unknown-journal details.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionError {
    /// Secret-free diagnostic code.
    pub code: String,
    /// Human-readable error message without secret material.
    pub message: String,
    /// Classified handshake failure category.
    pub failure: HandshakeFailure,
    /// Raw TLS alert code (excluding `close_notify`), when observed inside the verdict window.
    pub alert_code: Option<u8>,
    /// Typed outer relay error, when observed.
    pub relay_error: Option<RelayError>,
    /// Exact outer relay WebSocket close code, when observed.
    pub relay_ws_close: Option<u16>,
    /// Exact outer relay HTTP upgrade status, when observed.
    pub relay_upgrade_status: Option<u16>,
    /// Unknown journal sighting, when observed.
    pub unknown_journal: Option<UnknownJournal>,
    /// Peer mux reset reason, when observed on a stream.
    pub peer_reset_reason: Option<PeerResetReason>,
    /// Whether the failure was a timeout.
    pub timed_out: bool,
}

/// One interim `1xx` response head observed before a final response head.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InterimHead {
    /// HTTP 1xx status code.
    pub status: u16,
    /// Reason phrase from the status line.
    pub reason: String,
    /// Lowercased response headers in wire order.
    pub headers: Vec<(String, String)>,
}

/// Complete buffered HTTP response returned by [`SplSession::request`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionHttpResponse {
    /// Final HTTP status code.
    pub status: u16,
    /// Reason phrase from the final status line.
    pub reason: String,
    /// Lowercased response headers in wire order.
    pub headers: Vec<(String, String)>,
    /// Decoded response body bytes.
    pub body: Vec<u8>,
    /// Chunked response trailers, if any.
    pub trailers: Vec<(String, String)>,
    /// Any interim `1xx` heads received prior to the final status.
    pub interim_heads: Vec<InterimHead>,
}

/// Ordered events yielded by [`SessionStreamReader::next_event`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionStreamEvent {
    /// One HTTP response head (either interim `1xx` or final).
    Head {
        /// HTTP status code.
        status: u16,
        /// Status reason phrase.
        reason: String,
        /// Lowercased headers in wire order.
        headers: Vec<(String, String)>,
    },
    /// Decoded response body bytes.
    Chunk(Vec<u8>),
    /// Chunked response trailers received before stream close.
    Trailers(Vec<(String, String)>),
    /// Clean response stream completion (`FLAG_CLOSE`).
    Complete,
}

/// Errors produced while reading or writing a streaming mux HTTP exchange.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionStreamError {
    /// Caller violated declared `content_length` (over-write or short `finish_write`).
    InvalidInput(String),
    /// Stream was cancelled locally via [`StreamCancelHandle::cancel`].
    Cancelled,
    /// Remote peer reset this stream with a typed [`PeerResetReason`].
    PeerReset(PeerResetReason),
    /// Response violated HTTP framing rules (stray body on bodyless status, length mismatch, missing head).
    Protocol(String),
    /// Underlying carrier failed with typed termination metadata.
    CarrierFailed(CarrierTermination),
    /// Underlying carrier closed unexpectedly without a more specific failure.
    CarrierClosed,
}

/// Cross-thread handle to cancel an open stream immediately (`FLAG_RESET(RESET_CANCEL)`).
#[derive(Clone)]
pub struct StreamCancelHandle {
    stream_id: u32,
    cancel_tx: mpsc::UnboundedSender<u32>,
    cancelled: Arc<AtomicBool>,
    cancel_watch: Arc<watch::Sender<bool>>,
}

impl StreamCancelHandle {
    /// Cancel this stream immediately, emitting `FLAG_RESET(RESET_CANCEL)` and
    /// waking any blocked reader or writer without lost wakeups.
    pub fn cancel(&self) {
        if !self.cancelled.swap(true, Ordering::SeqCst) {
            let _ = self.cancel_tx.send(self.stream_id);
        }
        let _ = self.cancel_watch.send_replace(true);
    }

    async fn wait_cancelled(&self) {
        let mut rx = self.cancel_watch.subscribe();
        while !*rx.borrow_and_update() {
            if rx.changed().await.is_err() {
                std::future::pending::<()>().await;
            }
        }
    }
}

/// Streaming request-body writer enforcing declared `content_length` and carrier credit backpressure.
pub struct SessionStreamWriter {
    body: Option<BodyTx>,
    content_length: u64,
    sent: u64,
    finished: bool,
    cancel: StreamCancelHandle,
}

impl SessionStreamWriter {
    /// Write `bytes` onto the stream under carrier credit backpressure.
    ///
    /// # Errors
    ///
    /// Returns [`SessionStreamError::InvalidInput`] immediately if cumulative
    /// written bytes would exceed `content_length`, [`SessionStreamError::Cancelled`]
    /// if cancelled, or [`SessionStreamError::CarrierClosed`] if the carrier stopped.
    pub async fn write_chunk(&mut self, bytes: &[u8]) -> Result<(), SessionStreamError> {
        if self.finished {
            return Err(SessionStreamError::InvalidInput(
                "cannot write after finish_write".into(),
            ));
        }
        if self.cancel.cancelled.load(Ordering::SeqCst) {
            return Err(SessionStreamError::Cancelled);
        }
        let Some(new_total) = self.sent.checked_add(bytes.len() as u64) else {
            return Err(SessionStreamError::InvalidInput(
                "write length overflow".into(),
            ));
        };
        if new_total > self.content_length {
            return Err(SessionStreamError::InvalidInput(format!(
                "write of {} bytes exceeds declared content_length {}",
                bytes.len(),
                self.content_length
            )));
        }
        if bytes.is_empty() {
            return Ok(());
        }
        let Some(body) = self.body.as_ref() else {
            return Err(SessionStreamError::CarrierClosed);
        };
        let mut offset = 0usize;
        while offset < bytes.len() {
            let end = (offset + STREAM_WRITE_CHUNK).min(bytes.len());
            let slice = &bytes[offset..end];
            let reservation = tokio::select! {
                biased;
                () = self.cancel.wait_cancelled() => {
                    return Err(SessionStreamError::Cancelled);
                }
                res = body.reserve(slice.len()) => res.map_err(|_| {
                    if self.cancel.cancelled.load(Ordering::SeqCst) {
                        SessionStreamError::Cancelled
                    } else {
                        SessionStreamError::CarrierClosed
                    }
                })?,
            };
            if self.cancel.cancelled.load(Ordering::SeqCst) {
                return Err(SessionStreamError::Cancelled);
            }
            body.send_reserved(reservation, slice.to_vec())
                .await
                .map_err(|_| {
                    if self.cancel.cancelled.load(Ordering::SeqCst) {
                        SessionStreamError::Cancelled
                    } else {
                        SessionStreamError::CarrierClosed
                    }
                })?;
            self.sent += slice.len() as u64;
            offset = end;
        }
        Ok(())
    }

    /// Finish writing the request body.
    ///
    /// # Errors
    ///
    /// Returns [`SessionStreamError::InvalidInput`] and emits
    /// `FLAG_RESET(RESET_CANCEL)` if fewer than `content_length` bytes were written.
    pub fn finish_write(&mut self) -> Result<(), SessionStreamError> {
        if self.finished {
            return Ok(());
        }
        self.finished = true;
        self.body.take();
        if self.sent < self.content_length {
            self.cancel.cancel();
            return Err(SessionStreamError::InvalidInput(format!(
                "short request body: wrote {} of {} declared bytes",
                self.sent, self.content_length
            )));
        }
        Ok(())
    }
}

/// Streaming HTTP response reader with strict HTTP framing enforcement.
pub struct SessionStreamReader {
    method: String,
    rx: StreamRx,
    cancel: StreamCancelHandle,
    last_status: Option<u16>,
    declared_len: Option<u64>,
    received_len: u64,
    terminal: bool,
}

impl SessionStreamReader {
    /// Read the next ordered [`SessionStreamEvent`].
    ///
    /// # Errors
    ///
    /// Returns [`SessionStreamError`] on protocol framing violation, peer reset,
    /// local cancellation, or carrier failure/close.
    #[expect(
        clippy::too_many_lines,
        reason = "stream response framing checks head, bodyless status, length, trailers, and close transitions in one place"
    )]
    pub async fn next_event(&mut self) -> Result<SessionStreamEvent, SessionStreamError> {
        if self.terminal {
            return Ok(SessionStreamEvent::Complete);
        }
        if self.cancel.cancelled.load(Ordering::SeqCst) {
            self.terminal = true;
            return Err(SessionStreamError::Cancelled);
        }

        let item = tokio::select! {
            biased;
            () = self.cancel.wait_cancelled() => {
                self.terminal = true;
                return Err(SessionStreamError::Cancelled);
            }
            next = self.rx.recv_rich() => next,
        };

        let Some(item) = item else {
            self.terminal = true;
            return if self.cancel.cancelled.load(Ordering::SeqCst) {
                Err(SessionStreamError::Cancelled)
            } else {
                Err(SessionStreamError::CarrierClosed)
            };
        };

        match item {
            RichStreamItem::EarlyFinal { head, reason } => {
                self.terminal = true;
                self.last_status = Some(head.status);
                self.declared_len = None;
                if (200..300).contains(&head.status) {
                    return Err(SessionStreamError::Protocol(format!(
                        "illegal early HTTP {} response before request body finished",
                        head.status
                    )));
                }
                Ok(SessionStreamEvent::Head {
                    status: head.status,
                    reason,
                    headers: head.headers,
                })
            }
            RichStreamItem::Head { head, reason } => {
                self.last_status = Some(head.status);
                if head.status >= 200 {
                    let body_permitted =
                        self.method != "HEAD" && http::status_permits_body(head.status);
                    let chunked = head
                        .headers
                        .iter()
                        .any(|(k, _)| k.eq_ignore_ascii_case("transfer-encoding"));
                    self.declared_len = if body_permitted && !chunked {
                        head.headers
                            .iter()
                            .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
                            .and_then(|(_, v)| v.parse::<u64>().ok())
                    } else {
                        None
                    };
                }
                Ok(SessionStreamEvent::Head {
                    status: head.status,
                    reason,
                    headers: head.headers,
                })
            }
            RichStreamItem::Body(bytes) => {
                if let Some(status) = self.last_status
                    && !http::status_permits_body(status)
                    && !bytes.is_empty()
                {
                    self.terminal = true;
                    self.rx.cancel();
                    return Err(SessionStreamError::Protocol(format!(
                        "unexpected body bytes on bodyless HTTP {status}"
                    )));
                }
                if self.method == "HEAD" && !bytes.is_empty() {
                    self.terminal = true;
                    self.rx.cancel();
                    return Err(SessionStreamError::Protocol(
                        "unexpected body bytes on HEAD response".into(),
                    ));
                }
                if let Some(declared) = self.declared_len {
                    let next_len = self.received_len.saturating_add(bytes.len() as u64);
                    if next_len > declared {
                        self.terminal = true;
                        self.rx.cancel();
                        return Err(SessionStreamError::Protocol(format!(
                            "response body exceeded declared content-length {declared}"
                        )));
                    }
                    self.received_len = next_len;
                }
                Ok(SessionStreamEvent::Chunk(bytes))
            }
            RichStreamItem::Trailers(trailers) => Ok(SessionStreamEvent::Trailers(trailers)),
            RichStreamItem::Close => {
                self.terminal = true;
                if self.last_status.is_none() {
                    return Err(SessionStreamError::Protocol(
                        "stream closed before response head".into(),
                    ));
                }
                if let Some(declared) = self.declared_len
                    && self.received_len != declared
                {
                    return Err(SessionStreamError::Protocol(format!(
                        "response body truncated: got {} of {declared} bytes",
                        self.received_len
                    )));
                }
                Ok(SessionStreamEvent::Complete)
            }
            RichStreamItem::PeerReset(reason) => {
                self.terminal = true;
                Err(SessionStreamError::PeerReset(reason))
            }
            RichStreamItem::CarrierFailed(term) => {
                self.terminal = true;
                Err(SessionStreamError::CarrierFailed(term))
            }
            RichStreamItem::Eof => {
                self.terminal = true;
                if self.cancel.cancelled.load(Ordering::SeqCst) {
                    Err(SessionStreamError::Cancelled)
                } else {
                    Err(SessionStreamError::CarrierClosed)
                }
            }
        }
    }
}

#[derive(Default, Clone)]
struct LastDialState {
    dial_succeeded: bool,
    attempts_count: usize,
    route: Option<SelectedPath>,
    endpoint: Option<String>,
    relay_ws_close: Option<u16>,
    relay_upgrade_status: Option<u16>,
    unknown_journal: Option<UnknownJournal>,
}

mod native;
pub use native::{NativeProof, NativeRoute, NativeSlot};

enum Source {
    Legacy(Arc<TransportClient>),
    Keyed(Box<native::Owner>),
}

struct EventQueue {
    items: StdMutex<VecDeque<SessionEvent>>,
    closed: AtomicBool,
    notify: Notify,
}

impl EventQueue {
    fn new() -> Self {
        Self {
            items: StdMutex::new(VecDeque::new()),
            closed: AtomicBool::new(false),
            notify: Notify::new(),
        }
    }
}

/// Outcome of [`SplSession::wait_events`].
///
/// Continue calling while `!events.is_empty()` to drain trailing events after
/// shutdown; stop without sleeping once `events.is_empty() && closed`.
#[derive(Debug)]
pub struct EventBatch {
    /// Drained events in FIFO order (at most the requested `max`).
    pub events: Vec<SessionEvent>,
    /// `true` once [`SplSession::shutdown`] has closed the session and no new
    /// events will be produced.
    pub closed: bool,
}

struct SessionCarrierOpener {
    source: Source,
    events: Arc<EventQueue>,
    last_dial: Arc<StdMutex<LastDialState>>,
}

impl CarrierOpener for SessionCarrierOpener {
    fn proxy_headers(
        &self,
        upstream_headers: &[(String, String)],
    ) -> Result<Vec<(String, String)>, TransportError> {
        match &self.source {
            Source::Legacy(_) => Ok(upstream_headers.to_vec()),
            Source::Keyed(owner) => owner.headers(upstream_headers),
        }
    }

    fn dial_carrier(
        &self,
    ) -> Pin<Box<dyn Future<Output = Result<DialedCarrier, TransportError>> + Send + '_>> {
        Box::pin(async move {
            let result = match &self.source {
                Source::Legacy(client) => Box::pin(client.dial_carrier_with_meta()).await,
                Source::Keyed(owner) => owner.dial().await,
            };
            match result {
                Ok((carrier, meta)) => {
                    let attempts_count = meta.attempts.len();
                    for attempt in meta.attempts {
                        push_event(&self.events, SessionEvent::AttemptEvent(attempt));
                    }
                    let mut state = self
                        .last_dial
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    state.dial_succeeded = true;
                    state.attempts_count = attempts_count;
                    state.route = Some(meta.route);
                    state.endpoint = meta.endpoint;
                    state.relay_ws_close = None;
                    state.relay_upgrade_status = None;
                    state.unknown_journal = None;
                    Ok(carrier)
                }
                Err(failure) => {
                    let attempts_count = failure.attempts.len();
                    for attempt in failure.attempts {
                        push_event(&self.events, SessionEvent::AttemptEvent(attempt));
                    }
                    let unknown = match &failure.error {
                        TransportError::UnknownJournal(u) => Some(u.clone()),
                        _ => None,
                    };
                    if let Some(u) = &unknown {
                        push_event(&self.events, SessionEvent::UnknownJournal(u.clone()));
                    }
                    let mut state = self
                        .last_dial
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    state.dial_succeeded = false;
                    state.attempts_count = attempts_count;
                    state.relay_ws_close = failure.relay_close;
                    state.relay_upgrade_status = failure.relay_status;
                    state.unknown_journal = unknown;
                    Err(failure.error)
                }
            }
        })
    }
}

fn push_event(queue: &Arc<EventQueue>, event: SessionEvent) {
    let mut guard = queue
        .items
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if guard.len() >= MAX_QUEUED_EVENTS {
        guard.pop_front();
    }
    guard.push_back(event);
    drop(guard);
    queue.notify.notify_waiters();
}

/// Persistent client session shared by Android, macOS, and iOS adapters.
pub struct SplSession {
    opener: Arc<SessionCarrierOpener>,
    carrier: Arc<MuxCarrier>,
    bridge: Mutex<Option<JournalBridgeHandle>>,
    bridge_port: Arc<std::sync::atomic::AtomicU16>,
    events: Arc<EventQueue>,
    last_dial: Arc<StdMutex<LastDialState>>,
    direct_verdict_timeout: Duration,
    relay_verdict_timeout: Duration,
}

impl SplSession {
    /// Construct a new persistent session over `client`.
    #[must_use]
    pub fn new(client: Arc<TransportClient>, config: SessionConfig) -> Self {
        Self::with_source(Source::Legacy(client), config)
    }

    /// Create an exclusively keyed session. The caller owns one current
    /// generation and must connect successfully before publishing a handle.
    pub fn new_keyed(id: [u8; 16], slot: Arc<dyn NativeSlot>, options: crate::DialOptions) -> Self {
        Self::with_source(
            Source::Keyed(Box::new(native::Owner::new(id, slot, options))),
            SessionConfig::default(),
        )
    }

    /// Create an exclusively keyed session seeded with a single already-loaded
    /// [`NativeProof`] for the first dial attempt (avoiding a duplicate
    /// [`NativeSlot::proof`] call). Subsequent reconnects reload via `slot`.
    pub fn new_keyed_with_proof(
        proof: NativeProof,
        slot: Arc<dyn NativeSlot>,
        options: crate::DialOptions,
    ) -> Self {
        Self::with_source(
            Source::Keyed(Box::new(native::Owner::with_initial_proof(
                proof, slot, options,
            ))),
            SessionConfig::default(),
        )
    }

    /// Discovery and credential replacement belong to legacy sessions only.
    pub fn is_keyed(&self) -> bool {
        matches!(self.opener.source, Source::Keyed(_))
    }

    fn check_slot(&self) -> Result<(), SessionError> {
        if let Source::Keyed(owner) = &self.opener.source {
            owner
                .check()
                .map_err(|error| self.session_error_from_transport(&error))?;
        }
        Ok(())
    }

    fn with_source(source: Source, config: SessionConfig) -> Self {
        let events = Arc::new(EventQueue::new());
        let last_dial = Arc::new(StdMutex::new(LastDialState::default()));
        let opener = Arc::new(SessionCarrierOpener {
            source,
            events: events.clone(),
            last_dial: last_dial.clone(),
        });
        let (initial_refusals, now_unix_ms) = config
            .initial_refusals
            .map_or((None, 0), |(state, now)| (Some(state), now));
        let status = new_status_with_refusals(initial_refusals, now_unix_ms);

        let sink_events = events.clone();
        let sink_status = status.clone();
        let event_sink = Arc::new(move |ev: CarrierObserverEvent| match ev {
            CarrierObserverEvent::PeerStreamReset { stream_id, reason } => {
                push_event(
                    &sink_events,
                    SessionEvent::PeerStreamReset { stream_id, reason },
                );
            }
            CarrierObserverEvent::CarrierTerminated(_term) => {
                let snapshot = crate::journal_bridge::lock_status(&sink_status).snapshot;
                if snapshot.carrier_live {
                    return;
                }
                push_event(
                    &sink_events,
                    SessionEvent::StateChanged {
                        connected: false,
                        route: None,
                        endpoint: None,
                        terminal_reason: snapshot.terminal_reason,
                    },
                );
            }
        });

        let carrier = Arc::new(MuxCarrier::with_options(
            opener.clone(),
            MuxCarrierOptions {
                keepalive: config.keepalive,
                no_redial_on_drop: config.no_redial_on_drop,
                streaming_session: true,
                event_sink: Some(event_sink),
            },
            status,
        ));
        Self {
            opener,
            carrier,
            bridge: Mutex::new(None),
            bridge_port: Arc::new(std::sync::atomic::AtomicU16::new(0)),
            events,
            last_dial,
            direct_verdict_timeout: config.direct_verdict_timeout,
            relay_verdict_timeout: config.relay_verdict_timeout,
        }
    }

    /// Dial a carrier and verify acceptance via one bounded stream-0 verdict `PING`/`PONG`.
    ///
    /// # Errors
    ///
    /// Returns [`SessionError`] with exact alert code, outer relay status/close,
    /// unknown journal sighting, or timeout details.
    pub async fn connect(
        &self,
        verdict_timeout_override: Option<Duration>,
    ) -> Result<SessionConnectInfo, SessionError> {
        self.check_slot()?;
        let direct_t = verdict_timeout_override.unwrap_or(self.direct_verdict_timeout);
        let relay_t = verdict_timeout_override.unwrap_or(self.relay_verdict_timeout);
        match self.carrier.connect_and_verify(direct_t, relay_t).await {
            Ok(route) => {
                self.check_slot()?;
                let endpoint = self
                    .last_dial
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .endpoint
                    .clone();
                push_event(
                    &self.events,
                    SessionEvent::StateChanged {
                        connected: true,
                        route: Some(route),
                        endpoint: endpoint.clone(),
                        terminal_reason: None,
                    },
                );
                Ok(SessionConnectInfo { route, endpoint })
            }
            Err(failure) => {
                if failure.verdict_probed && !self.carrier.is_shut_down() {
                    self.emit_verdict_failure_attempt(failure.termination);
                }
                Err(self.session_error_from_termination(failure.termination))
            }
        }
    }

    /// Tear down any active carrier and establish a fresh verified carrier.
    ///
    /// # Errors
    ///
    /// Returns [`SessionError`] if reconnecting fails.
    pub async fn request_reconnect(
        &self,
        verdict_timeout_override: Option<Duration>,
    ) -> Result<SessionConnectInfo, SessionError> {
        self.check_slot()?;
        let direct_t = verdict_timeout_override.unwrap_or(self.direct_verdict_timeout);
        let relay_t = verdict_timeout_override.unwrap_or(self.relay_verdict_timeout);
        match self.carrier.reconnect_and_verify(direct_t, relay_t).await {
            Ok(route) => {
                self.check_slot()?;
                let endpoint = self
                    .last_dial
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .endpoint
                    .clone();
                push_event(
                    &self.events,
                    SessionEvent::StateChanged {
                        connected: true,
                        route: Some(route),
                        endpoint: endpoint.clone(),
                        terminal_reason: None,
                    },
                );
                Ok(SessionConnectInfo { route, endpoint })
            }
            Err(failure) => {
                if failure.verdict_probed && !self.carrier.is_shut_down() {
                    self.emit_verdict_failure_attempt(failure.termination);
                }
                Err(self.session_error_from_termination(failure.termination))
            }
        }
    }

    fn emit_verdict_failure_attempt(&self, term: CarrierTermination) {
        let (ordinal, route, endpoint) = {
            let dial = self
                .last_dial
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if !dial.dial_succeeded {
                return;
            }
            let route_str = match dial.route {
                Some(SelectedPath::Relay) => "relay",
                Some(SelectedPath::Direct) | None => "direct",
            };
            (dial.attempts_count, route_str, dial.endpoint.clone())
        };
        let failure_class = match term.failure {
            HandshakeFailure::TlsAccessDenied => "tls_access_denied",
            HandshakeFailure::TlsCertificateUnknown => "tls_certificate_unknown",
            HandshakeFailure::TlsRefused => "tls_refused",
            HandshakeFailure::UnknownJournal => "unknown_journal",
            HandshakeFailure::Unreachable => {
                if term.timed_out {
                    "timed_out"
                } else {
                    "unreachable"
                }
            }
        };
        push_event(
            &self.events,
            SessionEvent::AttemptEvent(DialAttemptRecord {
                ordinal,
                route,
                endpoint,
                phase: "verdict",
                failure_class: Some(failure_class.to_string()),
                alert_code: term.alert_code,
                relay_close: term.relay_ws_close,
                relay_status: term.relay_upgrade_status,
            }),
        );
    }

    fn emit_direct_verdict_attempt(
        &self,
        ordinal: usize,
        endpoint: Option<String>,
        failure_class: &'static str,
        alert_code: Option<u8>,
    ) {
        push_event(
            &self.events,
            SessionEvent::AttemptEvent(DialAttemptRecord {
                ordinal,
                route: "direct",
                endpoint,
                phase: "verdict",
                failure_class: Some(failure_class.to_string()),
                alert_code,
                relay_close: None,
                relay_status: None,
            }),
        );
    }

    fn emit_terminal_state_change(&self, reason: HandshakeStop) {
        push_event(
            &self.events,
            SessionEvent::StateChanged {
                connected: false,
                route: None,
                endpoint: None,
                terminal_reason: Some(reason),
            },
        );
    }

    fn finish_upgrade_verdict(
        &self,
        verdict: UpgradeVerdict,
        endpoint: Option<String>,
        verdict_ordinal: usize,
    ) -> SessionUpgradeResult {
        match verdict {
            UpgradeVerdict::Upgraded => {
                {
                    let mut dial = self
                        .last_dial
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    dial.route = Some(SelectedPath::Direct);
                    dial.endpoint.clone_from(&endpoint);
                }
                push_event(
                    &self.events,
                    SessionEvent::StateChanged {
                        connected: true,
                        route: Some(SelectedPath::Direct),
                        endpoint: endpoint.clone(),
                        terminal_reason: None,
                    },
                );
                SessionUpgradeResult::Upgraded { endpoint }
            }
            UpgradeVerdict::Unreachable => {
                if !self.carrier.is_shut_down() {
                    self.emit_direct_verdict_attempt(
                        verdict_ordinal,
                        endpoint,
                        "unreachable",
                        None,
                    );
                }
                SessionUpgradeResult::Unreachable
            }
            UpgradeVerdict::CertificateUnknown => {
                self.emit_direct_verdict_attempt(
                    verdict_ordinal,
                    endpoint,
                    "tls_certificate_unknown",
                    Some(46),
                );
                SessionUpgradeResult::CertificateUnknown
            }
            UpgradeVerdict::Refused {
                alert_code,
                stopped,
            } => {
                self.emit_direct_verdict_attempt(
                    verdict_ordinal,
                    endpoint,
                    "tls_refused",
                    alert_code,
                );
                if let Some(reason) = stopped {
                    self.emit_terminal_state_change(reason);
                }
                SessionUpgradeResult::Refused {
                    alert_code,
                    stopped,
                }
            }
            UpgradeVerdict::AccessDenied => {
                self.emit_direct_verdict_attempt(
                    verdict_ordinal,
                    endpoint,
                    "tls_access_denied",
                    Some(49),
                );
                self.emit_terminal_state_change(HandshakeStop::TlsAccessDenied);
                SessionUpgradeResult::AccessDenied
            }
        }
    }

    /// Attempt to upgrade a live relay session onto a direct endpoint while
    /// keeping the relay carrier undisturbed on unreachable, `UnknownJournal`,
    /// `46`, or non-terminal refusal outcomes.
    pub async fn request_upgrade(
        &self,
        verdict_timeout_override: Option<Duration>,
    ) -> SessionUpgradeResult {
        let Source::Legacy(client) = &self.opener.source else {
            return SessionUpgradeResult::Unreachable;
        };
        if self.carrier.is_shut_down() {
            return SessionUpgradeResult::Unreachable;
        }
        {
            let status = crate::journal_bridge::lock_status(self.carrier.status()).snapshot;
            if let Some(stop) = status.terminal_reason {
                return match stop {
                    HandshakeStop::TlsAccessDenied => SessionUpgradeResult::AccessDenied,
                    HandshakeStop::RefusalsExhausted => SessionUpgradeResult::Refused {
                        alert_code: None,
                        stopped: Some(HandshakeStop::RefusalsExhausted),
                    },
                };
            }
            let current_route = self
                .last_dial
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .route;
            if status.carrier_live && current_route == Some(SelectedPath::Direct) {
                return SessionUpgradeResult::AlreadyDirect;
            }
        }
        let (dialed, meta) = match client.dial_direct_only_with_meta().await {
            Ok(ok) => ok,
            Err(failure) => {
                if !self.carrier.is_shut_down() {
                    for attempt in failure.attempts {
                        push_event(&self.events, SessionEvent::AttemptEvent(attempt));
                    }
                    if let TransportError::UnknownJournal(unknown) = failure.error {
                        push_event(&self.events, SessionEvent::UnknownJournal(unknown.clone()));
                        return SessionUpgradeResult::UnknownJournal(unknown);
                    }
                }
                return SessionUpgradeResult::Unreachable;
            }
        };
        if self.carrier.is_shut_down() {
            drop(dialed);
            return SessionUpgradeResult::Unreachable;
        }
        let verdict_ordinal = meta.attempts.len();
        for attempt in meta.attempts {
            push_event(&self.events, SessionEvent::AttemptEvent(attempt));
        }
        let timeout = verdict_timeout_override.unwrap_or(self.direct_verdict_timeout);
        let verdict = self
            .carrier
            .upgrade_with_dialed_carrier(dialed, timeout)
            .await;
        self.finish_upgrade_verdict(verdict, meta.endpoint, verdict_ordinal)
    }

    /// Update live direct endpoints in place without recreating the mTLS client config.
    pub fn update_endpoints(&self, endpoints: Vec<EndpointAddr>) {
        if let Source::Legacy(client) = &self.opener.source {
            client.update_endpoints(endpoints);
        }
    }

    /// Update live relay origin and/or device token in place (enforcing strict HTTPS pre-dial).
    ///
    /// # Errors
    ///
    /// Returns [`TransportError::PairLink`] when strict HTTPS rejects `relay_origin`.
    pub async fn update_relay(
        &self,
        relay_origin: Option<String>,
        device_token: Option<String>,
    ) -> Result<(), TransportError> {
        let Source::Legacy(client) = &self.opener.source else {
            return Err(native::unavailable());
        };
        client.update_relay(relay_origin, device_token).await
    }

    /// Update keepalive cadence dynamically on the live carrier and across future reconnects.
    pub async fn set_keepalive(&self, policy: KeepalivePolicy) {
        self.carrier.set_keepalive(policy).await;
    }

    /// Attach a loopback HTTP proxy to this session's existing [`MuxCarrier`]
    /// (`owns_carrier: false`, zero second carrier dial).
    ///
    /// # Errors
    ///
    /// Returns [`BridgeStartError`] on capability RNG or loopback bind failure.
    pub async fn start_bridge(
        &self,
        config: SessionBridgeConfig,
    ) -> Result<LoopbackBinding, BridgeStartError> {
        self.attach_bridge(config, None).await
    }

    /// Serve a reserved loopback address until this bridge stops.
    ///
    /// # Errors
    ///
    /// Fails if either side already serves a bridge, the capability gate
    /// is disabled, the address was released or the first bind fails.
    pub async fn start_reserved_bridge(
        &self,
        config: SessionBridgeConfig,
        reservation: &LoopbackReservation,
    ) -> Result<LoopbackBinding, BridgeStartError> {
        self.attach_bridge(config, Some(reservation)).await
    }

    async fn attach_bridge(
        &self,
        config: SessionBridgeConfig,
        reservation: Option<&LoopbackReservation>,
    ) -> Result<LoopbackBinding, BridgeStartError> {
        let mut slot = self.bridge.lock().await;
        if reservation.is_some() && slot.is_some() {
            return Err(BridgeStartError::Bind(std::io::ErrorKind::AddrInUse.into()));
        }
        if self.carrier.is_shut_down() {
            return Err(BridgeStartError::Bind(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "session shut down",
            )));
        }
        if let Some(existing) = slot.take() {
            let _ = existing.shutdown_and_wait().await;
            self.bridge_port.store(0, Ordering::SeqCst);
        }
        let mut policy = BridgePolicy {
            port: config.port,
            capability_gate: config.capability_gate,
            ..BridgePolicy::default()
        };
        if config.stream_all_responses {
            policy.stream_response = Arc::new(|_| true);
        }
        let bridge_config = JournalBridgeConfig {
            opener: self.opener.clone(),
            bridge_names: config.bridge_names,
            endpoint_hosts: config.endpoint_hosts,
            policy,
        };
        let extensions = BridgeExtensions {
            preferred_port_fallback: config.preferred_port_fallback,
            preferred_port_retry_ms: config.preferred_port_retry_ms,
            fixed_capability: config.fixed_capability,
            disable_bootstrap: config.disable_bootstrap,
            refusal_header_name: config.refusal_header_name,
            max_request_body_bytes_u64: Some(config.max_request_body_bytes),
            initial_refusals: None,
            keepalive: None,
        };
        let handle = start_with_extensions_on_carrier(
            bridge_config,
            extensions,
            self.carrier.clone(),
            false,
            reservation,
        )
        .await?;
        if self.carrier.is_shut_down() {
            let _ = handle.shutdown_and_wait().await;
            self.bridge_port.store(0, Ordering::SeqCst);
            return Err(BridgeStartError::Bind(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "session shut down",
            )));
        }
        let binding = handle.binding();
        self.bridge_port.store(binding.port, Ordering::SeqCst);
        *slot = Some(handle);
        Ok(binding)
    }

    /// Synchronously stop ONLY the attached loopback proxy listener and local
    /// connections without tearing down this session's [`MuxCarrier`].
    pub async fn stop_bridge(&self) -> Option<JournalBridgeStatus> {
        let handle = self.bridge.lock().await.take()?;
        let status = handle.shutdown_and_wait().await;
        self.bridge_port.store(0, Ordering::SeqCst);
        Some(status)
    }

    /// Open a streaming mux HTTP request over this session's carrier.
    ///
    /// # Errors
    ///
    /// Returns [`SessionError`] when the carrier cannot be opened or is stopped/poisoned.
    pub async fn open_stream(
        &self,
        method: &str,
        path: &str,
        headers: &[(String, String)],
        content_length: u64,
        omit_default_accept: bool,
    ) -> Result<
        (
            u32,
            SessionStreamWriter,
            SessionStreamReader,
            StreamCancelHandle,
        ),
        SessionError,
    > {
        let OpenedStream { body, response } = self
            .carrier
            .open_stream_u64(method, path, headers, content_length, omit_default_accept)
            .await
            .map_err(|error| self.session_error_from_transport(&error))?;
        let stream_id = response.stream_id();
        let (cancel_watch, _) = watch::channel(false);
        let cancel = StreamCancelHandle {
            stream_id,
            cancel_tx: response.cancel_sender(),
            cancelled: Arc::new(AtomicBool::new(false)),
            cancel_watch: Arc::new(cancel_watch),
        };
        let writer = SessionStreamWriter {
            body: Some(body),
            content_length,
            sent: 0,
            finished: false,
            cancel: cancel.clone(),
        };
        let reader = SessionStreamReader {
            method: method.to_string(),
            rx: response,
            cancel: cancel.clone(),
            last_status: None,
            declared_len: None,
            received_len: 0,
            terminal: false,
        };
        Ok((stream_id, writer, reader, cancel))
    }

    /// Execute one buffered HTTP request over this persistent session's carrier
    /// with strict HTTP framing enforcement.
    ///
    /// # Errors
    ///
    /// Returns [`SessionError`] on carrier failure, framing violation, peer
    /// reset, or response body exceeding `max_response_bytes`.
    pub async fn request(
        &self,
        method: &str,
        path: &str,
        headers: &[(String, String)],
        body: &[u8],
        max_response_bytes: usize,
        omit_default_accept: bool,
    ) -> Result<SessionHttpResponse, SessionError> {
        let (_sid, mut writer, mut reader, cancel) = self
            .open_stream(
                method,
                path,
                headers,
                body.len() as u64,
                omit_default_accept,
            )
            .await?;

        let write_fut = async {
            if !body.is_empty() {
                writer.write_chunk(body).await?;
            }
            writer.finish_write()
        };

        let read_fut = async {
            let mut status = 0u16;
            let mut reason = String::new();
            let mut resp_headers = Vec::new();
            let mut resp_body = Vec::new();
            let mut trailers = Vec::new();
            let mut interim_heads = Vec::new();
            let mut saw_head = false;
            loop {
                match reader.next_event().await? {
                    SessionStreamEvent::Head {
                        status: s,
                        reason: r,
                        headers: h,
                    } => {
                        if (100..=199).contains(&s) {
                            interim_heads.push(InterimHead {
                                status: s,
                                reason: r.clone(),
                                headers: h.clone(),
                            });
                        }
                        status = s;
                        reason = r;
                        resp_headers = h;
                        saw_head = true;
                    }
                    SessionStreamEvent::Chunk(chunk) => {
                        if resp_body.len().saturating_add(chunk.len()) > max_response_bytes {
                            cancel.cancel();
                            return Err(SessionStreamError::Protocol(
                                "response exceeded max_response_bytes".into(),
                            ));
                        }
                        resp_body.extend_from_slice(&chunk);
                    }
                    SessionStreamEvent::Trailers(t) => trailers.extend(t),
                    SessionStreamEvent::Complete => {
                        if !saw_head {
                            return Err(SessionStreamError::Protocol(
                                "response completed without status head".into(),
                            ));
                        }
                        return Ok(SessionHttpResponse {
                            status,
                            reason,
                            headers: resp_headers,
                            body: resp_body,
                            trailers,
                            interim_heads,
                        });
                    }
                }
            }
        };

        let (write_res, read_res) = tokio::join!(write_fut, read_fut);
        match read_res {
            Ok(response) => Ok(response),
            Err(read_err) => {
                if let Err(write_err) = write_res
                    && matches!(read_err, SessionStreamError::CarrierClosed)
                {
                    return Err(self.session_error_from_stream_error(write_err));
                }
                Err(self.session_error_from_stream_error(read_err))
            }
        }
    }

    /// Whether this session is poisoned (stopped, shut down, or carrier torn down after connect).
    #[must_use]
    pub fn is_poisoned(&self) -> bool {
        self.carrier.is_poisoned()
    }

    /// Monotonic inbound carrier read activity counter.
    #[must_use]
    pub fn inbound_activity(&self) -> u64 {
        self.carrier.inbound_activity()
    }

    /// Whether an in-flight stream is actively transferring within `quiet` or
    /// still within `pending_limit`.
    #[must_use]
    pub fn is_transferring(&self, quiet: Duration, pending_limit: Duration) -> bool {
        self.carrier.is_transferring(quiet, pending_limit)
    }

    /// Drain up to `max` queued [`SessionEvent`]s without blocking. Remains
    /// drainable after [`Self::shutdown`] right up until the session is dropped.
    #[must_use]
    pub fn poll_events(&self, max: usize) -> Vec<SessionEvent> {
        let mut guard = self
            .events
            .items
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let take = max.min(guard.len());
        guard.drain(..take).collect()
    }

    fn drain_events_batch(&self, max: usize) -> EventBatch {
        // Read `closed` (Acquire) before draining `items` so any `push_event`
        // sequenced-before `shutdown()`'s Release store is visible before
        // returning `events: [], closed: true`.
        let closed = self.events.closed.load(Ordering::Acquire);
        let events = self.poll_events(max);
        EventBatch { events, closed }
    }

    /// Wait up to `timeout` for up to `max` queued [`SessionEvent`]s, returning
    /// immediately when events are already queued, when `max == 0` (without
    /// draining), or once [`Self::shutdown`] has closed the session.
    ///
    /// Uses `checked_add` so large timeouts such as `Duration::MAX` or
    /// `Duration::from_millis(u64::MAX)` wait unboundedly without overflowing.
    /// Continue calling while `!batch.events.is_empty()`; stop without sleeping
    /// once `batch.events.is_empty() && batch.closed`.
    pub async fn wait_events(&self, max: usize, timeout: Duration) -> EventBatch {
        if max == 0 {
            return EventBatch {
                events: Vec::new(),
                closed: self.events.closed.load(Ordering::Acquire),
            };
        }
        let deadline = Instant::now().checked_add(timeout);
        loop {
            let notified = self.events.notify.notified();
            tokio::pin!(notified);
            // Register before reading `closed`/queue so concurrent push_event or
            // shutdown cannot slip between the check and the await.
            notified.as_mut().enable();
            let batch = self.drain_events_batch(max);
            if !batch.events.is_empty() || batch.closed {
                return batch;
            }
            match deadline {
                Some(end) => {
                    let Some(remaining) = end.checked_duration_since(Instant::now()) else {
                        return self.drain_events_batch(max);
                    };
                    if tokio::time::timeout(remaining, notified).await.is_err() {
                        return self.drain_events_batch(max);
                    }
                }
                None => notified.await,
            }
        }
    }

    /// Return a coherent status snapshot including persisted refusal state at `now_unix_ms`.
    #[must_use]
    pub fn status(&self, now_unix_ms: i64) -> SessionStatus {
        let bridge_snapshot = crate::journal_bridge::lock_status(self.carrier.status()).snapshot;
        let refusals = persisted_refusal_state(self.carrier.status(), now_unix_ms);
        let dial = self
            .last_dial
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let port = self.bridge_port.load(Ordering::SeqCst);
        SessionStatus {
            connected: bridge_snapshot.carrier_live,
            route: bridge_snapshot.carrier_live.then_some(dial.route).flatten(),
            endpoint: bridge_snapshot
                .carrier_live
                .then_some(dial.endpoint)
                .flatten(),
            inbound_activity: self.carrier.inbound_activity(),
            is_poisoned: self.carrier.is_poisoned(),
            refusals,
            last_failure: bridge_snapshot.last_failure,
            stats: self.carrier.stats().snapshot(),
            bridge_port: (port != 0).then_some(port),
            unknown_journals: match &self.opener.source {
                Source::Legacy(client) => client.unknown_journals(),
                Source::Keyed(_) => Vec::new(),
            },
        }
    }

    /// Stop any attached bridge and tear down all active and draining carriers.
    /// Leaves the event queue intact so callers may drain trailing events via
    /// [`Self::poll_events`] before dropping the session.
    pub async fn shutdown(&self) {
        if let Source::Keyed(owner) = &self.opener.source {
            owner.shutdown().await;
        }
        self.carrier.shutdown().await;
        let _ = self.stop_bridge().await;
        self.events.closed.store(true, Ordering::Release);
        self.events.notify.notify_waiters();
    }

    fn session_error_from_termination(&self, term: CarrierTermination) -> SessionError {
        let dial = self
            .last_dial
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let relay_ws_close = term.relay_ws_close.or_else(|| {
            term.relay_error
                .is_some()
                .then_some(dial.relay_ws_close)
                .flatten()
        });
        let relay_upgrade_status = term.relay_upgrade_status.or_else(|| {
            term.relay_error
                .is_some()
                .then_some(dial.relay_upgrade_status)
                .flatten()
        });
        let code = if term.timed_out {
            "timed_out".to_string()
        } else if let Some(relay) = term.relay_error {
            crate::transport_error_code(&TransportError::Relay(relay))
        } else {
            match term.failure {
                HandshakeFailure::TlsAccessDenied => "tls_access_denied".to_string(),
                HandshakeFailure::TlsCertificateUnknown => "tls_certificate_unknown".to_string(),
                HandshakeFailure::TlsRefused => "tls_refused".to_string(),
                HandshakeFailure::UnknownJournal => "unknown_journal".to_string(),
                HandshakeFailure::Unreachable => "unreachable".to_string(),
            }
        };
        let message = if term.timed_out {
            "carrier verdict timed out".to_string()
        } else if let Some(relay) = term.relay_error {
            format!("relay error: {relay}")
        } else {
            format!("carrier failure: {code}")
        };
        SessionError {
            code,
            message,
            failure: term.failure,
            alert_code: term.alert_code,
            relay_error: term.relay_error,
            relay_ws_close,
            relay_upgrade_status,
            unknown_journal: (term.failure == HandshakeFailure::UnknownJournal)
                .then_some(dial.unknown_journal)
                .flatten(),
            peer_reset_reason: None,
            timed_out: term.timed_out,
        }
    }

    fn session_error_from_transport(&self, error: &TransportError) -> SessionError {
        let generic_closure = matches!(error, TransportError::Io(_) | TransportError::Mux(_));
        let carrier_live = crate::journal_bridge::lock_status(self.carrier.status())
            .snapshot
            .carrier_live;
        if generic_closure
            && !carrier_live
            && let Some(term) = self.carrier.last_termination()
            && (term.alert_code.is_some() || term.relay_error.is_some() || term.timed_out)
        {
            return self.session_error_from_termination(term);
        }
        let dial = self
            .last_dial
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let (relay_error, unknown_journal, timed_out) = match error {
            TransportError::Relay(r) => (Some(*r), None, matches!(r, RelayError::Stalled)),
            TransportError::UnknownJournal(u) => (None, Some(u.clone()), false),
            TransportError::Io(io_err) => {
                (None, None, io_err.kind() == std::io::ErrorKind::TimedOut)
            }
            _ => (None, None, false),
        };
        SessionError {
            code: crate::transport_error_code(error),
            message: error.to_string(),
            failure: HandshakeFailure::classify(error),
            alert_code: match error {
                TransportError::TlsAccessDenied => Some(49),
                TransportError::TlsCertificateUnknown => Some(46),
                TransportError::Io(io_err) => crate::tls_alert_code(io_err),
                _ => None,
            },
            relay_error,
            relay_ws_close: relay_error
                .is_some()
                .then_some(dial.relay_ws_close)
                .flatten(),
            relay_upgrade_status: relay_error
                .is_some()
                .then_some(dial.relay_upgrade_status)
                .flatten(),
            unknown_journal,
            peer_reset_reason: None,
            timed_out,
        }
    }

    fn session_error_from_stream_error(&self, error: SessionStreamError) -> SessionError {
        match error {
            SessionStreamError::InvalidInput(msg) => SessionError {
                code: "invalid_input".into(),
                message: msg,
                failure: HandshakeFailure::Unreachable,
                alert_code: None,
                relay_error: None,
                relay_ws_close: None,
                relay_upgrade_status: None,
                unknown_journal: None,
                peer_reset_reason: None,
                timed_out: false,
            },
            SessionStreamError::Cancelled => SessionError {
                code: "cancelled".into(),
                message: "stream cancelled".into(),
                failure: HandshakeFailure::Unreachable,
                alert_code: None,
                relay_error: None,
                relay_ws_close: None,
                relay_upgrade_status: None,
                unknown_journal: None,
                peer_reset_reason: None,
                timed_out: false,
            },
            SessionStreamError::PeerReset(reason) => SessionError {
                code: "peer_reset".into(),
                message: format!("peer reset stream: {reason:?}"),
                failure: HandshakeFailure::Unreachable,
                alert_code: None,
                relay_error: None,
                relay_ws_close: None,
                relay_upgrade_status: None,
                unknown_journal: None,
                peer_reset_reason: Some(reason),
                timed_out: false,
            },
            SessionStreamError::Protocol(msg) => SessionError {
                code: "protocol".into(),
                message: msg,
                failure: HandshakeFailure::Unreachable,
                alert_code: None,
                relay_error: None,
                relay_ws_close: None,
                relay_upgrade_status: None,
                unknown_journal: None,
                peer_reset_reason: None,
                timed_out: false,
            },
            SessionStreamError::CarrierFailed(term) => self.session_error_from_termination(term),
            SessionStreamError::CarrierClosed => {
                if let Some(term) = self.carrier.last_termination() {
                    self.session_error_from_termination(term)
                } else {
                    SessionError {
                        code: "carrier_closed".into(),
                        message: "carrier closed".into(),
                        failure: HandshakeFailure::Unreachable,
                        alert_code: None,
                        relay_error: None,
                        relay_ws_close: None,
                        relay_upgrade_status: None,
                        unknown_journal: None,
                        peer_reset_reason: None,
                        timed_out: false,
                    }
                }
            }
        }
    }
}

#[cfg(test)]
#[expect(
    clippy::unwrap_used,
    reason = "unit tests assert deterministic virtual-time verdict and single-leg invariants"
)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use rcgen::{
        BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, KeyPair,
        KeyUsagePurpose, PKCS_ECDSA_P256_SHA256,
    };
    use rustls::ServerConfig;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;

    use super::*;
    use crate::client::ClientDialPolicy;
    use crate::credential::Credential;

    fn test_mtls_pair() -> (Credential, Arc<ServerConfig>) {
        let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::DigitalSignature,
        ];
        let ca = ca_params.self_signed(&ca_key).unwrap();
        let ca_der = CertificateDer::from(ca.der().to_vec());
        let ca_fp_prefix = spl_core::ca::sha256(ca_der.as_ref())[..16].to_vec();

        let srv_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let mut srv_params = CertificateParams::new(vec!["spl.local".to_string()]).unwrap();
        srv_params
            .extended_key_usages
            .push(ExtendedKeyUsagePurpose::ServerAuth);
        let srv_cert = srv_params.signed_by(&srv_key, &ca, &ca_key).unwrap();

        let cli_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let mut cli_params = CertificateParams::new(vec!["device".to_string()]).unwrap();
        cli_params
            .extended_key_usages
            .push(ExtendedKeyUsagePurpose::ClientAuth);
        let cli_cert = cli_params.signed_by(&cli_key, &ca, &ca_key).unwrap();

        let server_cfg = Arc::new(
            ServerConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(srv_cert.der().to_vec()), ca_der],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(srv_key.serialize_der())),
            )
            .unwrap(),
        );

        let cred = Credential {
            instance_id: "12345678-1234-5678-1234-567812345678".into(),
            home_label: "test-home".into(),
            client_cert_pem: cli_cert.pem(),
            client_key_pem: cli_key.serialize_pem(),
            ca_chain_pem: vec![ca.pem()],
            ca_fp_prefix,
            endpoints: Vec::new(),
            relay_origin: None,
            device_token: None,
            device_token_expires_at: None,
            home_attestation: None,
            local_endpoints: None,
        };
        (cred, server_cfg)
    }

    #[tokio::test(start_paused = true)]
    async fn silent_post_finished_peer_times_out_within_bounded_verdict_timeout() {
        let (mut cred, server_cfg) = test_mtls_pair();
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        cred.endpoints = vec![EndpointAddr {
            host: "127.0.0.1".into(),
            port,
        }];

        let (hold_tx, hold_rx) = tokio::sync::oneshot::channel::<()>();
        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut tls = TlsAcceptor::from(server_cfg).accept(tcp).await.unwrap();
            // Read client's verdict PING but stay completely silent (neither PONG nor alert).
            let mut buf = [0u8; 64];
            let _ = tls.read(&mut buf).await;
            let _ = hold_rx.await;
        });

        let client = Arc::new(
            TransportClient::new_with_policy(
                cred,
                None,
                ClientDialPolicy {
                    max_direct_attempts: 1,
                    max_relay_attempts: 0,
                    allow_direct: true,
                    allow_relay: false,
                    auto_refresh: false,
                    strict_https_relay: true,
                    dial_options: crate::socket_util::DialOptions::default(),
                },
            )
            .unwrap(),
        );
        let session = SplSession::new(client, SessionConfig::default());
        let start = tokio::time::Instant::now();
        let verdict_timeout = Duration::from_secs(5);
        let err = session.connect(Some(verdict_timeout)).await.unwrap_err();
        let elapsed = start.elapsed();

        assert!(err.timed_out, "expected timed_out=true, got {err:?}");
        assert!(
            elapsed >= verdict_timeout && elapsed < verdict_timeout + Duration::from_secs(1),
            "expected bounded verdict timeout around {verdict_timeout:?}, got {elapsed:?}"
        );
        let _ = hold_tx.send(());
        session.shutdown().await;
        let _ = server.await;
    }

    #[tokio::test(start_paused = true)]
    #[expect(
        clippy::too_many_lines,
        reason = "exercises both direct-only and relay-only single-leg virtual-time bounds together"
    )]
    async fn single_leg_direct_and_relay_dial_once_with_zero_backoff_sleep() {
        // Direct-only single leg against closed loopback port.
        let (mut cred, _server_cfg) = test_mtls_pair();
        let closed = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let closed_port = closed.local_addr().unwrap().port();
        drop(closed);
        cred.endpoints = vec![EndpointAddr {
            host: "127.0.0.1".into(),
            port: closed_port,
        }];
        let client = Arc::new(
            TransportClient::new_with_policy(
                cred.clone(),
                None,
                ClientDialPolicy {
                    max_direct_attempts: 1,
                    max_relay_attempts: 0,
                    allow_direct: true,
                    allow_relay: false,
                    auto_refresh: false,
                    strict_https_relay: false,
                    dial_options: crate::socket_util::DialOptions::default(),
                },
            )
            .unwrap(),
        );
        let session = SplSession::new(
            client,
            SessionConfig {
                no_redial_on_drop: true,
                ..SessionConfig::default()
            },
        );
        let start = tokio::time::Instant::now();
        let _err = session
            .connect(Some(Duration::from_secs(2)))
            .await
            .unwrap_err();
        let elapsed = start.elapsed();
        assert!(
            elapsed < Duration::from_millis(200),
            "single-leg direct failure must not sleep/retry; elapsed={elapsed:?}"
        );
        let events = session.poll_events(64);
        let attempt_count = events
            .iter()
            .filter(|e| matches!(e, SessionEvent::AttemptEvent(_)))
            .count();
        assert_eq!(attempt_count, 1);
        session.shutdown().await;

        // Relay-only single leg against mock relay returning 503 + counting dials & refreshes.
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let dial_count = Arc::new(AtomicUsize::new(0));
        let refresh_count = Arc::new(AtomicUsize::new(0));
        let dial_c = Arc::clone(&dial_count);
        let refresh_c = Arc::clone(&refresh_count);
        let relay_srv = tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = [0u8; 1024];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                if req.contains("/token/refresh") {
                    refresh_c.fetch_add(1, Ordering::SeqCst);
                } else {
                    dial_c.fetch_add(1, Ordering::SeqCst);
                }
                let _ = tokio::io::AsyncWriteExt::write_all(
                    &mut sock,
                    b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n",
                )
                .await;
            }
        });

        let mut relay_cred = cred;
        relay_cred.endpoints.clear();
        relay_cred.relay_origin = Some(format!("http://{addr}"));
        relay_cred.device_token = Some("single-leg-tok".into());
        let relay_client = Arc::new(
            TransportClient::new_with_policy(
                relay_cred,
                None,
                ClientDialPolicy {
                    max_direct_attempts: 0,
                    max_relay_attempts: 1,
                    allow_direct: false,
                    allow_relay: true,
                    auto_refresh: false,
                    strict_https_relay: false,
                    dial_options: crate::socket_util::DialOptions::default(),
                },
            )
            .unwrap(),
        );
        let relay_session = SplSession::new(
            relay_client,
            SessionConfig {
                no_redial_on_drop: true,
                ..SessionConfig::default()
            },
        );
        let start = tokio::time::Instant::now();
        let err = relay_session
            .connect(Some(Duration::from_secs(2)))
            .await
            .unwrap_err();
        let elapsed = start.elapsed();
        assert_eq!(err.relay_upgrade_status, Some(503));
        assert_eq!(dial_count.load(Ordering::SeqCst), 1);
        assert_eq!(refresh_count.load(Ordering::SeqCst), 0);
        assert!(
            elapsed < Duration::from_millis(200),
            "single-leg relay 503 must not sleep/retry; elapsed={elapsed:?}"
        );
        relay_session.shutdown().await;
        relay_srv.abort();
    }

    /// Custom `AsyncRead + AsyncWrite` stream that emits a scripted `rustls::Error::AlertReceived`
    /// either before any application byte (verdict window) or after returning one `FLAG_PONG`
    /// (post-first-app-byte negative twin).
    struct AlertInjectStream {
        before_app_byte: bool,
        pong_sent: bool,
        alert: rustls::AlertDescription,
        rx_decoder: spl_core::frame::FrameDecoder,
        pong_buf: Vec<u8>,
        read_waker: Option<std::task::Waker>,
    }

    impl AlertInjectStream {
        fn new(before_app_byte: bool, alert: rustls::AlertDescription) -> Self {
            Self {
                before_app_byte,
                pong_sent: false,
                alert,
                rx_decoder: spl_core::frame::FrameDecoder::new(),
                pong_buf: Vec::new(),
                read_waker: None,
            }
        }
    }

    impl tokio::io::AsyncRead for AlertInjectStream {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            if !self.before_app_byte && !self.pong_sent {
                if self.pong_buf.is_empty() {
                    self.read_waker = Some(cx.waker().clone());
                    return std::task::Poll::Pending;
                }
                let n = self.pong_buf.len().min(buf.remaining());
                buf.put_slice(&self.pong_buf[..n]);
                self.pong_buf.drain(..n);
                if self.pong_buf.is_empty() {
                    self.pong_sent = true;
                }
                return std::task::Poll::Ready(Ok(()));
            }
            std::task::Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                rustls::Error::AlertReceived(self.alert),
            )))
        }
    }

    impl tokio::io::AsyncWrite for AlertInjectStream {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            if !self.before_app_byte && !self.pong_sent {
                self.rx_decoder.feed(buf);
                while let Ok(Some(frame)) = self.rx_decoder.next_frame() {
                    if let Some(pong) = frame.control_pong() {
                        self.pong_buf.extend_from_slice(&pong.encode().unwrap());
                        if let Some(waker) = self.read_waker.take() {
                            waker.wake();
                        }
                    }
                }
            }
            std::task::Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(
            self: Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }

        fn poll_shutdown(
            self: Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
    }

    struct OneShotOpener(StdMutex<Option<DialedCarrier>>);

    impl CarrierOpener for OneShotOpener {
        fn proxy_headers(
            &self,
            upstream_headers: &[(String, String)],
        ) -> Result<Vec<(String, String)>, TransportError> {
            Ok(upstream_headers.to_vec())
        }

        fn dial_carrier(
            &self,
        ) -> Pin<Box<dyn Future<Output = Result<DialedCarrier, TransportError>> + Send + '_>>
        {
            let carrier = self.0.lock().unwrap().take();
            Box::pin(async move {
                carrier.ok_or_else(|| {
                    TransportError::Io(std::io::Error::from(std::io::ErrorKind::NotConnected))
                })
            })
        }
    }

    #[tokio::test]
    async fn verdict_window_unassigned_200_and_post_app_byte_and_close_notify_invariants() {
        use crate::client::CarrierKind;

        // 1. Pre-first-app-byte unassigned alert(200) -> TlsRefused with alert_code=Some(200),
        //    increments RefusalTracker by 1.
        let status_200 = new_status_with_refusals(None, 0);
        let opener_200 = Arc::new(OneShotOpener(StdMutex::new(Some(
            DialedCarrier::from_test_parts(
                Box::new(AlertInjectStream::new(
                    true,
                    rustls::AlertDescription::Unknown(200),
                )),
                CarrierKind::Lan,
            ),
        ))));
        let carrier_200 = MuxCarrier::with_options(
            opener_200,
            MuxCarrierOptions::default(),
            Arc::clone(&status_200),
        );
        let term = carrier_200
            .connect_and_verify(Duration::from_secs(2), Duration::from_secs(2))
            .await
            .unwrap_err()
            .termination;
        assert_eq!(term.failure, HandshakeFailure::TlsRefused);
        assert_eq!(term.alert_code, Some(200));
        assert_eq!(persisted_refusal_state(&status_200, 0).refusals, 1);
        carrier_200.shutdown().await;

        // 2. Pre-first-app-byte CloseNotify (0) -> Unreachable with alert_code=None, refusals=0.
        let status_cn = new_status_with_refusals(None, 0);
        let opener_cn = Arc::new(OneShotOpener(StdMutex::new(Some(
            DialedCarrier::from_test_parts(
                Box::new(AlertInjectStream::new(
                    true,
                    rustls::AlertDescription::CloseNotify,
                )),
                CarrierKind::Lan,
            ),
        ))));
        let carrier_cn = MuxCarrier::with_options(
            opener_cn,
            MuxCarrierOptions::default(),
            Arc::clone(&status_cn),
        );
        let term_cn = carrier_cn
            .connect_and_verify(Duration::from_secs(2), Duration::from_secs(2))
            .await
            .unwrap_err()
            .termination;
        assert_eq!(term_cn.failure, HandshakeFailure::Unreachable);
        assert_eq!(term_cn.alert_code, None);
        assert_eq!(persisted_refusal_state(&status_cn, 0).refusals, 0);
        carrier_cn.shutdown().await;

        // 3. Post-first-app-byte alert(49) and alert(200): connect succeeds after PONG, then the
        //    later alert tears down the carrier WITHOUT incrementing RefusalTracker or latching stop!
        for alert in [
            rustls::AlertDescription::AccessDenied,
            rustls::AlertDescription::Unknown(200),
        ] {
            let status_post = new_status_with_refusals(None, 0);
            let opener_post = Arc::new(OneShotOpener(StdMutex::new(Some(
                DialedCarrier::from_test_parts(
                    Box::new(AlertInjectStream::new(false, alert)),
                    CarrierKind::Lan,
                ),
            ))));
            let carrier_post = MuxCarrier::with_options(
                opener_post,
                MuxCarrierOptions {
                    no_redial_on_drop: true,
                    ..MuxCarrierOptions::default()
                },
                Arc::clone(&status_post),
            );
            carrier_post
                .connect_and_verify(Duration::from_secs(2), Duration::from_secs(2))
                .await
                .unwrap();
            // Wait briefly for the post-PONG read loop to hit the injected alert and tear down.
            tokio::time::sleep(Duration::from_millis(60)).await;
            let snap = persisted_refusal_state(&status_post, 0);
            assert_eq!(
                snap.refusals, 0,
                "post-app-byte {alert:?} must not count refusal"
            );
            assert_eq!(
                snap.stop, None,
                "post-app-byte {alert:?} must not latch stop"
            );
            if let Some(term) = carrier_post.last_termination() {
                assert_eq!(term.failure, HandshakeFailure::Unreachable);
                assert_eq!(term.alert_code, None);
            }
            carrier_post.shutdown().await;
        }
    }

    #[tokio::test(start_paused = true)]
    async fn upgrade_refused_200_counts_to_refusals_exhausted_and_latches_stop() {
        use crate::client::CarrierKind;
        use crate::handshake::{REFUSAL_LIMIT, REFUSAL_SPACING};

        let status = new_status_with_refusals(None, 0);
        let (client_io, mut server_io) = tokio::io::duplex(16 * 1024);
        let responder = tokio::spawn(async move {
            let mut dec = spl_core::frame::FrameDecoder::new();
            let mut buf = [0u8; 4096];
            while let Ok(n) = tokio::io::AsyncReadExt::read(&mut server_io, &mut buf).await {
                if n == 0 {
                    break;
                }
                dec.feed(&buf[..n]);
                while let Ok(Some(f)) = dec.next_frame() {
                    if let Some(pong) = f.control_pong() {
                        let _ = tokio::io::AsyncWriteExt::write_all(
                            &mut server_io,
                            &pong.encode().unwrap(),
                        )
                        .await;
                    }
                }
            }
        });
        let relay_term = crate::relay::RelayTerminationHandle::new();
        let opener = Arc::new(OneShotOpener(StdMutex::new(Some(
            DialedCarrier::from_test_parts(
                Box::new(client_io),
                CarrierKind::Relay {
                    termination: relay_term,
                },
            ),
        ))));
        let carrier =
            MuxCarrier::with_options(opener, MuxCarrierOptions::default(), Arc::clone(&status));
        carrier
            .connect_and_verify(Duration::from_secs(2), Duration::from_secs(2))
            .await
            .unwrap();

        for i in 1..=REFUSAL_LIMIT {
            if i > 1 {
                tokio::time::advance(REFUSAL_SPACING).await;
            }
            let direct_probe = DialedCarrier::from_test_parts(
                Box::new(AlertInjectStream::new(
                    true,
                    rustls::AlertDescription::Unknown(200),
                )),
                CarrierKind::Lan,
            );
            let verdict = carrier
                .upgrade_with_dialed_carrier(direct_probe, Duration::from_secs(2))
                .await;
            if i < REFUSAL_LIMIT {
                assert_eq!(
                    verdict,
                    UpgradeVerdict::Refused {
                        alert_code: Some(200),
                        stopped: None,
                    }
                );
            } else {
                assert_eq!(
                    verdict,
                    UpgradeVerdict::Refused {
                        alert_code: Some(200),
                        stopped: Some(HandshakeStop::RefusalsExhausted),
                    }
                );
            }
        }
        assert_eq!(
            persisted_refusal_state(&status, 0).stop,
            Some(HandshakeStop::RefusalsExhausted)
        );
        // Subsequent upgrade call after RefusalsExhausted must return Refused
        // (not AccessDenied / alert 49).
        let after_stop = carrier
            .upgrade_with_dialed_carrier(
                DialedCarrier::from_test_parts(
                    Box::new(AlertInjectStream::new(
                        true,
                        rustls::AlertDescription::Unknown(200),
                    )),
                    CarrierKind::Lan,
                ),
                Duration::from_secs(2),
            )
            .await;
        assert_eq!(
            after_stop,
            UpgradeVerdict::Refused {
                alert_code: None,
                stopped: Some(HandshakeStop::RefusalsExhausted),
            }
        );
        carrier.shutdown().await;
        responder.abort();
    }

    #[tokio::test]
    async fn stream_cancel_before_wait_never_loses_wakeup() {
        let (cancel_tx, mut cancel_rx) = mpsc::unbounded_channel();
        let (cancel_watch, _) = watch::channel(false);
        let handle = StreamCancelHandle {
            stream_id: 9,
            cancel_tx,
            cancelled: Arc::new(AtomicBool::new(false)),
            cancel_watch: Arc::new(cancel_watch),
        };
        // Cancel BEFORE wait_cancelled() is polled.
        handle.cancel();
        assert_eq!(cancel_rx.try_recv().ok(), Some(9));
        tokio::time::timeout(Duration::from_millis(200), handle.wait_cancelled())
            .await
            .expect("pre-wait stream cancel must wake immediately");
    }

    #[tokio::test(start_paused = true)]
    async fn non_primary_upgrade_timeout_never_poisons_primary_last_termination() {
        use spl_core::frame::{FLAG_PING, FLAG_PONG, Frame, FrameDecoder};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        use crate::client::CarrierKind;

        let status = new_status_with_refusals(None, 0);
        let (client_io, mut server_io) = tokio::io::duplex(64 * 1024);
        let responder = tokio::spawn(async move {
            let mut dec = FrameDecoder::new();
            let mut buf = [0u8; 4096];
            while let Ok(n) = server_io.read(&mut buf).await {
                if n == 0 {
                    break;
                }
                dec.feed(&buf[..n]);
                while let Ok(Some(frame)) = dec.next_frame() {
                    if frame.stream_id == 0 && (frame.flags & FLAG_PING) != 0 {
                        let pong = Frame::new(0, FLAG_PONG, frame.payload).encode().unwrap();
                        let _ = server_io.write_all(&pong).await;
                        let _ = server_io.flush().await;
                    }
                }
            }
        });
        let relay_term = crate::relay::RelayTerminationHandle::new();
        let opener = Arc::new(OneShotOpener(StdMutex::new(Some(
            DialedCarrier::from_test_parts(
                Box::new(client_io),
                CarrierKind::Relay {
                    termination: relay_term,
                },
            ),
        ))));
        let carrier =
            MuxCarrier::with_options(opener, MuxCarrierOptions::default(), Arc::clone(&status));
        carrier
            .connect_and_verify(Duration::from_secs(2), Duration::from_secs(2))
            .await
            .unwrap();
        assert!(carrier.last_termination().is_none());

        // Silent non-primary direct candidate never replies to verdict PING.
        let (cand_client, _cand_server_silent) = tokio::io::duplex(16 * 1024);
        let verdict = carrier
            .upgrade_with_dialed_carrier(
                DialedCarrier::from_test_parts(Box::new(cand_client), CarrierKind::Lan),
                Duration::from_secs(1),
            )
            .await;
        assert_eq!(verdict, UpgradeVerdict::Unreachable);
        assert!(
            carrier.last_termination().is_none(),
            "non-primary upgrade timeout must not poison primary carrier last_termination"
        );
        assert!(
            crate::journal_bridge::lock_status(&status)
                .snapshot
                .carrier_live
        );

        carrier.shutdown().await;
        responder.abort();
    }

    #[tokio::test]
    async fn connect_abort_after_prior_alert_46_never_surfaces_stale_termination() {
        use std::collections::VecDeque;

        struct QueueOpener(StdMutex<VecDeque<DialedCarrier>>);
        impl CarrierOpener for QueueOpener {
            fn dial_carrier(
                &self,
            ) -> Pin<Box<dyn Future<Output = Result<DialedCarrier, TransportError>> + Send + '_>>
            {
                let next = self
                    .0
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .pop_front();
                Box::pin(async move { next.ok_or(TransportError::NoEndpoint) })
            }

            fn proxy_headers(
                &self,
                upstream_headers: &[(String, String)],
            ) -> Result<Vec<(String, String)>, TransportError> {
                Ok(upstream_headers.to_vec())
            }
        }

        let status = new_status_with_refusals(None, 0);
        let (silent_client, _silent_server) = tokio::io::duplex(16 * 1024);
        let mut queue = VecDeque::new();
        queue.push_back(DialedCarrier::from_test_parts(
            Box::new(AlertInjectStream::new(
                true,
                rustls::AlertDescription::CertificateUnknown,
            )),
            crate::client::CarrierKind::Lan,
        ));
        queue.push_back(DialedCarrier::from_test_parts(
            Box::new(silent_client),
            crate::client::CarrierKind::Lan,
        ));
        let carrier = Arc::new(MuxCarrier::with_options(
            Arc::new(QueueOpener(StdMutex::new(queue))),
            MuxCarrierOptions::default(),
            Arc::clone(&status),
        ));

        // 1. First connect fails with post-Finished TLS alert 46, populating last_termination.
        let first_err = carrier
            .connect_and_verify(Duration::from_secs(2), Duration::from_secs(2))
            .await
            .unwrap_err()
            .termination;
        assert_eq!(first_err.alert_code, Some(46));
        assert_eq!(
            carrier.last_termination().and_then(|t| t.alert_code),
            Some(46)
        );

        // 2. Second connect blocks on silent verdict PING; concurrent shutdown aborts
        //    its coordinator before handle.termination is written. It must NOT surface
        //    the stale alert 46 from attempt 1.
        let carrier_c = Arc::clone(&carrier);
        let second_connect = tokio::spawn(async move {
            carrier_c
                .connect_and_verify(Duration::from_secs(5), Duration::from_secs(5))
                .await
        });
        tokio::time::sleep(Duration::from_millis(30)).await;
        carrier.shutdown().await;
        let second_err = second_connect.await.unwrap().unwrap_err().termination;
        assert_eq!(
            second_err.alert_code, None,
            "shutdown-aborted connect must not inherit stale alert_code=46: {second_err:?}"
        );
        assert!(
            !second_err.timed_out,
            "shutdown-aborted connect must not inherit stale timed_out: {second_err:?}"
        );
    }

    #[tokio::test]
    async fn no_redial_on_drop_fails_closed_on_open_stream_after_verdict_failed_connect() {
        use std::sync::atomic::AtomicUsize;

        struct CountingAlertOpener {
            dials: Arc<AtomicUsize>,
        }
        impl CarrierOpener for CountingAlertOpener {
            fn dial_carrier(
                &self,
            ) -> Pin<Box<dyn Future<Output = Result<DialedCarrier, TransportError>> + Send + '_>>
            {
                self.dials.fetch_add(1, Ordering::SeqCst);
                Box::pin(async {
                    Ok(DialedCarrier::from_test_parts(
                        Box::new(AlertInjectStream::new(
                            true,
                            rustls::AlertDescription::CertificateUnknown,
                        )),
                        crate::client::CarrierKind::Lan,
                    ))
                })
            }

            fn proxy_headers(
                &self,
                upstream_headers: &[(String, String)],
            ) -> Result<Vec<(String, String)>, TransportError> {
                Ok(upstream_headers.to_vec())
            }
        }

        let dials = Arc::new(AtomicUsize::new(0));
        let status = new_status_with_refusals(None, 0);
        let carrier = MuxCarrier::with_options(
            Arc::new(CountingAlertOpener {
                dials: Arc::clone(&dials),
            }),
            MuxCarrierOptions {
                no_redial_on_drop: true,
                ..MuxCarrierOptions::default()
            },
            Arc::clone(&status),
        );

        let err = carrier
            .connect_and_verify(Duration::from_secs(2), Duration::from_secs(2))
            .await
            .unwrap_err()
            .termination;
        assert_eq!(err.alert_code, Some(46));
        assert_eq!(dials.load(Ordering::SeqCst), 1);
        assert!(carrier.is_poisoned());

        // Subsequent open_stream on a poisoned no_redial_on_drop carrier must fail
        // closed without dialing a second carrier.
        let open_err = carrier
            .open_stream_u64("GET", "/probe", &[], 0, true)
            .await
            .err()
            .expect("poisoned no_redial_on_drop carrier must fail open_stream");
        assert!(
            matches!(open_err, TransportError::Io(ref e) if e.kind() == std::io::ErrorKind::BrokenPipe),
            "expected BrokenPipe fail-closed error, got {open_err:?}"
        );
        assert_eq!(
            dials.load(Ordering::SeqCst),
            1,
            "open_stream must not redial behind TunnelManager after verdict-failed connect"
        );
    }

    #[tokio::test]
    async fn shutdown_latches_against_connect_upgrade_and_open_stream() {
        use std::sync::atomic::AtomicUsize;

        struct CountingDuplexOpener {
            dials: Arc<AtomicUsize>,
        }
        impl CarrierOpener for CountingDuplexOpener {
            fn dial_carrier(
                &self,
            ) -> Pin<Box<dyn Future<Output = Result<DialedCarrier, TransportError>> + Send + '_>>
            {
                self.dials.fetch_add(1, Ordering::SeqCst);
                Box::pin(async {
                    let (client, _server) = tokio::io::duplex(4096);
                    Ok(DialedCarrier::from_test_parts(
                        Box::new(client),
                        crate::client::CarrierKind::Lan,
                    ))
                })
            }

            fn proxy_headers(
                &self,
                upstream_headers: &[(String, String)],
            ) -> Result<Vec<(String, String)>, TransportError> {
                Ok(upstream_headers.to_vec())
            }
        }

        let dials = Arc::new(AtomicUsize::new(0));
        let status = new_status_with_refusals(None, 0);
        let carrier = MuxCarrier::with_options(
            Arc::new(CountingDuplexOpener {
                dials: Arc::clone(&dials),
            }),
            MuxCarrierOptions {
                no_redial_on_drop: true,
                ..MuxCarrierOptions::default()
            },
            status,
        );

        carrier.shutdown().await;
        assert!(carrier.is_poisoned());

        let connect_err = carrier
            .connect_and_verify(Duration::from_secs(1), Duration::from_secs(1))
            .await
            .unwrap_err();
        assert!(!connect_err.verdict_probed);
        assert_eq!(
            connect_err.termination.failure,
            HandshakeFailure::Unreachable
        );
        assert_eq!(dials.load(Ordering::SeqCst), 0);
        assert!(carrier.is_poisoned());

        let (client, _server) = tokio::io::duplex(4096);
        let upgrade = carrier
            .upgrade_with_dialed_carrier(
                DialedCarrier::from_test_parts(Box::new(client), crate::client::CarrierKind::Lan),
                Duration::from_secs(1),
            )
            .await;
        assert_eq!(
            upgrade,
            crate::journal_bridge_carrier::UpgradeVerdict::Unreachable
        );
        assert!(carrier.is_poisoned());

        let open_err = carrier
            .open_stream_u64("GET", "/after-shutdown", &[], 0, true)
            .await
            .err()
            .expect("shut-down carrier must reject open_stream");
        assert!(matches!(
            open_err,
            TransportError::Io(ref e) if e.kind() == std::io::ErrorKind::BrokenPipe
        ));
        assert_eq!(dials.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn spl_session_request_upgrade_after_shutdown_never_dials() {
        use std::sync::atomic::AtomicUsize;

        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let accepts = Arc::new(AtomicUsize::new(0));
        let accept_task = tokio::spawn({
            let accepts = Arc::clone(&accepts);
            async move {
                while listener.accept().await.is_ok() {
                    accepts.fetch_add(1, Ordering::SeqCst);
                }
            }
        });

        let (ca, ca_key) = {
            let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
            let mut params = rcgen::CertificateParams::new(vec!["ca.local".into()]).unwrap();
            params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
            let cert = params.self_signed(&key).unwrap();
            (cert, key)
        };
        let cli_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let cli_cert = rcgen::CertificateParams::new(vec!["dev".into()])
            .unwrap()
            .signed_by(&cli_key, &ca, &ca_key)
            .unwrap();
        let cred = Credential {
            client_key_pem: cli_key.serialize_pem(),
            client_cert_pem: cli_cert.pem(),
            ca_chain_pem: vec![ca.pem()],
            ca_fp_prefix: spl_core::ca::sha256(ca.der().as_ref())[..16].to_vec(),
            instance_id: "12345678-1234-5678-1234-567812345678".into(),
            home_label: "Test".into(),
            endpoints: vec![EndpointAddr {
                host: addr.ip().to_string(),
                port: addr.port(),
            }],
            home_attestation: None,
            local_endpoints: None,
            relay_origin: None,
            device_token: None,
            device_token_expires_at: None,
        };

        let client = Arc::new(TransportClient::new(cred, None).unwrap());
        let session = SplSession::new(client, SessionConfig::default());
        session.shutdown().await;
        let _ = session.poll_events(64);

        let res = session.request_upgrade(Some(Duration::from_secs(1))).await;
        assert_eq!(res, SessionUpgradeResult::Unreachable);
        assert_eq!(
            accepts.load(Ordering::SeqCst),
            0,
            "request_upgrade on a shut-down SplSession must not dial TCP"
        );
        assert!(
            session.poll_events(64).is_empty(),
            "request_upgrade on a shut-down SplSession must not emit synthetic events"
        );
        assert!(session.status(0).is_poisoned);
        accept_task.abort();
    }

    #[tokio::test]
    async fn spl_session_start_bridge_and_connect_after_shutdown_fail_closed_with_zero_events() {
        let probe = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let reserved_port = probe.local_addr().unwrap().port();
        drop(probe);

        let (ca, ca_key) = {
            let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
            let mut params = rcgen::CertificateParams::new(vec!["ca.local".into()]).unwrap();
            params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
            let cert = params.self_signed(&key).unwrap();
            (cert, key)
        };
        let cli_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let cli_cert = rcgen::CertificateParams::new(vec!["dev".into()])
            .unwrap()
            .signed_by(&cli_key, &ca, &ca_key)
            .unwrap();
        let cred = Credential {
            client_key_pem: cli_key.serialize_pem(),
            client_cert_pem: cli_cert.pem(),
            ca_chain_pem: vec![ca.pem()],
            ca_fp_prefix: spl_core::ca::sha256(ca.der().as_ref())[..16].to_vec(),
            instance_id: "12345678-1234-5678-1234-567812345678".into(),
            home_label: "Test".into(),
            endpoints: vec![EndpointAddr {
                host: "127.0.0.1".into(),
                port: 1,
            }],
            home_attestation: None,
            local_endpoints: None,
            relay_origin: None,
            device_token: None,
            device_token_expires_at: None,
        };

        let client = Arc::new(TransportClient::new(cred, None).unwrap());
        let session = SplSession::new(client, SessionConfig::default());
        // Seed prior successful dial state to verify post-shutdown connect/reconnect
        // never fabricate a stale verdict AttemptEvent.
        {
            let mut dial = session
                .last_dial
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            dial.dial_succeeded = true;
            dial.route = Some(SelectedPath::Relay);
            dial.endpoint = Some("https://relay.example".into());
            dial.attempts_count = 1;
        }

        session.shutdown().await;
        let _ = session.poll_events(64);

        // start_bridge after shutdown must fail closed without binding the loopback port.
        let bridge_err = session
            .start_bridge(SessionBridgeConfig {
                port: reserved_port,
                preferred_port_fallback: false,
                preferred_port_retry_ms: 0,
                bridge_names: BridgeNames::loopback_only("spl_loopback"),
                endpoint_hosts: Vec::new(),
                fixed_capability: None,
                disable_bootstrap: true,
                capability_gate: CapabilityGate::Enabled,
                refusal_header_name: None,
                stream_all_responses: true,
                max_request_body_bytes: 8 * 1024 * 1024,
            })
            .await
            .unwrap_err();
        assert!(matches!(bridge_err, BridgeStartError::Bind(_)));
        let verify_free = tokio::net::TcpListener::bind(("127.0.0.1", reserved_port))
            .await
            .expect("shut-down start_bridge must not occupy the loopback port");
        drop(verify_free);

        // connect and request_reconnect after shutdown must fail closed with zero verdict events.
        assert!(session.connect(Some(Duration::from_secs(1))).await.is_err());
        assert!(
            session
                .request_reconnect(Some(Duration::from_secs(1)))
                .await
                .is_err()
        );
        assert!(
            session.poll_events(64).is_empty(),
            "post-shutdown connect/reconnect must not emit fabricated verdict AttemptEvents"
        );
    }

    #[tokio::test]
    async fn spl_session_connect_after_latched_49_stop_emits_zero_fabricated_verdict_events() {
        let (ca, ca_key) = {
            let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
            let mut params = rcgen::CertificateParams::new(vec!["ca.local".into()]).unwrap();
            params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
            let cert = params.self_signed(&key).unwrap();
            (cert, key)
        };
        let cli_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let cli_cert = rcgen::CertificateParams::new(vec!["dev".into()])
            .unwrap()
            .signed_by(&cli_key, &ca, &ca_key)
            .unwrap();
        let cred = Credential {
            client_key_pem: cli_key.serialize_pem(),
            client_cert_pem: cli_cert.pem(),
            ca_chain_pem: vec![ca.pem()],
            ca_fp_prefix: spl_core::ca::sha256(ca.der().as_ref())[..16].to_vec(),
            instance_id: "12345678-1234-5678-1234-567812345678".into(),
            home_label: "Test".into(),
            endpoints: vec![EndpointAddr {
                host: "127.0.0.1".into(),
                port: 1,
            }],
            home_attestation: None,
            local_endpoints: None,
            relay_origin: None,
            device_token: None,
            device_token_expires_at: None,
        };

        let client = Arc::new(TransportClient::new(cred, None).unwrap());
        let session = SplSession::new(client, SessionConfig::default());
        {
            let mut dial = session
                .last_dial
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            dial.dial_succeeded = true;
            dial.route = Some(SelectedPath::Relay);
            dial.endpoint = Some("https://relay.example".into());
            dial.attempts_count = 1;
        }
        crate::journal_bridge::latch_tls_access_denied(session.carrier.status());
        let _ = session.poll_events(64);

        let err1 = session
            .connect(Some(Duration::from_secs(1)))
            .await
            .unwrap_err();
        assert_eq!(err1.failure, HandshakeFailure::TlsAccessDenied);
        assert_eq!(err1.alert_code, Some(49));
        let err2 = session
            .request_reconnect(Some(Duration::from_secs(1)))
            .await
            .unwrap_err();
        assert_eq!(err2.failure, HandshakeFailure::TlsAccessDenied);
        assert_eq!(err2.alert_code, Some(49));
        assert!(
            session.poll_events(64).is_empty(),
            "pre-dial stop short-circuit must not fabricate a verdict AttemptEvent from prior last_dial"
        );
    }

    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "regression test drives concurrent connect, upgrade supersession, and post-upgrade stream verification"
    )]
    async fn connect_superseded_by_upgrade_never_poisons_or_aborts_replacement() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        struct SingleDuplexOpener {
            client_io: std::sync::Mutex<Option<tokio::io::DuplexStream>>,
        }
        impl CarrierOpener for SingleDuplexOpener {
            fn dial_carrier(
                &self,
            ) -> Pin<Box<dyn Future<Output = Result<DialedCarrier, TransportError>> + Send + '_>>
            {
                let stream = self
                    .client_io
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .take();
                Box::pin(async move {
                    let stream = stream.ok_or(TransportError::NoEndpoint)?;
                    Ok(DialedCarrier::from_test_parts(
                        Box::new(stream),
                        crate::client::CarrierKind::Lan,
                    ))
                })
            }

            fn proxy_headers(
                &self,
                upstream_headers: &[(String, String)],
            ) -> Result<Vec<(String, String)>, TransportError> {
                Ok(upstream_headers.to_vec())
            }
        }

        // Carrier A stalls on PING until superseded by upgrade to healthy Carrier B.
        let (a_client, mut a_server) = tokio::io::duplex(64 * 1024);
        let status = new_status_with_refusals(None, 0);
        let carrier = Arc::new(MuxCarrier::with_options(
            Arc::new(SingleDuplexOpener {
                client_io: std::sync::Mutex::new(Some(a_client)),
            }),
            MuxCarrierOptions {
                no_redial_on_drop: true,
                ..MuxCarrierOptions::default()
            },
            Arc::clone(&status),
        ));

        let connect_task = tokio::spawn({
            let carrier = Arc::clone(&carrier);
            async move {
                carrier
                    .connect_and_verify(Duration::from_secs(5), Duration::from_secs(5))
                    .await
            }
        });

        // Wait until Carrier A sends its verdict PING (proving A is in probe_verdict).
        let mut decoder_a = spl_core::frame::FrameDecoder::new();
        let mut buf = [0u8; 4096];
        let ping_a = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                let n = a_server.read(&mut buf).await.unwrap();
                assert!(n > 0);
                decoder_a.feed(&buf[..n]);
                if let Some(frame) = decoder_a.drain().unwrap().into_iter().next() {
                    return frame;
                }
            }
        })
        .await
        .expect("carrier A must send verdict PING");
        assert_eq!(ping_a.flags, spl_core::frame::FLAG_PING);

        // Concurrently promote healthy Carrier B via upgrade_with_dialed_carrier.
        let (b_client, mut b_server) = tokio::io::duplex(64 * 1024);
        let b_responder = tokio::spawn(async move {
            let mut dec = spl_core::frame::FrameDecoder::new();
            let mut rbuf = [0u8; 4096];
            loop {
                let n = b_server.read(&mut rbuf).await.unwrap();
                if n == 0 {
                    break;
                }
                dec.feed(&rbuf[..n]);
                for frame in dec.drain().unwrap() {
                    if frame.flags == spl_core::frame::FLAG_PING {
                        let pong = spl_core::frame::Frame::control_pong(&frame)
                            .unwrap()
                            .encode()
                            .unwrap();
                        b_server.write_all(&pong).await.unwrap();
                        b_server.flush().await.unwrap();
                    } else if frame.stream_id > 0 && (frame.flags & spl_core::frame::FLAG_OPEN) != 0
                    {
                        let resp = spl_core::frame::Frame::new(
                            frame.stream_id,
                            spl_core::frame::FLAG_DATA | spl_core::frame::FLAG_CLOSE,
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_vec(),
                        )
                        .encode()
                        .unwrap();
                        b_server.write_all(&resp).await.unwrap();
                        b_server.flush().await.unwrap();
                    }
                }
            }
        });

        let upgrade = carrier
            .upgrade_with_dialed_carrier(
                DialedCarrier::from_test_parts(Box::new(b_client), crate::client::CarrierKind::Lan),
                Duration::from_secs(2),
            )
            .await;
        assert_eq!(
            upgrade,
            crate::journal_bridge_carrier::UpgradeVerdict::Upgraded
        );
        assert!(!carrier.is_poisoned());

        // Carrier A was moved to draining and ends cleanly; connect_task must NOT
        // poison Carrier B or report verdict_probed = true for the superseded handle.
        drop(a_server);
        let connect_err = tokio::time::timeout(Duration::from_secs(2), connect_task)
            .await
            .unwrap()
            .unwrap()
            .unwrap_err();
        assert!(
            !connect_err.verdict_probed,
            "superseded connect must not report verdict_probed=true"
        );
        assert!(
            !carrier.is_poisoned(),
            "superseded connect must not poison the healthy replacement carrier"
        );

        // Replacement Carrier B must remain live and serve a stream cleanly.
        let mut opened = carrier
            .open_stream_u64("GET", "/after-superseded-connect", &[], 0, true)
            .await
            .expect("replacement carrier B must stay live after superseded connect finishes");
        let mut saw_ok = false;
        while let Some(item) = opened.response.recv().await {
            if let spl_core::mux::StreamItem::Body(bytes) = item
                && bytes == b"ok"
            {
                saw_ok = true;
            }
        }
        assert!(saw_ok);
        carrier.shutdown().await;
        b_responder.abort();
    }

    struct NoopSlot;
    impl NativeSlot for NoopSlot {
        fn current(&self) -> bool {
            false
        }
        fn proof(&self) -> Option<NativeProof> {
            None
        }
        fn admitted(&self) -> bool {
            false
        }
        fn revoked(&self) {}
    }

    #[tokio::test]
    async fn wait_events_covers_zero_max_fifo_wake_overflow_timeout_and_shutdown() {
        let session = Arc::new(SplSession::new_keyed(
            [1; 16],
            Arc::new(NoopSlot),
            crate::DialOptions::default(),
        ));

        // Enqueue two distinct events.
        push_event(
            &session.events,
            SessionEvent::PeerStreamReset {
                stream_id: 1,
                reason: PeerResetReason::InternalError,
            },
        );
        push_event(
            &session.events,
            SessionEvent::PeerStreamReset {
                stream_id: 2,
                reason: PeerResetReason::InternalError,
            },
        );

        // max == 0 returns empty immediately without draining.
        let zero = session.wait_events(0, Duration::from_secs(5)).await;
        assert!(zero.events.is_empty());
        assert!(!zero.closed);

        // max < queued.len() preserves FIFO remainder.
        let first = session.wait_events(1, Duration::from_secs(5)).await;
        assert!(!first.closed);
        assert!(matches!(
            first.events.as_slice(),
            [SessionEvent::PeerStreamReset { stream_id: 1, .. }]
        ));
        let second = session.wait_events(4, Duration::from_secs(5)).await;
        assert!(matches!(
            second.events.as_slice(),
            [SessionEvent::PeerStreamReset { stream_id: 2, .. }]
        ));

        // Timeout returns empty with closed == false.
        let timed = session.wait_events(4, Duration::from_millis(20)).await;
        assert!(timed.events.is_empty());
        assert!(!timed.closed);

        // Concurrent push wakes waiter well before the 5 s timeout.
        let started = Instant::now();
        let pusher = session.clone();
        let handle = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(20)).await;
            push_event(
                &pusher.events,
                SessionEvent::PeerStreamReset {
                    stream_id: 3,
                    reason: PeerResetReason::InternalError,
                },
            );
        });
        let woken = session.wait_events(4, Duration::from_secs(5)).await;
        handle.await.unwrap();
        assert!(started.elapsed() < Duration::from_secs(2));
        assert!(matches!(
            woken.events.as_slice(),
            [SessionEvent::PeerStreamReset { stream_id: 3, .. }]
        ));

        // Trailing event queued right before shutdown must be drained before
        // the terminal empty `closed: true` batch.
        let started = Instant::now();
        let closer = session.clone();
        let handle = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(20)).await;
            push_event(
                &closer.events,
                SessionEvent::PeerStreamReset {
                    stream_id: 4,
                    reason: PeerResetReason::InternalError,
                },
            );
            closer.shutdown().await;
        });
        let first_after = session.wait_events(4, Duration::MAX).await;
        handle.await.unwrap();
        assert!(started.elapsed() < Duration::from_secs(2));
        assert!(matches!(
            first_after.events.as_slice(),
            [SessionEvent::PeerStreamReset { stream_id: 4, .. }]
        ));

        // Post-shutdown drained call returns immediately with closed == true.
        let started = Instant::now();
        let again = session.wait_events(4, Duration::from_secs(5)).await;
        assert!(started.elapsed() < Duration::from_secs(1));
        assert!(again.events.is_empty());
        assert!(again.closed);
    }

    #[tokio::test]
    async fn wait_events_drains_queued_event_before_terminal_closed() {
        let s2 = SplSession::new_keyed([2; 16], Arc::new(NoopSlot), crate::DialOptions::default());
        push_event(
            &s2.events,
            SessionEvent::PeerStreamReset {
                stream_id: 5,
                reason: PeerResetReason::InternalError,
            },
        );
        s2.shutdown().await;
        let drained = s2.wait_events(4, Duration::MAX).await;
        assert!(drained.closed);
        assert!(matches!(
            drained.events.as_slice(),
            [SessionEvent::PeerStreamReset { stream_id: 5, .. }]
        ));
        let done = s2.wait_events(4, Duration::MAX).await;
        assert!(done.closed);
        assert!(done.events.is_empty());
    }
}
