// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 sol pbc

//! Hand-rolled configurable loopback proxy for consumer HTTP traffic.
//!
//! The default policy preserves the paired journal dashboard behavior:
//! ephemeral port, capability gate with single-use browser bootstrap tokens
//! ([`BootstrapMode::OneTimeToken`]), streaming `GET /sse/events`, and an 8 MiB
//! request-body limit. The capability and the exact loopback `Host` are the
//! whole admission check: a caller holding the capability is the consumer's own
//! code, so every method and every header the bridge does not reserve is
//! forwarded. Disabling the capability gate leaves only the `Host` check, and
//! bridge-reserved header stripping applies either way.
//!
//! A consumer that has already authenticated a local peer by other means, such
//! as a same-account Unix socket, named pipe, or in-process duplex stream,
//! hands each accepted stream to [`AuthenticatedConnections::serve`]. Those
//! streams share the TCP path's framing, carrier and cancellation, skip the
//! capability and `Host` checks, and never count as browser contact. Consumers
//! that need only authenticated streams and no loopback TCP listener can start
//! a listenerless bridge with [`start_authenticated`]. On TCP-bound bridges,
//! authenticated streams may `POST` to [`BROWSER_GRANT_ROUTE`] to mint a link a
//! browser can open: a single-use bootstrap URL under a one-time policy, or the
//! plain URL when the gate is off. Loopback TCP callers get no grants,
//! listenerless bridges return `409` on grants, and authenticated streams get
//! no bootstrap. One known difference from TCP: once an authenticated client
//! has closed its write side, its disconnect is noticed at the next response
//! write.
//!
//! Requests use known-length framing: at most one valid `Content-Length` (absent
//! means no body) and no `Transfer-Encoding`. Request bodies are streamed through
//! a fixed-size stage; carrier credit and bounded queues propagate backpressure to
//! the local socket. Once any request bytes are accepted by a carrier they are
//! never replayed. Application code owns retry and the associated idempotency
//! policy.
//!
//! A streamed response whose upstream declared a body length keeps that length,
//! so a caller can tell a body that ended early from a complete one; a streamed
//! body with no declared length, such as `GET /sse/events`, stays delimited by
//! the connection close. A failed dial is always a local `502`; the bridge's
//! status says whether the journal was reached and how it refused.
//!
//! Limitations: request bodies stream incrementally within a fixed per-stream
//! memory bound. Buffered upstream-response paths remain buffered, and
//! `connection::request_once` remains caller-buffered. Ordinary short bodies,
//! disconnects, and early responses are cancelled; fully saturated internal
//! queues rely on reserved capacity rather than an exhaustive scheduling contract.

use std::future::Future;
use std::ops::{Deref, DerefMut};
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use spl_core::bridge::{
    self, BOOTSTRAP_ROUTE, BridgeNames, FailureCategory, RejectReason, RequestFramingError,
    RequestHead,
};
use spl_core::http;
use spl_core::mux::{StreamEnd, StreamItem};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf, ReadHalf, WriteHalf};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{broadcast, mpsc, oneshot, watch};
use tokio::task::{JoinHandle, JoinSet};
use zeroize::{Zeroize, Zeroizing};

use crate::client::DialedCarrier;
use crate::handshake::{PersistedRefusalState, RefusalTracker};
use crate::journal_bridge_carrier::{
    BodyTx, KeepalivePolicy, MuxCarrier, MuxCarrierOptions, OpenedStream,
};
use crate::{TransportError, transport_error_code};

pub use crate::handshake::PersistedRefusalState as BridgeRefusalState;
pub use crate::journal_bridge_carrier::{
    CarrierStatsSnapshot, KeepalivePolicy as BridgeKeepalivePolicy,
};

const READ_BUF_BYTES: usize = 4096;

/// Route an authenticated local stream uses to ask for a browser link.
/// Loopback TCP callers get a local `404` here, never a link.
pub const BROWSER_GRANT_ROUTE: &str = "/_bridge/browser-grant";

/// Authenticated local streams waiting for the accept loop.
const AUTHENTICATED_QUEUE: usize = 64;

/// A byte stream the bridge serves: loopback TCP, or a local stream the
/// consumer has already authenticated as its own OS account.
trait LocalIo: AsyncRead + AsyncWrite + Unpin + Send + 'static {
    type Read: AsyncRead + Unpin + Send;
    type Write: AsyncWrite + Unpin + Send;

    fn split_io(self) -> (Self::Read, Self::Write);
}

impl LocalIo for TcpStream {
    type Read = OwnedReadHalf;
    type Write = OwnedWriteHalf;

    /// Tokio's owned TCP write half sends FIN when dropped, so a cancelled
    /// request reaches its client as a close before any reset.
    fn split_io(self) -> (Self::Read, Self::Write) {
        self.into_split()
    }
}

/// A consumer-authenticated stream, boxed for the accept loop's queue.
trait AuthenticatedStream: AsyncRead + AsyncWrite + Unpin + Send + 'static {}

impl<T: AsyncRead + AsyncWrite + Unpin + Send + 'static> AuthenticatedStream for T {}

impl LocalIo for Box<dyn AuthenticatedStream> {
    type Read = ReadHalf<Self>;
    type Write = WriteHalf<Self>;

    fn split_io(self) -> (Self::Read, Self::Write) {
        tokio::io::split(self)
    }
}

/// How a connection reached the bridge, which decides its admission check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Admission {
    /// Loopback TCP: capability (or `Host` when the gate is off) and bootstrap.
    Loopback,
    /// A stream the consumer authenticated as its own OS account.
    Authenticated,
}

/// Cloneable handle that hands authenticated local streams to a running bridge.
///
/// The bridge does not authenticate these streams. Pass only a stream whose
/// peer the consumer has verified as its own OS account, for example a Unix
/// socket peer credential or a Windows pipe client SID. Such a stream skips
/// the capability and loopback `Host` checks, keeps every framing limit and
/// reserved-header rule, and may ask [`BROWSER_GRANT_ROUTE`] for a browser link.
#[derive(Clone)]
pub struct AuthenticatedConnections {
    sender: mpsc::Sender<Box<dyn AuthenticatedStream>>,
}

/// The bridge stopped before it accepted the stream; the stream was dropped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BridgeStopped;

impl std::fmt::Display for BridgeStopped {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("journal bridge stopped")
    }
}

impl std::error::Error for BridgeStopped {}

impl AuthenticatedConnections {
    /// Queue an authenticated stream for the bridge's existing HTTP path.
    ///
    /// Resolves once the stream is queued, not when its request completes.
    /// While the queue is full this waits, so a consumer accept loop slows to
    /// the bridge's pace instead of buffering without bound.
    ///
    /// # Errors
    ///
    /// Returns [`BridgeStopped`] once the bridge has shut down.
    pub async fn serve<S>(&self, stream: S) -> Result<(), BridgeStopped>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        self.sender
            .send(Box::new(stream))
            .await
            .map_err(|_| BridgeStopped)
    }
}

/// What a client's read side showed while the bridge waited on something else.
enum ClientRead {
    /// The client sent a byte; it is held for the next read.
    Data,
    /// The client finished sending (FIN, or EOF on a local stream).
    Eof,
    /// The read failed, for example a TCP reset.
    Failed,
}

/// The client half of a local connection with at most one byte read ahead.
///
/// Reading one byte ahead replaces TCP-only readiness and `peek`, so every
/// transport gets the same close and reset observations.
struct LocalReader<R> {
    inner: R,
    held: Option<u8>,
}

impl<R: AsyncRead + Unpin> LocalReader<R> {
    fn new(inner: R) -> Self {
        Self { inner, held: None }
    }

    /// Wait until the client sends a byte or stops sending. Cancel-safe: a
    /// byte is either still unread or held when this future is dropped.
    async fn observe(&mut self) -> ClientRead {
        if self.held.is_some() {
            return ClientRead::Data;
        }
        let mut byte = [0u8; 1];
        loop {
            match self.inner.read(&mut byte).await {
                Ok(0) => return ClientRead::Eof,
                Ok(_) => {
                    self.held = Some(byte[0]);
                    return ClientRead::Data;
                }
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                Err(_) => return ClientRead::Failed,
            }
        }
    }

    /// Read client bytes, the held byte first. Bytes already buffered behind a
    /// held byte come back in the same call, so a lookahead never shrinks the
    /// stream into one-byte chunks.
    async fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let Some(byte) = self.held.take() else {
            return self.inner.read(buf).await;
        };
        buf[0] = byte;
        let mut rest = ReadBuf::new(&mut buf[1..]);
        let mut context = Context::from_waker(Waker::noop());
        // A pending or failed extra read is left for the next call to report.
        if let Poll::Ready(Ok(())) = Pin::new(&mut self.inner).poll_read(&mut context, &mut rest) {
            return Ok(1 + rest.filled().len());
        }
        Ok(1)
    }
}

/// Whether local requests must present a bridge capability.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CapabilityGate {
    /// Mint a capability and require it on forwarded requests.
    Enabled,
    /// Do not mint or compare a capability.
    Disabled,
}

/// How browser requests obtain the existing bridge capability cookie.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum BootstrapMode {
    /// Opt-in reusable capability URL for legacy tests or callers that explicitly
    /// choose static bootstrap.
    StaticCapability,
    /// Default: accept only fresh, single-use, thirty-second browser authorization tokens.
    #[default]
    OneTimeToken,
}

/// Cloneable in-process authority to issue browser authorization links.
/// It carries no reusable capability URL and deliberately has no Debug output.
#[derive(Clone)]
pub struct BrowserAuthorizer {
    port: u16,
    started: Instant,
    tokens: Arc<Mutex<bridge::BootstrapTokens>>,
}

/// Failure to issue a path-carrying browser link. It never includes the destination.
#[derive(Debug)]
pub enum BrowserAuthorizationError {
    /// The destination is not a safe origin-relative path.
    InvalidPath,
    /// Secure random generation failed.
    Capability(BridgeStartError),
}

impl BrowserAuthorizer {
    /// Mint a new single-use browser link. Never log or persist the result.
    ///
    /// # Errors
    /// Returns an error if secure random generation fails.
    pub fn issue_url(&self) -> Result<String, BridgeStartError> {
        self.issue_validated_url("/")
    }

    /// Mint a single-use link that opens an origin-relative destination.
    /// The destination stays in memory and never appears in the authorization URL.
    ///
    /// # Errors
    /// Returns an error for an unsafe destination or failed secure random generation.
    pub fn issue_url_for_path(&self, path: &str) -> Result<String, BrowserAuthorizationError> {
        if !safe_destination(path) {
            return Err(BrowserAuthorizationError::InvalidPath);
        }
        self.issue_validated_url(path)
            .map_err(BrowserAuthorizationError::Capability)
    }

    fn issue_validated_url(&self, path: &str) -> Result<String, BridgeStartError> {
        let token = mint_capability()?;
        self.tokens
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .issue(
                token.as_str().to_owned(),
                self.started.elapsed().as_millis(),
                path.to_owned(),
            );
        Ok(format!(
            "http://127.0.0.1:{}{}?token={}",
            self.port,
            BOOTSTRAP_ROUTE,
            token.as_str()
        ))
    }

    fn consume(&self, token: &str) -> Option<String> {
        self.tokens
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .consume(token, self.started.elapsed().as_millis())
    }
}

/// Whether `path` is an origin-relative destination a browser link may open.
fn safe_destination(path: &str) -> bool {
    path.starts_with('/')
        && !path.starts_with("//")
        && path
            .bytes()
            .all(|byte| (b'!'..=b'~').contains(&byte) && byte != b'\\')
}

/// Complete response returned locally without opening an upstream stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalResponse {
    /// HTTP response status.
    pub status: u16,
    /// HTTP response content type.
    pub content_type: String,
    /// Complete response body.
    pub body: Vec<u8>,
}

/// Owned point-in-time status for one journal bridge.
///
/// The bridge's local HTTP answer to a failed dial is always `502`. These
/// fields carry what that answer cannot: whether the journal was reached, and
/// how it refused. They implement the client half of the SPL session
/// protocol's handshake-refusal rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JournalBridgeStatus {
    /// Whether the bridge accept loop has not exited.
    pub listener_active: bool,
    /// Whether the listener has accepted at least one TCP connection.
    pub contacted: bool,
    /// Whether the current persistent carrier is live.
    pub carrier_live: bool,
    /// Why the bridge stopped dialing, if it has. Latched once and never
    /// cleared; only access denied (49) and an exhausted refusal bound latch.
    /// Certificate unknown (46) never latches.
    pub terminal_reason: Option<JournalBridgeTerminalReason>,
    /// How the most recent carrier attempt failed, if the journal has not
    /// accepted a carrier since. Cleared when the journal accepts one.
    pub last_failure: Option<JournalBridgeFailure>,
    /// Refusals counted toward [`JournalBridgeTerminalReason::RefusalsExhausted`]
    /// since the journal last accepted a carrier. See [`REFUSAL_LIMIT`].
    pub refusals: u32,
    /// Accepted connection tasks that have not completed.
    pub active_requests: usize,
}

/// Why a journal bridge stopped dialing; latched once and never cleared.
pub type JournalBridgeTerminalReason = HandshakeStop;

/// How one attempt to reach the journal failed.
pub type JournalBridgeFailure = HandshakeFailure;

pub use crate::handshake::{HandshakeFailure, HandshakeStop, REFUSAL_LIMIT, REFUSAL_SPACING};

const STATUS_EVENT_CAPACITY: usize = 64;

pub(crate) struct StatusState {
    record: Mutex<StatusRecord>,
    events: broadcast::Sender<JournalBridgeStatus>,
}

pub(crate) type SharedStatus = Arc<StatusState>;

pub(crate) struct StatusRecord {
    pub(crate) snapshot: JournalBridgeStatus,
    pub(crate) current_carrier: Option<Arc<()>>,
    refusals: RefusalTracker,
    /// The newest carrier attempt; outcomes of older attempts are ignored.
    attempt: u64,
}

impl StatusRecord {
    fn publish_refusals(&mut self) {
        self.snapshot.terminal_reason = self.refusals.stop();
        self.snapshot.last_failure = self.refusals.last_failure();
        self.snapshot.refusals = self.refusals.refusals();
    }
}

pub(crate) struct StatusGuard<'a> {
    guard: MutexGuard<'a, StatusRecord>,
    events: &'a broadcast::Sender<JournalBridgeStatus>,
    initial: JournalBridgeStatus,
}

impl Deref for StatusGuard<'_> {
    type Target = StatusRecord;

    fn deref(&self) -> &Self::Target {
        &self.guard
    }
}

impl DerefMut for StatusGuard<'_> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.guard
    }
}

impl Drop for StatusGuard<'_> {
    fn drop(&mut self) {
        if self.guard.snapshot != self.initial {
            let _ = self.events.send(self.guard.snapshot);
        }
    }
}

pub(crate) fn lock_status(status: &SharedStatus) -> StatusGuard<'_> {
    let guard = match status.record.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    };
    let initial = guard.snapshot;
    StatusGuard {
        guard,
        events: &status.events,
        initial,
    }
}

pub(crate) fn new_status() -> SharedStatus {
    new_status_with_refusals(None, 0)
}

pub(crate) fn new_status_with_refusals(
    initial: Option<PersistedRefusalState>,
    now_unix_ms: i64,
) -> SharedStatus {
    let refusals = initial.map_or_else(RefusalTracker::new, |state| {
        RefusalTracker::from_persisted(state, now_unix_ms)
    });
    let snapshot = JournalBridgeStatus {
        listener_active: false,
        contacted: false,
        carrier_live: false,
        terminal_reason: refusals.stop(),
        last_failure: refusals.last_failure(),
        refusals: refusals.refusals(),
        active_requests: 0,
    };
    let (events, _) = broadcast::channel(STATUS_EVENT_CAPACITY);
    Arc::new(StatusState {
        record: Mutex::new(StatusRecord {
            snapshot,
            current_carrier: None,
            refusals,
            attempt: 0,
        }),
        events,
    })
}

pub(crate) fn persisted_refusal_state(
    status: &SharedStatus,
    now_unix_ms: i64,
) -> PersistedRefusalState {
    lock_status(status).refusals.to_persisted(now_unix_ms)
}

/// Stop the bridge for access denied, whether or not the attempt was resolved.
pub(crate) fn latch_tls_access_denied(status: &SharedStatus) {
    let mut record = lock_status(status);
    record.refusals.deny();
    record.publish_refusals();
}

/// Start a carrier attempt; its outcome counts only while no newer attempt has started.
pub(crate) fn begin_carrier_attempt(status: &SharedStatus) -> u64 {
    let mut record = lock_status(status);
    record.attempt = record.attempt.wrapping_add(1);
    record.attempt
}

/// Record that the journal accepted a carrier: only this clears the refusal count.
pub(crate) fn record_carrier_accepted(status: &SharedStatus, attempt: u64) {
    let mut record = lock_status(status);
    if record.attempt != attempt {
        return;
    }
    record.refusals.accepted();
    record.publish_refusals();
}

/// Record how one carrier attempt failed.
pub(crate) fn record_carrier_failure(
    status: &SharedStatus,
    attempt: u64,
    failure: HandshakeFailure,
) {
    let mut record = lock_status(status);
    if record.attempt != attempt {
        return;
    }
    record.refusals.failed(failure);
    record.publish_refusals();
}

fn status_snapshot(status: &SharedStatus) -> JournalBridgeStatus {
    lock_status(status).snapshot
}

fn status_subscription(status: &SharedStatus) -> JournalBridgeStatusSubscription {
    let record = lock_status(status);
    let receiver = status.events.subscribe();
    JournalBridgeStatusSubscription {
        initial: record.snapshot,
        receiver,
    }
}

struct ListenerActiveGuard {
    status: SharedStatus,
}

impl ListenerActiveGuard {
    fn new(status: SharedStatus) -> Self {
        lock_status(&status).snapshot.listener_active = true;
        Self { status }
    }
}

impl Drop for ListenerActiveGuard {
    fn drop(&mut self) {
        lock_status(&self.status).snapshot.listener_active = false;
    }
}

struct ActiveRequestGuard {
    status: SharedStatus,
}

impl ActiveRequestGuard {
    /// `loopback` marks the bridge contacted: that flag reports loopback TCP use.
    fn new(status: SharedStatus, loopback: bool) -> Self {
        let mut record = lock_status(&status);
        if loopback {
            record.snapshot.contacted = true;
        }
        record.snapshot.active_requests = record.snapshot.active_requests.saturating_add(1);
        drop(record);
        Self { status }
    }
}

impl Drop for ActiveRequestGuard {
    fn drop(&mut self) {
        let mut record = lock_status(&self.status);
        record.snapshot.active_requests = record.snapshot.active_requests.saturating_sub(1);
    }
}

/// Consumer-selected behavior for one loopback bridge.
#[derive(Clone)]
#[expect(
    clippy::type_complexity,
    reason = "the two public policy hooks keep their complete synchronous per-request signatures visible"
)]
pub struct BridgePolicy {
    /// IPv4 loopback port to bind, or zero for an ephemeral port.
    pub port: u16,
    /// Whether requests require a minted capability.
    pub capability_gate: CapabilityGate,
    /// Browser bootstrap behavior; ignored when the capability gate is disabled.
    pub bootstrap_mode: BootstrapMode,
    /// Predicate selecting responses that are delivered incrementally.
    /// Selected requests forward their real method and body; the default
    /// bodyless `GET /sse/events` is unchanged, while a GET with a body forwards it.
    pub stream_response: Arc<dyn Fn(&RequestHead) -> bool + Send + Sync>,
    /// Optionally answer an authorized request without opening an upstream
    /// stream. The hook receives one coherent owned-status view by reference.
    pub local_response:
        Arc<dyn Fn(&RequestHead, &JournalBridgeStatus) -> Option<LocalResponse> + Send + Sync>,
    /// Produce attribution headers from the unfiltered authorized request.
    ///
    /// The bridge never promotes a caller-supplied header on its own: every
    /// attribution header reaching upstream was produced by consumer code that
    /// saw the request. Fields with invalid names or CR, LF, or NUL in their
    /// values are dropped. Cookies are dropped, and reserved header names can
    /// never be attributed.
    ///
    /// This hook does not authenticate the caller or bind attribution to a
    /// caller identity. Consumer code that copies a caller header verbatim
    /// reopens forgery, and this crate cannot prevent that.
    pub attribution_headers: Arc<dyn Fn(&RequestHead) -> Vec<(String, String)> + Send + Sync>,
    /// Maximum request body accepted from a local client.
    pub max_request_body_bytes: usize,
}

impl Default for BridgePolicy {
    fn default() -> Self {
        Self {
            port: 0,
            capability_gate: CapabilityGate::Enabled,
            bootstrap_mode: BootstrapMode::OneTimeToken,
            stream_response: Arc::new(|head| head.method == "GET" && head.path() == "/sse/events"),
            local_response: Arc::new(|_, _| None),
            attribution_headers: Arc::new(|_| Vec::new()),
            max_request_body_bytes: 8 * 1024 * 1024,
        }
    }
}

/// Consumer seam used by the journal bridge to authenticate and open carriers.
///
/// Implementations must add the consumer's complete authentication-header set.
/// Two prior mobile 401 regressions were missing-header bugs, so the bridge must
/// not selectively omit one of the consumer's redundant authentication forms.
pub trait CarrierOpener: Send + Sync + 'static {
    /// Add consumer authentication to the already-filtered upstream headers.
    ///
    /// # Errors
    ///
    /// Returns a transport error when required consumer authentication is absent.
    fn proxy_headers(
        &self,
        upstream_headers: &[(String, String)],
    ) -> Result<Vec<(String, String)>, TransportError>;

    /// Open a direct-or-relay carrier and return it opaquely to the bridge.
    fn dial_carrier(
        &self,
    ) -> Pin<Box<dyn Future<Output = Result<DialedCarrier, TransportError>> + Send + '_>>;
}

/// Consumer-owned inputs used to start one loopback journal bridge.
pub struct JournalBridgeConfig {
    /// Header policy and carrier dialer for the paired consumer identity.
    pub opener: Arc<dyn CarrierOpener>,
    /// Product-selected cookie and header names used by bridge transforms.
    pub bridge_names: BridgeNames,
    /// Direct endpoint hosts accepted when rewriting journal redirects.
    pub endpoint_hosts: Vec<String>,
    /// Listener, authorization, streaming, header, and request-size behavior.
    pub policy: BridgePolicy,
}

/// Consumer-owned inputs used to start one listenerless authenticated-only journal bridge.
///
/// Serves only streams passed to [`AuthenticatedConnections::serve`]; binds no
/// loopback TCP listener, mints no loopback capability, and issues no browser
/// grants.
#[expect(
    clippy::type_complexity,
    reason = "the policy hooks keep their complete synchronous per-request signatures visible"
)]
pub struct AuthenticatedBridgeConfig {
    /// Header policy and carrier dialer for the paired consumer identity.
    pub opener: Arc<dyn CarrierOpener>,
    /// Product-selected cookie and header names used by bridge transforms.
    pub bridge_names: BridgeNames,
    /// Predicate selecting responses that are delivered incrementally.
    pub stream_response: Arc<dyn Fn(&RequestHead) -> bool + Send + Sync>,
    /// Optionally answer a request without opening an upstream stream.
    pub local_response:
        Arc<dyn Fn(&RequestHead, &JournalBridgeStatus) -> Option<LocalResponse> + Send + Sync>,
    /// Produce attribution headers from the unfiltered request.
    pub attribution_headers: Arc<dyn Fn(&RequestHead) -> Vec<(String, String)> + Send + Sync>,
    /// Maximum request body accepted from a local client.
    pub max_request_body_bytes: usize,
}

impl AuthenticatedBridgeConfig {
    /// Construct a listenerless bridge configuration with the default streaming,
    /// local-response, attribution, and request-size settings.
    pub fn new(opener: Arc<dyn CarrierOpener>, bridge_names: BridgeNames) -> Self {
        let defaults = BridgePolicy::default();
        Self {
            opener,
            bridge_names,
            stream_response: defaults.stream_response,
            local_response: defaults.local_response,
            attribution_headers: defaults.attribution_headers,
            max_request_body_bytes: defaults.max_request_body_bytes,
        }
    }
}

/// Running listenerless authenticated-only journal bridge and its shutdown controls.
///
/// Binds zero loopback TCP sockets and serves only streams handed to
/// [`AuthenticatedConnections::serve`].
pub struct AuthenticatedBridgeHandle {
    authenticated: AuthenticatedConnections,
    status: SharedStatus,
    shutdown: oneshot::Sender<()>,
    join: JoinHandle<JournalBridgeStatus>,
}

impl AuthenticatedBridgeHandle {
    /// Return cloneable read access to this bridge's status.
    pub fn status_reader(&self) -> JournalBridgeStatusReader {
        JournalBridgeStatusReader {
            status: self.status.clone(),
        }
    }

    /// Return one coherent owned bridge-status snapshot.
    pub fn status(&self) -> JournalBridgeStatus {
        status_snapshot(&self.status)
    }

    /// Subscribe to ordered status transitions without a snapshot/subscription race.
    pub fn subscribe_status(&self) -> JournalBridgeStatusSubscription {
        status_subscription(&self.status)
    }

    /// Return the handle that serves consumer-authenticated local streams.
    pub fn authenticated_connections(&self) -> AuthenticatedConnections {
        self.authenticated.clone()
    }

    /// Request shutdown without waiting for the bridge task to exit.
    pub fn begin_shutdown(self) {
        let _ = self.shutdown.send(());
    }

    /// Request shutdown, wait for every accepted request task, and return the
    /// final quiescent status.
    pub async fn shutdown_and_wait(self) -> JournalBridgeStatus {
        let Self {
            status,
            shutdown,
            join,
            ..
        } = self;
        let _ = shutdown.send(());
        match join.await {
            Ok(snapshot) => snapshot,
            Err(_) => status_snapshot(&status),
        }
    }
}

/// Outcome of binding the loopback proxy listener.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoopbackBinding {
    /// Bound IPv4 loopback port.
    pub port: u16,
    /// Whether the requested preferred port was bound (`true` when `requested == 0`
    /// or the preferred port succeeded).
    pub used_preferred: bool,
    /// Reason an ephemeral port was chosen instead of the preferred port, if any.
    pub fallback_reason: Option<String>,
}

/// Additive extensions for [`start_with_extensions`] keeping [`BridgePolicy`]
/// unchanged for existing callers.
pub struct BridgeExtensions {
    /// Retry a busy preferred port and fall back to ephemeral port `0` if still occupied.
    pub preferred_port_fallback: bool,
    /// Retry budget in milliseconds when `preferred_port_fallback` is enabled (50 ms step).
    pub preferred_port_retry_ms: u64,
    /// Caller-supplied process-scoped capability cookie value (wiped on drop).
    /// Disables `/_bridge/bootstrap` automatically when set.
    pub fixed_capability: Option<Zeroizing<String>>,
    /// Explicitly disable `/_bridge/bootstrap`, returning `403` on requests to it.
    pub disable_bootstrap: bool,
    /// Optional diagnostic response header emitted on `403` loopback refusals
    /// (for example `"X-SPL-Loopback-Refused"`).
    pub refusal_header_name: Option<String>,
    /// Optional 64-bit request body limit overriding `BridgePolicy::max_request_body_bytes`.
    pub max_request_body_bytes_u64: Option<u64>,
    /// Optional persisted refusal tracker seed `(state, now_unix_ms)`.
    pub initial_refusals: Option<(PersistedRefusalState, i64)>,
    /// Optional keepalive policy for newly created bridge carriers.
    pub keepalive: Option<KeepalivePolicy>,
}

impl Default for BridgeExtensions {
    fn default() -> Self {
        Self {
            preferred_port_fallback: false,
            preferred_port_retry_ms: 250,
            fixed_capability: None,
            disable_bootstrap: false,
            refusal_header_name: None,
            max_request_body_bytes_u64: None,
            initial_refusals: None,
            keepalive: None,
        }
    }
}

/// Running loopback journal bridge and its shutdown controls.
pub struct JournalBridgeHandle {
    binding: LoopbackBinding,
    port: u16,
    capability: CapabilityState,
    capability_cookie_name: String,
    browser_authorizer: Option<BrowserAuthorizer>,
    disable_bootstrap: bool,
    authenticated: AuthenticatedConnections,
    status: SharedStatus,
    shutdown: oneshot::Sender<()>,
    join: JoinHandle<JournalBridgeStatus>,
}

/// Ordered status stream for one bridge.
///
/// The initial snapshot and receiver are captured under the same status lock.
/// A slow consumer receives an explicit [`broadcast::error::RecvError::Lagged`]
/// instead of silently missing a carrier transition.
pub struct JournalBridgeStatusSubscription {
    initial: JournalBridgeStatus,
    receiver: broadcast::Receiver<JournalBridgeStatus>,
}

impl JournalBridgeStatusSubscription {
    /// Status at the instant the subscription was created.
    pub fn initial(&self) -> JournalBridgeStatus {
        self.initial
    }

    /// Receive the next ordered status transition.
    ///
    /// # Errors
    ///
    /// Returns `Closed` after the bridge drops its sender, or `Lagged` with the
    /// exact number of skipped transitions when the bounded receiver falls behind.
    pub async fn recv(&mut self) -> Result<JournalBridgeStatus, broadcast::error::RecvError> {
        self.receiver.recv().await
    }
}

/// Cloneable read access to one bridge's status, for code that does not own
/// the bridge handle.
#[derive(Clone)]
pub struct JournalBridgeStatusReader {
    status: SharedStatus,
}

impl JournalBridgeStatusReader {
    /// Return one coherent owned bridge-status snapshot.
    pub fn status(&self) -> JournalBridgeStatus {
        status_snapshot(&self.status)
    }

    /// Subscribe to ordered status transitions without a snapshot/subscription race.
    pub fn subscribe(&self) -> JournalBridgeStatusSubscription {
        status_subscription(&self.status)
    }
}

impl JournalBridgeHandle {
    /// Return cloneable read access to this bridge's status.
    pub fn status_reader(&self) -> JournalBridgeStatusReader {
        JournalBridgeStatusReader {
            status: self.status.clone(),
        }
    }

    /// Return the bound loopback TCP port.
    pub fn port(&self) -> u16 {
        self.port
    }

    /// Return the full loopback bind result (preferred vs ephemeral fallback).
    pub fn binding(&self) -> LoopbackBinding {
        self.binding.clone()
    }

    /// Whether the loopback listener has accepted at least one TCP connection.
    /// Write-once observation flag (set at accept, before HTTP parse).
    pub fn contacted(&self) -> bool {
        self.status().contacted
    }

    /// Return one coherent owned bridge-status snapshot.
    pub fn status(&self) -> JournalBridgeStatus {
        status_snapshot(&self.status)
    }

    /// Subscribe to ordered status transitions without a snapshot/subscription race.
    pub fn subscribe_status(&self) -> JournalBridgeStatusSubscription {
        status_subscription(&self.status)
    }

    /// Return the reusable URL only for the static bootstrap mode.
    pub fn bootstrap_url(&self) -> Option<String> {
        if self.disable_bootstrap || self.browser_authorizer.is_some() {
            return None;
        }
        self.capability.value().map(|capability| {
            format!(
                "http://127.0.0.1:{}{}?cap={capability}",
                self.port, BOOTSTRAP_ROUTE
            )
        })
    }

    /// Return the handle that serves consumer-authenticated local streams.
    pub fn authenticated_connections(&self) -> AuthenticatedConnections {
        self.authenticated.clone()
    }

    /// Return the issuer when this bridge uses one-time browser links (the
    /// default when the capability gate is enabled).
    pub fn browser_authorizer(&self) -> Option<BrowserAuthorizer> {
        self.browser_authorizer.clone()
    }

    /// Get the capability cookie for a trusted in-process client's cookie jar.
    /// Never put this value into a URL, log, or persistent state.
    pub fn capability_cookie(&self) -> Option<String> {
        self.capability.value().map(|cap| {
            format!(
                "{}={cap}; {}",
                self.capability_cookie_name,
                bridge::bootstrap_cookie_attributes()
            )
        })
    }

    /// Request shutdown without waiting for the bridge task to exit.
    pub fn begin_shutdown(self) {
        let _ = self.shutdown.send(());
    }

    /// Request shutdown, wait for every accepted request task, and return the
    /// final quiescent status.
    pub async fn shutdown_and_wait(self) -> JournalBridgeStatus {
        let Self {
            status,
            shutdown,
            join,
            ..
        } = self;
        let _ = shutdown.send(());
        match join.await {
            Ok(snapshot) => snapshot,
            Err(_) => status_snapshot(&status),
        }
    }
}

#[derive(Clone)]
enum CapabilityState {
    Enabled(Arc<Zeroizing<String>>),
    Disabled,
}

impl CapabilityState {
    fn value(&self) -> Option<&str> {
        match self {
            Self::Enabled(capability) => Some(capability.as_str()),
            Self::Disabled => None,
        }
    }

    fn bootstrap_capability(&self, path: &str) -> Option<&str> {
        if path == BOOTSTRAP_ROUTE {
            self.value()
        } else {
            None
        }
    }
}

struct LoopbackState {
    capability: CapabilityState,
    browser_authorizer: Option<BrowserAuthorizer>,
    disable_bootstrap: bool,
    refusal_header_name: Option<String>,
    port: u16,
    journal_hosts: Vec<String>,
    loopback_origin: String,
}

#[expect(
    clippy::type_complexity,
    reason = "the runtime retains the public policy hook signatures without adapter types"
)]
struct BridgeRuntime {
    carrier: Arc<MuxCarrier>,
    owns_carrier: bool,
    status: SharedStatus,
    loopback: Option<LoopbackState>,
    bridge_names: BridgeNames,
    stream_response: Arc<dyn Fn(&RequestHead) -> bool + Send + Sync>,
    local_response:
        Arc<dyn Fn(&RequestHead, &JournalBridgeStatus) -> Option<LocalResponse> + Send + Sync>,
    attribution_headers: Arc<dyn Fn(&RequestHead) -> Vec<(String, String)> + Send + Sync>,
    max_request_body_bytes: u64,
}

impl BridgeRuntime {
    fn response_headers(&self, upstream: &[(String, String)]) -> Vec<(String, String)> {
        let (journal_hosts, loopback_origin) = match self.loopback.as_ref() {
            Some(loopback) => (
                loopback.journal_hosts.as_slice(),
                loopback.loopback_origin.as_str(),
            ),
            None => (&[][..], ""),
        };
        bridge::response_headers(upstream, journal_hosts, loopback_origin, &self.bridge_names)
    }
}

#[derive(Debug)]
/// Failure while constructing a loopback journal bridge.
pub enum BridgeStartError {
    /// Secure capability generation failed.
    Capability(TransportError),
    /// The loopback listener could not bind or report its address.
    Bind(std::io::Error),
}

/// Start a bridge bound to the configured IPv4 loopback port.
///
/// # Errors
///
/// Returns [`BridgeStartError::Capability`] if secure capability generation
/// fails while the gate is enabled, or [`BridgeStartError::Bind`] for loopback
/// listener failures.
pub async fn start(config: JournalBridgeConfig) -> Result<JournalBridgeHandle, BridgeStartError> {
    start_with_extensions(config, BridgeExtensions::default()).await
}

/// Start a bridge bound to IPv4 loopback with additive [`BridgeExtensions`].
///
/// # Errors
///
/// Returns [`BridgeStartError::Capability`] if secure capability generation
/// fails while the gate is enabled, or [`BridgeStartError::Bind`] for loopback
/// listener failures.
pub async fn start_with_extensions(
    config: JournalBridgeConfig,
    extensions: BridgeExtensions,
) -> Result<JournalBridgeHandle, BridgeStartError> {
    let (initial_refusals, now_unix_ms) = extensions
        .initial_refusals
        .map_or((None, 0), |(state, now)| (Some(state), now));
    let status = new_status_with_refusals(initial_refusals, now_unix_ms);
    let carrier_options = MuxCarrierOptions {
        keepalive: extensions.keepalive.unwrap_or_default(),
        ..MuxCarrierOptions::default()
    };
    let carrier = Arc::new(MuxCarrier::with_options(
        config.opener.clone(),
        carrier_options,
        status,
    ));
    start_with_extensions_on_carrier(config, extensions, carrier, true, None).await
}

#[expect(
    clippy::too_many_lines,
    reason = "bridge startup keeps listener binding, capability setup, and runtime wiring in one place"
)]
pub(crate) async fn start_with_extensions_on_carrier(
    config: JournalBridgeConfig,
    extensions: BridgeExtensions,
    carrier: Arc<MuxCarrier>,
    owns_carrier: bool,
    reservation: Option<&LoopbackReservation>,
) -> Result<JournalBridgeHandle, BridgeStartError> {
    let JournalBridgeConfig {
        opener: _,
        bridge_names,
        endpoint_hosts,
        policy,
    } = config;
    let BridgePolicy {
        port: requested_port,
        capability_gate,
        bootstrap_mode,
        stream_response,
        local_response,
        attribution_headers,
        max_request_body_bytes,
    } = policy;
    let BridgeExtensions {
        preferred_port_fallback,
        preferred_port_retry_ms,
        fixed_capability,
        disable_bootstrap,
        refusal_header_name,
        max_request_body_bytes_u64,
        initial_refusals: _,
        keepalive: _,
    } = extensions;
    let mut journal_hosts = Vec::with_capacity(endpoint_hosts.len() + 1);
    // No `spl.local` occurrence exists in the vendored `.proto-ref/` mirror;
    // it remains the conventional hostname for transport redirect rewriting.
    journal_hosts.push("spl.local".to_string());
    journal_hosts.extend(endpoint_hosts);
    let status = carrier.status().clone();
    let disable_bootstrap = disable_bootstrap || fixed_capability.is_some();

    let capability = match (capability_gate, fixed_capability) {
        (CapabilityGate::Enabled, Some(fixed)) => CapabilityState::Enabled(Arc::new(fixed)),
        (CapabilityGate::Enabled, None) => CapabilityState::Enabled(Arc::new(mint_capability()?)),
        (CapabilityGate::Disabled, _) => CapabilityState::Disabled,
    };
    let (listener, binding) = if let Some(owner) = reservation {
        if capability.value().is_none_or(str::is_empty) {
            return Err(BridgeStartError::Bind(
                std::io::ErrorKind::PermissionDenied.into(),
            ));
        }
        owner
            .attach(
                requested_port,
                preferred_port_fallback,
                preferred_port_retry_ms,
            )
            .await?
    } else {
        let (tcp, binding) = bind_loopback_listener(
            requested_port,
            preferred_port_fallback,
            preferred_port_retry_ms,
        )
        .await?;
        (TcpSource::Direct(tcp), binding)
    };
    let port = binding.port;
    let browser_authorizer = (!disable_bootstrap
        && capability.value().is_some()
        && bootstrap_mode == BootstrapMode::OneTimeToken)
        .then(|| BrowserAuthorizer {
            port,
            started: Instant::now(),
            tokens: Arc::new(Mutex::new(bridge::BootstrapTokens::default())),
        });
    let capability_cookie_name = bridge_names.capability_cookie_name.clone();
    let effective_max_body = max_request_body_bytes_u64.unwrap_or(max_request_body_bytes as u64);
    let runtime = Arc::new(BridgeRuntime {
        carrier,
        owns_carrier,
        status: status.clone(),
        loopback: Some(LoopbackState {
            capability: capability.clone(),
            browser_authorizer: browser_authorizer.clone(),
            disable_bootstrap,
            refusal_header_name,
            port,
            journal_hosts,
            loopback_origin: format!("http://127.0.0.1:{port}"),
        }),
        bridge_names,
        stream_response,
        local_response,
        attribution_headers,
        max_request_body_bytes: effective_max_body,
    });
    let (shutdown, shutdown_rx) = oneshot::channel();
    let (connection_shutdown, connection_shutdown_rx) = watch::channel(false);
    let (authenticated_tx, authenticated_rx) = mpsc::channel(AUTHENTICATED_QUEUE);

    let listener_guard = ListenerActiveGuard::new(status.clone());
    let join = tokio::spawn(accept_loop(
        Listeners {
            tcp: Some(listener),
            authenticated: authenticated_rx,
        },
        shutdown_rx,
        connection_shutdown,
        connection_shutdown_rx,
        runtime,
        listener_guard,
    ));

    Ok(JournalBridgeHandle {
        binding,
        port,
        capability,
        capability_cookie_name,
        browser_authorizer,
        disable_bootstrap,
        authenticated: AuthenticatedConnections {
            sender: authenticated_tx,
        },
        status,
        shutdown,
        join,
    })
}

async fn bind_loopback_listener(
    requested_port: u16,
    fallback: bool,
    retry_ms: u64,
) -> Result<(TcpListener, LoopbackBinding), BridgeStartError> {
    let retry_budget = Duration::from_millis(retry_ms);
    let started = tokio::time::Instant::now();
    loop {
        match TcpListener::bind(("127.0.0.1", requested_port)).await {
            Ok(listener) => {
                let port = listener
                    .local_addr()
                    .map_err(BridgeStartError::Bind)?
                    .port();
                return Ok((
                    listener,
                    LoopbackBinding {
                        port,
                        used_preferred: true,
                        fallback_reason: None,
                    },
                ));
            }
            Err(error)
                if requested_port != 0
                    && fallback
                    && error.kind() == std::io::ErrorKind::AddrInUse =>
            {
                if started.elapsed() < retry_budget {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
                let listener = match TcpListener::bind(("127.0.0.1", 0)).await {
                    Ok(listener) => listener,
                    Err(fallback_err) => {
                        tracing::error!(
                            target: "journal_bridge",
                            category = FailureCategory::LocalBind.token(),
                            error_kind = ?fallback_err.kind()
                        );
                        return Err(BridgeStartError::Bind(fallback_err));
                    }
                };
                let port = listener
                    .local_addr()
                    .map_err(BridgeStartError::Bind)?
                    .port();
                return Ok((
                    listener,
                    LoopbackBinding {
                        port,
                        used_preferred: false,
                        fallback_reason: Some("addr_in_use".to_string()),
                    },
                ));
            }
            Err(error) => {
                tracing::error!(
                    target: "journal_bridge",
                    category = FailureCategory::LocalBind.token(),
                    error_kind = ?error.kind()
                );
                return Err(BridgeStartError::Bind(error));
            }
        }
    }
}

/// Start a listenerless bridge serving only consumer-authenticated local streams.
///
/// Binds zero loopback TCP sockets, mints no loopback capability, and issues no
/// browser grants. Consumers hand already-authenticated streams (such as an
/// in-process `tokio::io::duplex` pair or a same-account IPC stream) to
/// [`AuthenticatedBridgeHandle::authenticated_connections`].
///
/// # Panics
///
/// Panics if called outside a Tokio runtime context.
pub fn start_authenticated(config: AuthenticatedBridgeConfig) -> AuthenticatedBridgeHandle {
    let AuthenticatedBridgeConfig {
        opener,
        bridge_names,
        stream_response,
        local_response,
        attribution_headers,
        max_request_body_bytes,
    } = config;
    let status = new_status();
    let carrier = Arc::new(MuxCarrier::new(opener, status.clone()));
    let runtime = Arc::new(BridgeRuntime {
        carrier,
        owns_carrier: true,
        status: status.clone(),
        loopback: None,
        bridge_names,
        stream_response,
        local_response,
        attribution_headers,
        max_request_body_bytes: max_request_body_bytes as u64,
    });
    let (shutdown, shutdown_rx) = oneshot::channel();
    let (connection_shutdown, connection_shutdown_rx) = watch::channel(false);
    let (authenticated_tx, authenticated_rx) = mpsc::channel(AUTHENTICATED_QUEUE);

    let listener_guard = ListenerActiveGuard::new(status.clone());
    let join = tokio::spawn(accept_loop(
        Listeners {
            tcp: None,
            authenticated: authenticated_rx,
        },
        shutdown_rx,
        connection_shutdown,
        connection_shutdown_rx,
        runtime,
        listener_guard,
    ));

    AuthenticatedBridgeHandle {
        authenticated: AuthenticatedConnections {
            sender: authenticated_tx,
        },
        status,
        shutdown,
        join,
    }
}

fn mint_capability() -> Result<Zeroizing<String>, BridgeStartError> {
    let mut bytes = [0u8; 32];
    rustls::crypto::aws_lc_rs::default_provider()
        .secure_random
        .fill(&mut bytes)
        .map_err(|error| {
            BridgeStartError::Capability(TransportError::Crypto(format!(
                "journal bridge capability rng: {error:?}"
            )))
        })?;
    let encoded = Zeroizing::new(hex_encode(&bytes));
    bytes.zeroize();
    Ok(encoded)
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

/// App-owned loopback address for successive sessions of one journal.
/// Stop the serving bridge and retire all users of the origin before release.
/// The first successful bind chooses the port for the reservation's lifetime.
#[derive(Default)]
pub struct LoopbackReservation(tokio::sync::Mutex<Reservation>);

type AttachReply = oneshot::Sender<std::io::Result<mpsc::Receiver<TcpStream>>>;

#[derive(Default)]
enum Reservation {
    #[default]
    New,
    Bound {
        port: u16,
        attach: mpsc::Sender<AttachReply>,
        task: JoinHandle<()>,
    },
    Released,
}

impl LoopbackReservation {
    async fn attach(
        &self,
        requested: u16,
        fallback: bool,
        retry_ms: u64,
    ) -> Result<(TcpSource, LoopbackBinding), BridgeStartError> {
        let mut state = self.0.lock().await;
        let binding = if matches!(*state, Reservation::New) {
            let (listener, binding) = bind_loopback_listener(requested, fallback, retry_ms).await?;
            let backlog = listener.into_std().map_err(BridgeStartError::Bind)?;
            let listener = backlog
                .try_clone()
                .and_then(TcpListener::from_std)
                .map_err(BridgeStartError::Bind)?;
            let (attach, inbox) = mpsc::channel(1);
            *state = Reservation::Bound {
                port: binding.port,
                attach,
                task: tokio::spawn(route_loopback(listener, backlog, inbox)),
            };
            Some(binding)
        } else {
            None
        };
        let closed = || BridgeStartError::Bind(std::io::ErrorKind::BrokenPipe.into());
        let Reservation::Bound { port, attach, .. } = &*state else {
            return Err(closed());
        };
        let (reply, receiver) = oneshot::channel();
        attach.send(reply).await.map_err(|_| closed())?;
        let streams = receiver
            .await
            .map_err(|_| closed())?
            .map_err(BridgeStartError::Bind)?;
        let preferred = requested == 0 || requested == *port;
        Ok((
            TcpSource::Reserved(streams),
            binding.unwrap_or_else(|| LoopbackBinding {
                port: *port,
                used_preferred: preferred,
                fallback_reason: (!preferred).then(|| "reserved".to_owned()),
            }),
        ))
    }

    /// Permanently disable attachment and wait until the listener has closed.
    pub async fn release(&self) {
        let mut state = self.0.lock().await;
        if let Reservation::Bound { task, .. } =
            std::mem::replace(&mut *state, Reservation::Released)
        {
            task.abort();
            let _ = task.await;
        }
    }
}

// Tokio readiness can lag the kernel. Establish the handoff boundary with
// a nonblocking accept on the same socket. Fail closed under sustained load.
fn drain_backlog(listener: &std::net::TcpListener) -> std::io::Result<()> {
    for _ in 0..256 {
        match listener.accept() {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => return Ok(()),
            Err(e) => return Err(e),
        }
    }
    Err(std::io::ErrorKind::WouldBlock.into())
}

// Only the acceptor switches destinations. Each bridge owns its queue, so
// sockets already accepted cannot migrate. Dropping the owner closes the inbox.
async fn route_loopback(
    listener: TcpListener,
    backlog: std::net::TcpListener,
    mut inbox: mpsc::Receiver<AttachReply>,
) {
    let mut target: Option<mpsc::Sender<TcpStream>> = None;
    loop {
        tokio::select! {
            biased;
            reply = inbox.recv() => {
                let Some(reply) = reply else {return};
                if target.as_ref().is_some_and(|tx| !tx.is_closed()) {
                    let _ = reply.send(Err(std::io::ErrorKind::AddrInUse.into()));
                } else if let Err(error) = drain_backlog(&backlog) {
                    let _ = reply.send(Err(error));
                } else {
                    let (tx, rx) = mpsc::channel(64);
                    if reply.send(Ok(rx)).is_ok() {
                        target = Some(tx);
                    }
                }
            }
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, _)) => {
                        if let Some(tx) = &target {
                            let _ = tx.try_send(stream);
                        }
                    }
                    Err(_) => tokio::time::sleep(Duration::from_millis(10)).await,
                }
            }
        }
    }
}

enum TcpSource {
    Direct(TcpListener),
    Reserved(mpsc::Receiver<TcpStream>),
}

/// Every source of connections the accept loop serves.
struct Listeners {
    tcp: Option<TcpSource>,
    authenticated: mpsc::Receiver<Box<dyn AuthenticatedStream>>,
}

async fn accept_tcp(listener: Option<&mut TcpSource>) -> Option<std::io::Result<TcpStream>> {
    match listener {
        Some(TcpSource::Direct(tcp)) => Some(tcp.accept().await.map(|(stream, _)| stream)),
        Some(TcpSource::Reserved(rx)) => rx.recv().await.map(Ok),
        None => std::future::pending().await,
    }
}

async fn accept_loop(
    listeners: Listeners,
    mut shutdown: oneshot::Receiver<()>,
    connection_shutdown: watch::Sender<bool>,
    connection_shutdown_rx: watch::Receiver<bool>,
    runtime: Arc<BridgeRuntime>,
    listener_guard: ListenerActiveGuard,
) -> JournalBridgeStatus {
    let Listeners {
        tcp: mut listener,
        mut authenticated,
    } = listeners;
    let mut requests = JoinSet::new();
    let mut authenticated_open = true;
    loop {
        tokio::select! {
            biased;
            _ = &mut shutdown => {
                break;
            }
            Some(_) = requests.join_next(), if !requests.is_empty() => {}
            accepted = accept_tcp(listener.as_mut()) => {
                let Some(accepted) = accepted else { break };
                let Ok(stream) = accepted else {
                    continue;
                };
                crate::socket_util::configure_tcp_stream(&stream);
                let request_guard = ActiveRequestGuard::new(runtime.status.clone(), true);
                requests.spawn(handle_conn(
                    stream,
                    Admission::Loopback,
                    runtime.clone(),
                    request_guard,
                    connection_shutdown_rx.clone(),
                ));
            }
            incoming = authenticated.recv(), if authenticated_open => {
                let Some(stream) = incoming else {
                    authenticated_open = false;
                    continue;
                };
                let request_guard = ActiveRequestGuard::new(runtime.status.clone(), false);
                requests.spawn(handle_conn(
                    stream,
                    Admission::Authenticated,
                    runtime.clone(),
                    request_guard,
                    connection_shutdown_rx.clone(),
                ));
            }
        }
    }
    drop(listener);
    // Streams still queued were never accepted; dropping them closes them.
    drop(authenticated);
    let _ = connection_shutdown.send(true);
    if runtime.owns_carrier {
        runtime.carrier.shutdown().await;
    }
    while requests.join_next().await.is_some() {}
    drop(listener_guard);
    let snapshot = status_snapshot(&runtime.status);
    if snapshot.active_requests != 0 {
        tracing::error!(
            target: "journal_bridge",
            category = FailureCategory::UpstreamUnreachable.token(),
            code = "shutdown_not_quiescent",
            active_requests = snapshot.active_requests
        );
    }
    snapshot
}

#[expect(
    clippy::too_many_lines,
    reason = "loopback connection handling keeps head validation, bootstrap, refusal, local response, and forwarding together"
)]
async fn handle_conn<S: LocalIo>(
    mut stream: S,
    admission: Admission,
    runtime: Arc<BridgeRuntime>,
    _request_guard: ActiveRequestGuard,
    mut shutdown: watch::Receiver<bool>,
) {
    let refusal_header_name = runtime
        .loopback
        .as_ref()
        .and_then(|lb| lb.refusal_header_name.as_deref());
    let Some(validated_res) = until_shutdown(
        &mut shutdown,
        read_validated_request_head(
            &mut stream,
            runtime.max_request_body_bytes,
            refusal_header_name,
        ),
    )
    .await
    else {
        return;
    };
    let validated = match validated_res {
        HeadReadOutcome::Ok(validated) => validated,
        HeadReadOutcome::OversizeRefused => {
            runtime
                .carrier
                .stats()
                .capability_refusals
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            if let Some(hdr) = refusal_header_name {
                write_refusal_and_drain(stream, "", hdr, "oversize", &mut shutdown).await;
            }
            return;
        }
        HeadReadOutcome::Done => return,
    };
    let declared_body_len = validated.declared_body_len;
    let request_head = validated.head;
    let body_prefix = validated.body_prefix;

    // Bridge-owned routes are answered here and never forwarded upstream.
    if answer_reserved_route(
        &mut stream,
        admission,
        &request_head,
        &runtime,
        &mut shutdown,
    )
    .await
    {
        return;
    }

    let bootstrap = match admission {
        Admission::Loopback => runtime.loopback.as_ref().and_then(|loopback| {
            if loopback.disable_bootstrap && request_head.path() == BOOTSTRAP_ROUTE {
                return Some((loopback, None));
            }
            loopback
                .capability
                .bootstrap_capability(request_head.path())
                .map(|capability| (loopback, Some(capability)))
        }),
        Admission::Authenticated => None,
    };

    if let Some((loopback, maybe_capability)) = bootstrap {
        let Some(capability) = maybe_capability else {
            let reason = if bridge::check_loopback_host(&request_head, loopback.port).is_err() {
                RejectReason::BadHost
            } else {
                RejectReason::BadCapability
            };
            log_capability_reject(reason);
            runtime
                .carrier
                .stats()
                .capability_refusals
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            if let Some(hdr) = refusal_header_name {
                write_refusal_and_drain(
                    stream,
                    &request_head.method,
                    hdr,
                    reason.token(),
                    &mut shutdown,
                )
                .await;
            } else {
                let _ = until_shutdown(
                    &mut shutdown,
                    write_local_text(&mut stream, &request_head.method, 403, b"forbidden"),
                )
                .await;
            }
            return;
        };
        log_local_request(&request_head, "bootstrap");
        let _ = until_shutdown(
            &mut shutdown,
            handle_bootstrap(
                &mut stream,
                &request_head,
                capability,
                loopback.port,
                &runtime.bridge_names,
                loopback.browser_authorizer.as_ref(),
            ),
        )
        .await;
        return;
    }

    if let Err(reason) = admit(admission, &request_head, &runtime) {
        log_capability_reject(reason);
        runtime
            .carrier
            .stats()
            .capability_refusals
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        if let Some(hdr) = refusal_header_name {
            write_refusal_and_drain(
                stream,
                &request_head.method,
                hdr,
                reason.token(),
                &mut shutdown,
            )
            .await;
        } else {
            let _ = until_shutdown(
                &mut shutdown,
                write_local_text(&mut stream, &request_head.method, 403, b"forbidden"),
            )
            .await;
        }
        return;
    }

    let snapshot = status_snapshot(&runtime.status);
    if let Some(response) = (runtime.local_response)(&request_head, &snapshot) {
        log_local_request(&request_head, "local");
        let _ = until_shutdown(
            &mut shutdown,
            write_local(
                &mut stream,
                &request_head.method,
                response.status,
                &response.body,
                &response.content_type,
            ),
        )
        .await;
        return;
    }

    log_local_request(&request_head, "upstream");
    let upstream_headers = build_upstream_headers(&request_head, &runtime);
    let response_mode = if (runtime.stream_response)(&request_head) {
        ResponseMode::Streaming
    } else {
        ResponseMode::Buffered
    };
    let request = UpstreamRequest {
        head: &request_head,
        headers: &upstream_headers,
        body_prefix,
        declared_body_len,
        response_mode,
    };
    forward_upstream(stream, &runtime, request, &mut shutdown).await;
}

fn build_upstream_headers(
    request_head: &RequestHead,
    runtime: &BridgeRuntime,
) -> Vec<(String, String)> {
    let mut upstream_headers =
        bridge::upstream_request_headers(request_head, &runtime.bridge_names);
    let attribution_headers = filtered_attribution_headers(
        request_head,
        &runtime.bridge_names,
        (runtime.attribution_headers)(request_head),
    );
    for (name, _) in &attribution_headers {
        upstream_headers.retain(|(existing, _)| !existing.eq_ignore_ascii_case(name));
    }
    upstream_headers.extend(attribution_headers);
    upstream_headers
}

async fn until_shutdown<F>(shutdown: &mut watch::Receiver<bool>, future: F) -> Option<F::Output>
where
    F: Future,
{
    if *shutdown.borrow() {
        return None;
    }
    tokio::select! {
        biased;
        _ = shutdown.changed() => None,
        output = future => Some(output),
    }
}

fn filtered_attribution_headers(
    request_head: &RequestHead,
    bridge_names: &BridgeNames,
    headers: Vec<(String, String)>,
) -> Vec<(String, String)> {
    let headers = headers
        .into_iter()
        .filter(|(name, value)| valid_attribution_header(name, value))
        .filter(|(name, _)| !name.eq_ignore_ascii_case("cookie"))
        .collect();
    let attribution = RequestHead {
        method: request_head.method.clone(),
        target: request_head.target.clone(),
        headers,
    };
    bridge::upstream_request_headers(&attribution, bridge_names)
}

fn valid_attribution_header(name: &str, value: &str) -> bool {
    !name.is_empty()
        && name.bytes().all(|byte| {
            byte.is_ascii_alphanumeric()
                || matches!(
                    byte,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
        && !value.bytes().any(|byte| matches!(byte, b'\r' | b'\n' | 0))
}

/// The admission check for a non-bootstrap request.
fn admit(
    admission: Admission,
    request_head: &RequestHead,
    runtime: &BridgeRuntime,
) -> Result<(), RejectReason> {
    match (admission, runtime.loopback.as_ref()) {
        // The consumer authenticated this stream's OS peer before handing it over.
        (Admission::Authenticated, _) => Ok(()),
        (Admission::Loopback, Some(loopback)) => match &loopback.capability {
            CapabilityState::Enabled(capability) => bridge::authorize(
                request_head,
                capability.as_bytes(),
                loopback.port,
                &runtime.bridge_names,
            ),
            CapabilityState::Disabled => {
                // A gate-off host failure deliberately retains the
                // local_capability_reject category below for diagnostic stability.
                bridge::check_loopback_host(request_head, loopback.port)
            }
        },
        (Admission::Loopback, None) => Err(RejectReason::BadHost),
    }
}

/// Answer a bridge-owned route locally. Returns whether the request was one.
async fn answer_reserved_route<S: LocalIo>(
    stream: &mut S,
    admission: Admission,
    request_head: &RequestHead,
    runtime: &BridgeRuntime,
    shutdown: &mut watch::Receiver<bool>,
) -> bool {
    let grant = match (admission, request_head.path()) {
        (Admission::Authenticated, BROWSER_GRANT_ROUTE) => true,
        (Admission::Authenticated, BOOTSTRAP_ROUTE)
        | (Admission::Loopback, BROWSER_GRANT_ROUTE) => false,
        _ => return false,
    };
    log_local_request(request_head, "reserved");
    let answer = async {
        if grant {
            handle_browser_grant(stream, request_head, runtime).await;
        } else {
            write_local_text(stream, &request_head.method, 404, b"not found").await;
        }
    };
    let _ = until_shutdown(shutdown, answer).await;
    true
}

/// Answer [`BROWSER_GRANT_ROUTE`] on an authenticated stream: a fresh
/// single-use link when the gate is on, the plain loopback URL when it is off,
/// and never a reusable capability.
async fn handle_browser_grant<S: LocalIo>(
    stream: &mut S,
    request_head: &RequestHead,
    runtime: &BridgeRuntime,
) {
    if request_head.method != "POST" {
        write_local_text(stream, &request_head.method, 405, b"method not allowed").await;
        return;
    }
    let Some(destination) = grant_destination(request_head.query()) else {
        write_local_text(stream, &request_head.method, 400, b"bad request").await;
        return;
    };
    let Some(loopback) = runtime.loopback.as_ref() else {
        write_local_text(stream, &request_head.method, 409, b"no loopback listener").await;
        return;
    };
    let url = match (&loopback.capability, loopback.browser_authorizer.as_ref()) {
        (CapabilityState::Disabled, _) => format!("{}{destination}", loopback.loopback_origin),
        (CapabilityState::Enabled(_), Some(authorizer)) => {
            let Ok(url) = authorizer.issue_validated_url(&destination) else {
                write_local_text(stream, &request_head.method, 500, b"internal error").await;
                return;
            };
            url
        }
        (CapabilityState::Enabled(_), None) => {
            write_local_text(
                stream,
                &request_head.method,
                409,
                b"no single-use browser links",
            )
            .await;
            return;
        }
    };
    let headers = [
        ("content-type".to_owned(), "text/plain".to_owned()),
        ("cache-control".to_owned(), "no-store".to_owned()),
    ];
    let body = url.as_bytes();
    let _ = write_upstream_response(stream, 200, &headers, body, Some(body.len() as u64)).await;
}

/// The destination a grant request names: `/` when absent, otherwise the one
/// percent-encoded `path` parameter, decoded once and validated.
fn grant_destination(query: Option<&str>) -> Option<String> {
    let mut destination = None;
    for pair in query
        .unwrap_or_default()
        .split('&')
        .filter(|pair| !pair.is_empty())
    {
        let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
        if name != "path" || destination.is_some() {
            return None;
        }
        destination = Some(percent_decode(value)?);
    }
    let destination = destination.unwrap_or_else(|| "/".to_owned());
    safe_destination(&destination).then_some(destination)
}

fn percent_decode(value: &str) -> Option<String> {
    let bytes = value.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            let hex = bytes.get(index + 1..index + 3)?;
            if !hex.iter().all(u8::is_ascii_hexdigit) {
                return None;
            }
            let text = std::str::from_utf8(hex).ok()?;
            decoded.push(u8::from_str_radix(text, 16).ok()?);
            index += 3;
        } else {
            decoded.push(bytes[index]);
            index += 1;
        }
    }
    String::from_utf8(decoded).ok()
}

async fn handle_bootstrap<S: LocalIo>(
    stream: &mut S,
    request_head: &RequestHead,
    capability: &str,
    port: u16,
    bridge_names: &BridgeNames,
    browser_authorizer: Option<&BrowserAuthorizer>,
) {
    if bridge::check_loopback_host(request_head, port).is_err() {
        log_capability_reject(RejectReason::BadHost);
        write_local_text(stream, &request_head.method, 403, b"forbidden").await;
        return;
    }
    if request_head.method != "GET" {
        log_capability_reject(RejectReason::BadMethod);
        write_local_text(stream, &request_head.method, 405, b"forbidden").await;
        return;
    }

    // Spend a presented token even when this browser already has the cookie.
    // History replays with a valid cookie still go home after expiry or first use.
    let mut destination = "/".to_owned();
    let cap_ok = if let Some(authorizer) = browser_authorizer {
        let redeemed = bridge::bootstrap_token(&request_head.target)
            .and_then(|token| authorizer.consume(token));
        if let Some(path) = redeemed {
            destination = path;
            true
        } else {
            bridge::check_capability_cookie(request_head, capability.as_bytes(), bridge_names)
                .is_ok()
        }
    } else {
        bridge::bootstrap_cap(&request_head.target)
            .is_some_and(|presented| bridge::ct_eq(presented.as_bytes(), capability.as_bytes()))
    };
    if !cap_ok {
        log_capability_reject(RejectReason::BadCapability);
        write_local_text(stream, &request_head.method, 403, b"forbidden").await;
        return;
    }

    let response = format!(
        "HTTP/1.1 302 Found\r\nSet-Cookie: {}={capability}; {}\r\nLocation: {destination}\r\nCache-Control: no-store\r\nReferrer-Policy: no-referrer\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        bridge_names.capability_cookie_name,
        bridge::bootstrap_cookie_attributes()
    );
    let _ = stream.write_all(response.as_bytes()).await;
    let _ = stream.shutdown().await;
}

#[derive(Clone, Copy)]
enum ResponseMode {
    Buffered,
    Streaming,
}

struct LocalBodyUpload {
    sender: Option<BodyTx>,
    prefix: Vec<u8>,
    prefix_offset: usize,
    read_bytes: u64,
    declared_body_len: u64,
}

impl LocalBodyUpload {
    fn new(sender: BodyTx, mut prefix: Vec<u8>, declared_body_len: u64) -> Self {
        let prefix_cap = usize::try_from(declared_body_len).unwrap_or(usize::MAX);
        prefix.truncate(prefix_cap);
        let mut upload = Self {
            sender: Some(sender),
            prefix,
            prefix_offset: 0,
            read_bytes: 0,
            declared_body_len,
        };
        if declared_body_len == 0 {
            upload.sender.take();
        }
        upload
    }

    fn is_active(&self) -> bool {
        self.sender.is_some()
    }

    fn stop(&mut self) {
        self.sender.take();
    }

    async fn advance<R: AsyncRead + Unpin>(
        &mut self,
        read: &mut LocalReader<R>,
    ) -> Result<BodyAdvance, BodyAdvanceError> {
        let remaining = self.declared_body_len - self.read_bytes;
        if remaining == 0 {
            self.stop();
            return Ok(BodyAdvance::Complete);
        }
        let Some(sender) = self.sender.as_ref() else {
            return Ok(BodyAdvance::Complete);
        };

        if self.prefix_offset < self.prefix.len() {
            let avail = (self.prefix.len() - self.prefix_offset) as u64;
            let count = usize::try_from(avail.min(remaining)).unwrap_or(READ_BUF_BYTES);
            let reservation = sender
                .reserve(count)
                .await
                .map_err(BodyAdvanceError::Pipe)?;
            let bytes = self.prefix[self.prefix_offset..self.prefix_offset + count].to_vec();
            sender
                .send_reserved(reservation, bytes)
                .await
                .map_err(BodyAdvanceError::Pipe)?;
            self.prefix_offset += count;
            self.read_bytes += count as u64;
        } else {
            let count =
                usize::try_from(remaining.min(READ_BUF_BYTES as u64)).unwrap_or(READ_BUF_BYTES);
            let reservation = reserve_or_closed(sender, read, count).await?;
            let Some(reservation) = reservation else {
                self.stop();
                return Ok(BodyAdvance::Short);
            };
            let mut bytes = vec![0u8; reservation.capacity()];
            let count = read
                .read(&mut bytes)
                .await
                .map_err(|_| BodyAdvanceError::Io)?;
            if count == 0 {
                self.stop();
                return Ok(BodyAdvance::Short);
            }
            bytes.truncate(count);
            sender
                .send_reserved(reservation, bytes)
                .await
                .map_err(BodyAdvanceError::Pipe)?;
            self.read_bytes += count as u64;
        }

        if self.read_bytes == self.declared_body_len {
            self.stop();
            Ok(BodyAdvance::Complete)
        } else {
            Ok(BodyAdvance::Progress)
        }
    }
}

/// Wait for upload credit, unless the client stops sending first. Body bytes
/// already sent are read ahead of an end of stream, so a client that sent its
/// whole body and then half-closed still completes.
async fn reserve_or_closed<R: AsyncRead + Unpin>(
    sender: &BodyTx,
    read: &mut LocalReader<R>,
    bytes: usize,
) -> Result<Option<crate::journal_bridge_carrier::BodyReservation>, BodyAdvanceError> {
    let reservation = sender.reserve(bytes);
    tokio::pin!(reservation);
    let observed = tokio::select! {
        // Credit first: a lookahead byte is read only while credit is unavailable.
        biased;
        result = &mut reservation => {
            return result.map(Some).map_err(BodyAdvanceError::Pipe);
        }
        observed = read.observe() => observed,
    };
    match observed {
        ClientRead::Data => reservation.await.map(Some).map_err(BodyAdvanceError::Pipe),
        ClientRead::Eof => Ok(None),
        ClientRead::Failed => Err(BodyAdvanceError::Io),
    }
}

enum BodyAdvance {
    Progress,
    Complete,
    Short,
}

enum BodyAdvanceError {
    Io,
    Pipe(TransportError),
}

enum DriverInput {
    Body(Result<BodyAdvance, BodyAdvanceError>),
    Upstream(Option<StreamItem>),
    Cancel,
}

enum ResponseControl {
    Continue,
    Complete,
    Incomplete,
    Handled,
}

struct DeferredHead {
    status: u16,
    headers: Vec<(String, String)>,
    content_length: Option<u64>,
}

struct ResponseForwarder<'a, W> {
    write: W,
    runtime: &'a BridgeRuntime,
    request_head: &'a RequestHead,
    mode: ResponseMode,
    head: Option<spl_core::mux::HttpHead>,
    body: Vec<u8>,
    head_written: bool,
    /// Body length a streamed response declared to the local caller.
    declared_len: Option<u64>,
    /// Body bytes a streamed response with a declared length has received.
    received_len: u64,
    /// The final declared byte, written only once the journal ends the stream
    /// cleanly, so an early or overlong end always leaves the body short.
    held_last: Option<u8>,
    /// The head of a streamed response that allows no body (a bodyless status
    /// or `Content-Length: 0`), written only once the journal ends the stream
    /// cleanly, so an unexpected body or reset can still become a local 502.
    deferred_head: Option<DeferredHead>,
}

impl<'a, W: AsyncWrite + Unpin> ResponseForwarder<'a, W> {
    fn new(
        write: W,
        runtime: &'a BridgeRuntime,
        request_head: &'a RequestHead,
        mode: ResponseMode,
    ) -> Self {
        Self {
            write,
            runtime,
            request_head,
            mode,
            head: None,
            body: Vec::new(),
            head_written: false,
            declared_len: None,
            received_len: 0,
            held_last: None,
            deferred_head: None,
        }
    }

    async fn handle(
        &mut self,
        item: StreamItem,
        rx: &mut crate::journal_bridge_carrier::StreamRx,
        upload: &mut LocalBodyUpload,
        shutdown: &mut watch::Receiver<bool>,
    ) -> ResponseControl {
        match item {
            StreamItem::Head(head) => self.handle_head(head, rx, upload, shutdown).await,
            StreamItem::Body(bytes) => self.handle_body(&bytes, rx, shutdown).await,
            StreamItem::End(StreamEnd::Close) => ResponseControl::Complete,
            StreamItem::End(StreamEnd::Reset(_) | StreamEnd::Eof) => ResponseControl::Incomplete,
        }
    }

    async fn handle_head(
        &mut self,
        head: spl_core::mux::HttpHead,
        rx: &mut crate::journal_bridge_carrier::StreamRx,
        upload: &mut LocalBodyUpload,
        shutdown: &mut watch::Receiver<bool>,
    ) -> ResponseControl {
        if matches!(head.status, 401 | 403) {
            tracing::warn!(
                target: "journal_bridge",
                category = FailureCategory::UpstreamCredential.token(),
                status = head.status
            );
        }
        if rx.early_final_status().is_some() {
            upload.stop();
            if (200..300).contains(&head.status) {
                self.write_unreachable(shutdown).await;
            } else {
                let _ = until_shutdown(
                    shutdown,
                    write_early_failure(&mut self.write, self.runtime, self.request_head, &head),
                )
                .await;
            }
            return ResponseControl::Handled;
        }
        if matches!(self.mode, ResponseMode::Buffered) {
            self.head = Some(head);
            return ResponseControl::Continue;
        }

        // Any subsequent head (for example a final 200 replacing an interim 1xx)
        // supersedes a previously deferred interim head.
        self.deferred_head = None;
        let headers = self.runtime.response_headers(&head.headers);
        let body_permitted = http::status_permits_body(head.status);
        // A finite streamed body keeps the length the journal declared, so a
        // caller can tell a body that ended early from a complete one. A body
        // with no declared length, such as an event stream, stays delimited by
        // the connection close. Bodyless statuses (1xx, 204, 304) never carry
        // a Content-Length header. `response_headers` has already removed the
        // upstream field, so this is the only length header written.
        let content_length =
            response_content_length(&self.request_head.method, head.status, &head.headers, None);
        if (100..=199).contains(&head.status) {
            self.deferred_head = Some(DeferredHead {
                status: head.status,
                headers,
                content_length,
            });
            return ResponseControl::Continue;
        }
        if self.request_head.method != "HEAD" {
            self.declared_len = content_length;
            if !body_permitted || content_length == Some(0) {
                self.deferred_head = Some(DeferredHead {
                    status: head.status,
                    headers,
                    content_length,
                });
                return ResponseControl::Continue;
            }
        }
        let write_result = until_shutdown(
            shutdown,
            write_stream_head(&mut self.write, head.status, &headers, content_length),
        )
        .await;
        if !matches!(write_result, Some(Ok(()))) {
            rx.cancel();
            return ResponseControl::Handled;
        }
        self.head_written = true;
        ResponseControl::Continue
    }

    async fn handle_body(
        &mut self,
        bytes: &[u8],
        rx: &mut crate::journal_bridge_carrier::StreamRx,
        shutdown: &mut watch::Receiver<bool>,
    ) -> ResponseControl {
        if matches!(self.mode, ResponseMode::Buffered) {
            if self.request_head.method != "HEAD"
                && self
                    .head
                    .as_ref()
                    .is_some_and(|head| !http::status_permits_body(head.status))
            {
                return if bytes.is_empty() {
                    ResponseControl::Continue
                } else {
                    ResponseControl::Incomplete
                };
            }
            if self.request_head.method != "HEAD" {
                self.body.extend_from_slice(bytes);
            }
            return ResponseControl::Continue;
        }
        if self.deferred_head.is_some() {
            // A body after an empty declaration on non-HEAD requests: the head
            // is still unwritten, so this becomes a local 502. HEAD ignores
            // stray response bytes (matching buffered mode).
            return if self.request_head.method == "HEAD" || bytes.is_empty() {
                ResponseControl::Continue
            } else {
                ResponseControl::Incomplete
            };
        }
        if !self.head_written {
            return ResponseControl::Complete;
        }
        if self.request_head.method == "HEAD" {
            return ResponseControl::Continue;
        }
        let mut writable = bytes;
        if let Some(declared) = self.declared_len {
            let received = self.received_len.saturating_add(bytes.len() as u64);
            if received > declared {
                // More body than the journal declared. Never write past the
                // declared length, and never write the held final byte, so
                // the caller sees the body as incomplete.
                log_upstream_io_failure();
                rx.cancel();
                let _ = until_shutdown(shutdown, self.write.shutdown()).await;
                return ResponseControl::Handled;
            }
            self.received_len = received;
            if received == declared
                && let Some((&last, rest)) = bytes.split_last()
            {
                self.held_last = Some(last);
                writable = rest;
            }
        }
        if writable.is_empty() {
            return ResponseControl::Continue;
        }
        let write_result = until_shutdown(shutdown, async {
            self.write.write_all(writable).await?;
            self.write.flush().await
        })
        .await;
        if !matches!(write_result, Some(Ok(()))) {
            rx.cancel();
            return ResponseControl::Handled;
        }
        ResponseControl::Continue
    }

    async fn finish(
        mut self,
        rx: &mut crate::journal_bridge_carrier::StreamRx,
        shutdown: &mut watch::Receiver<bool>,
    ) {
        if matches!(self.mode, ResponseMode::Streaming) {
            if let Some(deferred) = self.deferred_head.take() {
                let _ = until_shutdown(shutdown, async {
                    write_stream_head(
                        &mut self.write,
                        deferred.status,
                        &deferred.headers,
                        deferred.content_length,
                    )
                    .await?;
                    self.write.shutdown().await
                })
                .await;
            } else if self.head_written {
                let complete = self
                    .declared_len
                    .is_none_or(|declared| declared == self.received_len);
                if complete {
                    if let Some(last) = self.held_last.take() {
                        let _ = until_shutdown(shutdown, async {
                            self.write.write_all(&[last]).await?;
                            self.write.flush().await
                        })
                        .await;
                    }
                } else {
                    // The journal closed the stream before its declared length.
                    // The declared length already makes this visible to the caller.
                    log_upstream_io_failure();
                }
                let _ = until_shutdown(shutdown, self.write.shutdown()).await;
            } else {
                self.write_unreachable(shutdown).await;
            }
            return;
        }

        let Some(head) = self.head.take() else {
            self.write_unreachable(shutdown).await;
            return;
        };
        let body_permitted = http::status_permits_body(head.status);
        let bad_body_length = if self.request_head.method == "HEAD" {
            false
        } else if !body_permitted {
            !self.body.is_empty()
        } else {
            upstream_content_length(&head.headers)
                .is_some_and(|declared| declared != self.body.len() as u64)
        };
        if bad_body_length {
            self.write_unreachable(shutdown).await;
            return;
        }
        let headers = self.runtime.response_headers(&head.headers);
        let body = if self.request_head.method == "HEAD" || !body_permitted {
            &[][..]
        } else {
            self.body.as_slice()
        };
        let content_length = response_content_length(
            &self.request_head.method,
            head.status,
            &head.headers,
            Some(body.len() as u64),
        );
        let write_result = until_shutdown(
            shutdown,
            write_upstream_response(&mut self.write, head.status, &headers, body, content_length),
        )
        .await;
        if !matches!(write_result, Some(Ok(()))) {
            rx.cancel();
        }
    }

    async fn fail(
        mut self,
        rx: &mut crate::journal_bridge_carrier::StreamRx,
        shutdown: &mut watch::Receiver<bool>,
    ) {
        rx.cancel();
        if matches!(self.mode, ResponseMode::Streaming) && self.head_written {
            log_upstream_io_failure();
            let _ = until_shutdown(shutdown, self.write.shutdown()).await;
        } else {
            self.write_unreachable(shutdown).await;
        }
    }

    async fn write_unreachable(&mut self, shutdown: &mut watch::Receiver<bool>) {
        log_upstream_io_failure();
        let _ = until_shutdown(
            shutdown,
            write_local_text(
                &mut self.write,
                &self.request_head.method,
                502,
                b"journal unreachable",
            ),
        )
        .await;
    }
}

struct UpstreamRequest<'a> {
    head: &'a RequestHead,
    headers: &'a [(String, String)],
    body_prefix: Vec<u8>,
    declared_body_len: u64,
    response_mode: ResponseMode,
}

async fn forward_upstream<S: LocalIo>(
    stream: S,
    runtime: &BridgeRuntime,
    request: UpstreamRequest<'_>,
    shutdown: &mut watch::Receiver<bool>,
) {
    let opened = until_shutdown(
        shutdown,
        runtime.carrier.open_stream_u64(
            &request.head.method,
            &request.head.target,
            request.headers,
            request.declared_body_len,
            false,
        ),
    )
    .await;
    let OpenedStream {
        body,
        response: mut rx,
    } = match opened {
        None => return,
        Some(Ok(opened)) => opened,
        Some(Err(error)) => {
            log_upstream_open_error(&error);
            let mut stream = stream;
            let _ = until_shutdown(
                shutdown,
                write_local_text(
                    &mut stream,
                    &request.head.method,
                    502,
                    b"journal unreachable",
                ),
            )
            .await;
            return;
        }
    };
    let (read, write) = stream.split_io();
    let mut read = LocalReader::new(read);
    let mut upload = LocalBodyUpload::new(body, request.body_prefix, request.declared_body_len);
    let mut forwarder = ResponseForwarder::new(write, runtime, request.head, request.response_mode);
    let mut watch_client = true;
    let completed = loop {
        let input =
            next_driver_input(&mut upload, &mut read, &mut rx, shutdown, &mut watch_client).await;

        let item = match input {
            DriverInput::Cancel => {
                upload.stop();
                rx.cancel();
                return;
            }
            DriverInput::Body(Ok(BodyAdvance::Progress | BodyAdvance::Complete)) => continue,
            DriverInput::Body(Ok(BodyAdvance::Short)) => {
                rx.cancel();
                let _ = until_shutdown(
                    shutdown,
                    write_local_text(
                        &mut forwarder.write,
                        &request.head.method,
                        400,
                        b"bad request",
                    ),
                )
                .await;
                return;
            }
            DriverInput::Body(Err(BodyAdvanceError::Io)) => {
                rx.cancel();
                return;
            }
            DriverInput::Body(Err(BodyAdvanceError::Pipe(error))) => {
                log_upstream_open_error(&error);
                upload.stop();
                continue;
            }
            DriverInput::Upstream(item) => item,
        };
        let Some(item) = item else {
            break false;
        };
        match forwarder.handle(item, &mut rx, &mut upload, shutdown).await {
            ResponseControl::Continue => {}
            ResponseControl::Complete => break true,
            ResponseControl::Incomplete => break false,
            ResponseControl::Handled => {
                if rx.early_final_status().is_some() {
                    // The response writer has half-closed. Dropping unread bytes
                    // here can reset the socket before the client reads the status.
                    drain_local_upload(&mut read.inner, shutdown).await;
                }
                return;
            }
        }
    };
    upload.stop();
    if completed {
        forwarder.finish(&mut rx, shutdown).await;
    } else {
        forwarder.fail(&mut rx, shutdown).await;
    }
}

async fn next_driver_input<R: AsyncRead + Unpin>(
    upload: &mut LocalBodyUpload,
    read: &mut LocalReader<R>,
    rx: &mut crate::journal_bridge_carrier::StreamRx,
    shutdown: &mut watch::Receiver<bool>,
    watch_client: &mut bool,
) -> DriverInput {
    loop {
        if upload.is_active() {
            return tokio::select! {
                biased;
                _ = shutdown.changed() => DriverInput::Cancel,
                item = rx.recv() => DriverInput::Upstream(item),
                result = upload.advance(read) => DriverInput::Body(result),
            };
        }
        tokio::select! {
            biased;
            _ = shutdown.changed() => return DriverInput::Cancel,
            item = rx.recv() => return DriverInput::Upstream(item),
            observed = read.observe(), if *watch_client => match observed {
                // FIN can be SHUT_WR. Pipelined bytes belong to no request we serve.
                // Leave either alone and stop watching the client.
                ClientRead::Data | ClientRead::Eof => *watch_client = false,
                // A TCP reset. On a local stream a dead client usually reads as
                // EOF instead, and the next failed write ends the response.
                ClientRead::Failed => return DriverInput::Cancel,
            },
        }
    }
}

async fn write_early_failure<W: AsyncWrite + Unpin>(
    write: &mut W,
    runtime: &BridgeRuntime,
    request_head: &RequestHead,
    head: &spl_core::mux::HttpHead,
) {
    let headers = runtime.response_headers(&head.headers);
    let content_length =
        response_content_length(&request_head.method, head.status, &head.headers, Some(0));
    let _ = write_upstream_response(write, head.status, &headers, &[], content_length).await;
}

fn log_upstream_open_error(error: &TransportError) {
    let category = if matches!(error, TransportError::NotPaired) {
        FailureCategory::UpstreamCredential
    } else {
        FailureCategory::UpstreamUnreachable
    };
    tracing::warn!(
        target: "journal_bridge",
        category = category.token(),
        code = %transport_error_code(error)
    );
}

fn log_upstream_io_failure() {
    tracing::warn!(
        target: "journal_bridge",
        category = FailureCategory::UpstreamUnreachable.token(),
        code = "io"
    );
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RequestReadError {
    Io,
    Invalid,
    Oversize,
}

struct ValidatedLocalRequestHead {
    head: RequestHead,
    declared_body_len: u64,
    body_prefix: Vec<u8>,
}

enum HeadReadOutcome {
    Ok(ValidatedLocalRequestHead),
    OversizeRefused,
    Done,
}

async fn read_validated_request_head<S: LocalIo>(
    stream: &mut S,
    max_request_body_bytes: u64,
    refusal_header_name: Option<&str>,
) -> HeadReadOutcome {
    let (head_bytes, body_prefix) = match read_request_head(stream).await {
        Ok(request) => request,
        Err(RequestReadError::Oversize) => {
            if refusal_header_name.is_some() {
                return HeadReadOutcome::OversizeRefused;
            }
            write_local_text(stream, "", 400, b"bad request").await;
            return HeadReadOutcome::Done;
        }
        Err(RequestReadError::Invalid) => {
            write_local_text(stream, "", 400, b"bad request").await;
            return HeadReadOutcome::Done;
        }
        Err(RequestReadError::Io) => return HeadReadOutcome::Done,
    };
    let validated = match bridge::parse_request_head_u64(&head_bytes) {
        Ok(validated) => validated,
        Err(RequestFramingError::HeadTooLarge) if refusal_header_name.is_some() => {
            return HeadReadOutcome::OversizeRefused;
        }
        Err(error) => {
            let status = framing_error_status(error);
            let body = if status == 417 {
                b"expectation failed".as_slice()
            } else {
                b"bad request".as_slice()
            };
            write_local_text(stream, "", status, body).await;
            return HeadReadOutcome::Done;
        }
    };
    if validated.content_length > max_request_body_bytes {
        write_local_text(stream, &validated.head.method, 413, b"payload too large").await;
        return HeadReadOutcome::Done;
    }
    HeadReadOutcome::Ok(ValidatedLocalRequestHead {
        head: validated.head,
        declared_body_len: validated.content_length,
        body_prefix,
    })
}

/// Write a `403` loopback refusal with `<header_name>: <reason>`, flush,
/// half-close the write side (FIN), and briefly drain unread request-body bytes
/// (bounded at 2 s) so streaming upload clients read `403` cleanly without a
/// TCP RST.
async fn write_refusal_and_drain<S: LocalIo>(
    stream: S,
    method: &str,
    header_name: &str,
    reason: &str,
    shutdown: &mut watch::Receiver<bool>,
) {
    let (mut read, mut write) = stream.split_io();
    let body = b"forbidden";
    let header_name = safe_content_type(header_name).trim();
    let reason = safe_content_type(reason).trim();
    let mut response = "HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\n".to_string();
    if !header_name.is_empty() {
        response.push_str(header_name);
        response.push_str(": ");
        response.push_str(reason);
        response.push_str("\r\n");
    }
    response.push_str("Content-Length: ");
    response.push_str(&body.len().to_string());
    response.push_str("\r\nConnection: close\r\n\r\n");
    let _ = until_shutdown(shutdown, async {
        let _ = write.write_all(response.as_bytes()).await;
        if method != "HEAD" {
            let _ = write.write_all(body).await;
        }
        let _ = write.flush().await;
        let _ = write.shutdown().await;
    })
    .await;

    drain_local_upload(&mut read, shutdown).await;
}

async fn drain_local_upload<R: AsyncRead + Unpin>(
    read: &mut R,
    shutdown: &mut watch::Receiver<bool>,
) {
    let drain_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    let mut sink = [0u8; READ_BUF_BYTES];
    let _ = until_shutdown(shutdown, async {
        loop {
            match tokio::time::timeout_at(drain_deadline, read.read(&mut sink)).await {
                Ok(Ok(0) | Err(_)) | Err(_) => break,
                Ok(Ok(_)) => {}
            }
        }
    })
    .await;
}

async fn read_request_head<S: AsyncRead + Unpin>(
    stream: &mut S,
) -> Result<(Vec<u8>, Vec<u8>), RequestReadError> {
    let mut received = Vec::new();
    let mut buf = [0u8; READ_BUF_BYTES];
    loop {
        let remaining = bridge::MAX_REQUEST_HEAD_BYTES - received.len();
        if remaining == 0 {
            return Err(RequestReadError::Oversize);
        }
        let read_bound = remaining.min(READ_BUF_BYTES);
        let n = stream
            .read(&mut buf[..read_bound])
            .await
            .map_err(|_| RequestReadError::Io)?;
        if n == 0 {
            return Err(RequestReadError::Invalid);
        }
        received.extend_from_slice(&buf[..n]);
        if let Some(split) = find_header_end(&received) {
            let body_start = split + 4;
            let body = received[body_start..].to_vec();
            received.truncate(body_start);
            return Ok((received, body));
        }
    }
}

fn framing_error_status(error: RequestFramingError) -> u16 {
    match error {
        RequestFramingError::HeadTooLarge
        | RequestFramingError::MissingTerminator
        | RequestFramingError::InvalidEncoding
        | RequestFramingError::InvalidRequestLine
        | RequestFramingError::InvalidHeader
        | RequestFramingError::TransferEncoding
        | RequestFramingError::DuplicateContentLength
        | RequestFramingError::InvalidContentLength => 400,
        RequestFramingError::Expectation => 417,
    }
}

fn find_header_end(bytes: &[u8]) -> Option<usize> {
    bytes.windows(4).position(|window| window == b"\r\n\r\n")
}

async fn write_local_text<W>(stream: &mut W, method: &str, status: u16, body: &[u8])
where
    W: AsyncWrite + Unpin,
{
    write_local(stream, method, status, body, "text/plain").await;
}

async fn write_local<W>(stream: &mut W, method: &str, status: u16, body: &[u8], content_type: &str)
where
    W: AsyncWrite + Unpin,
{
    let body_permitted = http::status_permits_body(status);
    let content_type = safe_content_type(content_type).trim();
    let mut response = format!("HTTP/1.1 {status} {}\r\n", reason_phrase(status));
    if !content_type.is_empty() {
        response.push_str("Content-Type: ");
        response.push_str(content_type);
        response.push_str("\r\n");
    }
    if body_permitted {
        response.push_str("Content-Length: ");
        response.push_str(&body.len().to_string());
        response.push_str("\r\n");
    }
    response.push_str("Connection: close\r\n\r\n");
    let _ = stream.write_all(response.as_bytes()).await;
    if body_permitted && method != "HEAD" {
        let _ = stream.write_all(body).await;
    }
    let _ = stream.shutdown().await;
}

async fn write_upstream_response<W>(
    stream: &mut W,
    status: u16,
    headers: &[(String, String)],
    body: &[u8],
    content_length: Option<u64>,
) -> std::io::Result<()>
where
    W: AsyncWrite + Unpin,
{
    let mut response = format!("HTTP/1.1 {status} {}\r\n", reason_phrase(status));
    for (name, value) in headers {
        response.push_str(name);
        response.push_str(": ");
        response.push_str(value);
        response.push_str("\r\n");
    }
    if let Some(content_length) = content_length {
        response.push_str("content-length: ");
        response.push_str(&content_length.to_string());
        response.push_str("\r\n");
    }
    response.push_str("connection: close\r\n\r\n");
    stream.write_all(response.as_bytes()).await?;
    stream.write_all(body).await?;
    stream.shutdown().await
}

/// Compute the local `Content-Length` header value for an upstream response.
///
/// Bodyless statuses (`1xx`, `204`, `304`) never emit `Content-Length`. For
/// `HEAD` and streaming responses, upstream `Content-Length` is preserved only
/// when `Transfer-Encoding` is absent and is never synthesized as `0`.
fn response_content_length(
    method: &str,
    status: u16,
    upstream_headers: &[(String, String)],
    buffered_body_len: Option<u64>,
) -> Option<u64> {
    if !http::status_permits_body(status) {
        return None;
    }
    if method == "HEAD" {
        return (!has_transfer_encoding(upstream_headers))
            .then(|| upstream_content_length(upstream_headers))
            .flatten();
    }
    match buffered_body_len {
        Some(len) => Some(len),
        None => (!has_transfer_encoding(upstream_headers))
            .then(|| upstream_content_length(upstream_headers))
            .flatten(),
    }
}

/// Whether the upstream framed its body with a transfer coding, which takes
/// precedence over any length it also declared.
fn has_transfer_encoding(headers: &[(String, String)]) -> bool {
    headers
        .iter()
        .any(|(name, _)| name.eq_ignore_ascii_case("transfer-encoding"))
}

fn upstream_content_length(headers: &[(String, String)]) -> Option<u64> {
    headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
        .and_then(|(_, value)| value.parse::<u64>().ok())
}

async fn write_stream_head<W>(
    stream: &mut W,
    status: u16,
    headers: &[(String, String)],
    content_length: Option<u64>,
) -> std::io::Result<()>
where
    W: AsyncWrite + Unpin,
{
    let mut response = format!("HTTP/1.1 {status} {}\r\n", reason_phrase(status));
    for (name, value) in headers {
        response.push_str(name);
        response.push_str(": ");
        response.push_str(value);
        response.push_str("\r\n");
    }
    if let Some(content_length) = content_length {
        response.push_str("content-length: ");
        response.push_str(&content_length.to_string());
        response.push_str("\r\n");
    }
    response.push_str("connection: close\r\n\r\n");
    stream.write_all(response.as_bytes()).await?;
    stream.flush().await
}

fn reason_phrase(status: u16) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        202 => "Accepted",
        204 => "No Content",
        206 => "Partial Content",
        302 => "Found",
        304 => "Not Modified",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        410 => "Gone",
        413 => "Payload Too Large",
        416 => "Range Not Satisfiable",
        417 => "Expectation Failed",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        _ => "Status",
    }
}

fn log_capability_reject(reason: RejectReason) {
    tracing::warn!(
        target: "journal_bridge",
        category = FailureCategory::LocalCapabilityReject.token(),
        reason = reason.token()
    );
}

fn log_local_request(request_head: &RequestHead, route: &'static str) {
    tracing::info!(
        target: "journal_bridge",
        method = request_head.method.as_str(),
        route,
        "local request"
    );
}

fn safe_content_type(content_type: &str) -> &str {
    if content_type.contains(['\r', '\n']) {
        "application/octet-stream"
    } else {
        content_type
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn parked_socket_already_in_backlog_cannot_reach_replacement() {
        let owner = LoopbackReservation::default();
        let (first, binding) = owner.attach(0, false, 0).await.unwrap();
        drop(first);
        let addr = ("127.0.0.1", binding.port);
        // Deliberately queue a connection without yielding to Tokio's reactor.
        let mut parked = std::net::TcpStream::connect(addr).unwrap();
        std::io::Write::write_all(&mut parked, b"parked").unwrap();
        let (mut second, _) = owner.attach(0, false, 0).await.unwrap();
        let fresh = TcpStream::connect(addr).await.unwrap();
        let stream = tokio::time::timeout(Duration::from_secs(2), accept_tcp(Some(&mut second)))
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(stream.peer_addr().unwrap(), fresh.local_addr().unwrap());
        drop(second);
        owner.release().await;
    }

    #[tokio::test]
    async fn cancelled_attachment_cannot_take_or_reopen_a_reservation() {
        let owner = LoopbackReservation::default();
        let busy = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = busy.local_addr().unwrap().port();
        assert!(owner.attach(port, false, 0).await.is_err());
        tokio::select! {
            biased;
            _ = owner.attach(port, true, 5000) => panic!("preferred port is occupied"),
            () = tokio::task::yield_now() => {}
        }
        let (first, binding) = owner.attach(0, false, 0).await.unwrap();
        drop(first);
        // On this single-threaded runtime cancellation wins before the acceptor replies.
        tokio::select! {
            biased;
            _ = owner.attach(0, false, 0) => panic!("unexpected synchronous attachment"),
            () = std::future::ready(()) => {}
        }
        let (second, resumed) = owner.attach(0, false, 0).await.unwrap();
        assert_eq!(binding.port, resumed.port);
        drop(second);
        owner.release().await;
        assert!(owner.attach(0, false, 0).await.is_err());
        assert!(TcpListener::bind(("127.0.0.1", binding.port)).await.is_ok());
    }

    #[test]
    fn bridge_policy_default_matches_current_bridge() {
        // This exhaustive pattern is the guard: adding any field, including a
        // bind address, makes the test fail to compile until reviewed.
        let BridgePolicy {
            port,
            capability_gate,
            bootstrap_mode,
            stream_response,
            local_response,
            attribution_headers,
            max_request_body_bytes,
        } = BridgePolicy::default();

        assert_eq!(port, 0);
        assert_eq!(capability_gate, CapabilityGate::Enabled);
        assert_eq!(BootstrapMode::default(), BootstrapMode::OneTimeToken);
        assert_eq!(bootstrap_mode, BootstrapMode::OneTimeToken);
        assert_eq!(max_request_body_bytes, 8 * 1024 * 1024);

        let request = |method: &str, target: &str| RequestHead {
            method: method.to_string(),
            target: target.to_string(),
            headers: Vec::new(),
        };
        assert!(stream_response(&request("GET", "/sse/events")));
        assert!(!stream_response(&request("HEAD", "/sse/events")));
        assert!(!stream_response(&request("GET", "/other")));
        let status = JournalBridgeStatus {
            listener_active: true,
            contacted: true,
            carrier_live: false,
            terminal_reason: None,
            last_failure: None,
            refusals: 0,
            active_requests: 1,
        };
        assert!(local_response(&request("GET", "/other"), &status).is_none());
        assert!(attribution_headers(&request("GET", "/other")).is_empty());
        assert_eq!(
            safe_content_type("text/plain\r\nx-injected: value"),
            "application/octet-stream"
        );
    }

    // Falsified by publishing the tracker without its stop: a latched refusal never reaches the
    // status a consumer reads.
    #[test]
    fn status_publishes_the_refusal_state() {
        let status = new_status();
        let first = begin_carrier_attempt(&status);
        record_carrier_failure(&status, first, HandshakeFailure::TlsRefused);
        let snapshot = status_snapshot(&status);
        assert_eq!(snapshot.last_failure, Some(HandshakeFailure::TlsRefused));
        assert_eq!(snapshot.refusals, 1);
        assert_eq!(snapshot.terminal_reason, None);

        record_carrier_failure(&status, first, HandshakeFailure::TlsCertificateUnknown);
        assert_eq!(
            status_snapshot(&status).last_failure,
            Some(HandshakeFailure::TlsCertificateUnknown)
        );
        assert_eq!(status_snapshot(&status).refusals, 1);

        record_carrier_accepted(&status, first);
        let snapshot = status_snapshot(&status);
        assert_eq!((snapshot.last_failure, snapshot.refusals), (None, 0));

        latch_tls_access_denied(&status);
        record_carrier_accepted(&status, first);
        assert_eq!(
            status_snapshot(&status).terminal_reason,
            Some(JournalBridgeTerminalReason::TlsAccessDenied)
        );
    }

    // Falsified by recording every outcome: a superseded carrier's late failure would overwrite
    // the newer carrier's accepted state.
    #[test]
    fn a_superseded_attempt_cannot_overwrite_a_newer_one() {
        let status = new_status();
        let old = begin_carrier_attempt(&status);
        let new = begin_carrier_attempt(&status);
        record_carrier_accepted(&status, new);
        record_carrier_failure(&status, old, HandshakeFailure::TlsRefused);
        record_carrier_failure(&status, old, HandshakeFailure::Unreachable);
        let snapshot = status_snapshot(&status);
        assert_eq!((snapshot.last_failure, snapshot.refusals), (None, 0));

        record_carrier_failure(&status, new, HandshakeFailure::TlsRefused);
        assert_eq!(status_snapshot(&status).refusals, 1);
        record_carrier_accepted(&status, old);
        assert_eq!(status_snapshot(&status).refusals, 1);
    }

    #[tokio::test]
    async fn status_reader_sees_the_same_status_as_its_bridge() {
        let status = new_status();
        let reader = JournalBridgeStatusReader {
            status: status.clone(),
        };
        let mut subscription = reader.subscribe();
        let attempt = begin_carrier_attempt(&status);
        record_carrier_failure(&status, attempt, HandshakeFailure::TlsAccessDenied);
        assert_eq!(
            reader.status().terminal_reason,
            Some(JournalBridgeTerminalReason::TlsAccessDenied)
        );
        assert_eq!(
            subscription.recv().await.unwrap().terminal_reason,
            Some(JournalBridgeTerminalReason::TlsAccessDenied)
        );
    }

    #[tokio::test]
    async fn status_subscription_preserves_transient_carrier_edges_in_order() {
        let status = new_status();
        let mut subscription = status_subscription(&status);
        assert!(!subscription.initial().carrier_live);

        lock_status(&status).snapshot.carrier_live = true;
        lock_status(&status).snapshot.carrier_live = false;
        lock_status(&status).snapshot.carrier_live = true;

        assert!(subscription.recv().await.unwrap().carrier_live);
        assert!(!subscription.recv().await.unwrap().carrier_live);
        assert!(subscription.recv().await.unwrap().carrier_live);
    }

    #[test]
    fn large_content_length_and_416_reason_phrase_are_preserved() {
        let headers = vec![
            ("Content-Length".to_string(), "300000000000".to_string()),
            (
                "Content-Disposition".to_string(),
                "attachment; filename=\"solstone-journal-2026-11-26.zip\"".to_string(),
            ),
        ];
        assert_eq!(upstream_content_length(&headers), Some(300_000_000_000_u64));
        assert_eq!(reason_phrase(206), "Partial Content");
        assert_eq!(reason_phrase(416), "Range Not Satisfiable");
    }

    #[tokio::test]
    async fn bootstrap_url_is_none_when_bootstrap_disabled_or_fixed_capability_set() {
        struct NoopOpener;
        impl CarrierOpener for NoopOpener {
            fn dial_carrier(
                &self,
            ) -> std::pin::Pin<
                Box<
                    dyn std::future::Future<Output = Result<DialedCarrier, TransportError>>
                        + Send
                        + '_,
                >,
            > {
                Box::pin(async { Err(TransportError::NoEndpoint) })
            }

            fn proxy_headers(
                &self,
                upstream_headers: &[(String, String)],
            ) -> Result<Vec<(String, String)>, TransportError> {
                Ok(upstream_headers.to_vec())
            }
        }

        let test_names = || BridgeNames::loopback_only("spl_loopback");

        let handle_fixed = start_with_extensions(
            JournalBridgeConfig {
                opener: Arc::new(NoopOpener),
                bridge_names: test_names(),
                endpoint_hosts: Vec::new(),
                policy: BridgePolicy {
                    port: 0,
                    bootstrap_mode: BootstrapMode::StaticCapability,
                    ..BridgePolicy::default()
                },
            },
            BridgeExtensions {
                fixed_capability: Some(zeroize::Zeroizing::new("fixed-secret-cap-value".into())),
                ..BridgeExtensions::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(handle_fixed.bootstrap_url(), None);
        let _ = handle_fixed.shutdown_and_wait().await;

        let handle_disabled = start_with_extensions(
            JournalBridgeConfig {
                opener: Arc::new(NoopOpener),
                bridge_names: test_names(),
                endpoint_hosts: Vec::new(),
                policy: BridgePolicy {
                    port: 0,
                    bootstrap_mode: BootstrapMode::StaticCapability,
                    ..BridgePolicy::default()
                },
            },
            BridgeExtensions {
                disable_bootstrap: true,
                ..BridgeExtensions::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(handle_disabled.bootstrap_url(), None);
        let _ = handle_disabled.shutdown_and_wait().await;
    }
}
