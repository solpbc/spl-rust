// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 sol pbc

//! Persistent mux carrier for one local journal bridge instance.

use std::collections::{HashMap, VecDeque};
use std::io;
use std::sync::Arc;
#[cfg(test)]
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
use std::time::Duration;

use spl_core::bridge::FailureCategory;
use spl_core::frame::{Frame, FrameDialer, FrameViolation, RESET_CANCEL, RESET_FLOW_CONTROL_ERROR};
use spl_core::http;
use spl_core::mux::{
    CarrierDemux, HttpHead, MuxError, PeerResetReason, ResetReason, StreamEnd, StreamEvent,
    StreamItem, UPLOAD_BODY_STAGE_CAPACITY, WindowedUpload,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf, split};
use tokio::sync::{Mutex, OwnedSemaphorePermit, Semaphore, mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio::time::{Instant, MissedTickBehavior};

use crate::client::{CarrierIo, CarrierKind, DialedCarrier};
use crate::handshake::{HandshakeFailure, HandshakeStop};
use crate::journal_bridge::{
    CarrierOpener, SharedStatus, begin_carrier_attempt, latch_tls_access_denied, lock_status,
    record_carrier_accepted, record_carrier_failure,
};
use crate::request::SelectedPath;
use crate::{
    RelayError, TransportError, classify_tls_refusal, tls_alert_code, transport_error_code,
};

const READ_BUF_BYTES: usize = 64 * 1024;
const COMMAND_QUEUE: usize = 64;
const STREAM_QUEUE: usize = 16;
const WRITER_QUEUE: usize = 256;
// One coordinator pass can coalesce a keepalive burst with stream-local WINDOW
// and RESET output; 32 slots leaves normal control batches clear of upload DATA.
const CONTROL_RESERVE: usize = 32;
const BODY_QUEUE: usize = 4;

type CarrierRead = ReadHalf<Box<dyn CarrierIo>>;
type CarrierWrite = WriteHalf<Box<dyn CarrierIo>>;

struct BodyBudget {
    permits: Arc<Semaphore>,
    #[cfg(test)]
    probe: Arc<BudgetProbe>,
}

impl BodyBudget {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            permits: Arc::new(Semaphore::new(UPLOAD_BODY_STAGE_CAPACITY)),
            #[cfg(test)]
            probe: Arc::new(BudgetProbe::default()),
        })
    }

    async fn reserve(self: &Arc<Self>, bytes: usize) -> Result<BodyLease, TransportError> {
        let count = u32::try_from(bytes).map_err(|_| {
            TransportError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                "request body reservation exceeds transport capacity",
            ))
        })?;
        if count == 0 {
            return Err(TransportError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                "request body reservation must be nonzero",
            )));
        }
        let permit = self
            .permits
            .clone()
            .acquire_many_owned(count)
            .await
            .map_err(|_| {
                TransportError::Io(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "request body stream closed",
                ))
            })?;
        #[cfg(test)]
        self.probe.note_reserved(bytes);
        Ok(BodyLease {
            permit,
            #[cfg(test)]
            probe: self.probe.clone(),
        })
    }

    fn close(&self) {
        self.permits.close();
    }

    #[cfg(test)]
    fn snapshot(&self) -> BudgetSnapshot {
        self.probe.snapshot()
    }
}

struct BodyLease {
    permit: OwnedSemaphorePermit,
    #[cfg(test)]
    probe: Arc<BudgetProbe>,
}

impl BodyLease {
    fn len(&self) -> usize {
        self.permit.num_permits()
    }

    fn split(&mut self, bytes: usize) -> Option<Self> {
        let permit = self.permit.split(bytes)?;
        Some(Self {
            permit,
            #[cfg(test)]
            probe: self.probe.clone(),
        })
    }

    #[cfg(test)]
    fn note_drained(&self) {
        self.probe.note_drained(self.len());
    }
}

#[cfg(test)]
impl Drop for BodyLease {
    fn drop(&mut self) {
        self.probe.note_released(self.len());
    }
}

#[cfg(test)]
#[derive(Debug, Clone, Copy)]
struct BudgetSnapshot {
    reserved: usize,
    peak_reserved: usize,
    body_read: usize,
    writer_drained: usize,
    read_ahead: usize,
    peak_read_ahead: usize,
}

#[cfg(test)]
#[derive(Default)]
struct BudgetProbe {
    reserved: AtomicUsize,
    peak_reserved: AtomicUsize,
    body_read: AtomicUsize,
    writer_drained: AtomicUsize,
    peak_read_ahead: AtomicUsize,
}

#[cfg(test)]
impl BudgetProbe {
    fn note_reserved(&self, bytes: usize) {
        let reserved = self.reserved.fetch_add(bytes, Ordering::SeqCst) + bytes;
        self.peak_reserved.fetch_max(reserved, Ordering::SeqCst);
    }

    fn note_released(&self, bytes: usize) {
        self.reserved.fetch_sub(bytes, Ordering::SeqCst);
    }

    fn note_read(&self, bytes: usize) {
        let read = self.body_read.fetch_add(bytes, Ordering::SeqCst) + bytes;
        let drained = self.writer_drained.load(Ordering::SeqCst);
        self.peak_read_ahead
            .fetch_max(read.saturating_sub(drained), Ordering::SeqCst);
    }

    fn note_drained(&self, bytes: usize) {
        self.writer_drained.fetch_add(bytes, Ordering::SeqCst);
    }

    fn snapshot(&self) -> BudgetSnapshot {
        let read = self.body_read.load(Ordering::SeqCst);
        let drained = self.writer_drained.load(Ordering::SeqCst);
        BudgetSnapshot {
            reserved: self.reserved.load(Ordering::SeqCst),
            peak_reserved: self.peak_reserved.load(Ordering::SeqCst),
            body_read: read,
            writer_drained: drained,
            read_ahead: read.saturating_sub(drained),
            peak_read_ahead: self.peak_read_ahead.load(Ordering::SeqCst),
        }
    }
}

struct BodyChunk {
    bytes: Vec<u8>,
    lease: BodyLease,
}

pub(crate) struct BodyReservation {
    lease: BodyLease,
}

impl BodyReservation {
    pub(crate) fn capacity(&self) -> usize {
        self.lease.len()
    }

    fn retain(mut self, bytes: usize) -> Result<BodyLease, TransportError> {
        if bytes > self.lease.len() {
            return Err(TransportError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                "request body exceeds its reservation",
            )));
        }
        if bytes == self.lease.len() {
            return Ok(self.lease);
        }
        self.lease.split(bytes).ok_or_else(|| {
            TransportError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                "request body reservation could not be divided",
            ))
        })
    }
}

pub(crate) struct BodyTx {
    tx: Option<mpsc::Sender<BodyChunk>>,
    budget: Arc<BodyBudget>,
    ready: mpsc::UnboundedSender<u32>,
    stream_id: u32,
}

impl BodyTx {
    fn new(
        tx: mpsc::Sender<BodyChunk>,
        budget: Arc<BodyBudget>,
        ready: mpsc::UnboundedSender<u32>,
        stream_id: u32,
    ) -> Self {
        Self {
            tx: Some(tx),
            budget,
            ready,
            stream_id,
        }
    }

    pub(crate) async fn reserve(&self, bytes: usize) -> Result<BodyReservation, TransportError> {
        self.budget
            .reserve(bytes)
            .await
            .map(|lease| BodyReservation { lease })
    }

    pub(crate) async fn send_reserved(
        &self,
        reservation: BodyReservation,
        bytes: Vec<u8>,
    ) -> Result<(), TransportError> {
        self.send_reserved_inner(reservation, bytes, true).await
    }

    async fn send_reserved_inner(
        &self,
        reservation: BodyReservation,
        bytes: Vec<u8>,
        notify: bool,
    ) -> Result<(), TransportError> {
        let lease = reservation.retain(bytes.len())?;
        #[cfg(test)]
        self.budget.probe.note_read(bytes.len());
        let Some(tx) = self.tx.as_ref() else {
            return Err(TransportError::Io(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "request body sender closed",
            )));
        };
        tx.send(BodyChunk { bytes, lease }).await.map_err(|_| {
            TransportError::Io(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "request body receiver stopped",
            ))
        })?;
        if notify {
            self.notify()?;
        }
        Ok(())
    }

    #[cfg(test)]
    async fn send_without_wake(
        &self,
        reservation: BodyReservation,
        bytes: Vec<u8>,
    ) -> Result<(), TransportError> {
        self.send_reserved_inner(reservation, bytes, false).await
    }

    fn notify(&self) -> Result<(), TransportError> {
        self.ready.send(self.stream_id).map_err(|_| {
            TransportError::Io(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "carrier coordinator stopped",
            ))
        })
    }
}

impl Drop for BodyTx {
    fn drop(&mut self) {
        self.tx.take();
        let _ = self.ready.send(self.stream_id);
    }
}

/// Keepalive policy governing periodic stream-0 `PING`/`PONG` probes on a
/// persistent mux carrier.
///
/// Setting `run_on_relay: false` disables periodic keepalive `PING` frames on
/// relay carriers (after any initial verdict `PING`/`PONG` performed by
/// `connect()`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeepalivePolicy {
    /// Interval between periodic `PING` probes.
    pub interval: Duration,
    /// Deadline for a `PONG` reply to each `PING`.
    pub deadline: Duration,
    /// Consecutive missed probes before checking for loss. Active transfers
    /// can defer teardown for up to 30 seconds since the last matching PONG.
    pub missed_limit: u32,
    /// Whether periodic keepalive `PING` probes run on relay carriers.
    pub run_on_relay: bool,
}

impl Default for KeepalivePolicy {
    fn default() -> Self {
        Self {
            interval: Duration::from_secs(30),
            deadline: Duration::from_secs(10),
            missed_limit: 3,
            run_on_relay: true,
        }
    }
}

/// Typed teardown details for a persistent mux carrier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CarrierTermination {
    /// Classified handshake failure category.
    pub failure: HandshakeFailure,
    /// Raw TLS alert code when received inside the verdict window, excluding `close_notify`.
    pub alert_code: Option<u8>,
    /// Typed outer relay error when the relay closed or rejected the carrier.
    pub relay_error: Option<RelayError>,
    /// Exact outer relay WebSocket close code when observed.
    pub relay_ws_close: Option<u16>,
    /// Exact outer relay HTTP upgrade status when observed.
    pub relay_upgrade_status: Option<u16>,
    /// Whether teardown was caused by a verdict or I/O timeout.
    pub timed_out: bool,
}

impl Default for CarrierTermination {
    fn default() -> Self {
        Self {
            failure: HandshakeFailure::Unreachable,
            alert_code: None,
            relay_error: None,
            relay_ws_close: None,
            relay_upgrade_status: None,
            timed_out: false,
        }
    }
}

/// Atomic counters exposed for loopback proxy and persistent session telemetry.
#[derive(Debug, Default)]
pub(crate) struct CarrierStats {
    pub(crate) stream_open_failures: AtomicU64,
    pub(crate) stream_resets: AtomicU64,
    pub(crate) stream_limit_refusals: AtomicU64,
    pub(crate) capability_refusals: AtomicU64,
}

/// Point-in-time snapshot of [`CarrierStats`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CarrierStatsSnapshot {
    /// Failed `open_stream` calls on this carrier.
    pub stream_open_failures: u64,
    /// Total peer-originated `FLAG_RESET` frames observed across streams.
    pub stream_resets: u64,
    /// Peer-originated `RESET_STREAM_LIMIT_EXCEEDED` (`0x03`) frames observed.
    pub stream_limit_refusals: u64,
    /// Loopback proxy admission refusals (`bad_host`, `bad_capability`, `oversize`).
    pub capability_refusals: u64,
}

impl CarrierStats {
    pub(crate) fn snapshot(&self) -> CarrierStatsSnapshot {
        CarrierStatsSnapshot {
            stream_open_failures: self.stream_open_failures.load(Ordering::Relaxed),
            stream_resets: self.stream_resets.load(Ordering::Relaxed),
            stream_limit_refusals: self.stream_limit_refusals.load(Ordering::Relaxed),
            capability_refusals: self.capability_refusals.load(Ordering::Relaxed),
        }
    }
}

/// Events emitted by [`MuxCarrier`] to an optional session observer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum CarrierObserverEvent {
    PeerStreamReset {
        stream_id: u32,
        reason: PeerResetReason,
    },
    CarrierTerminated(CarrierTermination),
}

pub(crate) type CarrierEventSink = Arc<dyn Fn(CarrierObserverEvent) + Send + Sync>;

/// Outcome of [`MuxCarrier::upgrade_with_dialed_carrier`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum UpgradeVerdict {
    Upgraded,
    Unreachable,
    CertificateUnknown,
    Refused {
        alert_code: Option<u8>,
        stopped: Option<HandshakeStop>,
    },
    AccessDenied,
}

fn terminal_upgrade_verdict(reason: HandshakeStop) -> UpgradeVerdict {
    match reason {
        HandshakeStop::TlsAccessDenied => UpgradeVerdict::AccessDenied,
        HandshakeStop::RefusalsExhausted => UpgradeVerdict::Refused {
            alert_code: None,
            stopped: Some(HandshakeStop::RefusalsExhausted),
        },
    }
}

#[derive(Clone, Default)]
pub(crate) struct MuxCarrierOptions {
    pub(crate) keepalive: KeepalivePolicy,
    pub(crate) no_redial_on_drop: bool,
    pub(crate) streaming_session: bool,
    pub(crate) event_sink: Option<CarrierEventSink>,
}

/// Error returned by [`MuxCarrier::connect_and_verify`] and
/// [`MuxCarrier::reconnect_and_verify`], distinguishing whether a verdict probe
/// actually ran on a dialed carrier from pre-dial/dial short-circuits.
#[derive(Debug, Clone, Copy)]
pub(crate) struct ConnectFailure {
    pub(crate) termination: CarrierTermination,
    pub(crate) verdict_probed: bool,
}

#[derive(Default)]
struct PendingStreams {
    active: usize,
    since_ms: u64,
}

struct ActivityTracker {
    started_at: Instant,
    inbound_activity: AtomicU64,
    last_activity_ms: AtomicU64,
    pending: std::sync::Mutex<PendingStreams>,
}

impl ActivityTracker {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            started_at: Instant::now(),
            inbound_activity: AtomicU64::new(0),
            last_activity_ms: AtomicU64::new(0),
            pending: std::sync::Mutex::new(PendingStreams::default()),
        })
    }

    fn now_ms(&self) -> u64 {
        u64::try_from(self.started_at.elapsed().as_millis())
            .unwrap_or(u64::MAX)
            .saturating_add(1)
    }

    fn note_inbound(&self) {
        self.inbound_activity.fetch_add(1, Ordering::Relaxed);
        self.last_activity_ms
            .store(self.now_ms(), Ordering::Relaxed);
    }

    fn note_outbound(&self) {
        self.last_activity_ms
            .store(self.now_ms(), Ordering::Relaxed);
    }

    fn note_stream_opened(&self) {
        let now = self.now_ms();
        self.last_activity_ms.store(now, Ordering::Relaxed);
        let mut pending = self
            .pending
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if pending.active == 0 {
            pending.since_ms = now;
        }
        pending.active = pending.active.saturating_add(1);
    }

    fn note_stream_closed(&self) {
        let mut pending = self
            .pending
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        pending.active = pending.active.saturating_sub(1);
        if pending.active == 0 {
            pending.since_ms = 0;
        }
    }

    fn inbound_activity(&self) -> u64 {
        self.inbound_activity.load(Ordering::Relaxed)
    }

    fn is_transferring(&self, quiet: Duration, pending_limit: Duration) -> bool {
        let (active, pending_since) = {
            let pending = self
                .pending
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            (pending.active, pending.since_ms)
        };
        if active == 0 {
            return false;
        }
        let now = self.now_ms();
        let last = self.last_activity_ms.load(Ordering::Relaxed);
        let quiet_ms = u64::try_from(quiet.as_millis()).unwrap_or(u64::MAX);
        if now.saturating_sub(last) <= quiet_ms {
            return true;
        }
        let pending_ms = u64::try_from(pending_limit.as_millis()).unwrap_or(u64::MAX);
        pending_since > 0 && now.saturating_sub(pending_since) < pending_ms
    }
}

pub(crate) struct OpenedStream {
    pub(crate) body: BodyTx,
    pub(crate) response: StreamRx,
}

pub(crate) struct MuxCarrier {
    opener: Arc<dyn CarrierOpener>,
    slot: Mutex<Option<Arc<CarrierHandle>>>,
    draining: Mutex<Vec<Arc<CarrierHandle>>>,
    keepalive: Arc<std::sync::Mutex<KeepalivePolicy>>,
    options: MuxCarrierOptions,
    status: SharedStatus,
    activity: Arc<ActivityTracker>,
    stats: Arc<CarrierStats>,
    last_termination: Arc<std::sync::Mutex<Option<CarrierTermination>>>,
    ever_connected: AtomicBool,
    poisoned: AtomicBool,
    shut_down: AtomicBool,
    #[cfg(test)]
    redial_hook: Option<Arc<dyn Fn() + Send + Sync>>,
}

impl MuxCarrier {
    pub(crate) fn new(opener: Arc<dyn CarrierOpener>, status: SharedStatus) -> Self {
        Self::with_options(opener, MuxCarrierOptions::default(), status)
    }

    #[cfg(test)]
    #[allow(dead_code)]
    pub(crate) fn with_keepalive(
        opener: Arc<dyn CarrierOpener>,
        keepalive: KeepaliveConfig,
        status: SharedStatus,
    ) -> Self {
        Self::with_options(
            opener,
            MuxCarrierOptions {
                keepalive: KeepalivePolicy {
                    interval: keepalive.interval,
                    deadline: keepalive.deadline,
                    missed_limit: keepalive.max_missed,
                    run_on_relay: true,
                },
                ..MuxCarrierOptions::default()
            },
            status,
        )
    }

    pub(crate) fn with_options(
        opener: Arc<dyn CarrierOpener>,
        options: MuxCarrierOptions,
        status: SharedStatus,
    ) -> Self {
        Self {
            opener,
            slot: Mutex::new(None),
            draining: Mutex::new(Vec::new()),
            keepalive: Arc::new(std::sync::Mutex::new(options.keepalive)),
            options,
            status,
            activity: ActivityTracker::new(),
            stats: Arc::new(CarrierStats::default()),
            last_termination: Arc::new(std::sync::Mutex::new(None)),
            ever_connected: AtomicBool::new(false),
            poisoned: AtomicBool::new(false),
            shut_down: AtomicBool::new(false),
            #[cfg(test)]
            redial_hook: None,
        }
    }

    pub(crate) fn stats(&self) -> &Arc<CarrierStats> {
        &self.stats
    }

    pub(crate) fn status(&self) -> &SharedStatus {
        &self.status
    }

    pub(crate) fn inbound_activity(&self) -> u64 {
        self.activity.inbound_activity()
    }

    pub(crate) fn is_transferring(&self, quiet: Duration, pending_limit: Duration) -> bool {
        self.activity.is_transferring(quiet, pending_limit)
    }

    pub(crate) fn is_shut_down(&self) -> bool {
        self.shut_down.load(Ordering::SeqCst)
    }

    pub(crate) fn is_poisoned(&self) -> bool {
        if self.shut_down.load(Ordering::SeqCst) || self.poisoned.load(Ordering::SeqCst) {
            return true;
        }
        if lock_status(&self.status).snapshot.terminal_reason.is_some() {
            return true;
        }
        self.ever_connected.load(Ordering::SeqCst)
            && !lock_status(&self.status).snapshot.carrier_live
    }

    pub(crate) fn last_termination(&self) -> Option<CarrierTermination> {
        *self
            .last_termination
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub(crate) async fn set_keepalive(&self, policy: KeepalivePolicy) {
        {
            let mut guard = self
                .keepalive
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            *guard = policy;
        }
        let handle = self.slot.lock().await.clone();
        if let Some(handle) = handle {
            let _ = handle
                .commands
                .send(CarrierCommand::SetKeepalive(policy))
                .await;
        }
    }

    /// Ensure a carrier is open and verify acceptance via one bounded stream-0
    /// verdict `PING`/`PONG` probe before returning.
    pub(crate) async fn connect_and_verify(
        &self,
        direct_verdict_timeout: Duration,
        relay_verdict_timeout: Duration,
    ) -> Result<SelectedPath, ConnectFailure> {
        if self.shut_down.load(Ordering::SeqCst) {
            return Err(ConnectFailure {
                termination: CarrierTermination {
                    failure: HandshakeFailure::Unreachable,
                    ..CarrierTermination::default()
                },
                verdict_probed: false,
            });
        }
        let handle = match self.dial_explicit_slot().await {
            Ok(handle) => handle,
            Err(termination) => {
                return Err(ConnectFailure {
                    termination,
                    verdict_probed: false,
                });
            }
        };
        let route = handle.route;
        let verdict_timeout = match route {
            SelectedPath::Direct => direct_verdict_timeout,
            SelectedPath::Relay => relay_verdict_timeout,
        };
        if let Err(termination) = self.probe_verdict(&handle, verdict_timeout).await {
            let still_primary = {
                let mut slot = self.slot.lock().await;
                if slot
                    .as_ref()
                    .is_some_and(|current| Arc::ptr_eq(current, &handle))
                {
                    {
                        let _last = self
                            .last_termination
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        handle.is_primary.store(false, Ordering::SeqCst);
                    }
                    *slot = None;
                    mark_carrier_dead(&self.status, &handle.status_identity);
                    self.poisoned.store(true, Ordering::SeqCst);
                    true
                } else {
                    if self.shut_down.load(Ordering::SeqCst) || slot.is_none() {
                        self.poisoned.store(true, Ordering::SeqCst);
                    }
                    false
                }
            };
            if still_primary {
                self.teardown_handle(&handle).await;
            }
            return Err(ConnectFailure {
                termination,
                verdict_probed: still_primary,
            });
        }
        {
            let slot = self.slot.lock().await;
            let still_active = !self.shut_down.load(Ordering::SeqCst)
                && slot
                    .as_ref()
                    .is_some_and(|current| Arc::ptr_eq(current, &handle));
            if !still_active {
                if self.shut_down.load(Ordering::SeqCst) || slot.is_none() {
                    self.poisoned.store(true, Ordering::SeqCst);
                }
                drop(slot);
                return Err(ConnectFailure {
                    termination: CarrierTermination {
                        failure: HandshakeFailure::Unreachable,
                        ..CarrierTermination::default()
                    },
                    verdict_probed: false,
                });
            }
            self.ever_connected.store(true, Ordering::SeqCst);
            self.poisoned.store(false, Ordering::SeqCst);
        }
        Ok(route)
    }

    /// Tear down any active carrier and establish a fresh verified carrier.
    pub(crate) async fn reconnect_and_verify(
        &self,
        direct_verdict_timeout: Duration,
        relay_verdict_timeout: Duration,
    ) -> Result<SelectedPath, ConnectFailure> {
        self.shutdown_active_only().await;
        self.connect_and_verify(direct_verdict_timeout, relay_verdict_timeout)
            .await
    }

    /// Probe a newly dialed candidate direct carrier with a bounded verdict
    /// `PING`/`PONG` before replacing the active carrier. If accepted, swaps
    /// the new carrier into the active slot and moves the previous carrier into
    /// tracked drain; on refusal/failure, leaves the existing relay carrier
    /// untouched unless a terminal stop (`49` or `RefusalsExhausted`) latched.
    #[expect(
        clippy::too_many_lines,
        reason = "upgrade coordinates verdict probing, atomic primary promotion, keepalive sync, and draining teardown"
    )]
    pub(crate) async fn upgrade_with_dialed_carrier(
        &self,
        dialed: DialedCarrier,
        verdict_timeout: Duration,
    ) -> UpgradeVerdict {
        if self.shut_down.load(Ordering::SeqCst) {
            return UpgradeVerdict::Unreachable;
        }
        if let Some(reason) = lock_status(&self.status).snapshot.terminal_reason {
            return terminal_upgrade_verdict(reason);
        }
        let attempt = begin_carrier_attempt(&self.status);
        let spawned_keepalive = *self
            .keepalive
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let candidate = self.spawn_carrier_handle(dialed, attempt, false, spawned_keepalive);
        match self.probe_verdict(&candidate, verdict_timeout).await {
            Ok(()) => {
                self.prune_draining().await;
                let promotion: Result<Option<Arc<CarrierHandle>>, UpgradeVerdict> = {
                    let mut slot = self.slot.lock().await;
                    if self.shut_down.load(Ordering::SeqCst) {
                        Err(UpgradeVerdict::Unreachable)
                    } else {
                        let mut status = lock_status(&self.status);
                        if let Some(reason) = status.snapshot.terminal_reason {
                            Err(terminal_upgrade_verdict(reason))
                        } else {
                            let mut last = self
                                .last_termination
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                            let already_terminated = !candidate.alive.load(Ordering::SeqCst)
                                || candidate
                                    .termination
                                    .lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                                    .is_some();
                            if already_terminated {
                                Err(UpgradeVerdict::Unreachable)
                            } else {
                                if let Some(prev_handle) = slot.as_ref() {
                                    prev_handle.is_primary.store(false, Ordering::SeqCst);
                                }
                                *last = None;
                                candidate.is_primary.store(true, Ordering::SeqCst);
                                drop(last);
                                let prev = slot.replace(candidate.clone());
                                status.current_carrier = Some(candidate.status_identity.clone());
                                status.snapshot.carrier_live = true;
                                drop(status);
                                let current_keepalive = *self
                                    .keepalive
                                    .lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                                if current_keepalive != spawned_keepalive {
                                    let _ = candidate
                                        .commands
                                        .try_send(CarrierCommand::SetKeepalive(current_keepalive));
                                }
                                self.ever_connected.store(true, Ordering::SeqCst);
                                self.poisoned.store(false, Ordering::SeqCst);
                                Ok(prev)
                            }
                        }
                    }
                };
                let previous = match promotion {
                    Ok(prev) => prev,
                    Err(verdict) => {
                        self.teardown_handle(&candidate).await;
                        return verdict;
                    }
                };
                if let Some(prev) = previous {
                    let _ = prev.commands.send(CarrierCommand::DrainWhenIdle).await;
                    let mut draining = self.draining.lock().await;
                    if self.shut_down.load(Ordering::SeqCst) {
                        drop(draining);
                        self.teardown_handle(&prev).await;
                        return UpgradeVerdict::Unreachable;
                    }
                    draining.push(prev);
                }
                if self.shut_down.load(Ordering::SeqCst) {
                    return UpgradeVerdict::Unreachable;
                }
                UpgradeVerdict::Upgraded
            }
            Err(term) => {
                self.teardown_handle(&candidate).await;
                match term.failure {
                    HandshakeFailure::TlsAccessDenied => {
                        self.shutdown_active_only().await;
                        self.poisoned.store(true, Ordering::SeqCst);
                        UpgradeVerdict::AccessDenied
                    }
                    HandshakeFailure::TlsCertificateUnknown => UpgradeVerdict::CertificateUnknown,
                    HandshakeFailure::TlsRefused => {
                        let stopped = lock_status(&self.status).snapshot.terminal_reason;
                        if stopped.is_some() {
                            self.shutdown_active_only().await;
                            self.poisoned.store(true, Ordering::SeqCst);
                        }
                        UpgradeVerdict::Refused {
                            alert_code: term.alert_code,
                            stopped,
                        }
                    }
                    HandshakeFailure::Unreachable | HandshakeFailure::UnknownJournal => {
                        UpgradeVerdict::Unreachable
                    }
                }
            }
        }
    }

    async fn probe_verdict(
        &self,
        handle: &Arc<CarrierHandle>,
        verdict_timeout: Duration,
    ) -> Result<(), CarrierTermination> {
        let handle_term = || {
            let local = *handle
                .termination
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            local
                .or_else(|| {
                    handle
                        .is_primary
                        .load(Ordering::SeqCst)
                        .then(|| self.last_termination())
                        .flatten()
                })
                .unwrap_or_default()
        };
        let (reply_tx, reply_rx) = oneshot::channel();
        if handle
            .commands
            .send(CarrierCommand::ProbeVerdict { reply: reply_tx })
            .await
            .is_err()
        {
            return Err(handle_term());
        }
        match tokio::time::timeout(verdict_timeout, reply_rx).await {
            Ok(Ok(Ok(()))) => Ok(()),
            Ok(Ok(Err(term))) => Err(term),
            Ok(Err(_)) => Err(handle_term()),
            Err(_) => {
                let term = CarrierTermination {
                    failure: HandshakeFailure::Unreachable,
                    timed_out: true,
                    ..CarrierTermination::default()
                };
                {
                    let mut last = self
                        .last_termination
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    *handle
                        .termination
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(term);
                    if handle.is_primary.load(Ordering::SeqCst) {
                        *last = Some(term);
                    }
                }
                Err(term)
            }
        }
    }

    async fn dial_explicit_slot(&self) -> Result<Arc<CarrierHandle>, CarrierTermination> {
        let mut slot = self.slot.lock().await;
        if self.shut_down.load(Ordering::SeqCst) {
            self.poisoned.store(true, Ordering::SeqCst);
            return Err(CarrierTermination {
                failure: HandshakeFailure::Unreachable,
                ..CarrierTermination::default()
            });
        }
        if let Some(reason) = lock_status(&self.status).snapshot.terminal_reason {
            self.poisoned.store(true, Ordering::SeqCst);
            let failure = match reason {
                HandshakeStop::TlsAccessDenied => HandshakeFailure::TlsAccessDenied,
                HandshakeStop::RefusalsExhausted => HandshakeFailure::TlsRefused,
            };
            return Err(CarrierTermination {
                failure,
                alert_code: (reason == HandshakeStop::TlsAccessDenied).then_some(49),
                ..CarrierTermination::default()
            });
        }
        if let Some(handle) = slot.as_ref()
            && handle.alive.load(Ordering::SeqCst)
        {
            return Ok(handle.clone());
        }
        if let Some(handle) = slot.as_ref() {
            mark_carrier_dead(&self.status, &handle.status_identity);
        }
        let attempt = begin_carrier_attempt(&self.status);
        let dialed = match self.opener.dial_carrier().await {
            Ok(dialed) => dialed,
            Err(error) => {
                self.poisoned.store(true, Ordering::SeqCst);
                let failure = HandshakeFailure::classify(&error);
                record_carrier_failure(&self.status, attempt, failure);
                let term = termination_from_dial_error(&error);
                *self
                    .last_termination
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(term);
                return Err(term);
            }
        };
        if self.shut_down.load(Ordering::SeqCst) {
            self.poisoned.store(true, Ordering::SeqCst);
            return Err(CarrierTermination {
                failure: HandshakeFailure::Unreachable,
                ..CarrierTermination::default()
            });
        }
        let mut status = lock_status(&self.status);
        if let Some(reason) = status.snapshot.terminal_reason {
            drop(status);
            self.poisoned.store(true, Ordering::SeqCst);
            let failure = match reason {
                HandshakeStop::TlsAccessDenied => HandshakeFailure::TlsAccessDenied,
                HandshakeStop::RefusalsExhausted => HandshakeFailure::TlsRefused,
            };
            return Err(CarrierTermination {
                failure,
                alert_code: (reason == HandshakeStop::TlsAccessDenied).then_some(49),
                ..CarrierTermination::default()
            });
        }
        {
            let mut last = self
                .last_termination
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(prev) = slot.as_ref() {
                prev.is_primary.store(false, Ordering::SeqCst);
            }
            *last = None;
        }
        let keepalive = *self
            .keepalive
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let handle = self.spawn_carrier_handle(dialed, attempt, true, keepalive);
        *slot = Some(handle.clone());
        status.current_carrier = Some(handle.status_identity.clone());
        status.snapshot.carrier_live = true;
        drop(status);
        Ok(handle)
    }

    #[cfg(test)]
    pub(crate) async fn open_stream(
        &self,
        method: &str,
        target: &str,
        upstream_headers: &[(String, String)],
        declared_body_len: usize,
    ) -> Result<OpenedStream, TransportError> {
        self.open_stream_u64(
            method,
            target,
            upstream_headers,
            declared_body_len as u64,
            false,
        )
        .await
    }

    pub(crate) async fn open_stream_u64(
        &self,
        method: &str,
        target: &str,
        upstream_headers: &[(String, String)],
        declared_body_len: u64,
        omit_default_accept: bool,
    ) -> Result<OpenedStream, TransportError> {
        let headers = match self.opener.proxy_headers(upstream_headers) {
            Ok(headers) => headers,
            Err(error) => {
                self.stats
                    .stream_open_failures
                    .fetch_add(1, Ordering::Relaxed);
                return Err(error);
            }
        };
        let (body_tx, body_rx) = mpsc::channel(BODY_QUEUE);
        let budget = BodyBudget::new();
        let command = OpenStreamInput {
            method: method.to_string(),
            target: target.to_string(),
            headers,
            declared_body_len,
            omit_default_accept,
            body: body_rx,
            budget: budget.clone(),
        };

        let max_attempts = if self.options.no_redial_on_drop { 1 } else { 2 };
        let mut input = command;
        for attempt in 0..max_attempts {
            let handle = match self.get_or_dial().await {
                Ok(handle) => handle,
                Err(error) => {
                    self.stats
                        .stream_open_failures
                        .fetch_add(1, Ordering::Relaxed);
                    return Err(error);
                }
            };
            match self.try_open(&handle, input).await {
                Ok(response) => {
                    self.activity.note_outbound();
                    let body = BodyTx::new(
                        body_tx,
                        budget,
                        handle.body_ready.clone(),
                        response.stream_id,
                    );
                    return Ok(OpenedStream { body, response });
                }
                Err(OpenFailure::Transport(error)) => {
                    self.stats
                        .stream_open_failures
                        .fetch_add(1, Ordering::Relaxed);
                    return Err(error);
                }
                Err(OpenFailure::Dead(returned)) => {
                    self.clear_handle(&handle).await;
                    if attempt + 1 >= max_attempts {
                        self.stats
                            .stream_open_failures
                            .fetch_add(1, Ordering::Relaxed);
                        return Err(TransportError::Io(io::Error::new(
                            io::ErrorKind::BrokenPipe,
                            "carrier coordinator stopped",
                        )));
                    }
                    input = returned;
                }
            }
        }
        self.stats
            .stream_open_failures
            .fetch_add(1, Ordering::Relaxed);
        Err(TransportError::Io(io::Error::new(
            io::ErrorKind::BrokenPipe,
            "carrier coordinator stopped",
        )))
    }

    async fn prune_draining(&self) {
        let mut draining = self.draining.lock().await;
        draining.retain(|handle| handle.alive.load(Ordering::SeqCst));
    }

    async fn teardown_handle(&self, handle: &Arc<CarrierHandle>) {
        handle.alive.store(false, Ordering::SeqCst);
        mark_carrier_dead(&self.status, &handle.status_identity);
        let _ = handle.commands.send(CarrierCommand::Shutdown).await;
        if let Some(tasks) = handle.tasks.lock().await.take() {
            tasks.writer.abort();
            tasks.coordinator.abort();
            let _ = tasks.writer.await;
            let _ = tasks.coordinator.await;
        }
    }

    async fn shutdown_active_only(&self) {
        let handle = {
            let mut slot = self.slot.lock().await;
            let handle = slot.take();
            if let Some(ref current) = handle {
                let _last = self
                    .last_termination
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                current.is_primary.store(false, Ordering::SeqCst);
            }
            handle
        };
        if let Some(handle) = handle {
            self.teardown_handle(&handle).await;
        }
    }

    pub(crate) async fn shutdown(&self) {
        self.shut_down.store(true, Ordering::SeqCst);
        self.poisoned.store(true, Ordering::SeqCst);
        self.shutdown_active_only().await;
        let draining: Vec<Arc<CarrierHandle>> = {
            let mut list = self.draining.lock().await;
            std::mem::take(&mut *list)
        };
        for handle in draining {
            self.teardown_handle(&handle).await;
        }
    }

    fn spawn_carrier_handle(
        &self,
        dialed: DialedCarrier,
        attempt: u64,
        mark_poison_on_drop: bool,
        keepalive: KeepalivePolicy,
    ) -> Arc<CarrierHandle> {
        let (stream, kind) = dialed.into_parts();
        let route = match &kind {
            CarrierKind::Lan | CarrierKind::Keyed { relay: false } => SelectedPath::Direct,
            CarrierKind::Relay { .. } | CarrierKind::Keyed { relay: true } => SelectedPath::Relay,
        };
        let (read, write) = split(stream);
        let (commands_tx, commands_rx) = mpsc::channel(COMMAND_QUEUE);
        let (writer_tx, writer_rx) = mpsc::channel(WRITER_QUEUE);
        let (writer_events_tx, writer_events_rx) = mpsc::unbounded_channel();
        let (body_ready_tx, body_ready_rx) = mpsc::unbounded_channel();
        let (cancel_tx, cancel_rx) = mpsc::unbounded_channel();
        let alive = Arc::new(AtomicBool::new(true));
        let status_identity = Arc::new(());
        let acceptance = Arc::new(CarrierAcceptance::default());
        let writer = tokio::spawn(writer_task(
            write,
            writer_rx,
            writer_events_tx,
            kind.clone(),
            CarrierLiveGuard::new(alive.clone(), self.status.clone(), status_identity.clone())
                .with_acceptance(acceptance.clone(), attempt),
        ));
        let is_primary = Arc::new(AtomicBool::new(mark_poison_on_drop));
        let handle_termination = Arc::new(std::sync::Mutex::new(None));
        let coordinator = tokio::spawn(coordinator_task(
            read,
            CoordinatorChannels {
                commands: commands_rx,
                command_sender: commands_tx.clone(),
                body_ready: body_ready_rx,
                cancels: cancel_rx,
                cancel_sender: cancel_tx.clone(),
                writer_tx,
                writer_events: writer_events_rx,
            },
            kind,
            keepalive,
            self.options.streaming_session,
            CoordinatorRuntimeHooks {
                activity: self.activity.clone(),
                stats: self.stats.clone(),
                last_termination: self.last_termination.clone(),
                handle_termination: handle_termination.clone(),
                event_sink: self.options.event_sink.clone(),
                is_primary: is_primary.clone(),
            },
            CarrierLiveGuard::new(alive.clone(), self.status.clone(), status_identity.clone())
                .with_acceptance(acceptance, attempt),
        ));
        Arc::new(CarrierHandle {
            commands: commands_tx,
            body_ready: body_ready_tx,
            alive,
            status_identity,
            route,
            is_primary,
            termination: handle_termination,
            tasks: Mutex::new(Some(CarrierTasks {
                writer,
                coordinator,
            })),
        })
    }

    async fn get_or_dial(&self) -> Result<Arc<CarrierHandle>, TransportError> {
        let mut slot = self.slot.lock().await;
        if self.shut_down.load(Ordering::SeqCst) {
            return Err(TransportError::Io(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "carrier shut down",
            )));
        }
        if let Some(reason) = lock_status(&self.status).snapshot.terminal_reason {
            return Err(reason.error());
        }
        if let Some(handle) = slot.as_ref()
            && handle.alive.load(Ordering::SeqCst)
        {
            return Ok(handle.clone());
        }
        if let Some(handle) = slot.as_ref() {
            mark_carrier_dead(&self.status, &handle.status_identity);
        }

        if self.options.no_redial_on_drop
            && (self.ever_connected.load(Ordering::SeqCst)
                || self.poisoned.load(Ordering::SeqCst)
                || slot.is_some())
        {
            self.poisoned.store(true, Ordering::SeqCst);
            return Err(TransportError::Io(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "carrier dropped and auto-redial is disabled",
            )));
        }

        #[cfg(test)]
        if let Some(redial_hook) = &self.redial_hook {
            redial_hook();
        }

        if let Some(reason) = lock_status(&self.status).snapshot.terminal_reason {
            return Err(reason.error());
        }

        let attempt = begin_carrier_attempt(&self.status);
        let dialed = match self.opener.dial_carrier().await {
            Ok(dialed) => dialed,
            Err(error) => {
                if self.options.no_redial_on_drop {
                    self.poisoned.store(true, Ordering::SeqCst);
                }
                record_carrier_failure(&self.status, attempt, HandshakeFailure::classify(&error));
                *self
                    .last_termination
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) =
                    Some(termination_from_dial_error(&error));
                return Err(error);
            }
        };
        if self.shut_down.load(Ordering::SeqCst) {
            return Err(TransportError::Io(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "carrier shut down",
            )));
        }
        let mut status = lock_status(&self.status);
        if let Some(reason) = status.snapshot.terminal_reason {
            drop(status);
            return Err(reason.error());
        }
        {
            let mut last = self
                .last_termination
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(prev) = slot.as_ref() {
                prev.is_primary.store(false, Ordering::SeqCst);
            }
            *last = None;
        }
        let keepalive = *self
            .keepalive
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let handle = self.spawn_carrier_handle(dialed, attempt, true, keepalive);

        *slot = Some(handle.clone());
        status.current_carrier = Some(handle.status_identity.clone());
        status.snapshot.carrier_live = true;
        drop(status);
        self.ever_connected.store(true, Ordering::SeqCst);
        self.poisoned.store(false, Ordering::SeqCst);
        Ok(handle)
    }

    async fn try_open(
        &self,
        handle: &Arc<CarrierHandle>,
        input: OpenStreamInput,
    ) -> Result<StreamRx, OpenFailure> {
        let (reply_tx, reply_rx) = oneshot::channel();
        let (return_tx, return_rx) = oneshot::channel();
        let command = CarrierCommand::OpenStream {
            pending: PendingOpen::new(input, return_tx),
            reply: reply_tx,
        };
        if let Err(mpsc::error::SendError(command)) = handle.commands.send(command).await {
            if let CarrierCommand::OpenStream { pending, .. } = command
                && let Some(input) = pending.reclaim()
            {
                return Err(OpenFailure::Dead(input));
            }
            return Err(OpenFailure::Transport(stopped_after_claim_error()));
        }

        match reply_rx.await {
            Ok(Ok(rx)) => Ok(rx),
            Ok(Err(error)) => Err(OpenFailure::Transport(error)),
            Err(_) => match return_rx.await {
                Ok(input) => Err(OpenFailure::Dead(input)),
                Err(_) => Err(OpenFailure::Transport(stopped_after_claim_error())),
            },
        }
    }

    async fn clear_handle(&self, handle: &Arc<CarrierHandle>) {
        let mut slot = self.slot.lock().await;
        #[expect(
            clippy::map_unwrap_or,
            reason = "the copied carrier identity check keeps the empty-slot fallback explicit"
        )]
        if slot
            .as_ref()
            .map(|current| Arc::ptr_eq(current, handle))
            .unwrap_or(false)
        {
            {
                let _last = self
                    .last_termination
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                handle.is_primary.store(false, Ordering::SeqCst);
            }
            *slot = None;
            mark_carrier_dead(&self.status, &handle.status_identity);
            if self.options.no_redial_on_drop {
                self.poisoned.store(true, Ordering::SeqCst);
            }
        }
    }
}

enum OpenFailure {
    Dead(OpenStreamInput),
    Transport(TransportError),
}

pub(crate) struct CarrierHandle {
    commands: mpsc::Sender<CarrierCommand>,
    body_ready: mpsc::UnboundedSender<u32>,
    alive: Arc<AtomicBool>,
    status_identity: Arc<()>,
    route: SelectedPath,
    is_primary: Arc<AtomicBool>,
    termination: Arc<std::sync::Mutex<Option<CarrierTermination>>>,
    tasks: Mutex<Option<CarrierTasks>>,
}

struct CarrierTasks {
    writer: JoinHandle<()>,
    coordinator: JoinHandle<()>,
}

fn stopped_after_claim_error() -> TransportError {
    TransportError::Io(io::Error::new(
        io::ErrorKind::BrokenPipe,
        "carrier coordinator stopped after claiming stream",
    ))
}

struct CarrierLiveGuard {
    alive: Arc<AtomicBool>,
    status: SharedStatus,
    status_identity: Arc<()>,
    acceptance: Arc<CarrierAcceptance>,
    attempt: u64,
}

impl CarrierLiveGuard {
    fn new(alive: Arc<AtomicBool>, status: SharedStatus, status_identity: Arc<()>) -> Self {
        Self {
            alive,
            status,
            status_identity,
            acceptance: Arc::new(CarrierAcceptance::default()),
            attempt: 0,
        }
    }

    fn with_acceptance(mut self, acceptance: Arc<CarrierAcceptance>, attempt: u64) -> Self {
        self.acceptance = acceptance;
        self.attempt = attempt;
        self
    }

    /// The journal sent application data, so it accepted this device.
    fn accepted(&self) {
        if self.acceptance.resolve(CarrierAcceptance::ACCEPTED) {
            record_carrier_accepted(&self.status, self.attempt);
        }
    }

    /// The carrier ended before the journal accepted it.
    fn failed_before_acceptance(&self, failure: HandshakeFailure) {
        if self.acceptance.resolve(CarrierAcceptance::FAILED) {
            record_carrier_failure(&self.status, self.attempt, failure);
        }
    }
}

/// Whether the journal accepted one dialed carrier.
///
/// A TLS 1.3 client finishes its handshake before the journal has checked the
/// client certificate, so a refusal arrives as an alert on the first read or
/// write after the dial returned. The first application bytes from the journal
/// are the proof of acceptance. Resolved once, by whichever of the reader and
/// writer sees the outcome first.
#[derive(Default)]
struct CarrierAcceptance(AtomicU8);

impl CarrierAcceptance {
    const PENDING: u8 = 0;
    const ACCEPTED: u8 = 1;
    const FAILED: u8 = 2;

    fn is_pending(&self) -> bool {
        self.0.load(Ordering::SeqCst) == Self::PENDING
    }

    fn is_accepted(&self) -> bool {
        self.0.load(Ordering::SeqCst) == Self::ACCEPTED
    }

    fn resolve(&self, outcome: u8) -> bool {
        self.0
            .compare_exchange(Self::PENDING, outcome, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
    }
}

impl Drop for CarrierLiveGuard {
    fn drop(&mut self) {
        self.alive.store(false, Ordering::SeqCst);
        mark_carrier_dead(&self.status, &self.status_identity);
    }
}

/// Rich event stream consumed by [`crate::session::SplSession`].
#[derive(Debug)]
pub(crate) enum RichStreamItem {
    Head { head: HttpHead, reason: String },
    EarlyFinal { head: HttpHead, reason: String },
    Body(Vec<u8>),
    Trailers(Vec<(String, String)>),
    Close,
    PeerReset(PeerResetReason),
    Eof,
    CarrierFailed(CarrierTermination),
}

pub(crate) struct StreamRx {
    stream_id: u32,
    rx: mpsc::Receiver<DeliveryEvent>,
    commands: mpsc::Sender<CarrierCommand>,
    cancel: mpsc::UnboundedSender<u32>,
    handle_termination: Arc<std::sync::Mutex<Option<CarrierTermination>>>,
    terminal: bool,
    early_final_status: Option<u16>,
    certificate_unknown: bool,
}

impl StreamRx {
    pub(crate) fn stream_id(&self) -> u32 {
        self.stream_id
    }

    pub(crate) fn cancel_sender(&self) -> mpsc::UnboundedSender<u32> {
        self.cancel.clone()
    }

    pub(crate) async fn recv(&mut self) -> Option<StreamItem> {
        loop {
            let Some(delivery) = self.rx.recv().await else {
                if !self.terminal
                    && let Some(term) = *self
                        .handle_termination
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                    && term.failure == HandshakeFailure::TlsCertificateUnknown
                {
                    self.certificate_unknown = true;
                }
                self.terminal = true;
                return None;
            };
            let event = match delivery {
                DeliveryEvent::Stream(event) => event,
                DeliveryEvent::HeadWithReason { head, .. } => StreamEvent {
                    item: StreamItem::Head(head),
                    wire_cost: 0,
                },
                DeliveryEvent::Trailers(_) => {
                    // Legacy loopback proxy does not forward HTTP trailers;
                    // continue to the following Close event.
                    let _ = self
                        .commands
                        .send(CarrierCommand::Consume {
                            stream_id: self.stream_id,
                            bytes: 0,
                        })
                        .await;
                    continue;
                }
                DeliveryEvent::PeerReset(reason) => {
                    let legacy = match reason {
                        PeerResetReason::ProtocolError => ResetReason::ProtocolError,
                        PeerResetReason::FlowControlError => ResetReason::FlowControlError,
                        PeerResetReason::InternalError
                        | PeerResetReason::Cancel
                        | PeerResetReason::StreamLimitExceeded
                        | PeerResetReason::Unspecified(_) => ResetReason::Unspecified,
                    };
                    StreamEvent {
                        item: StreamItem::End(StreamEnd::Reset(legacy)),
                        wire_cost: 0,
                    }
                }
                DeliveryEvent::EarlyFinal { head, .. } => {
                    self.terminal = true;
                    self.early_final_status = Some(head.status);
                    return Some(StreamItem::Head(head));
                }
                DeliveryEvent::CarrierFailed(term) => {
                    self.terminal = true;
                    if term.failure == HandshakeFailure::TlsCertificateUnknown {
                        self.certificate_unknown = true;
                    }
                    return None;
                }
            };
            debug_assert!(event.wire_cost == 0 || matches!(event.item, StreamItem::Body(_)));
            let _ = self
                .commands
                .send(CarrierCommand::Consume {
                    stream_id: self.stream_id,
                    bytes: event.wire_cost,
                })
                .await;
            if matches!(event.item, StreamItem::End(_)) {
                self.terminal = true;
            }
            return Some(event.item);
        }
    }

    pub(crate) async fn recv_rich(&mut self) -> Option<RichStreamItem> {
        let Some(delivery) = self.rx.recv().await else {
            if !self.terminal {
                self.terminal = true;
                if let Some(term) = *self
                    .handle_termination
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    && (term.failure == HandshakeFailure::TlsCertificateUnknown
                        || term.alert_code.is_some()
                        || term.relay_error.is_some())
                {
                    if term.failure == HandshakeFailure::TlsCertificateUnknown {
                        self.certificate_unknown = true;
                    }
                    return Some(RichStreamItem::CarrierFailed(term));
                }
            }
            self.terminal = true;
            return None;
        };
        let (wire_cost, item, ended) = match delivery {
            DeliveryEvent::Stream(event) => match event.item {
                StreamItem::Head(head) => (
                    event.wire_cost,
                    RichStreamItem::Head {
                        head,
                        reason: String::new(),
                    },
                    false,
                ),
                StreamItem::Body(bytes) => (event.wire_cost, RichStreamItem::Body(bytes), false),
                StreamItem::End(StreamEnd::Close) => (event.wire_cost, RichStreamItem::Close, true),
                StreamItem::End(StreamEnd::Eof) => (event.wire_cost, RichStreamItem::Eof, true),
                StreamItem::End(StreamEnd::Reset(r)) => {
                    let peer = match r {
                        ResetReason::ProtocolError => PeerResetReason::ProtocolError,
                        ResetReason::FlowControlError => PeerResetReason::FlowControlError,
                        ResetReason::Unspecified => PeerResetReason::Unspecified(0xff),
                    };
                    (event.wire_cost, RichStreamItem::PeerReset(peer), true)
                }
            },
            DeliveryEvent::HeadWithReason { head, reason } => {
                (0, RichStreamItem::Head { head, reason }, false)
            }
            DeliveryEvent::EarlyFinal { head, reason } => {
                self.terminal = true;
                self.early_final_status = Some(head.status);
                return Some(RichStreamItem::EarlyFinal { head, reason });
            }
            DeliveryEvent::Trailers(trailers) => (0, RichStreamItem::Trailers(trailers), false),
            DeliveryEvent::PeerReset(reason) => (0, RichStreamItem::PeerReset(reason), true),
            DeliveryEvent::CarrierFailed(term) => {
                self.terminal = true;
                if term.failure == HandshakeFailure::TlsCertificateUnknown {
                    self.certificate_unknown = true;
                }
                return Some(RichStreamItem::CarrierFailed(term));
            }
        };
        let _ = self
            .commands
            .send(CarrierCommand::Consume {
                stream_id: self.stream_id,
                bytes: wire_cost,
            })
            .await;
        if ended {
            self.terminal = true;
        }
        Some(item)
    }

    pub(crate) fn early_final_status(&self) -> Option<u16> {
        self.early_final_status
    }

    /// Named carrier failure observed while this stream was still open, if any.
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "loopback 502 stays untyped; carrier tests observe named 46 through this accessor"
        )
    )]
    pub(crate) fn carrier_failure(&self) -> Option<TransportError> {
        self.certificate_unknown
            .then_some(TransportError::TlsCertificateUnknown)
    }

    pub(crate) fn cancel(&mut self) {
        if self.terminal {
            return;
        }
        self.terminal = true;
        let _ = self.cancel.send(self.stream_id);
    }
}

impl Drop for StreamRx {
    fn drop(&mut self) {
        self.cancel();
    }
}

#[cfg(test)]
#[derive(Clone, Copy)]
pub(crate) struct KeepaliveConfig {
    interval: Duration,
    deadline: Duration,
    max_missed: u32,
}

#[cfg(test)]
impl Default for KeepaliveConfig {
    fn default() -> Self {
        Self {
            interval: Duration::from_secs(30),
            deadline: Duration::from_secs(10),
            max_missed: 3,
        }
    }
}

struct OpenStreamInput {
    method: String,
    target: String,
    headers: Vec<(String, String)>,
    declared_body_len: u64,
    omit_default_accept: bool,
    body: mpsc::Receiver<BodyChunk>,
    budget: Arc<BodyBudget>,
}

struct PendingOpen {
    input: Option<OpenStreamInput>,
    return_input: Option<oneshot::Sender<OpenStreamInput>>,
}

impl PendingOpen {
    fn new(input: OpenStreamInput, return_input: oneshot::Sender<OpenStreamInput>) -> Self {
        Self {
            input: Some(input),
            return_input: Some(return_input),
        }
    }

    fn claim(mut self) -> Option<OpenStreamInput> {
        self.return_input.take();
        self.input.take()
    }

    fn reclaim(mut self) -> Option<OpenStreamInput> {
        self.return_input.take();
        self.input.take()
    }
}

impl Drop for PendingOpen {
    fn drop(&mut self) {
        if let (Some(input), Some(return_input)) = (self.input.take(), self.return_input.take()) {
            let _ = return_input.send(input);
        }
    }
}

enum CarrierCommand {
    OpenStream {
        pending: PendingOpen,
        reply: oneshot::Sender<Result<StreamRx, TransportError>>,
    },
    Consume {
        stream_id: u32,
        bytes: u64,
    },
    SetKeepalive(KeepalivePolicy),
    ProbeVerdict {
        reply: oneshot::Sender<Result<(), CarrierTermination>>,
    },
    DrainWhenIdle,
    Shutdown,
}

enum DeliveryEvent {
    Stream(StreamEvent),
    HeadWithReason { head: HttpHead, reason: String },
    EarlyFinal { head: HttpHead, reason: String },
    Trailers(Vec<(String, String)>),
    PeerReset(PeerResetReason),
    CarrierFailed(CarrierTermination),
}

struct StreamState {
    upload: WindowedUpload,
    declared_body_len: u64,
    received_body_len: u64,
    body: mpsc::Receiver<BodyChunk>,
    budget: Arc<BodyBudget>,
    staged_leases: VecDeque<BodyLease>,
    delivery: mpsc::Sender<DeliveryEvent>,
    pending_delivery: VecDeque<DeliveryEvent>,
    ready_queued: bool,
    wait: Option<UploadWait>,
    activity: Arc<ActivityTracker>,
}

impl Drop for StreamState {
    fn drop(&mut self) {
        self.body.close();
        self.budget.close();
        self.activity.note_stream_closed();
    }
}

const DEFERRAL_LIMIT: Duration = Duration::from_secs(30);

struct UploadWait {
    since: Instant,
    first_ping_behind: u64,
    partial_credit: bool,
}

struct Keepalive {
    // Periodic nonces are consecutive. Zero is reserved for the initial verdict.
    pending: std::ops::Range<u64>,
    deadline: Option<Instant>,
    pong_origin: Instant,
    last_stream_frame: Option<Instant>,
}

impl Keepalive {
    fn new() -> Self {
        Self {
            pending: 1..1,
            deadline: None,
            pong_origin: Instant::now(),
            last_stream_frame: None,
        }
    }

    fn acknowledge(&mut self, nonce: [u8; 8]) {
        let nonce = u64::from_be_bytes(nonce);
        if self.pending.contains(&nonce) {
            self.pending.start = nonce + 1;
            self.pong_origin = Instant::now();
            if self.pending.is_empty() {
                self.deadline = None;
            }
        }
    }

    fn tick(
        &mut self,
        writer: &mut CoordinatorWriter,
        streams: &HashMap<u32, StreamState>,
        policy: KeepalivePolicy,
    ) -> Result<(), ()> {
        let now = Instant::now();
        if let Some(deadline) = self.deadline {
            if now < deadline {
                return Ok(());
            }
            if self.pending.end - self.pending.start >= u64::from(policy.missed_limit) {
                let window = policy
                    .interval
                    .max(policy.deadline)
                    .saturating_mul(policy.missed_limit);
                let active = self
                    .last_stream_frame
                    .is_some_and(|at| now.duration_since(at) < window);
                let waiting = streams.values().any(|stream| {
                    stream.wait.as_ref().is_some_and(|wait| {
                        // After a partial grant, only the buffered tail can delay
                        // a PING. A PONG sent behind that DATA proves it drained.
                        let drained = wait.partial_credit
                            && (self.pending.start > wait.first_ping_behind
                                || !stream.upload.has_uncredited_data());
                        !drained && now.duration_since(wait.since) < DEFERRAL_LIMIT
                    })
                });
                if now.duration_since(self.pong_origin) >= DEFERRAL_LIMIT || !(active || waiting) {
                    return Err(());
                }
            }
        }

        let nonce = self.pending.end.to_be_bytes();
        let frame = Frame::control_ping(nonce).encode().map_err(|_| ())?;
        send_writer(writer, frame, Vec::new()).map_err(|_| ())?;
        writer.last_ping = self.pending.end;
        self.pending.end += 1;
        self.deadline = Some(now + policy.deadline);
        Ok(())
    }
}

struct WriterPacket {
    bytes: Vec<u8>,
    body_leases: Vec<BodyLease>,
}

enum WriterEvent {
    Drained,
    Stopped(Option<(TransportError, Option<u8>)>),
}

struct CoordinatorWriter {
    tx: mpsc::Sender<WriterPacket>,
    inflight: usize,
    last_ping: u64,
}

impl CoordinatorWriter {
    fn new(tx: mpsc::Sender<WriterPacket>) -> Self {
        Self {
            tx,
            inflight: 0,
            last_ping: 0,
        }
    }

    fn has_room(&self) -> bool {
        self.inflight < WRITER_QUEUE
    }

    fn has_upload_room(&self) -> bool {
        self.inflight < WRITER_QUEUE - CONTROL_RESERVE
    }

    fn send(&mut self, packet: WriterPacket) -> Result<(), TransportError> {
        if !self.has_room() {
            return Err(writer_error("carrier writer queue full"));
        }
        self.tx.try_send(packet).map_err(|error| {
            let reason = match error {
                mpsc::error::TrySendError::Full(_) => "carrier writer queue full",
                mpsc::error::TrySendError::Closed(_) => "carrier writer stopped",
            };
            writer_error(reason)
        })?;
        self.inflight += 1;
        Ok(())
    }

    fn drained(&mut self) {
        self.inflight = self.inflight.saturating_sub(1);
    }
}

struct CoordinatorChannels {
    commands: mpsc::Receiver<CarrierCommand>,
    command_sender: mpsc::Sender<CarrierCommand>,
    body_ready: mpsc::UnboundedReceiver<u32>,
    cancels: mpsc::UnboundedReceiver<u32>,
    cancel_sender: mpsc::UnboundedSender<u32>,
    writer_tx: mpsc::Sender<WriterPacket>,
    writer_events: mpsc::UnboundedReceiver<WriterEvent>,
}

struct CoordinatorRuntimeHooks {
    activity: Arc<ActivityTracker>,
    stats: Arc<CarrierStats>,
    last_termination: Arc<std::sync::Mutex<Option<CarrierTermination>>>,
    handle_termination: Arc<std::sync::Mutex<Option<CarrierTermination>>>,
    event_sink: Option<CarrierEventSink>,
    is_primary: Arc<AtomicBool>,
}

async fn writer_task(
    mut write: CarrierWrite,
    mut rx: mpsc::Receiver<WriterPacket>,
    events: mpsc::UnboundedSender<WriterEvent>,
    kind: CarrierKind,
    carrier_guard: CarrierLiveGuard,
) {
    let mut stop_reason = None;
    while let Some(packet) = rx.recv().await {
        let WriterPacket { bytes, body_leases } = packet;
        if let Err(error) = write.write_all(&bytes).await {
            stop_reason =
                classify_carrier_tls_alert(&error, &kind, &carrier_guard, CarrierSide::Writer);
            break;
        }
        if let Err(error) = write.flush().await {
            stop_reason =
                classify_carrier_tls_alert(&error, &kind, &carrier_guard, CarrierSide::Writer);
            break;
        }
        #[cfg(test)]
        for lease in &body_leases {
            lease.note_drained();
        }
        drop(body_leases);
        if events.send(WriterEvent::Drained).is_err() {
            break;
        }
    }
    let _ = events.send(WriterEvent::Stopped(stop_reason));
    drop(carrier_guard);
}

#[expect(
    clippy::too_many_lines,
    reason = "the coordinator keeps its single event loop, keepalive timer, verdict probe, and ordering invariants together"
)]
async fn coordinator_task(
    mut read: CarrierRead,
    channels: CoordinatorChannels,
    kind: CarrierKind,
    mut keepalive: KeepalivePolicy,
    streaming_session: bool,
    hooks: CoordinatorRuntimeHooks,
    carrier_guard: CarrierLiveGuard,
) {
    let CoordinatorChannels {
        mut commands,
        command_sender,
        mut body_ready,
        mut cancels,
        cancel_sender,
        writer_tx,
        mut writer_events,
    } = channels;
    let mut demux = if streaming_session {
        CarrierDemux::new_streaming_session()
    } else {
        CarrierDemux::new()
    };
    let mut dialer = FrameDialer::default();
    let mut streams: HashMap<u32, StreamState> = HashMap::new();
    let mut ready = VecDeque::new();
    let mut writer = CoordinatorWriter::new(writer_tx);
    let mut buf = vec![0u8; READ_BUF_BYTES];
    let mut interval = tokio::time::interval(keepalive.interval.max(Duration::from_millis(1)));
    interval.set_missed_tick_behavior(MissedTickBehavior::Delay);
    interval.tick().await;
    let mut keepalive_enabled = keepalive.run_on_relay
        || matches!(kind, CarrierKind::Lan | CarrierKind::Keyed { relay: false });
    let mut probes = Keepalive::new();
    let mut verdict_waiters: Vec<oneshot::Sender<Result<(), CarrierTermination>>> = Vec::new();
    let mut draining_mode = false;

    loop {
        let step = tokio::select! {
            read_result = read.read(&mut buf) => {
                match read_result {
                    Ok(0) => {
                        carrier_guard.failed_before_acceptance(HandshakeFailure::Unreachable);
                        let term = build_termination(&kind, None, None);
                        CoordinatorStep::StopWith(Some(term))
                    }
                    Ok(n) => {
                        hooks.activity.note_inbound();
                        carrier_guard.accepted();
                        match handle_read(
                            &mut demux,
                            &mut streams,
                            &mut ready,
                            &mut writer,
                            &buf[..n],
                            &mut probes,
                            &hooks,
                        ) {
                            Ok(()) => {
                                for waiter in verdict_waiters.drain(..) {
                                    let _ = waiter.send(Ok(()));
                                }
                                CoordinatorStep::Continue
                            }
                            Err(error) => CoordinatorStep::Error(error, None),
                        }
                    }
                    Err(error) => match classify_carrier_tls_alert(&error, &kind, &carrier_guard, CarrierSide::Reader) {
                        Some((refusal, alert_code)) => CoordinatorStep::Error(refusal, alert_code),
                        None => CoordinatorStep::Error(writer_error("carrier read failed"), None),
                    },
                }
            }
            command = commands.recv() => {
                match command {
                    Some(CarrierCommand::OpenStream { pending, reply }) => {
                        let Some(input) = pending.claim() else {
                            let error = stopped_after_claim_error();
                            let _ = reply.send(Err(error));
                            continue;
                        };
                        let rx = open_stream_on_carrier(
                            input,
                            &mut dialer,
                            &mut demux,
                            &mut streams,
                            &mut ready,
                            command_sender.clone(),
                            cancel_sender.clone(),
                            hooks.activity.clone(),
                            hooks.handle_termination.clone(),
                        );
                        let stream_id = rx.stream_id;
                        if let Err(error) = pump_ready(&mut writer, &mut streams, &mut ready) {
                            let _ = reply.send(Err(error));
                            CoordinatorStep::Error(writer_error("carrier upload pump failed"), None)
                        } else if reply.send(Ok(rx)).is_err() {
                            match reset_active_stream(
                                stream_id,
                                &mut demux,
                                &mut streams,
                                &mut writer,
                            ) {
                                Ok(()) => CoordinatorStep::Continue,
                                Err(error) => CoordinatorStep::Error(error, None),
                            }
                        } else {
                            CoordinatorStep::Continue
                        }
                    }
                    Some(CarrierCommand::Consume { stream_id, bytes }) => {
                        match consume_stream(stream_id, bytes, &mut demux, &mut writer) {
                            Ok(()) => CoordinatorStep::Continue,
                            Err(error) => CoordinatorStep::Error(error, None),
                        }
                    }
                    Some(CarrierCommand::SetKeepalive(new_policy)) => {
                        let was_enabled = keepalive_enabled;
                        keepalive = new_policy;
                        keepalive_enabled = keepalive.run_on_relay || matches!(kind, CarrierKind::Lan | CarrierKind::Keyed { relay: false });
                        interval = tokio::time::interval(keepalive.interval.max(Duration::from_millis(1)));
                        interval.set_missed_tick_behavior(MissedTickBehavior::Delay);
                        interval.tick().await;
                        if !keepalive_enabled || !was_enabled {
                            let next = probes.pending.end;
                            probes = Keepalive::new();
                            probes.pending = next..next;
                        } else if let Some(deadline) = &mut probes.deadline {
                            *deadline = (*deadline).min(Instant::now() + keepalive.deadline);
                        }
                        CoordinatorStep::Continue
                    }
                    Some(CarrierCommand::ProbeVerdict { reply }) => {
                        if carrier_guard.acceptance.is_accepted() {
                            let _ = reply.send(Ok(()));
                            CoordinatorStep::Continue
                        } else if carrier_guard.acceptance.is_pending() {
                            let first_probe = verdict_waiters.is_empty();
                            verdict_waiters.push(reply);
                            if first_probe {
                                match Frame::control_ping([0; 8])
                                    .encode()
                                    .map_err(|e| TransportError::Mux(MuxError::Frame(e)))
                                    .and_then(|frame| send_writer(&mut writer, frame, Vec::new()))
                                {
                                    Ok(()) => CoordinatorStep::Continue,
                                    Err(error) => CoordinatorStep::Error(error, None),
                                }
                            } else {
                                CoordinatorStep::Continue
                            }
                        } else {
                            // Writer already transitioned acceptance to FAILED; queue waiter
                            // without sending PING so pending teardown returns the exact error.
                            verdict_waiters.push(reply);
                            CoordinatorStep::Continue
                        }
                    }
                    Some(CarrierCommand::DrainWhenIdle) => {
                        draining_mode = true;
                        if streams.is_empty() {
                            CoordinatorStep::StopWith(None)
                        } else {
                            CoordinatorStep::Continue
                        }
                    }
                    Some(CarrierCommand::Shutdown) | None => CoordinatorStep::StopWith(None),
                }
            }
            stream_id = body_ready.recv() => {
                if let Some(stream_id) = stream_id {
                    hooks.activity.note_outbound();
                    let mut result = receive_body(
                        stream_id,
                        &mut demux,
                        &mut streams,
                        &mut ready,
                        &mut writer,
                    );
                    while result.is_ok() {
                        match body_ready.try_recv() {
                            Ok(stream_id) => {
                                result = receive_body(
                                    stream_id,
                                    &mut demux,
                                    &mut streams,
                                    &mut ready,
                                    &mut writer,
                                );
                            }
                            Err(_) => break,
                        }
                    }
                    match result {
                        Ok(()) => CoordinatorStep::Continue,
                        Err(error) => CoordinatorStep::Error(error, None),
                    }
                } else {
                    CoordinatorStep::Continue
                }
            }
            stream_id = cancels.recv() => {
                if let Some(stream_id) = stream_id {
                    match reset_active_stream(stream_id, &mut demux, &mut streams, &mut writer) {
                        Ok(()) => CoordinatorStep::Continue,
                        Err(error) => CoordinatorStep::Error(error, None),
                    }
                } else {
                    CoordinatorStep::Continue
                }
            }
            event = writer_events.recv() => {
                match event {
                    Some(WriterEvent::Drained) => {
                        writer.drained();
                        CoordinatorStep::Continue
                    }
                    Some(WriterEvent::Stopped(Some((error, alert_code)))) => {
                        CoordinatorStep::Error(error, alert_code)
                    }
                    Some(WriterEvent::Stopped(None)) | None => {
                        CoordinatorStep::Error(writer_error("carrier writer stopped"), None)
                    }
                }
            }
            _ = interval.tick(), if keepalive_enabled => {
                match probes.tick(&mut writer, &streams, keepalive) {
                    Ok(()) => CoordinatorStep::Continue,
                    Err(()) => CoordinatorStep::Error(writer_error("carrier keepalive failed"), None),
                }
            }
        };

        let failure = match step {
            CoordinatorStep::Continue => {
                match flush_pending_deliveries(&mut demux, &mut streams, &mut writer) {
                    Ok(()) => {
                        if draining_mode && streams.is_empty() {
                            break;
                        }
                        pump_ready(&mut writer, &mut streams, &mut ready)
                            .err()
                            .map(|err| (err, None))
                    }
                    Err(error) => Some((error, None)),
                }
            }
            CoordinatorStep::StopWith(term) => {
                if let Some(term) = term {
                    mark_carrier_dead(&carrier_guard.status, &carrier_guard.status_identity);
                    record_termination_hooks(&hooks, &term);
                    for waiter in verdict_waiters.drain(..) {
                        let _ = waiter.send(Err(term));
                    }
                    if term.relay_error.is_some() || term.alert_code.is_some() {
                        fanout_carrier_failed(&mut streams, &term);
                    } else {
                        fanout_eof(&mut streams);
                    }
                } else {
                    let term = build_termination(&kind, None, None);
                    for waiter in verdict_waiters.drain(..) {
                        let _ = waiter.send(Err(term));
                    }
                    fanout_eof(&mut streams);
                }
                break;
            }
            CoordinatorStep::Error(error, alert_code) => Some((error, alert_code)),
        };
        if let Some((error, alert_code)) = failure {
            // A carrier failing before the journal answered may have the
            // journal's verdict waiting unread; let it settle the attempt.
            let (error, alert_code) =
                read_verdict_before_teardown(&mut read, &mut buf, &kind, &carrier_guard)
                    .await
                    .unwrap_or((error, alert_code));
            let term = build_termination(&kind, Some(&error), alert_code);
            mark_carrier_dead(&carrier_guard.status, &carrier_guard.status_identity);
            record_termination_hooks(&hooks, &term);
            for waiter in verdict_waiters.drain(..) {
                let _ = waiter.send(Err(term));
            }
            if matches!(error, TransportError::TlsCertificateUnknown)
                || term.alert_code.is_some()
                || term.relay_error.is_some()
            {
                fanout_carrier_failed(&mut streams, &term);
            } else {
                fanout_eof(&mut streams);
            }
            log_carrier_teardown(&kind, &transport_error_code(&error));
            break;
        }
    }

    drop(carrier_guard);
}

enum CoordinatorStep {
    Continue,
    StopWith(Option<CarrierTermination>),
    Error(TransportError, Option<u8>),
}

fn record_termination_hooks(hooks: &CoordinatorRuntimeHooks, term: &CarrierTermination) {
    let emit_terminated = {
        let mut last = hooks
            .last_termination
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *hooks
            .handle_termination
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(*term);
        if hooks.is_primary.load(Ordering::SeqCst) {
            *last = Some(*term);
            true
        } else {
            false
        }
    };
    if emit_terminated && let Some(sink) = &hooks.event_sink {
        sink(CarrierObserverEvent::CarrierTerminated(*term));
    }
}

fn build_termination(
    kind: &CarrierKind,
    error: Option<&TransportError>,
    alert_code: Option<u8>,
) -> CarrierTermination {
    let relay_error = relay_termination_error(kind);
    let relay_ws_close = match kind {
        CarrierKind::Lan | CarrierKind::Keyed { .. } => None,
        CarrierKind::Relay { termination } => termination.close_code(),
    };
    if relay_error.is_some() {
        return CarrierTermination {
            failure: HandshakeFailure::Unreachable,
            alert_code: None,
            relay_error,
            relay_ws_close,
            relay_upgrade_status: None,
            timed_out: false,
        };
    }
    let failure = error.map_or(HandshakeFailure::Unreachable, HandshakeFailure::classify);
    CarrierTermination {
        failure,
        alert_code,
        relay_error: None,
        relay_ws_close,
        relay_upgrade_status: None,
        timed_out: false,
    }
}

fn termination_from_dial_error(error: &TransportError) -> CarrierTermination {
    let (relay_error, timed_out) = match error {
        TransportError::Relay(r) => (Some(*r), matches!(r, RelayError::Stalled)),
        TransportError::Io(io_err) => (None, io_err.kind() == io::ErrorKind::TimedOut),
        _ => (None, false),
    };
    CarrierTermination {
        failure: HandshakeFailure::classify(error),
        alert_code: None,
        relay_error,
        relay_ws_close: None,
        relay_upgrade_status: None,
        timed_out,
    }
}

fn mark_carrier_dead(status: &SharedStatus, status_identity: &Arc<()>) {
    let mut record = lock_status(status);
    if record
        .current_carrier
        .as_ref()
        .is_some_and(|current| Arc::ptr_eq(current, status_identity))
    {
        record.current_carrier = None;
        record.snapshot.carrier_live = false;
    }
}

fn relay_termination_error(kind: &CarrierKind) -> Option<crate::RelayError> {
    match kind {
        CarrierKind::Lan | CarrierKind::Keyed { .. } => None,
        CarrierKind::Relay { termination } => termination.current_error(),
    }
}

/// Which side of the carrier saw an I/O failure.
#[derive(Clone, Copy, PartialEq, Eq)]
enum CarrierSide {
    Reader,
    Writer,
}

fn classify_carrier_tls_alert(
    error: &io::Error,
    kind: &CarrierKind,
    guard: &CarrierLiveGuard,
    side: CarrierSide,
) -> Option<(TransportError, Option<u8>)> {
    // The journal's verdict comes before its first byte; an alert after that is
    // not a verdict on this device.
    if !guard.acceptance.is_pending() {
        return None;
    }
    // Only the authenticated AUTH verdict can retire a keyed device.
    let refusal = match kind {
        CarrierKind::Keyed { .. } => None,
        _ => classify_tls_refusal(error),
    };
    let Some(refusal) = refusal.filter(|_| relay_termination_error(kind).is_none()) else {
        // A failed write does not settle the attempt: the journal's verdict may
        // still be waiting to be read. The reader decides.
        if side == CarrierSide::Reader {
            guard.failed_before_acceptance(HandshakeFailure::Unreachable);
        }
        return None;
    };
    let alert_code = tls_alert_code(error);
    if matches!(refusal, TransportError::TlsAccessDenied) {
        latch_tls_access_denied(&guard.status);
    }
    guard.failed_before_acceptance(HandshakeFailure::classify(&refusal));
    Some((refusal, alert_code))
}

/// How long a carrier whose writer failed waits for the journal's verdict.
const VERDICT_READ_TIMEOUT: Duration = Duration::from_secs(1);

/// A writer failure before the journal answered can hide a refusal that is
/// already on its way: a journal refuses and then closes. Read once, briefly, so
/// the attempt is settled by what the journal said rather than by the write.
async fn read_verdict_before_teardown(
    read: &mut CarrierRead,
    buf: &mut [u8],
    kind: &CarrierKind,
    guard: &CarrierLiveGuard,
) -> Option<(TransportError, Option<u8>)> {
    if !guard.acceptance.is_pending() {
        return None;
    }
    // A relay that closed the tunnel has already said why the carrier ended.
    if relay_termination_error(kind).is_some() {
        guard.failed_before_acceptance(HandshakeFailure::Unreachable);
        return None;
    }
    match tokio::time::timeout(VERDICT_READ_TIMEOUT, read.read(buf)).await {
        Ok(Ok(0)) | Err(_) => {
            guard.failed_before_acceptance(HandshakeFailure::Unreachable);
            None
        }
        Ok(Ok(_)) => {
            guard.accepted();
            None
        }
        Ok(Err(error)) => classify_carrier_tls_alert(&error, kind, guard, CarrierSide::Reader),
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "inbound frame handling threads demux, streams, writer, probes, and telemetry hooks together"
)]
fn handle_read(
    demux: &mut CarrierDemux,
    streams: &mut HashMap<u32, StreamState>,
    ready: &mut VecDeque<u32>,
    writer: &mut CoordinatorWriter,
    data: &[u8],
    probes: &mut Keepalive,
    hooks: &CoordinatorRuntimeHooks,
) -> Result<(), TransportError> {
    let with_meta = match demux.feed_observing_streams(data, |id, flags| {
        probes.last_stream_frame = Some(Instant::now());
        if let Some(stream) = streams.get_mut(&id) {
            if flags == spl_core::frame::FLAG_WINDOW && stream.upload.emitted_body_len_u64() > 0 {
                if let Some(wait) = &mut stream.wait {
                    wait.partial_credit = true;
                }
            } else {
                stream.wait = None;
            }
        }
    }) {
        Ok(out) => out,
        Err(MuxError::Protocol(violation)) => {
            log_frame_violation(violation);
            return Err(TransportError::Mux(MuxError::Protocol(violation)));
        }
        Err(error) => return Err(TransportError::Mux(error)),
    };
    let mut head_reasons: HashMap<u32, VecDeque<String>> = HashMap::new();
    for (sid, reason) in with_meta.head_reasons {
        head_reasons.entry(sid).or_default().push_back(reason);
    }
    let mut trailers_map: HashMap<u32, Vec<(String, String)>> = HashMap::new();
    for (sid, trailers) in with_meta.trailers {
        trailers_map.entry(sid).or_default().extend(trailers);
    }
    let mut peer_resets: HashMap<u32, PeerResetReason> = HashMap::new();
    for (sid, reason) in with_meta.peer_resets {
        peer_resets.insert(sid, reason);
    }
    let out = with_meta.output;
    for violation in out.violations {
        log_frame_violation(violation);
    }
    for pong in out.pongs {
        send_writer(writer, pong, Vec::new())?;
    }
    for frame in out.emit_frames {
        send_writer(writer, frame, Vec::new())?;
    }
    for nonce in out.inbound_pongs {
        probes.acknowledge(nonce);
    }
    for (stream_id, credit) in out.window_grants {
        let grant = streams
            .get_mut(&stream_id)
            .map(|state| state.upload.grant(credit));
        match grant {
            Some(Ok(())) => enqueue_ready(stream_id, streams, ready),
            Some(Err(violation)) => {
                log_frame_violation(violation);
                let reset = Frame::reset(stream_id, RESET_FLOW_CONTROL_ERROR)
                    .encode()
                    .map_err(|error| TransportError::Mux(MuxError::Frame(error)))?;
                send_writer(writer, reset, Vec::new())?;
                demux.remove_stream(stream_id);
                deliver_stream_event(
                    stream_id,
                    DeliveryEvent::PeerReset(PeerResetReason::FlowControlError),
                    true,
                    demux,
                    streams,
                    writer,
                )?;
            }
            None => {}
        }
    }
    for (stream_id, event) in out.stream_events {
        match event.item {
            StreamItem::Head(head) => {
                let reason = head_reasons
                    .get_mut(&stream_id)
                    .and_then(VecDeque::pop_front)
                    .unwrap_or_default();
                // Interim 1xx heads (100..=199) are not early final responses and
                // must never abort an in-progress request body upload.
                let is_early_final = head.status >= 200
                    && streams
                        .get(&stream_id)
                        .is_some_and(|state| !state.upload.is_done());
                if is_early_final {
                    trailers_map.remove(&stream_id);
                    if let Some(state) = streams.get(&stream_id) {
                        let _ = state
                            .delivery
                            .try_send(DeliveryEvent::EarlyFinal { head, reason });
                    }
                    reset_active_stream(stream_id, demux, streams, writer)?;
                } else {
                    deliver_stream_event(
                        stream_id,
                        DeliveryEvent::HeadWithReason { head, reason },
                        false,
                        demux,
                        streams,
                        writer,
                    )?;
                }
            }
            StreamItem::End(StreamEnd::Close) => {
                if let Some(trailers) = trailers_map.remove(&stream_id)
                    && !trailers.is_empty()
                {
                    deliver_stream_event(
                        stream_id,
                        DeliveryEvent::Trailers(trailers),
                        false,
                        demux,
                        streams,
                        writer,
                    )?;
                }
                deliver_stream_event(
                    stream_id,
                    DeliveryEvent::Stream(event),
                    true,
                    demux,
                    streams,
                    writer,
                )?;
            }
            StreamItem::End(StreamEnd::Reset(legacy)) => {
                trailers_map.remove(&stream_id);
                let reason = peer_resets.remove(&stream_id).unwrap_or(match legacy {
                    ResetReason::ProtocolError => PeerResetReason::ProtocolError,
                    ResetReason::FlowControlError => PeerResetReason::FlowControlError,
                    ResetReason::Unspecified => PeerResetReason::Unspecified(0xff),
                });
                hooks.stats.stream_resets.fetch_add(1, Ordering::Relaxed);
                if reason == PeerResetReason::StreamLimitExceeded {
                    hooks
                        .stats
                        .stream_limit_refusals
                        .fetch_add(1, Ordering::Relaxed);
                }
                if let Some(sink) = &hooks.event_sink {
                    sink(CarrierObserverEvent::PeerStreamReset { stream_id, reason });
                }
                deliver_stream_event(
                    stream_id,
                    DeliveryEvent::PeerReset(reason),
                    true,
                    demux,
                    streams,
                    writer,
                )?;
            }
            _ => {
                let ended = matches!(event.item, StreamItem::End(_));
                deliver_stream_event(
                    stream_id,
                    DeliveryEvent::Stream(event),
                    ended,
                    demux,
                    streams,
                    writer,
                )?;
            }
        }
    }
    // Deliver any chunked HTTP trailers decoded on a `FLAG_DATA` frame whose
    // `FLAG_CLOSE` arrives in a later frame.
    for (stream_id, trailers) in trailers_map {
        if !trailers.is_empty() {
            deliver_stream_event(
                stream_id,
                DeliveryEvent::Trailers(trailers),
                false,
                demux,
                streams,
                writer,
            )?;
        }
    }
    Ok(())
}

fn consume_stream(
    stream_id: u32,
    bytes: u64,
    demux: &mut CarrierDemux,
    writer: &mut CoordinatorWriter,
) -> Result<(), TransportError> {
    if let Some(frame) = demux.consume(stream_id, bytes)? {
        send_writer(writer, frame, Vec::new())?;
    }
    Ok(())
}

#[expect(
    clippy::too_many_arguments,
    reason = "stream setup wires dialer, demux, tables, command/cancel channels, and activity tracking together"
)]
fn open_stream_on_carrier(
    input: OpenStreamInput,
    dialer: &mut FrameDialer,
    demux: &mut CarrierDemux,
    streams: &mut HashMap<u32, StreamState>,
    ready: &mut VecDeque<u32>,
    commands: mpsc::Sender<CarrierCommand>,
    cancel: mpsc::UnboundedSender<u32>,
    activity: Arc<ActivityTracker>,
    handle_termination: Arc<std::sync::Mutex<Option<CarrierTermination>>>,
) -> StreamRx {
    let stream_id = dialer.allocate();
    let request_head = if input.omit_default_accept {
        http::build_request_head_raw_u64(
            &input.method,
            &input.target,
            http::DEFAULT_HTTP_HOST,
            &input.headers,
            input.declared_body_len,
        )
    } else {
        http::build_request_head_u64(
            &input.method,
            &input.target,
            &input.headers,
            input.declared_body_len,
        )
    };
    let (delivery, rx) = mpsc::channel(STREAM_QUEUE);
    activity.note_stream_opened();
    let state = StreamState {
        upload: WindowedUpload::new_u64(stream_id, &request_head, input.declared_body_len),
        declared_body_len: input.declared_body_len,
        received_body_len: 0,
        body: input.body,
        budget: input.budget,
        staged_leases: VecDeque::new(),
        delivery,
        pending_delivery: VecDeque::new(),
        ready_queued: true,
        wait: None,
        activity,
    };
    demux.open_stream(stream_id);
    streams.insert(stream_id, state);
    ready.push_back(stream_id);
    StreamRx {
        stream_id,
        rx,
        commands,
        cancel,
        handle_termination,
        terminal: false,
        early_final_status: None,
        certificate_unknown: false,
    }
}

fn deliver_stream_event(
    stream_id: u32,
    delivery: DeliveryEvent,
    ended: bool,
    demux: &mut CarrierDemux,
    streams: &mut HashMap<u32, StreamState>,
    writer: &mut CoordinatorWriter,
) -> Result<(), TransportError> {
    let Some(state) = streams.get_mut(&stream_id) else {
        return Ok(());
    };
    if !state.pending_delivery.is_empty() {
        enqueue_pending_delivery(state, delivery);
        return Ok(());
    }
    let sent = state.delivery.try_send(delivery);

    match sent {
        Ok(()) => {
            if ended {
                streams.remove(&stream_id);
            }
        }
        Err(mpsc::error::TrySendError::Full(event)) => {
            if let Some(state) = streams.get_mut(&stream_id) {
                enqueue_pending_delivery(state, event);
            }
        }
        Err(mpsc::error::TrySendError::Closed(_)) => {
            reset_active_stream(stream_id, demux, streams, writer)?;
        }
    }
    Ok(())
}

fn enqueue_pending_delivery(state: &mut StreamState, event: DeliveryEvent) {
    match event {
        DeliveryEvent::Stream(StreamEvent {
            item: StreamItem::Body(mut bytes),
            wire_cost,
        }) => {
            if let Some(DeliveryEvent::Stream(StreamEvent {
                item: StreamItem::Body(buffered),
                wire_cost: buffered_cost,
            })) = state.pending_delivery.back_mut()
            {
                buffered.append(&mut bytes);
                *buffered_cost += wire_cost;
            } else {
                state
                    .pending_delivery
                    .push_back(DeliveryEvent::Stream(StreamEvent {
                        item: StreamItem::Body(bytes),
                        wire_cost,
                    }));
            }
        }
        event => state.pending_delivery.push_back(event),
    }
}

fn flush_pending_deliveries(
    demux: &mut CarrierDemux,
    streams: &mut HashMap<u32, StreamState>,
    writer: &mut CoordinatorWriter,
) -> Result<(), TransportError> {
    let stream_ids: Vec<u32> = streams
        .iter()
        .filter_map(|(&stream_id, state)| (!state.pending_delivery.is_empty()).then_some(stream_id))
        .collect();
    for stream_id in stream_ids {
        let mut remove = false;
        let mut reset = false;
        if let Some(state) = streams.get_mut(&stream_id) {
            while let Some(event) = state.pending_delivery.pop_front() {
                let ended = matches!(
                    event,
                    DeliveryEvent::Stream(StreamEvent {
                        item: StreamItem::End(_),
                        ..
                    }) | DeliveryEvent::PeerReset(_)
                        | DeliveryEvent::CarrierFailed(_)
                );
                match state.delivery.try_send(event) {
                    Ok(()) => {
                        if ended {
                            remove = true;
                            break;
                        }
                    }
                    Err(mpsc::error::TrySendError::Full(event)) => {
                        state.pending_delivery.push_front(event);
                        break;
                    }
                    Err(mpsc::error::TrySendError::Closed(_)) => {
                        reset = true;
                        break;
                    }
                }
            }
        }
        if reset {
            reset_active_stream(stream_id, demux, streams, writer)?;
        } else if remove {
            streams.remove(&stream_id);
        }
    }
    Ok(())
}

fn receive_body(
    stream_id: u32,
    demux: &mut CarrierDemux,
    streams: &mut HashMap<u32, StreamState>,
    ready: &mut VecDeque<u32>,
    writer: &mut CoordinatorWriter,
) -> Result<(), TransportError> {
    let mut short_body = false;
    let Some(state) = streams.get_mut(&stream_id) else {
        return Ok(());
    };
    loop {
        match state.body.try_recv() {
            Ok(chunk) => {
                state.upload.feed_body(&chunk.bytes).map_err(|error| {
                    TransportError::Io(io::Error::new(io::ErrorKind::InvalidInput, error))
                })?;
                state.received_body_len = state
                    .received_body_len
                    .saturating_add(chunk.bytes.len() as u64);
                state.staged_leases.push_back(chunk.lease);
            }
            Err(mpsc::error::TryRecvError::Empty) => break,
            Err(mpsc::error::TryRecvError::Disconnected) => {
                short_body = state.received_body_len < state.declared_body_len;
                break;
            }
        }
    }
    if short_body {
        return reset_active_stream(stream_id, demux, streams, writer);
    }
    enqueue_ready(stream_id, streams, ready);
    Ok(())
}

fn enqueue_ready(
    stream_id: u32,
    streams: &mut HashMap<u32, StreamState>,
    ready: &mut VecDeque<u32>,
) {
    if let Some(state) = streams.get_mut(&stream_id)
        && !state.ready_queued
    {
        state.ready_queued = true;
        ready.push_back(stream_id);
    }
}

/// Schedule upload frames according to `.proto-ref/framing.md` "ordering
/// guarantees": "emit at most one frame per stream before scheduling another
/// stream — round-robin, not greedy."
fn pump_ready(
    writer: &mut CoordinatorWriter,
    streams: &mut HashMap<u32, StreamState>,
    ready: &mut VecDeque<u32>,
) -> Result<(), TransportError> {
    while writer.has_upload_room() {
        let Some(stream_id) = ready.pop_front() else {
            break;
        };
        let Some(state) = streams.get_mut(&stream_id) else {
            continue;
        };
        state.ready_queued = false;
        let emitted = pump_upload_once(writer, state)?;
        if emitted && !state.upload.is_done() && !state.upload.is_blocked() {
            state.ready_queued = true;
            ready.push_back(stream_id);
        }
    }
    Ok(())
}

fn pump_upload_once(
    writer: &mut CoordinatorWriter,
    state: &mut StreamState,
) -> Result<bool, TransportError> {
    let emitted_before = state.upload.emitted_body_len_u64();
    let Some(frame) = state
        .upload
        .poll_send()
        .map_err(|error| TransportError::Mux(MuxError::Frame(error)))?
    else {
        return Ok(false);
    };
    let delta = state
        .upload
        .emitted_body_len_u64()
        .saturating_sub(emitted_before);
    let body_bytes = usize::try_from(delta).map_err(|_| {
        TransportError::Io(io::Error::new(
            io::ErrorKind::InvalidData,
            "single frame body delta exceeds address space",
        ))
    })?;
    let body_leases = take_body_leases(&mut state.staged_leases, body_bytes)?;
    send_writer(writer, frame, body_leases)?;
    // poll_send emits DATA until its final, standalone CLOSE.
    if !state.upload.is_done() {
        match &mut state.wait {
            Some(wait) if !wait.partial_credit => wait.first_ping_behind = writer.last_ping + 1,
            _ => {
                state.wait = Some(UploadWait {
                    since: Instant::now(),
                    first_ping_behind: writer.last_ping + 1,
                    partial_credit: false,
                });
            }
        }
    }
    Ok(true)
}

fn take_body_leases(
    staged: &mut VecDeque<BodyLease>,
    bytes: usize,
) -> Result<Vec<BodyLease>, TransportError> {
    let mut remaining = bytes;
    let mut leases = Vec::new();
    while remaining > 0 {
        let Some(front) = staged.front_mut() else {
            return Err(TransportError::Io(io::Error::new(
                io::ErrorKind::InvalidData,
                "request body budget accounting underflow",
            )));
        };
        if front.len() <= remaining {
            let Some(lease) = staged.pop_front() else {
                return Err(TransportError::Io(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "request body budget accounting underflow",
                )));
            };
            remaining -= lease.len();
            leases.push(lease);
        } else {
            let Some(lease) = front.split(remaining) else {
                return Err(TransportError::Io(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "request body budget accounting could not divide a reservation",
                )));
            };
            leases.push(lease);
            remaining = 0;
        }
    }
    Ok(leases)
}

fn reset_active_stream(
    stream_id: u32,
    demux: &mut CarrierDemux,
    streams: &mut HashMap<u32, StreamState>,
    writer: &mut CoordinatorWriter,
) -> Result<(), TransportError> {
    if streams.remove(&stream_id).is_none() {
        return Ok(());
    }
    demux.remove_stream(stream_id);
    let frame = Frame::reset(stream_id, RESET_CANCEL)
        .encode()
        .map_err(|e| TransportError::Mux(MuxError::Frame(e)))?;
    send_writer(writer, frame, Vec::new())
}

fn fanout_eof(streams: &mut HashMap<u32, StreamState>) {
    for (_, state) in streams.drain() {
        let _ = state.delivery.try_send(DeliveryEvent::Stream(StreamEvent {
            item: StreamItem::End(StreamEnd::Eof),
            wire_cost: 0,
        }));
    }
}

fn fanout_carrier_failed(
    streams: &mut HashMap<u32, StreamState>,
    termination: &CarrierTermination,
) {
    for (_, state) in streams.drain() {
        let _ = state
            .delivery
            .try_send(DeliveryEvent::CarrierFailed(*termination));
    }
}

fn send_writer(
    writer: &mut CoordinatorWriter,
    frame: Vec<u8>,
    body_leases: Vec<BodyLease>,
) -> Result<(), TransportError> {
    writer.send(WriterPacket {
        bytes: frame,
        body_leases,
    })
}

fn writer_error(reason: &'static str) -> TransportError {
    TransportError::Io(io::Error::new(io::ErrorKind::BrokenPipe, reason))
}

fn log_carrier_teardown(kind: &CarrierKind, fallback_code: &str) {
    let code = relay_termination_error(kind).map_or_else(
        || fallback_code.to_string(),
        |error| transport_error_code(&TransportError::Relay(error)),
    );
    tracing::warn!(
        target: "journal_bridge",
        category = FailureCategory::UpstreamUnreachable.token(),
        code = %code
    );
}

fn log_frame_violation(violation: FrameViolation) {
    tracing::warn!(
        target: "journal_bridge",
        code = "framing_protocol_violation",
        stream_id = violation.stream_id,
        flags = violation.flags,
        length = violation.length
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::handshake::{REFUSAL_LIMIT, REFUSAL_SPACING};
    use crate::journal_bridge::JournalBridgeTerminalReason;
    use spl_core::frame::{
        FLAG_CLOSE, FLAG_DATA, FLAG_OPEN, FLAG_PING, FLAG_PONG, FLAG_RESET, FLAG_WINDOW,
        FrameDecoder, RECOMMENDED_CHUNK, RESET_CANCEL, RESET_FLOW_CONTROL_ERROR,
    };
    use spl_core::mux::INITIAL_WINDOW;
    use std::future::Future;
    use std::pin::Pin;
    use std::task::{Context, Poll, Waker};
    use tokio::io::{AsyncRead, AsyncWrite, DuplexStream};

    const TEST_INTERVAL: Duration = Duration::from_millis(100);
    const TEST_DEADLINE: Duration = Duration::from_millis(50);

    fn test_keepalive(max_missed: u32) -> KeepaliveConfig {
        KeepaliveConfig {
            interval: TEST_INTERVAL,
            deadline: TEST_DEADLINE,
            max_missed,
        }
    }

    fn publish_test_carrier(status: &SharedStatus, status_identity: &Arc<()>) {
        let mut record = lock_status(status);
        record.current_carrier = Some(status_identity.clone());
        record.snapshot.carrier_live = true;
    }

    fn spawn_waiting_writer(
        status: SharedStatus,
        status_identity: Arc<()>,
    ) -> (mpsc::Sender<WriterPacket>, tokio::task::JoinHandle<()>) {
        let (client, _server) = tokio::io::duplex(1024);
        let stream: Box<dyn CarrierIo> = Box::new(client);
        let (_read, write) = split(stream);
        let (writer_tx, writer_rx) = mpsc::channel(WRITER_QUEUE);
        let (events_tx, _events_rx) = mpsc::unbounded_channel();
        let alive = Arc::new(AtomicBool::new(true));
        let task = tokio::spawn(writer_task(
            write,
            writer_rx,
            events_tx,
            CarrierKind::Lan,
            CarrierLiveGuard::new(alive, status, status_identity),
        ));
        (writer_tx, task)
    }

    struct AlertWriteStream {
        description: rustls::AlertDescription,
    }

    impl AsyncRead for AlertWriteStream {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &mut tokio::io::ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Pending
        }
    }

    impl AsyncWrite for AlertWriteStream {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidData,
                rustls::Error::AlertReceived(self.description),
            )))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    fn spawn_access_denied_writer(
        status: SharedStatus,
        status_identity: Arc<()>,
        kind: CarrierKind,
    ) -> (
        mpsc::Sender<WriterPacket>,
        mpsc::UnboundedReceiver<WriterEvent>,
        tokio::task::JoinHandle<()>,
    ) {
        spawn_alert_writer(
            status,
            status_identity,
            kind,
            rustls::AlertDescription::AccessDenied,
        )
    }

    fn spawn_alert_writer(
        status: SharedStatus,
        status_identity: Arc<()>,
        kind: CarrierKind,
        description: rustls::AlertDescription,
    ) -> (
        mpsc::Sender<WriterPacket>,
        mpsc::UnboundedReceiver<WriterEvent>,
        tokio::task::JoinHandle<()>,
    ) {
        let stream: Box<dyn CarrierIo> = Box::new(AlertWriteStream { description });
        let (_read, write) = split(stream);
        let (writer_tx, writer_rx) = mpsc::channel(WRITER_QUEUE);
        let (events_tx, events_rx) = mpsc::unbounded_channel();
        let alive = Arc::new(AtomicBool::new(true));
        let task = tokio::spawn(writer_task(
            write,
            writer_rx,
            events_tx,
            kind,
            CarrierLiveGuard::new(alive, status, status_identity),
        ));
        (writer_tx, events_rx, task)
    }

    struct CountingFailOpener {
        dials: Arc<AtomicUsize>,
    }

    impl CarrierOpener for CountingFailOpener {
        fn proxy_headers(
            &self,
            upstream_headers: &[(String, String)],
        ) -> Result<Vec<(String, String)>, TransportError> {
            Ok(upstream_headers.to_vec())
        }

        fn dial_carrier(
            &self,
        ) -> Pin<
            Box<
                dyn Future<Output = Result<crate::client::DialedCarrier, TransportError>>
                    + Send
                    + '_,
            >,
        > {
            self.dials.fetch_add(1, Ordering::SeqCst);
            Box::pin(async { Err(TransportError::NoEndpoint) })
        }
    }

    struct InjectedTlsErrorStream {
        error: rustls::Error,
        fired: Arc<AtomicBool>,
        waker: Arc<std::sync::Mutex<Option<Waker>>>,
    }

    impl AsyncRead for InjectedTlsErrorStream {
        fn poll_read(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            _buf: &mut tokio::io::ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            if self.fired.load(Ordering::SeqCst) {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    self.error.clone(),
                )));
            }
            *self.waker.lock().unwrap() = Some(cx.waker().clone());
            Poll::Pending
        }
    }

    impl AsyncWrite for InjectedTlsErrorStream {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    /// A journal that accepts (its first bytes are a ping), then sends `error`
    /// once the test fires it.
    struct AcceptedThenAlertStream {
        pinged: bool,
        error: rustls::Error,
        fired: Arc<AtomicBool>,
        waker: Arc<std::sync::Mutex<Option<Waker>>>,
    }

    impl AsyncRead for AcceptedThenAlertStream {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            if !self.pinged {
                self.pinged = true;
                buf.put_slice(&ping_bytes());
                return Poll::Ready(Ok(()));
            }
            if self.fired.load(Ordering::SeqCst) {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    self.error.clone(),
                )));
            }
            *self.waker.lock().unwrap() = Some(cx.waker().clone());
            Poll::Pending
        }
    }

    impl AsyncWrite for AcceptedThenAlertStream {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    struct AcceptedThenAlertOpener {
        error: rustls::Error,
        fired: Arc<AtomicBool>,
        waker: Arc<std::sync::Mutex<Option<Waker>>>,
    }

    impl CarrierOpener for AcceptedThenAlertOpener {
        fn proxy_headers(
            &self,
            upstream_headers: &[(String, String)],
        ) -> Result<Vec<(String, String)>, TransportError> {
            Ok(upstream_headers.to_vec())
        }

        fn dial_carrier(
            &self,
        ) -> Pin<
            Box<
                dyn Future<Output = Result<crate::client::DialedCarrier, TransportError>>
                    + Send
                    + '_,
            >,
        > {
            let stream = AcceptedThenAlertStream {
                pinged: false,
                error: self.error.clone(),
                fired: self.fired.clone(),
                waker: self.waker.clone(),
            };
            Box::pin(async move {
                Ok(crate::client::DialedCarrier::from_test_parts(
                    Box::new(stream),
                    CarrierKind::Lan,
                ))
            })
        }
    }

    struct InjectedTlsErrorOpener {
        dials: Arc<AtomicUsize>,
        error: rustls::Error,
        fired: Arc<AtomicBool>,
        waker: Arc<std::sync::Mutex<Option<Waker>>>,
        kind: CarrierKind,
    }

    impl CarrierOpener for InjectedTlsErrorOpener {
        fn proxy_headers(
            &self,
            upstream_headers: &[(String, String)],
        ) -> Result<Vec<(String, String)>, TransportError> {
            Ok(upstream_headers.to_vec())
        }

        fn dial_carrier(
            &self,
        ) -> Pin<
            Box<
                dyn Future<Output = Result<crate::client::DialedCarrier, TransportError>>
                    + Send
                    + '_,
            >,
        > {
            self.dials.fetch_add(1, Ordering::SeqCst);
            let stream = InjectedTlsErrorStream {
                error: self.error.clone(),
                fired: self.fired.clone(),
                waker: self.waker.clone(),
            };
            let kind = self.kind.clone();
            Box::pin(async move {
                Ok(crate::client::DialedCarrier::from_test_parts(
                    Box::new(stream),
                    kind,
                ))
            })
        }
    }

    struct AlertWriteOpener {
        dials: Arc<AtomicUsize>,
        description: rustls::AlertDescription,
        kind: CarrierKind,
    }

    impl CarrierOpener for AlertWriteOpener {
        fn proxy_headers(
            &self,
            upstream_headers: &[(String, String)],
        ) -> Result<Vec<(String, String)>, TransportError> {
            Ok(upstream_headers.to_vec())
        }

        fn dial_carrier(
            &self,
        ) -> Pin<
            Box<
                dyn Future<Output = Result<crate::client::DialedCarrier, TransportError>>
                    + Send
                    + '_,
            >,
        > {
            self.dials.fetch_add(1, Ordering::SeqCst);
            let stream = AlertWriteStream {
                description: self.description,
            };
            let kind = self.kind.clone();
            Box::pin(async move {
                Ok(crate::client::DialedCarrier::from_test_parts(
                    Box::new(stream),
                    kind,
                ))
            })
        }
    }

    fn fire_injected_error(fired: &AtomicBool, waker: &std::sync::Mutex<Option<Waker>>) {
        fired.store(true, Ordering::SeqCst);
        if let Some(waker) = waker.lock().unwrap().take() {
            waker.wake();
        }
    }

    struct DropFlagDuplexStream {
        inner: DuplexStream,
        dropped: Arc<AtomicBool>,
    }

    impl AsyncRead for DropFlagDuplexStream {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for DropFlagDuplexStream {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Pin::new(&mut self.inner).poll_write(cx, buf)
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_flush(cx)
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    impl Drop for DropFlagDuplexStream {
        fn drop(&mut self) {
            self.dropped.store(true, Ordering::SeqCst);
        }
    }

    struct LatchingDuplexOpener {
        status: SharedStatus,
        dials: Arc<AtomicUsize>,
        dropped: Arc<AtomicBool>,
        peer: Arc<std::sync::Mutex<Option<DuplexStream>>>,
    }

    impl CarrierOpener for LatchingDuplexOpener {
        fn proxy_headers(
            &self,
            upstream_headers: &[(String, String)],
        ) -> Result<Vec<(String, String)>, TransportError> {
            Ok(upstream_headers.to_vec())
        }

        fn dial_carrier(
            &self,
        ) -> Pin<
            Box<
                dyn Future<Output = Result<crate::client::DialedCarrier, TransportError>>
                    + Send
                    + '_,
            >,
        > {
            let status = self.status.clone();
            let dials = self.dials.clone();
            let dropped = self.dropped.clone();
            let peer = self.peer.clone();
            Box::pin(async move {
                dials.fetch_add(1, Ordering::SeqCst);
                let (client, server) = tokio::io::duplex(1024);
                *peer.lock().unwrap() = Some(server);
                let stream = DropFlagDuplexStream {
                    inner: client,
                    dropped,
                };
                latch_tls_access_denied(&status);
                Ok(crate::client::DialedCarrier::from_test_parts(
                    Box::new(stream),
                    CarrierKind::Lan,
                ))
            })
        }
    }

    type ErrorFactory = Arc<dyn Fn() -> TransportError + Send + Sync>;

    struct FailingDialOpener {
        dials: Arc<AtomicUsize>,
        error: ErrorFactory,
    }

    impl CarrierOpener for FailingDialOpener {
        fn proxy_headers(
            &self,
            upstream_headers: &[(String, String)],
        ) -> Result<Vec<(String, String)>, TransportError> {
            Ok(upstream_headers.to_vec())
        }

        fn dial_carrier(
            &self,
        ) -> Pin<
            Box<
                dyn Future<Output = Result<crate::client::DialedCarrier, TransportError>>
                    + Send
                    + '_,
            >,
        > {
            self.dials.fetch_add(1, Ordering::SeqCst);
            let error = (self.error)();
            Box::pin(async move { Err(error) })
        }
    }

    type ReadScript = Arc<dyn Fn() -> VecDeque<io::Result<Vec<u8>>> + Send + Sync>;

    /// A carrier stream whose reads follow a script, then stay pending.
    struct ScriptedReadStream {
        reads: VecDeque<io::Result<Vec<u8>>>,
    }

    impl AsyncRead for ScriptedReadStream {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            match self.reads.pop_front() {
                Some(Ok(bytes)) => {
                    buf.put_slice(&bytes);
                    Poll::Ready(Ok(()))
                }
                Some(Err(error)) => Poll::Ready(Err(error)),
                None => Poll::Pending,
            }
        }
    }

    impl AsyncWrite for ScriptedReadStream {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    // SPL/2 Device and home proof. An alert in either direction after
    // AUTH but before the first mux response cannot unpair a device.
    struct KeyedRetry(std::sync::Mutex<Option<Box<dyn CarrierIo>>>);
    impl CarrierOpener for KeyedRetry {
        fn proxy_headers(
            &self,
            headers: &[(String, String)],
        ) -> Result<Vec<(String, String)>, TransportError> {
            Ok(headers.to_vec())
        }
        fn dial_carrier(
            &self,
        ) -> Pin<Box<dyn Future<Output = Result<DialedCarrier, TransportError>> + Send + '_>>
        {
            let io = self.0.lock().unwrap().take().unwrap_or_else(|| {
                Box::new(ScriptedReadStream {
                    reads: VecDeque::from([Ok(ping_bytes())]),
                })
            });
            Box::pin(std::future::ready(Ok(DialedCarrier::keyed(io, true))))
        }
    }

    #[tokio::test(start_paused = true)]
    async fn keyed_alerts_before_first_mux_response_allow_reconnect() {
        use rustls::AlertDescription::{AccessDenied, CertificateUnknown};
        for description in [AccessDenied, CertificateUnknown] {
            for writer in [false, true] {
                let fired = Arc::new(AtomicBool::new(false));
                let waker = Arc::new(std::sync::Mutex::new(None));
                let io: Box<dyn CarrierIo> = if writer {
                    Box::new(AlertWriteStream { description })
                } else {
                    Box::new(InjectedTlsErrorStream {
                        error: rustls::Error::AlertReceived(description),
                        fired: fired.clone(),
                        waker: waker.clone(),
                    })
                };
                let status = crate::journal_bridge::new_status();
                let mux = test_mux_carrier(
                    Arc::new(KeyedRetry(std::sync::Mutex::new(Some(io)))),
                    status.clone(),
                );
                let mut rx = mux
                    .open_stream("GET", "/first", &[], 0)
                    .await
                    .unwrap()
                    .response;
                if !writer {
                    fire_injected_error(&fired, &waker);
                }
                let _ = tokio::time::timeout(Duration::from_secs(3), rx.recv())
                    .await
                    .unwrap();
                assert!(rx.carrier_failure().is_none());
                assert_eq!(lock_status(&status).snapshot.terminal_reason, None);
                assert_eq!(lock_status(&status).snapshot.refusals, 0);
                let _second = mux.open_stream("GET", "/next", &[], 0).await.unwrap();
                let _ = wait_for_status(&status, |snapshot| {
                    snapshot.carrier_live && snapshot.last_failure.is_none()
                })
                .await;
                mux.shutdown().await;
            }
        }
    }

    struct ScriptedReadOpener {
        script: ReadScript,
    }

    impl CarrierOpener for ScriptedReadOpener {
        fn proxy_headers(
            &self,
            upstream_headers: &[(String, String)],
        ) -> Result<Vec<(String, String)>, TransportError> {
            Ok(upstream_headers.to_vec())
        }

        fn dial_carrier(
            &self,
        ) -> Pin<
            Box<
                dyn Future<Output = Result<crate::client::DialedCarrier, TransportError>>
                    + Send
                    + '_,
            >,
        > {
            let stream = ScriptedReadStream {
                reads: (self.script)(),
            };
            Box::pin(async move {
                Ok(crate::client::DialedCarrier::from_test_parts(
                    Box::new(stream),
                    CarrierKind::Lan,
                ))
            })
        }
    }

    /// A journal that refuses and closes while this client is still writing: the write fails at
    /// once, and the refusal becomes readable only a little later, without waking the reader.
    /// Only a teardown that reads once more before giving up can see it.
    struct LateVerdictStream {
        write_failed_at: Arc<std::sync::Mutex<Option<std::time::Instant>>>,
    }

    impl AsyncRead for LateVerdictStream {
        fn poll_read(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            _buf: &mut tokio::io::ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let failed_at = *self.write_failed_at.lock().unwrap();
            match failed_at {
                Some(at) if at.elapsed() >= Duration::from_millis(50) => {
                    Poll::Ready(Err(alert_error(rustls::AlertDescription::InternalError)))
                }
                Some(_) => {
                    let waker = cx.waker().clone();
                    tokio::spawn(async move {
                        tokio::time::sleep(Duration::from_millis(60)).await;
                        waker.wake();
                    });
                    Poll::Pending
                }
                None => Poll::Pending,
            }
        }
    }

    impl AsyncWrite for LateVerdictStream {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.write_failed_at
                .lock()
                .unwrap()
                .get_or_insert_with(std::time::Instant::now);
            Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe)))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    struct LateVerdictOpener;

    impl CarrierOpener for LateVerdictOpener {
        fn proxy_headers(
            &self,
            upstream_headers: &[(String, String)],
        ) -> Result<Vec<(String, String)>, TransportError> {
            Ok(upstream_headers.to_vec())
        }

        fn dial_carrier(
            &self,
        ) -> Pin<
            Box<
                dyn Future<Output = Result<crate::client::DialedCarrier, TransportError>>
                    + Send
                    + '_,
            >,
        > {
            let stream = LateVerdictStream {
                write_failed_at: Arc::new(std::sync::Mutex::new(None)),
            };
            Box::pin(async move {
                Ok(crate::client::DialedCarrier::from_test_parts(
                    Box::new(stream),
                    CarrierKind::Lan,
                ))
            })
        }
    }

    fn test_hooks() -> CoordinatorRuntimeHooks {
        CoordinatorRuntimeHooks {
            activity: ActivityTracker::new(),
            stats: Arc::new(CarrierStats::default()),
            last_termination: Arc::new(std::sync::Mutex::new(None)),
            handle_termination: Arc::new(std::sync::Mutex::new(None)),
            event_sink: None,
            is_primary: Arc::new(AtomicBool::new(true)),
        }
    }

    fn test_mux_carrier_full(
        opener: Arc<dyn CarrierOpener>,
        slot: Option<Arc<CarrierHandle>>,
        status: SharedStatus,
        redial_hook: Option<Arc<dyn Fn() + Send + Sync>>,
    ) -> MuxCarrier {
        let mut carrier = MuxCarrier::new(opener, status);
        carrier.slot = Mutex::new(slot);
        carrier.redial_hook = redial_hook;
        carrier
    }

    fn test_mux_carrier(opener: Arc<dyn CarrierOpener>, status: SharedStatus) -> MuxCarrier {
        test_mux_carrier_full(opener, None, status, None)
    }

    fn alert_error(description: rustls::AlertDescription) -> io::Error {
        io::Error::new(
            io::ErrorKind::InvalidData,
            rustls::Error::AlertReceived(description),
        )
    }

    fn ping_bytes() -> Vec<u8> {
        Frame::new(0, FLAG_PING, vec![1, 2, 3, 4, 5, 6, 7, 8])
            .encode()
            .unwrap()
    }

    async fn wait_for_status(
        status: &SharedStatus,
        predicate: impl Fn(&crate::journal_bridge::JournalBridgeStatus) -> bool,
    ) -> crate::journal_bridge::JournalBridgeStatus {
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let snapshot = lock_status(status).snapshot;
                if predicate(&snapshot) {
                    return snapshot;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("status did not reach the expected state")
    }

    #[derive(Clone)]
    struct TestCarrier {
        commands: mpsc::Sender<CarrierCommand>,
        body_ready: mpsc::UnboundedSender<u32>,
    }

    fn spawn_duplex_carrier(
        keepalive: KeepaliveConfig,
        capacity: usize,
    ) -> (TestCarrier, Arc<AtomicBool>, DuplexStream) {
        let (client, server) = tokio::io::duplex(capacity);
        let stream: Box<dyn CarrierIo> = Box::new(client);
        let (read, write) = split(stream);
        let (commands_tx, commands_rx) = mpsc::channel(COMMAND_QUEUE);
        let (writer_tx, writer_rx) = mpsc::channel(WRITER_QUEUE);
        let (writer_events_tx, writer_events_rx) = mpsc::unbounded_channel();
        let (body_ready_tx, body_ready_rx) = mpsc::unbounded_channel();
        let (cancel_tx, cancel_rx) = mpsc::unbounded_channel();
        let alive = Arc::new(AtomicBool::new(true));
        let status = crate::journal_bridge::new_status();
        let status_identity = Arc::new(());
        publish_test_carrier(&status, &status_identity);
        tokio::spawn(writer_task(
            write,
            writer_rx,
            writer_events_tx,
            CarrierKind::Lan,
            CarrierLiveGuard::new(alive.clone(), status.clone(), status_identity.clone()),
        ));
        tokio::spawn(coordinator_task(
            read,
            CoordinatorChannels {
                commands: commands_rx,
                command_sender: commands_tx.clone(),
                body_ready: body_ready_rx,
                cancels: cancel_rx,
                cancel_sender: cancel_tx.clone(),
                writer_tx,
                writer_events: writer_events_rx,
            },
            CarrierKind::Lan,
            KeepalivePolicy {
                interval: keepalive.interval,
                deadline: keepalive.deadline,
                missed_limit: keepalive.max_missed,
                run_on_relay: true,
            },
            false,
            test_hooks(),
            CarrierLiveGuard::new(alive.clone(), status, status_identity),
        ));
        (
            TestCarrier {
                commands: commands_tx,
                body_ready: body_ready_tx,
            },
            alive,
            server,
        )
    }

    #[tokio::test]
    async fn carrier_status_clears_when_writer_task_is_aborted() {
        let status = crate::journal_bridge::new_status();
        let status_identity = Arc::new(());
        publish_test_carrier(&status, &status_identity);
        let (_writer, task) = spawn_waiting_writer(status.clone(), status_identity);

        task.abort();
        let _ = task.await;

        assert!(!lock_status(&status).snapshot.carrier_live);
    }

    #[tokio::test]
    async fn aborted_replaced_writer_does_not_clear_live_successor() {
        let status = crate::journal_bridge::new_status();
        let old_identity = Arc::new(());
        publish_test_carrier(&status, &old_identity);
        let (_writer, task) = spawn_waiting_writer(status.clone(), old_identity);
        let successor_identity = Arc::new(());
        publish_test_carrier(&status, &successor_identity);

        task.abort();
        let _ = task.await;

        let record = lock_status(&status);
        assert!(record.snapshot.carrier_live);
        assert!(
            record
                .current_carrier
                .as_ref()
                .is_some_and(|current| Arc::ptr_eq(current, &successor_identity))
        );
    }

    // Falsified by removing the writer-side classification call: the scripted writer still
    // stops, but this assertion observes no terminal reason. Real rustls writes do not expose
    // received alerts, so this seam deliberately injects the typed I/O error.
    #[tokio::test]
    async fn writer_latches_scripted_access_denied_before_stopping() {
        let status = crate::journal_bridge::new_status();
        let status_identity = Arc::new(());
        publish_test_carrier(&status, &status_identity);
        let (writer, mut events, task) =
            spawn_access_denied_writer(status.clone(), status_identity, CarrierKind::Lan);

        writer
            .send(WriterPacket {
                bytes: vec![1],
                body_leases: Vec::new(),
            })
            .await
            .unwrap();
        assert!(matches!(events.recv().await, Some(WriterEvent::Stopped(_))));
        assert_eq!(
            lock_status(&status).snapshot.terminal_reason,
            Some(JournalBridgeTerminalReason::TlsAccessDenied)
        );
        task.await.unwrap();
    }

    // Falsified by removing the write-once latch assignment: an old carrier cleanup leaves the
    // successor live but the terminal reason absent, which this assertion rejects.
    #[test]
    fn terminal_reason_survives_old_carrier_cleanup() {
        let status = crate::journal_bridge::new_status();
        let old_identity = Arc::new(());
        let successor_identity = Arc::new(());
        publish_test_carrier(&status, &old_identity);
        latch_tls_access_denied(&status);
        publish_test_carrier(&status, &successor_identity);

        mark_carrier_dead(&status, &old_identity);

        let record = lock_status(&status);
        assert!(record.snapshot.carrier_live);
        assert_eq!(
            record.snapshot.terminal_reason,
            Some(JournalBridgeTerminalReason::TlsAccessDenied)
        );
    }

    // Falsified by bypassing relay termination precedence in the writer classifier: the scripted
    // error would set a terminal reason despite the recorded relay close taking priority.
    #[tokio::test]
    async fn writer_preserves_recorded_relay_termination_precedence() {
        let status = crate::journal_bridge::new_status();
        let status_identity = Arc::new(());
        publish_test_carrier(&status, &status_identity);
        let termination = crate::relay::RelayTerminationHandle::new();
        termination.record_close_for_test(4401);
        let (writer, mut events, task) = spawn_access_denied_writer(
            status.clone(),
            status_identity,
            CarrierKind::Relay { termination },
        );

        writer
            .send(WriterPacket {
                bytes: vec![1],
                body_leases: Vec::new(),
            })
            .await
            .unwrap();
        assert!(matches!(events.recv().await, Some(WriterEvent::Stopped(_))));
        assert_eq!(lock_status(&status).snapshot.terminal_reason, None);
        task.await.unwrap();
    }

    // Protocol: `.proto-ref/session.md`, lines 191-200. Falsified by restoring the
    // writer_error("carrier read failed") fallback in coordinator_task's read arm:
    // carrier_failure stays None and the named 46 never reaches the in-flight stream.
    #[tokio::test]
    async fn reader_certificate_unknown_reaches_inflight_stream_without_latch() {
        let status = crate::journal_bridge::new_status();
        let fired = Arc::new(AtomicBool::new(false));
        let waker = Arc::new(std::sync::Mutex::new(None));
        let dials = Arc::new(AtomicUsize::new(0));
        let hook_calls = Arc::new(AtomicUsize::new(0));
        let hook_calls_for_hook = hook_calls.clone();
        let carrier = test_mux_carrier_full(
            Arc::new(InjectedTlsErrorOpener {
                dials: dials.clone(),
                error: rustls::Error::AlertReceived(rustls::AlertDescription::CertificateUnknown),
                fired: fired.clone(),
                waker: waker.clone(),
                kind: CarrierKind::Lan,
            }),
            None,
            status.clone(),
            Some(Arc::new(move || {
                hook_calls_for_hook.fetch_add(1, Ordering::SeqCst);
            })),
        );

        let opened = carrier
            .open_stream("GET", "/healthz", &[], 0)
            .await
            .unwrap();
        let mut rx = opened.response;
        fire_injected_error(&fired, &waker);
        let _ = tokio::time::timeout(Duration::from_secs(1), rx.recv())
            .await
            .expect("in-flight stream should finish");
        assert!(matches!(
            rx.carrier_failure(),
            Some(TransportError::TlsCertificateUnknown)
        ));
        assert_eq!(lock_status(&status).snapshot.terminal_reason, None);

        let hook_before = hook_calls.load(Ordering::SeqCst);
        let dials_before = dials.load(Ordering::SeqCst);
        let _ = carrier.get_or_dial().await;
        assert!(hook_calls.load(Ordering::SeqCst) > hook_before);
        assert!(dials.load(Ordering::SeqCst) > dials_before);
    }

    // Protocol: `.proto-ref/session.md`, lines 195, 205. Falsified by broadening
    // classify_tls_refusal to every rustls::Error: DecryptError becomes named 46 or latches.
    #[tokio::test]
    async fn non_alert_rustls_error_is_not_certificate_unknown() {
        let status = crate::journal_bridge::new_status();
        let fired = Arc::new(AtomicBool::new(false));
        let waker = Arc::new(std::sync::Mutex::new(None));
        let dials = Arc::new(AtomicUsize::new(0));
        let carrier = test_mux_carrier_full(
            Arc::new(InjectedTlsErrorOpener {
                dials,
                error: rustls::Error::DecryptError,
                fired: fired.clone(),
                waker: waker.clone(),
                kind: CarrierKind::Lan,
            }),
            None,
            status.clone(),
            None,
        );

        let opened = carrier
            .open_stream("GET", "/healthz", &[], 0)
            .await
            .unwrap();
        let mut rx = opened.response;
        fire_injected_error(&fired, &waker);
        assert_stream_eof(&mut rx).await;
        assert!(rx.carrier_failure().is_none());
        assert_eq!(lock_status(&status).snapshot.terminal_reason, None);
    }

    // Protocol: `.proto-ref/session.md`, lines 191-195. Falsified by discarding the
    // classified writer error (always Stopped(None)): carrier_failure stays None.
    #[tokio::test]
    async fn writer_certificate_unknown_reaches_inflight_stream_without_latch() {
        let status = crate::journal_bridge::new_status();
        let dials = Arc::new(AtomicUsize::new(0));
        let carrier = test_mux_carrier_full(
            Arc::new(AlertWriteOpener {
                dials,
                description: rustls::AlertDescription::CertificateUnknown,
                kind: CarrierKind::Lan,
            }),
            None,
            status.clone(),
            None,
        );

        let opened = carrier
            .open_stream("GET", "/healthz", &[], 0)
            .await
            .unwrap();
        let mut rx = opened.response;
        let _ = tokio::time::timeout(Duration::from_secs(1), rx.recv())
            .await
            .expect("in-flight stream should finish");
        assert!(matches!(
            rx.carrier_failure(),
            Some(TransportError::TlsCertificateUnknown)
        ));
        assert_eq!(lock_status(&status).snapshot.terminal_reason, None);
    }

    // Falsified by checking the TLS error before the recorded relay close: the in-flight
    // stream would then surface TlsCertificateUnknown and a terminal reason would latch.
    #[tokio::test]
    async fn writer_certificate_unknown_yields_to_recorded_relay_termination() {
        let status = crate::journal_bridge::new_status();
        let termination = crate::relay::RelayTerminationHandle::new();
        termination.record_close_for_test(4401);
        let dials = Arc::new(AtomicUsize::new(0));
        let carrier = test_mux_carrier_full(
            Arc::new(AlertWriteOpener {
                dials,
                description: rustls::AlertDescription::CertificateUnknown,
                kind: CarrierKind::Relay { termination },
            }),
            None,
            status.clone(),
            None,
        );

        let opened = carrier
            .open_stream("GET", "/healthz", &[], 0)
            .await
            .unwrap();
        let mut rx = opened.response;
        assert_stream_eof(&mut rx).await;
        assert!(rx.carrier_failure().is_none());
        assert_eq!(lock_status(&status).snapshot.terminal_reason, None);
    }

    // Falsified by moving the terminal check below cached-handle reuse: this call returns the
    // cached handle path instead of the terminal error, even though no opener dial is needed.
    #[tokio::test]
    async fn terminal_latch_precedes_cached_carrier_reuse() {
        let status = crate::journal_bridge::new_status();
        let status_identity = Arc::new(());
        publish_test_carrier(&status, &status_identity);
        let (commands, _commands_rx) = mpsc::channel(COMMAND_QUEUE);
        let (body_ready, _body_ready_rx) = mpsc::unbounded_channel();
        let handle = Arc::new(CarrierHandle {
            commands,
            body_ready,
            alive: Arc::new(AtomicBool::new(true)),
            status_identity,
            route: SelectedPath::Direct,
            is_primary: Arc::new(AtomicBool::new(true)),
            termination: Arc::new(std::sync::Mutex::new(None)),
            tasks: Mutex::new(None),
        });
        let dials = Arc::new(AtomicUsize::new(0));
        let carrier = test_mux_carrier_full(
            Arc::new(CountingFailOpener {
                dials: dials.clone(),
            }),
            Some(handle),
            status.clone(),
            None,
        );
        latch_tls_access_denied(&status);

        assert!(matches!(
            carrier.get_or_dial().await,
            Err(TransportError::TlsAccessDenied)
        ));
        assert_eq!(dials.load(Ordering::SeqCst), 0);
    }

    // Falsified by removing the post-dead-carrier terminal check: the hook latches access denied
    // before dialing, so this call reaches the opener instead of returning the terminal error.
    #[tokio::test]
    async fn terminal_latch_after_dead_carrier_stops_redial() {
        let status = crate::journal_bridge::new_status();
        let status_identity = Arc::new(());
        publish_test_carrier(&status, &status_identity);
        let (commands, _commands_rx) = mpsc::channel(COMMAND_QUEUE);
        let (body_ready, _body_ready_rx) = mpsc::unbounded_channel();
        let handle = Arc::new(CarrierHandle {
            commands,
            body_ready,
            alive: Arc::new(AtomicBool::new(false)),
            status_identity,
            route: SelectedPath::Direct,
            is_primary: Arc::new(AtomicBool::new(true)),
            termination: Arc::new(std::sync::Mutex::new(None)),
            tasks: Mutex::new(None),
        });
        let dials = Arc::new(AtomicUsize::new(0));
        let hook_calls = Arc::new(AtomicUsize::new(0));
        let hook_status = status.clone();
        let hook_calls_for_hook = hook_calls.clone();
        let carrier = test_mux_carrier_full(
            Arc::new(CountingFailOpener {
                dials: dials.clone(),
            }),
            Some(handle),
            status.clone(),
            Some(Arc::new(move || {
                hook_calls_for_hook.fetch_add(1, Ordering::SeqCst);
                latch_tls_access_denied(&hook_status);
            })),
        );

        assert!(matches!(
            carrier.get_or_dial().await,
            Err(TransportError::TlsAccessDenied)
        ));
        assert_eq!(hook_calls.load(Ordering::SeqCst), 1);
        assert_eq!(dials.load(Ordering::SeqCst), 0);
        let record = lock_status(&status);
        assert_eq!(
            record.snapshot.terminal_reason,
            Some(JournalBridgeTerminalReason::TlsAccessDenied)
        );
        assert!(!record.snapshot.carrier_live);
    }

    // Falsified by omitting the terminal recheck under the publish guard: a dial that latches
    // access denied still publishes its successor instead of dropping it before this call returns.
    #[tokio::test]
    async fn terminal_latch_during_dial_drops_successor_before_publish() {
        let status = crate::journal_bridge::new_status();
        let dials = Arc::new(AtomicUsize::new(0));
        let dropped = Arc::new(AtomicBool::new(false));
        let peer = Arc::new(std::sync::Mutex::new(None));
        let carrier = test_mux_carrier_full(
            Arc::new(LatchingDuplexOpener {
                status: status.clone(),
                dials: dials.clone(),
                dropped: dropped.clone(),
                peer: peer.clone(),
            }),
            None,
            status.clone(),
            None,
        );

        assert!(matches!(
            carrier.get_or_dial().await,
            Err(TransportError::TlsAccessDenied)
        ));
        assert_eq!(dials.load(Ordering::SeqCst), 1);
        assert!(dropped.load(Ordering::SeqCst));
        assert!(peer.lock().unwrap().is_some());
        assert!(carrier.slot.lock().await.is_none());
        {
            let record = lock_status(&status);
            assert_eq!(
                record.snapshot.terminal_reason,
                Some(JournalBridgeTerminalReason::TlsAccessDenied)
            );
            assert!(record.current_carrier.is_none());
            assert!(!record.snapshot.carrier_live);
        }

        assert!(matches!(
            carrier.get_or_dial().await,
            Err(TransportError::TlsAccessDenied)
        ));
        assert_eq!(dials.load(Ordering::SeqCst), 1);
    }

    async fn open_test_stream(carrier: &TestCarrier, target: &str, body: Vec<u8>) -> StreamRx {
        let body_len = body.len();
        let (body_tx, response, _budget) = open_test_pipe(carrier, target, body_len).await;
        tokio::spawn(async move {
            for bytes in body.chunks(READ_BUF_BYTES) {
                let reservation = body_tx.reserve(bytes.len()).await.unwrap();
                body_tx
                    .send_reserved(reservation, bytes.to_vec())
                    .await
                    .unwrap();
            }
        });
        response
    }

    async fn open_test_pipe(
        carrier: &TestCarrier,
        target: &str,
        declared_body_len: usize,
    ) -> (BodyTx, StreamRx, Arc<BodyBudget>) {
        let (body_tx, body_rx) = mpsc::channel(BODY_QUEUE);
        let budget = BodyBudget::new();
        let (reply, rx) = oneshot::channel();
        let (return_input, _returned) = oneshot::channel();
        carrier
            .commands
            .send(CarrierCommand::OpenStream {
                pending: PendingOpen::new(
                    OpenStreamInput {
                        method: "POST".to_string(),
                        target: target.to_string(),
                        headers: Vec::new(),
                        declared_body_len: declared_body_len as u64,
                        omit_default_accept: false,
                        body: body_rx,
                        budget: budget.clone(),
                    },
                    return_input,
                ),
                reply,
            })
            .await
            .unwrap();
        let response = rx.await.unwrap().unwrap();
        let body = BodyTx::new(
            body_tx,
            budget.clone(),
            carrier.body_ready.clone(),
            response.stream_id,
        );
        (body, response, budget)
    }

    async fn feed_test_body(body: BodyTx, bytes: usize, value: u8) -> Result<(), TransportError> {
        let mut remaining = bytes;
        while remaining > 0 {
            let count = remaining.min(READ_BUF_BYTES);
            let reservation = body.reserve(count).await?;
            body.send_reserved(reservation, vec![value; count]).await?;
            remaining -= count;
        }
        Ok(())
    }

    async fn next_frame<S>(stream: &mut S, decoder: &mut FrameDecoder) -> Frame
    where
        S: AsyncRead + Unpin,
    {
        loop {
            if let Some(frame) = decoder.next_frame().unwrap() {
                return frame;
            }
            let mut buf = [0u8; 16 * 1024];
            let n = stream.read(&mut buf).await.unwrap();
            assert!(n > 0, "carrier closed before next frame");
            decoder.feed(&buf[..n]);
        }
    }

    async fn send_frame<S>(stream: &mut S, stream_id: u32, flags: u8, payload: &[u8])
    where
        S: AsyncWrite + Unpin,
    {
        let frame = Frame::new(stream_id, flags, payload.to_vec())
            .encode()
            .unwrap();
        stream.write_all(&frame).await.unwrap();
        stream.flush().await.unwrap();
    }

    async fn read_request_close<S>(
        stream: &mut S,
        decoder: &mut FrameDecoder,
        stream_id: u32,
    ) -> usize
    where
        S: AsyncRead + Unpin,
    {
        let mut data = 0usize;
        loop {
            let frame = next_frame(stream, decoder).await;
            if frame.stream_id != stream_id {
                continue;
            }
            if frame.flags & FLAG_DATA != 0 {
                data += frame.payload.len();
            }
            if frame.flags & FLAG_CLOSE != 0 {
                return data;
            }
        }
    }

    async fn read_until_reset<S>(stream: &mut S, decoder: &mut FrameDecoder, stream_id: u32)
    where
        S: AsyncRead + Unpin,
    {
        loop {
            let frame = next_frame(stream, decoder).await;
            if frame.stream_id == stream_id && frame.flags & FLAG_RESET != 0 {
                assert_eq!(frame.payload, vec![RESET_CANCEL]);
                return;
            }
        }
    }

    fn http_response(body: &[u8]) -> Vec<u8> {
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\r\n{}",
            body.len(),
            String::from_utf8_lossy(body)
        )
        .into_bytes()
    }

    fn http_head(content_length: usize) -> Vec<u8> {
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {content_length}\r\n\r\n"
        )
        .into_bytes()
    }

    async fn send_credit_respecting_response<S>(
        stream: &mut S,
        decoder: &mut FrameDecoder,
        stream_id: u32,
        response: &[u8],
    ) where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        assert!(response.len() > INITIAL_WINDOW);
        let mut offset = 0usize;
        let mut send_credit = INITIAL_WINDOW;
        while offset < response.len() {
            if send_credit == 0 {
                loop {
                    let frame = next_frame(stream, decoder).await;
                    if frame.stream_id == stream_id {
                        if let Some(grant) = frame.window_credit() {
                            send_credit += grant as usize;
                            break;
                        }
                    }
                }
            }
            let count = (response.len() - offset)
                .min(spl_core::frame::RECOMMENDED_CHUNK)
                .min(send_credit);
            send_frame(
                stream,
                stream_id,
                FLAG_DATA,
                &response[offset..offset + count],
            )
            .await;
            offset += count;
            send_credit -= count;
            tokio::task::yield_now().await;
        }
        send_frame(stream, stream_id, FLAG_CLOSE, &[]).await;
    }

    async fn assert_stream_completes(rx: &mut StreamRx, expected_body: &[u8]) {
        let mut saw_head = false;
        let mut body = Vec::new();
        loop {
            match rx.recv().await.expect("stream item") {
                StreamItem::Head(head) => {
                    saw_head = true;
                    assert_eq!(head.status, 200);
                }
                StreamItem::Body(bytes) => body.extend_from_slice(&bytes),
                StreamItem::End(StreamEnd::Close) => break,
                other => panic!("unexpected stream item {other:?}"),
            }
        }
        assert!(saw_head);
        assert_eq!(body, expected_body);
    }

    fn drain_writer_frames_with_flag(
        writer: &mut CoordinatorWriter,
        writer_rx: &mut mpsc::Receiver<WriterPacket>,
        flag: u8,
    ) -> usize {
        let mut decoder = FrameDecoder::new();
        let mut matches = 0usize;
        while let Ok(packet) = writer_rx.try_recv() {
            decoder.feed(&packet.bytes);
            let frame = decoder.next_frame().unwrap().unwrap();
            matches += usize::from(frame.flags == flag);
            writer.drained();
        }
        matches
    }

    async fn assert_stream_eof(rx: &mut StreamRx) {
        match tokio::time::timeout(Duration::from_secs(1), rx.recv())
            .await
            .expect("stream should finish")
        {
            Some(StreamItem::End(StreamEnd::Eof)) | None => {}
            other => panic!("expected eof/end channel close, got {other:?}"),
        }
    }

    // Protocol: `.proto-ref/session.md` § 7, "every other code". Falsified by leaving the
    // terminal check on access denied only: the exhausted bridge keeps dialing.
    #[tokio::test(start_paused = true)]
    async fn dial_refusals_stop_the_bridge_at_the_limit() {
        let status = crate::journal_bridge::new_status();
        let dials = Arc::new(AtomicUsize::new(0));
        let carrier = test_mux_carrier(
            Arc::new(FailingDialOpener {
                dials: dials.clone(),
                error: Arc::new(|| TransportError::TlsRefused),
            }),
            status.clone(),
        );

        for counted in 1..=REFUSAL_LIMIT {
            assert!(matches!(
                carrier.get_or_dial().await,
                Err(TransportError::TlsRefused)
            ));
            let snapshot = lock_status(&status).snapshot;
            assert_eq!(snapshot.refusals, counted);
            assert_eq!(
                snapshot.last_failure,
                Some(crate::handshake::HandshakeFailure::TlsRefused)
            );
            tokio::time::advance(REFUSAL_SPACING).await;
        }
        assert_eq!(
            lock_status(&status).snapshot.terminal_reason,
            Some(JournalBridgeTerminalReason::RefusalsExhausted)
        );

        let dials_at_limit = dials.load(Ordering::SeqCst);
        assert!(matches!(
            carrier.open_stream("GET", "/after", &[], 0).await,
            Err(TransportError::TlsRefused)
        ));
        assert_eq!(dials.load(Ordering::SeqCst), dials_at_limit);
    }

    // Protocol: `.proto-ref/session.md` § 7, "every other code". The journal's own refusal, read
    // after each dial, stops the bridge at the limit. Falsified by counting only dial errors: a
    // journal that keeps refusing never stops the bridge.
    #[tokio::test(start_paused = true)]
    async fn refusals_read_after_each_dial_stop_the_bridge_at_the_limit() {
        let status = crate::journal_bridge::new_status();
        let dials = Arc::new(AtomicUsize::new(0));
        let counted_dials = dials.clone();
        let carrier = test_mux_carrier(
            Arc::new(ScriptedReadOpener {
                script: Arc::new(move || {
                    counted_dials.fetch_add(1, Ordering::SeqCst);
                    VecDeque::from([Err(alert_error(rustls::AlertDescription::InternalError))])
                }),
            }),
            status.clone(),
        );

        for counted in 1..=REFUSAL_LIMIT {
            let _ = carrier.open_stream("GET", "/refused", &[], 0).await;
            let snapshot = wait_for_status(&status, |snapshot| snapshot.refusals == counted).await;
            assert_eq!(
                snapshot.last_failure,
                Some(crate::handshake::HandshakeFailure::TlsRefused)
            );
            tokio::time::advance(REFUSAL_SPACING).await;
        }
        let snapshot = wait_for_status(&status, |snapshot| !snapshot.carrier_live).await;
        assert_eq!(
            snapshot.terminal_reason,
            Some(JournalBridgeTerminalReason::RefusalsExhausted)
        );

        let dials_at_limit = dials.load(Ordering::SeqCst);
        assert!(matches!(
            carrier.open_stream("GET", "/after", &[], 0).await,
            Err(TransportError::TlsRefused)
        ));
        assert_eq!(dials.load(Ordering::SeqCst), dials_at_limit);
    }

    // Protocol: `.proto-ref/session.md` § 7. Falsified by folding any of these into the
    // refusal branch: an offline or briefly unreadable journal would unpair the device.
    #[tokio::test(start_paused = true)]
    async fn dial_failures_that_are_not_refusals_never_count() {
        use crate::handshake::HandshakeFailure;
        let cases: [(ErrorFactory, HandshakeFailure); 5] = [
            (
                Arc::new(|| TransportError::TlsCertificateUnknown),
                HandshakeFailure::TlsCertificateUnknown,
            ),
            (
                Arc::new(|| TransportError::NoEndpoint),
                HandshakeFailure::Unreachable,
            ),
            (
                Arc::new(|| TransportError::Io(io::Error::from(io::ErrorKind::TimedOut))),
                HandshakeFailure::Unreachable,
            ),
            (
                Arc::new(|| TransportError::Tls("inner relay handshake".into())),
                HandshakeFailure::Unreachable,
            ),
            (
                Arc::new(|| TransportError::Relay(crate::RelayError::HomeOffline)),
                HandshakeFailure::Unreachable,
            ),
        ];
        for (error, expected) in cases {
            let status = crate::journal_bridge::new_status();
            let dials = Arc::new(AtomicUsize::new(0));
            let carrier = test_mux_carrier(
                Arc::new(FailingDialOpener {
                    dials: dials.clone(),
                    error,
                }),
                status.clone(),
            );
            for _ in 0..(REFUSAL_LIMIT * 2) {
                assert!(carrier.get_or_dial().await.is_err());
                tokio::time::advance(REFUSAL_SPACING).await;
            }
            let snapshot = lock_status(&status).snapshot;
            assert_eq!(snapshot.last_failure, Some(expected));
            assert_eq!(snapshot.refusals, 0);
            assert_eq!(snapshot.terminal_reason, None);
            assert_eq!(dials.load(Ordering::SeqCst), (REFUSAL_LIMIT * 2) as usize);
        }
    }

    // Protocol: `.proto-ref/session.md` § 7. A TLS 1.3 refusal arrives after the dial returns.
    // Falsified by recording only dial errors: an 80 on the first read counts nothing.
    #[tokio::test]
    async fn refusal_after_the_dial_counts_before_acceptance() {
        use crate::handshake::HandshakeFailure;
        for (description, expected, refusals) in [
            (
                rustls::AlertDescription::InternalError,
                HandshakeFailure::TlsRefused,
                1,
            ),
            (
                rustls::AlertDescription::CertificateUnknown,
                HandshakeFailure::TlsCertificateUnknown,
                0,
            ),
        ] {
            let status = crate::journal_bridge::new_status();
            let fired = Arc::new(AtomicBool::new(false));
            let waker = Arc::new(std::sync::Mutex::new(None));
            let carrier = test_mux_carrier(
                Arc::new(InjectedTlsErrorOpener {
                    dials: Arc::new(AtomicUsize::new(0)),
                    error: rustls::Error::AlertReceived(description),
                    fired: fired.clone(),
                    waker: waker.clone(),
                    kind: CarrierKind::Lan,
                }),
                status.clone(),
            );

            let opened = carrier
                .open_stream("GET", "/refused", &[], 0)
                .await
                .unwrap();
            let mut rx = opened.response;
            assert_eq!(lock_status(&status).snapshot.last_failure, None);
            fire_injected_error(&fired, &waker);
            assert_stream_eof(&mut rx).await;
            let snapshot =
                wait_for_status(&status, |snapshot| snapshot.last_failure.is_some()).await;
            assert_eq!(snapshot.last_failure, Some(expected), "{description:?}");
            assert_eq!(snapshot.refusals, refusals, "{description:?}");
            assert_eq!(snapshot.terminal_reason, None, "{description:?}");
        }
    }

    // Protocol: `.proto-ref/session.md` § 7, "only a completed handshake clears the state".
    // Falsified by never recording acceptance: the earlier refusal survives the live carrier.
    #[tokio::test]
    async fn journal_bytes_accept_the_carrier_and_clear_refusals() {
        let status = crate::journal_bridge::new_status();
        crate::journal_bridge::record_carrier_failure(
            &status,
            0,
            crate::handshake::HandshakeFailure::TlsRefused,
        );
        assert_eq!(lock_status(&status).snapshot.refusals, 1);
        let carrier = test_mux_carrier(
            Arc::new(ScriptedReadOpener {
                script: Arc::new(|| VecDeque::from([Ok(ping_bytes())])),
            }),
            status.clone(),
        );

        let _opened = carrier
            .open_stream("GET", "/accepted", &[], 0)
            .await
            .unwrap();
        let snapshot = wait_for_status(&status, |snapshot| snapshot.refusals == 0).await;
        assert_eq!(snapshot.last_failure, None);
        assert!(snapshot.carrier_live);
    }

    // The journal's verdict comes before its first byte. Falsified by classifying alerts after
    // acceptance: 49 would latch the bridge as unpaired, and 46 would reach the open stream as
    // certificate unknown. Any other alert must not count either.
    #[tokio::test]
    async fn an_alert_after_acceptance_is_not_a_verdict() {
        for description in [
            rustls::AlertDescription::AccessDenied,
            rustls::AlertDescription::CertificateUnknown,
            rustls::AlertDescription::InternalError,
        ] {
            let status = crate::journal_bridge::new_status();
            let fired = Arc::new(AtomicBool::new(false));
            let waker = Arc::new(std::sync::Mutex::new(None::<Waker>));
            let carrier = test_mux_carrier(
                Arc::new(AcceptedThenAlertOpener {
                    error: rustls::Error::AlertReceived(description),
                    fired: fired.clone(),
                    waker: waker.clone(),
                }),
                status.clone(),
            );
            // A refusal counted earlier; the journal's acceptance clears it.
            crate::journal_bridge::record_carrier_failure(&status, 0, HandshakeFailure::TlsRefused);
            assert_eq!(lock_status(&status).snapshot.refusals, 1);

            let opened = carrier
                .open_stream("GET", "/after-accept", &[], 0)
                .await
                .expect("stream opens on a live carrier");
            let mut rx = opened.response;
            wait_for_status(&status, |snapshot| {
                snapshot.carrier_live && snapshot.refusals == 0 && snapshot.last_failure.is_none()
            })
            .await;

            fired.store(true, Ordering::SeqCst);
            if let Some(waker) = waker.lock().unwrap().take() {
                waker.wake();
            }
            let snapshot = wait_for_status(&status, |snapshot| !snapshot.carrier_live).await;
            let _ = tokio::time::timeout(Duration::from_secs(1), rx.recv()).await;
            assert_eq!(snapshot.last_failure, None, "{description:?}");
            assert_eq!(snapshot.refusals, 0, "{description:?}");
            assert_eq!(snapshot.terminal_reason, None, "{description:?}");
            assert!(rx.carrier_failure().is_none(), "{description:?}");
        }
    }

    // Falsified by letting the writer settle the attempt, or by tearing the carrier down without
    // reading once more: the journal's refusal waiting behind the failed write is never counted.
    #[tokio::test]
    async fn a_failed_write_does_not_hide_the_journals_refusal() {
        let status = crate::journal_bridge::new_status();
        let carrier = test_mux_carrier(Arc::new(LateVerdictOpener), status.clone());

        let _ = carrier.open_stream("GET", "/late-verdict", &[], 0).await;
        let snapshot = wait_for_status(&status, |snapshot| snapshot.last_failure.is_some()).await;
        assert_eq!(snapshot.last_failure, Some(HandshakeFailure::TlsRefused));
        assert_eq!(snapshot.refusals, 1);
    }

    // Falsified by treating a close before any journal byte as acceptance or as a refusal.
    #[tokio::test]
    async fn a_close_before_acceptance_is_unreachable() {
        let status = crate::journal_bridge::new_status();
        let carrier = test_mux_carrier(
            Arc::new(ScriptedReadOpener {
                script: Arc::new(|| VecDeque::from([Ok(Vec::new())])),
            }),
            status.clone(),
        );

        let _ = carrier.open_stream("GET", "/closed", &[], 0).await;
        let snapshot = wait_for_status(&status, |snapshot| snapshot.last_failure.is_some()).await;
        assert_eq!(
            snapshot.last_failure,
            Some(crate::handshake::HandshakeFailure::Unreachable)
        );
        assert_eq!(snapshot.refusals, 0);
    }

    #[tokio::test]
    async fn carrier_allocates_distinct_odd_stream_ids() {
        let (commands, _alive, mut server) = spawn_duplex_carrier(test_keepalive(3), 256 * 1024);
        let mut decoder = FrameDecoder::new();
        let _rx1 = open_test_stream(&commands, "/one", Vec::new()).await;
        let _rx2 = open_test_stream(&commands, "/two", Vec::new()).await;

        let mut opened = Vec::new();
        while opened.len() < 2 {
            let frame = next_frame(&mut server, &mut decoder).await;
            if frame.flags & FLAG_OPEN != 0 {
                opened.push(frame.stream_id);
            }
        }

        assert_eq!(opened, vec![1, 3]);
    }

    #[tokio::test]
    async fn unclaimed_open_returns_untouched_input_for_one_retry() {
        let (_body_tx, body_rx) = mpsc::channel(BODY_QUEUE);
        let budget = BodyBudget::new();
        let input = OpenStreamInput {
            method: "POST".to_string(),
            target: "/retry".to_string(),
            headers: Vec::new(),
            declared_body_len: 17,
            omit_default_accept: false,
            body: body_rx,
            budget,
        };
        let (return_input, returned) = oneshot::channel();
        drop(PendingOpen::new(input, return_input));

        let returned = returned.await.unwrap();
        assert_eq!(returned.target, "/retry");
        assert_eq!(returned.declared_body_len, 17);
    }

    #[tokio::test(start_paused = true)]
    async fn claimed_open_is_disarmed_before_first_frame_and_ack() {
        let (carrier, _alive, mut server) =
            spawn_duplex_carrier(KeepaliveConfig::default(), INITIAL_WINDOW);
        let (body_tx, body_rx) = mpsc::channel(BODY_QUEUE);
        let budget = BodyBudget::new();
        let (reply, response) = oneshot::channel();
        let (return_input, returned) = oneshot::channel();
        carrier
            .commands
            .send(CarrierCommand::OpenStream {
                pending: PendingOpen::new(
                    OpenStreamInput {
                        method: "POST".to_string(),
                        target: "/claimed".to_string(),
                        headers: Vec::new(),
                        declared_body_len: 0,
                        omit_default_accept: false,
                        body: body_rx,
                        budget,
                    },
                    return_input,
                ),
                reply,
            })
            .await
            .unwrap();
        let mut response = response.await.unwrap().unwrap();
        drop(body_tx);

        assert!(
            returned.await.is_err(),
            "claimed input must never return through the retry path"
        );
        let mut decoder = FrameDecoder::new();
        let first = next_frame(&mut server, &mut decoder).await;
        assert_eq!(first.stream_id, 1);
        assert_eq!(first.flags, FLAG_OPEN | FLAG_DATA);
        drop(server);
        assert_stream_eof(&mut response).await;
    }

    #[tokio::test(start_paused = true)]
    async fn carrier_bounds_body_read_ahead_when_credit_is_withheld() {
        for body_len in [
            UPLOAD_BODY_STAGE_CAPACITY / 2,
            INITIAL_WINDOW + UPLOAD_BODY_STAGE_CAPACITY + 17,
            INITIAL_WINDOW * 3 + 29,
        ] {
            let (carrier, _alive, mut server) =
                spawn_duplex_carrier(KeepaliveConfig::default(), INITIAL_WINDOW * 2);
            let mut decoder = FrameDecoder::new();
            let (body, mut response, budget) = open_test_pipe(&carrier, "/bounded", body_len).await;
            let producer = tokio::spawn(feed_test_body(body, body_len, b'x'));
            let request_head = http::build_request_head("POST", "/bounded", &[], body_len);
            let expected_before_grant = (request_head.len() + body_len).min(INITIAL_WINDOW);
            let mut data = 0usize;
            while data < expected_before_grant {
                let frame = next_frame(&mut server, &mut decoder).await;
                if frame.stream_id == 1 && frame.flags & FLAG_DATA != 0 {
                    data += frame.payload.len();
                }
            }
            for _ in 0..8 {
                tokio::task::yield_now().await;
            }

            let snapshot = budget.snapshot();
            assert!(
                snapshot.peak_reserved <= UPLOAD_BODY_STAGE_CAPACITY,
                "reserved body bytes exceeded the fixed budget for total {body_len}"
            );
            assert!(
                snapshot.peak_read_ahead <= UPLOAD_BODY_STAGE_CAPACITY,
                "source read-ahead exceeded the fixed budget for total {body_len}"
            );
            assert!(snapshot.body_read <= body_len);
            assert!(snapshot.writer_drained <= snapshot.body_read);
            assert_eq!(
                snapshot.read_ahead,
                snapshot.body_read - snapshot.writer_drained
            );

            response.cancel();
            drop(server);
            if !producer.is_finished() {
                producer.abort();
            }
            let _ = producer.await;
        }
    }

    #[tokio::test(start_paused = true)]
    async fn carrier_streams_body_with_wire_and_budget_bounds() {
        const BODY_BYTES: usize = INITIAL_WINDOW * 3 + 777;

        let (carrier, _alive, mut server) =
            spawn_duplex_carrier(KeepaliveConfig::default(), RECOMMENDED_CHUNK * 2);
        let mut decoder = FrameDecoder::new();
        let (body, _response, budget) = open_test_pipe(&carrier, "/continuous", BODY_BYTES).await;
        let producer = tokio::spawn(feed_test_body(body, BODY_BYTES, b'c'));
        let request_head = http::build_request_head("POST", "/continuous", &[], BODY_BYTES);
        let expected_data = request_head.len() + BODY_BYTES;
        let mut available_credit = INITIAL_WINDOW;
        let mut data = 0usize;
        let mut open_count = 0usize;
        let mut close_count = 0usize;

        while close_count == 0 {
            let frame = next_frame(&mut server, &mut decoder).await;
            if frame.stream_id != 1 {
                continue;
            }
            if frame.flags & FLAG_OPEN != 0 {
                open_count += 1;
            }
            if frame.flags & FLAG_DATA != 0 {
                assert!(frame.payload.len() <= RECOMMENDED_CHUNK);
                assert!(frame.payload.len() <= available_credit);
                available_credit -= frame.payload.len();
                data += frame.payload.len();
                send_frame(
                    &mut server,
                    1,
                    FLAG_WINDOW,
                    &(frame.payload.len() as u32).to_be_bytes(),
                )
                .await;
                available_credit += frame.payload.len();
            }
            if frame.flags & FLAG_CLOSE != 0 {
                close_count += 1;
            }

            let snapshot = budget.snapshot();
            assert!(snapshot.peak_reserved <= UPLOAD_BODY_STAGE_CAPACITY);
            assert!(snapshot.peak_read_ahead <= UPLOAD_BODY_STAGE_CAPACITY);
        }

        producer.await.unwrap().unwrap();
        for _ in 0..4 {
            tokio::task::yield_now().await;
        }
        let snapshot = budget.snapshot();
        assert_eq!(open_count, 1);
        assert_eq!(close_count, 1);
        assert_eq!(data, expected_data);
        assert_eq!(snapshot.body_read, BODY_BYTES);
        assert_eq!(snapshot.writer_drained, BODY_BYTES);
        assert_eq!(snapshot.reserved, 0);
        assert_eq!(snapshot.read_ahead, 0);
        assert!(
            tokio::time::timeout(
                Duration::from_millis(1),
                next_frame(&mut server, &mut decoder)
            )
            .await
            .is_err(),
            "CLOSE must be emitted exactly once"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn carrier_schedules_ready_uploads_round_robin() {
        // `.proto-ref/framing.md` "ordering guarantees": "emit at most one
        // frame per stream before scheduling another stream — round-robin, not
        // greedy."
        let (carrier, _alive, mut server) =
            spawn_duplex_carrier(KeepaliveConfig::default(), INITIAL_WINDOW);
        let mut decoder = FrameDecoder::new();
        let body_len = RECOMMENDED_CHUNK * 3;
        let (body_a, _rx_a, _budget_a) = open_test_pipe(&carrier, "/a", body_len).await;
        let (body_b, _rx_b, _budget_b) = open_test_pipe(&carrier, "/b", body_len).await;

        let mut opened = Vec::new();
        while opened.len() < 2 {
            let frame = next_frame(&mut server, &mut decoder).await;
            if frame.flags & FLAG_OPEN != 0 {
                opened.push(frame.stream_id);
            }
        }
        assert_eq!(opened, vec![1, 3]);

        let reservation_a = body_a.reserve(body_len).await.unwrap();
        body_a
            .send_without_wake(reservation_a, vec![b'a'; body_len])
            .await
            .unwrap();
        let reservation_b = body_b.reserve(body_len).await.unwrap();
        body_b
            .send_without_wake(reservation_b, vec![b'b'; body_len])
            .await
            .unwrap();
        body_a.notify().unwrap();
        body_b.notify().unwrap();

        let first = next_frame(&mut server, &mut decoder).await;
        let second = next_frame(&mut server, &mut decoder).await;
        assert_eq!(first.flags, FLAG_DATA);
        assert_eq!(second.flags, FLAG_DATA);
        assert_ne!(
            first.stream_id, second.stream_id,
            "one ready upload must not emit a second DATA frame before its sibling"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn carrier_short_body_resets_only_its_stream() {
        let (carrier, _alive, mut server) =
            spawn_duplex_carrier(KeepaliveConfig::default(), INITIAL_WINDOW);
        let mut decoder = FrameDecoder::new();
        let (body_a, mut rx_a, _budget_a) = open_test_pipe(&carrier, "/short", 100).await;
        let mut rx_b = open_test_stream(&carrier, "/sibling", Vec::new()).await;
        let reservation = body_a.reserve(50).await.unwrap();
        body_a
            .send_reserved(reservation, vec![b'a'; 50])
            .await
            .unwrap();
        drop(body_a);

        let mut reset_count = 0usize;
        let mut sibling_closed = false;
        while reset_count == 0 || !sibling_closed {
            let frame = next_frame(&mut server, &mut decoder).await;
            if frame.stream_id == 1 && frame.flags & FLAG_RESET != 0 {
                assert_eq!(frame.payload, vec![RESET_CANCEL]);
                reset_count += 1;
            }
            if frame.stream_id == 3 && frame.flags & FLAG_CLOSE != 0 {
                sibling_closed = true;
            }
        }
        assert_eq!(reset_count, 1);
        assert_eq!(rx_a.recv().await, None);

        let response = http_response(b"sibling-ok");
        send_frame(&mut server, 3, FLAG_DATA | FLAG_CLOSE, &response).await;
        assert_stream_completes(&mut rx_b, b"sibling-ok").await;
        assert!(
            tokio::time::timeout(
                Duration::from_millis(1),
                next_frame(&mut server, &mut decoder)
            )
            .await
            .is_err(),
            "short input must produce exactly one reset"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn carrier_dropped_blocked_source_resets_once_and_keeps_sibling_usable() {
        let body_len = INITIAL_WINDOW + UPLOAD_BODY_STAGE_CAPACITY * 2;
        let (carrier, _alive, mut server) =
            spawn_duplex_carrier(KeepaliveConfig::default(), INITIAL_WINDOW * 2);
        let mut decoder = FrameDecoder::new();
        let (body_a, mut rx_a, _budget_a) = open_test_pipe(&carrier, "/blocked", body_len).await;
        let mut rx_b = open_test_stream(&carrier, "/sibling", Vec::new()).await;
        let producer = tokio::spawn(feed_test_body(body_a, body_len, b'x'));

        let mut stream_a_data = 0usize;
        let mut sibling_closed = false;
        while stream_a_data < INITIAL_WINDOW || !sibling_closed {
            let frame = next_frame(&mut server, &mut decoder).await;
            if frame.stream_id == 1 && frame.flags & FLAG_DATA != 0 {
                stream_a_data += frame.payload.len();
            }
            if frame.stream_id == 3 && frame.flags & FLAG_CLOSE != 0 {
                sibling_closed = true;
            }
        }
        assert!(!producer.is_finished());
        producer.abort();
        let _ = producer.await;

        read_until_reset(&mut server, &mut decoder, 1).await;
        assert_eq!(rx_a.recv().await, None);
        let response = http_response(b"still-usable");
        send_frame(&mut server, 3, FLAG_DATA | FLAG_CLOSE, &response).await;
        assert_stream_completes(&mut rx_b, b"still-usable").await;
        assert!(
            tokio::time::timeout(
                Duration::from_millis(1),
                next_frame(&mut server, &mut decoder)
            )
            .await
            .is_err(),
            "a dropped blocked source must produce exactly one reset"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn carrier_cancel_bypasses_saturated_bounded_queues() {
        let (commands, mut command_rx) = mpsc::channel(1);
        commands.try_send(CarrierCommand::Shutdown).unwrap();
        let (cancel, mut cancels) = mpsc::unbounded_channel();
        let (delivery, delivery_rx) = mpsc::channel(1);
        let budget = BodyBudget::new();
        let (body_tx, body_rx) = mpsc::channel(1);
        let lease = budget.reserve(1).await.unwrap();
        body_tx
            .try_send(BodyChunk {
                bytes: vec![b'x'],
                lease,
            })
            .unwrap();
        let mut streams = HashMap::new();
        streams.insert(
            1,
            StreamState {
                upload: WindowedUpload::new(
                    1,
                    &http::build_request_head("POST", "/cancel", &[], 2),
                    2,
                ),
                declared_body_len: 2,
                received_body_len: 0,
                body: body_rx,
                budget,
                staged_leases: VecDeque::new(),
                delivery,
                pending_delivery: VecDeque::new(),
                ready_queued: false,
                wait: None,
                activity: ActivityTracker::new(),
            },
        );
        let mut demux = CarrierDemux::new();
        demux.open_stream(1);
        let (writer_tx, mut writer_rx) = mpsc::channel(WRITER_QUEUE);
        let mut writer = CoordinatorWriter {
            tx: writer_tx,
            inflight: WRITER_QUEUE - 1,
            last_ping: 0,
        };
        let mut response = StreamRx {
            stream_id: 1,
            rx: delivery_rx,
            commands,
            cancel,
            handle_termination: Arc::new(std::sync::Mutex::new(None)),
            terminal: false,
            early_final_status: None,
            certificate_unknown: false,
        };

        response.cancel();
        response.cancel();
        let stream_id = cancels.recv().await.unwrap();
        reset_active_stream(stream_id, &mut demux, &mut streams, &mut writer).unwrap();

        let packet = writer_rx.recv().await.unwrap();
        let mut decoder = FrameDecoder::new();
        decoder.feed(&packet.bytes);
        let reset = decoder.next_frame().unwrap().unwrap();
        assert_eq!(reset.stream_id, 1);
        assert_eq!(reset.flags, FLAG_RESET);
        assert_eq!(reset.payload, vec![RESET_CANCEL]);
        assert!(streams.is_empty());
        assert!(command_rx.try_recv().is_ok(), "command queue was saturated");
        assert!(
            tokio::time::timeout(Duration::from_millis(1), cancels.recv())
                .await
                .is_err(),
            "cancel must be delivered exactly once"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn carrier_upstream_reset_mid_upload_stops_only_that_source() {
        let body_len = INITIAL_WINDOW + UPLOAD_BODY_STAGE_CAPACITY * 4 + 91;
        let (carrier, _alive, mut server) =
            spawn_duplex_carrier(KeepaliveConfig::default(), INITIAL_WINDOW * 2);
        let mut decoder = FrameDecoder::new();
        let (body_a, mut rx_a, _budget_a) = open_test_pipe(&carrier, "/reset", body_len).await;
        let mut rx_b = open_test_stream(&carrier, "/sibling", Vec::new()).await;
        let producer = tokio::spawn(feed_test_body(body_a, body_len, b'r'));

        let first = next_frame(&mut server, &mut decoder).await;
        assert_eq!(first.stream_id, 1);
        assert_eq!(first.flags, FLAG_OPEN | FLAG_DATA);
        send_frame(&mut server, 1, FLAG_RESET, &[RESET_CANCEL]).await;
        assert_eq!(
            rx_a.recv().await,
            Some(StreamItem::End(StreamEnd::Reset(ResetReason::Unspecified)))
        );
        for _ in 0..4 {
            tokio::task::yield_now().await;
        }
        assert!(producer.is_finished());
        assert!(producer.await.unwrap().is_err());

        read_request_close(&mut server, &mut decoder, 3).await;
        let response = http_response(b"sibling-ok");
        send_frame(&mut server, 3, FLAG_DATA | FLAG_CLOSE, &response).await;
        assert_stream_completes(&mut rx_b, b"sibling-ok").await;
        assert!(
            tokio::time::timeout(Duration::from_millis(1), async {
                loop {
                    let frame = next_frame(&mut server, &mut decoder).await;
                    if frame.stream_id == 1 && frame.flags & FLAG_RESET != 0 {
                        break;
                    }
                }
            })
            .await
            .is_err(),
            "peer reset must not trigger a local duplicate reset"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn carrier_early_final_stops_source_and_resets_once() {
        let (carrier, _alive, mut server) =
            spawn_duplex_carrier(KeepaliveConfig::default(), INITIAL_WINDOW);
        let mut decoder = FrameDecoder::new();
        let (body, mut response, budget) = open_test_pipe(&carrier, "/early", 100).await;
        let open = next_frame(&mut server, &mut decoder).await;
        assert_eq!(open.stream_id, 1);
        assert_eq!(open.flags, FLAG_OPEN | FLAG_DATA);

        let early = http_response(b"accepted");
        send_frame(&mut server, 1, FLAG_DATA | FLAG_CLOSE, &early).await;
        assert!(matches!(
            response.recv().await,
            Some(StreamItem::Head(HttpHead { status: 200, .. }))
        ));
        assert_eq!(response.early_final_status(), Some(200));
        read_until_reset(&mut server, &mut decoder, 1).await;
        assert!(body.reserve(1).await.is_err());
        drop(body);
        assert_eq!(budget.snapshot().reserved, 0);
        assert!(
            tokio::time::timeout(
                Duration::from_millis(1),
                next_frame(&mut server, &mut decoder)
            )
            .await
            .is_err(),
            "early final response must produce exactly one reset"
        );
    }

    #[tokio::test]
    async fn carrier_routes_window_grants_to_the_owning_upload() {
        let (commands, _alive, mut server) =
            spawn_duplex_carrier(test_keepalive(3), INITIAL_WINDOW * 4);
        let mut decoder = FrameDecoder::new();
        let body_a = vec![b'a'; INITIAL_WINDOW + 257];
        let body_b = vec![b'b'; INITIAL_WINDOW + 257];
        let request_a_len = http::build_request("POST", "/a", &[], &body_a).len();
        let request_b_len = http::build_request("POST", "/b", &[], &body_b).len();
        let _rx_a = open_test_stream(&commands, "/a", body_a).await;
        let _rx_b = open_test_stream(&commands, "/b", body_b).await;

        let mut data_a = 0usize;
        let mut data_b = 0usize;
        tokio::time::timeout(Duration::from_secs(1), async {
            while data_a < INITIAL_WINDOW || data_b < INITIAL_WINDOW {
                let frame = next_frame(&mut server, &mut decoder).await;
                if frame.flags & FLAG_DATA == 0 {
                    continue;
                }
                match frame.stream_id {
                    1 => data_a += frame.payload.len(),
                    3 => data_b += frame.payload.len(),
                    other => panic!("unexpected stream {other}"),
                }
            }
        })
        .await
        .expect("both uploads should emit their initial-window bytes");
        assert_eq!(data_a, INITIAL_WINDOW);
        assert_eq!(data_b, INITIAL_WINDOW);

        send_frame(
            &mut server,
            1,
            FLAG_WINDOW,
            &(request_a_len as u32).to_be_bytes(),
        )
        .await;
        let mut a_closed = false;
        while !a_closed {
            let frame = next_frame(&mut server, &mut decoder).await;
            match frame.stream_id {
                0 => {
                    assert_eq!(frame.flags, FLAG_PING);
                    assert_eq!(frame.payload.len(), spl_core::frame::CONTROL_NONCE_LEN);
                }
                1 => {
                    if frame.flags & FLAG_DATA != 0 {
                        data_a += frame.payload.len();
                    }
                    if frame.flags & FLAG_CLOSE != 0 {
                        a_closed = true;
                    }
                }
                3 => {
                    if frame.flags & FLAG_DATA != 0 {
                        data_b += frame.payload.len();
                    }
                }
                other => panic!("unexpected stream {other}"),
            }
        }
        assert_eq!(data_a, request_a_len);
        assert_eq!(data_b, INITIAL_WINDOW, "stream B must stay blocked");

        send_frame(
            &mut server,
            3,
            FLAG_WINDOW,
            &(request_b_len as u32).to_be_bytes(),
        )
        .await;
        let mut b_closed = false;
        while !b_closed {
            let frame = next_frame(&mut server, &mut decoder).await;
            if frame.stream_id != 3 {
                continue;
            }
            if frame.flags & FLAG_DATA != 0 {
                data_b += frame.payload.len();
            }
            if frame.flags & FLAG_CLOSE != 0 {
                b_closed = true;
            }
        }
        assert_eq!(data_b, request_b_len);
    }

    #[tokio::test]
    async fn carrier_excess_send_credit_resets_only_owning_upload() {
        let (commands, _alive, mut server) =
            spawn_duplex_carrier(test_keepalive(3), INITIAL_WINDOW * 4);
        let mut decoder = FrameDecoder::new();
        let body_a = vec![b'a'; INITIAL_WINDOW + 257];
        let body_b = vec![b'b'; INITIAL_WINDOW + 257];
        let request_b_len = http::build_request("POST", "/b", &[], &body_b).len();
        let mut rx_a = open_test_stream(&commands, "/a", body_a).await;
        let mut rx_b = open_test_stream(&commands, "/b", body_b).await;

        let mut data_a = 0usize;
        let mut data_b = 0usize;
        while data_a < INITIAL_WINDOW || data_b < INITIAL_WINDOW {
            let frame = next_frame(&mut server, &mut decoder).await;
            if frame.flags & FLAG_DATA == 0 {
                continue;
            }
            match frame.stream_id {
                1 => data_a += frame.payload.len(),
                3 => data_b += frame.payload.len(),
                other => panic!("unexpected stream {other}"),
            }
        }

        send_frame(&mut server, 1, FLAG_WINDOW, &u32::MAX.to_be_bytes()).await;
        let reset = tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                let frame = next_frame(&mut server, &mut decoder).await;
                if frame.stream_id == 0 {
                    assert_eq!(frame.flags, FLAG_PING);
                    assert_eq!(frame.payload.len(), spl_core::frame::CONTROL_NONCE_LEN);
                    continue;
                }
                break frame;
            }
        })
        .await
        .expect("excess send credit should reset the owning stream");
        assert_eq!(reset.stream_id, 1);
        assert_eq!(reset.flags, FLAG_RESET);
        assert_eq!(reset.payload, vec![RESET_FLOW_CONTROL_ERROR]);
        assert_eq!(
            rx_a.recv().await,
            Some(StreamItem::End(StreamEnd::Reset(
                ResetReason::FlowControlError
            )))
        );

        send_frame(
            &mut server,
            3,
            FLAG_WINDOW,
            &(request_b_len as u32).to_be_bytes(),
        )
        .await;
        read_request_close(&mut server, &mut decoder, 3).await;
        let response = http_response(b"b-ok");
        send_frame(&mut server, 3, FLAG_DATA | FLAG_CLOSE, &response).await;
        assert_stream_completes(&mut rx_b, b"b-ok").await;
    }

    #[tokio::test]
    async fn carrier_response_over_initial_window_replenishes_credit_on_consumer_drain() {
        const BODY_BYTES: usize = 1_600_000;

        let (commands, _alive, mut server) =
            spawn_duplex_carrier(KeepaliveConfig::default(), INITIAL_WINDOW * 2);
        let mut decoder = FrameDecoder::new();
        let mut rx = open_test_stream(&commands, "/large", Vec::new()).await;
        read_request_close(&mut server, &mut decoder, 1).await;

        let expected_body = vec![b'x'; BODY_BYTES];
        let response = http_response(&expected_body);
        let fake_peer = tokio::spawn(async move {
            send_credit_respecting_response(&mut server, &mut decoder, 1, &response).await;
        });

        tokio::time::timeout(
            Duration::from_secs(1),
            assert_stream_completes(&mut rx, &expected_body),
        )
        .await
        .expect("carrier response should complete after consumer drain grants receive credit");
        fake_peer.await.unwrap();
    }

    #[tokio::test]
    async fn carrier_without_body_drain_depletes_window_then_flow_control_resets() {
        let (commands, _alive, mut server) =
            spawn_duplex_carrier(KeepaliveConfig::default(), INITIAL_WINDOW * 2);
        let mut decoder = FrameDecoder::new();
        let mut rx = open_test_stream(&commands, "/no-drain", Vec::new()).await;
        read_request_close(&mut server, &mut decoder, 1).await;

        let head = http_head(1_700_321);
        send_frame(&mut server, 1, FLAG_DATA, &head).await;
        assert!(matches!(rx.recv().await, Some(StreamItem::Head(_))));

        let mut remaining = INITIAL_WINDOW - head.len();
        for _ in 0..STREAM_QUEUE {
            let count = remaining.min(RECOMMENDED_CHUNK);
            let payload = vec![b'x'; count];
            send_frame(&mut server, 1, FLAG_DATA, &payload).await;
            remaining -= count;
        }
        assert_eq!(remaining, 0);
        assert!(
            tokio::time::timeout(
                Duration::from_millis(100),
                next_frame(&mut server, &mut decoder)
            )
            .await
            .is_err(),
            "a non-draining consumer must receive neither WINDOW nor RESET(CANCEL)"
        );

        send_frame(&mut server, 1, FLAG_DATA, b"x").await;
        let reset = tokio::time::timeout(
            Duration::from_secs(1),
            next_frame(&mut server, &mut decoder),
        )
        .await
        .expect("over-window DATA should be reset promptly");
        assert_eq!(reset.stream_id, 1);
        assert_eq!(reset.flags, FLAG_RESET);
        assert_eq!(reset.payload, vec![RESET_FLOW_CONTROL_ERROR]);
    }

    #[tokio::test]
    async fn carrier_grants_exact_wire_bytes_after_body_drain() {
        const BODY_BYTES: usize = 524_803;

        let (commands, _alive, mut server) =
            spawn_duplex_carrier(KeepaliveConfig::default(), INITIAL_WINDOW * 2);
        let mut decoder = FrameDecoder::new();
        let mut rx = open_test_stream(&commands, "/exact-window", Vec::new()).await;
        read_request_close(&mut server, &mut decoder, 1).await;

        let head = http_head(BODY_BYTES);
        send_frame(&mut server, 1, FLAG_DATA, &head).await;
        assert!(matches!(rx.recv().await, Some(StreamItem::Head(_))));

        let body = vec![b'x'; BODY_BYTES];
        let mut offset = 0usize;
        for _ in 0..7 {
            send_frame(
                &mut server,
                1,
                FLAG_DATA,
                &body[offset..offset + RECOMMENDED_CHUNK],
            )
            .await;
            assert!(matches!(rx.recv().await, Some(StreamItem::Body(_))));
            offset += RECOMMENDED_CHUNK;
        }
        assert!(
            tokio::time::timeout(
                Duration::from_millis(100),
                next_frame(&mut server, &mut decoder)
            )
            .await
            .is_err(),
            "consumption below the half-window threshold must not grant"
        );

        send_frame(&mut server, 1, FLAG_DATA, &body[offset..]).await;
        assert!(matches!(rx.recv().await, Some(StreamItem::Body(_))));
        let window = tokio::time::timeout(
            Duration::from_secs(1),
            next_frame(&mut server, &mut decoder),
        )
        .await
        .expect("body drain should return receive credit");
        assert_eq!(window.stream_id, 1);
        assert_eq!(window.flags, FLAG_WINDOW);
        assert_eq!(
            window.window_credit(),
            Some((head.len() + BODY_BYTES) as u32)
        );

        send_frame(&mut server, 1, FLAG_CLOSE, &[]).await;
        assert_eq!(rx.recv().await, Some(StreamItem::End(StreamEnd::Close)));
    }

    #[tokio::test]
    async fn carrier_subthreshold_response_emits_no_window() {
        const BODY_BYTES: usize = 271_337;

        let (commands, _alive, mut server) =
            spawn_duplex_carrier(KeepaliveConfig::default(), INITIAL_WINDOW);
        let mut decoder = FrameDecoder::new();
        let mut rx = open_test_stream(&commands, "/small", Vec::new()).await;
        read_request_close(&mut server, &mut decoder, 1).await;

        let body = vec![b's'; BODY_BYTES];
        let response = http_response(&body);
        send_frame(&mut server, 1, FLAG_DATA | FLAG_CLOSE, &response).await;
        assert_stream_completes(&mut rx, &body).await;
        assert!(
            tokio::time::timeout(
                Duration::from_millis(100),
                next_frame(&mut server, &mut decoder)
            )
            .await
            .is_err(),
            "a completed subthreshold response must not emit WINDOW"
        );
    }

    #[tokio::test]
    async fn carrier_chunked_window_counts_framing_wire_bytes_on_drain() {
        const BODY_BYTES: usize = 524_777;

        let (commands, _alive, mut server) =
            spawn_duplex_carrier(KeepaliveConfig::default(), INITIAL_WINDOW * 2);
        let mut decoder = FrameDecoder::new();
        let mut rx = open_test_stream(&commands, "/chunked", Vec::new()).await;
        read_request_close(&mut server, &mut decoder, 1).await;

        let head = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
        send_frame(&mut server, 1, FLAG_DATA, head).await;
        assert!(matches!(rx.recv().await, Some(StreamItem::Head(_))));

        let body = vec![b'c'; BODY_BYTES];
        let mut chunk_wire = format!("{BODY_BYTES:x}\r\n").into_bytes();
        chunk_wire.extend_from_slice(&body);
        chunk_wire.extend_from_slice(b"\r\n0\r\n\r\n");
        for part in chunk_wire.chunks(RECOMMENDED_CHUNK) {
            send_frame(&mut server, 1, FLAG_DATA, part).await;
        }
        assert!(
            tokio::time::timeout(
                Duration::from_millis(100),
                next_frame(&mut server, &mut decoder)
            )
            .await
            .is_err(),
            "buffered chunk bytes must wait for Body drain"
        );

        assert_eq!(rx.recv().await, Some(StreamItem::Body(body)));
        let window = tokio::time::timeout(
            Duration::from_secs(1),
            next_frame(&mut server, &mut decoder),
        )
        .await
        .expect("draining the decoded chunk should grant its wire cost");
        assert_eq!(window.stream_id, 1);
        assert_eq!(window.flags, FLAG_WINDOW);
        assert_eq!(
            window.window_credit(),
            Some((head.len() + chunk_wire.len()) as u32)
        );

        send_frame(&mut server, 1, FLAG_CLOSE, &[]).await;
        assert_eq!(rx.recv().await, Some(StreamItem::End(StreamEnd::Close)));
    }

    #[tokio::test]
    async fn carrier_over_window_resets_one_stream_and_keeps_sibling_alive() {
        let (commands, _alive, mut server) =
            spawn_duplex_carrier(KeepaliveConfig::default(), INITIAL_WINDOW * 2);
        let mut decoder = FrameDecoder::new();
        let mut rx_a = open_test_stream(&commands, "/over-window", Vec::new()).await;
        let mut rx_b = open_test_stream(&commands, "/sibling", Vec::new()).await;
        read_request_close(&mut server, &mut decoder, 1).await;
        read_request_close(&mut server, &mut decoder, 3).await;

        let overrun = vec![b'x'; INITIAL_WINDOW + 37];
        send_frame(&mut server, 1, FLAG_DATA, &overrun).await;
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), rx_a.recv())
                .await
                .expect("offending stream should end promptly"),
            Some(StreamItem::End(StreamEnd::Reset(
                ResetReason::FlowControlError
            )))
        );
        let reset = tokio::time::timeout(
            Duration::from_secs(1),
            next_frame(&mut server, &mut decoder),
        )
        .await
        .expect("peer should receive flow-control reset");
        assert_eq!(reset.stream_id, 1);
        assert_eq!(reset.flags, FLAG_RESET);
        assert_eq!(reset.payload, vec![RESET_FLOW_CONTROL_ERROR]);

        send_frame(&mut server, 1, FLAG_DATA, b"late").await;
        let late_reset = tokio::time::timeout(
            Duration::from_secs(1),
            next_frame(&mut server, &mut decoder),
        )
        .await
        .expect("late DATA should receive a protocol reset");
        assert_eq!(late_reset.stream_id, 1);
        assert_eq!(late_reset.flags, FLAG_RESET);
        assert_eq!(
            late_reset.payload,
            vec![spl_core::frame::RESET_PROTOCOL_ERROR]
        );
        assert_eq!(
            rx_a.recv().await,
            None,
            "late DATA must not deliver a second End"
        );

        let sibling_body = vec![b'b'; 19_731];
        let sibling_response = http_response(&sibling_body);
        send_frame(&mut server, 3, FLAG_DATA | FLAG_CLOSE, &sibling_response).await;
        assert_stream_completes(&mut rx_b, &sibling_body).await;
        assert!(
            tokio::time::timeout(
                Duration::from_millis(100),
                next_frame(&mut server, &mut decoder)
            )
            .await
            .is_err(),
            "late offending-stream DATA must trigger exactly one protocol reset"
        );
    }

    #[tokio::test]
    async fn carrier_answers_stream_zero_ping_while_stream_is_active() {
        let (commands, _alive, mut server) = spawn_duplex_carrier(test_keepalive(3), 256 * 1024);
        let mut decoder = FrameDecoder::new();
        let mut rx = open_test_stream(&commands, "/ping", Vec::new()).await;
        read_request_close(&mut server, &mut decoder, 1).await;

        let nonce = [9, 8, 7, 6, 5, 4, 3, 2];
        send_frame(&mut server, 0, FLAG_PING, &nonce).await;
        let pong = next_frame(&mut server, &mut decoder).await;
        assert_eq!(pong.stream_id, 0);
        assert_eq!(pong.flags, FLAG_PONG);
        assert_eq!(pong.payload, nonce);

        let response = http_response(b"ok");
        send_frame(&mut server, 1, FLAG_DATA | FLAG_CLOSE, &response).await;
        assert_stream_completes(&mut rx, b"ok").await;
    }

    #[tokio::test]
    async fn carrier_reserves_writer_headroom_for_ping_burst() {
        // `.proto-ref/framing.md` "initiator behavior": receivers MUST tolerate
        // PING at any cadence, including bursts, without rate-limiting.
        const PING_COUNT: usize = 8;

        let (writer_tx, mut writer_rx) = mpsc::channel(WRITER_QUEUE);
        let mut writer = CoordinatorWriter::new(writer_tx);
        let mut demux = CarrierDemux::new();
        let mut dialer = FrameDialer::default();
        let mut streams = HashMap::new();
        let mut ready = VecDeque::new();
        let (commands, _command_rx) = mpsc::channel(COMMAND_QUEUE);
        let (cancel, _cancels) = mpsc::unbounded_channel();
        let (_body_a, body_rx_a) = mpsc::channel(BODY_QUEUE);
        let (_body_b, body_rx_b) = mpsc::channel(BODY_QUEUE);
        let hooks = test_hooks();
        let mut rx_a = open_stream_on_carrier(
            OpenStreamInput {
                method: "GET".to_string(),
                target: "/a".to_string(),
                headers: Vec::new(),
                declared_body_len: 0,
                omit_default_accept: false,
                body: body_rx_a,
                budget: BodyBudget::new(),
            },
            &mut dialer,
            &mut demux,
            &mut streams,
            &mut ready,
            commands.clone(),
            cancel.clone(),
            hooks.activity.clone(),
            hooks.handle_termination.clone(),
        );
        let mut rx_b = open_stream_on_carrier(
            OpenStreamInput {
                method: "GET".to_string(),
                target: "/b".to_string(),
                headers: Vec::new(),
                declared_body_len: 0,
                omit_default_accept: false,
                body: body_rx_b,
                budget: BodyBudget::new(),
            },
            &mut dialer,
            &mut demux,
            &mut streams,
            &mut ready,
            commands,
            cancel,
            hooks.activity.clone(),
            hooks.handle_termination.clone(),
        );
        pump_ready(&mut writer, &mut streams, &mut ready).unwrap();
        while writer_rx.try_recv().is_ok() {
            writer.drained();
        }

        let upload_frame = Frame::new(1, FLAG_DATA, vec![b'x']).encode().unwrap();
        while writer.has_upload_room() {
            send_writer(&mut writer, upload_frame.clone(), Vec::new()).unwrap();
        }
        assert_eq!(writer.inflight, WRITER_QUEUE - CONTROL_RESERVE);

        let mut burst = Vec::new();
        for nonce in 0..PING_COUNT {
            burst.extend_from_slice(&Frame::control_ping([nonce as u8; 8]).encode().unwrap());
        }
        let mut probes = Keepalive::new();
        handle_read(
            &mut demux,
            &mut streams,
            &mut ready,
            &mut writer,
            &burst,
            &mut probes,
            &hooks,
        )
        .unwrap();

        assert_eq!(
            drain_writer_frames_with_flag(&mut writer, &mut writer_rx, FLAG_PONG),
            PING_COUNT
        );

        let response = Frame::new(3, FLAG_DATA | FLAG_CLOSE, http_response(b"ok"))
            .encode()
            .unwrap();
        handle_read(
            &mut demux,
            &mut streams,
            &mut ready,
            &mut writer,
            &response,
            &mut probes,
            &hooks,
        )
        .unwrap();
        assert_stream_completes(&mut rx_b, b"ok").await;
        assert!(streams.contains_key(&rx_a.stream_id));
        rx_a.cancel();
    }

    #[tokio::test(start_paused = true)]
    async fn carrier_keepalive_slow_tail_after_partial_credit() {
        check_slow_tail(true).await;
        check_slow_tail(false).await;
    }

    async fn check_slow_tail(reply: bool) {
        let (commands, alive, mut server) = spawn_duplex_carrier(
            KeepaliveConfig {
                interval: Duration::from_millis(500),
                deadline: Duration::from_millis(500),
                max_missed: 3,
            },
            INITIAL_WINDOW,
        );
        let mut decoder = FrameDecoder::new();
        let earlier = next_frame(&mut server, &mut decoder).await;
        assert_eq!(earlier.flags, FLAG_PING);
        let (tx, mut rx, budget) = open_test_pipe(&commands, "/tail", 896 * 1024).await;
        feed_test_body(tx, 896 * 1024, 7).await.unwrap();
        tokio::time::timeout(TEST_INTERVAL, async {
            while budget.snapshot().reserved > 0 {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("upload buffered before the next ping");
        // Drain 8 KiB per 100 ms. The peer grants half a window before it
        // sees the next PING, with the remaining DATA still ahead of it.
        let mut window = spl_core::mux::RecvWindow::new();
        let mut grants = 0;
        let mut data = Vec::new();
        let mut closed = false;
        loop {
            let frame = next_frame(&mut server, &mut decoder).await;
            if frame.flags == FLAG_PING {
                assert!(closed);
                assert_eq!(
                    data,
                    http::build_request("POST", "/tail", &[], &vec![7; 896 * 1024])
                );
                send_frame(&mut server, 0, FLAG_PONG, &frame.payload).await;
                break;
            }
            closed |= frame.flags & FLAG_CLOSE != 0;
            if frame.flags & FLAG_DATA != 0 {
                data.extend_from_slice(&frame.payload);
                let bytes = frame.payload.len();
                tick_probes(bytes / 8192).await;
                window.debit(bytes).unwrap();
                if let Some(n) = window.consume(bytes as u64) {
                    grants += 1;
                    send_frame(&mut server, 0, FLAG_PONG, &earlier.payload).await;
                    server
                        .write_all(&Frame::window(1, n).encode().unwrap())
                        .await
                        .unwrap();
                }
                assert!(
                    alive.load(Ordering::SeqCst),
                    "dropped after {grants} grants"
                );
            }
        }
        assert_eq!(grants, 1);
        if !reply {
            tick_probes(22).await;
            assert!(!alive.load(Ordering::SeqCst), "tail already drained");
            return;
        }
        send_frame(
            &mut server,
            1,
            FLAG_DATA | FLAG_CLOSE,
            &http_response(b"ok"),
        )
        .await;
        assert_stream_completes(&mut rx, b"ok").await;
    }

    #[tokio::test(start_paused = true)]
    async fn carrier_keepalive_late_pong_retires_only_older_probes() {
        let mut probes = Keepalive::new();
        let (tx, mut packets) = mpsc::channel(4);
        let mut writer = CoordinatorWriter::new(tx);
        let streams = HashMap::new();
        let mut pings = Vec::new();
        for _ in 0..3 {
            probes
                .tick(&mut writer, &streams, KeepalivePolicy::default())
                .unwrap();
            let mut decoder = FrameDecoder::new();
            decoder.feed(&packets.recv().await.unwrap().bytes);
            pings.push(
                decoder
                    .next_frame()
                    .unwrap()
                    .unwrap()
                    .payload
                    .try_into()
                    .unwrap(),
            );
            tokio::time::advance(Duration::from_secs(10)).await;
        }
        let deadline = probes.deadline;
        probes.acknowledge(pings[1]);
        assert_eq!(probes.deadline, deadline);
        let matched = probes.pong_origin;
        tokio::time::advance(TEST_INTERVAL).await;
        for stray in [pings[0], pings[1], [0; 8], [255; 8]] {
            probes.acknowledge(stray);
        }
        assert_eq!(probes.pong_origin, matched);
        probes.acknowledge(pings[2]);
        assert!(probes.pong_origin > matched);
        assert!(probes.deadline.is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn carrier_keepalive_new_data_does_not_renew_unanswered_wait() {
        let (commands, alive, mut server) = spawn_duplex_carrier(test_keepalive(2), 4096);
        let mut decoder = FrameDecoder::new();
        let (tx, _rx, _) = open_test_pipe(&commands, "/wait", 1).await;
        assert_eq!(next_frame(&mut server, &mut decoder).await.stream_id, 1);
        let ping = next_frame(&mut server, &mut decoder).await;
        assert_eq!(ping.flags, FLAG_PING);
        tokio::time::advance(Duration::from_secs(20)).await;
        send_frame(&mut server, 0, FLAG_PONG, &ping.payload).await;
        feed_test_body(tx, 1, 7).await.unwrap();
        read_request_close(&mut server, &mut decoder, 1).await;
        tick_probes(5).await;
        assert!(alive.load(Ordering::SeqCst));
        tokio::time::advance(Duration::from_secs(10)).await;
        tick_probes(1).await;
        assert!(!alive.load(Ordering::SeqCst));
    }

    #[tokio::test(start_paused = true)]
    async fn carrier_keepalive_fresh_stream_cannot_extend_pong_limit() {
        let (commands, alive, mut server) = spawn_duplex_carrier(test_keepalive(2), 4096);
        let mut decoder = FrameDecoder::new();
        let _first = open_test_stream(&commands, "/first", Vec::new()).await;
        read_request_close(&mut server, &mut decoder, 1).await;
        tick_probes(4).await;
        tokio::time::advance(Duration::from_secs(29)).await;
        let _second = open_test_stream(&commands, "/second", Vec::new()).await;
        read_request_close(&mut server, &mut decoder, 3).await;
        send_frame(&mut server, 1, FLAG_DATA, b"H").await;
        tokio::task::yield_now().await;
        assert!(alive.load(Ordering::SeqCst));
        tick_probes(8).await;
        assert!(!alive.load(Ordering::SeqCst));
    }

    async fn tick_probes(count: usize) {
        for _ in 0..count {
            tokio::time::advance(TEST_INTERVAL).await;
            tokio::task::yield_now().await;
        }
    }

    // framing.md, initiator behavior: a delayed PONG is not proof of loss.
    #[tokio::test(start_paused = true)]
    async fn carrier_keepalive_survives_backpressure_and_resumes_after_credit() {
        let (commands, alive, mut server) = spawn_duplex_carrier(test_keepalive(2), 4096);
        let mut decoder = FrameDecoder::new();
        let mut rx = open_test_stream(&commands, "/slow", vec![7; INITIAL_WINDOW]).await;
        tick_probes(5).await;
        let mut received = 0;
        while received < INITIAL_WINDOW {
            let frame = next_frame(&mut server, &mut decoder).await;
            if frame.flags & FLAG_DATA != 0 {
                received += frame.payload.len();
            }
        }
        let grant = Frame::window(1, 4096).encode().unwrap();
        server.write_all(&grant).await.unwrap();
        assert!(read_request_close(&mut server, &mut decoder, 1).await > 0);
        tick_probes(5).await;
        assert!(
            alive.load(Ordering::SeqCst),
            "lost while awaiting the response"
        );
        send_frame(
            &mut server,
            1,
            FLAG_DATA | FLAG_CLOSE,
            &http_response(b"ok"),
        )
        .await;
        assert_stream_completes(&mut rx, b"ok").await;
        let _next = open_test_stream(&commands, "/next", Vec::new()).await;
        read_request_close(&mut server, &mut decoder, 3).await;
    }

    #[tokio::test(start_paused = true)]
    async fn carrier_keepalive_tears_down_silent_wedged_carrier() {
        let (_commands, alive, mut server) = spawn_duplex_carrier(test_keepalive(2), 4096);
        let mut decoder = FrameDecoder::new();
        let ping = next_frame(&mut server, &mut decoder).await;
        assert_eq!(ping.flags, FLAG_PING);
        tick_probes(1).await;
        assert!(alive.load(Ordering::SeqCst));
        tick_probes(1).await;
        tokio::time::advance(VERDICT_READ_TIMEOUT).await;
        tokio::task::yield_now().await;
        assert!(!alive.load(Ordering::SeqCst));
    }

    #[tokio::test(start_paused = true)]
    async fn carrier_keepalive_partial_http_head_answers_only_its_stream() {
        let (commands, alive, mut server) = spawn_duplex_carrier(test_keepalive(2), 4096);
        let mut decoder = FrameDecoder::new();
        let _a = open_test_stream(&commands, "/a", Vec::new()).await;
        read_request_close(&mut server, &mut decoder, 1).await;
        let mut b = open_test_stream(&commands, "/b", Vec::new()).await;
        read_request_close(&mut server, &mut decoder, 3).await;
        let frame = Frame::new(1, FLAG_DATA, vec![b'H']).encode().unwrap();
        let (prefix, last) = frame.split_at(frame.len() - 1);
        server.write_all(prefix).await.unwrap();
        tick_probes(5).await;
        assert!(alive.load(Ordering::SeqCst));
        server.write_all(last).await.unwrap();
        tick_probes(4).await;
        assert!(alive.load(Ordering::SeqCst));
        b.cancel();
        read_until_reset(&mut server, &mut decoder, 3).await;
        tick_probes(1).await;
        assert!(!alive.load(Ordering::SeqCst));
    }

    #[tokio::test(start_paused = true)]
    async fn carrier_keepalive_window_with_no_more_data_expires() {
        let (commands, alive, mut server) = spawn_duplex_carrier(test_keepalive(2), 4096);
        let mut decoder = FrameDecoder::new();
        let _rx = open_test_stream(&commands, "/credit", Vec::new()).await;
        let len = read_request_close(&mut server, &mut decoder, 1).await;
        tick_probes(4).await;
        server
            .write_all(&Frame::window(1, len as u32).encode().unwrap())
            .await
            .unwrap();
        tokio::task::yield_now().await;
        tick_probes(1).await;
        assert!(alive.load(Ordering::SeqCst));
        tick_probes(2).await;
        assert!(!alive.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn carrier_drop_stream_rx_sends_reset_for_that_stream_only() {
        let (commands, _alive, mut server) = spawn_duplex_carrier(test_keepalive(3), 256 * 1024);
        let mut decoder = FrameDecoder::new();
        let rx_a = open_test_stream(&commands, "/a", Vec::new()).await;
        let mut rx_b = open_test_stream(&commands, "/b", Vec::new()).await;
        read_request_close(&mut server, &mut decoder, 1).await;
        read_request_close(&mut server, &mut decoder, 3).await;

        drop(rx_a);
        read_until_reset(&mut server, &mut decoder, 1).await;

        let response = http_response(b"b-ok");
        send_frame(&mut server, 3, FLAG_DATA | FLAG_CLOSE, &response).await;
        assert_stream_completes(&mut rx_b, b"b-ok").await;
    }

    #[tokio::test]
    async fn carrier_delivery_queue_pressure_preserves_complete_stream() {
        let (commands, _alive, mut server) =
            spawn_duplex_carrier(KeepaliveConfig::default(), 512 * 1024);
        let mut decoder = FrameDecoder::new();
        let mut rx_a = open_test_stream(&commands, "/pressured", Vec::new()).await;
        let mut rx_b = open_test_stream(&commands, "/ok", Vec::new()).await;
        read_request_close(&mut server, &mut decoder, 1).await;
        read_request_close(&mut server, &mut decoder, 3).await;

        send_frame(
            &mut server,
            1,
            FLAG_DATA,
            b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n",
        )
        .await;
        for _ in 0..(STREAM_QUEUE + 4) {
            send_frame(&mut server, 1, FLAG_DATA, b"x").await;
        }
        send_frame(&mut server, 1, FLAG_CLOSE, b"").await;
        assert!(
            tokio::time::timeout(
                Duration::from_millis(100),
                next_frame(&mut server, &mut decoder)
            )
            .await
            .is_err(),
            "scheduler pressure must not reset a valid response stream"
        );
        assert_stream_completes(&mut rx_a, &[b'x'; STREAM_QUEUE + 4]).await;

        let response = http_response(b"b-ok");
        send_frame(&mut server, 3, FLAG_DATA | FLAG_CLOSE, &response).await;
        assert_stream_completes(&mut rx_b, b"b-ok").await;
    }

    #[tokio::test]
    async fn carrier_death_fans_out_eof_to_all_active_streams() {
        let (commands, alive, mut server) = spawn_duplex_carrier(test_keepalive(3), 256 * 1024);
        let mut decoder = FrameDecoder::new();
        let mut rx_a = open_test_stream(&commands, "/a", Vec::new()).await;
        let mut rx_b = open_test_stream(&commands, "/b", Vec::new()).await;
        read_request_close(&mut server, &mut decoder, 1).await;
        read_request_close(&mut server, &mut decoder, 3).await;

        drop(server);
        assert_stream_eof(&mut rx_a).await;
        assert_stream_eof(&mut rx_b).await;
        tokio::time::timeout(Duration::from_secs(1), async {
            while alive.load(Ordering::SeqCst) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("carrier should mark dead");
    }

    #[tokio::test]
    async fn probe_verdict_after_acceptance_failed_never_returns_ok() {
        let (client, server) = tokio::io::duplex(64 * 1024);
        let stream: Box<dyn CarrierIo> = Box::new(client);
        let (read, _write) = split(stream);
        let (commands_tx, commands_rx) = mpsc::channel(COMMAND_QUEUE);
        let (writer_tx, _writer_rx) = mpsc::channel(WRITER_QUEUE);
        let (writer_events_tx, writer_events_rx) = mpsc::unbounded_channel();
        let (_body_ready_tx, body_ready_rx) = mpsc::unbounded_channel();
        let (cancel_tx, cancel_rx) = mpsc::unbounded_channel();
        let alive = Arc::new(AtomicBool::new(true));
        let status = crate::journal_bridge::new_status();
        let status_identity = Arc::new(());
        publish_test_carrier(&status, &status_identity);

        // Simulate writer_task having transitioned acceptance to FAILED before
        // coordinator_task processes WriterEvent::Stopped.
        let acceptance = Arc::new(CarrierAcceptance::default());
        assert!(acceptance.resolve(CarrierAcceptance::FAILED));

        let coord = tokio::spawn(coordinator_task(
            read,
            CoordinatorChannels {
                commands: commands_rx,
                command_sender: commands_tx.clone(),
                body_ready: body_ready_rx,
                cancels: cancel_rx,
                cancel_sender: cancel_tx,
                writer_tx,
                writer_events: writer_events_rx,
            },
            CarrierKind::Lan,
            KeepalivePolicy {
                interval: Duration::from_secs(30),
                deadline: Duration::from_secs(30),
                missed_limit: 3,
                run_on_relay: true,
            },
            true,
            test_hooks(),
            CarrierLiveGuard::new(alive, status, status_identity).with_acceptance(acceptance, 1),
        ));

        let (reply_tx, mut reply_rx) = oneshot::channel();
        commands_tx
            .send(CarrierCommand::ProbeVerdict { reply: reply_tx })
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert!(
            matches!(
                reply_rx.try_recv(),
                Err(oneshot::error::TryRecvError::Empty)
            ),
            "ProbeVerdict must never reply Ok(()) once acceptance is FAILED"
        );

        writer_events_tx
            .send(WriterEvent::Stopped(Some((
                TransportError::TlsCertificateUnknown,
                Some(46),
            ))))
            .unwrap();
        let verdict = tokio::time::timeout(Duration::from_secs(2), reply_rx)
            .await
            .expect("ProbeVerdict waiter must resolve on teardown")
            .expect("coordinator must deliver termination error");
        let term = verdict.expect_err("failed carrier must return Err(term)");
        assert_eq!(term.failure, HandshakeFailure::TlsCertificateUnknown);
        assert_eq!(term.alert_code, Some(46));
        drop(server);
        let _ = tokio::time::timeout(Duration::from_secs(2), coord).await;
    }

    #[tokio::test(start_paused = true)]
    async fn activity_tracker_pending_limit_honors_stream_opened_at_t0() {
        let tracker = ActivityTracker::new();
        let quiet = Duration::from_secs(5);
        let pending_limit = Duration::from_secs(30);

        // Open a stream immediately at t = 0 (elapsed == 0 ms under paused clock).
        tracker.note_stream_opened();
        assert!(tracker.is_transferring(quiet, pending_limit));

        // Advance past quiet but still well within pending_limit: must stay transferring.
        tokio::time::advance(Duration::from_secs(10)).await;
        assert!(
            tracker.is_transferring(quiet, pending_limit),
            "stream opened at t = 0 must remain transferring while within pending_limit"
        );

        // Advance past pending_limit with no further activity: must become false.
        tokio::time::advance(Duration::from_secs(25)).await;
        assert!(
            !tracker.is_transferring(quiet, pending_limit),
            "silent stream past pending_limit must no longer report transferring"
        );

        // Closing the stream clears pending state cleanly.
        tracker.note_stream_closed();
        assert!(!tracker.is_transferring(quiet, pending_limit));
    }

    struct DeterministicTwoShotOpener {
        dials: Arc<AtomicUsize>,
        first_io: std::sync::Mutex<Option<DuplexStream>>,
    }

    impl CarrierOpener for DeterministicTwoShotOpener {
        fn dial_carrier(
            &self,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<Output = Result<DialedCarrier, TransportError>> + Send + '_,
            >,
        > {
            self.dials.fetch_add(1, Ordering::SeqCst);
            let first = self
                .first_io
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take();
            Box::pin(async move {
                let stream = first.unwrap_or_else(|| tokio::io::duplex(4096).0);
                Ok(DialedCarrier::from_test_parts(
                    Box::new(stream),
                    CarrierKind::Lan,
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

    async fn read_one_ping(server: &mut DuplexStream) -> Frame {
        let mut dec = FrameDecoder::new();
        let mut buf = [0u8; 4096];
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                let n = server.read(&mut buf).await.unwrap();
                assert!(n > 0);
                dec.feed(&buf[..n]);
                if let Some(frame) = dec.drain().unwrap().into_iter().next() {
                    return frame;
                }
            }
        })
        .await
        .expect("carrier must send verdict PING")
    }

    #[tokio::test]
    async fn clear_handle_during_verdict_poisons_no_redial_carrier_immediately() {
        let dials = Arc::new(AtomicUsize::new(0));
        let (client_io, mut server_io) = tokio::io::duplex(64 * 1024);
        let carrier = Arc::new(MuxCarrier::with_options(
            Arc::new(DeterministicTwoShotOpener {
                dials: Arc::clone(&dials),
                first_io: std::sync::Mutex::new(Some(client_io)),
            }),
            MuxCarrierOptions {
                no_redial_on_drop: true,
                ..MuxCarrierOptions::default()
            },
            crate::journal_bridge::new_status(),
        ));

        let connect_task = tokio::spawn({
            let carrier = Arc::clone(&carrier);
            async move {
                carrier
                    .connect_and_verify(Duration::from_secs(2), Duration::from_secs(2))
                    .await
            }
        });
        let ping = read_one_ping(&mut server_io).await;
        assert_eq!(ping.flags, spl_core::frame::FLAG_PING);

        // Clear the live handle BEFORE server_io drops: clear_handle alone must
        // poison the no_redial_on_drop carrier and block redial on open_stream.
        let handle = carrier.slot.lock().await.clone().unwrap();
        carrier.clear_handle(&handle).await;
        assert!(carrier.is_poisoned());
        let open_err = carrier
            .open_stream_u64("GET", "/after-clear", &[], 0, true)
            .await
            .err()
            .expect("cleared no_redial_on_drop carrier must fail closed");
        assert!(matches!(
            open_err,
            TransportError::Io(ref e) if e.kind() == io::ErrorKind::BrokenPipe
        ));
        assert_eq!(dials.load(Ordering::SeqCst), 1);

        drop(server_io);
        let _ = connect_task.await.unwrap().unwrap_err();
    }

    #[tokio::test]
    async fn connect_verdict_error_after_clear_handle_poisons_when_redial_enabled() {
        let dials = Arc::new(AtomicUsize::new(0));
        let (client_io, mut server_io) = tokio::io::duplex(64 * 1024);
        let carrier = Arc::new(MuxCarrier::with_options(
            Arc::new(DeterministicTwoShotOpener {
                dials: Arc::clone(&dials),
                first_io: std::sync::Mutex::new(Some(client_io)),
            }),
            MuxCarrierOptions {
                no_redial_on_drop: false,
                ..MuxCarrierOptions::default()
            },
            crate::journal_bridge::new_status(),
        ));

        let connect_task = tokio::spawn({
            let carrier = Arc::clone(&carrier);
            async move {
                carrier
                    .connect_and_verify(Duration::from_secs(2), Duration::from_secs(2))
                    .await
            }
        });
        let ping = read_one_ping(&mut server_io).await;
        assert_eq!(ping.flags, spl_core::frame::FLAG_PING);

        // With no_redial_on_drop=false, clear_handle clears slot without poisoning;
        // when server_io then drops, connect_and_verify's else branch must set poisoned=true.
        let handle = carrier.slot.lock().await.clone().unwrap();
        carrier.clear_handle(&handle).await;
        assert!(!carrier.is_poisoned());

        drop(server_io);
        let err = connect_task.await.unwrap().unwrap_err();
        assert!(!err.verdict_probed);
        assert!(carrier.is_poisoned());
    }

    #[tokio::test(start_paused = true)]
    async fn upgrade_applies_keepalive_updated_during_verdict_probe() {
        let status = crate::journal_bridge::new_status();
        let carrier = Arc::new(MuxCarrier::with_options(
            Arc::new(DeterministicTwoShotOpener {
                dials: Arc::new(AtomicUsize::new(0)),
                first_io: std::sync::Mutex::new(None),
            }),
            MuxCarrierOptions {
                keepalive: KeepalivePolicy {
                    interval: Duration::from_secs(45),
                    deadline: Duration::from_secs(45),
                    missed_limit: 1,
                    run_on_relay: true,
                },
                ..MuxCarrierOptions::default()
            },
            Arc::clone(&status),
        ));

        let (client_io, mut server_io) = tokio::io::duplex(64 * 1024);
        let upgrade_task = tokio::spawn({
            let carrier = Arc::clone(&carrier);
            async move {
                carrier
                    .upgrade_with_dialed_carrier(
                        DialedCarrier::from_test_parts(Box::new(client_io), CarrierKind::Lan),
                        Duration::from_secs(5),
                    )
                    .await
            }
        });
        let ping = read_one_ping(&mut server_io).await;
        assert_eq!(ping.flags, spl_core::frame::FLAG_PING);

        // Shrink keepalive cadence while candidate verdict probe is in flight.
        carrier
            .set_keepalive(KeepalivePolicy {
                interval: Duration::from_millis(100),
                deadline: Duration::from_millis(100),
                missed_limit: 1,
                run_on_relay: true,
            })
            .await;

        // Answer verdict PING so candidate promotes to primary.
        let pong = Frame::control_pong(&ping).unwrap().encode().unwrap();
        server_io.write_all(&pong).await.unwrap();
        server_io.flush().await.unwrap();
        assert_eq!(upgrade_task.await.unwrap(), UpgradeVerdict::Upgraded);
        assert!(lock_status(&status).snapshot.carrier_live);

        // Withhold subsequent PONGs; advancing well below original 300s cadence must
        // tear down the promoted carrier under the updated 100ms cadence.
        for _ in 0..4 {
            tokio::time::advance(Duration::from_millis(110)).await;
            tokio::task::yield_now().await;
        }
        assert!(
            !lock_status(&status).snapshot.carrier_live,
            "promoted carrier must apply keepalive policy updated during verdict probe"
        );
    }

    #[tokio::test]
    async fn full_delivery_queue_preserves_typed_carrier_failed_in_recv_rich() {
        let (delivery_tx, delivery_rx) = mpsc::channel(STREAM_QUEUE);
        let (commands, _commands_rx) = mpsc::channel(COMMAND_QUEUE);
        let (cancel, _cancels) = mpsc::unbounded_channel();
        let handle_termination = Arc::new(std::sync::Mutex::new(None));

        // Fill all STREAM_QUEUE slots with buffered Body chunks before carrier fails.
        for i in 0..STREAM_QUEUE {
            delivery_tx
                .try_send(DeliveryEvent::Stream(StreamEvent {
                    item: StreamItem::Body(vec![u8::try_from(i).unwrap()]),
                    wire_cost: 1,
                }))
                .unwrap();
        }
        let term = CarrierTermination {
            failure: HandshakeFailure::Unreachable,
            relay_error: Some(RelayError::Unauthorized),
            relay_ws_close: Some(4401),
            ..CarrierTermination::default()
        };
        *handle_termination.lock().unwrap() = Some(term);
        // Simulate fanout_carrier_failed dropping CarrierFailed on full queue, then coordinator exit.
        assert!(
            delivery_tx
                .try_send(DeliveryEvent::CarrierFailed(term))
                .is_err()
        );
        drop(delivery_tx);

        let mut rx = StreamRx {
            stream_id: 1,
            rx: delivery_rx,
            commands,
            cancel,
            handle_termination,
            terminal: false,
            early_final_status: None,
            certificate_unknown: false,
        };
        for i in 0..STREAM_QUEUE {
            match rx.recv_rich().await {
                Some(RichStreamItem::Body(b)) => assert_eq!(b, vec![u8::try_from(i).unwrap()]),
                other => panic!("expected buffered body {i}, got {other:?}"),
            }
        }
        match rx.recv_rich().await {
            Some(RichStreamItem::CarrierFailed(got)) => {
                assert_eq!(got.relay_error, Some(RelayError::Unauthorized));
                assert_eq!(got.relay_ws_close, Some(4401));
            }
            other => panic!("expected fallback CarrierFailed after full queue, got {other:?}"),
        }
        assert!(rx.recv_rich().await.is_none());
    }
}
