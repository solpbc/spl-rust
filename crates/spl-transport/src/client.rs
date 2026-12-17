// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 sol pbc

//! Direct-or-relay carrier dialing for a paired SPL credential.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use futures_util::stream::{FuturesUnordered, StreamExt};
use rustls::ClientConfig;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::time::Instant;
use zeroize::{Zeroize, Zeroizing};

use crate::connection::dial_tls_with_options;
use crate::credential::{Credential, EndpointAddr};
use crate::observe::{
    note_dial_attempt, note_direct_success, note_relay_success, note_selected_path,
};
use crate::relay::{RelayTerminationHandle, dial_relay_carrier_with_options};
use crate::relay_token::{RefreshOutcome, refresh_device_token_with_options};
use crate::socket_util::DialOptions;
use crate::{
    RelayError, TransportError, prefer_refusal, tls, tls_alert_code, transport_error_code,
};

/// Relay transient retry count. Mirrors the LAN connection/handshake retry bound.
const RELAY_MAX_TRANSIENT_ATTEMPTS: usize = 5;

// Leave time for relay setup and the session verdict even on a network where
// every local address silently drops packets.
const DIRECT_BEFORE_RELAY: Duration = Duration::from_secs(5);
const DIRECT_STAGGER: Duration = Duration::from_millis(50);
const DIRECT_BATCH: usize = 8;

/// Relay permission returned by a [`RelayFence`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelayPermit {
    /// Relay communication is currently permitted.
    Allow,
    /// Relay communication is temporarily or administratively disabled.
    Disabled,
    /// The incarnation is retired or obsolete; relay communication is permanently disallowed for this client.
    /// This retires the client, not the caller's data: resubmit anything still awaiting delivery through the successor client.
    Retired,
}

/// Object-safe gate synchronizing relay access and durable token commit against consumer lifecycle.
///
/// Consumers serialize revoke/disable/retire operations against [`with_publication`](RelayFence::with_publication),
/// ensuring the library's permit check, transactional durable commit, and live mutex assignment execute as a
/// single atomic critical section.
pub trait RelayFence: Send + Sync + 'static {
    /// Evaluate whether relay communication is permitted for `incarnation`.
    fn permit(&self, incarnation: u64) -> RelayPermit;
    /// Consumer serializes revoke/disable/retire against this section.
    fn with_publication(&self, body: &mut dyn FnMut());
}

/// Outcome of a durable consumer token transaction commit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenCommit {
    /// Token was durably committed at the specified generation sequence.
    Committed {
        /// The monotonically increasing generation number assigned by the transaction.
        generation: u64,
    },
    /// Token update was rejected or unchanged; existing state remains valid.
    Unchanged,
    /// Token commit outcome is unknown/indeterminate; live token must not update and relay becomes ineligible.
    Indeterminate,
}

/// Context provided to [`TokenTransaction::commit`].
#[derive(Debug)]
pub struct TokenCommitContext<'a> {
    /// The newly acquired token to commit.
    pub token: &'a str,
    /// Unix timestamp (seconds) when the token expires.
    pub expires_at: i64,
    /// The token being replaced.
    pub previous_token: &'a str,
    /// The incarnation sequence number of the client.
    pub incarnation: u64,
}

/// Consumer-provided transaction interface for durable token storage.
pub trait TokenTransaction: Send + Sync + 'static {
    /// Commit a newly refreshed token.
    ///
    /// The transaction must return one of three honest outcomes:
    /// - [`TokenCommit::Committed`]: The token was written to durable storage; the client will subsequently update its in-memory live token and proceed.
    /// - [`TokenCommit::Unchanged`]: The update was rejected or considered stale by durable storage; the previous token remains in place and refresh reports publication rejection.
    /// - [`TokenCommit::Indeterminate`]: Storage state could not be confirmed (e.g. timeout or storage fault); the client leaves its live token unchanged and marks itself relay-ineligible to prevent unauthenticated network loops.
    fn commit(&self, ctx: TokenCommitContext<'_>) -> TokenCommit;
}

/// Token publication and lifecycle configuration for [`TransportClient`].
///
/// Dispatches durable token commits through an owned background task that survives
/// cancellation or dropping of calling request futures.
#[derive(Clone)]
pub struct TokenPublication {
    /// The transactional commit implementation.
    pub transaction: Arc<dyn TokenTransaction>,
    /// Optional fence synchronizing relay access against consumer lifecycle.
    pub fence: Option<Arc<dyn RelayFence>>,
    /// Monotonic incarnation number for the client instance.
    pub incarnation: u64,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum RefreshAction {
    Redial,
    Terminal,
    Transient,
    Rejected,
    Indeterminate,
    FenceDenied(RelayPermit),
}

/// Errors returned when opening a direct-or-relay carrier.
#[derive(Debug, thiserror::Error)]
pub enum CarrierOpenError {
    /// Relay communication is disabled by the local fence.
    #[error("relay communication is disabled by local fence")]
    RelayDisabled,
    /// Relay communication was retired by the local fence.
    #[error("relay communication was retired by local fence")]
    RelayRetired,
    /// Refreshed token publication was rejected by durable storage.
    #[error("refreshed token publication was rejected by storage")]
    PublicationRejected,
    /// Refreshed token publication outcome is indeterminate; live token was not updated.
    #[error("refreshed token publication outcome is indeterminate")]
    PublicationIndeterminate,
    /// An underlying transport error occurred.
    #[error("transport error: {0}")]
    Transport(#[from] TransportError),
}

pub(crate) fn relay_fence_permit(
    publication: Option<&TokenPublication>,
) -> Result<(), RelayPermit> {
    let Some(publ) = publication else {
        return Ok(());
    };
    let Some(fence) = &publ.fence else {
        return Ok(());
    };
    let permit = fence.permit(publ.incarnation);
    if permit != RelayPermit::Allow {
        return Err(permit);
    }
    Ok(())
}

fn map_fence_permit(permit: RelayPermit) -> CarrierOpenError {
    match permit {
        RelayPermit::Disabled => CarrierOpenError::RelayDisabled,
        RelayPermit::Retired => CarrierOpenError::RelayRetired,
        RelayPermit::Allow => unreachable!("allow is not a fence rejection"),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CarrierPolicy {
    Legacy,
    Fenced,
}

pub(crate) trait CarrierIo: AsyncRead + AsyncWrite + Send + Unpin {}

impl<T: AsyncRead + AsyncWrite + Send + Unpin> CarrierIo for T {}

/// An established SPL carrier returned opaquely to a bridge opener.
///
/// Consumers receive this value from [`TransportClient::dial_carrier`] and
/// forward it through `CarrierOpener`; only this crate can inspect its stream or
/// kind.
pub struct DialedCarrier {
    stream: Box<dyn CarrierIo>,
    kind: CarrierKind,
}

impl DialedCarrier {
    pub(crate) fn keyed(stream: Box<dyn CarrierIo>, relay: bool) -> Self {
        Self {
            stream,
            kind: CarrierKind::Keyed { relay },
        }
    }

    pub(crate) fn into_parts(self) -> (Box<dyn CarrierIo>, CarrierKind) {
        (self.stream, self.kind)
    }

    #[cfg(test)]
    pub(crate) fn from_test_parts(stream: Box<dyn CarrierIo>, kind: CarrierKind) -> Self {
        Self { stream, kind }
    }
}

#[derive(Clone)]
pub(crate) enum CarrierKind {
    Keyed { relay: bool },
    Lan,
    Relay { termination: RelayTerminationHandle },
}

/// Best-effort callback invoked after a refreshed relay token becomes live.
///
/// The callback owns persistence and must absorb its own failures. It is called
/// after the refresh single-flight mutex has been released.
pub type TokenPersistHook = Arc<dyn Fn(&str, i64) + Send + Sync + 'static>;

/// Policy knobs controlling direct/relay dialing, refresh, and socket options
/// for [`TransportClient::new_with_policy`].
#[derive(Debug, Clone)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "each policy flag controls an independent transport admission or routing knob"
)]
pub struct ClientDialPolicy {
    /// Maximum direct-endpoint sweep attempts (`1` for single-leg direct).
    pub max_direct_attempts: usize,
    /// Maximum transient relay retry attempts (`1` for single-leg relay).
    pub max_relay_attempts: usize,
    /// Whether direct endpoints may be dialed.
    pub allow_direct: bool,
    /// Whether relay fallback/dialing is permitted.
    pub allow_relay: bool,
    /// Whether proactive and reactive relay token refresh may run automatically.
    pub auto_refresh: bool,
    /// Whether relay origins must satisfy strict bare-HTTPS admission pre-dial.
    pub strict_https_relay: bool,
    /// Socket-level dial options (optional interface binding and custom host resolver).
    pub dial_options: DialOptions,
}

impl Default for ClientDialPolicy {
    fn default() -> Self {
        Self {
            max_direct_attempts: 5,
            max_relay_attempts: RELAY_MAX_TRANSIENT_ATTEMPTS,
            allow_direct: true,
            allow_relay: true,
            auto_refresh: true,
            strict_https_relay: false,
            dial_options: DialOptions::default(),
        }
    }
}

/// Ordered record of one dial attempt captured by [`TransportClient::dial_carrier_with_meta`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DialAttemptRecord {
    /// Zero-based attempt ordinal in execution order.
    pub ordinal: usize,
    /// Route attempted (`"direct"` or `"relay"`).
    pub route: &'static str,
    /// Dialed endpoint (`host:port` for direct, or relay origin).
    pub endpoint: Option<String>,
    /// Attempt phase (`"dial"`).
    pub phase: &'static str,
    /// Secret-free diagnostic failure class when this attempt failed (`None` on success).
    pub failure_class: Option<String>,
    /// Raw TLS alert code when observed, excluding `close_notify`.
    pub alert_code: Option<u8>,
    /// Outer relay WebSocket close code when observed.
    pub relay_close: Option<u16>,
    /// Outer relay HTTP upgrade rejection status when observed.
    pub relay_status: Option<u16>,
}

/// Metadata for a successful carrier dial.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DialMeta {
    /// Selected route (`Direct` or `Relay`).
    pub route: crate::request::SelectedPath,
    /// Winning endpoint string (`host:port` or relay origin).
    pub endpoint: Option<String>,
    /// Ordered attempt trace leading to this established carrier.
    pub attempts: Vec<DialAttemptRecord>,
}

/// Metadata for a failed carrier dial.
#[derive(Debug)]
pub struct DialFailureWithMeta {
    /// Terminal transport error.
    pub error: TransportError,
    /// Outer relay WebSocket close code when observed.
    pub relay_close: Option<u16>,
    /// Outer relay HTTP upgrade rejection status when observed.
    pub relay_status: Option<u16>,
    /// Ordered attempt trace recorded before failing.
    pub attempts: Vec<DialAttemptRecord>,
}

#[derive(Clone)]
pub(crate) struct TokenArcGuard(Arc<tokio::sync::Mutex<String>>);

impl TokenArcGuard {
    fn new(token: String) -> Self {
        Self(Arc::new(tokio::sync::Mutex::new(token)))
    }

    fn as_arc(&self) -> &Arc<tokio::sync::Mutex<String>> {
        &self.0
    }

    fn ptr_eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

impl Drop for TokenArcGuard {
    fn drop(&mut self) {
        if let Some(mutex) = Arc::get_mut(&mut self.0) {
            mutex.get_mut().zeroize();
        }
    }
}

#[derive(Default)]
pub(crate) struct LiveRelayState {
    pub(crate) origin: Option<String>,
    pub(crate) token: Option<TokenArcGuard>,
}

/// SPL transport client for direct and relay carrier establishment.
pub struct TransportClient {
    pub(crate) credential: Credential,
    pub(crate) config: Arc<ClientConfig>,
    /// Live direct endpoints (mutated in place by [`Self::update_endpoints`]).
    pub(crate) endpoints: Arc<RwLock<Vec<EndpointAddr>>>,
    /// Live relay origin and device token (mutated in place by [`Self::update_relay`]).
    pub(crate) live_relay: Arc<RwLock<LiveRelayState>>,
    pub(crate) dial_policy: ClientDialPolicy,
    pub(crate) refresh_lock: Arc<tokio::sync::Mutex<()>>,
    pub(crate) token_persist: Option<TokenPersistHook>,
    pub(crate) publication: Option<TokenPublication>,
    pub(crate) relay_ineligible: Arc<AtomicBool>,
    /// Peers that answered where the paired journal was expected but are not
    /// it, one per address (`None` for the relay).
    pub(crate) unknown_journals: Arc<std::sync::Mutex<Vec<crate::UnknownJournal>>>,
}

impl Drop for TransportClient {
    fn drop(&mut self) {
        self.credential.zeroize();
        // Taking `live_relay.token` drops `TokenArcGuard` immediately; if an
        // in-flight dial/refresh still holds a `TokenArcGuard` clone, whichever
        // `TokenArcGuard` drops last deterministically zeroizes the token bytes
        // via `Arc::get_mut` before deallocation.
        let _ = self
            .live_relay
            .write()
            .ok()
            .and_then(|mut relay| relay.token.take());
    }
}

fn is_current_token_arc_in(
    live_relay: &RwLock<LiveRelayState>,
    token_mutex: &TokenArcGuard,
) -> bool {
    live_relay
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .token
        .as_ref()
        .is_some_and(|current| current.ptr_eq(token_mutex))
}

fn stale_arc_action_in(
    live_relay: &RwLock<LiveRelayState>,
    origin: &str,
    token_mutex: &TokenArcGuard,
) -> RefreshAction {
    let relay = live_relay
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if relay.origin.as_deref() == Some(origin)
        && relay
            .token
            .as_ref()
            .is_some_and(|current| !current.ptr_eq(token_mutex))
    {
        RefreshAction::Redial
    } else {
        RefreshAction::Terminal
    }
}

impl TransportClient {
    /// Peers that answered where the paired journal was expected but are not
    /// it: a different journal holding a saved address, or this journal after
    /// its CA changed. One entry per address, in the order first seen. An
    /// address's entry stays until a later dial to that same address reaches
    /// the paired journal, even while another address or the relay works, so
    /// an owner can be told.
    #[must_use]
    pub fn unknown_journals(&self) -> Vec<crate::UnknownJournal> {
        self.unknown_journals
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Record one dial's outcome at `address` (`None` for the relay) for
    /// [`Self::unknown_journals`].
    pub(crate) fn note_dial(&self, address: Option<&str>, result: Result<(), &TransportError>) {
        let mut sightings = self
            .unknown_journals
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match result {
            Err(TransportError::UnknownJournal(unknown)) => {
                match sightings
                    .iter_mut()
                    .find(|seen| seen.address == unknown.address)
                {
                    Some(seen) => seen.clone_from(unknown),
                    None => sightings.push(unknown.clone()),
                }
            }
            Ok(()) => sightings.retain(|seen| seen.address.as_deref() != address),
            Err(_) => {}
        }
    }

    /// Build the transport client and its mutual-TLS configuration.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError::Pairing`] when a relay credential has no LAN
    /// endpoints, or a TLS/crypto error when certificate material is invalid.
    pub fn new(
        credential: Credential,
        token_persist: Option<TokenPersistHook>,
    ) -> Result<Self, TransportError> {
        if credential.relay_origin.is_some() && credential.endpoints.is_empty() {
            return Err(TransportError::Pairing(
                "relay credential has no LAN endpoints".into(),
            ));
        }
        Self::build(credential, token_persist, None)
    }

    /// Build a transport client for a credential that deliberately has only a
    /// relay origin and device token.
    ///
    /// Use [`TransportClient::new`] when the credential carries LAN endpoints.
    /// This client never dials LAN because an empty endpoint list is required, so
    /// [`TransportClient::dial_carrier`] proceeds directly to relay fallback
    /// without a direct-network delay.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError::Pairing`] when the credential carries LAN
    /// endpoints or lacks a relay origin or device token. Returns a TLS or crypto
    /// error when the certificate, private key, or fingerprint pin is invalid.
    pub fn new_relay_only(
        credential: Credential,
        token_persist: Option<TokenPersistHook>,
    ) -> Result<Self, TransportError> {
        if !credential.endpoints.is_empty() {
            return Err(TransportError::Pairing(
                "relay-only credential has LAN endpoints; use TransportClient::new for a credential with LAN endpoints"
                    .into(),
            ));
        }
        if !matches!(
            credential.relay_origin.as_deref(),
            Some(origin) if !origin.is_empty()
        ) {
            return Err(TransportError::Pairing(
                "relay-only credential has no relay origin".into(),
            ));
        }
        if !matches!(
            credential.device_token.as_deref(),
            Some(token) if !token.is_empty()
        ) {
            return Err(TransportError::Pairing(
                "relay-only credential has no device token".into(),
            ));
        }
        Self::build(credential, token_persist, None)
    }

    /// Build a transport client with a transactional publication interface and optional fence.
    ///
    /// # Sequencing and Cancellation
    ///
    /// Token refreshes execute durable commits before live in-memory assignment.
    /// Publication is dispatched to an owned `spawn_blocking` task that runs to completion
    /// even if the calling request future is cancelled or dropped.
    ///
    /// # Failure Outcomes
    ///
    /// - [`TokenCommit::Committed`]: Durable storage accepted the token; in-memory state is updated and redial proceeds.
    /// - [`TokenCommit::Unchanged`]: Durable storage rejected the update; live state is kept and [`crate::request::RequestError::PublicationRejected`] is returned.
    /// - [`TokenCommit::Indeterminate`]: Commit state is unknown; live state is kept and this client is latched as relay-ineligible, returning [`crate::request::RequestError::PublicationIndeterminate`].
    ///
    /// # Errors
    ///
    /// Returns [`TransportError::Pairing`] when a relay credential has no LAN
    /// endpoints, or a TLS/crypto error when certificate material is invalid.
    pub fn new_with_publication(
        credential: Credential,
        publication: TokenPublication,
    ) -> Result<Self, TransportError> {
        if credential.relay_origin.is_some() && credential.endpoints.is_empty() {
            return Err(TransportError::Pairing(
                "relay credential has no LAN endpoints".into(),
            ));
        }
        Self::build(credential, None, Some(publication))
    }

    /// Build a relay-only transport client with a transactional publication interface and optional fence.
    ///
    /// # Sequencing and Cancellation
    ///
    /// Token refreshes execute durable commits before live in-memory assignment.
    /// Publication is dispatched to an owned `spawn_blocking` task that runs to completion
    /// even if the calling request future is cancelled or dropped.
    ///
    /// # Failure Outcomes
    ///
    /// - [`TokenCommit::Committed`]: Durable storage accepted the token; in-memory state is updated and redial proceeds.
    /// - [`TokenCommit::Unchanged`]: Durable storage rejected the update; live state is kept and [`crate::request::RequestError::PublicationRejected`] is returned.
    /// - [`TokenCommit::Indeterminate`]: Commit state is unknown; live state is kept and this client is latched as relay-ineligible, returning [`crate::request::RequestError::PublicationIndeterminate`].
    ///
    /// # Errors
    ///
    /// Returns [`TransportError::Pairing`] when the credential carries LAN
    /// endpoints or lacks a relay origin or device token. Returns a TLS or crypto
    /// error when the certificate, private key, or fingerprint pin is invalid.
    pub fn new_relay_only_with_publication(
        credential: Credential,
        publication: TokenPublication,
    ) -> Result<Self, TransportError> {
        if !credential.endpoints.is_empty() {
            return Err(TransportError::Pairing(
                "relay-only credential has LAN endpoints; use TransportClient::new for a credential with LAN endpoints"
                    .into(),
            ));
        }
        if !matches!(
            credential.relay_origin.as_deref(),
            Some(origin) if !origin.is_empty()
        ) {
            return Err(TransportError::Pairing(
                "relay-only credential has no relay origin".into(),
            ));
        }
        if !matches!(
            credential.device_token.as_deref(),
            Some(token) if !token.is_empty()
        ) {
            return Err(TransportError::Pairing(
                "relay-only credential has no device token".into(),
            ));
        }
        Self::build(credential, None, Some(publication))
    }

    /// Build a transport client with explicit direct/relay dialing, refresh,
    /// strict-HTTPS, and socket options.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError::PairLink`] if `policy.strict_https_relay`
    /// rejects `credential.relay_origin`, or a TLS/crypto error when certificate
    /// or key material is invalid.
    pub fn new_with_policy(
        mut credential: Credential,
        token_persist: Option<TokenPersistHook>,
        policy: ClientDialPolicy,
    ) -> Result<Self, TransportError> {
        if policy.strict_https_relay
            && let Some(origin) = credential.relay_origin.as_deref()
        {
            match spl_core::pairlink::canonicalize_strict_https_origin(origin) {
                Ok(canonical) => credential.relay_origin = Some(canonical),
                Err(e) => {
                    credential.zeroize();
                    return Err(TransportError::PairLink(format!("relay origin: {e}")));
                }
            }
        }
        Self::build_with_policy(credential, token_persist, None, policy)
    }

    /// Replace the live direct endpoint list in place, reusing the existing
    /// mTLS [`ClientConfig`] without retaining the client private key PEM.
    pub fn update_endpoints(&self, endpoints: Vec<EndpointAddr>) {
        let mut guard = self
            .endpoints
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard = endpoints;
    }

    /// Return a snapshot of the currently configured direct endpoints.
    #[must_use]
    pub fn endpoints(&self) -> Vec<EndpointAddr> {
        self.endpoints
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Return the currently configured relay origin, if any.
    #[must_use]
    pub fn relay_origin(&self) -> Option<String> {
        self.live_relay
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .origin
            .clone()
    }

    /// Update the live relay origin and/or device token in place, enforcing
    /// `strict_https_relay` before mutating and wiping any superseded token in
    /// place.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError::PairLink`] when `strict_https_relay` is enabled
    /// and `relay_origin` is not a valid bare HTTPS origin; prior relay state is
    /// left unchanged.
    pub async fn update_relay(
        &self,
        relay_origin: Option<String>,
        mut device_token: Option<String>,
    ) -> Result<(), TransportError> {
        let validated_origin = match relay_origin {
            Some(origin) if self.dial_policy.strict_https_relay => {
                match spl_core::pairlink::canonicalize_strict_https_origin(&origin) {
                    Ok(canonical) => Some(canonical),
                    Err(e) => {
                        if let Some(tok) = device_token.as_mut() {
                            tok.zeroize();
                        }
                        return Err(TransportError::PairLink(format!("relay origin: {e}")));
                    }
                }
            }
            other => other,
        };

        let displaced = {
            let mut relay = self
                .live_relay
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            relay.origin = validated_origin;
            match device_token {
                Some(new_tok) => relay.token.replace(TokenArcGuard::new(new_tok)),
                None => relay.token.take(),
            }
        };

        if let Some(old_arc) = displaced {
            let mut guard = old_arc.as_arc().lock().await;
            guard.zeroize();
        }
        Ok(())
    }

    #[doc(hidden)]
    pub fn live_token_mutex_for_test(&self) -> Option<Arc<tokio::sync::Mutex<String>>> {
        self.live_relay
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .token
            .as_ref()
            .map(|guard| guard.as_arc().clone())
    }

    fn build(
        credential: Credential,
        token_persist: Option<TokenPersistHook>,
        publication: Option<TokenPublication>,
    ) -> Result<Self, TransportError> {
        Self::build_with_policy(
            credential,
            token_persist,
            publication,
            ClientDialPolicy::default(),
        )
    }

    fn build_with_policy(
        mut credential: Credential,
        token_persist: Option<TokenPersistHook>,
        publication: Option<TokenPublication>,
        dial_policy: ClientDialPolicy,
    ) -> Result<Self, TransportError> {
        let config_result = (|| -> Result<Arc<ClientConfig>, TransportError> {
            let chain = tls::parse_certs(&credential.client_cert_pem)?;
            let key = tls::parse_private_key(&credential.client_key_pem)?;
            Ok(Arc::new(tls::mtls_config(
                &credential.ca_fp_prefix,
                chain,
                key,
            )?))
        })();
        let config = match config_result {
            Ok(cfg) => cfg,
            Err(err) => {
                credential.zeroize();
                return Err(err);
            }
        };
        let device_token = credential.device_token.take().map(TokenArcGuard::new);
        let endpoints = Arc::new(RwLock::new(credential.endpoints.clone()));
        let live_relay = Arc::new(RwLock::new(LiveRelayState {
            origin: credential.relay_origin.clone(),
            token: device_token,
        }));
        // Drain/wipe sensitive PEM and bearer material from the retained
        // credential struct immediately after constructing `Arc<ClientConfig>`.
        credential.zeroize();
        Ok(Self {
            credential,
            config,
            endpoints,
            live_relay,
            dial_policy,
            refresh_lock: Arc::new(tokio::sync::Mutex::new(())),
            token_persist,
            publication,
            relay_ineligible: Arc::new(AtomicBool::new(false)),
            unknown_journals: Arc::default(),
        })
    }

    /// Establish a persistent carrier, preferring direct LAN endpoints and
    /// falling back to the relay only after transient direct failures.
    ///
    /// Note: `dial_carrier` does not consult the local [`RelayFence`]; use
    /// [`TransportClient::open_carrier`] or [`TransportClient::request`] for
    /// fence-coordinated access.
    ///
    /// Direct connection and handshake failures retain a bounded linear retry
    /// before relay fallback. A TLS alert received while dialing is not the
    /// journal's verdict (it checks the client certificate after this dial
    /// completes) and is retried like any handshake failure. A peer whose
    /// certificate is not the paired journal's is reported as
    /// [`TransportError::UnknownJournal`] unless another endpoint gives a more
    /// specific answer, and is kept in [`Self::unknown_journals`]. The journal's
    /// own verdict on this device arrives on the carrier, after this returns.
    ///
    /// # Errors
    ///
    /// Returns the last direct transport error when relay fallback is
    /// unavailable, or the terminal relay error after bounded relay attempts.
    #[expect(
        clippy::large_futures,
        reason = "the carrier dialing future keeps its established stack layout; callers in tests pin the size"
    )]
    pub async fn dial_carrier(&self) -> Result<DialedCarrier, TransportError> {
        match self.establish_carrier(None, CarrierPolicy::Legacy).await {
            Ok(carrier) => Ok(carrier),
            Err(CarrierOpenError::Transport(err)) => Err(err),
            Err(
                CarrierOpenError::RelayDisabled
                | CarrierOpenError::RelayRetired
                | CarrierOpenError::PublicationRejected
                | CarrierOpenError::PublicationIndeterminate,
            ) => unreachable!("legacy carrier policy never produces classified error variants"),
        }
    }

    /// Open a direct-or-relay carrier using local fence coordination,
    /// publication hooks, and an optional operation observer.
    ///
    /// # Errors
    ///
    /// Returns [`CarrierOpenError`] detailing transport, fence rejection,
    /// or publication failure.
    #[expect(
        clippy::large_futures,
        reason = "the carrier dialing future keeps its established stack layout; callers in tests pin the size"
    )]
    pub async fn open_carrier(
        &self,
        observer: Option<&crate::observe::OperationObserver>,
    ) -> Result<DialedCarrier, CarrierOpenError> {
        self.establish_carrier(observer, CarrierPolicy::Fenced)
            .await
    }

    /// Establish a direct-or-relay carrier according to this client's
    /// [`ClientDialPolicy`], returning route metadata and ordered attempt records.
    ///
    /// # Errors
    ///
    /// Returns [`DialFailureWithMeta`] with the terminal error, outer relay
    /// status/close codes (when observed), and all ordered attempt records.
    #[expect(
        clippy::large_futures,
        reason = "the carrier dialing future keeps its established stack layout"
    )]
    pub async fn dial_carrier_with_meta(
        &self,
    ) -> Result<(DialedCarrier, DialMeta), DialFailureWithMeta> {
        let mut attempts = Vec::new();
        let mut last_lan_err: Option<TransportError> = None;

        if self.dial_policy.allow_direct {
            match self
                .dial_direct_attempts(&mut attempts, None, self.dial_policy.allow_relay)
                .await
            {
                Ok((carrier, endpoint)) => {
                    return Ok((
                        carrier,
                        DialMeta {
                            route: crate::request::SelectedPath::Direct,
                            endpoint: Some(endpoint),
                            attempts,
                        },
                    ));
                }
                Err(lan_err) => {
                    let lan_unreachable = matches!(
                        lan_err,
                        TransportError::Tls(_)
                            | TransportError::UnknownJournal(_)
                            | TransportError::Io(_)
                            | TransportError::NoEndpoint
                    );
                    if !lan_unreachable || !self.dial_policy.allow_relay {
                        return Err(DialFailureWithMeta {
                            error: lan_err,
                            relay_close: None,
                            relay_status: None,
                            attempts,
                        });
                    }
                    last_lan_err = Some(lan_err);
                }
            }
        }

        if self.dial_policy.allow_relay {
            if self.relay_ineligible.load(Ordering::SeqCst) {
                return Err(DialFailureWithMeta {
                    error: last_lan_err.unwrap_or(TransportError::NoEndpoint),
                    relay_close: None,
                    relay_status: None,
                    attempts,
                });
            }
            if self.relay_eligible() {
                return self
                    .dial_relay_with_meta(None, CarrierPolicy::Legacy, attempts)
                    .await;
            }
        }

        Err(DialFailureWithMeta {
            error: last_lan_err.unwrap_or(TransportError::NoEndpoint),
            relay_close: None,
            relay_status: None,
            attempts,
        })
    }

    /// Dial direct endpoints only (never falling back to relay), returning route
    /// metadata and ordered attempt records. Used by background direct upgrade.
    ///
    /// # Errors
    ///
    /// Returns [`DialFailureWithMeta`] with the terminal direct error and attempts.
    pub async fn dial_direct_only_with_meta(
        &self,
    ) -> Result<(DialedCarrier, DialMeta), DialFailureWithMeta> {
        let mut attempts = Vec::new();
        match self.dial_direct_attempts(&mut attempts, None, false).await {
            Ok((carrier, endpoint)) => Ok((
                carrier,
                DialMeta {
                    route: crate::request::SelectedPath::Direct,
                    endpoint: Some(endpoint),
                    attempts,
                },
            )),
            Err(error) => Err(DialFailureWithMeta {
                error,
                relay_close: None,
                relay_status: None,
                attempts,
            }),
        }
    }

    async fn dial_direct_attempts(
        &self,
        attempts: &mut Vec<DialAttemptRecord>,
        observer: Option<&crate::observe::OperationObserver>,
        allow_relay: bool,
    ) -> Result<(DialedCarrier, String), TransportError> {
        let endpoints = self.endpoints();
        if endpoints.is_empty() {
            return Err(TransportError::NoEndpoint);
        }
        let deadline = (allow_relay
            && self.relay_eligible()
            && relay_fence_permit(self.publication.as_ref()).is_ok())
        .then(|| Instant::now() + DIRECT_BEFORE_RELAY);
        let mut last_err = None;
        for attempt in 0..self.dial_policy.max_direct_attempts {
            if attempt > 0 {
                let retry = Instant::now() + Duration::from_millis(250 * attempt as u64);
                if deadline.is_some_and(|end| retry >= end) {
                    break;
                }
                tokio::time::sleep_until(retry).await;
            }
            let mut batches = endpoints.chunks(DIRECT_BATCH);
            while let Some(batch) = batches.next() {
                // Reserve a share for later batches even if this entire batch stalls.
                let now = Instant::now();
                if deadline.is_some_and(|end| now >= end) {
                    return Err(
                        last_err.unwrap_or(TransportError::Io(std::io::ErrorKind::TimedOut.into()))
                    );
                }
                let until = deadline.map(|end| {
                    now + end.saturating_duration_since(now)
                        / u32::try_from(batches.len() + 1).unwrap_or(u32::MAX)
                });
                match self
                    .dial_direct_batch(batch, until, attempts, observer)
                    .await
                {
                    Ok(winner) => return Ok(winner),
                    Err(error) => last_err = Some(prefer_refusal(last_err, error)),
                }
            }
            if !matches!(
                last_err,
                Some(
                    TransportError::Tls(_)
                        | TransportError::UnknownJournal(_)
                        | TransportError::Io(_)
                )
            ) {
                break;
            }
        }
        Err(last_err.unwrap_or(TransportError::NoEndpoint))
    }

    async fn dial_direct_batch(
        &self,
        batch: &[EndpointAddr],
        deadline: Option<Instant>,
        attempts: &mut Vec<DialAttemptRecord>,
        observer: Option<&crate::observe::OperationObserver>,
    ) -> Result<(DialedCarrier, String), TransportError> {
        let start = Instant::now();
        let stagger = deadline.map_or(DIRECT_STAGGER, |end| {
            DIRECT_STAGGER.min(end.saturating_duration_since(start) / (2 * batch.len() as u32))
        });
        let mut pending = FuturesUnordered::new();
        for (index, endpoint) in batch.iter().enumerate() {
            pending.push(async move {
                if index > 0 {
                    tokio::time::sleep_until(start + stagger * index as u32).await;
                }
                note_dial_attempt(observer);
                let dial = dial_tls_with_options(
                    self.config.clone(),
                    &endpoint.host,
                    endpoint.port,
                    &self.dial_policy.dial_options,
                );
                let result = match deadline {
                    Some(end) => tokio::time::timeout_at(end, dial)
                        .await
                        .unwrap_or_else(|_| {
                            Err(TransportError::Io(std::io::ErrorKind::TimedOut.into()))
                        }),
                    None => dial.await,
                };
                (index, result)
            });
        }

        let mut failures = Vec::new();
        let mut winner = None;
        while let Some((index, result)) = pending.next().await {
            let endpoint = &batch[index];
            let address = crate::endpoint_address(&endpoint.host, endpoint.port);
            self.note_dial(Some(&address), result.as_ref().map(|_| ()));
            match result {
                Ok(stream) => {
                    winner = Some((
                        DialedCarrier {
                            stream: Box::new(stream),
                            kind: CarrierKind::Lan,
                        },
                        address,
                    ));
                    break;
                }
                Err(error) => failures.push((index, address, error)),
            }
        }
        drop(pending);
        // Failure ties follow endpoint order, independent of socket scheduling.
        failures.sort_unstable_by_key(|(index, ..)| *index);
        let mut last_err = None;
        for (_, address, error) in failures {
            attempts.push(DialAttemptRecord {
                ordinal: attempts.len(),
                route: "direct",
                endpoint: Some(address),
                phase: "dial",
                failure_class: Some(transport_error_code(&error)),
                alert_code: match &error {
                    TransportError::Io(io_err) => tls_alert_code(io_err),
                    _ => None,
                },
                relay_close: None,
                relay_status: None,
            });
            last_err = Some(prefer_refusal(last_err, error));
        }
        if let Some((carrier, address)) = winner {
            note_direct_success(observer);
            note_selected_path(observer, crate::request::SelectedPath::Direct);
            attempts.push(DialAttemptRecord {
                ordinal: attempts.len(),
                route: "direct",
                endpoint: Some(address.clone()),
                phase: "dial",
                failure_class: None,
                alert_code: None,
                relay_close: None,
                relay_status: None,
            });
            return Ok((carrier, address));
        }
        Err(last_err.unwrap_or(TransportError::NoEndpoint))
    }

    #[expect(
        clippy::too_many_lines,
        reason = "the relay carrier dial loop coordinates proactive refresh, loop fence checks, attempt tracking, and transient retry backoff"
    )]
    async fn dial_relay_with_meta(
        &self,
        observer: Option<&crate::observe::OperationObserver>,
        policy: CarrierPolicy,
        mut attempts: Vec<DialAttemptRecord>,
    ) -> Result<(DialedCarrier, DialMeta), DialFailureWithMeta> {
        let Some((origin, mut token_arc)) = self.snapshot_relay() else {
            return Err(DialFailureWithMeta {
                error: TransportError::NoEndpoint,
                relay_close: None,
                relay_status: None,
                attempts,
            });
        };
        if self.dial_policy.strict_https_relay
            && let Err(e) = spl_core::pairlink::canonicalize_strict_https_origin(&origin)
        {
            return Err(DialFailureWithMeta {
                error: TransportError::PairLink(format!("relay origin: {e}")),
                relay_close: None,
                relay_status: None,
                attempts,
            });
        }
        let instance_id = &self.credential.instance_id;
        let Some(current) = Self::read_token_zeroizing(&token_arc).await else {
            return Err(DialFailureWithMeta {
                error: TransportError::NoEndpoint,
                relay_close: None,
                relay_status: None,
                attempts,
            });
        };
        if self.dial_policy.auto_refresh && token_should_refresh(&current, now_secs()) {
            #[expect(
                clippy::large_futures,
                reason = "the copied transport future keeps its established stack layout; this site goes red if a later refactor shrinks it"
            )]
            let refresh = self.refresh_if_current(&origin, &token_arc, &current).await;
            match refresh {
                RefreshAction::Terminal => {
                    return Err(DialFailureWithMeta {
                        error: TransportError::Relay(RelayError::Unauthorized),
                        relay_close: None,
                        relay_status: None,
                        attempts,
                    });
                }
                RefreshAction::Redial
                    if !self.sync_same_origin_token_arc(&origin, &mut token_arc) =>
                {
                    return Err(DialFailureWithMeta {
                        error: TransportError::NoEndpoint,
                        relay_close: None,
                        relay_status: None,
                        attempts,
                    });
                }
                _ => {}
            }
        }
        drop(current);

        let max_attempts = self.dial_policy.max_relay_attempts.max(1);
        let mut reactive_refreshed = false;
        let mut transient_attempt = 0usize;
        loop {
            if policy == CarrierPolicy::Fenced
                && let Err(permit) = relay_fence_permit(self.publication.as_ref())
            {
                let _ = permit;
                return Err(DialFailureWithMeta {
                    error: TransportError::NoEndpoint,
                    relay_close: None,
                    relay_status: None,
                    attempts,
                });
            }

            note_dial_attempt(observer);
            let Some(token) = Self::read_token_zeroizing(&token_arc).await else {
                return Err(DialFailureWithMeta {
                    error: TransportError::NoEndpoint,
                    relay_close: None,
                    relay_status: None,
                    attempts,
                });
            };
            let dialed = dial_relay_carrier_with_options(
                self.config.clone(),
                &origin,
                instance_id,
                &token,
                self.dial_policy.strict_https_relay,
                &self.dial_policy.dial_options,
            )
            .await;
            self.note_dial(
                None,
                match &dialed {
                    Ok(_) => Ok(()),
                    Err(err) => Err(&err.error),
                },
            );
            let ordinal = attempts.len();
            match dialed {
                Ok(carrier) => {
                    note_relay_success(observer);
                    note_selected_path(observer, crate::request::SelectedPath::Relay);
                    attempts.push(DialAttemptRecord {
                        ordinal,
                        route: "relay",
                        endpoint: Some(origin.clone()),
                        phase: "dial",
                        failure_class: None,
                        alert_code: None,
                        relay_close: None,
                        relay_status: None,
                    });
                    return Ok((
                        DialedCarrier {
                            stream: Box::new(carrier.stream),
                            kind: CarrierKind::Relay {
                                termination: carrier.termination,
                            },
                        },
                        DialMeta {
                            route: crate::request::SelectedPath::Relay,
                            endpoint: Some(origin),
                            attempts,
                        },
                    ));
                }
                Err(dial_err) => {
                    attempts.push(DialAttemptRecord {
                        ordinal,
                        route: "relay",
                        endpoint: Some(origin.clone()),
                        phase: "dial",
                        failure_class: Some(transport_error_code(&dial_err.error)),
                        alert_code: None,
                        relay_close: dial_err.close_code,
                        relay_status: dial_err.upgrade_status,
                    });
                    match dial_err.error {
                        TransportError::Relay(RelayError::Unauthorized)
                            if self.dial_policy.auto_refresh && !reactive_refreshed =>
                        {
                            reactive_refreshed = true;
                            #[expect(
                                clippy::large_futures,
                                reason = "the copied transport future keeps its established stack layout"
                            )]
                            let refresh =
                                self.refresh_if_current(&origin, &token_arc, &token).await;
                            if !matches!(refresh, RefreshAction::Redial) {
                                return Err(DialFailureWithMeta {
                                    error: TransportError::Relay(RelayError::Unauthorized),
                                    relay_close: dial_err.close_code,
                                    relay_status: dial_err.upgrade_status,
                                    attempts,
                                });
                            }
                            if !self.sync_same_origin_token_arc(&origin, &mut token_arc) {
                                return Err(DialFailureWithMeta {
                                    error: TransportError::NoEndpoint,
                                    relay_close: dial_err.close_code,
                                    relay_status: dial_err.upgrade_status,
                                    attempts,
                                });
                            }
                        }
                        error if relay_fault_is_transient_err(&error) => {
                            transient_attempt += 1;
                            if transient_attempt >= max_attempts {
                                return Err(DialFailureWithMeta {
                                    error,
                                    relay_close: dial_err.close_code,
                                    relay_status: dial_err.upgrade_status,
                                    attempts,
                                });
                            }
                            tokio::time::sleep(Duration::from_millis(
                                250 * transient_attempt as u64,
                            ))
                            .await;
                        }
                        error => {
                            return Err(DialFailureWithMeta {
                                error,
                                relay_close: dial_err.close_code,
                                relay_status: dial_err.upgrade_status,
                                attempts,
                            });
                        }
                    }
                }
            }
        }
    }

    pub(crate) async fn establish_carrier(
        &self,
        observer: Option<&crate::observe::OperationObserver>,
        policy: CarrierPolicy,
    ) -> Result<DialedCarrier, CarrierOpenError> {
        let mut last_err: Option<TransportError> = None;
        if self.dial_policy.allow_direct {
            let mut attempts = Vec::new();
            match self
                .dial_direct_attempts(&mut attempts, observer, self.dial_policy.allow_relay)
                .await
            {
                Ok((carrier, _)) => return Ok(carrier),
                Err(error) => last_err = Some(error),
            }
        }

        let lan_err = last_err.unwrap_or(TransportError::NoEndpoint);
        let lan_unreachable = matches!(
            lan_err,
            TransportError::Tls(_)
                | TransportError::UnknownJournal(_)
                | TransportError::Io(_)
                | TransportError::NoEndpoint
        );
        if !lan_unreachable {
            return Err(CarrierOpenError::Transport(lan_err));
        }

        if self.relay_ineligible.load(Ordering::SeqCst) {
            if policy == CarrierPolicy::Fenced {
                return Err(CarrierOpenError::PublicationIndeterminate);
            }
            return Err(CarrierOpenError::Transport(lan_err));
        }

        if self.dial_policy.allow_relay && self.relay_eligible() {
            if policy == CarrierPolicy::Fenced {
                relay_fence_permit(self.publication.as_ref()).map_err(map_fence_permit)?;
            }

            #[expect(
                clippy::large_futures,
                reason = "the copied transport future keeps its established stack layout; this site goes red if a later refactor shrinks it"
            )]
            let relay = self.dial_carrier_over_relay(observer, policy).await;
            return relay;
        }
        Err(CarrierOpenError::Transport(lan_err))
    }

    pub(crate) fn relay_eligible(&self) -> bool {
        let relay = self
            .live_relay
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        relay.origin.is_some()
            && relay.token.is_some()
            && !self.relay_ineligible.load(Ordering::Acquire)
    }

    pub(crate) fn snapshot_relay(&self) -> Option<(String, TokenArcGuard)> {
        let relay = self
            .live_relay
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Some((relay.origin.clone()?, relay.token.clone()?))
    }

    pub(crate) async fn read_token_zeroizing(arc: &TokenArcGuard) -> Option<Zeroizing<String>> {
        let guard = arc.as_arc().lock().await;
        if guard.is_empty() {
            return None;
        }
        Some(Zeroizing::new(guard.clone()))
    }

    fn is_current_token_arc(&self, token_mutex: &TokenArcGuard) -> bool {
        is_current_token_arc_in(&self.live_relay, token_mutex)
    }

    fn stale_arc_action(&self, origin: &str, token_mutex: &TokenArcGuard) -> RefreshAction {
        stale_arc_action_in(&self.live_relay, origin, token_mutex)
    }

    pub(crate) fn sync_same_origin_token_arc(
        &self,
        origin: &str,
        token_arc: &mut TokenArcGuard,
    ) -> bool {
        if self.is_current_token_arc(token_arc) {
            return true;
        }
        if let Some((live_origin, live_arc)) = self.snapshot_relay()
            && live_origin == origin
        {
            *token_arc = live_arc;
            true
        } else {
            false
        }
    }

    fn persist_token(&self, token: &str, expires_at: i64) {
        if let Some(persist) = &self.token_persist {
            persist(token, expires_at);
        }
    }

    #[expect(
        clippy::too_many_lines,
        reason = "serialized token refresh coordinates origin-bound staleness checks, fence publication, and zeroizing replacement"
    )]
    pub(crate) async fn refresh_if_current(
        &self,
        origin: &str,
        token_mutex: &TokenArcGuard,
        expected: &str,
    ) -> RefreshAction {
        if !self.is_current_token_arc(token_mutex) {
            return self.stale_arc_action(origin, token_mutex);
        }
        let refresh_guard = self.refresh_lock.clone().lock_owned().await;
        if !self.is_current_token_arc(token_mutex) {
            return self.stale_arc_action(origin, token_mutex);
        }
        {
            let guard = token_mutex.as_arc().lock().await;
            if guard.is_empty() {
                return self.stale_arc_action(origin, token_mutex);
            }
            if guard.as_str() != expected {
                return RefreshAction::Redial;
            }
        }
        #[expect(
            clippy::large_futures,
            reason = "the copied transport future keeps its established stack layout; this site goes red if a later refactor shrinks it"
        )]
        let refresh = match refresh_device_token_with_options(
            origin,
            expected,
            self.dial_policy.strict_https_relay,
            &self.dial_policy.dial_options,
        )
        .await
        {
            Ok(outcome) => outcome,
            Err(_) => RefreshOutcome::TransientError,
        };
        match refresh {
            RefreshOutcome::Refreshed {
                mut device_token,
                expires_at,
            } => {
                if !self.is_current_token_arc(token_mutex) {
                    device_token.zeroize();
                    return self.stale_arc_action(origin, token_mutex);
                }
                if let Some(pub_cfg) = &self.publication {
                    let pub_cfg = pub_cfg.clone();
                    let mut old_token = expected.to_string();
                    let mut new_token = std::mem::take(&mut device_token);
                    let mutex_clone = token_mutex.clone();
                    let live_relay_clone = self.live_relay.clone();
                    let origin_owned = origin.to_string();
                    let ineligible_flag = self.relay_ineligible.clone();
                    let blocking_task = tokio::task::spawn_blocking(move || {
                        let _guard = refresh_guard;
                        let mut action = RefreshAction::Terminal;
                        let fence = pub_cfg.fence.as_deref();
                        let mut publish = || {
                            if !is_current_token_arc_in(&live_relay_clone, &mutex_clone) {
                                action = stale_arc_action_in(
                                    &live_relay_clone,
                                    &origin_owned,
                                    &mutex_clone,
                                );
                                return;
                            }
                            if let Some(f) = fence {
                                let permit = f.permit(pub_cfg.incarnation);
                                if permit != RelayPermit::Allow {
                                    action = RefreshAction::FenceDenied(permit);
                                    return;
                                }
                            }
                            let ctx = TokenCommitContext {
                                token: &new_token,
                                expires_at,
                                previous_token: &old_token,
                                incarnation: pub_cfg.incarnation,
                            };
                            let commit = pub_cfg.transaction.commit(ctx);
                            match commit {
                                TokenCommit::Unchanged => {
                                    action = RefreshAction::Rejected;
                                }
                                TokenCommit::Indeterminate => {
                                    ineligible_flag.store(true, Ordering::Release);
                                    action = RefreshAction::Indeterminate;
                                }
                                TokenCommit::Committed { .. } => {
                                    let mut g = mutex_clone.as_arc().blocking_lock();
                                    if is_current_token_arc_in(&live_relay_clone, &mutex_clone)
                                        && g.as_str() == old_token
                                    {
                                        let mut replaced =
                                            std::mem::replace(&mut *g, new_token.clone());
                                        replaced.zeroize();
                                        action = RefreshAction::Redial;
                                    } else {
                                        action = stale_arc_action_in(
                                            &live_relay_clone,
                                            &origin_owned,
                                            &mutex_clone,
                                        );
                                    }
                                }
                            }
                        };
                        if let Some(f) = fence {
                            f.with_publication(&mut publish);
                        } else {
                            publish();
                        }
                        old_token.zeroize();
                        new_token.zeroize();
                        action
                    });
                    blocking_task.await.unwrap_or(RefreshAction::Indeterminate)
                } else {
                    let mut guard = token_mutex.as_arc().lock().await;
                    if !self.is_current_token_arc(token_mutex) {
                        drop(guard);
                        device_token.zeroize();
                        return self.stale_arc_action(origin, token_mutex);
                    }
                    if guard.as_str() != expected {
                        drop(guard);
                        device_token.zeroize();
                        return RefreshAction::Redial;
                    }
                    let mut replaced = std::mem::replace(&mut *guard, device_token.clone());
                    replaced.zeroize();
                    drop(guard);
                    self.persist_token(&device_token, expires_at);
                    device_token.zeroize();
                    drop(refresh_guard);
                    RefreshAction::Redial
                }
            }
            RefreshOutcome::ReconnectNeeded => {
                if self.is_current_token_arc(token_mutex) {
                    RefreshAction::Terminal
                } else {
                    self.stale_arc_action(origin, token_mutex)
                }
            }
            RefreshOutcome::TransientError => {
                if self.is_current_token_arc(token_mutex) {
                    RefreshAction::Transient
                } else {
                    self.stale_arc_action(origin, token_mutex)
                }
            }
        }
    }

    #[expect(
        clippy::too_many_lines,
        reason = "the relay carrier dial loop coordinates proactive refresh, loop fence checks, observer recording, and transient retry backoff"
    )]
    async fn dial_carrier_over_relay(
        &self,
        observer: Option<&crate::observe::OperationObserver>,
        policy: CarrierPolicy,
    ) -> Result<DialedCarrier, CarrierOpenError> {
        let (origin, mut token_arc) = self
            .snapshot_relay()
            .ok_or(CarrierOpenError::Transport(TransportError::NoEndpoint))?;
        let instance_id = &self.credential.instance_id;
        let current = Self::read_token_zeroizing(&token_arc)
            .await
            .ok_or(CarrierOpenError::Transport(TransportError::NoEndpoint))?;
        if self.dial_policy.auto_refresh && token_should_refresh(&current, now_secs()) {
            #[expect(
                clippy::large_futures,
                reason = "the copied transport future keeps its established stack layout; this site goes red if a later refactor shrinks it"
            )]
            let refresh = self.refresh_if_current(&origin, &token_arc, &current).await;
            match policy {
                CarrierPolicy::Legacy => match refresh {
                    RefreshAction::Redial => {
                        if !self.sync_same_origin_token_arc(&origin, &mut token_arc) {
                            return Err(CarrierOpenError::Transport(TransportError::NoEndpoint));
                        }
                    }
                    RefreshAction::Terminal => {
                        return Err(CarrierOpenError::Transport(TransportError::Relay(
                            RelayError::Unauthorized,
                        )));
                    }
                    _ => {}
                },
                CarrierPolicy::Fenced => match refresh {
                    RefreshAction::Redial => {
                        if !self.sync_same_origin_token_arc(&origin, &mut token_arc) {
                            return Err(CarrierOpenError::Transport(TransportError::NoEndpoint));
                        }
                    }
                    RefreshAction::Transient => {}
                    RefreshAction::Terminal => {
                        return Err(CarrierOpenError::Transport(TransportError::Relay(
                            RelayError::Unauthorized,
                        )));
                    }
                    RefreshAction::Rejected => {
                        return Err(CarrierOpenError::PublicationRejected);
                    }
                    RefreshAction::Indeterminate => {
                        return Err(CarrierOpenError::PublicationIndeterminate);
                    }
                    RefreshAction::FenceDenied(permit) => {
                        return Err(map_fence_permit(permit));
                    }
                },
            }
        }
        drop(current);

        let max_attempts = self.dial_policy.max_relay_attempts.max(1);
        let mut reactive_refreshed = false;
        let mut transient_attempt = 0usize;
        loop {
            if policy == CarrierPolicy::Fenced {
                relay_fence_permit(self.publication.as_ref()).map_err(map_fence_permit)?;
            }

            note_dial_attempt(observer);

            let token = Self::read_token_zeroizing(&token_arc)
                .await
                .ok_or(CarrierOpenError::Transport(TransportError::NoEndpoint))?;
            let dialed = dial_relay_carrier_with_options(
                self.config.clone(),
                &origin,
                instance_id,
                &token,
                self.dial_policy.strict_https_relay,
                &self.dial_policy.dial_options,
            )
            .await
            .map_err(|err| err.error);
            self.note_dial(None, dialed.as_ref().map(|_| ()));
            match dialed {
                Ok(carrier) => {
                    note_relay_success(observer);
                    note_selected_path(observer, crate::request::SelectedPath::Relay);
                    return Ok(DialedCarrier {
                        stream: Box::new(carrier.stream),
                        kind: CarrierKind::Relay {
                            termination: carrier.termination,
                        },
                    });
                }
                Err(TransportError::Relay(RelayError::Unauthorized)) => {
                    if !self.dial_policy.auto_refresh || reactive_refreshed {
                        return Err(CarrierOpenError::Transport(TransportError::Relay(
                            RelayError::Unauthorized,
                        )));
                    }
                    reactive_refreshed = true;
                    #[expect(
                        clippy::large_futures,
                        reason = "the copied transport future keeps its established stack layout; this site goes red if a later refactor shrinks it"
                    )]
                    let refresh = self.refresh_if_current(&origin, &token_arc, &token).await;
                    match policy {
                        CarrierPolicy::Legacy => match refresh {
                            RefreshAction::Redial => {
                                if !self.sync_same_origin_token_arc(&origin, &mut token_arc) {
                                    return Err(CarrierOpenError::Transport(
                                        TransportError::NoEndpoint,
                                    ));
                                }
                            }
                            RefreshAction::Terminal
                            | RefreshAction::Transient
                            | RefreshAction::Rejected
                            | RefreshAction::Indeterminate
                            | RefreshAction::FenceDenied(_) => {
                                return Err(CarrierOpenError::Transport(TransportError::Relay(
                                    RelayError::Unauthorized,
                                )));
                            }
                        },
                        CarrierPolicy::Fenced => match refresh {
                            RefreshAction::Redial => {
                                if !self.sync_same_origin_token_arc(&origin, &mut token_arc) {
                                    return Err(CarrierOpenError::Transport(
                                        TransportError::NoEndpoint,
                                    ));
                                }
                            }
                            RefreshAction::Terminal | RefreshAction::Transient => {
                                return Err(CarrierOpenError::Transport(TransportError::Relay(
                                    RelayError::Unauthorized,
                                )));
                            }
                            RefreshAction::Rejected => {
                                return Err(CarrierOpenError::PublicationRejected);
                            }
                            RefreshAction::Indeterminate => {
                                return Err(CarrierOpenError::PublicationIndeterminate);
                            }
                            RefreshAction::FenceDenied(permit) => {
                                return Err(map_fence_permit(permit));
                            }
                        },
                    }
                }
                Err(error) if relay_fault_is_transient_err(&error) => {
                    transient_attempt += 1;
                    if transient_attempt >= max_attempts {
                        return Err(CarrierOpenError::Transport(error));
                    }
                    tokio::time::sleep(Duration::from_millis(250 * transient_attempt as u64)).await;
                }
                Err(error) => return Err(CarrierOpenError::Transport(error)),
            }
        }
    }
}

fn token_should_refresh(token: &str, now_secs: i64) -> bool {
    #[expect(
        clippy::map_unwrap_or,
        reason = "the copied token predicate keeps the optional decode and false fallback explicit"
    )]
    spl_core::jwt::decode_unverified_claims(token)
        .map(|claims| spl_core::jwt::should_refresh(&claims, now_secs))
        .unwrap_or(false)
}

pub(crate) fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| {
            #[expect(
                clippy::cast_possible_wrap,
                reason = "the source transport preserves its signed Unix-time representation"
            )]
            let seconds = duration.as_secs() as i64;
            seconds
        })
}

pub(crate) fn relay_fault_is_transient_err(error: &TransportError) -> bool {
    matches!(error, TransportError::Relay(relay) if relay.is_transient())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    use rcgen::{CertificateParams, KeyPair, PKCS_ECDSA_P256_SHA256};
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio::sync::oneshot;
    use tokio_rustls::TlsAcceptor;

    use crate::credential::EndpointAddr;

    fn test_client(endpoints: Vec<EndpointAddr>) -> TransportClient {
        test_client_inner(endpoints, None, None)
    }

    fn test_client_with_relay(
        endpoints: Vec<EndpointAddr>,
        relay_origin: String,
        token: String,
    ) -> TransportClient {
        test_client_inner(endpoints, Some(relay_origin), Some(token))
    }

    fn test_client_inner(
        endpoints: Vec<EndpointAddr>,
        relay_origin: Option<String>,
        token: Option<String>,
    ) -> TransportClient {
        let token_arc = token.map(TokenArcGuard::new);
        TransportClient {
            credential: Credential {
                client_key_pem: String::new(),
                client_cert_pem: String::new(),
                ca_chain_pem: Vec::new(),
                ca_fp_prefix: Vec::new(),
                instance_id: "test-instance".into(),
                home_label: "Test".into(),
                endpoints: endpoints.clone(),
                home_attestation: None,
                local_endpoints: None,
                relay_origin: relay_origin.clone(),
                device_token: None,
                device_token_expires_at: None,
            },
            config: Arc::new(tls::trust_all_pairing_config().unwrap()),
            endpoints: Arc::new(RwLock::new(endpoints)),
            live_relay: Arc::new(RwLock::new(LiveRelayState {
                origin: relay_origin,
                token: token_arc,
            })),
            dial_policy: ClientDialPolicy::default(),
            refresh_lock: Arc::new(tokio::sync::Mutex::new(())),
            token_persist: None,
            publication: None,
            relay_ineligible: Arc::new(AtomicBool::new(false)),
            unknown_journals: Arc::default(),
        }
    }

    async fn scripted_alert_listener(
        description: u8,
    ) -> (EndpointAddr, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let endpoint = EndpointAddr {
            host: "127.0.0.1".into(),
            port: listener.local_addr().unwrap().port(),
        };
        let task = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut header = [0u8; 5];
            stream.read_exact(&mut header).await.unwrap();
            let mut hello = vec![0u8; u16::from_be_bytes([header[3], header[4]]) as usize];
            stream.read_exact(&mut hello).await.unwrap();
            stream
                .write_all(&[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, description])
                .await
                .unwrap();
            stream.flush().await.unwrap();
        });
        (endpoint, task)
    }

    async fn healthy_tls_listener() -> (EndpointAddr, oneshot::Receiver<()>) {
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let certificate = CertificateParams::new(vec!["spl.local".into()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        let config = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(certificate.der().to_vec())],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
        )
        .unwrap();
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let endpoint = EndpointAddr {
            host: "127.0.0.1".into(),
            port: listener.local_addr().unwrap().port(),
        };
        let (accepted_tx, accepted_rx) = oneshot::channel();
        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            TlsAcceptor::from(Arc::new(config))
                .accept(stream)
                .await
                .unwrap();
            let _ = accepted_tx.send(());
        });
        (endpoint, accepted_rx)
    }

    #[test]
    fn relay_fault_is_transient_truth_table() {
        for err in [
            RelayError::HomeOffline,
            RelayError::Abnormal,
            RelayError::Overflow,
            RelayError::Stalled,
        ] {
            assert!(err.is_transient(), "{err:?} should retry");
        }
        for err in [
            RelayError::Unauthorized,
            RelayError::Unpaid,
            RelayError::UnknownInstance,
            RelayError::PairWindowClosed,
            RelayError::UpgradeRejected,
            RelayError::HomeListenConnection,
            RelayError::HomeRelayConfiguration,
            RelayError::HomeTunnelRejected(503),
        ] {
            assert!(!err.is_transient(), "{err:?} should stop");
        }
    }

    // A TLS 1.3 journal checks the client certificate after the client's handshake completes, so
    // an alert received while dialing comes from a peer that has not proven it is the journal and
    // is never its verdict. This covers only that such an alert does not end the dial: the healthy
    // second endpoint is still reached. `a_dial_time_alert_is_an_unclassified_tls_error` covers
    // its classification.
    #[tokio::test]
    async fn dial_time_alerts_are_not_verdicts() {
        for description in [49, 46, 80, 200] {
            let (first, first_task) = scripted_alert_listener(description).await;
            let (second, accepted) = healthy_tls_listener().await;
            let client = test_client(vec![first, second]);

            let carrier = client.dial_carrier().await.unwrap();
            drop(carrier);
            first_task.await.unwrap();
            accepted.await.unwrap();
        }
    }

    // A peer whose certificate does not chain to the pinned CA, such as a journal that
    // regenerated its CA or another journal at a saved address, is named with its address and
    // journal ID. Falsified by leaving pin failures as a generic `Tls(String)`.
    #[tokio::test]
    async fn a_peer_that_is_not_the_journal_is_an_unknown_journal() {
        let (endpoint, _accepted) = healthy_tls_listener().await;
        let config = Arc::new(tls::pairing_config(&[0xAA; 16]).unwrap());
        match crate::connection::dial_tls(config, &endpoint.host, endpoint.port).await {
            Err(TransportError::UnknownJournal(unknown)) => {
                assert_eq!(
                    unknown.address,
                    Some(format!("127.0.0.1:{}", endpoint.port))
                );
                assert!(unknown.jid.is_some());
            }
            Err(other) => panic!("expected an unknown journal, got {other:?}"),
            Ok(_) => panic!("expected an unknown journal, got a connection"),
        }
    }

    // Falsified by classifying dial-time alerts: a peer that has not authenticated could then
    // unpair the device (49) or advance its refusal count.
    #[tokio::test]
    async fn a_dial_time_alert_is_an_unclassified_tls_error() {
        for description in [49, 46, 80, 48, 200] {
            let (endpoint, task) = scripted_alert_listener(description).await;
            let config = Arc::new(tls::trust_all_pairing_config().unwrap());
            assert!(
                matches!(
                    crate::connection::dial_tls(config, &endpoint.host, endpoint.port).await,
                    Err(TransportError::Tls(_))
                ),
                "alert {description}"
            );
            task.await.unwrap();
        }
    }

    fn test_ca() -> (rcgen::Certificate, KeyPair) {
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params.key_usages.push(rcgen::KeyUsagePurpose::KeyCertSign);
        params
            .key_usages
            .push(rcgen::KeyUsagePurpose::DigitalSignature);
        (params.self_signed(&key).unwrap(), key)
    }

    /// A server leaf signed by `ca`, valid now unless `expired`.
    fn test_leaf(
        ca: &rcgen::Certificate,
        ca_key: &KeyPair,
        expired: bool,
    ) -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let mut params = CertificateParams::new(vec!["spl.local".into()]).unwrap();
        params
            .extended_key_usages
            .push(rcgen::ExtendedKeyUsagePurpose::ServerAuth);
        if expired {
            params.not_before = rcgen::date_time_ymd(2001, 1, 1);
            params.not_after = rcgen::date_time_ymd(2002, 1, 1);
        }
        let leaf = params.signed_by(&key, ca, ca_key).unwrap();
        (
            CertificateDer::from(leaf.der().to_vec()),
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
        )
    }

    /// A listener presenting `chain` once.
    async fn chain_listener(
        chain: Vec<CertificateDer<'static>>,
        key: PrivateKeyDer<'static>,
    ) -> EndpointAddr {
        let config = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(chain, key)
        .unwrap();
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let endpoint = EndpointAddr {
            host: "127.0.0.1".into(),
            port: listener.local_addr().unwrap().port(),
        };
        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let _ = TlsAcceptor::from(Arc::new(config)).accept(stream).await;
        });
        endpoint
    }

    // The paired journal's own certificate outside its dates (or a client clock that is off) is a
    // failure to connect, not another journal. Falsified by attributing every failed binding to
    // another peer: the owner is told a different journal holds their journal's address.
    #[tokio::test]
    async fn the_paired_journals_expired_certificate_is_not_an_unknown_journal() {
        let (ca, ca_key) = test_ca();
        let ca_der = CertificateDer::from(ca.der().to_vec());
        let pin = spl_core::ca::sha256(ca_der.as_ref())[..16].to_vec();
        let (leaf, key) = test_leaf(&ca, &ca_key, true);
        let endpoint = chain_listener(vec![leaf, ca_der.clone()], key).await;
        let mut client = test_client(vec![endpoint.clone()]);
        client.config = Arc::new(tls::pairing_config(&pin).unwrap());
        let dialed =
            crate::connection::dial_tls(client.config.clone(), &endpoint.host, endpoint.port).await;
        client.note_dial(
            Some(&crate::endpoint_address(&endpoint.host, endpoint.port)),
            dialed.as_ref().map(|_| ()),
        );
        assert!(
            matches!(dialed, Err(TransportError::Tls(_))),
            "{:?}",
            dialed.err()
        );
        assert_eq!(client.unknown_journals(), Vec::new());

        // The same CA with a certificate it never signed is not the paired journal.
        let (other, other_key) = test_ca();
        let (foreign_leaf, foreign_key) = test_leaf(&other, &other_key, false);
        let endpoint = chain_listener(vec![foreign_leaf, ca_der], foreign_key).await;
        let config = Arc::new(tls::pairing_config(&pin).unwrap());
        match crate::connection::dial_tls(config, &endpoint.host, endpoint.port).await {
            Err(TransportError::UnknownJournal(unknown)) => assert_eq!(unknown.jid, None),
            Err(other) => panic!("expected an unknown journal, got {other:?}"),
            Ok(_) => panic!("expected an unknown journal, got a connection"),
        }
    }

    // Falsified by reading the peer's identity from its leaf rather than its CA: the reported
    // journal ID is not the one the relay and pairing use.
    #[tokio::test]
    async fn an_unknown_journal_is_named_by_its_ca() {
        let (ca, ca_key) = test_ca();
        let ca_der = CertificateDer::from(ca.der().to_vec());
        let expected = spl_core::relay_window::jid_from_spki(
            &spl_core::ca::extract_spki_der(ca_der.as_ref()).unwrap(),
        )
        .unwrap();
        let (leaf, key) = test_leaf(&ca, &ca_key, false);
        let endpoint = chain_listener(vec![leaf, ca_der], key).await;
        let config = Arc::new(tls::pairing_config(&[0xAA; 16]).unwrap());
        match crate::connection::dial_tls(config, &endpoint.host, endpoint.port).await {
            Err(TransportError::UnknownJournal(unknown)) => {
                assert_eq!(unknown.jid, Some(expected));
            }
            Err(other) => panic!("expected an unknown journal, got {other:?}"),
            Ok(_) => panic!("expected an unknown journal, got a connection"),
        }
    }

    // Falsified by keeping only the last endpoint's error: the closed second endpoint hides the
    // first endpoint's unknown journal and the dial reports an outage.
    #[tokio::test]
    async fn an_unknown_journal_is_not_hidden_by_a_later_unreachable_endpoint() {
        let (refusing, _accepted) = healthy_tls_listener().await;
        let closed = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let closed_endpoint = EndpointAddr {
            host: "127.0.0.1".into(),
            port: closed.local_addr().unwrap().port(),
        };
        drop(closed);
        let mut client = test_client(vec![refusing, closed_endpoint]);
        client.config = Arc::new(tls::pairing_config(&[0xAA; 16]).unwrap());

        assert!(matches!(
            client.dial_carrier().await,
            Err(TransportError::UnknownJournal(_))
        ));
        assert_eq!(client.unknown_journals().len(), 1);
    }

    #[tokio::test]
    async fn a_closed_endpoint_is_not_a_refusal() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let config = Arc::new(tls::trust_all_pairing_config().unwrap());
        assert!(matches!(
            crate::connection::dial_tls(config, "127.0.0.1", port).await,
            Err(TransportError::Io(_))
        ));
    }

    // Falsified by trusting dial-time 49 or 46: the client stops before the relay is tried.
    #[tokio::test]
    async fn a_dial_time_alert_does_not_keep_the_client_off_the_relay() {
        for description in [49, 46] {
            let (first, first_task) = scripted_alert_listener(description).await;
            let relay = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
            let relay_origin = format!("http://{}", relay.local_addr().unwrap());
            let (relay_accept_tx, relay_accept_rx) = oneshot::channel();
            let relay_task = tokio::spawn(async move {
                let (stream, _) = relay.accept().await.unwrap();
                drop(stream);
                let _ = relay_accept_tx.send(());
            });
            let client = test_client_with_relay(vec![first], relay_origin, "test-token".into());

            let result = client.dial_carrier().await;
            assert!(
                !matches!(
                    result,
                    Err(TransportError::TlsAccessDenied | TransportError::TlsCertificateUnknown)
                ),
                "alert {description}"
            );
            first_task.await.unwrap();
            tokio::time::timeout(Duration::from_secs(10), relay_accept_rx)
                .await
                .expect("relay reached")
                .unwrap();
            relay_task.abort();
        }
    }

    // The fenced path does not end on a dial-time alert either; classification is covered above.
    #[tokio::test]
    async fn open_carrier_dial_time_alerts_are_not_verdicts() {
        for description in [49, 46, 80, 200] {
            let (first, first_task) = scripted_alert_listener(description).await;
            let (second, accepted) = healthy_tls_listener().await;
            let client = test_client(vec![first, second]);

            let carrier = client.open_carrier(None).await.unwrap();
            drop(carrier);
            first_task.await.unwrap();
            accepted.await.unwrap();
        }
    }

    fn test_credential(
        endpoints: Vec<EndpointAddr>,
        relay_origin: Option<String>,
        device_token: Option<String>,
    ) -> Credential {
        let (ca, ca_key) = test_ca();
        let ca_der = CertificateDer::from(ca.der().to_vec());
        let ca_fp_prefix = spl_core::ca::sha256(ca_der.as_ref())[..16].to_vec();
        let cli_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let cli_params = rcgen::CertificateParams::new(vec!["dev".to_string()]).unwrap();
        let cli_cert = cli_params.signed_by(&cli_key, &ca, &ca_key).unwrap();
        Credential {
            client_key_pem: cli_key.serialize_pem(),
            client_cert_pem: cli_cert.pem(),
            ca_chain_pem: vec![ca.pem()],
            ca_fp_prefix,
            instance_id: "12345678-1234-5678-1234-567812345678".into(),
            home_label: "Test".into(),
            endpoints,
            home_attestation: None,
            local_endpoints: None,
            relay_origin,
            device_token,
            device_token_expires_at: None,
        }
    }

    #[tokio::test]
    async fn build_drains_credential_secrets_and_update_relay_wipes_superseded_token() {
        let cred = test_credential(
            vec![EndpointAddr {
                host: "127.0.0.1".into(),
                port: 7657,
            }],
            Some("https://link.solstone.app".into()),
            Some("initial-secret-token".into()),
        );
        let mut cred_with_attest = cred;
        cred_with_attest.home_attestation = Some("initial-home-attestation".into());
        let client = TransportClient::new_with_policy(
            cred_with_attest,
            None,
            ClientDialPolicy {
                strict_https_relay: true,
                ..ClientDialPolicy::default()
            },
        )
        .unwrap();

        // Retained credential secrets were drained/wiped immediately on build().
        assert!(client.credential.client_key_pem.is_empty());
        assert!(client.credential.device_token.is_none());
        assert!(client.credential.home_attestation.is_none());

        // `live_token_mutex_for_test()` keeps its exact `Option<Arc<tokio::sync::Mutex<String>>>` type.
        let tok_mutex: Arc<tokio::sync::Mutex<String>> =
            client.live_token_mutex_for_test().unwrap();
        assert_eq!(tok_mutex.lock().await.as_str(), "initial-secret-token");

        // Strict HTTPS update rejects http:// without mutating prior origin or token.
        let err = client
            .update_relay(
                Some("http://insecure.example".into()),
                Some("rejected-token".into()),
            )
            .await
            .unwrap_err();
        assert!(matches!(err, TransportError::PairLink(_)));
        assert_eq!(
            client.relay_origin().as_deref(),
            Some("https://link.solstone.app")
        );
        assert_eq!(tok_mutex.lock().await.as_str(), "initial-secret-token");

        // Valid HTTPS update to a new origin canonicalizes origin, wipes the
        // superseded origin's token Arc, and swaps in a fresh Arc for the new origin.
        client
            .update_relay(
                Some("HTTPS://relay2.example".into()),
                Some("rotated-secret-token".into()),
            )
            .await
            .unwrap();
        assert_eq!(
            client.relay_origin().as_deref(),
            Some("https://relay2.example")
        );
        assert_eq!(tok_mutex.lock().await.as_str(), "");
        let new_tok_mutex = client.live_token_mutex_for_test().unwrap();
        assert_eq!(new_tok_mutex.lock().await.as_str(), "rotated-secret-token");

        // In-place endpoint update works without retaining `client_key_pem`.
        client.update_endpoints(vec![EndpointAddr {
            host: "10.0.0.42".into(),
            port: 7657,
        }]);
        assert_eq!(client.endpoints()[0].host, "10.0.0.42");

        // Dropping client while no external Arc clone exists wipes the live token in Drop.
        drop(tok_mutex);
        drop(new_tok_mutex);
        drop(client);

        // GeneratedKey / GeneratedCsr and Credential::zeroize scrub PEM/key bytes cleanly.
        let mut csr = crate::credential::generate_p256_csr("wipe-test").unwrap();
        assert!(csr.key_pem.contains("BEGIN PRIVATE KEY"));
        csr.key_pem.zeroize();
        assert!(csr.key_pem.is_empty());

        let mut c = test_credential(
            Vec::new(),
            Some("https://link.solstone.app".into()),
            Some("tok-to-wipe".into()),
        );
        c.home_attestation = Some("attest-to-wipe".into());
        c.zeroize();
        assert!(c.client_key_pem.is_empty());
        assert!(c.device_token.is_none());
        assert!(c.home_attestation.is_none());
    }

    #[tokio::test]
    async fn host_resolver_dials_direct_tls_using_supplied_socket_addr() {
        use std::io;
        use std::net::SocketAddr;
        use std::sync::atomic::{AtomicUsize, Ordering};

        use crate::socket_util::HostResolver;

        struct DirectFixedResolver {
            addr: SocketAddr,
            calls: Arc<AtomicUsize>,
        }
        impl HostResolver for DirectFixedResolver {
            fn resolve(&self, _host: &str, _port: u16) -> io::Result<Vec<SocketAddr>> {
                self.calls.fetch_add(1, Ordering::SeqCst);
                Ok(vec![self.addr])
            }
        }

        let (endpoint, accepted) = healthy_tls_listener().await;
        let addr: SocketAddr = format!("{}:{}", endpoint.host, endpoint.port)
            .parse()
            .unwrap();
        let calls = Arc::new(AtomicUsize::new(0));
        let options = DialOptions {
            bind_ifindex: None,
            resolver: Some(Arc::new(DirectFixedResolver {
                addr,
                calls: Arc::clone(&calls),
            })),
        };
        let config = Arc::new(tls::trust_all_pairing_config().unwrap());
        let stream = crate::connection::dial_tls_with_options(
            config,
            "direct.synthetic.invalid",
            endpoint.port,
            &options,
        )
        .await
        .unwrap();
        drop(stream);
        accepted.await.unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn update_relay_swaps_token_arc_atomically_on_origin_change() {
        let cred = test_credential(
            vec![EndpointAddr {
                host: "127.0.0.1".to_string(),
                port: 1,
            }],
            Some("https://relay-a.example".to_string()),
            Some("token-for-a".to_string()),
        );
        let client = TransportClient::new(cred, None).unwrap();

        let (origin_a, arc_a) = client.snapshot_relay().unwrap();
        assert_eq!(origin_a, "https://relay-a.example");
        assert_eq!(
            TransportClient::read_token_zeroizing(&arc_a)
                .await
                .as_deref()
                .map(String::as_str),
            Some("token-for-a")
        );

        // Changing origin must swap to a fresh Arc atomically and wipe the old
        // Arc so an in-flight dial to relay-a cannot send relay-b's token.
        client
            .update_relay(
                Some("https://relay-b.example".to_string()),
                Some("token-for-b".to_string()),
            )
            .await
            .unwrap();

        assert!(
            TransportClient::read_token_zeroizing(&arc_a)
                .await
                .is_none(),
            "superseded origin's token Arc must be wiped on origin change"
        );
        let (origin_b, arc_b) = client.snapshot_relay().unwrap();
        assert_eq!(origin_b, "https://relay-b.example");
        assert!(!arc_a.ptr_eq(&arc_b));
        assert_eq!(
            TransportClient::read_token_zeroizing(&arc_b)
                .await
                .as_deref()
                .map(String::as_str),
            Some("token-for-b")
        );

        // Same-origin rotation also swaps to a fresh Arc atomically and wipes the displaced Arc.
        client
            .update_relay(
                Some("https://relay-b.example".to_string()),
                Some("token-for-b-rotated".to_string()),
            )
            .await
            .unwrap();
        assert!(
            TransportClient::read_token_zeroizing(&arc_b)
                .await
                .is_none(),
            "same-origin rotation must wipe the displaced token Arc"
        );
        let (_, arc_b2) = client.snapshot_relay().unwrap();
        assert!(!arc_b.ptr_eq(&arc_b2));
        assert_eq!(
            TransportClient::read_token_zeroizing(&arc_b2)
                .await
                .as_deref()
                .map(String::as_str),
            Some("token-for-b-rotated")
        );

        // Dropping client while an in-flight `TokenArcGuard` clone remains leaves
        // that last guard as sole owner (`strong_count == 1`), so its `Drop` runs
        // `Arc::get_mut` and deterministically zeroizes the token bytes.
        let weak = Arc::downgrade(arc_b2.as_arc());
        drop(client);
        assert_eq!(Arc::strong_count(arc_b2.as_arc()), 1);
        drop(arc_b2);
        assert!(weak.upgrade().is_none());
    }

    fn test_v2_jwt(instance_id: &str, jti: &str) -> String {
        use base64::Engine as _;
        let hdr = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(br#"{"alg":"EdDSA","typ":"JWT"}"#);
        let now = crate::relay_pairing::unix_now();
        let payload = serde_json::json!({
            "aud": "spl-relay",
            "scope": "session.dial",
            "iss": "relay.test",
            "sub": format!("instance:{instance_id}"),
            "jti": jti,
            "instance_id": instance_id,
            "ver": 2,
            "iat": now - 10,
            "exp": 4_102_444_800_i64,
        });
        let body = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(serde_json::to_vec(&payload).unwrap());
        let sig = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b"sig");
        format!("{hdr}.{body}.{sig}")
    }

    async fn spawn_gated_refresh_server(
        status_line: &'static str,
        body: String,
    ) -> (
        String,
        tokio::sync::oneshot::Receiver<()>,
        tokio::sync::oneshot::Sender<()>,
        tokio::task::JoinHandle<()>,
    ) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 4096];
            let _ = stream.read(&mut buf).await;
            let _ = entered_tx.send(());
            let _ = release_rx.await;
            let resp = format!(
                "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(resp.as_bytes()).await;
            let _ = stream.shutdown().await;
        });
        (origin, entered_rx, release_tx, task)
    }

    #[tokio::test]
    async fn update_relay_same_origin_interleaved_with_refresh_stays_coherent() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let instance_id = "12345678-1234-5678-1234-567812345678";
        let t1 = test_v2_jwt(instance_id, "jti-t1");
        let t1_refreshed = test_v2_jwt(instance_id, "jti-t1-refreshed");
        let t2 = test_v2_jwt(instance_id, "jti-t2-authoritative");
        let ok_body = serde_json::json!({
            "protocol_version": 2,
            "device_token": t1_refreshed,
            "expires_at": "2100-01-01T00:00:00Z",
        })
        .to_string();

        // Case 1: same-origin update_relay rotates T1 -> T2 while T1 refresh returns 200.
        // persist_token must NOT be called with stale T1_refreshed, T2 must remain intact,
        // and refresh_if_current must return Redial (letting caller adopt T2's fresh Arc).
        let (origin1, entered1, release1, server1) =
            spawn_gated_refresh_server("200 OK", ok_body).await;
        let persist_calls = Arc::new(AtomicUsize::new(0));
        let persist_hook: TokenPersistHook = Arc::new({
            let calls = Arc::clone(&persist_calls);
            move |_, _| {
                calls.fetch_add(1, Ordering::SeqCst);
            }
        });
        let client1 = Arc::new(
            TransportClient::new_with_policy(
                test_credential(Vec::new(), Some(origin1.clone()), Some(t1.clone())),
                Some(persist_hook),
                ClientDialPolicy {
                    strict_https_relay: false,
                    ..ClientDialPolicy::default()
                },
            )
            .unwrap(),
        );
        let (snap_origin1, mut snap_arc1) = client1.snapshot_relay().unwrap();
        let refresh_task1 = tokio::spawn({
            let client = Arc::clone(&client1);
            let arc = snap_arc1.clone();
            let orig = snap_origin1.clone();
            let expected = t1.clone();
            async move { client.refresh_if_current(&orig, &arc, &expected).await }
        });
        tokio::time::timeout(Duration::from_secs(5), entered1)
            .await
            .expect("refresh request must reach mock server")
            .unwrap();
        client1
            .update_relay(Some(origin1.clone()), Some(t2.clone()))
            .await
            .unwrap();
        let _ = release1.send(());
        let action1 = tokio::time::timeout(Duration::from_secs(5), refresh_task1)
            .await
            .unwrap()
            .unwrap();
        server1.await.unwrap();
        assert_eq!(action1, RefreshAction::Redial);
        assert_eq!(persist_calls.load(Ordering::SeqCst), 0);
        assert!(client1.sync_same_origin_token_arc(&snap_origin1, &mut snap_arc1));
        assert_eq!(
            TransportClient::read_token_zeroizing(&snap_arc1)
                .await
                .as_deref()
                .map(String::as_str),
            Some(t2.as_str())
        );
    }

    #[tokio::test]
    async fn update_relay_same_origin_interleaved_with_401_refresh_returns_redial() {
        let instance_id = "12345678-1234-5678-1234-567812345678";
        let t1 = test_v2_jwt(instance_id, "jti-t1-401");
        let t2 = test_v2_jwt(instance_id, "jti-t2-fresh");

        // Same-origin update_relay rotates T1 -> T2 while T1 refresh returns 401
        // expired (ReconnectNeeded). Must return Redial (NOT Terminal) so caller uses T2.
        let (origin2, entered2, release2, server2) =
            spawn_gated_refresh_server("401 Unauthorized", r#"{"reason":"expired"}"#.to_string())
                .await;
        let client2 = Arc::new(
            TransportClient::new_with_policy(
                test_credential(Vec::new(), Some(origin2.clone()), Some(t1.clone())),
                None,
                ClientDialPolicy {
                    strict_https_relay: false,
                    ..ClientDialPolicy::default()
                },
            )
            .unwrap(),
        );
        let (snap_origin2, snap_arc2) = client2.snapshot_relay().unwrap();
        let refresh_task2 = tokio::spawn({
            let client = Arc::clone(&client2);
            let arc = snap_arc2.clone();
            let orig = snap_origin2.clone();
            let expected = t1.clone();
            async move { client.refresh_if_current(&orig, &arc, &expected).await }
        });
        tokio::time::timeout(Duration::from_secs(5), entered2)
            .await
            .expect("401 refresh request must reach mock server")
            .unwrap();
        client2
            .update_relay(Some(origin2.clone()), Some(t2))
            .await
            .unwrap();
        let _ = release2.send(());
        let action2 = tokio::time::timeout(Duration::from_secs(5), refresh_task2)
            .await
            .unwrap()
            .unwrap();
        server2.await.unwrap();
        assert_eq!(action2, RefreshAction::Redial);
    }

    #[tokio::test]
    async fn update_relay_clear_interleaved_with_refresh_is_terminal_and_does_not_persist() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let instance_id = "12345678-1234-5678-1234-567812345678";
        let t1 = test_v2_jwt(instance_id, "jti-t1-clear");
        let t1_late = test_v2_jwt(instance_id, "jti-t1-late");
        let ok_body = serde_json::json!({
            "protocol_version": 2,
            "device_token": t1_late,
            "expires_at": "2100-01-01T00:00:00Z",
        })
        .to_string();

        let (origin3, entered3, release3, server3) =
            spawn_gated_refresh_server("200 OK", ok_body).await;
        let persist_calls3 = Arc::new(AtomicUsize::new(0));
        let persist_hook3: TokenPersistHook = Arc::new({
            let calls = Arc::clone(&persist_calls3);
            move |_, _| {
                calls.fetch_add(1, Ordering::SeqCst);
            }
        });
        let client3 = Arc::new(
            TransportClient::new_with_policy(
                test_credential(Vec::new(), Some(origin3.clone()), Some(t1.clone())),
                Some(persist_hook3),
                ClientDialPolicy {
                    strict_https_relay: false,
                    ..ClientDialPolicy::default()
                },
            )
            .unwrap(),
        );
        let (snap_origin3, snap_arc3) = client3.snapshot_relay().unwrap();
        let refresh_task3 = tokio::spawn({
            let client = Arc::clone(&client3);
            let arc = snap_arc3.clone();
            let orig = snap_origin3.clone();
            let expected = t1;
            async move { client.refresh_if_current(&orig, &arc, &expected).await }
        });
        tokio::time::timeout(Duration::from_secs(5), entered3)
            .await
            .expect("clear-race refresh request must reach mock server")
            .unwrap();
        client3.update_relay(None, None).await.unwrap();
        let _ = release3.send(());
        let action3 = tokio::time::timeout(Duration::from_secs(5), refresh_task3)
            .await
            .unwrap()
            .unwrap();
        server3.await.unwrap();
        assert_eq!(action3, RefreshAction::Terminal);
        assert_eq!(persist_calls3.load(Ordering::SeqCst), 0);
        assert!(client3.snapshot_relay().is_none());
        assert!(
            TransportClient::read_token_zeroizing(&snap_arc3)
                .await
                .is_none()
        );
    }

    #[tokio::test]
    async fn update_relay_same_origin_interleaved_with_transient_refresh_returns_redial() {
        let instance_id = "12345678-1234-5678-1234-567812345678";
        let t1 = test_v2_jwt(instance_id, "jti-t1-410");
        let t2 = test_v2_jwt(instance_id, "jti-t2-fresh");

        // Same-origin update_relay rotates T1 -> T2 while T1 refresh returns 410 Gone
        // (TransientError). Must return Redial so caller adopts T2's fresh Arc.
        let (origin, entered, release, server) =
            spawn_gated_refresh_server("410 Gone", r#"{"reason":"transient"}"#.to_string()).await;
        let client = Arc::new(
            TransportClient::new_with_policy(
                test_credential(Vec::new(), Some(origin.clone()), Some(t1.clone())),
                None,
                ClientDialPolicy {
                    strict_https_relay: false,
                    ..ClientDialPolicy::default()
                },
            )
            .unwrap(),
        );
        let (snap_origin, mut snap_arc) = client.snapshot_relay().unwrap();
        let refresh_task = tokio::spawn({
            let client = Arc::clone(&client);
            let arc = snap_arc.clone();
            let orig = snap_origin.clone();
            let expected = t1;
            async move { client.refresh_if_current(&orig, &arc, &expected).await }
        });
        tokio::time::timeout(Duration::from_secs(5), entered)
            .await
            .expect("410 refresh request must reach mock server")
            .unwrap();
        client
            .update_relay(Some(origin), Some(t2.clone()))
            .await
            .unwrap();
        let _ = release.send(());
        let action = tokio::time::timeout(Duration::from_secs(5), refresh_task)
            .await
            .unwrap()
            .unwrap();
        server.await.unwrap();
        assert_eq!(action, RefreshAction::Redial);
        assert!(client.sync_same_origin_token_arc(&snap_origin, &mut snap_arc));
        assert_eq!(
            TransportClient::read_token_zeroizing(&snap_arc)
                .await
                .as_deref()
                .map(String::as_str),
            Some(t2.as_str())
        );
    }
}
