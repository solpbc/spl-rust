// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 sol pbc

//! Public SNI-routing relay for the journal-MCP endpoint wire protocol (§ C2).
//!
//! This crate is unrelated to both [`spl_core::bridge`], which provides pure
//! transforms for the local journal bridge loopback proxy, and
//! `spl-transport`'s `journal_bridge`/`journal_bridge_carrier` modules, which
//! implement the consumer-side paired-device HTTP loopback proxy. Neither is
//! this crate: it routes public client TLS bytes to a registered journal without
//! terminating that client TLS session.

use std::future::Future;
use std::io::{self, BufReader, Cursor};
use std::net::SocketAddr;
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::time::Duration;

use rustls::ServerConfig;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use socket2::{SockRef, TcpKeepalive};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, DuplexStream};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, mpsc};
use tokio_rustls::TlsAcceptor;

pub mod control_cert;
pub mod frame_dialer;
mod lease;
pub mod pop_auth;
pub mod proxy_protocol;
pub mod registry;
mod routed;
pub mod sni;

pub use control_cert::{
    CertMaterialLoader, ClockFn, ControlCertError, ControlCertResolver, RESERVED_CONTROL_SNI,
    ReloadCoordinator, UnixTime, control_server_tls_config, validate_control_certified_key,
};

/// Errors returned while configuring or operating the public bridge listeners.
#[derive(Debug, Error)]
pub enum BridgeError {
    /// PEM input could not be decoded into the requested TLS material.
    #[error("TLS PEM input is invalid")]
    Pem,
    /// The PEM key input did not contain a private key.
    #[error("TLS PEM input contains no private key")]
    MissingPrivateKey,
    /// Rustls rejected the server configuration or certificate chain.
    #[error("TLS server configuration is invalid")]
    TlsConfiguration,
    /// A listener could not bind its configured network address.
    #[error("listener bind failed")]
    ListenerBind,
}

/// Decode every PEM certificate in `pem` into a rustls certificate chain.
///
/// # Errors
///
/// Returns [`BridgeError::Pem`] when the input cannot be decoded as PEM.
pub fn pem_certificate_chain(pem: &[u8]) -> Result<Vec<CertificateDer<'static>>, BridgeError> {
    rustls_pemfile::certs(&mut BufReader::new(Cursor::new(pem)))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| BridgeError::Pem)
}

/// Decode the first PEM private key in `pem`.
///
/// # Errors
///
/// Returns [`BridgeError::Pem`] when the input cannot be decoded and
/// [`BridgeError::MissingPrivateKey`] when it contains no private key.
pub fn pem_private_key(pem: &[u8]) -> Result<PrivateKeyDer<'static>, BridgeError> {
    rustls_pemfile::private_key(&mut BufReader::new(Cursor::new(pem)))
        .map_err(|_| BridgeError::Pem)?
        .ok_or(BridgeError::MissingPrivateKey)
}

/// Build the TLS server configuration for journal control registrations.
///
/// Control TLS authenticates the bridge server only. Journal authentication is
/// performed by the application-level proof-of-possession exchange.
///
/// # Errors
///
/// Returns [`BridgeError::TlsConfiguration`] when rustls rejects the ring
/// provider setup or supplied certificate/key pair.
pub fn server_tls_config(
    certificate_chain: Vec<CertificateDer<'static>>,
    private_key: PrivateKeyDer<'static>,
) -> Result<ServerConfig, BridgeError> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|_| BridgeError::TlsConfiguration)?
        .with_no_client_auth()
        .with_single_cert(certificate_chain, private_key)
        .map_err(|_| BridgeError::TlsConfiguration)
}

/// Absolute time allowed for one journal control connection's admission.
pub const DEFAULT_ADMISSION_DEADLINE: Duration = Duration::from_secs(10);

/// Initial backoff delay after an accept failure.
pub const INITIAL_ACCEPT_BACKOFF: Duration = Duration::from_millis(50);
/// Maximum backoff delay cap after repeated accept failures.
pub const MAX_ACCEPT_BACKOFF: Duration = Duration::from_secs(5);
/// Maximum duration allowed for the bridge drain lifecycle before aborting connections.
pub const DRAIN_BUDGET: Duration = Duration::from_secs(30);

const MAX_SNI_ADMISSION_SLOTS: usize = 256;
const CONTROL_SPLICE_CONNECT_DEADLINE: Duration = Duration::from_secs(3);

/// Absolute time a routed client waits for its journal's first response byte.
///
/// A registered journal whose host slept or lost its network leaves the
/// carrier socket open, so `open_stream` succeeds against a locally buffered
/// OPEN frame and the splice then waits forever. This bounds that wait: a
/// journal that has not produced one byte by the deadline loses the client
/// connection and its registration, which is ordinary in-memory runtime state.
/// It is deliberately far above any healthy handshake (measured 0.25s
/// end to end against the live endpoint, 2026-09-02) so a busy journal is
/// never mistaken for an absent one.
///
/// The same deadline also governs a client whose label has no usable
/// registration. Labels are public, so a refusal that differed from a sleeping
/// journal would tell anyone which journals are registered but asleep. Both
/// are measured from the moment the `ClientHello` has been parsed, and in both
/// the bridge reads the client's bytes, never writes one, and closes the
/// connection at the deadline. Only an answering journal looks different,
/// which any reachable HTTPS endpoint does.
pub const ROUTED_FIRST_RESPONSE_DEADLINE: Duration = Duration::from_secs(10);

/// Most refused clients held open at once until [`ROUTED_FIRST_RESPONSE_DEADLINE`].
///
/// Every refused label is held for the full deadline, so a flood of made-up
/// labels would otherwise pin one task and socket per connection for that
/// long. Past this bound a refused client is closed at once. That is
/// distinguishable from a sleeping journal, but only while the bridge is
/// already flooded with refusals.
const MAX_HELD_REFUSALS: usize = 1024;

const CLIENT_KEEPALIVE_IDLE: Duration = Duration::from_secs(30);
const CLIENT_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(10);
const CLIENT_KEEPALIVE_RETRIES: u32 = 3;

/// Keep an accepted flow's mapping alive and make a dead peer observable.
///
/// Not fatal: a path with no idle timeout works without this, so a refusal
/// degrades rather than fails closed.
fn hold_accepted_flow_open(stream: &TcpStream) {
    let keepalive = TcpKeepalive::new()
        .with_time(CLIENT_KEEPALIVE_IDLE)
        .with_interval(CLIENT_KEEPALIVE_INTERVAL)
        .with_retries(CLIENT_KEEPALIVE_RETRIES);
    if SockRef::from(stream).set_tcp_keepalive(&keepalive).is_err() {
        BridgeLogEvent::ClientKeepaliveNotConfigured.emit();
    }
}

/// Fixed operational log events emitted by the bridge relay.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BridgeLogEvent {
    /// Control listener successfully bound and started.
    ControlListenerStarted,
    /// Control listener failed to accept an incoming TCP stream.
    ControlListenerAcceptFailed,
    /// Control TLS handshake with journal rejected.
    ControlTlsHandshakeRejected,
    /// Control certificate failed startup validation.
    ControlCertificateStartupFailed,
    /// Control certificate reload failed; keeping prior certificate.
    ControlCertificateReloadFailed,
    /// Journal `PoP` token rejected.
    JournalRegistrationTokenRejected,
    /// JWKS unavailable during journal registration.
    JournalRegistrationJwksUnavailable,
    /// Nonce outstanding capacity exceeded during registration.
    JournalRegistrationNonceOutstandingCapacity,
    /// Nonce spent capacity exceeded during registration.
    JournalRegistrationNonceSpentCapacity,
    /// Nonce generation failed during registration.
    JournalRegistrationNonceGenerationFailed,
    /// Framing or proof rejected during registration.
    JournalRegistrationFramingOrProofRejected,
    /// Registration admission deadline timed out.
    JournalRegistrationRejectedAdmissionTimeout,
    /// Registration registry failure.
    JournalRegistrationRegistryFailed,
    /// Journal successfully registered in memory.
    JournalRegistered,
    /// Journal evicted from registry.
    JournalEvicted,
    /// Registration admission deadline expired.
    JournalRegistrationAdmissionTimedOut,
    /// Retryable lease renewal attempt failed.
    JournalLeaseRenewalRetryableAttemptFailed,
    /// Lease renewal terminal poisoned error.
    JournalLeaseRenewalTerminalPoisoned,
    /// Challenge frame undeliverable during renewal.
    JournalLeaseRenewalChallengeUndeliverable,
    /// Challenge written during renewal.
    JournalLeaseRenewalChallengeWritten,
    /// Response timed out during renewal.
    JournalLeaseRenewalResponseTimedOut,
    /// Nonce outstanding capacity exceeded during renewal.
    JournalLeaseRenewalNonceOutstandingCapacity,
    /// Nonce spent capacity exceeded during renewal.
    JournalLeaseRenewalNonceSpentCapacity,
    /// Journal lease successfully renewed.
    JournalLeaseRenewed,
    /// Journal lease expired by wall clock.
    JournalLeaseExpiredWallClock,
    /// Client listener started.
    ClientListenerStarted,
    /// Client listener failed to accept stream.
    ClientListenerAcceptFailed,
    /// Client TCP keepalive could not be configured.
    ClientKeepaliveNotConfigured,
    /// Client rejected due to admission capacity.
    ClientRejectedCapacity,
    /// Client rejected due to malformed `ClientHello`.
    ClientRejectedInvalidClientHello,
    /// Client rejected due to invalid host name.
    ClientRejectedInvalidHostname,
    /// Forwarding to ACME TLS-ALPN target failed.
    ClientAcmeForwardFailed,
    /// Configured ACME target address rejected.
    AcmeTargetRejected,
    /// Shutdown signal received; starting drain.
    BridgeShutdownReceived,
    /// Drain lifecycle timed out; aborting active connections.
    BridgeDrainTimedOut,
    /// Client rejected because journal is not registered.
    ClientRejectedWithoutJournalRegistration,
    /// Client rejected because journal stream open failed.
    ClientRejectedJournalStreamOpen,
    /// Building PROXY v1 header failed.
    ClientRejectedProxyHeaderBuild,
    /// Writing PROXY v1 header failed.
    ClientRejectedProxyHeaderWrite,
    /// Refused client closed at once because too many refusals are held open.
    ClientRefusalHoldCapacity,
    /// Client rejected because journal is unresponsive.
    ClientRejectedJournalUnresponsive,
    /// Journal retired because unresponsive.
    JournalRetiredUnresponsive,
    /// Client connection routed to journal.
    ClientRoutedToJournal,
    /// Client splice closed normally.
    ClientSpliceClosed,
    /// Client splice closed with I/O error.
    ClientSpliceClosedWithIoError,
    /// Control splice dial failed.
    ControlSpliceDialFailed,
    /// Control splice dial timed out.
    ControlSpliceDialTimedOut,
    /// Control splice connected.
    ControlSpliceConnected,
}

impl BridgeLogEvent {
    /// Emit this event using structured logging with fixed string literals.
    #[expect(
        clippy::too_many_lines,
        reason = "exhaustive mapping of log events to string literals"
    )]
    pub fn emit(self) {
        match self {
            Self::ControlListenerStarted => tracing::info!("control listener started"),
            Self::ControlListenerAcceptFailed => tracing::warn!("control listener accept failed"),
            Self::ControlTlsHandshakeRejected => tracing::warn!("control TLS handshake rejected"),
            Self::ControlCertificateStartupFailed => {
                tracing::warn!("control certificate startup validation failed");
            }
            Self::ControlCertificateReloadFailed => {
                tracing::warn!("control certificate reload failed; keeping prior certificate");
            }
            Self::JournalRegistrationTokenRejected => {
                tracing::warn!("journal registration rejected: token rejection");
            }
            Self::JournalRegistrationJwksUnavailable => {
                tracing::warn!("journal registration rejected: JWKS unavailable");
            }
            Self::JournalRegistrationNonceOutstandingCapacity => {
                tracing::warn!("journal registration rejected: nonce outstanding capacity");
            }
            Self::JournalRegistrationNonceSpentCapacity => {
                tracing::warn!("journal registration rejected: nonce spent capacity");
            }
            Self::JournalRegistrationNonceGenerationFailed => {
                tracing::warn!("journal registration rejected: nonce generation failed");
            }
            Self::JournalRegistrationFramingOrProofRejected => {
                tracing::warn!("journal registration rejected: framing or proof rejection");
            }
            Self::JournalRegistrationRejectedAdmissionTimeout => {
                tracing::warn!("journal registration failed: admission timeout");
            }
            Self::JournalRegistrationRegistryFailed => {
                tracing::warn!("journal registration failed: registry failure");
            }
            Self::JournalRegistered => tracing::info!("journal registered"),
            Self::JournalEvicted => tracing::info!("journal evicted"),
            Self::JournalRegistrationAdmissionTimedOut => {
                tracing::warn!("journal registration timed out");
            }
            Self::JournalLeaseRenewalRetryableAttemptFailed => {
                tracing::warn!("journal lease renewal attempt rejected");
            }
            Self::JournalLeaseRenewalTerminalPoisoned => {
                tracing::warn!("journal lease renewal stream poisoned");
            }
            Self::JournalLeaseRenewalChallengeUndeliverable => {
                tracing::warn!("journal lease renewal failed: the challenge could not be written");
            }
            Self::JournalLeaseRenewalChallengeWritten => {
                tracing::info!("journal lease renewal: challenge written to the control stream");
            }
            Self::JournalLeaseRenewalResponseTimedOut => {
                tracing::warn!("journal lease renewal failed: no response before the attempt cap");
            }
            Self::JournalLeaseRenewalNonceOutstandingCapacity => {
                tracing::warn!("journal lease renewal rejected: nonce outstanding capacity");
            }
            Self::JournalLeaseRenewalNonceSpentCapacity => {
                tracing::warn!("journal lease renewal rejected: nonce spent capacity");
            }
            Self::JournalLeaseRenewed => tracing::info!("journal lease renewed"),
            Self::JournalLeaseExpiredWallClock => {
                tracing::warn!("journal lease expired");
            }
            Self::ClientListenerStarted => tracing::info!("client listener started"),
            Self::ClientListenerAcceptFailed => tracing::warn!("client listener accept failed"),
            Self::ClientKeepaliveNotConfigured => {
                tracing::warn!("accepted connection could not be given a keepalive");
            }
            Self::ClientRejectedCapacity => {
                tracing::warn!("client rejected: admission capacity exceeded");
            }
            Self::ClientRejectedInvalidClientHello => {
                tracing::warn!("client rejected: invalid client hello");
            }
            Self::ClientRejectedInvalidHostname => {
                tracing::warn!("client rejected: invalid hostname");
            }
            Self::ClientAcmeForwardFailed => {
                tracing::warn!("client acme forward failed");
            }
            Self::AcmeTargetRejected => {
                tracing::warn!("acme target address rejected: must be loopback");
            }
            Self::BridgeShutdownReceived => {
                tracing::info!("bridge shutdown signal received; starting drain");
            }
            Self::BridgeDrainTimedOut => {
                tracing::warn!("bridge drain timed out; aborting active connections");
            }
            Self::ClientRejectedWithoutJournalRegistration => {
                tracing::warn!("client rejected without journal registration");
            }
            Self::ClientRejectedJournalStreamOpen => {
                tracing::warn!("client rejected because journal stream could not open");
            }
            Self::ClientRejectedProxyHeaderBuild => {
                tracing::warn!("client rejected because PROXY header could not be built");
            }
            Self::ClientRejectedProxyHeaderWrite => {
                tracing::warn!("client rejected because PROXY header could not be written");
            }
            Self::ClientRefusalHoldCapacity => {
                tracing::warn!("refused client closed early: refusal hold capacity exceeded");
            }
            Self::ClientRejectedJournalUnresponsive => {
                tracing::warn!("client rejected because the journal never answered");
            }
            Self::JournalRetiredUnresponsive => {
                tracing::info!("journal retired: unresponsive to a routed client");
            }
            Self::ClientRoutedToJournal => tracing::info!("client routed to journal"),
            Self::ClientSpliceClosed => tracing::info!("client splice closed"),
            Self::ClientSpliceClosedWithIoError => {
                tracing::warn!("client splice closed with I/O error");
            }
            Self::ControlSpliceDialFailed => tracing::warn!("control splice dial failed"),
            Self::ControlSpliceDialTimedOut => tracing::warn!("control splice dial timed out"),
            Self::ControlSpliceConnected => tracing::info!("control splice connected"),
        }
    }
}

/// Default bounded capacity of the in-process control-splice handoff channel.
pub const DEFAULT_CONTROL_CHANNEL_CAPACITY: NonZeroUsize = NonZeroUsize::MIN.saturating_add(63);

/// Default per-direction byte buffer for each in-process control-splice [`DuplexStream`].
pub const DEFAULT_CONTROL_DUPLEX_BYTES: NonZeroUsize =
    NonZeroUsize::MIN.saturating_add(64 * 1024 - 1);

/// Abstract provider for listener accept loops.
pub trait AcceptProvider {
    /// Stream type yielded for each accepted connection.
    type Stream: AsyncRead + AsyncWrite + Unpin + Send + 'static;

    /// Accept one incoming stream and remote address.
    fn accept(&mut self) -> impl Future<Output = io::Result<(Self::Stream, SocketAddr)>> + Send;

    /// Returns `true` when `error` denotes permanent closure of the acceptor rather than a
    /// transient accept failure.
    fn is_permanent_close(&self, _error: &io::Error) -> bool {
        false
    }
}

/// Real TCP listener implementation of [`AcceptProvider`].
pub struct TcpListenerAcceptor(pub TcpListener);

impl AcceptProvider for TcpListenerAcceptor {
    type Stream = TcpStream;

    async fn accept(&mut self) -> io::Result<(TcpStream, SocketAddr)> {
        self.0.accept().await
    }
}

impl AcceptProvider for TcpListener {
    type Stream = TcpStream;

    async fn accept(&mut self) -> io::Result<(TcpStream, SocketAddr)> {
        TcpListener::accept(self).await
    }
}

/// Abstract stream connector for control splices and ACME targets.
pub trait ControlConnector: Clone + Send + Sync + 'static {
    /// Stream type returned for each completed connection.
    type Stream: AsyncRead + AsyncWrite + Unpin + Send + 'static;

    /// Connect to `target` asynchronously.
    fn connect(&self, target: SocketAddr) -> impl Future<Output = io::Result<Self::Stream>> + Send;
}

/// Real TCP stream connector implementing [`ControlConnector`].
#[derive(Clone, Copy)]
pub struct TokioControlConnector;

impl ControlConnector for TokioControlConnector {
    type Stream = TcpStream;

    async fn connect(&self, target: SocketAddr) -> io::Result<TcpStream> {
        TcpStream::connect(target).await
    }
}

/// In-process [`AcceptProvider`] receiving paired [`DuplexStream`] control connections.
pub struct DuplexControlAcceptor {
    rx: mpsc::Receiver<DuplexStream>,
}

impl AcceptProvider for DuplexControlAcceptor {
    type Stream = DuplexStream;

    async fn accept(&mut self) -> io::Result<(DuplexStream, SocketAddr)> {
        self.rx.recv().await.map_or_else(
            || {
                Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "internal control channel closed",
                ))
            },
            |stream| Ok((stream, SocketAddr::from(([127, 0, 0, 1], 0)))),
        )
    }

    fn is_permanent_close(&self, _error: &io::Error) -> bool {
        true
    }
}

/// In-process [`ControlConnector`] that hands fresh [`DuplexStream`] pairs to a paired
/// [`DuplexControlAcceptor`].
///
/// The `target` socket address passed to [`ControlConnector::connect`] is ignored because the
/// handoff stays entirely inside the current process.
#[derive(Clone)]
pub struct DuplexControlConnector {
    tx: mpsc::Sender<DuplexStream>,
    buffer_bytes: NonZeroUsize,
}

impl ControlConnector for DuplexControlConnector {
    type Stream = DuplexStream;

    async fn connect(&self, _target: SocketAddr) -> io::Result<DuplexStream> {
        let permit = self.tx.reserve().await.map_err(|_| {
            io::Error::new(
                io::ErrorKind::ConnectionRefused,
                "internal control listener closed",
            )
        })?;
        let (client_end, server_end) = tokio::io::duplex(self.buffer_bytes.get());
        permit.send(server_end);
        Ok(client_end)
    }
}

/// Create a bounded in-process rendezvous channel connecting [`run_client_listener`] to
/// [`run_control_listener`] without opening a loopback TCP socket.
///
/// Using [`NonZeroUsize`] prevents zero-capacity channel panics and zero-byte duplex stalls at
/// compile time.
pub fn duplex_control_channel(
    capacity: NonZeroUsize,
    buffer_bytes: NonZeroUsize,
) -> (DuplexControlAcceptor, DuplexControlConnector) {
    let (tx, rx) = mpsc::channel(capacity.get());
    (
        DuplexControlAcceptor { rx },
        DuplexControlConnector { tx, buffer_bytes },
    )
}

/// Helper for sleep backoff interruptible by shutdown token.
async fn accept_backoff_sleep(
    backoff: &mut Duration,
    shutdown_rx: &mut tokio::sync::watch::Receiver<bool>,
) -> bool {
    let sleep_fut = tokio::time::sleep(*backoff);
    tokio::pin!(sleep_fut);
    let stop = tokio::select! {
        () = &mut sleep_fut => false,
        res = shutdown_rx.changed() => {
            res.is_ok() && *shutdown_rx.borrow()
        }
    };
    *backoff = (*backoff * 2).min(MAX_ACCEPT_BACKOFF);
    stop || *shutdown_rx.borrow()
}

/// Accept journal control connections on `acceptor`.
pub async fn run_control_listener<A>(
    mut acceptor: A,
    tls_config: Arc<ServerConfig>,
    registry: registry::Registry,
    authenticator: pop_auth::PopAuthenticator,
    admission_deadline: Duration,
    mut shutdown_rx: tokio::sync::watch::Receiver<bool>,
) where
    A: AcceptProvider + Send + 'static,
{
    let mut join_set = tokio::task::JoinSet::new();
    BridgeLogEvent::ControlListenerStarted.emit();
    let mut backoff = INITIAL_ACCEPT_BACKOFF;
    loop {
        while join_set.try_join_next().is_some() {}

        let (stream, _peer) = tokio::select! {
            accept_result = acceptor.accept() => {
                match accept_result {
                    Ok(pair) => {
                        backoff = INITIAL_ACCEPT_BACKOFF;
                        pair
                    }
                    Err(error) if acceptor.is_permanent_close(&error) => {
                        break;
                    }
                    Err(_) => {
                        BridgeLogEvent::ControlListenerAcceptFailed.emit();
                        if accept_backoff_sleep(&mut backoff, &mut shutdown_rx).await {
                            break;
                        }
                        continue;
                    }
                }
            }
            res = shutdown_rx.changed() => {
                if res.is_ok() && *shutdown_rx.borrow() {
                    break;
                }
                continue;
            }
        };

        let deadline = tokio::time::Instant::now() + admission_deadline;
        let acceptor_tls = TlsAcceptor::from(Arc::clone(&tls_config));
        let registry = registry.clone();
        let authenticator = authenticator.clone();

        join_set.spawn(async move {
            let registration_result = tokio::time::timeout_at(deadline, async move {
                let Ok(mut tls_stream) = acceptor_tls.accept(stream).await else {
                    BridgeLogEvent::ControlTlsHandshakeRejected.emit();
                    return None;
                };
                let registration = match authenticator.authenticate(&mut tls_stream).await {
                    Ok(registration) => registration,
                    Err(error) => {
                        pop_admission_event(&error).emit();
                        return None;
                    }
                };
                let hostname = registration.hostname().to_owned();
                let identity = registration.renewal_identity();
                let journal = match registry
                    .register(
                        hostname,
                        tls_stream,
                        authenticator,
                        identity,
                        registration.claims().expires_at(),
                        deadline,
                    )
                    .await
                {
                    Ok(journal) => journal,
                    Err(error) => {
                        registry_admission_event(&error).emit();
                        return None;
                    }
                };
                BridgeLogEvent::JournalRegistered.emit();
                Some(journal)
            })
            .await;

            match registration_result {
                Ok(Some(journal)) => {
                    journal.wait_until_gone().await;
                    BridgeLogEvent::JournalEvicted.emit();
                }
                Ok(None) => {}
                Err(_) => {
                    BridgeLogEvent::JournalRegistrationAdmissionTimedOut.emit();
                }
            }
        });
    }

    drop(acceptor);

    let drain_completed = tokio::time::timeout(DRAIN_BUDGET, async {
        while join_set.join_next().await.is_some() {}
    })
    .await
    .is_ok();

    if !drain_completed {
        join_set.abort_all();
        while join_set.join_next().await.is_some() {}
        BridgeLogEvent::BridgeDrainTimedOut.emit();
    }
}

fn pop_admission_event(error: &pop_auth::PopError) -> BridgeLogEvent {
    match error {
        pop_auth::PopError::TokenRejected
        | pop_auth::PopError::HostnameMismatch
        | pop_auth::PopError::TokenTimeInvalid => BridgeLogEvent::JournalRegistrationTokenRejected,
        pop_auth::PopError::JwksUnavailable
        | pop_auth::PopError::JwksKeyUnavailable
        | pop_auth::PopError::JwksUrl
        | pop_auth::PopError::JwksTlsConfiguration => {
            BridgeLogEvent::JournalRegistrationJwksUnavailable
        }
        pop_auth::PopError::NonceOutstandingCapacity => {
            BridgeLogEvent::JournalRegistrationNonceOutstandingCapacity
        }
        pop_auth::PopError::NonceSpentCapacity => {
            BridgeLogEvent::JournalRegistrationNonceSpentCapacity
        }
        pop_auth::PopError::NonceCollisionExhausted | pop_auth::PopError::Randomness => {
            BridgeLogEvent::JournalRegistrationNonceGenerationFailed
        }
        pop_auth::PopError::Io
        | pop_auth::PopError::MessageTooLarge
        | pop_auth::PopError::InvalidMessage
        | pop_auth::PopError::ChallengeTimeInvalid
        | pop_auth::PopError::InvalidProof
        | pop_auth::PopError::NonceReplay => {
            BridgeLogEvent::JournalRegistrationFramingOrProofRejected
        }
    }
}

fn registry_admission_event(error: &registry::RegistryError) -> BridgeLogEvent {
    match error {
        registry::RegistryError::Expired | registry::RegistryError::AdmissionDeadlineExceeded => {
            BridgeLogEvent::JournalRegistrationRejectedAdmissionTimeout
        }
        registry::RegistryError::Retired
        | registry::RegistryError::OpenTimedOut
        | registry::RegistryError::Dialer(_) => BridgeLogEvent::JournalRegistrationRegistryFailed,
    }
}

/// Accept raw client TLS connections on `acceptor`.
#[expect(
    clippy::too_many_arguments,
    reason = "listener parameters include connectors, targets, deadlines, and shutdown watch"
)]
pub async fn run_client_listener<A, C, AC>(
    mut acceptor: A,
    registry: registry::Registry,
    control_dial_target: SocketAddr,
    acme_target: Option<SocketAddr>,
    sni_deadline: Duration,
    control_connector: C,
    acme_connector: AC,
    mut shutdown_rx: tokio::sync::watch::Receiver<bool>,
) where
    A: AcceptProvider<Stream = TcpStream> + Send + 'static,
    C: ControlConnector,
    AC: ControlConnector,
{
    let mut join_set = tokio::task::JoinSet::new();
    BridgeLogEvent::ClientListenerStarted.emit();
    let sni_admission = Arc::new(Semaphore::new(MAX_SNI_ADMISSION_SLOTS));
    let held_refusals = Arc::new(Semaphore::new(MAX_HELD_REFUSALS));
    let mut backoff = INITIAL_ACCEPT_BACKOFF;
    loop {
        while join_set.try_join_next().is_some() {}

        let (stream, peer) = tokio::select! {
            accept_result = acceptor.accept() => {
                if let Ok(pair) = accept_result {
                    backoff = INITIAL_ACCEPT_BACKOFF;
                    pair
                } else {
                    BridgeLogEvent::ClientListenerAcceptFailed.emit();
                    if accept_backoff_sleep(&mut backoff, &mut shutdown_rx).await {
                        break;
                    }
                    continue;
                }
            }
            res = shutdown_rx.changed() => {
                if res.is_ok() && *shutdown_rx.borrow() {
                    break;
                }
                continue;
            }
        };

        hold_accepted_flow_open(&stream);
        let registry = registry.clone();
        let sni_admission = Arc::clone(&sni_admission);
        let held_refusals = Arc::clone(&held_refusals);
        let control_connector = control_connector.clone();
        let acme_connector = acme_connector.clone();

        join_set.spawn(async move {
            handle_client(
                stream,
                peer,
                registry,
                control_dial_target,
                acme_target,
                sni_deadline,
                sni_admission,
                held_refusals,
                control_connector,
                acme_connector,
            )
            .await;
        });
    }

    let drain_completed = tokio::time::timeout(DRAIN_BUDGET, async {
        while join_set.join_next().await.is_some() {}
    })
    .await
    .is_ok();

    if !drain_completed {
        join_set.abort_all();
        while join_set.join_next().await.is_some() {}
        BridgeLogEvent::BridgeDrainTimedOut.emit();
    }
}

/// Route one client TLS connection.
///
/// A journal label with no usable registration is refused the way a sleeping
/// journal's client is closed; see [`ROUTED_FIRST_RESPONSE_DEADLINE`].
/// `held_refusals` bounds how many such refusals are held open at once.
#[expect(
    clippy::too_many_arguments,
    reason = "client handler parameters include connectors, targets, deadlines, and permits"
)]
pub async fn handle_client<C, AC>(
    mut client: TcpStream,
    _peer: SocketAddr,
    registry: registry::Registry,
    control_dial_target: SocketAddr,
    acme_target: Option<SocketAddr>,
    sni_deadline: Duration,
    sni_admission: Arc<Semaphore>,
    held_refusals: Arc<Semaphore>,
    control_connector: C,
    acme_connector: AC,
) where
    C: ControlConnector,
    AC: ControlConnector,
{
    let routing = {
        let Ok(_permit) = sni_admission.try_acquire_owned() else {
            BridgeLogEvent::ClientRejectedCapacity.emit();
            return;
        };
        let Ok(routing) = sni::extract_sni(&client, sni_deadline).await else {
            BridgeLogEvent::ClientRejectedInvalidClientHello.emit();
            return;
        };
        routing
    };
    let route_deadline = tokio::time::Instant::now() + ROUTED_FIRST_RESPONSE_DEADLINE;

    if let Some(target) = acme_target
        && routing.hostname == RESERVED_CONTROL_SNI
        && routing.acme_tls_alpn
    {
        let Ok(Ok(mut acme)) = tokio::time::timeout(
            CONTROL_SPLICE_CONNECT_DEADLINE,
            acme_connector.connect(target),
        )
        .await
        else {
            BridgeLogEvent::ClientAcmeForwardFailed.emit();
            return;
        };
        if tokio::io::copy_bidirectional(&mut client, &mut acme)
            .await
            .is_err()
        {
            BridgeLogEvent::ClientAcmeForwardFailed.emit();
        }
        return;
    }

    if routing.hostname == RESERVED_CONTROL_SNI {
        let mut control = match tokio::time::timeout(
            CONTROL_SPLICE_CONNECT_DEADLINE,
            control_connector.connect(control_dial_target),
        )
        .await
        {
            Ok(Ok(stream)) => stream,
            Ok(Err(_)) => {
                BridgeLogEvent::ControlSpliceDialFailed.emit();
                return;
            }
            Err(_) => {
                BridgeLogEvent::ControlSpliceDialTimedOut.emit();
                return;
            }
        };
        BridgeLogEvent::ControlSpliceConnected.emit();
        let _ = tokio::io::copy_bidirectional(&mut client, &mut control).await;
        return;
    }

    if !pop_auth::valid_hostname(&routing.hostname) {
        BridgeLogEvent::ClientRejectedInvalidHostname.emit();
        return;
    }
    let Ok(source) = client.peer_addr() else {
        return;
    };
    let Ok(destination) = client.local_addr() else {
        return;
    };
    let header = proxy_protocol::v1_header(source, destination);
    // A routed stream spends this much of its send credit on the PROXY header
    // before the client's first byte.
    let header_len = header.as_ref().map_or(0, Vec::len);
    let route = route_to_journal(
        &mut client,
        &registry,
        &routing.hostname,
        header,
        route_deadline,
    );
    if route.await == JournalRoute::Refused {
        hold_like_an_unanswered_route(&mut client, header_len, route_deadline, &held_refusals)
            .await;
    }
}

/// Whether a journal-label client was handled or must still be refused.
#[derive(PartialEq, Eq)]
enum JournalRoute {
    /// The client was spliced to its journal, or closed as unanswered.
    Done,
    /// No usable journal stream exists for the label; nothing was written to
    /// the client and its bytes are still unread.
    Refused,
}

const PDS_DRAIN: Duration = Duration::from_secs(30);

// A quiet subscription can wait for bytes indefinitely. Once we have
// bytes, a stalled destination must not keep a stream slot forever.
async fn forward_pds(
    mut source: impl AsyncRead + Unpin,
    mut destination: impl AsyncWrite + Unpin,
) -> io::Result<u64> {
    use tokio::io::AsyncReadExt;
    let mut buffer = vec![0u8; 16 * 1024];
    let mut total = 0;
    loop {
        let n = source.read(&mut buffer).await?;
        if n == 0 {
            tokio::time::timeout(PDS_DRAIN, destination.shutdown()).await??;
            return Ok(total);
        }
        tokio::time::timeout(PDS_DRAIN, async {
            destination.write_all(&buffer[..n]).await?;
            destination.flush().await
        })
        .await??;
        total += n as u64;
    }
}

// A client need not close its write half after the server finishes.
// Bound the drain in either direction, never a live subscription.
async fn splice_pds<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    client: &mut (impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin),
    stream: &mut S,
    flag: &routed::FirstByteFlag,
    deadline: tokio::time::Instant,
) -> SpliceEnd {
    let (from_client, to_client) = tokio::io::split(client);
    let (from_server, to_server) = tokio::io::split(stream);
    let upload = forward_pds(from_client, to_server);
    let download = forward_pds(from_server, to_client);
    let exchange = async {
        tokio::pin!(upload, download);
        let drain = PDS_DRAIN;
        tokio::select! {
            up=&mut upload=>Ok((up?,tokio::time::timeout(drain,download).await??)),
            down=&mut download=>{let n=down?;Ok((tokio::time::timeout(drain,upload).await??,n))},
        }
    };
    tokio::pin!(exchange);
    match tokio::time::timeout_at(deadline, &mut exchange).await {
        Ok(result) => SpliceEnd::Closed(result),
        Err(_) if flag.observed() => SpliceEnd::Closed(exchange.await),
        Err(_) => SpliceEnd::Unanswered,
    }
}

/// Splice a client to the journal registered for `hostname`.
///
/// Every journal handle is released before this returns, so a refused client
/// is held without keeping its label's registration alive.
async fn route_to_journal(
    client: &mut (impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin),
    registry: &registry::Registry,
    hostname: &str,
    header: Result<Vec<u8>, proxy_protocol::ProxyProtocolError>,
    route_deadline: tokio::time::Instant,
) -> JournalRoute {
    let Some(journal) = registry.lookup(hostname).await else {
        BridgeLogEvent::ClientRejectedWithoutJournalRegistration.emit();
        return JournalRoute::Refused;
    };
    let Ok(permit) = journal.admit_client() else {
        return JournalRoute::Refused;
    };
    let mut stream = match journal.open_stream().await {
        Ok(stream) => stream,
        Err(err) => {
            if permit.is_some() && matches!(err, registry::RegistryError::OpenTimedOut) {
                // OPEN may still be queued on the blocked carrier. Fence
                // that generation before any admission slot is returned.
                registry.retire_unresponsive(hostname, &journal).await;
            }
            BridgeLogEvent::ClientRejectedJournalStreamOpen.emit();
            return JournalRoute::Refused;
        }
    };
    let Ok(header) = header else {
        BridgeLogEvent::ClientRejectedProxyHeaderBuild.emit();
        return JournalRoute::Refused;
    };
    if permit.is_some() {
        stream.cancel_unfinished_on_drop();
    }
    let flag = routed::FirstByteFlag::default();
    let mut stream = routed::FirstByteWitness::new(stream, flag.clone());
    let header_written = tokio::time::timeout_at(route_deadline, async {
        stream.write_all(&header).await?;
        stream.flush().await
    })
    .await;
    match header_written {
        Ok(Ok(())) => {}
        Ok(Err(_)) => {
            BridgeLogEvent::ClientRejectedProxyHeaderWrite.emit();
            return JournalRoute::Refused;
        }
        Err(_) => {
            // The journal's carrier could not take even the header before the
            // deadline. The client's bytes are still unread here, so this close
            // is a reset; it needs a carrier already backed up for the whole
            // deadline.
            BridgeLogEvent::ClientRejectedJournalUnresponsive.emit();
            registry.retire_unresponsive(hostname, &journal).await;
            return JournalRoute::Done;
        }
    }

    BridgeLogEvent::ClientRoutedToJournal.emit();
    let result = if permit.is_some() {
        tokio::select! {
            result = splice_pds(client,&mut stream,&flag,route_deadline) => result,
            _ = journal.wait_until_gone() => return JournalRoute::Done,
        }
    } else {
        splice_until_answer_or_deadline(client, &mut stream, &flag, route_deadline).await
    };
    match result {
        SpliceEnd::Closed(Ok(_)) => BridgeLogEvent::ClientSpliceClosed.emit(),
        SpliceEnd::Closed(Err(_)) => BridgeLogEvent::ClientSpliceClosedWithIoError.emit(),
        SpliceEnd::Unanswered => {
            BridgeLogEvent::ClientRejectedJournalUnresponsive.emit();
            registry.retire_unresponsive(hostname, &journal).await;
        }
    }
    JournalRoute::Done
}

/// How a splice bounded by [`ROUTED_FIRST_RESPONSE_DEADLINE`] ended.
enum SpliceEnd {
    /// Both directions finished, or one failed, with this result.
    Closed(io::Result<(u64, u64)>),
    /// The deadline passed before the journal side produced a byte.
    Unanswered,
}

/// Splice a client to `stream` until both sides finish, or until `deadline`
/// if `stream` has not produced a byte by then.
///
/// Returning drops the splice; the caller closes the client by dropping it.
async fn splice_until_answer_or_deadline<S>(
    client: &mut (impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin),
    stream: &mut S,
    flag: &routed::FirstByteFlag,
    deadline: tokio::time::Instant,
) -> SpliceEnd
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let splice = tokio::io::copy_bidirectional(client, stream);
    tokio::pin!(splice);
    match tokio::time::timeout_at(deadline, &mut splice).await {
        Ok(result) => SpliceEnd::Closed(result),
        Err(_) if flag.observed() => SpliceEnd::Closed(splice.await),
        Err(_) => SpliceEnd::Unanswered,
    }
}

/// Refuse a client the way a client of a sleeping journal is closed.
///
/// The client is spliced, under the same deadline and through the same splice,
/// to a stand-in that takes bytes as a freshly opened journal stream would and
/// never answers. At the TCP level that reproduces the sleeping-journal path:
/// the client's bytes are read and discarded, nothing is written to it, an
/// early half-close keeps the connection until the deadline, and the final
/// close is a FIN, or a reset when the client sent more than the stream would
/// accept and the bridge drops unread bytes.
///
/// A sleeping journal's carrier can stop taking bytes before the stream's send
/// credit is spent, so a client that sends far more than a TLS client would
/// before any reply may still see the two stall at different byte counts.
async fn hold_like_an_unanswered_route(
    client: &mut TcpStream,
    header_len: usize,
    deadline: tokio::time::Instant,
    held_refusals: &Semaphore,
) {
    let Ok(_held) = held_refusals.try_acquire() else {
        BridgeLogEvent::ClientRefusalHoldCapacity.emit();
        return;
    };
    let mut route =
        routed::UnansweredRoute::new(spl_core::mux::INITIAL_WINDOW.saturating_sub(header_len));
    let never_answers = routed::FirstByteFlag::default();
    let _ = splice_until_answer_or_deadline(client, &mut route, &never_answers, deadline).await;
}

#[cfg(test)]
mod tests {
    #![expect(
        clippy::unwrap_used,
        reason = "tests use an in-memory log capture fixture"
    )]

    use std::io::Write;
    use std::sync::{Arc, Mutex};

    use super::*;
    use crate::frame_dialer::DialerError;
    use crate::pop_auth::PopError;
    use crate::registry::RegistryError;
    use spl_core::frame::{FLAG_DATA, FLAG_OPEN, Frame, FrameDecoder};
    use tokio::io::AsyncReadExt;
    use tokio::sync::Notify;

    #[derive(Clone)]
    struct LogBuffer(Arc<Mutex<Vec<u8>>>);

    struct LogWriter(LogBuffer);

    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for LogBuffer {
        type Writer = LogWriter;

        fn make_writer(&'a self) -> Self::Writer {
            LogWriter(self.clone())
        }
    }

    impl Write for LogWriter {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[derive(Clone)]
    struct NeverReadyControlConnector(Arc<Notify>);

    impl ControlConnector for NeverReadyControlConnector {
        type Stream = TcpStream;

        fn connect(
            &self,
            _target: SocketAddr,
        ) -> impl Future<Output = io::Result<TcpStream>> + Send {
            self.0.notify_waiters();
            std::future::pending()
        }
    }

    fn reserved_client_hello() -> Vec<u8> {
        client_hello_for(RESERVED_CONTROL_SNI)
    }

    fn client_hello_for(server_name: &str) -> Vec<u8> {
        let hostname = server_name.as_bytes();
        let mut names = vec![0];
        names.extend_from_slice(&(u16::try_from(hostname.len()).unwrap_or(0)).to_be_bytes());
        names.extend_from_slice(hostname);
        let mut server_name = Vec::new();
        server_name.extend_from_slice(&(u16::try_from(names.len()).unwrap_or(0)).to_be_bytes());
        server_name.extend_from_slice(&names);
        let mut extensions = Vec::new();
        extensions.extend_from_slice(&0_u16.to_be_bytes());
        extensions
            .extend_from_slice(&(u16::try_from(server_name.len()).unwrap_or(0)).to_be_bytes());
        extensions.extend_from_slice(&server_name);

        let mut body = vec![0x03, 0x03];
        body.extend([0x55; 32]);
        body.push(0);
        body.extend_from_slice(&2_u16.to_be_bytes());
        body.extend([0x13, 0x01, 1, 0]);
        body.extend_from_slice(&(u16::try_from(extensions.len()).unwrap_or(0)).to_be_bytes());
        body.extend_from_slice(&extensions);
        let mut handshake = vec![1];
        handshake.extend_from_slice(&[
            u8::try_from(body.len() >> 16).unwrap_or(0),
            u8::try_from(body.len() >> 8).unwrap_or(0),
            u8::try_from(body.len()).unwrap_or(0),
        ]);
        handshake.extend_from_slice(&body);
        let mut record = vec![0x16, 0x03, 0x01];
        record.extend_from_slice(&(u16::try_from(handshake.len()).unwrap_or(0)).to_be_bytes());
        record.extend_from_slice(&handshake);
        record
    }

    async fn tcp_pair() -> Result<(TcpStream, TcpStream), io::Error> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let client = TcpStream::connect(address).await?;
        let (server, _) = listener.accept().await?;
        Ok((client, server))
    }

    #[tokio::test(start_paused = true)]
    async fn control_dial_timeout_releases_the_sni_permit_before_routing() -> Result<(), io::Error>
    {
        let (mut client, server) = tcp_pair().await?;
        client.write_all(&reserved_client_hello()).await?;
        let permits = Arc::new(Semaphore::new(1));
        let connect_entered = Arc::new(Notify::new());
        let entered_wait = connect_entered.notified();
        let task = tokio::spawn(handle_client(
            server,
            SocketAddr::from(([127, 0, 0, 1], 0)),
            registry::Registry::default(),
            SocketAddr::from(([127, 0, 0, 1], 0)),
            None,
            Duration::from_secs(1),
            Arc::clone(&permits),
            Arc::new(Semaphore::new(MAX_HELD_REFUSALS)),
            NeverReadyControlConnector(Arc::clone(&connect_entered)),
            TokioControlConnector,
        ));
        entered_wait.await;
        assert_eq!(permits.available_permits(), 1);
        tokio::time::advance(CONTROL_SPLICE_CONNECT_DEADLINE).await;
        task.await.map_err(io::Error::other)?;
        let mut byte = [0_u8; 1];
        assert!(matches!(client.read(&mut byte).await, Ok(0) | Err(_)));
        Ok(())
    }

    #[tokio::test]
    async fn sni_admission_gate_rejects_the_connection_after_256_slots() -> Result<(), io::Error> {
        let logs = LogBuffer(Arc::new(Mutex::new(Vec::new())));
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .without_time()
            .with_writer(logs.clone())
            .finish();
        let _guard = tracing::subscriber::set_default(subscriber);

        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let mut clients = Vec::new();
        let mut servers = Vec::new();
        for _ in 0..=MAX_SNI_ADMISSION_SLOTS {
            clients.push(TcpStream::connect(address).await?);
            servers.push(listener.accept().await?.0);
        }
        let permits = Arc::new(Semaphore::new(MAX_SNI_ADMISSION_SLOTS));
        let mut pending = Vec::new();
        for server in servers.drain(..MAX_SNI_ADMISSION_SLOTS) {
            pending.push(tokio::spawn(handle_client(
                server,
                SocketAddr::from(([127, 0, 0, 1], 0)),
                registry::Registry::default(),
                SocketAddr::from(([127, 0, 0, 1], 0)),
                None,
                Duration::from_mins(1),
                Arc::clone(&permits),
                Arc::new(Semaphore::new(MAX_HELD_REFUSALS)),
                NeverReadyControlConnector(Arc::new(Notify::new())),
                TokioControlConnector,
            )));
        }
        assert!(
            tokio::time::timeout(Duration::from_secs(1), async {
                while permits.available_permits() != 0 {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .is_ok()
        );
        let last_server = servers
            .pop()
            .ok_or_else(|| io::Error::other("overload test has no server connection"))?;
        handle_client(
            last_server,
            SocketAddr::from(([127, 0, 0, 1], 0)),
            registry::Registry::default(),
            SocketAddr::from(([127, 0, 0, 1], 0)),
            None,
            Duration::from_mins(1),
            Arc::clone(&permits),
            Arc::new(Semaphore::new(MAX_HELD_REFUSALS)),
            NeverReadyControlConnector(Arc::new(Notify::new())),
            TokioControlConnector,
        )
        .await;
        let mut rejected_client = clients
            .pop()
            .ok_or_else(|| io::Error::other("overload test has no client connection"))?;
        let mut byte = [0_u8; 1];
        assert!(matches!(rejected_client.read(&mut byte).await, Ok(0)));
        for task in pending {
            task.abort();
        }

        let output = String::from_utf8(logs.0.lock().unwrap().clone()).unwrap();
        assert!(output.contains("client rejected: admission capacity exceeded"));
        assert!(!output.contains("invalid client hello"));
        Ok(())
    }

    #[tokio::test]
    async fn handle_client_diagnostics_malformed_hello_and_invalid_hostname()
    -> Result<(), io::Error> {
        let logs = LogBuffer(Arc::new(Mutex::new(Vec::new())));
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .without_time()
            .with_writer(logs.clone())
            .finish();
        let _guard = tracing::subscriber::set_default(subscriber);

        let permits = Arc::new(Semaphore::new(10));

        // 1. Malformed bytes -> client rejected: invalid client hello
        let (mut client1, server1) = tcp_pair().await?;
        client1.write_all(b"malformed-bytes").await?;
        drop(client1);
        handle_client(
            server1,
            SocketAddr::from(([127, 0, 0, 1], 0)),
            registry::Registry::default(),
            SocketAddr::from(([127, 0, 0, 1], 0)),
            None,
            Duration::from_millis(50),
            Arc::clone(&permits),
            Arc::new(Semaphore::new(MAX_HELD_REFUSALS)),
            TokioControlConnector,
            TokioControlConnector,
        )
        .await;

        let output1 = String::from_utf8(logs.0.lock().unwrap().clone()).unwrap();
        assert!(output1.contains("client rejected: invalid client hello"));

        // 2. Invalid hostname -> client rejected: invalid hostname
        logs.0.lock().unwrap().clear();
        let (mut client2, server2) = tcp_pair().await?;
        client2
            .write_all(&client_hello_for("not-a-valid-hostname!"))
            .await?;
        drop(client2);
        handle_client(
            server2,
            SocketAddr::from(([127, 0, 0, 1], 0)),
            registry::Registry::default(),
            SocketAddr::from(([127, 0, 0, 1], 0)),
            None,
            Duration::from_millis(50),
            Arc::clone(&permits),
            Arc::new(Semaphore::new(MAX_HELD_REFUSALS)),
            TokioControlConnector,
            TokioControlConnector,
        )
        .await;

        let output2 = String::from_utf8(logs.0.lock().unwrap().clone()).unwrap();
        assert!(output2.contains("client rejected: invalid hostname"));
        Ok(())
    }

    const UNRESPONSIVE_TEST_HOSTNAME: &str = "abcdefgh.solstone.me";

    async fn registry_with_silent_journal() -> Result<
        (
            registry::Registry,
            Arc<registry::RegisteredJournal>,
            tokio::io::DuplexStream,
            frame_dialer::DialerStream,
        ),
        io::Error,
    > {
        let (carrier, peer) = tokio::io::duplex(64 * 1024);
        let signing = ed25519_dalek::SigningKey::from_bytes(&[23; 32]);
        let identity = pop_auth::RenewalIdentity::new(
            UNRESPONSIVE_TEST_HOSTNAME.to_owned(),
            String::from("instance-unresponsive"),
            signing.verifying_key(),
        );
        let (journal, control) =
            registry::RegisteredJournal::new_for_lease_test(carrier, identity, u64::MAX)
                .await
                .map_err(io::Error::other)?;
        let registry = registry::Registry::default();
        registry
            .insert_for_test(UNRESPONSIVE_TEST_HOSTNAME.to_owned(), Arc::clone(&journal))
            .await;
        Ok((registry, journal, peer, control))
    }

    // These two fixtures deliberately exercise the same process-wide budget.
    static TEST_BUDGET: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    #[tokio::test(start_paused = true)]
    async fn saturated_public_repositories_still_route_agent_traffic() -> io::Result<()> {
        let _exclusive = TEST_BUDGET.lock().await;
        let (registry, _agent, mut peer, _control) = registry_with_silent_journal().await?;
        let mut hosts = Vec::new();
        for host in ["one.test", "two.test", "three.test"] {
            let mut identity = pop_auth::RenewalIdentity::new(
                host.into(),
                "instance".into(),
                ed25519_dalek::SigningKey::from_bytes(&[31; 32]).verifying_key(),
            );
            identity.pds = true;
            let (carrier, other) = tokio::io::duplex(64 * 1024);
            let (journal, control) =
                registry::RegisteredJournal::new_for_lease_test(carrier, identity, u64::MAX)
                    .await
                    .map_err(io::Error::other)?;
            registry.insert_for_test(host.into(), journal.clone()).await;
            hosts.push((journal, other, control));
        }
        let mut permits = Vec::new();
        for (journal, _, _) in hosts.iter().take(2) {
            for _ in 0..64 {
                permits.push(journal.admit_client().map_err(io::Error::other)?);
            }
            assert!(journal.admit_client().is_err());
        }
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        let (mut agent_client, mut server) = tokio::io::duplex(1024);
        let marker = b"agent-header";
        assert!(matches!(
            route_to_journal(
                &mut server,
                &registry,
                "three.test",
                Ok(marker.to_vec()),
                deadline
            )
            .await,
            JournalRoute::Refused
        ));
        agent_client.write_all(b"authenticated-client").await?;
        let read_client = async {
            let mut bytes = Vec::new();
            loop {
                if peer.read_buf(&mut bytes).await? == 0 {
                    return Err(io::Error::other("agent closed"));
                }
                if bytes.windows(20).any(|v| v == b"authenticated-client") {
                    assert!(bytes.windows(marker.len()).any(|v| v == marker));
                    return Ok(());
                }
            }
        };
        tokio::select! {
            _=route_to_journal(&mut server,&registry,UNRESPONSIVE_TEST_HOSTNAME,Ok(marker.to_vec()),deadline)=>return Err(io::Error::other("agent refused")),
            result=tokio::time::timeout_at(deadline,read_client)=>result??,
        }
        drop(permits);
        assert_idle_response_reset(&registry, &mut hosts[2].1).await?;
        assert_unread_response_releases_route(&registry, &mut hosts[2].1).await?;
        assert!(!hosts[2].0.is_retired());
        assert!(hosts[2].0.admit_client().is_ok());
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn pending_open_timeout_fences_the_stalled_generation() -> io::Result<()> {
        use spl_core::frame::{FLAG_OPEN, Frame, FrameDecoder};
        let _exclusive = TEST_BUDGET.lock().await;
        let (registry, agent, _peer, _control) = registry_with_silent_journal().await?;
        let name = "stalled.test";
        let size = Frame::new(1, FLAG_OPEN, Vec::new())
            .encode()
            .map_err(io::Error::other)?
            .len();
        let (carrier, mut peer) = tokio::io::duplex(size);
        let mut identity = pop_auth::RenewalIdentity::new(
            name.into(),
            "instance".into(),
            ed25519_dalek::SigningKey::from_bytes(&[31; 32]).verifying_key(),
        );
        identity.pds = true;
        let (journal, _control) =
            registry::RegisteredJournal::new_for_lease_test(carrier, identity, u64::MAX)
                .await
                .map_err(io::Error::other)?;
        registry.insert_for_test(name.into(), journal.clone()).await;
        let (_client, mut socket) = tokio::io::duplex(32);
        for _ in 0..68 {
            let end = tokio::time::Instant::now() + Duration::from_secs(5);
            assert!(matches!(
                route_to_journal(&mut socket, &registry, name, Ok(vec![1]), end).await,
                JournalRoute::Refused
            ));
            assert!(journal.is_retired());
        }
        assert!(registry.lookup(name).await.is_none());
        assert!(agent.open_stream().await.is_ok());
        tokio::time::timeout(Duration::from_secs(2), journal.wait_until_gone()).await?;
        assert!(peer.write_all(b"closed").await.is_err());
        let mut bytes = Vec::new();
        tokio::time::timeout(Duration::from_secs(10), peer.read_to_end(&mut bytes)).await??;
        let mut decoder = FrameDecoder::new();
        decoder.feed(&bytes);
        assert_eq!(bytes.len(), size);
        assert_eq!(
            decoder
                .next_frame()
                .map_err(io::Error::other)?
                .unwrap()
                .stream_id,
            1
        );
        Ok(())
    }

    async fn assert_unread_response_releases_route(
        registry: &registry::Registry,
        peer: &mut tokio::io::DuplexStream,
    ) -> io::Result<()> {
        use spl_core::frame::{FLAG_CLOSE, FLAG_DATA, FLAG_OPEN, Frame, FrameDecoder};
        let (_client, mut socket) = tokio::io::duplex(1);
        let respond = async {
            let mut bytes = [0; 4096];
            let mut decoder = FrameDecoder::new();
            let id = loop {
                let n = peer.read(&mut bytes).await?;
                assert_ne!(n, 0);
                decoder.feed(&bytes[..n]);
                if let Some(frame) = decoder.next_frame().map_err(io::Error::other)? {
                    assert_eq!(frame.flags, FLAG_OPEN);
                    break frame.stream_id;
                }
            };
            for frame in [
                Frame::new(id, FLAG_DATA, vec![1; 2048]),
                Frame::new(id, FLAG_CLOSE, vec![]),
            ] {
                peer.write_all(&frame.encode().map_err(io::Error::other)?)
                    .await?;
            }
            Ok::<(), io::Error>(())
        };
        let now = tokio::time::Instant::now();
        let route = route_to_journal(
            &mut socket,
            registry,
            "three.test",
            Ok(vec![1]),
            now + Duration::from_secs(5),
        );
        let (result, sent) = tokio::time::timeout(Duration::from_secs(32), async {
            tokio::join!(route, respond)
        })
        .await?;
        sent?;
        assert!(matches!(result, JournalRoute::Done));
        assert!(now.elapsed() >= PDS_DRAIN);
        Ok(())
    }

    async fn assert_idle_response_reset(
        registry: &registry::Registry,
        peer: &mut tokio::io::DuplexStream,
    ) -> io::Result<()> {
        // A client half-closes after sending its request. The real dialer
        // must send a reset after the responding journal stops making progress.
        use spl_core::frame::{FLAG_CLOSE, FLAG_DATA, FLAG_RESET, Frame, FrameDecoder};
        let (mut client, mut socket) = tokio::io::duplex(1024);
        client.shutdown().await?;
        let marker = b"header";
        let mut decoder = FrameDecoder::new();
        let exchange = async {
            let mut bytes = [0; 4096];
            let mut closed = false;
            loop {
                let n = peer.read(&mut bytes).await?;
                assert_ne!(n, 0);
                decoder.feed(&bytes[..n]);
                while let Some(frame) = decoder.next_frame().map_err(io::Error::other)? {
                    if frame.flags == FLAG_CLOSE {
                        closed = true;
                        peer.write_all(
                            &Frame::new(frame.stream_id, FLAG_DATA, vec![1])
                                .encode()
                                .map_err(io::Error::other)?,
                        )
                        .await?;
                    }
                    if frame.flags == FLAG_RESET {
                        assert!(closed);
                        assert_eq!(frame.stream_id, 3);
                        return Ok::<(), io::Error>(());
                    }
                }
            }
        };
        let routed = route_to_journal(
            &mut socket,
            registry,
            "three.test",
            Ok(marker.to_vec()),
            tokio::time::Instant::now() + Duration::from_secs(5),
        );
        let (route, reset) = tokio::time::timeout(Duration::from_secs(32), async {
            tokio::join!(routed, exchange)
        })
        .await?;
        assert!(matches!(route, JournalRoute::Done));
        reset?;

        Ok(())
    }

    fn unresponsive_client_task(
        server: TcpStream,
        registry: registry::Registry,
    ) -> tokio::task::JoinHandle<()> {
        tokio::spawn(handle_client(
            server,
            SocketAddr::from(([127, 0, 0, 1], 0)),
            registry,
            SocketAddr::from(([127, 0, 0, 1], 0)),
            None,
            Duration::from_secs(1),
            Arc::new(Semaphore::new(MAX_SNI_ADMISSION_SLOTS)),
            Arc::new(Semaphore::new(MAX_HELD_REFUSALS)),
            NeverReadyControlConnector(Arc::new(Notify::new())),
            TokioControlConnector,
        ))
    }

    #[tokio::test(start_paused = true)]
    async fn a_silent_registered_journal_loses_the_client_and_its_registration()
    -> Result<(), io::Error> {
        let (registry, journal, _peer, _control) = registry_with_silent_journal().await?;
        let (mut client, server) = tcp_pair().await?;
        client
            .write_all(&client_hello_for(UNRESPONSIVE_TEST_HOSTNAME))
            .await?;
        let task = unresponsive_client_task(server, registry.clone());
        tokio::time::advance(ROUTED_FIRST_RESPONSE_DEADLINE + Duration::from_secs(1)).await;
        task.await.map_err(io::Error::other)?;

        let mut byte = [0_u8; 1];
        assert!(matches!(client.read(&mut byte).await, Ok(0) | Err(_)));
        assert!(registry.lookup(UNRESPONSIVE_TEST_HOSTNAME).await.is_none());
        assert!(matches!(
            journal.open_stream().await,
            Err(registry::RegistryError::Retired)
        ));
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn a_pds_client_cannot_hold_a_finished_stream_open() -> Result<(), io::Error> {
        let (mut client, mut server) = tokio::io::duplex(1024);
        let (mut peer, stream) = tokio::io::duplex(1024);
        let task = tokio::spawn(async move {
            let flag = crate::routed::FirstByteFlag::default();
            let mut stream = crate::routed::FirstByteWitness::new(stream, flag.clone());
            super::splice_pds(
                &mut server,
                &mut stream,
                &flag,
                tokio::time::Instant::now() + ROUTED_FIRST_RESPONSE_DEADLINE,
            )
            .await
        });
        peer.write_all(b"hello").await?;
        let mut buf = [0; 5];
        client.read_exact(&mut buf).await?;
        tokio::time::advance(Duration::from_secs(90)).await;
        assert!(!task.is_finished());
        peer.shutdown().await?;
        assert_eq!(client.read(&mut buf).await?, 0);
        tokio::time::advance(Duration::from_secs(29)).await;
        tokio::task::yield_now().await;
        assert!(!task.is_finished());
        assert!(matches!(
            tokio::time::timeout(Duration::from_secs(2), task)
                .await?
                .unwrap(),
            super::SpliceEnd::Closed(_)
        ));
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn an_answering_journal_keeps_a_client_past_the_deadline() -> Result<(), io::Error> {
        let (registry, _journal, mut peer, _control) = registry_with_silent_journal().await?;
        let (mut client, server) = tcp_pair().await?;
        client
            .write_all(&client_hello_for(UNRESPONSIVE_TEST_HOSTNAME))
            .await?;
        let task = unresponsive_client_task(server, registry.clone());

        let mut carrier = Vec::new();
        let stream_id = loop {
            let mut chunk = [0_u8; 4096];
            let read = peer.read(&mut chunk).await?;
            carrier.extend_from_slice(&chunk[..read]);
            let mut decoder = FrameDecoder::new();
            decoder.feed(&carrier);
            let mut opened = None;
            while let Ok(Some(frame)) = decoder.next_frame() {
                if frame.flags & FLAG_OPEN != 0 {
                    opened = Some(frame.stream_id);
                }
            }
            if let Some(stream_id) = opened {
                break stream_id;
            }
        };
        let answer = Frame {
            stream_id,
            flags: FLAG_DATA,
            payload: vec![0x16],
        };
        peer.write_all(&answer.encode().map_err(io::Error::other)?)
            .await?;
        peer.flush().await?;
        tokio::time::advance(ROUTED_FIRST_RESPONSE_DEADLINE * 4).await;
        tokio::task::yield_now().await;

        assert!(!task.is_finished());
        assert!(registry.lookup(UNRESPONSIVE_TEST_HOSTNAME).await.is_some());
        task.abort();
        Ok(())
    }

    #[derive(Debug, PartialEq, Eq)]
    enum ClientClose {
        Fin,
        Reset,
    }

    #[derive(Debug, PartialEq, Eq)]
    struct ClientObservation {
        held: Duration,
        bytes: Vec<u8>,
        close: ClientClose,
    }

    #[derive(Clone, Copy, Debug)]
    enum ClientSends {
        /// A `ClientHello`, then nothing, as a real TLS client does.
        Hello,
        /// A `ClientHello`, then the client's write half is shut down.
        HelloThenHalfClose,
        /// A `ClientHello`, then more than one journal stream accepts.
        HelloThenFlood,
    }

    /// Drive one client to `hostname` and record what that client can see of
    /// the bridge: how long it is held, what it is sent, and how it is closed.
    async fn observe_routed_client(
        registry: registry::Registry,
        hostname: &str,
        sends: ClientSends,
        held_refusals: Arc<Semaphore>,
    ) -> Result<ClientObservation, io::Error> {
        let (mut client, server) = tcp_pair().await?;
        client.write_all(&client_hello_for(hostname)).await?;
        // Start the virtual clock measurement after the real socket becomes readable.
        server.readable().await?;
        let started = tokio::time::Instant::now();
        let task = tokio::spawn(handle_client(
            server,
            SocketAddr::from(([127, 0, 0, 1], 0)),
            registry,
            SocketAddr::from(([127, 0, 0, 1], 0)),
            None,
            Duration::from_secs(1),
            Arc::new(Semaphore::new(MAX_SNI_ADMISSION_SLOTS)),
            held_refusals,
            NeverReadyControlConnector(Arc::new(Notify::new())),
            TokioControlConnector,
        ));
        let (mut reader, mut writer) = client.into_split();
        let flood = match sends {
            ClientSends::Hello => None,
            ClientSends::HelloThenHalfClose => {
                writer.shutdown().await?;
                None
            }
            ClientSends::HelloThenFlood => Some(tokio::spawn(async move {
                let filler = vec![0x17_u8; 64 * 1024];
                for _ in 0..(4 * spl_core::mux::INITIAL_WINDOW / filler.len()) {
                    if writer.write_all(&filler).await.is_err() {
                        break;
                    }
                }
            })),
        };
        task.await.map_err(io::Error::other)?;
        let held = started.elapsed();
        let mut bytes = Vec::new();
        let close = loop {
            let mut chunk = [0_u8; 1024];
            match reader.read(&mut chunk).await {
                Ok(0) => break ClientClose::Fin,
                Ok(read) => bytes.extend_from_slice(&chunk[..read]),
                Err(error) if error.kind() == io::ErrorKind::ConnectionReset => {
                    break ClientClose::Reset;
                }
                Err(error) => return Err(error),
            }
        };
        if let Some(flood) = flood {
            flood.await.map_err(io::Error::other)?;
        }
        Ok(ClientObservation { held, bytes, close })
    }

    #[tokio::test(start_paused = true)]
    async fn a_label_without_a_usable_registration_looks_like_a_sleeping_journal()
    -> Result<(), io::Error> {
        for (sends, close) in [
            (ClientSends::Hello, ClientClose::Fin),
            (ClientSends::HelloThenHalfClose, ClientClose::Fin),
            (ClientSends::HelloThenFlood, ClientClose::Reset),
        ] {
            let expected = ClientObservation {
                held: ROUTED_FIRST_RESPONSE_DEADLINE,
                bytes: Vec::new(),
                close,
            };
            let held_refusals = || Arc::new(Semaphore::new(MAX_HELD_REFUSALS));

            let (asleep, _journal, _peer, _control) = registry_with_silent_journal().await?;
            let asleep =
                observe_routed_client(asleep, UNRESPONSIVE_TEST_HOSTNAME, sends, held_refusals())
                    .await?;
            assert_eq!(asleep, expected, "asleep, {sends:?}");

            let not_parked = observe_routed_client(
                registry::Registry::default(),
                UNRESPONSIVE_TEST_HOSTNAME,
                sends,
                held_refusals(),
            )
            .await?;
            assert_eq!(not_parked, expected, "not parked, {sends:?}");

            // A registration that is still listed but can no longer open a
            // stream is refused the same way.
            let (unopenable, journal, _peer, _control) = registry_with_silent_journal().await?;
            journal.retire();
            let unopenable = observe_routed_client(
                unopenable,
                UNRESPONSIVE_TEST_HOSTNAME,
                sends,
                held_refusals(),
            )
            .await?;
            assert_eq!(unopenable, expected, "stream open failed, {sends:?}");
        }
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn refusals_past_the_hold_bound_are_closed_at_once() -> Result<(), io::Error> {
        let logs = LogBuffer(Arc::new(Mutex::new(Vec::new())));
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .without_time()
            .with_writer(logs.clone())
            .finish();
        let _guard = tracing::subscriber::set_default(subscriber);

        let observed = observe_routed_client(
            registry::Registry::default(),
            UNRESPONSIVE_TEST_HOSTNAME,
            ClientSends::Hello,
            Arc::new(Semaphore::new(0)),
        )
        .await?;
        assert_eq!(observed.held, Duration::ZERO);
        assert!(observed.bytes.is_empty());

        let output = String::from_utf8(logs.0.lock().unwrap().clone()).unwrap();
        assert!(output.contains("refusal hold capacity exceeded"));
        Ok(())
    }

    #[test]
    fn acceptance_criterion_12_admission_events_are_fixed_and_exhaustive() {
        for error in [
            PopError::TokenRejected,
            PopError::HostnameMismatch,
            PopError::TokenTimeInvalid,
        ] {
            assert!(matches!(
                pop_admission_event(&error),
                BridgeLogEvent::JournalRegistrationTokenRejected
            ));
        }
        for error in [
            PopError::JwksUnavailable,
            PopError::JwksKeyUnavailable,
            PopError::JwksUrl,
            PopError::JwksTlsConfiguration,
        ] {
            assert!(matches!(
                pop_admission_event(&error),
                BridgeLogEvent::JournalRegistrationJwksUnavailable
            ));
        }
        assert!(matches!(
            pop_admission_event(&PopError::NonceOutstandingCapacity),
            BridgeLogEvent::JournalRegistrationNonceOutstandingCapacity
        ));
        assert!(matches!(
            pop_admission_event(&PopError::NonceSpentCapacity),
            BridgeLogEvent::JournalRegistrationNonceSpentCapacity
        ));
        for error in [PopError::NonceCollisionExhausted, PopError::Randomness] {
            assert!(matches!(
                pop_admission_event(&error),
                BridgeLogEvent::JournalRegistrationNonceGenerationFailed
            ));
        }
        for error in [
            PopError::Io,
            PopError::MessageTooLarge,
            PopError::InvalidMessage,
            PopError::ChallengeTimeInvalid,
            PopError::InvalidProof,
            PopError::NonceReplay,
        ] {
            assert!(matches!(
                pop_admission_event(&error),
                BridgeLogEvent::JournalRegistrationFramingOrProofRejected
            ));
        }

        for error in [
            RegistryError::Expired,
            RegistryError::AdmissionDeadlineExceeded,
        ] {
            assert!(matches!(
                registry_admission_event(&error),
                BridgeLogEvent::JournalRegistrationRejectedAdmissionTimeout
            ));
        }
        for error in [
            RegistryError::Retired,
            RegistryError::OpenTimedOut,
            RegistryError::Dialer(DialerError::ConnectionClosed),
        ] {
            assert!(matches!(
                registry_admission_event(&error),
                BridgeLogEvent::JournalRegistrationRegistryFailed
            ));
        }

        for event in [
            BridgeLogEvent::JournalLeaseRenewalChallengeUndeliverable,
            BridgeLogEvent::JournalLeaseRenewalChallengeWritten,
            BridgeLogEvent::JournalLeaseRenewalResponseTimedOut,
            BridgeLogEvent::ClientRejectedJournalUnresponsive,
            BridgeLogEvent::JournalRetiredUnresponsive,
            BridgeLogEvent::JournalLeaseRenewalRetryableAttemptFailed,
            BridgeLogEvent::JournalLeaseRenewalTerminalPoisoned,
            BridgeLogEvent::JournalLeaseRenewalNonceOutstandingCapacity,
            BridgeLogEvent::JournalLeaseRenewalNonceSpentCapacity,
            BridgeLogEvent::JournalLeaseRenewed,
            BridgeLogEvent::JournalLeaseExpiredWallClock,
            BridgeLogEvent::ControlCertificateStartupFailed,
            BridgeLogEvent::ControlCertificateReloadFailed,
            BridgeLogEvent::ClientRejectedCapacity,
            BridgeLogEvent::ClientRejectedInvalidClientHello,
            BridgeLogEvent::ClientRejectedInvalidHostname,
            BridgeLogEvent::ClientAcmeForwardFailed,
            BridgeLogEvent::ClientRefusalHoldCapacity,
            BridgeLogEvent::AcmeTargetRejected,
            BridgeLogEvent::BridgeShutdownReceived,
            BridgeLogEvent::BridgeDrainTimedOut,
        ] {
            event.emit();
        }
    }

    #[test]
    fn acceptance_criterion_renewal_12_lease_events_do_not_reflect_peer_data() {
        let logs = LogBuffer(Arc::new(Mutex::new(Vec::new())));
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .without_time()
            .with_writer(logs.clone())
            .finish();

        tracing::subscriber::with_default(subscriber, || {
            for event in [
                BridgeLogEvent::JournalLeaseRenewalChallengeUndeliverable,
                BridgeLogEvent::JournalLeaseRenewalChallengeWritten,
                BridgeLogEvent::JournalLeaseRenewalResponseTimedOut,
                BridgeLogEvent::ClientRejectedJournalUnresponsive,
                BridgeLogEvent::JournalRetiredUnresponsive,
                BridgeLogEvent::JournalLeaseRenewalRetryableAttemptFailed,
                BridgeLogEvent::JournalLeaseRenewalTerminalPoisoned,
                BridgeLogEvent::JournalLeaseRenewalNonceOutstandingCapacity,
                BridgeLogEvent::JournalLeaseRenewalNonceSpentCapacity,
                BridgeLogEvent::JournalLeaseRenewed,
                BridgeLogEvent::JournalLeaseExpiredWallClock,
            ] {
                event.emit();
            }
        });

        let output = String::from_utf8(logs.0.lock().unwrap().clone()).unwrap();
        for peer_value in [
            "eyJhbGciOiJFZERTQSJ9.payload.signature",
            "journal.example.test",
            "8488ae64-b592-80a3-97c6-490e995daa85",
            "AAECAwQFBgcICQoLDA0ODw",
            "127.0.0.1:443",
            "nonce-or-proof-bytes",
        ] {
            assert!(!output.contains(peer_value));
        }
    }
}
