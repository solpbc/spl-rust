// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 sol pbc

//! Secret-free JSON response and error envelopes for [`crate::abi`].

use serde::Serialize;
use spl_core::mux::PeerResetReason;
use spl_core::pairlink::PairLinkError;
use spl_transport::handshake::HandshakeFailure;
use spl_transport::journal_bridge::BridgeStartError;
use spl_transport::pairing::{DirectPairCandidateOutcome, DirectPairFailure};
use spl_transport::relay_pairing::RelayPairFailure;
use spl_transport::session::{SessionError, SessionStreamError};
use spl_transport::{RelayError, TransportError, UnknownJournal, transport_error_code};
use zeroize::Zeroizing;

#[derive(Serialize)]
struct OkEnvelope<T: Serialize> {
    ok: bool,
    value: T,
}

#[derive(Serialize)]
struct ErrEnvelope {
    ok: bool,
    error: AbiError,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct PairLinkErrorDetail {
    pub(crate) kind: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) expected: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) got: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) address: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) count: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) address_type: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) tag: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) version: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) symbol: Option<String>,
}

impl PairLinkErrorDetail {
    fn of(kind: &'static str) -> Self {
        Self {
            kind,
            expected: None,
            got: None,
            address: None,
            count: None,
            address_type: None,
            tag: None,
            version: None,
            symbol: None,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct UnknownJournalJson {
    pub(crate) address: Option<String>,
    pub(crate) jid: Option<String>,
}

impl From<&UnknownJournal> for UnknownJournalJson {
    fn from(value: &UnknownJournal) -> Self {
        Self {
            address: value.address.clone(),
            jid: value.jid.clone(),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct CandidateOutcomeJson {
    pub(crate) ordinal: usize,
    pub(crate) host: String,
    pub(crate) port: u16,
    pub(crate) succeeded: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) error_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) alert_code: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) unknown_journal_jid: Option<String>,
}

impl From<&DirectPairCandidateOutcome> for CandidateOutcomeJson {
    fn from(value: &DirectPairCandidateOutcome) -> Self {
        Self {
            ordinal: value.ordinal,
            host: value.host.clone(),
            port: value.port,
            succeeded: value.succeeded,
            error_code: value.error_code.clone(),
            alert_code: value.alert_code,
            unknown_journal_jid: value.unknown_journal_jid.clone(),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct AbiError {
    pub(crate) code: String,
    pub(crate) message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) pair_link: Option<PairLinkErrorDetail>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) http_status: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) alert_code: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) window_closed: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) relay_error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) relay_ws_close: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) relay_upgrade_status: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) failure: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) unknown_journal: Option<UnknownJournalJson>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) peer_reset_reason: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) peer_reset_code: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) timed_out: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) outcomes: Option<Vec<CandidateOutcomeJson>>,
}

impl AbiError {
    pub(crate) fn simple(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
            pair_link: None,
            http_status: None,
            alert_code: None,
            window_closed: None,
            relay_error: None,
            relay_ws_close: None,
            relay_upgrade_status: None,
            failure: None,
            unknown_journal: None,
            peer_reset_reason: None,
            peer_reset_code: None,
            timed_out: None,
            outcomes: None,
        }
    }

    pub(crate) fn from_pair_link(err: &PairLinkError) -> Self {
        let detail = match err {
            PairLinkError::MissingFragment => PairLinkErrorDetail::of("missing_fragment"),
            PairLinkError::Crockford(spl_core::crockford::CrockfordError::InvalidSymbol(ch)) => {
                PairLinkErrorDetail {
                    symbol: Some(ch.to_string()),
                    ..PairLinkErrorDetail::of("invalid_symbol")
                }
            }
            PairLinkError::Crockford(spl_core::crockford::CrockfordError::NonZeroPadding) => {
                PairLinkErrorDetail::of("non_zero_padding")
            }
            PairLinkError::UnsupportedVersion(version) => PairLinkErrorDetail {
                version: Some(*version),
                ..PairLinkErrorDetail::of("unsupported_version")
            },
            PairLinkError::UnsupportedAddressType(address_type) => PairLinkErrorDetail {
                address_type: Some(*address_type),
                ..PairLinkErrorDetail::of("unsupported_address_type")
            },
            PairLinkError::InvalidCandidateCount { count } => PairLinkErrorDetail {
                count: Some(*count),
                ..PairLinkErrorDetail::of("invalid_candidate_count")
            },
            PairLinkError::DisallowedDirectIpv4 { address } => PairLinkErrorDetail {
                address: Some(address.clone()),
                ..PairLinkErrorDetail::of("disallowed_direct_ipv4")
            },
            PairLinkError::UnknownCaFpTag(tag) => PairLinkErrorDetail {
                tag: Some(*tag),
                ..PairLinkErrorDetail::of("unknown_ca_fp_tag")
            },
            PairLinkError::LengthMismatch { expected, got } => PairLinkErrorDetail {
                expected: Some(*expected),
                got: Some(*got),
                ..PairLinkErrorDetail::of("length_mismatch")
            },
            PairLinkError::BadRelayOrigin => PairLinkErrorDetail::of("bad_relay_origin"),
            PairLinkError::Truncated { expected, got } => PairLinkErrorDetail {
                expected: Some(*expected),
                got: Some(*got),
                ..PairLinkErrorDetail::of("truncated")
            },
        };
        let mut base = Self::simple("pair_link", err.to_string());
        base.pair_link = Some(detail);
        base
    }

    pub(crate) fn from_transport(err: &TransportError) -> Self {
        let code = transport_error_code(err);
        let mut out = Self::simple(code, sanitize_transport_message(err));
        out.failure = Some(failure_str(HandshakeFailure::classify(err)));
        match err {
            TransportError::Rejected { status, .. } => {
                out.http_status = Some(*status);
                out.window_closed = Some(*status == 410);
            }
            TransportError::RelayControlRejected { status, .. } => {
                out.http_status = Some(*status);
            }
            TransportError::PairWindowClosed => {
                out.alert_code = Some(116);
                out.window_closed = Some(true);
            }
            TransportError::TlsAccessDenied => {
                out.alert_code = Some(49);
            }
            TransportError::TlsCertificateUnknown => {
                out.alert_code = Some(46);
            }
            TransportError::UnknownJournal(unknown) => {
                out.unknown_journal = Some(UnknownJournalJson::from(unknown));
            }
            TransportError::Relay(relay) => {
                out.relay_error = Some(relay_error_str(*relay).to_string());
                if *relay == RelayError::PairWindowClosed {
                    out.window_closed = Some(true);
                }
                if *relay == RelayError::Stalled {
                    out.timed_out = Some(true);
                }
            }
            TransportError::Io(io_err) => {
                if io_err.kind() == std::io::ErrorKind::TimedOut {
                    out.timed_out = Some(true);
                }
                out.alert_code = spl_transport::tls_alert_code(io_err);
            }
            _ => {}
        }
        out
    }

    pub(crate) fn from_direct_pair_failure(failure: &DirectPairFailure) -> Self {
        let mut out = Self::from_transport(&failure.error);
        if let Some(status) = failure.http_status {
            out.http_status = Some(status);
        }
        if let Some(alert) = failure.alert_code {
            out.alert_code = Some(alert);
        }
        out.window_closed = Some(failure.window_closed);
        out.outcomes = Some(
            failure
                .outcomes
                .iter()
                .map(CandidateOutcomeJson::from)
                .collect(),
        );
        out
    }

    pub(crate) fn from_relay_pair_failure(failure: &RelayPairFailure) -> Self {
        let mut out = Self::from_transport(&failure.error);
        out.window_closed = Some(failure.window_closed);
        out
    }

    pub(crate) fn from_session(err: &SessionError) -> Self {
        let (peer_reset_reason, peer_reset_code) =
            err.peer_reset_reason.map_or((None, None), |r| {
                (Some(peer_reset_str(r)), Some(peer_reset_code(r)))
            });
        Self {
            code: err.code.clone(),
            message: err.message.clone(),
            pair_link: None,
            http_status: None,
            alert_code: err.alert_code,
            window_closed: None,
            relay_error: err.relay_error.map(|r| relay_error_str(r).to_string()),
            relay_ws_close: err.relay_ws_close,
            relay_upgrade_status: err.relay_upgrade_status,
            failure: Some(failure_str(err.failure)),
            unknown_journal: err.unknown_journal.as_ref().map(UnknownJournalJson::from),
            peer_reset_reason,
            peer_reset_code,
            timed_out: err.timed_out.then_some(true),
            outcomes: None,
        }
    }

    pub(crate) fn from_stream(err: &SessionStreamError) -> Self {
        match err {
            SessionStreamError::InvalidInput(msg) => Self::simple("invalid_input", msg),
            SessionStreamError::Cancelled => Self::simple("cancelled", "stream cancelled"),
            SessionStreamError::PeerReset(reason) => {
                let mut out = Self::simple(
                    "peer_reset",
                    format!("peer reset: {}", peer_reset_str(*reason)),
                );
                out.peer_reset_reason = Some(peer_reset_str(*reason));
                out.peer_reset_code = Some(peer_reset_code(*reason));
                out
            }
            SessionStreamError::Protocol(msg) => Self::simple("protocol", msg),
            SessionStreamError::CarrierFailed(term) => {
                let code = if term.timed_out {
                    "timed_out".to_string()
                } else if let Some(relay) = term.relay_error {
                    transport_error_code(&TransportError::Relay(relay))
                } else {
                    failure_str(term.failure).to_string()
                };
                Self {
                    code,
                    message: "carrier failed".to_string(),
                    pair_link: None,
                    http_status: None,
                    alert_code: term.alert_code,
                    window_closed: None,
                    relay_error: term.relay_error.map(|r| relay_error_str(r).to_string()),
                    relay_ws_close: term.relay_ws_close,
                    relay_upgrade_status: term.relay_upgrade_status,
                    failure: Some(failure_str(term.failure)),
                    unknown_journal: None,
                    peer_reset_reason: None,
                    peer_reset_code: None,
                    timed_out: term.timed_out.then_some(true),
                    outcomes: None,
                }
            }
            SessionStreamError::CarrierClosed => Self::simple("carrier_closed", "carrier closed"),
        }
    }

    pub(crate) fn from_bridge_start(err: &BridgeStartError) -> Self {
        match err {
            BridgeStartError::Capability(t) => Self::from_transport(t),
            BridgeStartError::Bind(io_err) => Self::simple("local_bind_fail", io_err.to_string()),
        }
    }
}

fn sanitize_transport_message(err: &TransportError) -> String {
    match err {
        TransportError::Json(_) => "json parse or serialization failed".to_string(),
        other => other.to_string(),
    }
}

pub(crate) fn failure_str(failure: HandshakeFailure) -> &'static str {
    match failure {
        HandshakeFailure::Unreachable => "unreachable",
        HandshakeFailure::TlsAccessDenied => "tls_access_denied",
        HandshakeFailure::TlsCertificateUnknown => "tls_certificate_unknown",
        HandshakeFailure::TlsRefused => "tls_refused",
        HandshakeFailure::UnknownJournal => "unknown_journal",
    }
}

pub(crate) fn peer_reset_str(reason: PeerResetReason) -> &'static str {
    match reason {
        PeerResetReason::Cancel => "cancel",
        PeerResetReason::FlowControlError => "flow_control_error",
        PeerResetReason::ProtocolError => "protocol_error",
        PeerResetReason::StreamLimitExceeded => "stream_limit_exceeded",
        PeerResetReason::InternalError => "internal_error",
        PeerResetReason::Unspecified(_) => "unspecified",
    }
}

pub(crate) fn peer_reset_code(reason: PeerResetReason) -> u8 {
    match reason {
        PeerResetReason::ProtocolError => spl_core::frame::RESET_PROTOCOL_ERROR,
        PeerResetReason::FlowControlError => spl_core::frame::RESET_FLOW_CONTROL_ERROR,
        PeerResetReason::StreamLimitExceeded => spl_core::frame::RESET_STREAM_LIMIT_EXCEEDED,
        PeerResetReason::InternalError => spl_core::frame::RESET_INTERNAL_ERROR,
        PeerResetReason::Cancel => spl_core::frame::RESET_CANCEL,
        PeerResetReason::Unspecified(code) => code,
    }
}

fn relay_error_str(err: RelayError) -> &'static str {
    match err {
        RelayError::HomeOffline => "home_offline",
        RelayError::Unauthorized => "unauthorized",
        RelayError::Unpaid => "unpaid",
        RelayError::UnknownInstance => "unknown_instance",
        RelayError::PairWindowClosed => "pair_window_closed",
        RelayError::Overflow => "overflow",
        RelayError::Abnormal => "abnormal",
        RelayError::UpgradeRejected => "upgrade_rejected",
        RelayError::Stalled => "stalled",
        RelayError::HomeListenConnection => "home_listen_connection",
        RelayError::HomeRelayConfiguration => "home_relay_configuration",
        RelayError::HomeTunnelRejected(_) => "home_tunnel_rejected",
    }
}

pub(crate) fn ok_json<T: Serialize>(value: T) -> Zeroizing<Vec<u8>> {
    let encoded = serde_json::to_vec(&OkEnvelope { ok: true, value }).unwrap_or_else(|_| {
        b"{\"ok\":false,\"error\":{\"code\":\"encode\",\"message\":\"envelope encode failed\"}}"
            .to_vec()
    });
    Zeroizing::new(encoded)
}

pub(crate) fn err_json(error: AbiError) -> Zeroizing<Vec<u8>> {
    let encoded = serde_json::to_vec(&ErrEnvelope { ok: false, error }).unwrap_or_else(|_| {
        b"{\"ok\":false,\"error\":{\"code\":\"encode\",\"message\":\"error encode failed\"}}"
            .to_vec()
    });
    Zeroizing::new(encoded)
}
