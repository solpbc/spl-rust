// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 sol pbc

//! Relay-form pairing ceremony.

use std::fmt;
use std::sync::Arc;

use rustls::pki_types::CertificateDer;
use serde::{Deserialize, Serialize};
use spl_core::pairlink::RelayPairLink;
use spl_core::{PAIR_PATH, PairResponse, ca};
use tokio::io::{AsyncRead, AsyncWrite};
use zeroize::{Zeroize, Zeroizing};

use crate::credential::{Credential, endpoint_addrs_from_local_endpoints, generate_csr};
use crate::pairing::{
    build_pair_request, raw_response_indicates_window_closed, summarize_rejection_body,
    verify_client_cert_key_binding,
};
use crate::socket_util::DialOptions;
use crate::{RelayControlEndpoint, RelayError, TransportError, relay, relay_http, spki_pin, tls};

#[derive(Serialize)]
struct EnrollRequest<'a> {
    protocol_version: u8,
    instance_id: &'a str,
    home_attestation: &'a str,
}

#[derive(Deserialize)]
struct EnrollResponse {
    device_token: String,
    #[serde(default, deserialize_with = "negotiated_version")]
    protocol_version: Option<u8>,
    expires_at: Option<String>,
}

/// Verified ceremony material retained until relay enrollment completes.
///
/// This intentionally does not implement [`std::fmt::Debug`]: it holds a
/// private key and may hold a bearer home attestation.
pub struct PairingMaterial {
    client_key_pem: String,
    pair_status: u16,
    pair: PairResponse,
    pinned_ca: CertificateDer<'static>,
}

impl PairingMaterial {
    /// Wipe all secret fields held by this pairing material in place.
    fn scrub_secrets(&mut self) {
        self.client_key_pem.zeroize();
        if let Some(attestation) = self.pair.home_attestation.as_mut() {
            attestation.zeroize();
        }
        if let Some(relay_access) = self.pair.relay_access.as_mut() {
            wipe_json_value(relay_access);
        }
    }
}

impl Drop for PairingMaterial {
    fn drop(&mut self) {
        self.scrub_secrets();
    }
}

pub(crate) fn wipe_json_value(value: &mut serde_json::Value) {
    match value {
        serde_json::Value::String(s) => s.zeroize(),
        serde_json::Value::Array(items) => {
            for item in items {
                wipe_json_value(item);
            }
        }
        serde_json::Value::Object(map) => {
            for (_, v) in map.iter_mut() {
                wipe_json_value(v);
            }
        }
        serde_json::Value::Null | serde_json::Value::Bool(_) | serde_json::Value::Number(_) => {}
    }
}

/// Result of one `/enroll/device` exchange with redacted debug output.
pub struct RelayEnrollOutcome {
    /// HTTP status returned by the relay control plane.
    pub status: u16,
    /// Newly enrolled relay device token, wiped on drop.
    pub device_token: Zeroizing<String>,
    /// Raw RFC 3339 expiry string when negotiated by protocol v2.
    pub expires_at: Option<String>,
    /// Unix timestamp in seconds decoded from the device token claims.
    pub expires_at_unix: Option<i64>,
}

impl fmt::Debug for RelayEnrollOutcome {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RelayEnrollOutcome")
            .field("status", &self.status)
            .field("device_token", &"<redacted>")
            .field("expires_at", &self.expires_at)
            .field("expires_at_unix", &self.expires_at_unix)
            .finish()
    }
}

/// Result of [`pair_over_relay_with_options`], preserving the verified
/// journal-signed [`Credential`] even when `/enroll/device` fails or is skipped.
pub struct RelayPairOutcome {
    /// Verified signed device credential.
    pub credential: Credential,
    /// HTTP status returned by the journal's pairing endpoint.
    pub pair_status: u16,
    /// HTTP status returned by `/enroll/device`, when executed.
    pub enroll_status: Option<u16>,
    /// Enrollment failure when `/enroll/device` was attempted and failed.
    pub enroll_error: Option<TransportError>,
}

impl fmt::Debug for RelayPairOutcome {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RelayPairOutcome")
            .field("instance_id", &self.credential.instance_id)
            .field("pair_status", &self.pair_status)
            .field("enroll_status", &self.enroll_status)
            .field("has_enroll_error", &self.enroll_error.is_some())
            .finish()
    }
}

/// Structured failure from [`pair_over_relay_with_report`], carrying the
/// unredacted pairing-window refusal flag computed before the HTTP error body
/// is hashed and zeroized.
pub struct RelayPairFailure {
    /// Underlying transport or pairing failure.
    pub error: TransportError,
    /// `true` when the journal rejected pairing because the pairing window is
    /// closed (HTTP `410`, HTTP `403` whose body contains `"pairing window closed"`,
    /// TLS alert `116`, or relay close `PairWindowClosed`).
    pub window_closed: bool,
}

impl RelayPairFailure {
    fn from_error(error: TransportError) -> Self {
        let window_closed = matches!(
            error,
            TransportError::PairWindowClosed
                | TransportError::Rejected { status: 410, .. }
                | TransportError::Relay(RelayError::PairWindowClosed)
        );
        Self {
            error,
            window_closed,
        }
    }
}

impl fmt::Debug for RelayPairFailure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RelayPairFailure")
            .field("error", &self.error)
            .field("window_closed", &self.window_closed)
            .finish()
    }
}

/// Complete the relay-form SPL pairing ceremony.
///
/// # Errors
///
/// Returns a relay, TLS, JSON, certificate-binding, enrollment, or credential
/// verification error when the ceremony cannot complete safely.
pub async fn pair_over_relay(
    link: &RelayPairLink,
    device_label: &str,
    additional_fields: &serde_json::Map<String, serde_json::Value>,
) -> Result<Credential, TransportError> {
    #[expect(
        clippy::large_futures,
        reason = "the copied transport future keeps its established stack layout; this site goes red if a later refactor shrinks it"
    )]
    pair_over_relay_observed(link, device_label, additional_fields, None).await
}

/// Complete the relay-form SPL pairing ceremony with operation observation.
///
/// # Errors
///
/// Returns a relay, TLS, JSON, certificate-binding, enrollment, or credential
/// verification error when the ceremony cannot complete safely.
pub async fn pair_over_relay_observed(
    link: &RelayPairLink,
    device_label: &str,
    additional_fields: &serde_json::Map<String, serde_json::Value>,
    observer: Option<&crate::observe::OperationObserver>,
) -> Result<Credential, TransportError> {
    #[expect(
        clippy::large_futures,
        reason = "the copied transport future keeps its established stack layout; this site goes red if a later refactor shrinks it"
    )]
    let outcome = pair_over_relay_inner(
        link,
        device_label,
        additional_fields,
        false,
        false,
        &DialOptions::default(),
        observer,
    )
    .await
    .map_err(|failure| failure.error)?;
    Ok(outcome.credential)
}

/// Complete the relay-form SPL pairing ceremony with explicit strict-HTTPS,
/// optional deferred `/enroll/device` (`skip_enroll`), and dial options.
///
/// When `strict_https` is `true`, non-HTTPS or malformed relay origins fail
/// before opening any TCP socket. When `skip_enroll` is `true`, no
/// `/enroll/device` HTTP request is sent so the caller can persist the verified
/// credential first and call [`enroll_device_with_options`] afterward. When
/// `skip_enroll` is `false` and `/enroll/device` fails, the verified credential
/// is still returned alongside `enroll_error: Some(...)`.
///
/// # Errors
///
/// Returns a pair-link, relay, TLS, JSON, certificate-binding, or credential
/// verification error when the inner pairing ceremony itself cannot complete.
#[expect(
    clippy::large_futures,
    reason = "relay pairing retains the established single-ceremony control and tunnel future"
)]
pub async fn pair_over_relay_with_options(
    link: &RelayPairLink,
    device_label: &str,
    additional_fields: &serde_json::Map<String, serde_json::Value>,
    strict_https: bool,
    skip_enroll: bool,
    options: &DialOptions,
) -> Result<RelayPairOutcome, TransportError> {
    pair_over_relay_inner(
        link,
        device_label,
        additional_fields,
        strict_https,
        skip_enroll,
        options,
        None,
    )
    .await
    .map_err(|failure| failure.error)
}

/// Complete the relay-form SPL pairing ceremony like [`pair_over_relay_with_options`],
/// returning a structured [`RelayPairFailure`] that preserves unredacted HTTP
/// `403` `"pairing window closed"` classification.
///
/// # Errors
///
/// Returns [`RelayPairFailure`] when the inner pairing ceremony fails.
#[expect(
    clippy::large_futures,
    reason = "relay pairing retains the established single-ceremony control and tunnel future"
)]
pub async fn pair_over_relay_with_report(
    link: &RelayPairLink,
    device_label: &str,
    additional_fields: &serde_json::Map<String, serde_json::Value>,
    strict_https: bool,
    skip_enroll: bool,
    options: &DialOptions,
) -> Result<RelayPairOutcome, RelayPairFailure> {
    pair_over_relay_inner(
        link,
        device_label,
        additional_fields,
        strict_https,
        skip_enroll,
        options,
        None,
    )
    .await
}

#[expect(
    clippy::too_many_lines,
    reason = "relay pairing ceremony coordinates pre-dial strict-HTTPS validation, tunnel pairing, and optional enrollment in one flow"
)]
async fn pair_over_relay_inner(
    link: &RelayPairLink,
    device_label: &str,
    additional_fields: &serde_json::Map<String, serde_json::Value>,
    strict_https: bool,
    skip_enroll: bool,
    options: &DialOptions,
    observer: Option<&crate::observe::OperationObserver>,
) -> Result<RelayPairOutcome, RelayPairFailure> {
    let effective_origin = if strict_https {
        spl_core::pairlink::canonicalize_strict_https_origin(&link.relay_origin).map_err(|e| {
            RelayPairFailure::from_error(TransportError::PairLink(format!("relay origin: {e}")))
        })?
    } else {
        link.relay_origin.clone()
    };
    let rk = Zeroizing::new(spl_core::relay_window::derive_rk(&link.s));
    let rk_hex = Zeroizing::new(hex_lower(&*rk));
    let url = spl_core::relay::pair_dial_url(&effective_origin).map_err(|e| {
        RelayPairFailure::from_error(TransportError::PairLink(format!("relay origin: {e}")))
    })?;
    crate::observe::note_dial_attempt(observer);
    let ws = relay::dial_pair_relay_ws_with_options(&url, &rk_hex, relay::outer_config(), options)
        .await
        .map_err(|err| RelayPairFailure::from_error(err.error))?;
    let (duplex, termination) = relay::WsByteDuplex::new(ws);
    crate::observe::note_dial_attempt(observer);
    let mut material =
        match pair_over_carrier_observed(duplex, link, device_label, additional_fields, observer)
            .await
        {
            Ok(material) => material,
            Err(failure) => {
                if let Some(relay_error) = termination.current_error() {
                    return Err(RelayPairFailure::from_error(TransportError::Relay(
                        relay_error,
                    )));
                }
                return Err(failure);
            }
        };

    let mut enroll_status = None;
    let mut enroll_error = None;
    let (device_token, relay_origin_for_cred) = if let Some(raw) = &material.pair.relay_access {
        let mut access: spl_core::relay_access::RelayAccess = Deserialize::deserialize(raw)
            .map_err(|_| {
                RelayPairFailure::from_error(TransportError::Pairing(
                    "relay bootstrap malformed".into(),
                ))
            })?;
        let origin_ok = if strict_https {
            spl_core::pairlink::canonicalize_strict_https_origin(&access.relay_origin).is_ok()
        } else {
            relay_http::validate_relay_origin(&access.relay_origin).is_ok()
        };
        let same_origin = origin_ok
            && relay_http::same_relay_origin(&access.relay_origin, &effective_origin)
                .unwrap_or(false);
        let claims_ok = same_origin
            && access
                .claims(&material.pair.instance_id, unix_now())
                .is_some();
        if !claims_ok {
            access.device_token.zeroize();
            return Err(RelayPairFailure::from_error(TransportError::Pairing(
                "relay bootstrap malformed".into(),
            )));
        }
        (
            Some(std::mem::take(&mut access.device_token)),
            Some(effective_origin),
        )
    } else if skip_enroll {
        (None, Some(effective_origin))
    } else {
        match material.pair.home_attestation.as_deref() {
            Some(home_attestation) => {
                crate::observe::note_enrollment(observer);
                #[expect(
                    clippy::large_futures,
                    reason = "compatibility enrollment retains the established control-plane future"
                )]
                match enroll_device_inner(
                    &effective_origin,
                    &material.pair.instance_id,
                    home_attestation,
                    strict_https,
                    options,
                    observer,
                )
                .await
                {
                    Ok(enrolled) => {
                        enroll_status = Some(enrolled.status);
                        (
                            Some(enrolled.device_token.as_str().to_string()),
                            Some(effective_origin),
                        )
                    }
                    Err(err) => {
                        if let TransportError::RelayControlRejected { status, .. } = &err {
                            enroll_status = Some(*status);
                        }
                        enroll_error = Some(err);
                        (None, None)
                    }
                }
            }
            None => (None, None),
        }
    };
    let device_token_expires_at = device_token
        .as_deref()
        .and_then(spl_core::jwt::decode_unverified_claims)
        .map(|claims| claims.exp);
    let ca_fp_prefix = ca::sha256(material.pinned_ca.as_ref())[..16].to_vec();
    let endpoints = endpoint_addrs_from_local_endpoints(material.pair.local_endpoints.as_ref());

    crate::observe::note_selected_path(observer, crate::request::SelectedPath::Relay);

    let credential = Credential {
        client_key_pem: std::mem::take(&mut material.client_key_pem),
        client_cert_pem: std::mem::take(&mut material.pair.client_cert),
        ca_chain_pem: std::mem::take(&mut material.pair.ca_chain),
        ca_fp_prefix,
        instance_id: std::mem::take(&mut material.pair.instance_id),
        home_label: std::mem::take(&mut material.pair.home_label),
        endpoints,
        home_attestation: material.pair.home_attestation.take(),
        local_endpoints: material.pair.local_endpoints.take(),
        relay_origin: relay_origin_for_cred,
        device_token,
        device_token_expires_at,
    };

    Ok(RelayPairOutcome {
        credential,
        pair_status: material.pair_status,
        enroll_status,
        enroll_error,
    })
}

/// Complete the inner TLS pairing ceremony over an already-connected carrier.
///
/// This stops before relay enrollment, after validating the pinned CA, journal
/// identity, returned certificate fingerprint, and CSR key binding.
///
/// # Errors
///
/// Returns a TLS, mux, HTTP, JSON, pinning, identity, fingerprint, or
/// client-certificate key-binding error when the ceremony cannot be verified.
pub async fn pair_over_carrier<S>(
    io: S,
    link: &RelayPairLink,
    device_label: &str,
    additional_fields: &serde_json::Map<String, serde_json::Value>,
) -> Result<PairingMaterial, TransportError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    pair_over_carrier_observed(io, link, device_label, additional_fields, None)
        .await
        .map_err(|failure| failure.error)
}

fn verify_relay_pair_response(
    pair: &PairResponse,
    link: &RelayPairLink,
    peer_leaf: &CertificateDer<'static>,
    public_key_spki_der: &[u8],
) -> Result<CertificateDer<'static>, TransportError> {
    let ca_chain_der = parse_ca_chain(&pair.ca_chain)?;
    let pinned_ca = ca_chain_der
        .first()
        .filter(|cert| ca::spki_matches_prefix(cert.as_ref(), &link.ca_fp_spki))
        .cloned()
        .ok_or_else(|| TransportError::Pairing("relay pinned ca not found".into()))?;
    // The handshake already pinned the presented chain. This binds the CA the
    // home returned, which the credential keeps, to the peer that answered.
    spki_pin::verify_live_peer_binding(peer_leaf, &pinned_ca)?;
    spki_pin::verify_ca_self_signed(&pinned_ca)?;

    let spki = ca::extract_spki_der(pinned_ca.as_ref())
        .map_err(|_| TransportError::Pairing("relay ca spki".into()))?;
    let expected = spl_core::relay_window::jid_from_spki(&spki).map_err(|error| {
        let message = match error {
            spl_core::relay_window::JidError::NotP256 => "relay ca SPKI is not P-256",
            spl_core::relay_window::JidError::InvalidPoint => {
                "relay ca SPKI contains an invalid P-256 public point"
            }
            spl_core::relay_window::JidError::MalformedSpki => "relay ca SPKI is malformed",
        };
        TransportError::Pairing(message.into())
    })?;
    if pair.instance_id != expected {
        return Err(TransportError::Pairing("relay instance mismatch".into()));
    }

    let client_cert_der = tls::parse_certs(&pair.client_cert)?
        .into_iter()
        .next()
        .ok_or_else(|| TransportError::Pairing("relay response missing client cert".into()))?;
    let computed = format!("sha256:{}", ca::sha256_hex(client_cert_der.as_ref()));
    if pair.fingerprint != computed {
        return Err(TransportError::Pairing(
            "relay client cert fingerprint mismatch".into(),
        ));
    }
    verify_client_cert_key_binding(client_cert_der.as_ref(), public_key_spki_der)?;
    Ok(pinned_ca)
}

pub(crate) async fn pair_over_carrier_observed<S>(
    io: S,
    link: &RelayPairLink,
    device_label: &str,
    additional_fields: &serde_json::Map<String, serde_json::Value>,
    observer: Option<&crate::observe::OperationObserver>,
) -> Result<PairingMaterial, RelayPairFailure>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut generated = generate_csr(device_label).map_err(RelayPairFailure::from_error)?;
    let request = build_pair_request(generated.csr_pem.clone(), device_label, additional_fields)
        .map_err(RelayPairFailure::from_error)?;
    let body = Zeroizing::new(
        serde_json::to_vec(&request)
            .map_err(|err| RelayPairFailure::from_error(TransportError::from(err)))?,
    );
    let headers = vec![("Content-Type".to_string(), "application/json".to_string())];
    let s_hex = Zeroizing::new(hex_lower(&link.s));
    let path = Zeroizing::new(format!("{PAIR_PATH}?token={}", s_hex.as_str()));
    let inner_config = Arc::new(
        tls::relay_pairing_config(&link.ca_fp_spki).map_err(RelayPairFailure::from_error)?,
    );
    let (mut response, peer_leaf) = relay::request_once_over_stream_with_peer_leaf(
        io,
        inner_config,
        relay::RELAY_HANDSHAKE_TIMEOUT,
        "POST",
        &path,
        &headers,
        &body,
    )
    .await
    .map_err(RelayPairFailure::from_error)?;
    crate::observe::note_relay_success(observer);
    let Some(peer_leaf) = peer_leaf else {
        response.body.zeroize();
        return Err(RelayPairFailure::from_error(TransportError::Pairing(
            "relay missing peer leaf".into(),
        )));
    };
    if !response.is_success() {
        let window_closed = raw_response_indicates_window_closed(response.status, &response.body);
        let summary = summarize_rejection_body(&response.body);
        response.body.zeroize();
        return Err(RelayPairFailure {
            error: TransportError::Rejected {
                status: response.status,
                body: summary,
            },
            window_closed,
        });
    }

    let parsed = serde_json::from_slice::<PairResponse>(&response.body);
    response.body.zeroize();
    let mut pair = parsed.map_err(|_| {
        RelayPairFailure::from_error(TransportError::Pairing("pair response malformed".into()))
    })?;
    let pinned_ca =
        match verify_relay_pair_response(&pair, link, &peer_leaf, &generated.public_key_spki_der) {
            Ok(ca) => ca,
            Err(error) => {
                if let Some(attestation) = pair.home_attestation.as_mut() {
                    attestation.zeroize();
                }
                if let Some(relay_access) = pair.relay_access.as_mut() {
                    wipe_json_value(relay_access);
                }
                return Err(RelayPairFailure::from_error(error));
            }
        };

    Ok(PairingMaterial {
        client_key_pem: std::mem::take(&mut generated.key_pem),
        pair_status: response.status,
        pair,
        pinned_ca,
    })
}

/// Exchange a fresh home attestation for a relay device token.
///
/// The caller must obtain `home_attestation` from a current pairing ceremony.
/// The relay requires its JWT lifetime to be no more than five minutes, so the
/// copy stored on [`Credential`] is not a restart-survivable enrollment input.
/// Once that pairing window has elapsed, a device that receives
/// [`crate::relay_token::RefreshOutcome::ReconnectNeeded`] after restarting
/// requires a new pairing ceremony. This crate forwards the attestation without
/// parsing, signature verification, or a local expiry check.
///
/// # Errors
///
/// Returns [`TransportError::RelayControlRejected`] with
/// [`RelayControlEndpoint::EnrollDevice`] when the relay rejects a stale or
/// otherwise invalid attestation. Returns an I/O, TLS, JSON, or pairing error
/// when the request fails or a successful response is malformed.
#[expect(
    clippy::large_futures,
    reason = "the copied transport future keeps its established stack layout; this site goes red if a later refactor shrinks it"
)]
pub async fn enroll_device(
    relay_origin: &str,
    instance_id: &str,
    home_attestation: &str,
) -> Result<String, TransportError> {
    enroll_device_observed(relay_origin, instance_id, home_attestation, None).await
}

/// Exchange a fresh home attestation for a relay device token with explicit
/// strict-HTTPS and dial options.
///
/// # Errors
///
/// Returns [`TransportError::PairLink`] when `strict_https` rejects `relay_origin`
/// before dialing, [`TransportError::RelayControlRejected`] on non-2xx HTTP status,
/// or an I/O, TLS, JSON, or pairing error.
#[expect(
    clippy::large_futures,
    reason = "control-plane enrollment retains the established deadline future"
)]
pub async fn enroll_device_with_options(
    relay_origin: &str,
    instance_id: &str,
    home_attestation: &str,
    strict_https: bool,
    options: &DialOptions,
) -> Result<RelayEnrollOutcome, TransportError> {
    enroll_device_inner(
        relay_origin,
        instance_id,
        home_attestation,
        strict_https,
        options,
        None,
    )
    .await
}

#[expect(
    clippy::large_futures,
    reason = "the copied transport future keeps its established stack layout; this site goes red if a later refactor shrinks it"
)]
pub(crate) async fn enroll_device_observed(
    relay_origin: &str,
    instance_id: &str,
    home_attestation: &str,
    observer: Option<&crate::observe::OperationObserver>,
) -> Result<String, TransportError> {
    enroll_device_inner(
        relay_origin,
        instance_id,
        home_attestation,
        false,
        &DialOptions::default(),
        observer,
    )
    .await
    .map(|outcome| outcome.device_token.as_str().to_string())
}

#[expect(
    clippy::large_futures,
    reason = "the copied transport future keeps its established stack layout; this site goes red if a later refactor shrinks it"
)]
async fn enroll_device_inner(
    relay_origin: &str,
    instance_id: &str,
    home_attestation: &str,
    strict_https: bool,
    options: &DialOptions,
    observer: Option<&crate::observe::OperationObserver>,
) -> Result<RelayEnrollOutcome, TransportError> {
    let effective_origin = if strict_https {
        spl_core::pairlink::canonicalize_strict_https_origin(relay_origin)
            .map_err(|e| TransportError::PairLink(format!("relay origin: {e}")))?
    } else {
        relay_origin.to_string()
    };
    let body = Zeroizing::new(serde_json::to_vec(&EnrollRequest {
        protocol_version: 2,
        instance_id,
        home_attestation,
    })?);
    crate::observe::note_dial_attempt(observer);
    crate::observe::note_legacy_enrollment_possible(observer);
    let mut response = relay_http::relay_https_post_json_with_options(
        &effective_origin,
        "/enroll/device",
        &body,
        strict_https,
        options,
    )
    .await?;
    crate::observe::note_relay_success(observer);
    if !response.is_success() {
        response.body.zeroize();
        return Err(TransportError::RelayControlRejected {
            endpoint: RelayControlEndpoint::EnrollDevice,
            status: response.status,
        });
    }
    let parsed_res = serde_json::from_slice::<EnrollResponse>(&response.body);
    response.body.zeroize();
    let mut parsed = parsed_res
        .map_err(|_| TransportError::Pairing("relay enroll response malformed".into()))?;
    let claims = match parsed.protocol_version {
        Some(2) => parsed.expires_at.as_deref().and_then(|expires_at| {
            spl_core::relay_access::negotiated_claims(
                2,
                &parsed.device_token,
                expires_at,
                instance_id,
                unix_now(),
            )
        }),
        None => {
            spl_core::relay_access::legacy_claims(&parsed.device_token, instance_id, unix_now())
        }
        Some(_) => None,
    };
    let Some(claims) = claims else {
        parsed.device_token.zeroize();
        return Err(TransportError::Pairing(
            "relay enroll response malformed".into(),
        ));
    };
    if parsed.protocol_version == Some(2) {
        crate::observe::note_clear_legacy_enrollment_possible(observer);
    }
    Ok(RelayEnrollOutcome {
        status: response.status,
        device_token: Zeroizing::new(parsed.device_token),
        expires_at: parsed.expires_at,
        expires_at_unix: Some(claims.exp),
    })
}

pub(crate) fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        #[expect(
            clippy::format_push_string,
            reason = "the copied short fixed-width hex formatter keeps its allocation behavior unchanged"
        )]
        out.push_str(&format!("{b:02x}"));
    }
    out
}

fn parse_ca_chain(chain: &[String]) -> Result<Vec<CertificateDer<'static>>, TransportError> {
    let mut out = Vec::new();
    for pem in chain {
        out.extend(tls::parse_certs(pem)?);
    }
    if out.is_empty() {
        Err(TransportError::Pairing(
            "relay response missing ca chain".into(),
        ))
    } else {
        Ok(out)
    }
}

pub(crate) fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|duration| i64::try_from(duration.as_secs()).ok())
        .unwrap_or(0)
}

fn negotiated_version<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<u8>, D::Error> {
    u8::deserialize(deserializer).map(Some)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zeroize_json_value_and_pairing_material_scrub_secret_fields() {
        let mut value = serde_json::json!({
            "relay_origin": "https://link.solstone.app",
            "device_token": "secret-jwt-token-body",
            "nested": ["secret-elem", 42, true]
        });
        wipe_json_value(&mut value);
        assert_eq!(value["relay_origin"].as_str(), Some(""));
        assert_eq!(value["device_token"].as_str(), Some(""));
        assert_eq!(value["nested"][0].as_str(), Some(""));

        let pair = PairResponse {
            client_cert: "cert".to_string(),
            ca_chain: vec!["ca".to_string()],
            instance_id: "inst-1".to_string(),
            home_label: "label".to_string(),
            fingerprint: "sha256:00".to_string(),
            home_attestation: Some("secret-attestation".to_string()),
            local_endpoints: None,
            relay_access: Some(serde_json::json!({
                "device_token": "secret-tok"
            })),
        };
        let mut material = PairingMaterial {
            client_key_pem: "-----BEGIN PRIVATE KEY-----\nSECRET\n-----END PRIVATE KEY-----"
                .to_string(),
            pair_status: 201,
            pair,
            pinned_ca: CertificateDer::from(vec![0u8; 4]),
        };
        assert!(!material.client_key_pem.is_empty());
        assert_eq!(
            material.pair.home_attestation.as_deref(),
            Some("secret-attestation")
        );
        // Exercise the exact scrubber invoked by `Drop for PairingMaterial`.
        material.scrub_secrets();
        assert!(material.client_key_pem.is_empty());
        assert_eq!(material.pair.home_attestation.as_deref(), Some(""));
        assert_eq!(
            material
                .pair
                .relay_access
                .as_ref()
                .and_then(|v| v.get("device_token"))
                .and_then(serde_json::Value::as_str),
            Some("")
        );
        drop(material);
    }
}
