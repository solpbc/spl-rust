// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 sol pbc

//! Safe JSON-envelope ABI functions implementing the canonical 33-function
//! contract declared in `include/spl_client_ffi.h`.
//!
//! Every function accepts UTF-8 JSON bytes (or opaque `u64` handles / raw body
//! slices) and returns a [`Zeroizing<Vec<u8>>`] JSON envelope so callers wipe
//! any serialized private keys, device tokens, or capabilities automatically.

use std::fmt;
use std::num::NonZeroU32;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use serde::{Deserialize, Serialize};
use spl_core::bridge::BridgeNames;
use spl_core::pairlink::{
    Endpoint, PairLinkAdmission, ParsedPairLink, RelayPairLink, canonicalize_strict_https_origin,
    parse_with_admission_detail,
};
use spl_transport::client::{ClientDialPolicy, TransportClient};
use spl_transport::credential::{Credential, EndpointAddr, generate_p256_csr};
use spl_transport::handshake::{HandshakeStop, PersistedRefusalState};
use spl_transport::journal_bridge::{BridgeKeepalivePolicy, CapabilityGate};
use spl_transport::pairing::{DirectPairCandidate, pair_with_report};
use spl_transport::relay_pairing::{enroll_device_with_options, pair_over_relay_with_report};
use spl_transport::relay_token::{RefreshOutcome, refresh_device_token_with_options};
use spl_transport::request::SelectedPath;
use spl_transport::session::{
    SessionBridgeConfig, SessionConfig, SessionEvent, SessionStreamEvent, SessionUpgradeResult,
    SplSession,
};
use spl_transport::socket_util::DialOptions;
use spl_transport::tls;
use zeroize::{Zeroize, Zeroizing};

use crate::envelope::{
    AbiError, CandidateOutcomeJson, UnknownJournalJson, err_json, failure_str, ok_json,
    peer_reset_code, peer_reset_str,
};
use crate::registry::{ManagedStream, registries};
use crate::{current_host_resolver, runtime};

pub(crate) fn catch_abi(f: impl FnOnce() -> Zeroizing<Vec<u8>>) -> Zeroizing<Vec<u8>> {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(f))
        .unwrap_or_else(|_| err_json(AbiError::simple("internal_panic", "internal error")))
}

async fn wait_cancelled(rx: &mut tokio::sync::watch::Receiver<bool>) {
    while !*rx.borrow_and_update() {
        if rx.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
    }
}

fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_secs()).ok())
        .unwrap_or(0)
}

fn now_unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_millis()).ok())
        .unwrap_or(0)
}

fn parse_req<T: for<'de> Deserialize<'de>>(bytes: &[u8]) -> Result<T, Zeroizing<Vec<u8>>> {
    serde_json::from_slice(bytes)
        .map_err(|_| err_json(AbiError::simple("invalid_input", "malformed JSON request")))
}

fn decode_hex(hex: &str) -> Result<Vec<u8>, &'static str> {
    if !hex.len().is_multiple_of(2) {
        return Err("hex length must be even");
    }
    let mut out = Vec::with_capacity(hex.len() / 2);
    let bytes = hex.as_bytes();
    for pair in bytes.chunks_exact(2) {
        let s = std::str::from_utf8(pair).map_err(|_| "invalid UTF-8 in hex")?;
        let val = u8::from_str_radix(s, 16).map_err(|_| "invalid hex character")?;
        out.push(val);
    }
    Ok(out)
}

fn encode_hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

fn dial_options_for(bind_ifindex: Option<u32>) -> DialOptions {
    DialOptions {
        bind_ifindex: bind_ifindex.and_then(NonZeroU32::new),
        resolver: current_host_resolver(),
    }
}

fn route_str(route: SelectedPath) -> &'static str {
    match route {
        SelectedPath::Direct => "direct",
        SelectedPath::Relay => "relay",
    }
}

fn stop_str(stop: HandshakeStop) -> &'static str {
    match stop {
        HandshakeStop::TlsAccessDenied => "tls_access_denied",
        HandshakeStop::RefusalsExhausted => "refusals_exhausted",
    }
}

// ---------------------------------------------------------------------------
// 1..8: Pure helpers
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct DeriveMarkReq {
    #[serde(default)]
    jid: Option<String>,
    #[serde(default)]
    ca_pem: Option<String>,
}

/// Derive the canonical journal mark (`icon1`, `icon2`, `words`) from a UUID
/// `jid` or a self-signed P-256 CA certificate PEM (`ca_pem`).
pub fn derive_mark(req_json: &[u8]) -> Zeroizing<Vec<u8>> {
    catch_abi(|| {
        let req: DeriveMarkReq = match parse_req(req_json) {
            Ok(r) => r,
            Err(e) => return e,
        };
        let jid = match (req.jid, req.ca_pem) {
            (Some(jid), _) => jid,
            (None, Some(ca_pem)) => match tls::extract_ca_jid(&ca_pem) {
                Ok(jid) => jid,
                Err(err) => return err_json(AbiError::from_transport(&err)),
            },
            (None, None) => {
                return err_json(AbiError::simple(
                    "invalid_input",
                    "either jid or ca_pem must be provided",
                ));
            }
        };
        match spl_core::mark::mark_from_jid(&jid) {
            Ok(mark) => {
                let spec = mark.to_render_spec();
                ok_json(serde_json::json!({
                    "jid": jid,
                    "icon1": spec.icon1,
                    "icon2": spec.icon2,
                    "words": spec.words,
                }))
            }
            Err(err) => err_json(AbiError::simple("mark_error", err.to_string())),
        }
    })
}

fn default_true() -> bool {
    true
}

#[derive(Deserialize)]
struct ParsePairLinkReq {
    link: String,
    #[serde(default)]
    admission: Option<String>,
    #[serde(default = "default_true")]
    normalize_zero_port: bool,
    #[serde(default)]
    default_relay_origin: Option<String>,
}

#[derive(Serialize)]
struct EndpointJson<'a> {
    host: &'a str,
    port: u16,
}

#[derive(Serialize)]
struct DirectPairLinkResp<'a> {
    kind: &'static str,
    candidates: Vec<EndpointJson<'a>>,
    nonce_hex: &'a str,
    ca_fp_prefix_hex: &'a str,
}

#[derive(Serialize)]
struct RelayPairLinkResp<'a> {
    kind: &'static str,
    s_hex: &'a str,
    rk_hex: &'a str,
    ca_fp_spki_hex: &'a str,
    relay_origin: Option<&'a str>,
    effective_relay_origin: &'a str,
}

/// Parse a pair-link URL or bare fragment under `strict_native` (default) or
/// `legacy_permissive` admission.
pub fn parse_pair_link(req_json: &[u8]) -> Zeroizing<Vec<u8>> {
    catch_abi(|| {
        let req: ParsePairLinkReq = match parse_req(req_json) {
            Ok(r) => r,
            Err(e) => return e,
        };
        let link = Zeroizing::new(req.link);
        let admission = match req.admission.as_deref().unwrap_or("strict_native") {
            "strict_native" => PairLinkAdmission::StrictNative {
                normalize_zero_port: req.normalize_zero_port,
            },
            "legacy_permissive" => PairLinkAdmission::LegacyPermissive,
            _ => {
                return err_json(AbiError::simple(
                    "invalid_input",
                    "unknown admission mode (expected strict_native or legacy_permissive)",
                ));
            }
        };
        let detail = match parse_with_admission_detail(
            link.as_str(),
            admission,
            req.default_relay_origin.as_deref(),
        ) {
            Ok(d) => d,
            Err(err) => return err_json(AbiError::from_pair_link(&err)),
        };
        match detail.link {
            ParsedPairLink::Direct(direct) => {
                let candidates: Vec<EndpointJson<'_>> = direct
                    .candidates
                    .iter()
                    .map(|c| EndpointJson {
                        host: &c.host,
                        port: c.port,
                    })
                    .collect();
                let nonce_hex = Zeroizing::new(direct.nonce_hex);
                let ca_fp_prefix_hex = encode_hex_lower(&direct.ca_fp_prefix);
                ok_json(DirectPairLinkResp {
                    kind: "direct",
                    candidates,
                    nonce_hex: nonce_hex.as_str(),
                    ca_fp_prefix_hex: &ca_fp_prefix_hex,
                })
            }
            ParsedPairLink::Relay(mut relay) => {
                let s_hex = Zeroizing::new(encode_hex_lower(&relay.s));
                let rk = Zeroizing::new(spl_core::relay_window::derive_rk(&relay.s));
                relay.s.zeroize();
                let rk_hex = Zeroizing::new(encode_hex_lower(&*rk));
                let ca_fp_spki_hex = encode_hex_lower(&relay.ca_fp_spki);
                ok_json(RelayPairLinkResp {
                    kind: "relay",
                    s_hex: s_hex.as_str(),
                    rk_hex: rk_hex.as_str(),
                    ca_fp_spki_hex: &ca_fp_spki_hex,
                    relay_origin: detail.custom_relay_origin.as_deref(),
                    effective_relay_origin: &relay.relay_origin,
                })
            }
        }
    })
}

#[derive(Deserialize)]
struct GenerateCsrReq {
    device_label: String,
}

#[derive(Serialize)]
struct GenerateCsrResp<'a> {
    key_pem: &'a str,
    csr_pem: &'a str,
    public_key_spki_b64: &'a str,
}

/// Generate a fresh P-256 PKCS#8 private key PEM, PKCS#10 CSR PEM, and SPKI DER.
pub fn generate_csr(req_json: &[u8]) -> Zeroizing<Vec<u8>> {
    catch_abi(|| {
        let req: GenerateCsrReq = match parse_req(req_json) {
            Ok(r) => r,
            Err(e) => return e,
        };
        match generate_p256_csr(&req.device_label) {
            Ok(generated) => {
                let spki_b64 = B64.encode(&generated.public_key_spki_der);
                ok_json(GenerateCsrResp {
                    key_pem: generated.key_pem.as_str(),
                    csr_pem: &generated.csr_pem,
                    public_key_spki_b64: &spki_b64,
                })
            }
            Err(err) => err_json(AbiError::from_transport(&err)),
        }
    })
}

#[derive(Deserialize)]
struct ExtractCaJidReq {
    ca_pem: String,
}

/// Extract the canonical journal ID from a self-signed P-256 CA certificate PEM.
pub fn extract_ca_jid(req_json: &[u8]) -> Zeroizing<Vec<u8>> {
    catch_abi(|| {
        let req: ExtractCaJidReq = match parse_req(req_json) {
            Ok(r) => r,
            Err(e) => return e,
        };
        match tls::extract_ca_jid(&req.ca_pem) {
            Ok(jid) => ok_json(serde_json::json!({ "jid": jid })),
            Err(err) => err_json(AbiError::from_transport(&err)),
        }
    })
}

#[derive(Deserialize)]
struct CertChainFingerprintsReq {
    pem_chain: Vec<String>,
}

/// Compute `sha256:<hex>` certificate fingerprints for every PEM block in `pem_chain`.
pub fn cert_chain_fingerprints(req_json: &[u8]) -> Zeroizing<Vec<u8>> {
    catch_abi(|| {
        let req: CertChainFingerprintsReq = match parse_req(req_json) {
            Ok(r) => r,
            Err(e) => return e,
        };
        match tls::cert_chain_fingerprints(&req.pem_chain) {
            Ok(fingerprints) => ok_json(serde_json::json!({ "fingerprints": fingerprints })),
            Err(err) => err_json(AbiError::from_transport(&err)),
        }
    })
}

struct VerifyKeyBindingReq {
    cert_pem: String,
    key_pem: Zeroizing<String>,
}

impl fmt::Debug for VerifyKeyBindingReq {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("VerifyKeyBindingReq")
            .field("cert_pem_len", &self.cert_pem.len())
            .field("key_pem", &"<redacted>")
            .finish()
    }
}

#[derive(Deserialize)]
struct RawVerifyKeyBindingReq {
    cert_pem: String,
    key_pem: String,
}

/// Verify whether a certificate PEM's public key matches a private key PEM.
pub fn verify_key_binding(req_json: &[u8]) -> Zeroizing<Vec<u8>> {
    catch_abi(|| {
        let raw: RawVerifyKeyBindingReq = match parse_req(req_json) {
            Ok(r) => r,
            Err(e) => return e,
        };
        let req = VerifyKeyBindingReq {
            cert_pem: raw.cert_pem,
            key_pem: Zeroizing::new(raw.key_pem),
        };
        match tls::verify_cert_key_binding(&req.cert_pem, req.key_pem.as_str()) {
            Ok(matches) => ok_json(serde_json::json!({ "matches": matches })),
            Err(err) => err_json(AbiError::from_transport(&err)),
        }
    })
}

#[derive(Deserialize)]
struct ParseRelayTokenClaimsReq {
    token: String,
    #[serde(default)]
    now_unix: Option<i64>,
}

/// Decode unverified lifetime and identity claims from a self-held relay device token.
pub fn parse_relay_token_claims(req_json: &[u8]) -> Zeroizing<Vec<u8>> {
    catch_abi(|| {
        let raw: ParseRelayTokenClaimsReq = match parse_req(req_json) {
            Ok(r) => r,
            Err(e) => return e,
        };
        let token = Zeroizing::new(raw.token);
        let now = raw.now_unix.unwrap_or_else(now_unix_secs);
        let Some(claims) = spl_core::jwt::decode_unverified_claims(token.as_str()) else {
            return err_json(AbiError::simple(
                "invalid_token",
                "malformed relay token claims",
            ));
        };
        let payload = spl_core::relay_access::unverified_payload(token.as_str());
        let sub = payload
            .as_ref()
            .and_then(|v| v.get("sub"))
            .and_then(|v| v.as_str())
            .map(str::to_owned);
        let iss = payload
            .as_ref()
            .and_then(|v| v.get("iss"))
            .and_then(|v| v.as_str())
            .map(str::to_owned);
        let instance_id = payload
            .as_ref()
            .and_then(|v| v.get("instance_id"))
            .and_then(|v| v.as_str())
            .map(str::to_owned);
        let ver = payload
            .as_ref()
            .and_then(|v| v.get("ver"))
            .and_then(serde_json::Value::as_u64)
            .and_then(|v| u8::try_from(v).ok());
        let should_refresh = spl_core::jwt::should_refresh(&claims, now);
        ok_json(serde_json::json!({
            "iat": claims.iat,
            "exp": claims.exp,
            "sub": sub,
            "iss": iss,
            "instance_id": instance_id,
            "ver": ver,
            "should_refresh": should_refresh,
        }))
    })
}

#[derive(Deserialize)]
struct ValidateRelayAccessReq {
    relay_access: serde_json::Value,
    instance_id: String,
    #[serde(default)]
    expected_relay_origin: Option<String>,
    #[serde(default)]
    current_token: Option<String>,
    #[serde(default = "default_true")]
    strict_https: bool,
    #[serde(default)]
    now_unix: Option<i64>,
}

fn zeroize_json_strings(value: &mut serde_json::Value) {
    match value {
        serde_json::Value::String(s) => s.zeroize(),
        serde_json::Value::Array(items) => {
            for item in items {
                zeroize_json_strings(item);
            }
        }
        serde_json::Value::Object(map) => {
            for val in map.values_mut() {
                zeroize_json_strings(val);
            }
        }
        serde_json::Value::Null | serde_json::Value::Bool(_) | serde_json::Value::Number(_) => {}
    }
}

#[derive(Serialize)]
struct ValidateRelayAccessResp<'a> {
    relay_origin: &'a str,
    device_token: &'a str,
    expires_at_unix: i64,
    protocol_version: Option<u8>,
}

/// Validate a `relay_access` JSON payload (v2 negotiated or legacy), enforcing
/// strict-HTTPS origin rules and blocking v2-to-legacy downgrade.
pub fn validate_relay_access(req_json: &[u8]) -> Zeroizing<Vec<u8>> {
    catch_abi(|| {
        let mut raw: ValidateRelayAccessReq = match parse_req(req_json) {
            Ok(r) => r,
            Err(e) => return e,
        };
        let res = validate_relay_access_inner(&raw);
        zeroize_json_strings(&mut raw.relay_access);
        if let Some(tok) = raw.current_token.as_mut() {
            tok.zeroize();
        }
        res
    })
}

fn validate_relay_access_origin(
    raw_origin: &str,
    expected_relay_origin: Option<&str>,
    strict_https: bool,
) -> Result<String, Zeroizing<Vec<u8>>> {
    let canonical = if strict_https {
        canonicalize_strict_https_origin(raw_origin)
            .map_err(|e| err_json(AbiError::from_pair_link(&e)))?
    } else {
        spl_transport::validate_relay_origin(raw_origin)
            .map_err(|err| err_json(AbiError::from_transport(&err)))?;
        raw_origin.to_string()
    };
    if let Some(expected) = expected_relay_origin
        && !spl_transport::same_relay_origin(&canonical, expected).unwrap_or(false)
    {
        return Err(err_json(AbiError::simple(
            "relay_origin_mismatch",
            "relay_access origin does not match expected origin",
        )));
    }
    Ok(canonical)
}

fn validate_relay_access_inner(raw: &ValidateRelayAccessReq) -> Zeroizing<Vec<u8>> {
    let now = raw.now_unix.unwrap_or_else(now_unix_secs);
    let current_is_v2 = raw
        .current_token
        .as_deref()
        .and_then(|tok| spl_core::relay_access::renewal_identity(tok, now))
        .is_some_and(|(_, is_v2)| is_v2);

    let Some(obj) = raw.relay_access.as_object() else {
        return err_json(AbiError::simple(
            "invalid_relay_access",
            "relay_access must be a JSON object",
        ));
    };
    let Some(raw_origin) = obj.get("relay_origin").and_then(|v| v.as_str()) else {
        return err_json(AbiError::simple(
            "invalid_relay_access",
            "relay_access missing relay_origin",
        ));
    };
    let canonical_origin = match validate_relay_access_origin(
        raw_origin,
        raw.expected_relay_origin.as_deref(),
        raw.strict_https,
    ) {
        Ok(origin) => origin,
        Err(err) => return err,
    };

    let protocol_version = match obj.get("protocol_version") {
        None | Some(serde_json::Value::Null) => None,
        Some(v) => match v.as_u64().and_then(|n| u8::try_from(n).ok()) {
            Some(ver) => Some(ver),
            None => {
                return err_json(AbiError::simple(
                    "invalid_relay_access",
                    "malformed relay_access protocol_version",
                ));
            }
        },
    };

    match protocol_version {
        Some(2) => {
            let Ok(mut access) =
                spl_core::relay_access::RelayAccess::deserialize(&raw.relay_access)
            else {
                return err_json(AbiError::simple(
                    "invalid_relay_access",
                    "malformed v2 relay_access",
                ));
            };
            let Some(claims) = access.claims(&raw.instance_id, now) else {
                access.device_token.zeroize();
                return err_json(AbiError::simple(
                    "invalid_relay_access",
                    "v2 relay_access claims invalid or expired",
                ));
            };
            let token = Zeroizing::new(std::mem::take(&mut access.device_token));
            ok_json(ValidateRelayAccessResp {
                relay_origin: &canonical_origin,
                device_token: token.as_str(),
                expires_at_unix: claims.exp,
                protocol_version: Some(2),
            })
        }
        None => {
            if current_is_v2 {
                return err_json(AbiError::simple(
                    "downgrade_rejected",
                    "cannot downgrade v2 relay access to legacy token",
                ));
            }
            let Some(token) = obj
                .get("device_token")
                .and_then(|v| v.as_str())
                .map(|s| Zeroizing::new(s.to_owned()))
            else {
                return err_json(AbiError::simple(
                    "invalid_relay_access",
                    "legacy relay_access missing device_token",
                ));
            };
            let Some(claims) =
                spl_core::relay_access::legacy_claims(token.as_str(), &raw.instance_id, now)
            else {
                return err_json(AbiError::simple(
                    "invalid_relay_access",
                    "legacy relay_access claims invalid or expired",
                ));
            };
            ok_json(ValidateRelayAccessResp {
                relay_origin: &canonical_origin,
                device_token: token.as_str(),
                expires_at_unix: claims.exp,
                protocol_version: None,
            })
        }
        Some(_) => err_json(AbiError::simple(
            "invalid_relay_access",
            "unsupported relay_access protocol_version",
        )),
    }
}

// ---------------------------------------------------------------------------
// 9..12: Pairing, enroll & refresh
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct DirectCandidateReq {
    host: String,
    port: u16,
    #[serde(default)]
    bind_ifindex: Option<u32>,
}

#[derive(Deserialize)]
struct DirectPairParamsReq {
    candidates: Vec<DirectCandidateReq>,
    nonce_hex: String,
    ca_fp_prefix_hex: String,
}

#[derive(Deserialize)]
struct RelayPairParamsReq {
    s_hex: String,
    ca_fp_spki_hex: String,
    relay_origin: String,
}

#[derive(Deserialize)]
struct PairStartReq {
    #[serde(default)]
    op_id: Option<u64>,
    #[serde(default)]
    link: Option<String>,
    #[serde(default)]
    admission: Option<String>,
    #[serde(default = "default_true")]
    normalize_zero_port: bool,
    #[serde(default)]
    default_relay_origin: Option<String>,
    #[serde(default)]
    direct: Option<DirectPairParamsReq>,
    #[serde(default)]
    relay: Option<RelayPairParamsReq>,
    device_label: String,
    #[serde(default)]
    additional_fields: serde_json::Map<String, serde_json::Value>,
    #[serde(default)]
    stagger_ms: Option<u64>,
    #[serde(default = "default_true")]
    strict_https: bool,
    #[serde(default)]
    skip_enroll: bool,
    #[serde(default)]
    bind_ifindex: Option<u32>,
}

struct ScrubbingRelayLink(RelayPairLink);

impl Drop for ScrubbingRelayLink {
    fn drop(&mut self) {
        self.0.s.zeroize();
    }
}

enum PairPlan {
    Direct {
        candidates: Vec<DirectPairCandidate>,
        nonce_hex: Zeroizing<String>,
        ca_fp_prefix: Vec<u8>,
    },
    Relay(ScrubbingRelayLink),
}

#[derive(Serialize)]
struct DirectPairResp<'a> {
    op_id: u64,
    kind: &'static str,
    credential: &'a Credential,
    winning_endpoint: EndpointJson<'a>,
    pair_status: u16,
    outcomes: &'a [CandidateOutcomeJson],
    relay_access_rejected: Option<&'a str>,
}

#[derive(Serialize)]
struct RelayPairResp<'a> {
    op_id: u64,
    kind: &'static str,
    credential: &'a Credential,
    pair_status: u16,
    enroll_status: Option<u16>,
    enroll_error: Option<&'a AbiError>,
}

/// Start a direct (`04`/`05`) or relay (`06`) pairing ceremony. Supports
/// cross-thread cancellation via [`pair_cancel`].
pub fn pair_start(req_json: &[u8]) -> Zeroizing<Vec<u8>> {
    catch_abi(|| pair_start_inner(req_json))
}

#[expect(
    clippy::too_many_lines,
    reason = "pair_start_inner resolves link or explicit direct/relay parameters, runs the cancellable ceremony, and scrubs transient credentials"
)]
fn pair_start_inner(req_json: &[u8]) -> Zeroizing<Vec<u8>> {
    let req: PairStartReq = match parse_req(req_json) {
        Ok(r) => r,
        Err(e) => return e,
    };

    let link_input = req.link.map(Zeroizing::new);
    let plan = if let Some(link) = link_input.as_deref() {
        let admission = match req.admission.as_deref().unwrap_or("strict_native") {
            "strict_native" => PairLinkAdmission::StrictNative {
                normalize_zero_port: req.normalize_zero_port,
            },
            "legacy_permissive" => PairLinkAdmission::LegacyPermissive,
            _ => {
                return err_json(AbiError::simple("invalid_input", "unknown admission mode"));
            }
        };
        let detail = match parse_with_admission_detail(
            link.as_str(),
            admission,
            req.default_relay_origin.as_deref(),
        ) {
            Ok(d) => d,
            Err(err) => return err_json(AbiError::from_pair_link(&err)),
        };
        match detail.link {
            ParsedPairLink::Direct(pl) => PairPlan::Direct {
                candidates: pl
                    .candidates
                    .into_iter()
                    .map(|endpoint| DirectPairCandidate {
                        endpoint,
                        bind_ifindex: None,
                    })
                    .collect(),
                nonce_hex: Zeroizing::new(pl.nonce_hex),
                ca_fp_prefix: pl.ca_fp_prefix,
            },
            ParsedPairLink::Relay(rl) => PairPlan::Relay(ScrubbingRelayLink(rl)),
        }
    } else if let Some(direct) = req.direct {
        let nonce_hex = Zeroizing::new(direct.nonce_hex);
        let ca_fp_prefix = match decode_hex(&direct.ca_fp_prefix_hex) {
            Ok(bytes) => bytes,
            Err(msg) => return err_json(AbiError::simple("invalid_input", msg)),
        };
        let candidates = direct
            .candidates
            .into_iter()
            .map(|c| DirectPairCandidate {
                endpoint: Endpoint {
                    host: c.host,
                    port: c.port,
                },
                bind_ifindex: c.bind_ifindex.and_then(NonZeroU32::new),
            })
            .collect();
        PairPlan::Direct {
            candidates,
            nonce_hex,
            ca_fp_prefix,
        }
    } else if let Some(relay) = req.relay {
        let s_hex = Zeroizing::new(relay.s_hex);
        let s_vec = match decode_hex(s_hex.as_str()) {
            Ok(bytes) => Zeroizing::new(bytes),
            Err(msg) => return err_json(AbiError::simple("invalid_input", msg)),
        };
        let Ok(s) = <[u8; 8]>::try_from(s_vec.as_slice()).map(Zeroizing::new) else {
            return err_json(AbiError::simple(
                "invalid_input",
                "relay s_hex must be 8 bytes",
            ));
        };
        let ca_fp_spki = match decode_hex(&relay.ca_fp_spki_hex) {
            Ok(bytes) => bytes,
            Err(msg) => return err_json(AbiError::simple("invalid_input", msg)),
        };
        PairPlan::Relay(ScrubbingRelayLink(RelayPairLink {
            s: *s,
            ca_fp_spki,
            relay_origin: relay.relay_origin,
        }))
    } else {
        return err_json(AbiError::simple(
            "invalid_input",
            "pair_start requires link, direct, or relay parameters",
        ));
    };
    drop(link_input);

    let (op_id, mut cancel_rx) = match registries().register_pair_op(req.op_id) {
        Ok(registered) => registered,
        Err(msg) => return err_json(AbiError::simple("invalid_input", msg)),
    };
    let base_options = dial_options_for(req.bind_ifindex);
    let stagger = Duration::from_millis(req.stagger_ms.unwrap_or(500));

    let out = runtime().block_on(async {
        match plan {
            PairPlan::Direct {
                candidates,
                nonce_hex,
                ca_fp_prefix,
            } => {
                let fut = pair_with_report(
                    &candidates,
                    nonce_hex.as_str(),
                    &ca_fp_prefix,
                    &req.device_label,
                    &req.additional_fields,
                    stagger,
                    req.strict_https,
                    &base_options,
                );
                tokio::select! {
                    biased;
                    () = wait_cancelled(&mut cancel_rx) => {
                        err_json(AbiError::simple("cancelled", "pairing cancelled"))
                    }
                    res = fut => match res {
                        Ok(mut report) => {
                            let outcomes: Vec<CandidateOutcomeJson> = report
                                .outcomes
                                .iter()
                                .map(CandidateOutcomeJson::from)
                                .collect();
                            let encoded = ok_json(DirectPairResp {
                                op_id,
                                kind: "direct",
                                credential: &report.credential,
                                winning_endpoint: EndpointJson {
                                    host: &report.winning_endpoint.host,
                                    port: report.winning_endpoint.port,
                                },
                                pair_status: report.pair_status,
                                outcomes: &outcomes,
                                relay_access_rejected: report.relay_access_rejected.as_deref(),
                            });
                            report.credential.zeroize();
                            encoded
                        }
                        Err(failure) => err_json(AbiError::from_direct_pair_failure(&failure)),
                    }
                }
            }
            PairPlan::Relay(link) => {
                let fut = pair_over_relay_with_report(
                    &link.0,
                    &req.device_label,
                    &req.additional_fields,
                    req.strict_https,
                    req.skip_enroll,
                    &base_options,
                );
                tokio::select! {
                    biased;
                    () = wait_cancelled(&mut cancel_rx) => {
                        err_json(AbiError::simple("cancelled", "pairing cancelled"))
                    }
                    res = fut => match res {
                        Ok(mut outcome) => {
                            let enroll_error = outcome
                                .enroll_error
                                .as_ref()
                                .map(AbiError::from_transport);
                            let encoded = ok_json(RelayPairResp {
                                op_id,
                                kind: "relay",
                                credential: &outcome.credential,
                                pair_status: outcome.pair_status,
                                enroll_status: outcome.enroll_status,
                                enroll_error: enroll_error.as_ref(),
                            });
                            outcome.credential.zeroize();
                            encoded
                        }
                        Err(failure) => err_json(AbiError::from_relay_pair_failure(&failure)),
                    }
                }
            }
        }
    });

    registries().finish_pair_op(op_id);
    out
}

/// Cancel an in-flight [`pair_start`] operation identified by `op_id`.
pub fn pair_cancel(op_id: u64) -> Zeroizing<Vec<u8>> {
    catch_abi(|| {
        let cancelled = registries().cancel_pair_op(op_id);
        ok_json(serde_json::json!({ "cancelled": cancelled }))
    })
}

#[derive(Deserialize)]
struct EnrollDeviceReq {
    relay_origin: String,
    instance_id: String,
    home_attestation: String,
    #[serde(default = "default_true")]
    strict_https: bool,
    #[serde(default)]
    bind_ifindex: Option<u32>,
}

#[derive(Serialize)]
struct EnrollDeviceResp<'a> {
    status: u16,
    device_token: &'a str,
    expires_at: Option<&'a str>,
    expires_at_unix: Option<i64>,
}

/// Exchange a fresh `home_attestation` at `/enroll/device` for a relay device token.
pub fn enroll_device(req_json: &[u8]) -> Zeroizing<Vec<u8>> {
    catch_abi(|| {
        let raw: EnrollDeviceReq = match parse_req(req_json) {
            Ok(r) => r,
            Err(e) => return e,
        };
        let attestation = Zeroizing::new(raw.home_attestation);
        let options = dial_options_for(raw.bind_ifindex);
        let res = runtime().block_on(enroll_device_with_options(
            &raw.relay_origin,
            &raw.instance_id,
            attestation.as_str(),
            raw.strict_https,
            &options,
        ));
        match res {
            Ok(outcome) => ok_json(EnrollDeviceResp {
                status: outcome.status,
                device_token: outcome.device_token.as_str(),
                expires_at: outcome.expires_at.as_deref(),
                expires_at_unix: outcome.expires_at_unix,
            }),
            Err(err) => err_json(AbiError::from_transport(&err)),
        }
    })
}

#[derive(Deserialize)]
struct RefreshDeviceTokenReq {
    relay_origin: String,
    current_token: String,
    #[serde(default = "default_true")]
    strict_https: bool,
    #[serde(default)]
    bind_ifindex: Option<u32>,
}

#[derive(Serialize)]
struct RefreshDeviceTokenRefreshedResp<'a> {
    outcome: &'static str,
    device_token: &'a str,
    expires_at: i64,
}

/// Refresh an existing relay device token at `/token/refresh`.
pub fn refresh_device_token(req_json: &[u8]) -> Zeroizing<Vec<u8>> {
    catch_abi(|| {
        let raw: RefreshDeviceTokenReq = match parse_req(req_json) {
            Ok(r) => r,
            Err(e) => return e,
        };
        let current = Zeroizing::new(raw.current_token);
        let options = dial_options_for(raw.bind_ifindex);
        let res = runtime().block_on(refresh_device_token_with_options(
            &raw.relay_origin,
            current.as_str(),
            raw.strict_https,
            &options,
        ));
        match res {
            Ok(RefreshOutcome::Refreshed {
                device_token,
                expires_at,
            }) => {
                let token = Zeroizing::new(device_token);
                ok_json(RefreshDeviceTokenRefreshedResp {
                    outcome: "refreshed",
                    device_token: token.as_str(),
                    expires_at,
                })
            }
            Ok(RefreshOutcome::ReconnectNeeded) => ok_json(serde_json::json!({
                "outcome": "reconnect_needed",
            })),
            Ok(RefreshOutcome::TransientError) => ok_json(serde_json::json!({
                "outcome": "transient_error",
            })),
            Err(err) => err_json(AbiError::from_transport(&err)),
        }
    })
}

// ---------------------------------------------------------------------------
// 13..32: Session, bridge, streaming & events
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct KeepaliveReq {
    interval_ms: u64,
    deadline_ms: u64,
    missed_limit: u32,
    #[serde(default = "default_true")]
    run_on_relay: bool,
}

impl KeepaliveReq {
    fn to_policy(&self) -> BridgeKeepalivePolicy {
        BridgeKeepalivePolicy {
            interval: Duration::from_millis(self.interval_ms.max(1)),
            deadline: Duration::from_millis(self.deadline_ms.max(1)),
            missed_limit: self.missed_limit.max(1),
            run_on_relay: self.run_on_relay,
        }
    }
}

#[derive(Deserialize)]
struct InitialRefusalsReq {
    #[serde(default)]
    refusals: u32,
    #[serde(default)]
    last_counted_unix_ms: Option<i64>,
    #[serde(default)]
    stop: Option<String>,
}

impl InitialRefusalsReq {
    fn to_persisted(&self) -> Result<PersistedRefusalState, &'static str> {
        let stop = match self.stop.as_deref() {
            None => None,
            Some("tls_access_denied" | "TlsAccessDenied") => Some(HandshakeStop::TlsAccessDenied),
            Some("refusals_exhausted" | "RefusalsExhausted") => {
                Some(HandshakeStop::RefusalsExhausted)
            }
            Some(_) => {
                return Err(
                    "unknown refusal stop value (expected tls_access_denied or refusals_exhausted)",
                );
            }
        };
        Ok(PersistedRefusalState {
            refusals: self.refusals,
            last_counted_unix_ms: self.last_counted_unix_ms,
            stop,
        })
    }
}

#[derive(Deserialize)]
struct SessionCreateReq {
    credential: Credential,
    #[serde(default)]
    mode: Option<String>,
    #[serde(default)]
    max_direct_attempts: Option<usize>,
    #[serde(default)]
    max_relay_attempts: Option<usize>,
    #[serde(default = "default_true")]
    auto_refresh: bool,
    #[serde(default = "default_true")]
    strict_https_relay: bool,
    #[serde(default)]
    no_redial_on_drop: bool,
    #[serde(default)]
    bind_ifindex: Option<u32>,
    #[serde(default)]
    keepalive: Option<KeepaliveReq>,
    #[serde(default)]
    initial_refusals: Option<InitialRefusalsReq>,
    #[serde(default)]
    now_unix_ms: Option<i64>,
    #[serde(default)]
    direct_verdict_timeout_ms: Option<u64>,
    #[serde(default)]
    relay_verdict_timeout_ms: Option<u64>,
}

/// Create a persistent SPL/1 session handle. Secrets in `credential` are wiped
/// immediately after mTLS configuration construction.
pub fn session_create(req_json: &[u8]) -> Zeroizing<Vec<u8>> {
    catch_abi(|| {
        let mut req: SessionCreateReq = match parse_req(req_json) {
            Ok(r) => r,
            Err(e) => return e,
        };

        let (allow_direct, allow_relay, default_direct, default_relay) =
            match req.mode.as_deref().unwrap_or("auto") {
                "auto" => (true, true, 5, 5),
                "direct_only" => (true, false, 1, 0),
                "relay_only" => (false, true, 0, 1),
                _ => {
                    req.credential.zeroize();
                    return err_json(AbiError::simple(
                        "invalid_input",
                        "unknown session mode (expected auto, direct_only, or relay_only)",
                    ));
                }
            };

        let initial_refusals = match req.initial_refusals.as_ref() {
            Some(raw) => match raw.to_persisted() {
                Ok(state) => Some(state),
                Err(msg) => {
                    req.credential.zeroize();
                    return err_json(AbiError::simple("invalid_input", msg));
                }
            },
            None => None,
        };

        let dial_policy = ClientDialPolicy {
            max_direct_attempts: req.max_direct_attempts.unwrap_or(default_direct),
            max_relay_attempts: req.max_relay_attempts.unwrap_or(default_relay),
            allow_direct,
            allow_relay,
            auto_refresh: req.auto_refresh,
            strict_https_relay: req.strict_https_relay,
            dial_options: dial_options_for(req.bind_ifindex),
        };

        let client = match TransportClient::new_with_policy(req.credential, None, dial_policy) {
            Ok(c) => Arc::new(c),
            Err(err) => return err_json(AbiError::from_transport(&err)),
        };

        let now_ms = req.now_unix_ms.unwrap_or_else(now_unix_ms);
        let session_cfg = SessionConfig {
            keepalive: req
                .keepalive
                .as_ref()
                .map_or_else(BridgeKeepalivePolicy::default, KeepaliveReq::to_policy),
            no_redial_on_drop: req.no_redial_on_drop,
            initial_refusals: initial_refusals.map(|state| (state, now_ms)),
            direct_verdict_timeout: Duration::from_millis(
                req.direct_verdict_timeout_ms.unwrap_or(10_000),
            ),
            relay_verdict_timeout: Duration::from_millis(
                req.relay_verdict_timeout_ms.unwrap_or(30_000),
            ),
        };

        // Enter runtime context so Instant::now() inside RefusalTracker / ActivityTracker
        // uses the Tokio runtime timer cleanly.
        let session = runtime().block_on(async { Arc::new(SplSession::new(client, session_cfg)) });
        let session_id = registries().insert_session(session);
        ok_json(serde_json::json!({ "session_id": session_id }))
    })
}

#[derive(Deserialize, Default)]
struct VerdictTimeoutReq {
    #[serde(default)]
    verdict_timeout_ms: Option<u64>,
}

fn parse_optional_verdict_timeout(req_json: &[u8]) -> Result<Option<Duration>, Zeroizing<Vec<u8>>> {
    if req_json.is_empty() {
        return Ok(None);
    }
    let req: VerdictTimeoutReq = parse_req(req_json)?;
    Ok(req.verdict_timeout_ms.map(Duration::from_millis))
}

fn require_session(session_id: u64) -> Result<Arc<SplSession>, Zeroizing<Vec<u8>>> {
    registries()
        .get_session(session_id)
        .ok_or_else(|| err_json(AbiError::simple("not_found", "unknown session handle")))
}

/// Dial and verify a session's carrier using one bounded stream-0 verdict `PING`/`PONG`.
pub fn session_connect(session_id: u64, req_json: &[u8]) -> Zeroizing<Vec<u8>> {
    catch_abi(|| {
        let session = match require_session(session_id) {
            Ok(s) => s,
            Err(e) => return e,
        };
        let timeout = match parse_optional_verdict_timeout(req_json) {
            Ok(t) => t,
            Err(e) => return e,
        };
        match runtime().block_on(session.connect(timeout)) {
            Ok(info) => ok_json(serde_json::json!({
                "route": route_str(info.route),
                "endpoint": info.endpoint,
            })),
            Err(err) => err_json(AbiError::from_session(&err)),
        }
    })
}

/// Destroy a session handle, cancelling any open streams and shutting down all carriers.
pub fn session_destroy(session_id: u64) -> Zeroizing<Vec<u8>> {
    catch_abi(|| {
        registries().cancel_streams_for_session(session_id);
        let removed = registries().remove_session(session_id);
        if let Some(session) = removed {
            runtime().block_on(session.shutdown());
            ok_json(serde_json::json!({ "destroyed": true }))
        } else {
            ok_json(serde_json::json!({ "destroyed": false }))
        }
    })
}

#[derive(Deserialize)]
struct UpdateEndpointsReq {
    endpoints: Vec<EndpointAddr>,
}

/// Update live direct endpoints in place on an existing session.
pub fn session_update_endpoints(session_id: u64, req_json: &[u8]) -> Zeroizing<Vec<u8>> {
    catch_abi(|| {
        let session = match require_session(session_id) {
            Ok(s) => s,
            Err(e) => return e,
        };
        if session.is_keyed() {
            return err_json(AbiError::simple("invalid_input", "fixed route"));
        }
        let req: UpdateEndpointsReq = match parse_req(req_json) {
            Ok(r) => r,
            Err(e) => return e,
        };
        session.update_endpoints(req.endpoints);
        ok_json(serde_json::json!({ "updated": true }))
    })
}

#[derive(Deserialize)]
struct UpdateRelayReq {
    #[serde(default)]
    relay_origin: Option<String>,
    #[serde(default)]
    device_token: Option<String>,
}

/// Update live relay origin and/or device token in place (enforcing strict HTTPS pre-dial).
pub fn session_update_relay(session_id: u64, req_json: &[u8]) -> Zeroizing<Vec<u8>> {
    catch_abi(|| {
        let session = match require_session(session_id) {
            Ok(s) => s,
            Err(e) => return e,
        };
        if session.is_keyed() {
            return err_json(AbiError::simple("invalid_input", "fixed route"));
        }
        let req: UpdateRelayReq = match parse_req(req_json) {
            Ok(r) => r,
            Err(e) => return e,
        };
        let res = runtime().block_on(session.update_relay(req.relay_origin, req.device_token));
        match res {
            Ok(()) => ok_json(serde_json::json!({ "updated": true })),
            Err(err) => err_json(AbiError::from_transport(&err)),
        }
    })
}

/// Update keepalive cadence dynamically on the active carrier and across reconnects.
pub fn session_set_keepalive(session_id: u64, req_json: &[u8]) -> Zeroizing<Vec<u8>> {
    catch_abi(|| {
        let session = match require_session(session_id) {
            Ok(s) => s,
            Err(e) => return e,
        };
        let req: KeepaliveReq = match parse_req(req_json) {
            Ok(r) => r,
            Err(e) => return e,
        };
        runtime().block_on(session.set_keepalive(req.to_policy()));
        ok_json(serde_json::json!({ "updated": true }))
    })
}

/// Force-reconnect the session's carrier and run the bounded verdict probe.
pub fn session_request_reconnect(session_id: u64, req_json: &[u8]) -> Zeroizing<Vec<u8>> {
    catch_abi(|| {
        let session = match require_session(session_id) {
            Ok(s) => s,
            Err(e) => return e,
        };
        let timeout = match parse_optional_verdict_timeout(req_json) {
            Ok(t) => t,
            Err(e) => return e,
        };
        match runtime().block_on(session.request_reconnect(timeout)) {
            Ok(info) => ok_json(serde_json::json!({
                "route": route_str(info.route),
                "endpoint": info.endpoint,
            })),
            Err(err) => err_json(AbiError::from_session(&err)),
        }
    })
}

/// Probe direct endpoints to upgrade a live relay session onto direct transport.
pub fn session_request_upgrade(session_id: u64, req_json: &[u8]) -> Zeroizing<Vec<u8>> {
    catch_abi(|| {
        let session = match require_session(session_id) {
            Ok(s) => s,
            Err(e) => return e,
        };
        if session.is_keyed() {
            return err_json(AbiError::simple("invalid_input", "fixed route"));
        }
        let timeout = match parse_optional_verdict_timeout(req_json) {
            Ok(t) => t,
            Err(e) => return e,
        };
        match runtime().block_on(session.request_upgrade(timeout)) {
            SessionUpgradeResult::AlreadyDirect => {
                ok_json(serde_json::json!({ "outcome": "already_direct" }))
            }
            SessionUpgradeResult::Upgraded { endpoint } => ok_json(serde_json::json!({
                "outcome": "upgraded",
                "endpoint": endpoint,
            })),
            SessionUpgradeResult::Unreachable => {
                ok_json(serde_json::json!({ "outcome": "unreachable" }))
            }
            SessionUpgradeResult::UnknownJournal(unknown) => ok_json(serde_json::json!({
                "outcome": "unknown_journal",
                "unknown_journal": UnknownJournalJson::from(&unknown),
            })),
            SessionUpgradeResult::CertificateUnknown => {
                ok_json(serde_json::json!({ "outcome": "certificate_unknown" }))
            }
            SessionUpgradeResult::Refused {
                alert_code,
                stopped,
            } => ok_json(serde_json::json!({
                "outcome": "refused",
                "alert_code": alert_code,
                "stopped": stopped.map(stop_str),
            })),
            SessionUpgradeResult::AccessDenied => ok_json(serde_json::json!({
                "outcome": "access_denied",
                "alert_code": 49,
                "stopped": "tls_access_denied",
            })),
        }
    })
}

#[derive(Deserialize)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "JSON request DTO mirrors the independent loopback bridge configuration booleans"
)]
struct StartBridgeReq {
    #[serde(default)]
    port: u16,
    #[serde(default = "default_true")]
    preferred_port_fallback: bool,
    #[serde(default)]
    preferred_port_retry_ms: Option<u64>,
    #[serde(default)]
    capability_cookie_name: Option<String>,
    #[serde(default)]
    upstream_cookie_prefix: Option<String>,
    #[serde(default)]
    observer_header_name: Option<String>,
    #[serde(default)]
    protocol_version_header_name: Option<String>,
    #[serde(default)]
    endpoint_hosts: Vec<String>,
    #[serde(default)]
    fixed_capability: Option<String>,
    #[serde(default)]
    disable_bootstrap: bool,
    #[serde(default = "default_true")]
    capability_gate: bool,
    #[serde(default)]
    refusal_header_name: Option<String>,
    #[serde(default)]
    stream_all_responses: bool,
    #[serde(default)]
    max_request_body_bytes: Option<u64>,
}

/// One journal origin retained across session changes. Rust adapters only.
#[derive(Default)]
pub struct LoopbackReservation(spl_transport::journal_bridge::LoopbackReservation);

impl LoopbackReservation {
    /// Permanently close this address after stopping the bridge and retiring callers.
    pub fn release(&self) {
        runtime().block_on(self.0.release());
    }
}

/// Attach to an app-owned address. The returned port supersedes any hint.
pub fn session_start_reserved_bridge(
    session_id: u64,
    req_json: &[u8],
    owner: &LoopbackReservation,
) -> Zeroizing<Vec<u8>> {
    start_bridge(session_id, req_json, Some(owner))
}

/// Attach a loopback HTTP proxy onto this session's existing carrier (zero second dial).
pub fn session_start_bridge(session_id: u64, req_json: &[u8]) -> Zeroizing<Vec<u8>> {
    start_bridge(session_id, req_json, None)
}

fn start_bridge(
    session_id: u64,
    req_json: &[u8],
    owner: Option<&LoopbackReservation>,
) -> Zeroizing<Vec<u8>> {
    catch_abi(|| {
        let session = match require_session(session_id) {
            Ok(s) => s,
            Err(e) => return e,
        };
        let req: StartBridgeReq = match parse_req(req_json) {
            Ok(r) => r,
            Err(e) => return e,
        };
        let config = SessionBridgeConfig {
            port: req.port,
            preferred_port_fallback: req.preferred_port_fallback,
            preferred_port_retry_ms: req.preferred_port_retry_ms.unwrap_or(250),
            bridge_names: BridgeNames {
                capability_cookie_name: req
                    .capability_cookie_name
                    .unwrap_or_else(|| "spl_loopback".to_string()),
                upstream_cookie_prefix: req.upstream_cookie_prefix.unwrap_or_default(),
                observer_header_name: req.observer_header_name.unwrap_or_default(),
                protocol_version_header_name: req.protocol_version_header_name.unwrap_or_default(),
            },
            endpoint_hosts: req.endpoint_hosts,
            fixed_capability: req.fixed_capability.map(Zeroizing::new),
            disable_bootstrap: req.disable_bootstrap,
            capability_gate: if req.capability_gate {
                CapabilityGate::Enabled
            } else {
                CapabilityGate::Disabled
            },
            refusal_header_name: req.refusal_header_name,
            stream_all_responses: req.stream_all_responses,
            max_request_body_bytes: req.max_request_body_bytes.unwrap_or(8 * 1024 * 1024),
        };
        let result = match owner {
            None => runtime().block_on(session.start_bridge(config)),
            Some(owner) => runtime().block_on(session.start_reserved_bridge(config, &owner.0)),
        };
        match result {
            Ok(binding) => ok_json(serde_json::json!({
                "port": binding.port,
                "used_preferred": binding.used_preferred,
                "fallback_reason": binding.fallback_reason,
            })),
            Err(err) => err_json(AbiError::from_bridge_start(&err)),
        }
    })
}

/// Synchronously stop ONLY the attached loopback proxy listener without tearing
/// down the session's active carrier.
pub fn session_stop_bridge(session_id: u64) -> Zeroizing<Vec<u8>> {
    catch_abi(|| {
        let session = match require_session(session_id) {
            Ok(s) => s,
            Err(e) => return e,
        };
        let stopped = runtime().block_on(session.stop_bridge()).is_some();
        ok_json(serde_json::json!({ "stopped": stopped }))
    })
}

#[derive(Deserialize)]
struct SessionRequestReq {
    method: String,
    path: String,
    #[serde(default)]
    headers: Vec<(String, String)>,
    #[serde(default)]
    body_b64: Option<String>,
    #[serde(default)]
    max_response_bytes: Option<usize>,
    #[serde(default = "default_true")]
    omit_default_accept: bool,
}

#[derive(Serialize)]
struct InterimHeadJson<'a> {
    status: u16,
    reason: &'a str,
    headers: &'a [(String, String)],
}

#[derive(Serialize)]
struct SessionRequestResp<'a> {
    status: u16,
    reason: &'a str,
    headers: &'a [(String, String)],
    body_b64: &'a str,
    trailers: &'a [(String, String)],
    interim_heads: Vec<InterimHeadJson<'a>>,
}

/// Execute one buffered HTTP request over the session's persistent mux carrier.
pub fn session_request(session_id: u64, req_json: &[u8]) -> Zeroizing<Vec<u8>> {
    catch_abi(|| {
        let session = match require_session(session_id) {
            Ok(s) => s,
            Err(e) => return e,
        };
        let req: SessionRequestReq = match parse_req(req_json) {
            Ok(r) => r,
            Err(e) => return e,
        };
        let body = match req.body_b64.map(Zeroizing::new) {
            Some(b64) => match B64.decode(b64.as_bytes()) {
                Ok(bytes) => Zeroizing::new(bytes),
                Err(_) => {
                    return err_json(AbiError::simple(
                        "invalid_input",
                        "body_b64 is not valid base64",
                    ));
                }
            },
            None => Zeroizing::new(Vec::new()),
        };
        let max_bytes = req
            .max_response_bytes
            .unwrap_or(spl_core::mux::MAX_ASSEMBLED_BYTES);
        match runtime().block_on(session.request(
            &req.method,
            &req.path,
            &req.headers,
            &body,
            max_bytes,
            req.omit_default_accept,
        )) {
            Ok(mut resp) => {
                let body_b64 = Zeroizing::new(B64.encode(&resp.body));
                let interim_heads: Vec<InterimHeadJson<'_>> = resp
                    .interim_heads
                    .iter()
                    .map(|h| InterimHeadJson {
                        status: h.status,
                        reason: &h.reason,
                        headers: &h.headers,
                    })
                    .collect();
                let encoded = ok_json(SessionRequestResp {
                    status: resp.status,
                    reason: &resp.reason,
                    headers: &resp.headers,
                    body_b64: body_b64.as_str(),
                    trailers: &resp.trailers,
                    interim_heads,
                });
                resp.body.zeroize();
                encoded
            }
            Err(err) => err_json(AbiError::from_session(&err)),
        }
    })
}

#[derive(Deserialize)]
struct StreamOpenReq {
    method: String,
    path: String,
    #[serde(default)]
    headers: Vec<(String, String)>,
    #[serde(default)]
    content_length: u64,
    #[serde(default = "default_true")]
    omit_default_accept: bool,
}

/// Open a streaming mux HTTP exchange returning `(stream_handle, stream_id)`.
pub fn stream_open(session_id: u64, req_json: &[u8]) -> Zeroizing<Vec<u8>> {
    catch_abi(|| {
        let session = match require_session(session_id) {
            Ok(s) => s,
            Err(e) => return e,
        };
        let req: StreamOpenReq = match parse_req(req_json) {
            Ok(r) => r,
            Err(e) => return e,
        };
        match runtime().block_on(session.open_stream(
            &req.method,
            &req.path,
            &req.headers,
            req.content_length,
            req.omit_default_accept,
        )) {
            Ok((stream_id, writer, reader, cancel)) => {
                let stream_handle = registries().insert_stream(ManagedStream {
                    session_id,
                    writer: tokio::sync::Mutex::new(writer),
                    reader: tokio::sync::Mutex::new(reader),
                    cancel,
                });
                ok_json(serde_json::json!({
                    "stream_handle": stream_handle,
                    "stream_id": stream_id,
                }))
            }
            Err(err) => err_json(AbiError::from_session(&err)),
        }
    })
}

/// Write raw request body bytes onto an open stream under carrier credit backpressure.
pub fn stream_write(stream_handle: u64, bytes: &[u8]) -> Zeroizing<Vec<u8>> {
    catch_abi(|| {
        let Some(stream) = registries().get_stream(stream_handle) else {
            return err_json(AbiError::simple("not_found", "unknown stream handle"));
        };
        let res = runtime().block_on(async {
            let mut writer = stream.writer.lock().await;
            writer.write_chunk(bytes).await
        });
        match res {
            Ok(()) => ok_json(serde_json::json!({ "written": bytes.len() })),
            Err(err) => err_json(AbiError::from_stream(&err)),
        }
    })
}

/// Half-close the request body of an open stream (fails with `invalid_input`
/// and emits `FLAG_RESET(RESET_CANCEL)` if fewer than `content_length` bytes
/// were written).
pub fn stream_finish_write(stream_handle: u64) -> Zeroizing<Vec<u8>> {
    catch_abi(|| {
        let Some(stream) = registries().get_stream(stream_handle) else {
            return err_json(AbiError::simple("not_found", "unknown stream handle"));
        };
        let res = runtime().block_on(async {
            let mut writer = stream.writer.lock().await;
            writer.finish_write()
        });
        match res {
            Ok(()) => ok_json(serde_json::json!({ "finished": true })),
            Err(err) => err_json(AbiError::from_stream(&err)),
        }
    })
}

#[derive(Serialize)]
struct StreamHeadResp<'a> {
    kind: &'static str,
    status: u16,
    reason: &'a str,
    headers: &'a [(String, String)],
}

#[derive(Serialize)]
struct StreamChunkResp<'a> {
    kind: &'static str,
    data_b64: &'a str,
}

#[derive(Serialize)]
struct StreamTrailersResp<'a> {
    kind: &'static str,
    trailers: &'a [(String, String)],
}

/// Read the next ordered event (`head`, `chunk`, `trailers`, or `complete`)
/// from an open stream.
pub fn stream_read(stream_handle: u64) -> Zeroizing<Vec<u8>> {
    catch_abi(|| {
        let Some(stream) = registries().get_stream(stream_handle) else {
            return err_json(AbiError::simple("not_found", "unknown stream handle"));
        };
        let res = runtime().block_on(async {
            let mut reader = stream.reader.lock().await;
            reader.next_event().await
        });
        match res {
            Ok(SessionStreamEvent::Head {
                status,
                reason,
                headers,
            }) => ok_json(StreamHeadResp {
                kind: "head",
                status,
                reason: &reason,
                headers: &headers,
            }),
            Ok(SessionStreamEvent::Chunk(mut data)) => {
                let data_b64 = Zeroizing::new(B64.encode(&data));
                let encoded = ok_json(StreamChunkResp {
                    kind: "chunk",
                    data_b64: data_b64.as_str(),
                });
                data.zeroize();
                encoded
            }
            Ok(SessionStreamEvent::Trailers(trailers)) => ok_json(StreamTrailersResp {
                kind: "trailers",
                trailers: &trailers,
            }),
            Ok(SessionStreamEvent::Complete) => {
                registries().remove_stream(stream_handle);
                ok_json(serde_json::json!({ "kind": "complete" }))
            }
            Err(err) => {
                registries().remove_stream(stream_handle);
                err_json(AbiError::from_stream(&err))
            }
        }
    })
}

/// Cancel an open stream immediately across threads, emitting
/// `FLAG_RESET(RESET_CANCEL)` and waking any blocked reader or writer.
pub fn stream_cancel(stream_handle: u64) -> Zeroizing<Vec<u8>> {
    catch_abi(|| {
        let removed = registries().remove_stream(stream_handle);
        if let Some(stream) = removed {
            stream.cancel.cancel();
            ok_json(serde_json::json!({ "cancelled": true }))
        } else {
            ok_json(serde_json::json!({ "cancelled": false }))
        }
    })
}

/// Snapshot coherent session connectivity, activity, poisoning, refusal state,
/// and bridge/stream counters at wall-clock `now_unix_ms`.
pub fn session_status(session_id: u64, now_unix_ms: i64) -> Zeroizing<Vec<u8>> {
    catch_abi(|| {
        let session = match require_session(session_id) {
            Ok(s) => s,
            Err(e) => return e,
        };
        let status = session.status(now_unix_ms);
        let unknown_journals: Vec<UnknownJournalJson> = status
            .unknown_journals
            .iter()
            .map(UnknownJournalJson::from)
            .collect();
        ok_json(serde_json::json!({
            "connected": status.connected,
            "route": status.route.map(route_str),
            "endpoint": status.endpoint,
            "inbound_activity": status.inbound_activity,
            "is_poisoned": status.is_poisoned,
            "refusals": {
                "refusals": status.refusals.refusals,
                "last_counted_unix_ms": status.refusals.last_counted_unix_ms,
                "stop": status.refusals.stop.map(stop_str),
            },
            "last_failure": status.last_failure.map(failure_str),
            "stats": {
                "stream_open_failures": status.stats.stream_open_failures,
                "stream_resets": status.stats.stream_resets,
                "stream_limit_refusals": status.stats.stream_limit_refusals,
                "capability_refusals": status.stats.capability_refusals,
            },
            "bridge_port": status.bridge_port,
            "unknown_journals": unknown_journals,
        }))
    })
}

/// Check synchronously whether an active stream is transferring within
/// `quiet_ms` or still within `pending_limit_ms`.
pub fn session_is_transferring(
    session_id: u64,
    quiet_ms: u64,
    pending_limit_ms: u64,
) -> Zeroizing<Vec<u8>> {
    catch_abi(|| {
        let session = match require_session(session_id) {
            Ok(s) => s,
            Err(e) => return e,
        };
        let transferring = session.is_transferring(
            Duration::from_millis(quiet_ms),
            Duration::from_millis(pending_limit_ms),
        );
        ok_json(serde_json::json!({ "transferring": transferring }))
    })
}

#[derive(Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum SessionEventJson {
    StateChanged {
        connected: bool,
        route: Option<&'static str>,
        endpoint: Option<String>,
        terminal_reason: Option<&'static str>,
    },
    AttemptEvent {
        ordinal: usize,
        route: &'static str,
        endpoint: Option<String>,
        phase: &'static str,
        failure_class: Option<String>,
        alert_code: Option<u8>,
        relay_close: Option<u16>,
        relay_status: Option<u16>,
    },
    UnknownJournal {
        address: Option<String>,
        jid: Option<String>,
    },
    PeerStreamReset {
        stream_id: u32,
        reason: &'static str,
        code: Option<u8>,
    },
}

fn map_session_events(events: Vec<SessionEvent>) -> Vec<SessionEventJson> {
    events
        .into_iter()
        .map(|event| match event {
            SessionEvent::StateChanged {
                connected,
                route,
                endpoint,
                terminal_reason,
            } => SessionEventJson::StateChanged {
                connected,
                route: route.map(route_str),
                endpoint,
                terminal_reason: terminal_reason.map(stop_str),
            },
            SessionEvent::AttemptEvent(a) => SessionEventJson::AttemptEvent {
                ordinal: a.ordinal,
                route: a.route,
                endpoint: a.endpoint,
                phase: a.phase,
                failure_class: a.failure_class,
                alert_code: a.alert_code,
                relay_close: a.relay_close,
                relay_status: a.relay_status,
            },
            SessionEvent::UnknownJournal(u) => SessionEventJson::UnknownJournal {
                address: u.address,
                jid: u.jid,
            },
            SessionEvent::PeerStreamReset { stream_id, reason } => {
                SessionEventJson::PeerStreamReset {
                    stream_id,
                    reason: peer_reset_str(reason),
                    code: Some(peer_reset_code(reason)),
                }
            }
        })
        .collect()
}

/// Strictly non-blocking drain of up to `max` queued session events. Remains
/// drainable after [`session_shutdown`] right up until [`session_destroy`].
pub fn session_poll_events(session_id: u64, max: usize) -> Zeroizing<Vec<u8>> {
    catch_abi(|| {
        let session = match require_session(session_id) {
            Ok(s) => s,
            Err(e) => return e,
        };
        let events = map_session_events(session.poll_events(max));
        ok_json(serde_json::json!({ "events": events }))
    })
}

/// Wait up to `timeout_ms` milliseconds on the calling thread for up to `max`
/// queued session events, returning `{"events": [...], "closed": bool}`.
///
/// Returns immediately when events are already queued, when `max == 0` (without
/// draining), or once [`session_shutdown`] / [`session_destroy`] has closed the
/// session (`"closed": true`). Callers should continue draining while `events`
/// is non-empty and stop without sleeping once `events` is empty and `closed`
/// is `true`. Passing `u64::MAX` waits unboundedly without overflowing.
pub fn session_wait_events(session_id: u64, max: usize, timeout_ms: u64) -> Zeroizing<Vec<u8>> {
    catch_abi(|| {
        let session = match require_session(session_id) {
            Ok(s) => s,
            Err(e) => return e,
        };
        let batch = runtime().block_on(session.wait_events(max, Duration::from_millis(timeout_ms)));
        ok_json(serde_json::json!({
            "events": map_session_events(batch.events),
            "closed": batch.closed,
        }))
    })
}

/// Shut down any attached bridge and all active/draining carriers while leaving
/// the session handle alive so callers can drain final events via
/// [`session_poll_events`] before [`session_destroy`].
pub fn session_shutdown(session_id: u64) -> Zeroizing<Vec<u8>> {
    catch_abi(|| {
        let session = match require_session(session_id) {
            Ok(s) => s,
            Err(e) => return e,
        };
        registries().cancel_streams_for_session(session_id);
        runtime().block_on(session.shutdown());
        ok_json(serde_json::json!({ "shutdown": true }))
    })
}
