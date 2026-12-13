// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 sol pbc

//! The pure SPL (solstone private link) wire protocol.
//!
//! This crate owns everything about the wire that can be decided without doing
//! any I/O: parsing a pair-link, deciding whether a direct candidate address may
//! be dialed, encoding and decoding mux frames, framing HTTP over the mux,
//! pinning a CA fingerprint, and the pair-window / journal-identity key
//! derivations.
//!
//! There is deliberately **no I/O and no platform dependency here**, so the whole
//! wire contract is unit-testable on any host. Sockets, TLS, and the WebSocket
//! carrier live in the sibling `spl-transport` crate.
//!
//! # Authority
//!
//! The [`proto/` documents in solpbc/spl][proto] are authoritative over this
//! code. Published-fixture vectors provide independent conformance evidence;
//! the rest of the corpus pins current implementation behavior for regression
//! detection. When this crate and the protocol disagree, the protocol is right.
//! Never invent wire behavior here; raise the gap against the protocol instead.
//!
//! [proto]: https://github.com/solpbc/spl/tree/main/proto
//!
//! # Scope
//!
//! This crate is the *client* side of SPL, shared across every Rust consumer.
//! Application layers built on top of it — observer registration and segment
//! ingest, linked-system credential provisioning, service lifecycles — belong to
//! the consuming product, not here.

#![forbid(unsafe_code)]
#![cfg_attr(
    test,
    expect(
        clippy::format_push_string,
        clippy::needless_pass_by_value,
        clippy::panic,
        clippy::similar_names,
        clippy::unreadable_literal,
        clippy::unwrap_used,
        reason = "copied wire tests favor direct fixtures and assertions over production error handling"
    )
)]

pub mod bridge;
pub mod ca;
pub mod crockford;
pub mod frame;
pub mod generation;
pub mod http;
pub mod jwt;
pub mod mark;
pub mod migration;
pub mod movement;
pub mod mux;
pub mod pairing;
pub mod pairlink;
pub mod proof;
pub mod relay;
pub mod relay_access;
pub mod relay_window;

/// Default TCP port for direct-network pairing endpoints.
pub const DEFAULT_DIRECT_PORT: u16 = 7657;

pub use http::DEFAULT_HTTP_HOST;
pub use mux::MAX_ASSEMBLED_BYTES;

/// HTTP path for the nonce-authorized direct pairing request.
///
/// Protocol: [`.proto-ref/pairing.md`, “mobile posts the CSR to the pair URL”](../../../.proto-ref/pairing.md#5-mobile-posts-the-csr-to-the-pair-url).
pub const PAIR_PATH: &str = "/app/network/pair";

/// Request body for nonce-authorized direct or relay pairing.
///
/// Protocol: [`.proto-ref/pairing.md`, §5 “mobile posts the CSR to the pair URL”](../../../.proto-ref/pairing.md#5-mobile-posts-the-csr-to-the-pair-url).
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct PairRequest {
    /// PEM-encoded certificate-signing request for the generated device key.
    pub csr: String,
    /// Full human-facing device label carried as request data; the certificate
    /// subject CN may contain only a truncated prefix.
    pub device_label: String,
    /// Consumer-defined top-level request fields forwarded without interpretation.
    #[serde(default, flatten)]
    pub additional_fields: serde_json::Map<String, serde_json::Value>,
}

/// Successful response from the pairing request.
///
/// Protocol: [`.proto-ref/pairing.md`, §7 “home returns cert + chain + home attestation”](../../../.proto-ref/pairing.md#7-home-returns-cert--chain--home-attestation).
/// The §7 example body omits `fingerprint` and `local_endpoints`, while the client
/// requires the former to verify that the returned certificate matches the response.
#[derive(Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct PairResponse {
    /// PEM-encoded device certificate signed from the submitted CSR.
    pub client_cert: String,
    /// PEM-encoded CA certificate chain trusted for subsequent sessions.
    pub ca_chain: Vec<String>,
    /// Stable identifier of the paired home instance.
    pub instance_id: String,
    /// Compatibility field carrying the journal's mark words. Never shown as a name.
    pub home_label: String,
    /// Required `sha256:<hex>` fingerprint of the returned device certificate.
    pub fingerprint: String,
    /// Short-lived home attestation used for relay enrollment, when supplied.
    #[serde(default)]
    pub home_attestation: Option<String>,
    /// Journal-advertised LAN endpoints, retained in their extensible JSON shape.
    #[serde(default)]
    pub local_endpoints: Option<serde_json::Value>,
    /// Optional instance capability delivered inside the encrypted pair response.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present_relay_access"
    )]
    pub relay_access: Option<serde_json::Value>,
}

impl std::fmt::Debug for PairResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PairResponse").finish_non_exhaustive()
    }
}

fn present_relay_access<'de, D>(deserializer: D) -> Result<Option<serde_json::Value>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    <serde_json::Value as serde::Deserialize>::deserialize(deserializer).map(Some)
}

#[cfg(test)]
mod tests {
    use super::PairRequest;

    #[test]
    fn pair_request_flattens_additional_fields_and_captures_unknown_fields() {
        let decoded: PairRequest = serde_json::from_value(serde_json::json!({
            "csr": "CSR",
            "device_label": "device",
            "consumer_field": {"enabled": true}
        }))
        .unwrap();
        assert_eq!(
            decoded.additional_fields.get("consumer_field"),
            Some(&serde_json::json!({"enabled": true}))
        );

        let encoded = serde_json::to_value(&decoded).unwrap();
        assert_eq!(encoded["csr"], "CSR");
        assert_eq!(encoded["device_label"], "device");
        assert_eq!(
            encoded["consumer_field"],
            serde_json::json!({"enabled": true})
        );
        assert!(encoded.get("additional_fields").is_none());

        let without_extras = PairRequest {
            csr: "CSR".into(),
            device_label: "device".into(),
            additional_fields: serde_json::Map::new(),
        };
        assert_eq!(
            serde_json::to_value(without_extras).unwrap(),
            serde_json::json!({"csr": "CSR", "device_label": "device"})
        );
    }
}
