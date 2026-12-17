// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 sol pbc

//! Pairing credentials and certificate-signing request generation.
//!
//! Persistence, secret protection, and platform keystores belong to consumers.

use std::fmt;

use rcgen::{CertificateParams, DnType, KeyPair, PKCS_ECDSA_P256_SHA256};
use serde::{Deserialize, Serialize};
use spl_core::pairlink::Endpoint;
use zeroize::{Zeroize, Zeroizing};

use crate::TransportError;

/// A dialable journal endpoint in serializable form.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EndpointAddr {
    /// DNS name or IP address to dial.
    pub host: String,
    /// TCP port to dial.
    pub port: u16,
}

impl From<&Endpoint> for EndpointAddr {
    fn from(endpoint: &Endpoint) -> Self {
        Self {
            host: endpoint.host.clone(),
            port: endpoint.port,
        }
    }
}

/// Signed pairing identity and the addresses used to reach its journal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Credential {
    /// PEM-encoded private key matching the client certificate.
    pub client_key_pem: String,
    /// PEM-encoded client certificate signed during pairing.
    pub client_cert_pem: String,
    /// PEM-encoded CA chain trusted for journal sessions.
    pub ca_chain_pem: Vec<String>,
    /// Required prefix of the paired CA certificate fingerprint.
    pub ca_fp_prefix: Vec<u8>,
    /// Stable identifier of the paired journal instance.
    pub instance_id: String,
    /// Compatibility field carrying the journal's mark words. Never shown as a name.
    pub home_label: String,
    /// Direct-network endpoints learned during pairing.
    pub endpoints: Vec<EndpointAddr>,
    /// Short-lived home attestation returned by the pairing ceremony, when supplied.
    #[serde(default)]
    pub home_attestation: Option<String>,
    /// Journal-advertised LAN endpoints in their extensible response shape.
    #[serde(default)]
    pub local_endpoints: Option<serde_json::Value>,
    /// Relay control and WebSocket origin, when relay service is configured.
    #[serde(default)]
    pub relay_origin: Option<String>,
    /// Current relay device token, when relay service is configured.
    #[serde(default)]
    pub device_token: Option<String>,
    /// Relay device-token expiry as Unix seconds, when known.
    #[serde(default)]
    pub device_token_expires_at: Option<i64>,
}

impl Credential {
    /// Wipe secret fields held in memory (`client_key_pem`, `device_token`, and
    /// `home_attestation`).
    pub fn zeroize(&mut self) {
        self.client_key_pem.zeroize();
        if let Some(mut token) = self.device_token.take() {
            token.zeroize();
        }
        if let Some(mut attestation) = self.home_attestation.take() {
            attestation.zeroize();
        }
    }
}

pub(crate) struct ZeroizingKeyPair(pub(crate) KeyPair);

impl Drop for ZeroizingKeyPair {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// Generated P-256 device keypair and certificate signing request.
///
/// The private key is held in [`Zeroizing`] and redacted in [`fmt::Debug`].
pub struct GeneratedCsr {
    /// PEM-encoded PKCS#8 P-256 private key.
    pub key_pem: Zeroizing<String>,
    /// DER-encoded PKCS#8 P-256 private key.
    pub key_pkcs8_der: Zeroizing<Vec<u8>>,
    /// PEM-encoded PKCS#10 certificate signing request.
    pub csr_pem: String,
    /// DER-encoded PKCS#10 certificate signing request.
    pub csr_der: Vec<u8>,
    /// DER-encoded `SubjectPublicKeyInfo` matching `key_pem`.
    pub public_key_spki_der: Vec<u8>,
}

impl fmt::Debug for GeneratedCsr {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("GeneratedCsr")
            .field("key_pem", &"<redacted>")
            .field("key_pkcs8_der", &"<redacted>")
            .field("csr_pem_len", &self.csr_pem.len())
            .field("csr_der_len", &self.csr_der.len())
            .field("public_key_spki_der_len", &self.public_key_spki_der.len())
            .finish()
    }
}

pub(crate) struct GeneratedKey {
    pub(crate) key_pem: String,
    pub(crate) key_pkcs8_der: Zeroizing<Vec<u8>>,
    pub(crate) csr_pem: String,
    pub(crate) csr_der: Vec<u8>,
    pub(crate) public_key_spki_der: Vec<u8>,
}

impl Drop for GeneratedKey {
    fn drop(&mut self) {
        self.key_pem.zeroize();
    }
}

pub(crate) fn endpoint_addrs_from_local_endpoints(
    value: Option<&serde_json::Value>,
) -> Vec<EndpointAddr> {
    // Relay pair-response local_endpoints are {ip, port, scope}; scope is kept
    // server-side for now and intentionally not persisted by this crate.
    let Some(serde_json::Value::Array(entries)) = value else {
        return Vec::new();
    };

    entries
        .iter()
        .filter_map(|entry| {
            let object = entry.as_object()?;
            let host = object.get("ip")?.as_str()?;
            let port = object.get("port")?.as_u64()?;
            let port = u16::try_from(port).ok()?;
            if port == 0 {
                return None;
            }
            Some(EndpointAddr {
                host: host.to_string(),
                port,
            })
        })
        .collect()
}

/// Generate a fresh P-256 keypair and PKCS#10 CSR whose subject CN is a
/// UTF-8-safe prefix of `device_label`.
///
/// # Errors
///
/// Returns [`TransportError::Crypto`] when key generation or CSR serialization fails.
pub fn generate_p256_csr(device_label: &str) -> Result<GeneratedCsr, TransportError> {
    let generated = generate_csr(device_label)?;
    Ok(GeneratedCsr {
        key_pem: Zeroizing::new(generated.key_pem.clone()),
        key_pkcs8_der: generated.key_pkcs8_der.clone(),
        csr_pem: generated.csr_pem.clone(),
        csr_der: generated.csr_der.clone(),
        public_key_spki_der: generated.public_key_spki_der.clone(),
    })
}

/// Generate a device key and CSR whose subject CN is a UTF-8-safe prefix of
/// `device_label`; the full label remains separate pairing-request data.
pub(crate) fn generate_csr(device_label: &str) -> Result<GeneratedKey, TransportError> {
    let key_pair = ZeroizingKeyPair(
        KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)
            .map_err(|error| TransportError::Crypto(format!("keygen: {error}")))?,
    );
    let mut params = CertificateParams::new(Vec::<String>::new())
        .map_err(|error| TransportError::Crypto(format!("csr params: {error}")))?;
    params
        .distinguished_name
        .push(DnType::CommonName, truncate_cn_label(device_label));
    let csr = params
        .serialize_request(&key_pair.0)
        .map_err(|error| TransportError::Crypto(format!("csr serialize: {error}")))?;
    let csr_der = csr.der().to_vec();
    let csr_pem = csr
        .pem()
        .map_err(|error| TransportError::Crypto(format!("csr pem: {error}")))?;
    Ok(GeneratedKey {
        key_pem: key_pair.0.serialize_pem(),
        key_pkcs8_der: Zeroizing::new(key_pair.0.serialize_der()),
        csr_pem,
        csr_der,
        public_key_spki_der: key_pair.0.public_key_der(),
    })
}

/// RFC 5280 defines `ub-common-name` as 64 characters. For parity with the
/// consumer (`join_cli.py:417`), apply the stricter 64-byte limit.
fn truncate_cn_label(device_label: &str) -> &str {
    let mut end = device_label.len().min(64);
    while !device_label.is_char_boundary(end) {
        end -= 1;
    }
    &device_label[..end]
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{CertificateSigningRequestParams, DnValue};

    #[test]
    fn generated_csr_carries_matching_public_key_spki_der() {
        let g = generate_csr("solstone-windows-test").unwrap();
        assert!(g.csr_pem.contains("BEGIN CERTIFICATE REQUEST"));
        assert!(g.key_pem.contains("BEGIN PRIVATE KEY"));
        let key = KeyPair::from_pem(&g.key_pem).unwrap();
        assert_eq!(g.public_key_spki_der, key.public_key_der());
    }

    #[test]
    fn generated_p256_csr_exposes_matching_der_and_redacts_debug() {
        use rustls::pki_types::pem::PemObject;
        use rustls::pki_types::{CertificateSigningRequestDer, PrivatePkcs8KeyDer};
        let csr = generate_p256_csr("desktop-test").unwrap();
        let expected_csr_der =
            CertificateSigningRequestDer::from_pem_slice(csr.csr_pem.as_bytes()).unwrap();
        let expected_key_der = PrivatePkcs8KeyDer::from_pem_slice(csr.key_pem.as_bytes()).unwrap();
        assert_eq!(csr.csr_der, expected_csr_der.as_ref());
        assert_eq!(
            csr.key_pkcs8_der.as_slice(),
            expected_key_der.secret_pkcs8_der()
        );
        assert_eq!(
            spl_core::ca::csr_spki(&csr.csr_der).unwrap(),
            csr.public_key_spki_der.as_slice()
        );
        let rendered = format!("{csr:?}");
        assert!(rendered.contains("key_pem: \"<redacted>\""));
        assert!(rendered.contains("key_pkcs8_der: \"<redacted>\""));
        assert!(!rendered.contains(csr.key_pem.as_str()));
        assert!(!rendered.contains(&format!("{:?}", csr.key_pkcs8_der.as_slice())));
    }

    #[test]
    fn generated_csr_truncates_common_name_to_64_bytes_at_utf8_boundary() {
        for (label, expected) in [
            ("a".repeat(80), "a".repeat(64)),
            (format!("{}é-tail", "a".repeat(63)), "a".repeat(63)),
        ] {
            let generated = generate_csr(&label).unwrap();
            let parsed = CertificateSigningRequestParams::from_pem(&generated.csr_pem).unwrap();
            let Some(DnValue::Utf8String(common_name)) =
                parsed.params.distinguished_name.get(&DnType::CommonName)
            else {
                panic!("generated CSR common name is not a UTF-8 string");
            };
            assert_eq!(
                common_name, &expected,
                "CSR common name exceeds the 64-byte bound"
            );
        }
    }

    #[test]
    fn local_endpoints_helper_maps_valid_entries_and_skips_invalid() {
        let value = serde_json::json!([
            {"ip": "10.0.0.2", "port": 7657, "scope": "lan"},
            {"ip": "10.0.0.3", "port": 0, "scope": "lan"},
            {"ip": "10.0.0.4", "port": 70000, "scope": "lan"},
            {"ip": 42, "port": 7657},
            {"host": "10.0.0.5", "port": 7657},
            "bad"
        ]);
        assert_eq!(
            endpoint_addrs_from_local_endpoints(Some(&value)),
            vec![EndpointAddr {
                host: "10.0.0.2".into(),
                port: 7657
            }]
        );
        assert!(endpoint_addrs_from_local_endpoints(None).is_empty());
        assert!(
            endpoint_addrs_from_local_endpoints(Some(&serde_json::json!({"ip": "10.0.0.2"})))
                .is_empty()
        );
    }

    fn credential() -> Credential {
        Credential {
            client_key_pem: "KEY".into(),
            client_cert_pem: "CERT".into(),
            ca_chain_pem: vec!["CA".into()],
            ca_fp_prefix: vec![1, 2, 3, 4],
            instance_id: "instance".into(),
            home_label: "Home".into(),
            endpoints: vec![EndpointAddr {
                host: "127.0.0.1".into(),
                port: 7657,
            }],
            home_attestation: Some("home-attestation".into()),
            local_endpoints: Some(serde_json::json!([
                {"ip": "127.0.0.1", "port": 7657, "scope": "lan"}
            ])),
            relay_origin: Some("https://relay.example".into()),
            device_token: Some("device-token".into()),
            device_token_expires_at: Some(1_800_000_000),
        }
    }

    #[test]
    fn optional_fields_round_trip_directly_through_credential() {
        let encoded = serde_json::to_vec(&credential()).unwrap();
        let decoded: Credential = serde_json::from_slice(&encoded).unwrap();

        assert_eq!(
            decoded.relay_origin.as_deref(),
            Some("https://relay.example")
        );
        assert_eq!(decoded.device_token.as_deref(), Some("device-token"));
        assert_eq!(decoded.device_token_expires_at, Some(1_800_000_000));
        assert_eq!(
            decoded.home_attestation.as_deref(),
            Some("home-attestation")
        );
        assert_eq!(
            decoded.local_endpoints,
            Some(serde_json::json!([
                {"ip": "127.0.0.1", "port": 7657, "scope": "lan"}
            ]))
        );
    }

    #[test]
    fn legacy_credential_defaults_relay_fields_when_omitted() {
        let encoded = serde_json::json!({
            "client_key_pem": "KEY",
            "client_cert_pem": "CERT",
            "ca_chain_pem": ["CA"],
            "ca_fp_prefix": [1, 2, 3, 4],
            "instance_id": "instance",
            "home_label": "Home",
            "endpoints": [{"host": "127.0.0.1", "port": 7657}]
        });

        let decoded: Credential = serde_json::from_value(encoded).unwrap();

        assert_eq!(decoded.relay_origin, None);
        assert_eq!(decoded.device_token, None);
        assert_eq!(decoded.device_token_expires_at, None);
        assert_eq!(decoded.home_attestation, None);
        assert_eq!(decoded.local_endpoints, None);
    }
}
