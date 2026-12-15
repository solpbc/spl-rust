// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 sol pbc

//! rustls client configs for SPL's framed-mTLS transport.
//!
//! Trust is CA-fingerprint pinning, not a system trust store. The peer leaf
//! must be signed by the pinned home CA, and TLS separately verifies possession
//! of the leaf private key. Hostname validation is intentionally replaced by
//! this private trust anchor because connections dial the home's raw addresses.

use std::sync::Arc;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, Error as RustlsError, SignatureScheme,
};

use crate::TransportError;

/// The fixed TLS server name. Hostname is not validated (CA-fp pin is the trust
/// anchor); this is a stable placeholder so SNI/name handling is deterministic.
pub(crate) const PINNED_SERVER_NAME: &str = "spl.local";

/// A rustls verifier that pins the journal CA fingerprint prefix and still
/// verifies the handshake signature against the presented leaf.
#[derive(Debug)]
pub(crate) struct CaFpPinVerifier {
    pub(crate) prefix: Vec<u8>,
    pub(crate) provider: Arc<CryptoProvider>,
}

/// A rustls verifier for relay pairing's inner TLS leg. It pins the home CA by
/// the SPKI-hash prefix the relay pair link carries, and requires the presented
/// leaf to be a valid server certificate that CA signed, all inside the
/// handshake. The request that carries the pairing secret is written only after
/// the handshake completes, so a peer that is not the home never receives it.
#[derive(Debug)]
pub(crate) struct CaSpkiPinVerifier {
    pub(crate) prefix: Vec<u8>,
    pub(crate) provider: Arc<CryptoProvider>,
}

/// Why relay pairing's inner handshake refused the peer, carried out of the
/// rustls verifier so the ceremony reports it as a pairing failure.
#[derive(Debug)]
pub(crate) struct RelayPairingPinRejected(pub(crate) &'static str);

impl std::fmt::Display for RelayPairingPinRejected {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.0)
    }
}

impl std::error::Error for RelayPairingPinRejected {}

fn relay_pin_rejected(reason: &'static str) -> RustlsError {
    RustlsError::InvalidCertificate(CertificateError::Other(rustls::OtherError(Arc::new(
        RelayPairingPinRejected(reason),
    ))))
}

#[cfg(test)]
#[derive(Debug)]
struct TrustAllPairingVerifier {
    provider: Arc<CryptoProvider>,
}

/// A peer that is not the paired journal, carried out of the rustls verifier.
#[derive(Debug)]
pub(crate) struct JournalIdentityMismatch {
    /// The journal ID of the self-signed P-256 certificate the peer presented,
    /// as a journal's CA is. `None` when it presented none, or presented the
    /// paired journal's CA without a certificate that CA signed.
    pub(crate) jid: Option<String>,
}

impl std::fmt::Display for JournalIdentityMismatch {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("peer is not the paired journal")
    }
}

impl std::error::Error for JournalIdentityMismatch {}

/// The paired journal's own certificate, rejected for its dates or usage.
#[derive(Debug)]
struct PairedJournalCertificateRejected;

impl std::fmt::Display for PairedJournalCertificateRejected {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .write_str("the paired journal's certificate is not valid at this time or for this use")
    }
}

impl std::error::Error for PairedJournalCertificateRejected {}

fn identity_mismatch(jid: Option<String>) -> RustlsError {
    RustlsError::InvalidCertificate(CertificateError::Other(rustls::OtherError(Arc::new(
        JournalIdentityMismatch { jid },
    ))))
}

/// The journal ID of the self-signed CA a peer presented, preferring the
/// chain's root.
fn responding_jid(
    end_entity: &CertificateDer<'_>,
    intermediates: &[CertificateDer<'_>],
) -> Option<String> {
    std::iter::once(end_entity)
        .chain(intermediates.iter())
        .rev()
        .find(|cert| crate::spki_pin::verify_ca_self_signed(cert).is_ok())
        .and_then(|ca| spl_core::ca::extract_spki_der(ca.as_ref()).ok())
        .and_then(|spki| spl_core::relay_window::jid_from_spki(&spki).ok())
}

impl ServerCertVerifier for CaFpPinVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        let pinned_ca = std::iter::once(end_entity)
            .chain(intermediates.iter())
            .find(|cert| spl_core::ca::cert_matches_prefix(cert.as_ref(), &self.prefix))
            .ok_or_else(|| identity_mismatch(responding_jid(end_entity, intermediates)))?;
        if crate::spki_pin::verify_ca_self_signed(pinned_ca).is_err()
            || !crate::spki_pin::signed_by(end_entity, pinned_ca)
        {
            // The paired journal's CA, presented without a certificate it signed.
            return Err(identity_mismatch(None));
        }
        // The paired journal's own certificate. Any remaining defect, such as its dates
        // against a skewed clock, is a failure to connect, not a different journal.
        crate::spki_pin::verify_live_peer_binding(end_entity, pinned_ca).map_err(|_| {
            RustlsError::InvalidCertificate(CertificateError::Other(rustls::OtherError(Arc::new(
                PairedJournalCertificateRejected,
            ))))
        })?;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

impl ServerCertVerifier for CaSpkiPinVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        let pinned_ca = std::iter::once(end_entity)
            .chain(intermediates.iter())
            .find(|cert| spl_core::ca::spki_matches_prefix(cert.as_ref(), &self.prefix))
            .ok_or_else(|| relay_pin_rejected("relay pinned ca not found"))?;
        crate::spki_pin::verify_ca_self_signed(pinned_ca)
            .map_err(|_| relay_pin_rejected("relay ca not self signed"))?;
        crate::spki_pin::verify_live_peer_binding(end_entity, pinned_ca)
            .map_err(|_| relay_pin_rejected("relay peer leaf not signed by pinned ca"))?;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[cfg(test)]
impl ServerCertVerifier for TrustAllPairingVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

/// Client config for the **certless pairing** handshake: pins the CA-fp prefix,
/// presents no client certificate.
///
/// # Errors
///
/// Returns a TLS configuration error when rustls rejects the provider setup.
pub fn pairing_config(ca_fp_prefix: &[u8]) -> Result<ClientConfig, TransportError> {
    let provider = provider();
    let verifier = Arc::new(CaFpPinVerifier {
        prefix: ca_fp_prefix.to_vec(),
        provider: provider.clone(),
    });
    let config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| TransportError::Tls(e.to_string()))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    Ok(config)
}

/// The shortest SPKI-hash prefix relay pairing accepts as a pin.
const RELAY_PIN_MIN_BYTES: usize = 16;

/// Client config for relay pairing's inner TLS leg: pins the home CA by the
/// pair link's SPKI-hash prefix inside the handshake and presents no client
/// certificate. The relay carries these bytes, so the pin must hold before the
/// pairing secret is written, not after the home answers.
///
/// # Errors
///
/// Returns a TLS configuration error when rustls rejects the provider setup.
pub(crate) fn relay_pairing_config(ca_fp_spki: &[u8]) -> Result<ClientConfig, TransportError> {
    // A parsed relay link always carries 16 bytes. A shorter pin, built by hand,
    // is one a peer could grind a key to match.
    if ca_fp_spki.len() < RELAY_PIN_MIN_BYTES {
        return Err(TransportError::PairLink("relay pin too short".into()));
    }
    let provider = provider();
    let verifier = Arc::new(CaSpkiPinVerifier {
        prefix: ca_fp_spki.to_vec(),
        provider: provider.clone(),
    });
    let config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| TransportError::Tls(e.to_string()))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    Ok(config)
}

/// Client config that accepts any certificate chain while still verifying the
/// handshake signature. Test-only: a dial that sends anything the peer must
/// not read pins the peer in the handshake.
#[cfg(test)]
pub(crate) fn trust_all_pairing_config() -> Result<ClientConfig, TransportError> {
    let provider = provider();
    let verifier = Arc::new(TrustAllPairingVerifier {
        provider: provider.clone(),
    });
    let config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| TransportError::Tls(e.to_string()))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    Ok(config)
}

/// Client config for the **established mTLS** session: pins the same CA-fp
/// prefix and presents the client cert + key minted during pairing.
///
/// # Errors
///
/// Returns a TLS configuration error when the provider, certificate chain, or
/// private key is invalid.
pub fn mtls_config(
    ca_fp_prefix: &[u8],
    client_cert_chain: Vec<CertificateDer<'static>>,
    client_key: PrivateKeyDer<'static>,
) -> Result<ClientConfig, TransportError> {
    let provider = provider();
    let verifier = Arc::new(CaFpPinVerifier {
        prefix: ca_fp_prefix.to_vec(),
        provider: provider.clone(),
    });
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| TransportError::Tls(e.to_string()))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_client_auth_cert(client_cert_chain, client_key)
        .map_err(|e| TransportError::Tls(e.to_string()))?;
    // A resumed session skips the journal's check of this device's certificate,
    // so a journal could neither refuse an unpaired device nor say why. Every
    // session is a full handshake.
    config.resumption = rustls::client::Resumption::disabled();
    Ok(config)
}

/// The journal ID of the CA a stored pairing pins on every later dial, worked out
/// from the stored chain and pin alone. `None` unless the chain's head is the
/// certificate the pin names and carries its own signature: the pin holds a hash,
/// so a certificate anywhere else in the chain, or one that merely copies a public
/// key, says nothing about what a dial accepts.
#[must_use]
pub fn pinned_ca_jid(ca_chain_pem: &[String], ca_fp_prefix: &[u8]) -> Option<String> {
    let head = parse_certs(ca_chain_pem.first()?)
        .ok()?
        .into_iter()
        .next()?;
    if !spl_core::ca::cert_matches_prefix(head.as_ref(), ca_fp_prefix) {
        return None;
    }
    crate::spki_pin::verify_ca_self_signed(&head).ok()?;
    let spki = spl_core::ca::extract_spki_der(head.as_ref()).ok()?;
    spl_core::relay_window::jid_from_spki(&spki).ok()
}

/// Parse PEM certificate text into rustls DER certs. Uses the PEM parser in
/// `rustls-pki-types` directly (the maintained replacement for `rustls-pemfile`).
///
/// # Errors
///
/// Returns a TLS error when any certificate PEM block is invalid.
pub fn parse_certs(pem: &str) -> Result<Vec<CertificateDer<'static>>, TransportError> {
    CertificateDer::pem_slice_iter(pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| TransportError::Tls(format!("bad certificate PEM: {e}")))
}

/// Extract the canonical journal ID from a self-signed P-256 CA certificate PEM.
///
/// # Errors
///
/// Returns a TLS or crypto error when `ca_pem` does not contain a valid
/// self-signed EC P-256 CA certificate.
pub fn extract_ca_jid(ca_pem: &str) -> Result<String, TransportError> {
    let cert = parse_certs(ca_pem)?
        .into_iter()
        .next()
        .ok_or_else(|| TransportError::Tls("CA PEM contains no certificate".into()))?;
    crate::spki_pin::verify_ca_self_signed(&cert)?;
    let spki = spl_core::ca::extract_spki_der(cert.as_ref())
        .map_err(|_| TransportError::Crypto("CA certificate SPKI is malformed".into()))?;
    spl_core::relay_window::jid_from_spki(&spki).map_err(|error| {
        let message = match error {
            spl_core::relay_window::JidError::NotP256 => "CA certificate SPKI is not P-256",
            spl_core::relay_window::JidError::InvalidPoint => {
                "CA certificate SPKI contains an invalid P-256 public point"
            }
            spl_core::relay_window::JidError::MalformedSpki => "CA certificate SPKI is malformed",
        };
        TransportError::Crypto(message.into())
    })
}

/// Compute `sha256:<hex>` fingerprints for every certificate in `pem_chain`.
///
/// # Errors
///
/// Returns a TLS error when `pem_chain` is empty or any PEM block is invalid.
pub fn cert_chain_fingerprints(pem_chain: &[String]) -> Result<Vec<String>, TransportError> {
    let mut fingerprints = Vec::new();
    for pem in pem_chain {
        let certs = parse_certs(pem)?;
        if certs.is_empty() {
            return Err(TransportError::Tls(
                "certificate chain entry contains no certificate".into(),
            ));
        }
        for cert in certs {
            fingerprints.push(format!(
                "sha256:{}",
                spl_core::ca::sha256_hex(cert.as_ref())
            ));
        }
    }
    if fingerprints.is_empty() {
        return Err(TransportError::Tls("certificate chain is empty".into()));
    }
    Ok(fingerprints)
}

/// Verify whether the public key inside `cert_pem` matches the private key in
/// `key_pem`.
///
/// # Errors
///
/// Returns a TLS or crypto error when either PEM input is malformed.
pub fn verify_cert_key_binding(cert_pem: &str, key_pem: &str) -> Result<bool, TransportError> {
    let cert = parse_certs(cert_pem)?
        .into_iter()
        .next()
        .ok_or_else(|| TransportError::Tls("certificate PEM contains no certificate".into()))?;
    let cert_spki = spl_core::ca::extract_spki_der(cert.as_ref())
        .map_err(|_| TransportError::Crypto("certificate SPKI is malformed".into()))?;
    let key_pair = crate::credential::ZeroizingKeyPair(
        rcgen::KeyPair::from_pem(key_pem)
            .map_err(|e| TransportError::Tls(format!("bad private key PEM: {e}")))?,
    );
    Ok(cert_spki == key_pair.0.public_key_der())
}

/// Parse a PKCS#8 (or other) private key PEM into a rustls key.
///
/// # Errors
///
/// Returns a TLS error when the private-key PEM is invalid.
pub(crate) fn parse_private_key(pem: &str) -> Result<PrivateKeyDer<'static>, TransportError> {
    PrivateKeyDer::from_pem_slice(pem.as_bytes())
        .map_err(|e| TransportError::Tls(format!("bad private key PEM: {e}")))
}

/// The pinned [`ServerName`] used for every dial.
///
/// # Panics
///
/// Panics only if the compile-time pinned DNS name becomes invalid.
#[expect(
    clippy::expect_used,
    reason = "the compile-time spl.local constant is a valid DNS name by construction"
)]
pub(crate) fn pinned_server_name() -> ServerName<'static> {
    ServerName::try_from(PINNED_SERVER_NAME).expect("spl.local is a valid DNS name")
}
