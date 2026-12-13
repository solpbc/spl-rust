// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 sol pbc

//! Inner TLS selection before admission (proto/spl2.md, Transport).

use std::sync::Arc;

use crate::LegacyLeg;
use rcgen::{CertificateParams, DistinguishedName, DnType, KeyPair, PKCS_ECDSA_P384_SHA384};
use rustls::crypto::aws_lc_rs::{default_provider, kx_group};
use rustls::pki_types::PrivatePkcs8KeyDer;
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::server::{NoServerSessionStorage, WebPkiClientVerifier};
use rustls::sign::CertifiedKey;
use rustls::{NamedGroup, ServerConfig};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::time::Instant;
use tokio_rustls::LazyConfigAcceptor;

use crate::connection::close_after_refusal;
use crate::{HomeConfig, HomeError};

const ALPN: &[u8] = b"solstone-spl/2";

use crate::admission::{AuthLeg, PairLeg, checked, first_frame};

/// Completed inner handshake. Only legacy has a certificate-based verifier.
pub enum SelectedTls<S> {
    /// The original verifier and certificate policy applied.
    Legacy(LegacyLeg<S>),
    /// Bound to the original handshake. Requires proof and authorization.
    Auth(AuthLeg<S>),
    /// Pairing requires a separate window proof.
    Pair(PairLeg<S>),
}

/// Transport configuration shared for one boot. Legacy state is per connection.
#[derive(Clone)]
pub struct InnerTls {
    hybrid: Arc<ServerConfig>,
    classical: Arc<ServerConfig>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Protocol {
    Legacy,
    Hybrid,
    Classical,
}

impl Protocol {
    fn offered(hello: &ClientHello<'_>) -> Option<Self> {
        let Some(mut protocols) = hello.alpn() else {
            return Some(Self::Legacy);
        };
        if !protocols.any(|name| name == ALPN) {
            return None;
        }
        let groups = hello.named_groups()?;
        if groups.contains(&NamedGroup::X25519MLKEM768) {
            Some(Self::Hybrid)
        } else if groups.contains(&NamedGroup::secp384r1) {
            Some(Self::Classical)
        } else {
            None
        }
    }

    fn guard(self, mut config: ServerConfig) -> Arc<ServerConfig> {
        config.cert_resolver = Arc::new(SelectedCertificate(self, config.cert_resolver));
        Arc::new(config)
    }
}

// A retry presents a second ClientHello after the initial config selection.
// Enforce the same policy again before releasing either certificate.
#[derive(Debug)]
struct SelectedCertificate(Protocol, Arc<dyn ResolvesServerCert>);

impl ResolvesServerCert for SelectedCertificate {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        if Protocol::offered(&hello) != Some(self.0) {
            return None;
        }
        self.1.resolve(hello)
    }
}

impl InnerTls {
    /// Create an ephemeral transport identity, independent of the journal CA.
    ///
    /// # Errors
    /// Returns a configuration error if key generation or TLS setup fails.
    pub fn new() -> Result<Self, HomeError> {
        let key =
            KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).map_err(|_| HomeError::TlsConfig)?;
        let mut params = CertificateParams::default();
        params.distinguished_name = DistinguishedName::new();
        params.distinguished_name.push(DnType::CommonName, "SPL");
        let leaf = params.self_signed(&key).map_err(|_| HomeError::TlsConfig)?;
        // Select by supported groups, even if the first key share is P-384.
        // Older providers otherwise follow the order chosen by the client.
        let build = |group| {
            let mut provider = default_provider();
            provider.kx_groups = vec![group];
            let mut config = ServerConfig::builder_with_provider(Arc::new(provider))
                .with_protocol_versions(&[&rustls::version::TLS13])
                .map_err(|_| HomeError::TlsConfig)?
                .with_client_cert_verifier(WebPkiClientVerifier::no_client_auth())
                .with_single_cert(
                    vec![leaf.der().clone()],
                    PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
                )
                .map_err(|_| HomeError::TlsConfig)?;
            config.alpn_protocols = vec![ALPN.to_vec()];
            config.session_storage = Arc::new(NoServerSessionStorage {});
            config.send_tls13_tickets = 0;
            config.max_early_data_size = 0;
            Ok::<_, HomeError>(config)
        };
        Ok(Self {
            hybrid: Protocol::Hybrid.guard(build(kx_group::X25519MLKEM768)?),
            classical: Protocol::Classical.guard(build(kx_group::SECP384R1)?),
        })
    }

    /// Select inner TLS on a direct or forwarded byte stream without starting a driver.
    /// The caller holds the admission budget and supplies the original deadline.
    /// Check legacy eligibility at selection and cancel outstanding accepts on disable.
    ///
    /// # Errors
    /// Refuses invalid offers, failed handshakes, missing binding, malformed first
    /// frames and expiration of the common handshake and first-frame deadline.
    pub async fn select<S>(
        &self,
        io: S,
        legacy: impl FnOnce() -> Option<HomeConfig>,
        deadline: Instant,
    ) -> Result<SelectedTls<S>, HomeError>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        self.select_until(io, || async move { legacy() }, deadline, deadline)
            .await
    }

    /// Select with absolute deadlines established at socket acceptance.
    /// Only an absent ALPN invokes the legacy configuration provider.
    ///
    /// # Errors
    /// Refuses future accept instants, invalid offers, missing configuration,
    /// TLS or first-frame failures, and exhaustion of the selected budget.
    pub async fn select_at<S, F>(
        &self,
        io: S,
        legacy: impl FnOnce() -> F,
        accepted: Instant,
        host_limit: std::time::Duration,
    ) -> Result<SelectedTls<S>, HomeError>
    where
        S: AsyncRead + AsyncWrite + Unpin,
        F: Future<Output = Option<HomeConfig>>,
    {
        if accepted > Instant::now() {
            return Err(HomeError::Tls);
        }
        let deadline = |seconds| {
            accepted
                .checked_add(host_limit.min(std::time::Duration::from_secs(seconds)))
                .ok_or(HomeError::Tls)
        };
        self.select_until(io, legacy, deadline(10)?, deadline(5)?)
            .await
    }

    async fn select_until<S, F>(
        &self,
        io: S,
        legacy: impl FnOnce() -> F,
        legacy_end: Instant,
        spl_end: Instant,
    ) -> Result<SelectedTls<S>, HomeError>
    where
        S: AsyncRead + AsyncWrite + Unpin,
        F: Future<Output = Option<HomeConfig>>,
    {
        // Until the offer is known, legacy remains possible. A late
        // SPL/2 offer never receives the extra time or a server flight.
        let hello = checked(None, legacy_end, async {
            LazyConfigAcceptor::new(rustls::server::Acceptor::default(), io)
                .await
                .map_err(|_| HomeError::Tls)
        })
        .await
        .map_err(|_| HomeError::Tls)?;
        let protocol = Protocol::offered(&hello.client_hello()).ok_or(HomeError::Tls)?;
        let deadline = if protocol == Protocol::Legacy {
            legacy_end
        } else {
            spl_end
        };
        Box::pin(checked(None, deadline, async {
            let mut limits = None;
            let config = match protocol {
                Protocol::Legacy => {
                    let config = legacy().await.ok_or(HomeError::Tls)?;
                    limits = Some(config.mux_limits);
                    protocol.guard(config.server_config()?)
                }
                Protocol::Hybrid => self.hybrid.clone(),
                Protocol::Classical => self.classical.clone(),
            };
            if Instant::now() >= deadline {
                return Err(HomeError::Tls);
            }
            let tls = match hello.into_stream(config).into_fallible().await {
                Ok(tls) => tls,
                Err((_, io)) => {
                    close_after_refusal(io).await;
                    return Err(HomeError::Tls);
                }
            };
            if let Some(limits) = limits {
                return Ok(SelectedTls::Legacy(LegacyLeg::new(tls, limits)));
            }
            let session = tls.get_ref().1;
            if session.alpn_protocol() != Some(ALPN) || session.peer_certificates().is_some() {
                return Err(HomeError::Tls);
            }
            let binding = session
                .export_keying_material([0; 32], b"EXPORTER-Channel-Binding", Some(&[]))
                .map_err(|_| HomeError::Tls)?;
            first_frame(tls, binding).await.map_err(|_| HomeError::Tls)
        }))
        .await
        .map_err(|error| match error {
            HomeError::Closed => HomeError::Tls,
            other => other,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::{ClientConfig, ClientConnection, RootCertStore};

    // Feed independently parsed offers to the same resolver rustls reuses
    // after HelloRetryRequest. No certificate is needed on refusal.
    #[test]
    fn certificate_resolution_rechecks_the_selected_protocol()
    -> Result<(), Box<dyn std::error::Error>> {
        let boot = InnerTls::new()?;
        let key = KeyPair::generate()?;
        let cert = CertificateParams::default().self_signed(&key)?;
        let legacy = Protocol::Legacy.guard(crate::config::build_server_config(
            vec![cert.der().clone()],
            PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
            WebPkiClientVerifier::no_client_auth(),
        )?);
        for (offer, expected) in [
            (vec![], Some(Protocol::Legacy)),
            (vec![ALPN.to_vec()], Some(Protocol::Hybrid)),
            (vec![b"h2".to_vec()], None),
        ] {
            let mut cfg = ClientConfig::builder_with_provider(Arc::new(default_provider()))
                .with_protocol_versions(&[&rustls::version::TLS13])?
                .with_root_certificates(RootCertStore::empty())
                .with_no_client_auth();
            cfg.alpn_protocols = offer;
            let mut peer = ClientConnection::new(Arc::new(cfg), "spl.local".try_into()?)?;
            let mut wire = Vec::new();
            peer.write_tls(&mut wire)?;
            let mut acceptor = rustls::server::Acceptor::default();
            acceptor.read_tls(&mut wire.as_slice())?;
            let accepted = acceptor
                .accept()
                .map_err(|(error, _)| error)?
                .ok_or(HomeError::Tls)?;
            assert_eq!(Protocol::offered(&accepted.client_hello()), expected);
            for (config, protocol) in [
                (&legacy, Protocol::Legacy),
                (&boot.hybrid, Protocol::Hybrid),
                (&boot.classical, Protocol::Classical),
            ] {
                assert_eq!(
                    config
                        .cert_resolver
                        .resolve(accepted.client_hello())
                        .is_some(),
                    expected == Some(protocol)
                );
            }
        }
        Ok(())
    }
}
