// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 sol pbc

//! proto/spl2.md — Transport, Device and home proof, Pairing transcript.

use super::*;
use rustls::client::danger::{ServerCertVerified, ServerCertVerifier};
use rustls::crypto::aws_lc_rs::{default_provider, kx_group};
use rustls::crypto::verify_tls13_signature;
use rustls::{ClientConfig, HandshakeKind, NamedGroup};
use spl_home::{HomeError, InnerTls, ProofKind, SelectedTls};
use tokio::io::duplex;
use tokio::time::Instant as Clock;
use x509_parser::prelude::*;

fn deadline() -> Clock {
    Clock::now() + Duration::from_secs(5)
}

#[tokio::test]
async fn disabled_or_unsupported_never_sends_a_certificate() {
    let boot = InnerTls::new().unwrap();
    let f = fixture();
    for (offer, enabled) in [(vec![], false), (vec![b"solstone-spl/20".to_vec()], true)] {
        let (client, server) = duplex(65536);
        let mut cfg = client_config(&f);
        cfg.alpn_protocols = offer;
        let connector = TlsConnector::from(Arc::new(cfg));
        let written = Arc::new(AtomicUsize::new(0));
        let server = CountingIo::new(server, written.clone());
        let (result, peer) = tokio::join!(
            boot.select(
                server,
                || enabled.then(|| config(&f, verifier(f.ca.clone()))),
                deadline()
            ),
            connector.connect("spl.local".try_into().unwrap(), client)
        );
        assert!(matches!(result, Err(HomeError::Tls)));
        assert!(peer.is_err());
        assert_eq!(written.load(Ordering::SeqCst), 0);
    }
}

#[tokio::test]
async fn legacy_rechecks_the_client_and_preserves_upload_and_refusal_alerts() {
    let boot = InnerTls::new().unwrap();
    let f = fixture();
    let checks = Arc::new(AtomicUsize::new(0));
    let accepted = Arc::new(CountingVerifier(verifier(f.ca.clone()), checks.clone()));
    let mut cfg = client_config(&f);
    cfg.resumption = rustls::client::Resumption::default();
    let connector = TlsConnector::from(Arc::new(cfg));
    for round in 1..=4 {
        let (client, server) = duplex(65536);
        let policy: Arc<dyn ClientCertVerifier> = match round {
            3 => Arc::new(RejectVerifier),
            4 => Arc::new(Unavailable),
            _ => accepted.clone(),
        };
        let legacy = config(&f, policy);
        let listener = boot.clone();
        let task =
            tokio::spawn(async move { listener.select(server, || Some(legacy), deadline()).await });
        let mut peer = connector
            .connect("spl.local".try_into().unwrap(), client)
            .await
            .unwrap();
        assert_eq!(
            peer.get_ref().1.peer_certificates().unwrap(),
            f.server_chain
        );
        assert_eq!(peer.get_ref().1.alpn_protocol(), None);
        assert_eq!(peer.get_ref().1.handshake_kind(), Some(HandshakeKind::Full));
        peer.write_all(&wire(Frame::new(
            1,
            FLAG_OPEN | FLAG_DATA,
            b"upload".to_vec(),
        )))
        .await
        .unwrap();
        peer.flush().await.unwrap();
        if round <= 2 {
            let SelectedTls::Legacy(leg) = task.await.unwrap().unwrap() else {
                unreachable!()
            };
            let mut accepted = leg.admit(None).unwrap();
            assert!(accepted.migration.is_none());
            let driver = tokio::spawn(accepted.driver);
            let mut tls = accepted.connection.accept_stream().await.unwrap();
            let mut bytes = [0; 6];
            tls.read_exact(&mut bytes).await.unwrap();
            assert_eq!(&bytes, b"upload");
            assert_eq!(checks.load(Ordering::SeqCst), round);
            tls.write_all(b"!").await.unwrap();
            tls.flush().await.unwrap();
            let response = read_frames(&mut peer, &mut FrameDecoder::new()).await;
            assert!(
                response
                    .iter()
                    .eq(&[Frame::new(1, FLAG_DATA, b"!".to_vec())])
            );
            drop(accepted.stop);
            driver.await.unwrap();
            assert!(peer.get_ref().1.tls13_tickets_received() > 0);
        } else {
            let error = peer.read_u8().await.unwrap_err();
            let alert = if round == 3 {
                AlertDescription::AccessDenied
            } else {
                AlertDescription::CertificateUnknown
            };
            assert_eq!(
                error.get_ref().and_then(|e| e.downcast_ref::<Error>()),
                Some(&Error::AlertReceived(alert))
            );
            drop(peer);
            assert!(matches!(task.await.unwrap(), Err(HomeError::Tls)));
        }
    }
}

#[derive(Debug)]
struct Unavailable;

impl ClientCertVerifier for Unavailable {
    fn root_hint_subjects(&self) -> &[rustls::DistinguishedName] {
        &[]
    }
    fn verify_client_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: UnixTime,
    ) -> Result<ClientCertVerified, Error> {
        Err(Error::InvalidCertificate(CertificateError::Other(
            rustls::OtherError(Arc::new(io::Error::other("unavailable"))),
        )))
    }
    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        unreachable!()
    }
    fn verify_tls13_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        unreachable!()
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ECDSA_NISTP256_SHA256]
    }
}

#[derive(Debug)]
struct TransportLeaf;

impl ServerCertVerifier for TransportLeaf {
    fn verify_server_cert(
        &self,
        cert: &CertificateDer<'_>,
        chain: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        assert!(chain.is_empty());
        let (rest, leaf) = X509Certificate::from_der(cert.as_ref()).unwrap();
        assert!(rest.is_empty());
        assert_eq!(leaf.subject(), leaf.issuer());
        assert_eq!(leaf.subject().to_string(), "CN=SPL");
        assert!(leaf.extensions().is_empty());
        leaf.verify_signature(None).unwrap();
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        unreachable!()
    }
    fn verify_tls13_signature(
        &self,
        msg: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls13_signature(
            msg,
            cert,
            dss,
            &default_provider().signature_verification_algorithms,
        )
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ECDSA_NISTP384_SHA384]
    }
}

fn device(groups: Vec<&'static dyn rustls::crypto::SupportedKxGroup>, mixed: bool) -> TlsConnector {
    TlsConnector::from(Arc::new(device_config(groups, mixed)))
}

fn device_config(
    groups: Vec<&'static dyn rustls::crypto::SupportedKxGroup>,
    mixed: bool,
) -> ClientConfig {
    let mut provider = default_provider();
    provider.kx_groups = groups;
    let f = fixture();
    // An available credential makes an accidental certificate request observable.
    let mut cfg = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(TransportLeaf))
        .with_client_auth_cert(f.client_chain, f.client_key)
        .unwrap();
    if mixed {
        cfg.alpn_protocols.push(b"h2".to_vec());
    }
    cfg.alpn_protocols.push(b"solstone-spl/2".to_vec());
    cfg
}

// A new client may send both shares. Model a prior P-384 negotiation so
// the first flight carries only that share while still offering hybrid.
fn retry_device() -> TlsConnector {
    use rustls::client::{ClientSessionMemoryCache, ClientSessionStore, Resumption};
    let mut cfg = device_config(vec![kx_group::SECP384R1, kx_group::X25519MLKEM768], false);
    let cache = Arc::new(ClientSessionMemoryCache::new(1));
    cache.set_kx_hint("spl.local".try_into().unwrap(), NamedGroup::secp384r1);
    cfg.resumption = Resumption::store(cache);
    TlsConnector::from(Arc::new(cfg))
}

fn assert_hybrid(peer: &rustls::ClientConnection) {
    assert_eq!(
        peer.negotiated_key_exchange_group().unwrap().name(),
        NamedGroup::X25519MLKEM768
    );
}

#[tokio::test]
async fn split_selects_anonymous_tls_and_consumes_only_the_unverified_first_frame() {
    use kx_group::{SECP384R1, X25519MLKEM768};
    let mut boot = InnerTls::new().unwrap();
    let client = device(vec![X25519MLKEM768, SECP384R1], true);
    let floor = device(vec![SECP384R1], false);
    let mut keys = Vec::new();
    let mut bindings = Vec::new();
    for (round, dial) in [&client, &client, &floor, &client].into_iter().enumerate() {
        if round == 3 {
            boot = InnerTls::new().unwrap();
        }
        let (c, s) = duplex(65536);
        let (result, peer) = tokio::join!(boot.select(s, || unreachable!(), deadline()), async {
            let mut peer = dial
                .connect("spl.local".try_into().unwrap(), c)
                .await
                .unwrap();
            let prefix: &[u8] = match round {
                0 => &[1, 2, 0],
                1 => &[1, 2, 1],
                _ => &[0x11],
            };
            peer.write_all(prefix).await.unwrap();
            peer.flush().await.unwrap();
            peer.write_all(&[&[17; 16][..], &[42; 32], b"next"].concat())
                .await
                .unwrap();
            peer.flush().await.unwrap();
            peer
        });
        match result.unwrap() {
            SelectedTls::Auth(leg) => {
                let (id, kind) = leg.lookup();
                assert_eq!(id, [17; 16]);
                assert!(matches!(
                    (round, kind),
                    (0, ProofKind::Traffic) | (1, ProofKind::Move)
                ));
            }
            SelectedTls::Pair(leg) => {
                assert!(round >= 2);
                assert_eq!(leg.window(), [17; 16]);
            }
            SelectedTls::Legacy(_) => unreachable!(),
        }
        // Process post-handshake TLS records queued before the leg dropped.
        let mut peer = peer;
        let mut application = Vec::new();
        if let Err(error) = tokio::time::timeout_at(deadline(), peer.read_to_end(&mut application))
            .await
            .unwrap()
        {
            assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
        }
        assert!(application.is_empty());
        let conn = peer.get_ref().1;
        assert_eq!(conn.alpn_protocol(), Some(&b"solstone-spl/2"[..]));
        assert_eq!(
            conn.protocol_version(),
            Some(rustls::ProtocolVersion::TLSv1_3)
        );
        assert_eq!(conn.handshake_kind(), Some(HandshakeKind::Full));
        assert_eq!(conn.tls13_tickets_received(), 0);
        assert_eq!(
            conn.negotiated_key_exchange_group().unwrap().name(),
            if round == 2 {
                NamedGroup::secp384r1
            } else {
                NamedGroup::X25519MLKEM768
            }
        );
        let leaf = &conn.peer_certificates().unwrap()[0];
        let (_, cert) = X509Certificate::from_der(leaf.as_ref()).unwrap();
        keys.push(cert.public_key().raw.to_vec());
        let binding = conn
            .export_keying_material([0; 32], b"EXPORTER-Channel-Binding", Some(&[]))
            .unwrap();
        assert!(!bindings.contains(&binding));
        bindings.push(binding);
    }
    assert_eq!(keys[0], keys[1]);
    assert_eq!(keys[1], keys[2]);
    assert_ne!(keys[2], keys[3]);
}

#[tokio::test]
async fn no_group_fallback_or_frame_resynchronization() {
    let boot = InnerTls::new().unwrap();
    let dial = device(vec![kx_group::X25519, kx_group::SECP256R1], false);
    let (c, s) = duplex(65536);
    let (result, peer) = tokio::join!(
        boot.select(s, || unreachable!(), deadline()),
        dial.connect("spl.local".try_into().unwrap(), c)
    );
    assert!(result.is_err() && peer.is_err());
    let dial = device(vec![kx_group::SECP384R1], false);
    for prefix in [vec![0x12], vec![1, 3, 0], vec![1, 2, 2], vec![]] {
        let (c, s) = duplex(65536);
        let (result, ()) = tokio::join!(boot.select(s, || unreachable!(), deadline()), async {
            let mut peer = dial
                .connect("spl.local".try_into().unwrap(), c)
                .await
                .unwrap();
            let body = if prefix.is_empty() {
                vec![1, 2, 0, 42]
            } else {
                [prefix, vec![0x11], vec![0; 48]].concat()
            };
            peer.write_all(&body).await.unwrap();
            peer.flush().await.unwrap();
        });
        assert!(matches!(result, Err(HomeError::Tls)));
    }
}

#[tokio::test(start_paused = true)]
async fn stalled_frame_uses_remaining_handshake_budget() {
    let boot = InnerTls::new().unwrap();
    let dial = device(vec![kx_group::SECP384R1], false);
    let (c, s) = duplex(65536);
    let end = deadline();
    let task = tokio::spawn(async move { boot.select(s, || None, end).await });
    tokio::time::sleep(Duration::from_secs(4)).await;
    let mut peer = dial
        .connect("spl.local".try_into().unwrap(), c)
        .await
        .unwrap();
    peer.write_all(&[1, 2, 0]).await.unwrap();
    peer.flush().await.unwrap();
    assert!(matches!(task.await.unwrap(), Err(HomeError::Tls)));
    assert!(Clock::now() >= end);
    assert!(Clock::now() <= end + Duration::from_millis(2));
}

#[tokio::test]
async fn hybrid_wins_over_first_classical_share_after_retry() {
    let boot = InnerTls::new().unwrap();
    let ordinary = device(vec![kx_group::SECP384R1, kx_group::X25519MLKEM768], false);
    for (dial, require_retry) in [(ordinary, false), (retry_device(), true)] {
        let (c, s) = duplex(65536);
        let (selected, ()) = tokio::join!(boot.select(s, || None, deadline()), async {
            let mut peer = dial
                .connect("spl.local".try_into().unwrap(), c)
                .await
                .unwrap();
            if require_retry {
                assert_eq!(
                    peer.get_ref().1.handshake_kind(),
                    Some(HandshakeKind::FullWithHelloRetryRequest)
                );
            }
            assert_hybrid(peer.get_ref().1);
            peer.write_all(&[0x11; 49]).await.unwrap();
            peer.flush().await.unwrap();
        });
        assert!(matches!(selected, Ok(SelectedTls::Pair(_))));
    }
}

#[tokio::test(start_paused = true)]
async fn a_late_ready_frame_cannot_win_the_timeout_poll() {
    let boot = InnerTls::new().unwrap();
    let dial = device(vec![kx_group::SECP384R1], false);
    let (c, s) = duplex(65536);
    let end = deadline();
    let mut selecting = std::pin::pin!(boot.select(s, || None, end));
    let mut peer = tokio::select! {
        _ = &mut selecting => unreachable!(),
        result = dial.connect("spl.local".try_into().unwrap(), c) => result.unwrap(),
    };
    peer.write_all(&[0x11; 48]).await.unwrap();
    peer.flush().await.unwrap();
    tokio::select! {
        biased;
        _ = &mut selecting => unreachable!(),
        () = tokio::task::yield_now() => {}
    }
    peer.write_all(&[42]).await.unwrap();
    peer.flush().await.unwrap();
    tokio::time::advance(Duration::from_secs(6)).await;
    assert!(matches!(selecting.await, Err(HomeError::Tls)));
}

#[path = "selection/admission.rs"]
mod admission;

#[path = "selection/window.rs"]
mod window;

#[path = "selection/legacy.rs"]
mod legacy;

#[path = "selection/deadlines.rs"]
mod deadlines;
