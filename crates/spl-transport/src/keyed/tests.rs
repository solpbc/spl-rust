// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 sol pbc

//! SPL/2 Transport and Device and home proof over a real inner TLS leg.
use super::*;
use rcgen::{CertificateParams, KeyPair, PKCS_ECDSA_P384_SHA384};
use rustls::{ServerConfig, pki_types::PrivatePkcs8KeyDer};
use spl_core::{
    frame::{FLAG_CLOSE, FLAG_DATA, FLAG_OPEN, Frame, FrameDecoder},
    proof::{Auth, Lookup, Tombstone, Verified},
};
use std::time::Duration;
use tokio::io::{DuplexStream, duplex};
use tokio_rustls::{TlsAcceptor, server::TlsStream};

const DEV: [u8; 32] = [27; 32];
const ID: [u8; 16] = [11; 16];
const LIMIT: Duration = Duration::from_secs(4);

fn server(alpn: bool) -> TlsAcceptor {
    let key = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).unwrap();
    let mut params = CertificateParams::default();
    params.not_after = rcgen::date_time_ymd(2000, 1, 1);
    let cert = params.self_signed(&key).unwrap();
    let mut cfg = ServerConfig::builder_with_provider(Arc::new(default_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.der().clone()],
            PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
        )
        .unwrap();
    cfg.send_tls13_tickets = 0;
    if alpn {
        cfg.alpn_protocols = vec![ALPN.to_vec()];
    }
    TlsAcceptor::from(Arc::new(cfg))
}

#[test]
fn require_exactly_one_self_signed_p384_certificate() {
    for supported in [true, false] {
        let key = if supported {
            KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).unwrap()
        } else {
            KeyPair::generate().unwrap()
        };
        let cert = CertificateParams::default().self_signed(&key).unwrap();
        let valid = |leaf: &CertificateDer<'_>, chain: &[CertificateDer<'_>]| {
            TransportLeaf
                .verify_server_cert(
                    leaf,
                    chain,
                    &crate::tls::pinned_server_name(),
                    &[],
                    UnixTime::now(),
                )
                .is_ok()
        };
        assert_eq!(valid(cert.der(), &[]), supported);
        assert!(!valid(cert.der(), std::slice::from_ref(cert.der())));
        let mut bad = cert.der().to_vec();
        *bad.last_mut().unwrap() ^= 1;
        assert!(!valid(&bad.into(), &[]));
        let mut extra = cert.der().to_vec();
        extra.push(0);
        assert!(!valid(&extra.into(), &[]));
    }
}

async fn call(stream: DuplexStream, limit: Duration) -> Result<HttpResponse, Failure> {
    request(
        stream,
        Generation {
            id: ID,
            device: &DEV,
        },
        Request {
            method: "GET",
            path: "/who",
            headers: &[],
            body: &[],
        },
        Instant::now() + limit,
    )
    .await
}

async fn receive(stream: DuplexStream) -> (TlsStream<DuplexStream>, Auth) {
    let mut tls = server(true).accept(stream).await.unwrap();
    let (_, session) = tls.get_ref();
    assert_eq!(session.alpn_protocol(), Some(ALPN));
    assert!(session.peer_certificates().is_none());
    let binding = session
        .export_keying_material([0; 32], b"EXPORTER-Channel-Binding", Some(&[]))
        .unwrap();
    let mut wire = [0; 51];
    tls.read_exact(&mut wire).await.unwrap();
    let auth = Auth::decode(&wire, binding).unwrap();
    assert!(auth.lookup() == (ID, ProofKind::Traffic));
    (tls, auth)
}
fn approve(auth: Auth) -> [u8; 34] {
    let Ok(Verified::Live(live)) = auth.verify(Lookup::Live {
        id: ID,
        dev: &DEV,
        mig: &[0; 32],
    }) else {
        panic!()
    };
    live.authorized()
}

async fn closed(tls: &mut TlsStream<DuplexStream>) {
    let mut buf = [0; 1];
    match tokio::time::timeout(LIMIT, tls.read(&mut buf))
        .await
        .unwrap()
    {
        Ok(0) => {}
        Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => {}
        other => panic!("unexpected result {other:?}"),
    }
}

#[tokio::test]
async fn no_alpn_no_auth() {
    let (a, b) = duplex(65536);
    let client = tokio::spawn(call(a, LIMIT));
    let mut tls = server(false).accept(b).await.unwrap();
    closed(&mut tls).await;
    assert!(matches!(client.await.unwrap(), Err(Failure::Unavailable)));
}

#[tokio::test]
async fn no_http_on_failed_admission() {
    let tomb = Tombstone::derive(&DEV, &[0; 32]).unwrap();
    for status in [0, 1, 2, 3, 4] {
        let (a, b) = duplex(65536);
        let client = tokio::spawn(call(a, LIMIT));
        let (mut tls, auth) = receive(b).await;
        let Ok(Verified::Revoked(mut wire)) = auth.verify(Lookup::Retired(ID, &tomb)) else {
            panic!()
        };
        if status == 4 {
            wire[33] ^= 1;
        } else {
            wire[1] = status;
        }
        tls.write_all(&wire).await.unwrap();
        tls.flush().await.unwrap();
        closed(&mut tls).await;
        let expected = if status == 1 {
            Failure::Revoked(ID)
        } else {
            Failure::Unavailable
        };
        assert!(client.await.unwrap().err() == Some(expected));
    }
}

#[tokio::test]
async fn deadline_and_cancellation_close_before_open() {
    for cancel in [true, false] {
        let (a, b) = duplex(65536);
        let client = tokio::spawn(call(
            a,
            if cancel {
                LIMIT
            } else {
                Duration::from_secs(1)
            },
        ));
        let (mut tls, auth) = receive(b).await;
        let reply = approve(auth);
        tls.write_all(&reply[..31]).await.unwrap();
        tls.flush().await.unwrap();
        if cancel {
            client.abort();
        }
        closed(&mut tls).await;
        if cancel {
            assert!(client.await.is_err());
        } else {
            assert!(matches!(client.await.unwrap(), Err(Failure::Unavailable)));
        }
    }
}

#[tokio::test]
async fn verified_request_preserves_read_ahead_and_never_replays() {
    for lose in [false, true] {
        let (a, b) = duplex(65536);
        let client = tokio::spawn(call(a, LIMIT));
        let (mut tls, auth) = receive(b).await;
        let reply = approve(auth);
        tls.write_all(&reply[..9]).await.unwrap();
        tls.flush().await.unwrap();
        let ping = Frame::control_ping([4; 8]).encode().unwrap();
        tls.write_all(&[&reply[9..], &ping].concat()).await.unwrap();
        tls.flush().await.unwrap();
        let mut decoder = FrameDecoder::new();
        let mut opened = None;
        let mut pong = false;
        let mut end = false;
        let mut buf = [0; 1024];
        while !end || !pong {
            let n = tokio::time::timeout(LIMIT, tls.read(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert!(n > 0);
            decoder.feed(&buf[..n]);
            for frame in decoder.drain().unwrap() {
                if frame.flags & FLAG_OPEN != 0 {
                    assert!(opened.replace(frame.stream_id).is_none());
                    assert!(frame.payload.starts_with(b"GET /who HTTP/1.1"));
                }
                end |= frame.flags & FLAG_CLOSE != 0;
                pong |= frame.control_pong_nonce() == Some([4; 8]);
            }
        }
        if !lose {
            let id = opened.unwrap();
            for (flags, data) in [
                (
                    FLAG_DATA,
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".as_slice(),
                ),
                (FLAG_CLOSE, &[]),
            ] {
                tls.write_all(&Frame::new(id, flags, data.to_vec()).encode().unwrap())
                    .await
                    .unwrap();
            }
            tls.flush().await.unwrap();
        }
        drop(tls);
        let res = client.await.unwrap();
        if lose {
            assert!(matches!(res, Err(Failure::Uncertain)));
        } else {
            assert!(res.is_ok_and(|r| r.status == 200 && r.body == b"ok"));
        }
    }
}

// A valid self-signature does not replace TLS CertificateVerify.
#[tokio::test]
async fn require_handshake_possession_before_auth() {
    use rustls::{
        server::{ClientHello, ResolvesServerCert},
        sign::CertifiedKey,
    };
    #[derive(Debug)]
    struct Fixture(Arc<CertifiedKey>);
    impl ResolvesServerCert for Fixture {
        fn resolve(&self, _: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
            Some(self.0.clone())
        }
    }
    let key = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).unwrap();
    let leaf = CertificateParams::default().self_signed(&key).unwrap();
    assert!(valid_leaf(leaf.der()));
    let other = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).unwrap();
    let signer = default_provider()
        .key_provider
        .load_private_key(PrivatePkcs8KeyDer::from(other.serialize_der()).into())
        .unwrap();
    let pair = CertifiedKey::new(vec![leaf.der().clone()], signer);
    let mut cfg = ServerConfig::builder_with_provider(Arc::new(default_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(Fixture(Arc::new(pair))));
    cfg.alpn_protocols = vec![ALPN.to_vec()];
    cfg.send_tls13_tickets = 0;
    let (a, b) = duplex(65536);
    let client = tokio::spawn(call(a, LIMIT));
    assert!(TlsAcceptor::from(Arc::new(cfg)).accept(b).await.is_err());
    assert!(matches!(client.await.unwrap(), Err(Failure::Unavailable)));
}

#[tokio::test(start_paused = true)]
async fn incremental_progress_cannot_extend_the_deadline() {
    let (a, b) = duplex(65536);
    let client = tokio::spawn(call(a, Duration::from_secs(1)));
    let (mut tls, auth) = receive(b).await;
    let wire = approve(auth);
    for chunk in wire[..30].chunks(10) {
        tokio::time::advance(Duration::from_millis(300)).await;
        assert!(!client.is_finished());
        tls.write_all(chunk).await.unwrap();
        tls.flush().await.unwrap();
        tokio::task::yield_now().await;
    }
    tokio::time::advance(Duration::from_millis(110)).await;
    let result = tokio::time::timeout(Duration::from_millis(30), client)
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(result, Err(Failure::Unavailable)));
    closed(&mut tls).await;
}
