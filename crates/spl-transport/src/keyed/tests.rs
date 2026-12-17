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

mod native;
mod persistent;

const DEV: [u8; 32] = [27; 32];
const ID: [u8; 16] = [11; 16];
const LIMIT: Duration = Duration::from_secs(4);

pub(super) fn server(alpn: bool) -> TlsAcceptor {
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

async fn confirming<F: Future<Output = bool>>(
    stream: DuplexStream,
    deadline: Instant,
    confirm: impl FnOnce([u8; 16]) -> F,
) -> Result<HttpResponse, Failure> {
    request_after_admission(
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
        deadline,
        confirm,
    )
    .await
}

async fn receive(stream: DuplexStream) -> (TlsStream<DuplexStream>, Auth) {
    receive_kind(stream, ProofKind::Traffic).await
}
async fn receive_kind<S: AsyncRead + AsyncWrite + Unpin>(
    stream: S,
    kind: ProofKind,
) -> (TlsStream<S>, Auth) {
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
    assert!(auth.lookup() == (ID, kind));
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

pub(super) async fn closed<S: AsyncRead + AsyncWrite + Unpin>(tls: &mut TlsStream<S>) {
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
        let client = tokio::spawn(confirming(
            a,
            Instant::now() + LIMIT,
            |_| -> std::future::Ready<bool> { panic!("no traffic approval") },
        ));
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
        let client = tokio::spawn(confirming(
            a,
            Instant::now()
                + if cancel {
                    LIMIT
                } else {
                    Duration::from_secs(1)
                },
            |_| -> std::future::Ready<bool> { panic!("partial verdict") },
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
            assert!(client.await.is_err_and(|error| error.is_cancelled()));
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

fn assert_deadline(deadline: Instant) {
    // Paused Tokio time advances in timer ticks.
    assert!((deadline..=deadline + Duration::from_millis(2)).contains(&Instant::now()));
}

// proto/spl2.md, Pairing transcript. Confirmation follows the fresh
// traffic proof and precedes mux, independently of the HTTP response.
#[tokio::test]
async fn confirmation_overrunning_in_one_poll_cannot_write() {
    let (a, b) = duplex(65536);
    let deadline = Instant::now() + Duration::from_secs(1);
    let (entered, started) = tokio::sync::oneshot::channel();
    let client = tokio::spawn(confirming(a, deadline, move |id| async move {
        entered.send(id).unwrap();
        std::thread::sleep(deadline.saturating_duration_since(Instant::now()));
        true
    }));
    let (mut tls, auth) = receive(b).await;
    tls.write_all(&approve(auth)).await.unwrap();
    tls.flush().await.unwrap();
    assert!(started.await.unwrap().eq(&ID));
    closed(&mut tls).await;
    assert!(matches!(client.await.unwrap(), Err(Failure::Unavailable)));
}

#[tokio::test(start_paused = true)]
async fn confirmation_precedes_http_and_survives_a_lost_response() {
    use tokio::sync::oneshot;
    for end in ["lost", "timeout", "refuse", "cancel", "pending"] {
        let (a, b) = duplex(65536);
        let (entered, started) = oneshot::channel();
        let (release, wait) = oneshot::channel();
        let deadline = Instant::now() + LIMIT;
        let client = tokio::spawn(confirming(a, deadline, move |id| async move {
            entered.send(id).unwrap();
            wait.await.unwrap()
        }));
        let (mut tls, auth) = receive(b).await;
        tokio::time::advance(Duration::from_secs(2)).await;
        tls.write_all(&approve(auth)).await.unwrap();
        tls.flush().await.unwrap();
        assert!(started.await.unwrap().eq(&ID));
        assert!(
            tokio::time::timeout(Duration::from_millis(10), tls.read_u8())
                .await
                .is_err()
        );
        if end == "cancel" {
            client.abort();
            closed(&mut tls).await;
            assert!(client.await.is_err_and(|error| error.is_cancelled()));
            continue;
        }
        if end != "pending" {
            release.send(end != "refuse").unwrap();
        }
        if matches!(end, "pending" | "refuse") {
            closed(&mut tls).await;
            if end == "pending" {
                assert_deadline(deadline);
            }
            assert!(matches!(client.await.unwrap(), Err(Failure::Unavailable)));
            continue;
        }
        let mut decoder = FrameDecoder::new();
        let mut buf = [0; 1024];
        let mut opened = false;
        loop {
            let n = tokio::time::timeout(LIMIT, tls.read(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert!(n > 0);
            decoder.feed(&buf[..n]);
            let mut end_request = false;
            for frame in decoder.drain().unwrap() {
                if frame.flags & FLAG_OPEN != 0 {
                    assert!(!opened && frame.payload.starts_with(b"GET /who HTTP/1.1"));
                    opened = true;
                }
                end_request |= frame.flags & FLAG_CLOSE != 0;
            }
            if end_request {
                break;
            }
        }
        assert!(opened);
        if end == "timeout" {
            closed(&mut tls).await;
            assert_deadline(deadline);
        }
        drop(tls);
        assert!(matches!(client.await.unwrap(), Err(Failure::Uncertain)));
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

async fn send_identity<S: AsyncRead + AsyncWrite + Unpin>(
    mut tls: TlsStream<S>,
    auth: Auth,
    case: &str,
    signer: &dyn rustls::sign::Signer,
) -> Result<TlsStream<S>, Failure> {
    use spl_core::movement::identity_input;
    if case == "revoked" {
        let tomb = Tombstone::derive(&DEV, &[0; 32]).unwrap();
        let Ok(Verified::Revoked(reply)) = auth.verify(Lookup::Retired(ID, &tomb)) else {
            panic!()
        };
        tls.write_all(&reply).await.unwrap();
        tls.flush().await.unwrap();
        closed(&mut tls).await;
        return Err(Failure::Revoked(ID));
    }
    let mut binding = tls
        .get_ref()
        .1
        .export_keying_material([0; 32], b"EXPORTER-Channel-Binding", Some(&[]))
        .unwrap();
    if case == "wrong-binding" {
        binding[0] ^= 1;
    }
    let id = if case == "wrong-id" { [0; 16] } else { ID };
    let mut sig = signer
        .sign(&identity_input(&binding, &id).unwrap())
        .unwrap();
    if case == "bad-der" {
        sig[0] = 0;
    }
    let mut bytes = approve(auth).to_vec();
    bytes.push(0x33);
    bytes.extend(u16::try_from(sig.len()).unwrap().to_be_bytes());
    bytes.extend(sig);
    tls.write_all(&bytes).await.unwrap();
    tls.flush().await.unwrap();
    if matches!(case, "wrong-binding" | "wrong-id" | "bad-der") {
        closed(&mut tls).await;
        return Err(Failure::Unavailable);
    }
    Ok(tls)
}

#[tokio::test]
async fn wrong_staged_key_never_opens_tls() {
    let (a, mut b) = duplex(65536);
    let ca = CertificateParams::default()
        .self_signed(&KeyPair::generate().unwrap())
        .unwrap();
    let key = KeyPair::generate().unwrap();
    let csr = CertificateParams::default()
        .serialize_request(&KeyPair::generate().unwrap())
        .unwrap();
    let result = move_device(
        a,
        Restored {
            id: ID,
            migration: &DEV,
            ca_der: ca.der(),
        },
        Operation {
            id: ID,
            nonce: &DEV,
            csr: csr.der(),
            spki: &key.public_key_der(),
        },
        Instant::now() + Duration::from_millis(300),
    )
    .await;
    assert!(matches!(result, Err(Failure::Unavailable)));
    assert_eq!(b.read(&mut [0; 1]).await.unwrap(), 0);
}

fn response_leaf(
    case: &str,
    device: &KeyPair,
    ca: &rcgen::Certificate,
    issuer: &KeyPair,
    leaf: &rcgen::Certificate,
) -> CertificateDer<'static> {
    match case {
        "spki" => CertificateParams::default()
            .signed_by(&KeyPair::generate().unwrap(), ca, issuer)
            .unwrap(),
        "signature" => CertificateParams::default().self_signed(device).unwrap(),
        "issuer" => {
            let mut params = CertificateParams::default();
            params
                .distinguished_name
                .push(rcgen::DnType::CommonName, "Different journal");
            let different = params.self_signed(issuer).unwrap();
            CertificateParams::default()
                .signed_by(device, &different, issuer)
                .unwrap()
        }
        _ => return leaf.der().clone(),
    }
    .der()
    .clone()
}

#[tokio::test]
async fn move_identity_precedes_request_and_only_matching_successor_is_returned() {
    use spl_core::movement::{MoveRequest, Moved};
    let issuer = KeyPair::generate().unwrap();
    let ca = CertificateParams::default().self_signed(&issuer).unwrap();
    let signer = default_provider()
        .key_provider
        .load_private_key(PrivatePkcs8KeyDer::from(issuer.serialize_der()).into())
        .unwrap()
        .choose_scheme(&[SignatureScheme::ECDSA_NISTP256_SHA256])
        .unwrap();
    let device = KeyPair::generate().unwrap();
    let csr = CertificateParams::default()
        .serialize_request(&device)
        .unwrap();
    let leaf = CertificateParams::default()
        .signed_by(&device, &ca, &issuer)
        .unwrap();
    let expected = MoveRequest::encode(&[7; 16], &DEV, csr.der()).unwrap();
    let operation = MoveRequest::decode(&expected).unwrap();
    for case in [
        "wrong-binding",
        "wrong-id",
        "bad-der",
        "revoked",
        "lost",
        "op",
        "spki",
        "signature",
        "issuer",
        "handle",
        "compressed",
        "valid",
    ] {
        let (a, b) = duplex(65536);
        let der = if case == "compressed" {
            compressed_ca(&issuer).der().clone()
        } else {
            ca.der().clone()
        };
        let staged = csr.der().to_vec();
        let spki = device.public_key_der();
        let client = tokio::spawn(async move {
            move_device(
                a,
                Restored {
                    id: ID,
                    migration: &[0; 32],
                    ca_der: &der,
                },
                Operation {
                    id: [7; 16],
                    nonce: &DEV,
                    csr: &staged,
                    spki: &spki,
                },
                Instant::now() + LIMIT,
            )
            .await
        });
        let (tls, auth) = receive_kind(b, ProofKind::Move).await;
        let mut tls = match send_identity(tls, auth, case, signer.as_ref()).await {
            Ok(tls) => tls,
            Err(expected) => {
                assert!(client.await.unwrap().err() == Some(expected));
                continue;
            }
        };
        let mut request = vec![0; expected.len()];
        tls.read_exact(&mut request).await.unwrap();
        assert_eq!(request, expected);
        if case != "lost" {
            let cert = response_leaf(case, &device, &ca, &issuer, &leaf);
            let key = if case == "handle" { ID } else { [9; 16] };
            let mut wire = Moved::issue(&operation, key, [5; 32], &cert)
                .unwrap()
                .wire()
                .unwrap();
            if case == "op" {
                wire[1] ^= 1;
            }
            tls.write_all(&wire).await.unwrap();
            tls.flush().await.unwrap();
            closed(&mut tls).await;
        }
        drop(tls);
        let result = client.await.unwrap();
        if matches!(case, "compressed" | "valid") {
            assert!(result.is_ok_and(
                |r| r.response.successor() == [9; 16] && r.cid == ca::sha256(leaf.der())
            ));
        } else {
            assert!(result.err() == Some(Failure::Uncertain), "{case}");
        }
    }
}

pub(super) fn compressed_ca(key: &KeyPair) -> rcgen::Certificate {
    struct Compressed([u8; 33]);
    impl rcgen::PublicKeyData for Compressed {
        fn der_bytes(&self) -> &[u8] {
            &self.0
        }
        fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
            &rcgen::PKCS_ECDSA_P256_SHA256
        }
    }
    let spki = key.public_key_der();
    let point = &spki[spki.len() - 65..];
    let mut compressed = [0; 33];
    compressed[0] = 2 | (point[64] & 1);
    compressed[1..].copy_from_slice(&point[1..33]);
    let ordinary = CertificateParams::default().self_signed(key).unwrap();
    CertificateParams::default()
        .signed_by(&Compressed(compressed), &ordinary, key)
        .unwrap()
}

pub(super) fn relay_bundle(jid: &str, origin: &str) -> Vec<u8> {
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
    use serde_json::json;
    let header = json!({"typ":"JWT","alg":"EdDSA","kid":"018bcfe5-6800-7000-8000-000000000002"});
    let issuer = origin
        .strip_prefix("https://")
        .unwrap()
        .split(':')
        .next()
        .unwrap();
    let claims = json!({"iss":issuer,"sub":format!("instance:{jid}"),"aud":"spl-relay","scope":"session.dial","ver":2,"instance_id":jid,"iat":20,"exp":5_000_000_000u64,"jti":"018bcfe5-6800-7000-8000-000000000001"});
    let token = format!(
        "{}.{}.{}",
        B64.encode(header.to_string()),
        B64.encode(claims.to_string()),
        B64.encode([0; 64])
    );
    let mut wire = vec![2];
    for value in [origin, &token] {
        wire.extend(u16::try_from(value.len()).unwrap().to_be_bytes());
        wire.extend(value.as_bytes());
    }
    wire.extend(5_000_000_000u64.to_be_bytes());
    wire
}

#[test]
fn candidate_deadline_splits_caps_and_rejects_zero() {
    let now = Instant::now();
    let deadline = now + Duration::from_secs(20);
    assert_eq!(
        candidate_deadline(now, deadline, 2, Some(DEFAULT_CANDIDATE_CAP)),
        Some(now + Duration::from_secs(5))
    );
    assert_eq!(
        candidate_deadline(now, deadline, 2, None),
        Some(now + Duration::from_secs(10))
    );
    assert_eq!(candidate_deadline(now, deadline, 1, None), Some(deadline));
    assert_eq!(candidate_deadline(now, deadline, 0, None), None);
    assert_eq!(
        candidate_deadline(now, deadline, 1, Some(Duration::ZERO)),
        None
    );
    assert_eq!(
        candidate_deadline(now, now + Duration::from_nanos(1), 4, None),
        None
    );
    assert_eq!(candidate_deadline(deadline, now, 1, None), None);
}

fn record_fixture(origin: &str) -> (Vec<u8>, impl Fn(bool) -> Unconfirmed) {
    use spl_core::{
        generation::Parents,
        pairlink::v2::{Access, Route},
        relay_window::jid_from_spki,
    };
    let ca_key = KeyPair::generate().unwrap();
    let ca = CertificateParams::default().self_signed(&ca_key).unwrap();
    let jid = jid_from_spki(&ca_key.public_key_der()).unwrap();
    let dev_key = KeyPair::generate().unwrap();
    let leaf = CertificateParams::default()
        .signed_by(&dev_key, &ca, &ca_key)
        .unwrap();
    let bundle_wire = relay_bundle(&jid, origin);
    let ca_der = ca.der().to_vec();
    let leaf_der = leaf.der().to_vec();
    let origin = origin.to_owned();
    let wire_copy = bundle_wire.clone();
    let make = move |with_relay: bool| Unconfirmed {
        jid: jid.clone(),
        id: ID,
        ca: ca_der.clone(),
        leaf: leaf_der.clone(),
        parents: Parents {
            dev: DEV,
            mig: [0xee; 32],
        },
        relay: with_relay
            .then(|| Access::decode(&wire_copy, &Route::Relay(origin.clone()), &jid, 100).unwrap()),
    };
    (bundle_wire, make)
}

#[test]
fn record_from_unconfirmed_direct_serde_and_bundle_wire() {
    use record::Direct;
    use spl_core::pairlink::v2::Route;
    use zeroize::Zeroizing;

    let origin = "https://relay.example";
    let (bundle_wire, make_unconfirmed) = record_fixture(origin);

    // Unconfirmed::relay_bundle_wire
    assert!(
        make_unconfirmed(false)
            .relay_bundle_wire(origin, 100)
            .is_none()
    );
    let encoded = make_unconfirmed(true)
        .relay_bundle_wire(origin, 100)
        .unwrap();
    assert_eq!(encoded.as_slice(), bundle_wire.as_slice());
    assert!(
        make_unconfirmed(true)
            .relay_bundle_wire("https://other.example", 100)
            .is_none()
    );
    assert!(
        make_unconfirmed(true)
            .relay_bundle_wire(origin, 5_000_000_000)
            .is_none()
    );

    let key_bytes = vec![0x42; 32];
    let direct_route = Route::Direct {
        addresses: vec![Ipv4Addr::new(10, 0, 0, 1)],
        port: 7657,
    };
    let direct = Direct::from_unconfirmed(
        make_unconfirmed(false),
        &direct_route,
        Zeroizing::new(key_bytes.clone()),
        false,
        100,
    )
    .unwrap();
    assert!(direct.valid());
    let json = serde_json::to_value(&direct).unwrap();
    assert!(json.get("hosted").is_none());
    assert!(json.get("local").is_none());
    assert!(json.get("migration").is_none());
    let json_text = serde_json::to_string(&direct).unwrap();
    assert!(!json_text.contains("238,238,238"));
    let mut with_migration = json.clone();
    with_migration
        .as_object_mut()
        .unwrap()
        .insert("migration".into(), serde_json::json!(vec![0u8; 32]));
    assert!(serde_json::from_value::<Direct>(with_migration).is_err());
}

#[test]
fn record_local_constraints_and_debug_redaction() {
    use record::Direct;
    use spl_core::pairlink::v2::Route;
    use zeroize::Zeroizing;

    let origin = "https://relay.example";
    let (bundle_wire, make_unconfirmed) = record_fixture(origin);
    let key_bytes = vec![0x42; 32];
    let direct_route = Route::Direct {
        addresses: vec![Ipv4Addr::new(10, 0, 0, 1)],
        port: 7657,
    };

    // Local direct accepts 127.0.0.1 and rejects 127.0.0.2 and Relay.
    let local_route = Route::Direct {
        addresses: vec![Ipv4Addr::LOCALHOST],
        port: 7657,
    };
    assert!(
        Direct::from_unconfirmed(
            make_unconfirmed(false),
            &local_route,
            Zeroizing::new(key_bytes.clone()),
            true,
            100,
        )
        .is_some_and(|d| d.local && d.valid())
    );
    assert!(
        Direct::from_unconfirmed(
            make_unconfirmed(false),
            &Route::Direct {
                addresses: vec![Ipv4Addr::new(127, 0, 0, 2)],
                port: 7657,
            },
            Zeroizing::new(key_bytes.clone()),
            true,
            100,
        )
        .is_none()
    );
    assert!(
        Direct::from_unconfirmed(
            make_unconfirmed(true),
            &Route::Relay(origin.into()),
            Zeroizing::new(key_bytes.clone()),
            true,
            100,
        )
        .is_none()
    );
    // Rejects unexpected relay bundle on direct route and empty private key.
    assert!(
        Direct::from_unconfirmed(
            make_unconfirmed(true),
            &direct_route,
            Zeroizing::new(key_bytes.clone()),
            false,
            100,
        )
        .is_none()
    );
    assert!(
        Direct::from_unconfirmed(
            make_unconfirmed(false),
            &direct_route,
            Zeroizing::new(Vec::new()),
            false,
            100,
        )
        .is_none()
    );

    // Relay record & Debug redaction.
    let hosted = Direct::from_unconfirmed(
        make_unconfirmed(true),
        &Route::Relay(origin.into()),
        Zeroizing::new(key_bytes),
        false,
        100,
    )
    .unwrap();
    assert!(hosted.valid());
    let dbg_hosted = format!("{:?}", hosted.hosted.as_ref().unwrap());
    assert!(dbg_hosted.contains("<redacted>"));
    assert!(!dbg_hosted.contains(&format!("{bundle_wire:?}")));
    let dbg_direct = format!("{hosted:?}");
    assert!(dbg_direct.contains("private_key: \"<redacted>\""));
    assert!(dbg_direct.contains("device: \"<redacted>\""));
    assert!(!dbg_direct.contains(&format!("{DEV:?}")));
    assert!(!dbg_direct.contains("66, 66, 66"));
}

#[test]
fn record_state_transitions_match_contract() {
    use record::{Action, State, Transition};

    let all_states = [State::Unconfirmed, State::Approved, State::Confirmed];
    let all_actions = [
        Action::Approve,
        Action::Mismatch,
        Action::Abandon,
        Action::TrafficOk,
        Action::Revoked,
    ];
    for state in all_states {
        for action in all_actions {
            let expected = match (state, action) {
                (State::Unconfirmed, Action::Approve) => Some(Transition::Next(State::Approved)),
                (State::Approved, Action::TrafficOk) => Some(Transition::Next(State::Confirmed)),
                (State::Unconfirmed, Action::Mismatch)
                | (State::Approved | State::Confirmed, Action::Revoked)
                | (State::Unconfirmed | State::Approved, Action::Abandon) => {
                    Some(Transition::Vacant)
                }
                _ => None,
            };
            assert_eq!(state.apply(action), expected);
        }
    }
}

struct MapResolver {
    a: std::net::SocketAddr,
    b: std::net::SocketAddr,
    count: std::sync::atomic::AtomicUsize,
}

impl crate::HostResolver for MapResolver {
    fn resolve(&self, host: &str, _port: u16) -> std::io::Result<Vec<std::net::SocketAddr>> {
        self.count.fetch_add(1, Ordering::AcqRel);
        Ok(vec![if host == "10.0.0.1" { self.a } else { self.b }])
    }
}

#[tokio::test]
async fn request_route_preserves_uncertain_and_stops_after_confirm_reject() {
    use std::sync::atomic::AtomicUsize;
    use tokio::net::TcpListener;

    let generation = Generation {
        id: ID,
        device: &DEV,
    };
    let req = Request {
        method: "GET",
        path: "/who",
        headers: &[],
        body: &[],
    };
    let ips = [Ipv4Addr::new(10, 0, 0, 1), Ipv4Addr::new(10, 0, 0, 2)];

    // 1. request_route preserves Failure::Uncertain after confirm without dialing candidate 1.
    let la = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let lb = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let resolver = Arc::new(MapResolver {
        a: la.local_addr().unwrap(),
        b: lb.local_addr().unwrap(),
        count: AtomicUsize::new(0),
    });
    let opts = DialOptions {
        resolver: Some(resolver.clone()),
        ..DialOptions::default()
    };
    let srv = async {
        let (mut tls, auth) = receive_kind(la.accept().await.unwrap().0, ProofKind::Traffic).await;
        tls.write_all(&approve(auth)).await.unwrap();
        tls.flush().await.unwrap();
        // Wait for at least one application byte, then drop before responding.
        let mut buf = [0u8; 16];
        let n = tls.read(&mut buf).await.unwrap();
        assert!(n > 0);
        drop(tls);
    };
    let cli = request_route(
        DialRoute::Direct(&ips, 7657),
        generation,
        req,
        RouteBudget::uncapped(Instant::now() + LIMIT),
        &opts,
        || true,
        |_| std::future::ready(true),
    );
    let (res, ()) = tokio::time::timeout(LIMIT, async { tokio::join!(cli, srv) })
        .await
        .unwrap();
    assert!(matches!(res, Err(Failure::Uncertain)));
    assert_eq!(resolver.count.load(Ordering::Acquire), 1);

    // 2. request_route stops immediately when confirm rejects (never dials candidate 1).
    let resolver = Arc::new(MapResolver {
        a: la.local_addr().unwrap(),
        b: lb.local_addr().unwrap(),
        count: AtomicUsize::new(0),
    });
    let opts = DialOptions {
        resolver: Some(resolver.clone()),
        ..DialOptions::default()
    };
    let srv = async {
        let (mut tls, auth) = receive_kind(la.accept().await.unwrap().0, ProofKind::Traffic).await;
        tls.write_all(&approve(auth)).await.unwrap();
        tls.flush().await.unwrap();
        closed(&mut tls).await;
    };
    let cli = request_route(
        DialRoute::Direct(&ips, 7657),
        generation,
        req,
        RouteBudget::uncapped(Instant::now() + LIMIT),
        &opts,
        || true,
        |_| std::future::ready(false),
    );
    let (res, ()) = tokio::time::timeout(LIMIT, async { tokio::join!(cli, srv) })
        .await
        .unwrap();
    assert!(matches!(res, Err(Failure::Unavailable)));
    assert_eq!(resolver.count.load(Ordering::Acquire), 1);
}

#[tokio::test]
async fn dial_route_stop_rules_and_fallback() {
    use std::sync::atomic::AtomicUsize;
    use tokio::net::TcpListener;

    let generation = Generation {
        id: ID,
        device: &DEV,
    };
    let ips = [Ipv4Addr::new(10, 0, 0, 1), Ipv4Addr::new(10, 0, 0, 2)];
    let la = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let lb = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();

    // 3. Carriers::dial_route stops on !is_active, on Revoked, and falls back to candidate 1.
    let resolver = Arc::new(MapResolver {
        a: la.local_addr().unwrap(),
        b: lb.local_addr().unwrap(),
        count: AtomicUsize::new(0),
    });
    let carriers = Carriers::native(
        ID,
        DialOptions {
            resolver: Some(resolver.clone()),
            ..DialOptions::default()
        },
    );
    assert!(matches!(
        carriers
            .dial_route(
                DialRoute::Direct(&ips, 7657),
                generation,
                RouteBudget::capped(Instant::now() + LIMIT, DEFAULT_CANDIDATE_CAP),
                || false,
                |_| std::future::ready(true),
            )
            .await,
        Err(Failure::Unavailable)
    ));
    assert_eq!(resolver.count.load(Ordering::Acquire), 0);

    let srv = async {
        let (mut tls, auth) = receive_kind(la.accept().await.unwrap().0, ProofKind::Traffic).await;
        let tomb = Tombstone::derive(&DEV, &[0; 32]).unwrap();
        let Ok(Verified::Revoked(wire)) = auth.verify(Lookup::Retired(ID, &tomb)) else {
            panic!()
        };
        tls.write_all(&wire).await.unwrap();
        tls.flush().await.unwrap();
        closed(&mut tls).await;
    };
    let cli = carriers.dial_route(
        DialRoute::Direct(&ips, 7657),
        generation,
        RouteBudget::capped(Instant::now() + LIMIT, DEFAULT_CANDIDATE_CAP),
        || true,
        |_| std::future::ready(true),
    );
    let (res, ()) = tokio::time::timeout(LIMIT, async { tokio::join!(cli, srv) })
        .await
        .unwrap();
    assert!(matches!(res, Err(Failure::Revoked(id)) if id == ID));
    assert_eq!(resolver.count.load(Ordering::Acquire), 1);

    // Fallback from failed candidate 0 (closed port) to candidate 1 (live).
    let dead = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let dead_addr = dead.local_addr().unwrap();
    drop(dead);
    let resolver = Arc::new(MapResolver {
        a: dead_addr,
        b: lb.local_addr().unwrap(),
        count: AtomicUsize::new(0),
    });
    let carriers = Carriers::native(
        ID,
        DialOptions {
            resolver: Some(resolver.clone()),
            ..DialOptions::default()
        },
    );
    let srv = async {
        let (mut tls, auth) = receive_kind(lb.accept().await.unwrap().0, ProofKind::Traffic).await;
        tls.write_all(&approve(auth)).await.unwrap();
        tls.flush().await.unwrap();
        closed(&mut tls).await;
    };
    let cli = async {
        let res = carriers
            .dial_route(
                DialRoute::Direct(&ips, 7657),
                generation,
                RouteBudget::capped(Instant::now() + LIMIT, DEFAULT_CANDIDATE_CAP),
                || true,
                |_| std::future::ready(true),
            )
            .await;
        let path = res.map(|(carrier, path)| {
            drop(carrier);
            path
        });
        carriers.retire();
        path
    };
    let (res, ()) = tokio::time::timeout(LIMIT, async { tokio::join!(cli, srv) })
        .await
        .unwrap();
    assert!(matches!(res, Ok(crate::SelectedPath::Direct)));
    assert_eq!(resolver.count.load(Ordering::Acquire), 2);
}
