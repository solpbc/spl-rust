// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 sol pbc

#![expect(
    clippy::expect_used,
    clippy::unwrap_used,
    reason = "integration fixtures use direct setup assertions at their exact failure site"
)]

//! Both-roles-in-one-process, multi-stream listener-side protocol coverage.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use rcgen::{
    BasicConstraints, CertificateParams, CertificateSigningRequestParams, ExtendedKeyUsagePurpose,
    IsCa, KeyPair, KeyUsagePurpose, PKCS_ECDSA_P256_SHA256,
};
use rustls::client::danger::HandshakeSignatureValid;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{
    AlertDescription, CertificateError, DigitallySignedStruct, Error, RootCertStore,
    SignatureScheme,
};
use spl_core::PairRequest;
use spl_core::ca::sha256;
use spl_core::frame::{
    FLAG_CLOSE, FLAG_DATA, FLAG_OPEN, FLAG_PONG, FLAG_WINDOW, Frame, FrameDecoder, FrameDialer,
    RECOMMENDED_CHUNK, RESET_CANCEL, RESET_STREAM_LIMIT_EXCEEDED,
};
use spl_core::mux::INITIAL_WINDOW;
use spl_core::pairlink::RelayPairLink;
use spl_home::{
    CarrierClose, DEFAULT_DECODER_BUFFER_BYTES, HomeConfig, HomeConnection, HomeError,
    MAX_STAGED_WRITE_BYTES_PER_STREAM, MuxLimits, PairSecret, PairWindow, PairWindowConfig,
    PairWindowRefusal,
};
use spl_transport::TransportError;
use spl_transport::relay_pairing::pair_over_carrier;
use spl_transport::tls::mtls_config;
use tokio::io::{AsyncReadExt, AsyncWriteExt, ReadBuf};
use tokio::sync::oneshot;
use tokio_rustls::TlsConnector;

struct Fixture {
    ca: CertificateDer<'static>,
    server_chain: Vec<CertificateDer<'static>>,
    server_key: PrivateKeyDer<'static>,
    client_chain: Vec<CertificateDer<'static>>,
    client_key: PrivateKeyDer<'static>,
}

fn fixture() -> Fixture {
    let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::DigitalSignature,
    ];
    let ca = ca_params.self_signed(&ca_key).unwrap();
    let ca_der = CertificateDer::from(ca.der().to_vec());

    let server_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let mut server_params = CertificateParams::new(vec!["spl.local".to_owned()]).unwrap();
    server_params
        .extended_key_usages
        .push(ExtendedKeyUsagePurpose::ServerAuth);
    let server = server_params.signed_by(&server_key, &ca, &ca_key).unwrap();

    let client_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let mut client_params = CertificateParams::new(vec!["dialer.test".to_owned()]).unwrap();
    client_params
        .extended_key_usages
        .push(ExtendedKeyUsagePurpose::ClientAuth);
    let client = client_params.signed_by(&client_key, &ca, &ca_key).unwrap();

    Fixture {
        ca: ca_der.clone(),
        server_chain: vec![CertificateDer::from(server.der().to_vec()), ca_der.clone()],
        server_key: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(server_key.serialize_der())),
        client_chain: vec![CertificateDer::from(client.der().to_vec()), ca_der],
        client_key: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(client_key.serialize_der())),
    }
}

fn verifier(ca: CertificateDer<'static>) -> Arc<dyn ClientCertVerifier> {
    let mut roots = RootCertStore::empty();
    roots
        .add(ca)
        .expect("the test CA is a valid root certificate");
    rustls::server::WebPkiClientVerifier::builder_with_provider(
        Arc::new(roots),
        Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
    )
    .build()
    .unwrap()
}

fn config(fixture: &Fixture, verifier: Arc<dyn ClientCertVerifier>) -> HomeConfig {
    HomeConfig {
        certificate_chain: fixture.server_chain.clone(),
        private_key: fixture.server_key.clone_key(),
        client_cert_verifier: verifier,
        mux_limits: MuxLimits::default(),
    }
}

fn client_config(fixture: &Fixture) -> rustls::ClientConfig {
    mtls_config(
        &sha256(fixture.ca.as_ref())[..16],
        fixture.client_chain.clone(),
        fixture.client_key.clone_key(),
    )
    .unwrap()
}

struct PairFixture {
    ca: CertificateDer<'static>,
    ca_cert: rcgen::Certificate,
    ca_key: KeyPair,
    server_chain: Vec<CertificateDer<'static>>,
    server_key: PrivateKeyDer<'static>,
}

fn pair_fixture() -> PairFixture {
    let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![
        KeyUsagePurpose::DigitalSignature,
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
    ];
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let ca = CertificateDer::from(ca_cert.der().to_vec());

    let server_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let mut server_params = CertificateParams::new(vec!["spl.local".to_owned()]).unwrap();
    server_params.is_ca = IsCa::NoCa;
    server_params
        .extended_key_usages
        .push(ExtendedKeyUsagePurpose::ServerAuth);
    let server = server_params
        .signed_by(&server_key, &ca_cert, &ca_key)
        .unwrap();

    PairFixture {
        ca: ca.clone(),
        ca_cert,
        ca_key,
        server_chain: vec![CertificateDer::from(server.der().to_vec()), ca],
        server_key: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(server_key.serialize_der())),
    }
}

fn pair_window_config(fixture: &PairFixture) -> PairWindowConfig {
    PairWindowConfig {
        certificate_chain: fixture.server_chain.clone(),
        private_key: fixture.server_key.clone_key(),
        ca_certificate: fixture.ca.clone(),
        mux_limits: MuxLimits::default(),
    }
}

fn pair_link(fixture: &PairFixture) -> RelayPairLink {
    let spki = spl_core::ca::extract_spki_der(fixture.ca.as_ref()).unwrap();
    RelayPairLink {
        s: [0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef],
        ca_fp_spki: sha256(&spki)[..16].to_vec(),
        relay_origin: "https://relay.invalid".to_owned(),
    }
}

struct CountingIo<S> {
    inner: S,
    written: Arc<AtomicUsize>,
}

impl<S> CountingIo<S> {
    fn new(inner: S, written: Arc<AtomicUsize>) -> Self {
        Self { inner, written }
    }
}

impl<S> tokio::io::AsyncRead for CountingIo<S>
where
    S: tokio::io::AsyncRead + Unpin,
{
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        read_buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(context, read_buf)
    }
}

impl<S> tokio::io::AsyncWrite for CountingIo<S>
where
    S: tokio::io::AsyncWrite + Unpin,
{
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        match Pin::new(&mut self.inner).poll_write(context, bytes) {
            Poll::Ready(Ok(count)) => {
                self.written.fetch_add(count, Ordering::SeqCst);
                Poll::Ready(Ok(count))
            }
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(context)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(context)
    }
}

async fn serve_pair_response(
    stream: &mut spl_home::HomeStream,
    fixture: &PairFixture,
    instance_id: &str,
) {
    let mut request = Vec::new();
    stream.read_to_end(&mut request).await.unwrap();
    let body_start = request
        .windows(4)
        .position(|bytes| bytes == b"\r\n\r\n")
        .unwrap()
        + 4;
    let request: PairRequest = serde_json::from_slice(&request[body_start..]).unwrap();
    let client_cert = CertificateSigningRequestParams::from_pem(&request.csr)
        .unwrap()
        .signed_by(&fixture.ca_cert, &fixture.ca_key)
        .unwrap();
    let response = serde_json::json!({
        "client_cert": client_cert.pem(),
        "ca_chain": [fixture.ca_cert.pem()],
        "instance_id": instance_id,
        "home_label": "Home",
        "fingerprint": format!("sha256:{}", spl_core::ca::sha256_hex(client_cert.der())),
        "home_attestation": "attestation"
    });
    let body = response.to_string();
    let response = format!(
        "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(response.as_bytes()).await.unwrap();
    stream.shutdown().await.unwrap();
}

async fn complete_pair_ceremony(
    window: &mut PairWindow,
    fixture: &PairFixture,
    response_instance_id: &str,
) -> Result<(), TransportError> {
    let link = pair_link(fixture);
    let (dialer_io, home_io) = tokio::io::duplex(64 * 1024);
    let client = tokio::spawn(async move {
        pair_over_carrier(
            dialer_io,
            &link,
            "pair-window-test",
            &serde_json::Map::new(),
        )
        .await
    });
    let relay_key = window.relay_key_hex();
    let mut home = window
        .admit(home_io, relay_key.as_str(), Instant::now())
        .await
        .unwrap();
    let mut stream = home.accept_stream().await.unwrap();
    serve_pair_response(&mut stream, fixture, response_instance_id).await;
    client.await.unwrap().map(|_| ())
}

#[allow(
    clippy::needless_pass_by_value,
    reason = "the test emits frame literals directly into the wire helper"
)]
fn wire(frame: Frame) -> Vec<u8> {
    frame.encode().unwrap()
}

async fn read_frames<S>(
    stream: &mut tokio_rustls::client::TlsStream<S>,
    decoder: &mut FrameDecoder,
) -> Vec<Frame>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let mut buffer = [0u8; 4096];
    let read = stream.read(&mut buffer).await.unwrap();
    decoder.feed(&buffer[..read]);
    decoder.drain().unwrap()
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "one ordered exchange must keep its framing assertions together"
)]
async fn multi_stream_listener_flow_control_half_close_reset_and_ping_pong() {
    // Protocol framing.md:75-97, :120-129, :155-159, and :181-197.
    let fixture = fixture();
    let (dialer_io, home_io) = tokio::io::duplex(2 * 1024 * 1024);
    let home = tokio::spawn(HomeConnection::accept(
        home_io,
        config(&fixture, verifier(fixture.ca.clone())),
    ));
    let connector = TlsConnector::from(Arc::new(client_config(&fixture)));
    let mut dialer = connector
        .connect(ServerName::try_from("spl.local").unwrap(), dialer_io)
        .await
        .unwrap();
    let mut home = home.await.unwrap().unwrap();

    let mut ids = FrameDialer::default();
    let first = ids.allocate();
    let second = ids.allocate();
    let body = vec![0x5a; INITIAL_WINDOW + 2 * RECOMMENDED_CHUNK];
    let mut outbound = Vec::new();
    for (index, chunk) in body[..INITIAL_WINDOW].chunks(RECOMMENDED_CHUNK).enumerate() {
        let flags = if index == 0 {
            FLAG_OPEN | FLAG_DATA
        } else {
            FLAG_DATA
        };
        outbound.push(Frame::new(first, flags, chunk.to_vec()));
    }
    outbound.push(Frame::new(second, FLAG_OPEN, Vec::new()));
    outbound.push(Frame::control_ping([1, 2, 3, 4, 5, 6, 7, 8]));
    for frame in outbound {
        dialer.write_all(&wire(frame)).await.unwrap();
    }

    let mut first_stream = home.accept_stream().await.unwrap();
    let mut second_stream = home.accept_stream().await.unwrap();
    assert_eq!((first_stream.id(), second_stream.id()), (first, second));
    let mut consumed = vec![0; INITIAL_WINDOW / 2];
    first_stream.read_exact(&mut consumed).await.unwrap();
    assert_eq!(consumed, vec![0x5a; INITIAL_WINDOW / 2]);

    let mut decoder = FrameDecoder::new();
    let mut received = Vec::new();
    while !received
        .iter()
        .any(|frame: &Frame| frame.flags == FLAG_WINDOW)
        || !received
            .iter()
            .any(|frame: &Frame| frame.flags == FLAG_PONG)
    {
        received.extend(read_frames(&mut dialer, &mut decoder).await);
    }
    assert!(received.iter().any(|frame| {
        frame.stream_id == first
            && frame.flags == FLAG_WINDOW
            && frame.window_credit() == Some(524_288)
    }));
    assert!(received.iter().any(|frame| {
        frame.stream_id == 0
            && frame.flags == FLAG_PONG
            && frame.payload == vec![1, 2, 3, 4, 5, 6, 7, 8]
    }));

    let mut admitted_tail = vec![0; INITIAL_WINDOW / 2];
    first_stream.read_exact(&mut admitted_tail).await.unwrap();
    assert_eq!(admitted_tail, vec![0x5a; INITIAL_WINDOW / 2]);

    for chunk in body[INITIAL_WINDOW..].chunks(RECOMMENDED_CHUNK) {
        dialer
            .write_all(&wire(Frame::new(first, FLAG_DATA, chunk.to_vec())))
            .await
            .unwrap();
    }
    dialer
        .write_all(&wire(Frame::new(first, FLAG_CLOSE, Vec::new())))
        .await
        .unwrap();
    dialer
        .write_all(&wire(Frame::reset(second, RESET_CANCEL)))
        .await
        .unwrap();

    let mut remainder = vec![0; 2 * RECOMMENDED_CHUNK];
    first_stream.read_exact(&mut remainder).await.unwrap();
    assert_eq!(remainder, vec![0x5a; 2 * RECOMMENDED_CHUNK]);
    let mut eof_probe = [0u8; 1];
    assert_eq!(first_stream.read(&mut eof_probe).await.unwrap(), 0);
    let reset = second_stream.read(&mut eof_probe).await.unwrap_err();
    assert_eq!(reset.kind(), io::ErrorKind::ConnectionReset);

    // Protocol framing.md:155-159 and :191-197: queued listener DATA is
    // fragmented, but a PONG is written ahead of the next queued DATA frame.
    let listener_body = vec![0x33; 2 * RECOMMENDED_CHUNK + 7];
    first_stream.write_all(&listener_body).await.unwrap();
    tokio::task::yield_now().await;
    dialer
        .write_all(&wire(Frame::control_ping([9, 8, 7, 6, 5, 4, 3, 2])))
        .await
        .unwrap();
    let mut listener_frames = Vec::new();
    let mut listener_decoder = FrameDecoder::new();
    while listener_frames
        .iter()
        .filter(|frame: &&Frame| frame.stream_id == first && frame.flags == FLAG_DATA)
        .map(|frame| frame.payload.len())
        .sum::<usize>()
        < listener_body.len()
        || !listener_frames.iter().any(|frame: &Frame| {
            frame.stream_id == 0
                && frame.flags == FLAG_PONG
                && frame.payload == vec![9, 8, 7, 6, 5, 4, 3, 2]
        })
    {
        listener_frames.extend(read_frames(&mut dialer, &mut listener_decoder).await);
    }
    let data_indices: Vec<usize> = listener_frames
        .iter()
        .enumerate()
        .filter_map(|(index, frame)| {
            (frame.stream_id == first && frame.flags == FLAG_DATA).then_some(index)
        })
        .collect();
    let pong_index = listener_frames
        .iter()
        .position(|frame| frame.stream_id == 0 && frame.flags == FLAG_PONG)
        .unwrap();
    let reassembled: Vec<u8> = listener_frames
        .iter()
        .filter(|frame| frame.stream_id == first && frame.flags == FLAG_DATA)
        .flat_map(|frame| frame.payload.clone())
        .collect();
    assert_eq!(reassembled, listener_body);
    assert!(
        listener_frames
            .iter()
            .filter(|frame| frame.stream_id == first && frame.flags == FLAG_DATA)
            .all(|frame| frame.payload.len() <= RECOMMENDED_CHUNK)
    );
    assert!(data_indices.len() >= 2);
    assert!(pong_index < data_indices[1]);
}

#[derive(Debug)]
struct RejectVerifier;

impl ClientCertVerifier for RejectVerifier {
    fn root_hint_subjects(&self) -> &[rustls::DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, Error> {
        Err(Error::InvalidCertificate(
            CertificateError::ApplicationVerificationFailure,
        ))
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Err(Error::InvalidCertificate(
            CertificateError::ApplicationVerificationFailure,
        ))
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Err(Error::InvalidCertificate(
            CertificateError::ApplicationVerificationFailure,
        ))
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ECDSA_NISTP256_SHA256]
    }
}

#[tokio::test]
async fn rejected_client_certificate_surfaces_access_denied_to_dialer() {
    // TLS 1.3 client-auth rejection must remain observable as AccessDenied.
    let fixture = fixture();
    let (dialer_io, home_io) = tokio::io::duplex(64 * 1024);
    let home = tokio::spawn(HomeConnection::accept(
        home_io,
        config(&fixture, Arc::new(RejectVerifier)),
    ));
    let connector = TlsConnector::from(Arc::new(client_config(&fixture)));
    let mut dialer = connector
        .connect(ServerName::try_from("spl.local").unwrap(), dialer_io)
        .await
        .unwrap();
    let mut byte = [0u8; 1];
    let rejection = tokio::time::timeout(
        std::time::Duration::from_millis(100),
        dialer.read(&mut byte),
    )
    .await;
    assert!(
        matches!(rejection, Ok(Err(_))),
        "rejected client authentication must yield a client I/O error"
    );
    let error = rejection.unwrap().unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert_eq!(
        error
            .get_ref()
            .and_then(|error| error.downcast_ref::<Error>()),
        Some(&Error::AlertReceived(AlertDescription::AccessDenied))
    );
    assert!(matches!(home.await.unwrap(), Err(spl_home::HomeError::Tls)));
}

/// Copy one direction until it ends, then end the other side's writes.
async fn forward(
    mut from: tokio::net::tcp::OwnedReadHalf,
    mut to: tokio::net::tcp::OwnedWriteHalf,
) -> io::Result<()> {
    let mut buffer = vec![0u8; 16 * 1024];
    loop {
        let count = from.read(&mut buffer).await?;
        if count == 0 {
            return to.shutdown().await;
        }
        to.write_all(&buffer[..count]).await?;
    }
}

/// A relay leg that ends the whole tunnel when either direction ends, as a
/// journal's relay forwarder does.
async fn racing_tunnel(listener: tokio::net::TcpListener, home: std::net::SocketAddr) {
    loop {
        let (client, _) = listener.accept().await.unwrap();
        tokio::spawn(async move {
            let upstream = tokio::net::TcpStream::connect(home).await.unwrap();
            let (client_read, client_write) = client.into_split();
            let (home_read, home_write) = upstream.into_split();
            tokio::select! {
                _ = forward(client_read, home_write) => {}
                _ = forward(home_read, client_write) => {}
            }
        });
    }
}

// Protocol: `.proto-ref/session.md` § 7. A dialer writes its request as soon as its side of the
// handshake completes, so a refused carrier still holds unread bytes. Falsified by dropping the
// refused socket at once: the unread bytes turn the close into a reset, the forwarder's write
// fails, and the tunnel ends before the refusal reaches the dialer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refusal_reaches_a_dialer_through_a_tunnel_while_it_uploads() {
    let fixture = Arc::new(fixture());
    let home = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let home_addr = home.local_addr().unwrap();
    let home_fixture = Arc::clone(&fixture);
    let home_task = tokio::spawn(async move {
        loop {
            let (stream, _) = home.accept().await.unwrap();
            let config = config(&home_fixture, Arc::new(RejectVerifier));
            tokio::spawn(HomeConnection::accept(stream, config));
        }
    });
    let tunnel = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tunnel_addr = tunnel.local_addr().unwrap();
    let tunnel_task = tokio::spawn(racing_tunnel(tunnel, home_addr));

    let connector = TlsConnector::from(Arc::new(client_config(&fixture)));
    let body = vec![0x5a_u8; 900 * 1024];
    let mut lost = 0;
    for _ in 0..20 {
        let tcp = tokio::net::TcpStream::connect(tunnel_addr).await.unwrap();
        let mut dialer = connector
            .connect(ServerName::try_from("spl.local").unwrap(), tcp)
            .await
            .unwrap();
        let _ = dialer.write_all(&body).await;
        let _ = dialer.flush().await;
        let mut byte = [0u8; 1];
        let verdict = tokio::time::timeout(Duration::from_secs(5), dialer.read(&mut byte))
            .await
            .expect("the dialer hears something");
        let denied = verdict.as_ref().err().and_then(|error| {
            error
                .get_ref()
                .and_then(|error| error.downcast_ref::<Error>())
                .cloned()
        }) == Some(Error::AlertReceived(AlertDescription::AccessDenied));
        if !denied {
            lost += 1;
        }
    }
    home_task.abort();
    tunnel_task.abort();
    assert_eq!(lost, 0, "refusals lost in the tunnel");
}

#[tokio::test]
async fn a_stream_limit_refusal_is_counted_where_nothing_else_records_it() {
    // A per-stream refusal resets one stream and deliberately leaves the
    // carrier up, so it reaches the peer as nothing but a closed stream and
    // reached this side as nothing at all: the mux reported it in
    // `MuxOutput::refusals` and the driver dropped it on the floor. A peer
    // holding the concurrent-stream cap therefore failed silently on both ends.
    let fixture = fixture();
    let (dialer_io, home_io) = tokio::io::duplex(64 * 1024);
    let mut home_config = config(&fixture, verifier(fixture.ca.clone()));
    home_config.mux_limits = MuxLimits {
        max_concurrent_streams: 2,
        decoder_buffer_bytes: DEFAULT_DECODER_BUFFER_BYTES,
    };
    let home = tokio::spawn(HomeConnection::accept(home_io, home_config));
    let connector = TlsConnector::from(Arc::new(client_config(&fixture)));
    let mut dialer = tokio::time::timeout(
        Duration::from_secs(5),
        connector.connect(ServerName::try_from("spl.local").unwrap(), dialer_io),
    )
    .await
    .expect("tls connect")
    .unwrap();
    let mut home = tokio::time::timeout(Duration::from_secs(5), home)
        .await
        .expect("home accept")
        .unwrap()
        .unwrap();

    // Hold the accepted handles: dropping one resets its stream and gives the
    // slot straight back, so a dropped handle would leave room for the third.
    let mut held = Vec::new();
    for id in [1u32, 3] {
        dialer
            .write_all(&wire(Frame::new(id, FLAG_OPEN, Vec::new())))
            .await
            .unwrap();
        dialer.flush().await.unwrap();
        held.push(
            tokio::time::timeout(Duration::from_secs(5), home.accept_stream())
                .await
                .expect("an open inside the cap must be accepted")
                .unwrap(),
        );
    }
    assert!(
        home.refusals().is_empty(),
        "opens inside the cap are not refusals"
    );

    dialer
        .write_all(&wire(Frame::new(5, FLAG_OPEN, Vec::new())))
        .await
        .unwrap();
    dialer.flush().await.unwrap();

    let mut decoder = FrameDecoder::new();
    let mut received: Vec<Frame> = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), async {
        // The carrier also carries window grants for the accepted streams.
        while !received.iter().any(|frame| frame.stream_id == 5) {
            received.extend(read_frames(&mut dialer, &mut decoder).await);
        }
    })
    .await
    .expect("the refused stream must be answered on the wire");
    let refused = received
        .iter()
        .find(|frame| frame.stream_id == 5)
        .expect("refused frame");
    assert_eq!(
        refused.payload.first().copied(),
        Some(RESET_STREAM_LIMIT_EXCEEDED)
    );

    // The driver publishes on its way back to waiting, so allow a turn.
    let counts = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let counts = home.refusals();
            if counts.stream_limit > 0 {
                return counts;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("a refusal must reach the carrier tally");
    assert_eq!(counts.stream_limit, 1);
    assert_eq!(counts.flow_control, 0);
    assert_eq!(counts.protocol, 0);
    assert_eq!(counts.internal, 0);
    drop(held);
}

#[tokio::test]
async fn partial_frame_eof_ends_the_driver_as_peer_gone() {
    // Protocol framing.md:185 requires complete frames. Classifying carrier
    // EOF with partial local bytes as peer loss is local carrier policy.
    let fixture = fixture();
    let (dialer_io, home_io) = tokio::io::duplex(64 * 1024);
    let home = tokio::spawn(HomeConnection::accept(
        home_io,
        config(&fixture, verifier(fixture.ca.clone())),
    ));
    let connector = TlsConnector::from(Arc::new(client_config(&fixture)));
    let mut dialer = connector
        .connect(ServerName::try_from("spl.local").unwrap(), dialer_io)
        .await
        .unwrap();
    let mut home = home.await.unwrap().unwrap();
    dialer.write_all(&[0, 0, 0]).await.unwrap();
    drop(dialer);
    assert!(matches!(
        tokio::time::timeout(std::time::Duration::from_millis(100), home.accept_stream()).await,
        Ok(Err(spl_home::HomeError::PeerGone))
    ));
}

#[tokio::test]
async fn reset_discards_buffered_data_without_ending_other_streams() {
    // Protocol framing.md:75-97: RESET abandons a stream, not its carrier.
    let fixture = fixture();
    let (dialer_io, home_io) = tokio::io::duplex(64 * 1024);
    let home = tokio::spawn(HomeConnection::accept(
        home_io,
        config(&fixture, verifier(fixture.ca.clone())),
    ));
    let connector = TlsConnector::from(Arc::new(client_config(&fixture)));
    let mut dialer = connector
        .connect(ServerName::try_from("spl.local").unwrap(), dialer_io)
        .await
        .unwrap();
    let mut home = home.await.unwrap().unwrap();
    let mut ids = FrameDialer::default();
    let first = ids.allocate();
    let second = ids.allocate();
    dialer
        .write_all(&wire(Frame::new(
            first,
            FLAG_OPEN | FLAG_DATA,
            b"stale".to_vec(),
        )))
        .await
        .unwrap();
    dialer
        .write_all(&wire(Frame::new(second, FLAG_OPEN, Vec::new())))
        .await
        .unwrap();

    let mut first_stream = home.accept_stream().await.unwrap();
    let mut second_stream = home.accept_stream().await.unwrap();
    let mut admitted = [0u8; 1];
    first_stream.read_exact(&mut admitted).await.unwrap();
    assert_eq!(admitted, [b's']);

    dialer
        .write_all(&wire(Frame::reset(first, RESET_CANCEL)))
        .await
        .unwrap();
    dialer
        .write_all(&wire(Frame::new(second, FLAG_DATA, b"request".to_vec())))
        .await
        .unwrap();

    let mut request = [0u8; 7];
    second_stream.read_exact(&mut request).await.unwrap();
    assert_eq!(request, *b"request");
    let reset = first_stream.read(&mut admitted).await.unwrap_err();
    assert_eq!(reset.kind(), io::ErrorKind::ConnectionReset);

    second_stream.write_all(b"response").await.unwrap();
    let mut decoder = FrameDecoder::new();
    let mut frames = Vec::new();
    while !frames.iter().any(|frame: &Frame| {
        frame.stream_id == second && frame.flags == FLAG_DATA && frame.payload == b"response"
    }) {
        frames.extend(read_frames(&mut dialer, &mut decoder).await);
    }
}

#[tokio::test]
async fn pairing_window_completes_verified_ceremony_and_publishes_rk() {
    let fixture = pair_fixture();
    let now = Instant::now();
    let mut window = PairWindow::open(
        PairSecret::from([0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef]),
        now + Duration::from_mins(1),
        pair_window_config(&fixture),
    )
    .unwrap();
    assert_eq!(
        window.relay_key_hex().as_str(),
        "e34481a4cde647ba9c9fb29a59e18271"
    );
    let instance_id = window.instance_id().to_owned();
    complete_pair_ceremony(&mut window, &fixture, &instance_id)
        .await
        .unwrap();
}

#[tokio::test]
async fn pairing_window_failed_handshake_rolls_back_for_retry() {
    let fixture = pair_fixture();
    let now = Instant::now();
    let mut window = PairWindow::open(
        PairSecret::from([0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef]),
        now + Duration::from_mins(1),
        pair_window_config(&fixture),
    )
    .unwrap();
    let relay_key = window.relay_key_hex();
    let (dialer, failed_home_io) = tokio::io::duplex(64 * 1024);
    drop(dialer);
    let failed = window.admit(failed_home_io, relay_key.as_str(), now).await;
    assert!(matches!(failed, Err(spl_home::HomeError::Tls)));

    let instance_id = window.instance_id().to_owned();
    let link = pair_link(&fixture);
    let (dialer_io, home_io) = tokio::io::duplex(64 * 1024);
    let client = tokio::spawn(async move {
        pair_over_carrier(
            dialer_io,
            &link,
            "pair-window-test",
            &serde_json::Map::new(),
        )
        .await
    });
    let retry = window
        .admit(home_io, relay_key.as_str(), Instant::now())
        .await;
    assert!(
        retry.is_ok(),
        "a failed TLS handshake must not consume the pairing window"
    );
    let mut home = retry.unwrap();
    let mut stream = home.accept_stream().await.unwrap();
    serve_pair_response(&mut stream, &fixture, &instance_id).await;
    assert!(client.await.unwrap().is_ok());
}

#[tokio::test]
async fn pairing_window_client_rejects_non_jid_instance_id() {
    let fixture = pair_fixture();
    let now = Instant::now();
    let mut window = PairWindow::open(
        PairSecret::from([0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef]),
        now + Duration::from_mins(1),
        pair_window_config(&fixture),
    )
    .unwrap();
    let error = complete_pair_ceremony(&mut window, &fixture, "not-a-jid")
        .await
        .unwrap_err();
    assert!(matches!(
        error,
        TransportError::Pairing(message) if message == "relay instance mismatch"
    ));
}

#[tokio::test]
async fn pairing_window_wrong_rk_writes_no_carrier_bytes() {
    let fixture = pair_fixture();
    let now = Instant::now();
    let mut window = PairWindow::open(
        PairSecret::from([0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef]),
        now + Duration::from_mins(1),
        pair_window_config(&fixture),
    )
    .unwrap();
    let (dialer, home_io) = tokio::io::duplex(64 * 1024);
    drop(dialer);
    let written = Arc::new(AtomicUsize::new(0));
    let result = window
        .admit(
            CountingIo::new(home_io, written.clone()),
            "00000000000000000000000000000000",
            now,
        )
        .await;
    assert!(matches!(
        result,
        Err(spl_home::HomeError::PairWindowRefused(
            PairWindowRefusal::WrongRelayKey
        ))
    ));
    assert_eq!(written.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn pairing_window_consumed_redial_writes_no_carrier_bytes() {
    let fixture = pair_fixture();
    let now = Instant::now();
    let mut window = PairWindow::open(
        PairSecret::from([0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef]),
        now + Duration::from_mins(1),
        pair_window_config(&fixture),
    )
    .unwrap();
    let instance_id = window.instance_id().to_owned();
    complete_pair_ceremony(&mut window, &fixture, &instance_id)
        .await
        .unwrap();

    let relay_key = window.relay_key_hex();
    let (dialer, home_io) = tokio::io::duplex(64 * 1024);
    drop(dialer);
    let written = Arc::new(AtomicUsize::new(0));
    let result = window
        .admit(
            CountingIo::new(home_io, written.clone()),
            relay_key.as_str(),
            Instant::now(),
        )
        .await;
    assert!(matches!(
        result,
        Err(spl_home::HomeError::PairWindowRefused(
            PairWindowRefusal::Consumed
        ))
    ));
    assert_eq!(written.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn pairing_window_expired_writes_no_carrier_bytes() {
    let fixture = pair_fixture();
    let now = Instant::now();
    let mut window = PairWindow::open(
        PairSecret::from([0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef]),
        now,
        pair_window_config(&fixture),
    )
    .unwrap();
    let relay_key = window.relay_key_hex();
    let (dialer, home_io) = tokio::io::duplex(64 * 1024);
    drop(dialer);
    let written = Arc::new(AtomicUsize::new(0));
    let result = window
        .admit(
            CountingIo::new(home_io, written.clone()),
            relay_key.as_str(),
            now,
        )
        .await;
    assert!(matches!(
        result,
        Err(spl_home::HomeError::PairWindowRefused(
            PairWindowRefusal::Expired
        ))
    ));
    assert_eq!(written.load(Ordering::SeqCst), 0);
}

/// Accept every client certificate the inner verifier accepts, counting checks.
#[derive(Debug)]
struct CountingVerifier(Arc<dyn ClientCertVerifier>, Arc<AtomicUsize>);

impl ClientCertVerifier for CountingVerifier {
    fn root_hint_subjects(&self) -> &[rustls::DistinguishedName] {
        self.0.root_hint_subjects()
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, Error> {
        self.1.fetch_add(1, Ordering::SeqCst);
        self.0.verify_client_cert(end_entity, intermediates, now)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.0.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.0.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.supported_verify_schemes()
    }
}

// A resumed session skips the check of the device certificate, so a device unpaired since its
// last session would be admitted unchecked. Falsified by sharing one server configuration, and so
// one session cache, across accepted carriers: a dialer that offers resumption gets it.
#[tokio::test]
async fn every_carrier_checks_the_device_certificate_even_when_the_dialer_offers_resumption() {
    let fixture = fixture();
    let checks = Arc::new(AtomicUsize::new(0));
    let home = config(
        &fixture,
        Arc::new(CountingVerifier(
            verifier(fixture.ca.clone()),
            Arc::clone(&checks),
        )),
    );
    let mut client = client_config(&fixture);
    client.resumption = rustls::client::Resumption::default();
    let connector = TlsConnector::from(Arc::new(client));

    for round in 1..=2 {
        let (dialer_io, home_io) = tokio::io::duplex(64 * 1024);
        let accepted = tokio::spawn(HomeConnection::accept(home_io, home.clone()));
        let mut dialer = connector
            .connect(ServerName::try_from("spl.local").unwrap(), dialer_io)
            .await
            .unwrap();
        let connection = accepted.await.unwrap().unwrap();
        // Let the dialer read the session tickets the home sends after the handshake.
        let mut byte = [0u8; 1];
        let _ = tokio::time::timeout(Duration::from_millis(50), dialer.read(&mut byte)).await;
        assert_eq!(
            dialer.get_ref().1.handshake_kind(),
            Some(rustls::HandshakeKind::Full),
            "round {round}"
        );
        assert_eq!(checks.load(Ordering::SeqCst), round);
        drop(connection);
    }
}

fn device_client_with_groups(
    fixture: &Fixture,
    groups: Vec<&'static dyn rustls::crypto::SupportedKxGroup>,
) -> rustls::ClientConfig {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = groups;
    let mut roots = RootCertStore::empty();
    roots.add(fixture.ca.clone()).unwrap();
    rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_client_auth_cert(fixture.client_chain.clone(), fixture.client_key.clone_key())
        .unwrap()
}

#[tokio::test]
async fn authenticated_home_negotiates_hybrid_or_retries_for_p384() {
    use rustls::crypto::aws_lc_rs::kx_group::{SECP256R1, SECP384R1, X25519};
    use rustls::{HandshakeKind, NamedGroup};

    let fixture = fixture();
    let home = config(&fixture, verifier(fixture.ca.clone()));
    let server = home.server_config().unwrap();
    let groups: Vec<_> = server
        .crypto_provider()
        .kx_groups
        .iter()
        .map(|g| g.name())
        .collect();
    assert_eq!(groups, [NamedGroup::X25519MLKEM768, NamedGroup::secp384r1]);

    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    for (client, group, handshake) in [
        (client_config(&fixture), 0x11ec, HandshakeKind::Full),
        (
            device_client_with_groups(&fixture, vec![X25519, SECP256R1, SECP384R1]),
            0x0018,
            HandshakeKind::FullWithHelloRetryRequest,
        ),
    ] {
        let tcp = tokio::net::TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (carrier, _) = listener.accept().await.unwrap();
        let connector = TlsConnector::from(Arc::new(client));
        let (dialer, accepted) = tokio::join!(
            connector.connect(ServerName::try_from("spl.local").unwrap(), tcp),
            HomeConnection::accept(carrier, home.clone()),
        );
        let dialer = dialer.unwrap();
        let _home = accepted.unwrap();
        let tls = dialer.get_ref().1;
        assert_eq!(
            u16::from(tls.negotiated_key_exchange_group().unwrap().name()),
            group
        );
        assert_eq!(tls.handshake_kind(), Some(handshake));
    }
}

#[tokio::test]
async fn authenticated_home_refuses_only_x25519_or_p256() {
    use rustls::crypto::aws_lc_rs::kx_group::{SECP256R1, X25519};
    let fixture = fixture();
    let home = config(&fixture, verifier(fixture.ca.clone()));
    for groups in [vec![X25519], vec![SECP256R1], vec![X25519, SECP256R1]] {
        let connector = TlsConnector::from(Arc::new(device_client_with_groups(&fixture, groups)));
        let (dialer_io, home_io) = tokio::io::duplex(64 * 1024);
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(home.server_config().unwrap()));
        let (dialer, server) = tokio::join!(
            connector.connect(ServerName::try_from("spl.local").unwrap(), dialer_io),
            acceptor.accept(home_io),
        );
        assert!(dialer.is_err());
        let err = server.expect_err("no acceptable group");
        assert!(
            matches!(
                err.get_ref()
                    .and_then(|err| err.downcast_ref::<rustls::Error>()),
                Some(rustls::Error::PeerIncompatible(
                    rustls::PeerIncompatible::NoKxGroupsInCommon
                ))
            ),
            "{err}"
        );
    }
}

#[test]
fn tls13_session_tickets_remain_enabled_by_default() {
    let fixture = fixture();
    let server = config(&fixture, verifier(fixture.ca.clone()))
        .server_config()
        .unwrap();
    assert_eq!(server.send_tls13_tickets, 2);
}

/// The record has to answer two questions after a carrier is gone: did this
/// side answer anything, and why did it stop. Both investigations that asked
/// for this had to infer them.
#[tokio::test]
async fn a_carrier_records_what_it_answered_and_that_the_peer_closed_cleanly() {
    let fixture = fixture();
    let (dialer_io, home_io) = tokio::io::duplex(256 * 1024);
    let home = tokio::spawn(HomeConnection::accept(
        home_io,
        config(&fixture, verifier(fixture.ca.clone())),
    ));
    let connector = TlsConnector::from(Arc::new(client_config(&fixture)));
    let mut dialer = connector
        .connect(ServerName::try_from("spl.local").unwrap(), dialer_io)
        .await
        .unwrap();
    let mut connection = home.await.unwrap().unwrap();

    // Nothing asked yet: not "silent for its whole age".
    let before = connection.carrier_counts();
    assert_eq!(before.pings_answered, 0);
    assert_eq!(before.current_gap_ms, None);
    assert_eq!(before.close, CarrierClose::Open);

    let mut decoder = FrameDecoder::new();
    for nonce in [[1u8; 8], [2u8; 8], [3u8; 8]] {
        dialer
            .write_all(&wire(Frame::control_ping(nonce)))
            .await
            .unwrap();
        loop {
            let frames = read_frames(&mut dialer, &mut decoder).await;
            if frames
                .iter()
                .any(|frame| frame.stream_id == 0 && frame.flags == FLAG_PONG)
            {
                break;
            }
        }
    }

    let answered = connection.carrier_counts();
    assert_eq!(answered.pings_answered, 3);
    assert!(answered.current_gap_ms.is_some());

    // A clean close is a TLS close_notify, not a vanished socket. Draining to
    // Err is the only join signal this type offers, and reading the reason
    // before it would report Open.
    dialer.shutdown().await.unwrap();
    while connection.accept_stream().await.is_ok() {}

    let ended = connection.carrier_counts();
    assert_eq!(ended.pings_answered, 3);
    assert_eq!(
        ended.close,
        CarrierClose::PeerEof { truncated: false },
        "a clean hangup must be distinguishable from a truncated one and from a read failure"
    );
    assert!(!ended.close.is_abnormal());
}

/// A peer that stops mid-frame is not the same event as one that hangs up, and
/// the whole point of the reason is telling them apart.
#[tokio::test]
async fn a_peer_that_stops_mid_frame_is_recorded_as_truncated() {
    let fixture = fixture();
    let (dialer_io, home_io) = tokio::io::duplex(256 * 1024);
    let home = tokio::spawn(HomeConnection::accept(
        home_io,
        config(&fixture, verifier(fixture.ca.clone())),
    ));
    let connector = TlsConnector::from(Arc::new(client_config(&fixture)));
    let mut dialer = connector
        .connect(ServerName::try_from("spl.local").unwrap(), dialer_io)
        .await
        .unwrap();
    let mut connection = home.await.unwrap().unwrap();

    let framed = wire(Frame::control_ping([4u8; 8]));
    dialer.write_all(&framed[..framed.len() - 3]).await.unwrap();
    dialer.flush().await.unwrap();
    tokio::task::yield_now().await;
    dialer.shutdown().await.unwrap();
    while connection.accept_stream().await.is_ok() {}

    let ended = connection.carrier_counts();
    assert_eq!(
        ended.close,
        CarrierClose::PeerEof { truncated: true },
        "a partial frame left buffered at EOF is a truncated close"
    );
    assert!(ended.close.is_abnormal());
    assert_eq!(ended.pings_answered, 0, "a partial PING is never answered");
}

/// A peer that simply vanishes is not the same as one that closes, and the
/// difference is not cosmetic: rustls treats a transport that ends without
/// `close_notify` as a truncation, so it surfaces as a read failure rather
/// than an EOF. Pinned because the natural expectation is the other one.
#[tokio::test]
async fn a_peer_that_vanishes_without_close_notify_is_a_read_failure_not_an_eof() {
    let fixture = fixture();
    let (dialer_io, home_io) = tokio::io::duplex(256 * 1024);
    let home = tokio::spawn(HomeConnection::accept(
        home_io,
        config(&fixture, verifier(fixture.ca.clone())),
    ));
    let connector = TlsConnector::from(Arc::new(client_config(&fixture)));
    let dialer = connector
        .connect(ServerName::try_from("spl.local").unwrap(), dialer_io)
        .await
        .unwrap();
    let mut connection = home.await.unwrap().unwrap();

    drop(dialer);
    while connection.accept_stream().await.is_ok() {}

    let ended = connection.carrier_counts();
    assert_eq!(ended.close, CarrierClose::PeerReadFailed);
    assert!(ended.close.is_abnormal());
}

struct HeldWrite {
    entered: Option<oneshot::Sender<()>>,
    release: oneshot::Receiver<()>,
}

struct ControlledHomeIo<S> {
    inner: S,
    write_gate: Arc<Mutex<Option<HeldWrite>>>,
}

impl<S: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for ControlledHomeIo<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for ControlledHomeIo<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        {
            let mut held = self.write_gate.lock().unwrap();
            if let Some(gate) = held.as_mut() {
                if let Some(entered) = gate.entered.take() {
                    let _ = entered.send(());
                }
                if Pin::new(&mut gate.release).poll(cx).is_pending() {
                    return Poll::Pending;
                }
                held.take();
            }
        }
        Pin::new(&mut self.inner).poll_write(cx, bytes)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

async fn read_frames_non_eof<S>(
    stream: &mut tokio_rustls::client::TlsStream<S>,
    decoder: &mut FrameDecoder,
) -> Vec<Frame>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let mut buffer = [0u8; 4096];
    let read = stream.read(&mut buffer).await.unwrap();
    assert_ne!(read, 0, "carrier closed unexpectedly while awaiting frames");
    decoder.feed(&buffer[..read]);
    decoder.drain().unwrap()
}

async fn drain_stream_bytes<S>(
    dialer: &mut tokio_rustls::client::TlsStream<S>,
    decoder: &mut FrameDecoder,
    stream_id: u32,
    expected: usize,
) -> usize
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    tokio::time::timeout(Duration::from_secs(2), async {
        let mut received = 0usize;
        while received < expected {
            for frame in read_frames_non_eof(dialer, decoder).await {
                if frame.stream_id == stream_id && (frame.flags & FLAG_DATA) != 0 {
                    received += frame.payload.len();
                }
            }
        }
        received
    })
    .await
    .expect("expected stream data before timeout")
}

async fn assert_quiet_stream<S>(dialer: &mut tokio_rustls::client::TlsStream<S>)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let mut scratch = [0u8; 64];
    let probe = tokio::time::timeout(Duration::from_millis(120), dialer.read(&mut scratch)).await;
    assert!(
        probe.is_err(),
        "no further frames may arrive while send credit is zero"
    );
}

fn spawn_chunked_writer(
    mut stream: spl_home::HomeStream,
    total_bytes: usize,
) -> tokio::task::JoinHandle<io::Result<()>> {
    tokio::spawn(async move {
        let chunk = vec![0x55u8; RECOMMENDED_CHUNK];
        let mut remaining = total_bytes;
        while remaining > 0 {
            let n = remaining.min(chunk.len());
            stream.write_all(&chunk[..n]).await?;
            remaining -= n;
        }
        Ok(())
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn legacy_peer_reset_wakes_credit_blocked_writer_and_preserves_sibling() {
    let fixture = fixture();
    let (dialer_io, home_io) = tokio::io::duplex(4 * 1024 * 1024);
    let home = tokio::spawn(HomeConnection::accept(
        home_io,
        config(&fixture, verifier(fixture.ca.clone())),
    ));
    let connector = TlsConnector::from(Arc::new(client_config(&fixture)));
    let mut dialer = connector
        .connect(ServerName::try_from("spl.local").unwrap(), dialer_io)
        .await
        .unwrap();
    let mut home = home.await.unwrap().unwrap();

    dialer
        .write_all(&wire(Frame::new(1, FLAG_OPEN, Vec::new())))
        .await
        .unwrap();
    dialer.flush().await.unwrap();
    let stream1 = tokio::time::timeout(Duration::from_secs(2), home.accept_stream())
        .await
        .expect("stream 1 accept timed out")
        .unwrap();
    assert_eq!(stream1.id(), 1);

    let writer = spawn_chunked_writer(
        stream1,
        INITIAL_WINDOW + RECOMMENDED_CHUNK + MAX_STAGED_WRITE_BYTES_PER_STREAM + 1,
    );
    let mut decoder = FrameDecoder::new();
    let initial = drain_stream_bytes(&mut dialer, &mut decoder, 1, INITIAL_WINDOW).await;
    assert_eq!(initial, INITIAL_WINDOW);
    assert_quiet_stream(&mut dialer).await;

    dialer
        .write_all(&wire(Frame::window(1, RECOMMENDED_CHUNK as u32)))
        .await
        .unwrap();
    dialer.flush().await.unwrap();
    let replenished = drain_stream_bytes(&mut dialer, &mut decoder, 1, RECOMMENDED_CHUNK).await;
    assert_eq!(replenished, RECOMMENDED_CHUNK);
    assert_quiet_stream(&mut dialer).await;
    assert!(
        !writer.is_finished(),
        "writer must remain parked once credit is zero and staging is full"
    );

    dialer
        .write_all(&wire(Frame::reset(1, RESET_CANCEL)))
        .await
        .unwrap();
    dialer
        .write_all(&wire(Frame::new(3, FLAG_OPEN | FLAG_DATA, b"ok".to_vec())))
        .await
        .unwrap();
    dialer.flush().await.unwrap();

    let write_result = tokio::time::timeout(Duration::from_secs(2), writer)
        .await
        .expect("peer reset must wake credit-blocked writer promptly")
        .unwrap();
    let error = write_result.expect_err("reset writer must fail");
    assert_eq!(error.kind(), io::ErrorKind::ConnectionReset);

    let mut sibling = tokio::time::timeout(Duration::from_secs(2), home.accept_stream())
        .await
        .expect("sibling stream must be accepted on surviving carrier")
        .unwrap();
    assert_eq!(sibling.id(), 3);
    let mut req = [0u8; 2];
    tokio::time::timeout(Duration::from_secs(2), sibling.read_exact(&mut req))
        .await
        .expect("sibling read timed out")
        .unwrap();
    assert_eq!(&req, b"ok");
    sibling.write_all(b"reply").await.unwrap();
    sibling.shutdown().await.unwrap();

    let reply = tokio::time::timeout(Duration::from_secs(2), async {
        let mut reply = Vec::new();
        let mut saw_close = false;
        while !saw_close {
            for frame in read_frames_non_eof(&mut dialer, &mut decoder).await {
                if frame.stream_id == 3 {
                    if (frame.flags & FLAG_DATA) != 0 {
                        reply.extend_from_slice(&frame.payload);
                    }
                    if (frame.flags & FLAG_CLOSE) != 0 {
                        saw_close = true;
                    }
                }
            }
        }
        reply
    })
    .await
    .expect("sibling reply timed out");
    assert_eq!(reply, b"reply");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn legacy_peer_reset_wakes_credit_blocked_writer_before_stalled_pong() {
    let fixture = fixture();
    let (dialer_io, raw_home_io) = tokio::io::duplex(4 * 1024 * 1024);
    let write_gate = Arc::new(Mutex::new(None));
    let home_io = ControlledHomeIo {
        inner: raw_home_io,
        write_gate: write_gate.clone(),
    };
    let home = tokio::spawn(HomeConnection::accept_with_driver(
        home_io,
        config(&fixture, verifier(fixture.ca.clone())),
    ));
    let connector = TlsConnector::from(Arc::new(client_config(&fixture)));
    let mut dialer = connector
        .connect(ServerName::try_from("spl.local").unwrap(), dialer_io)
        .await
        .unwrap();
    let (mut home, driver) = home.await.unwrap().unwrap();
    let driver_task = tokio::spawn(driver);

    dialer
        .write_all(&wire(Frame::new(1, FLAG_OPEN, Vec::new())))
        .await
        .unwrap();
    dialer.flush().await.unwrap();
    let stream1 = tokio::time::timeout(Duration::from_secs(2), home.accept_stream())
        .await
        .expect("stream 1 accept timed out")
        .unwrap();

    let writer = spawn_chunked_writer(
        stream1,
        INITIAL_WINDOW + MAX_STAGED_WRITE_BYTES_PER_STREAM + 1,
    );
    let mut decoder = FrameDecoder::new();
    let initial = drain_stream_bytes(&mut dialer, &mut decoder, 1, INITIAL_WINDOW).await;
    assert_eq!(initial, INITIAL_WINDOW);
    assert_quiet_stream(&mut dialer).await;
    assert!(
        !writer.is_finished(),
        "writer must remain parked at zero credit and full staging"
    );

    let (entered_tx, entered_rx) = oneshot::channel();
    let (release_tx, release_rx) = oneshot::channel();
    *write_gate.lock().unwrap() = Some(HeldWrite {
        entered: Some(entered_tx),
        release: release_rx,
    });

    let mut coalesced = wire(Frame::control_ping([9u8; 8]));
    coalesced.extend_from_slice(&wire(Frame::reset(1, RESET_CANCEL)));
    dialer.write_all(&coalesced).await.unwrap();
    dialer.flush().await.unwrap();

    tokio::time::timeout(Duration::from_secs(2), entered_rx)
        .await
        .expect("PONG write must enter the held gate")
        .unwrap();

    let write_result = tokio::time::timeout(Duration::from_secs(2), writer)
        .await
        .expect("reset must wake blocked writer while PONG write is stalled")
        .unwrap();
    let error = write_result.expect_err("reset writer must fail");
    assert_eq!(error.kind(), io::ErrorKind::ConnectionReset);
    assert_eq!(
        home.carrier_counts().pings_answered,
        0,
        "PONG must still be stalled when the reset wakes the writer"
    );

    release_tx.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(2), async {
        let mut saw_pong = false;
        while !saw_pong {
            for frame in read_frames_non_eof(&mut dialer, &mut decoder).await {
                if frame.stream_id == 0 && frame.flags == FLAG_PONG && frame.payload == vec![9u8; 8]
                {
                    saw_pong = true;
                }
            }
        }
    })
    .await
    .expect("PONG must arrive after releasing the gate");

    home.close().unwrap();
    tokio::time::timeout(Duration::from_secs(2), driver_task)
        .await
        .expect("driver must exit after close")
        .unwrap();
    assert!(matches!(
        home.accept_stream().await,
        Err(HomeError::PeerGone)
    ));
    let ended = home.carrier_counts();
    assert_eq!(ended.pings_answered, 1);
    assert_eq!(ended.close, CarrierClose::LocalClose);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn legacy_close_wakes_credit_blocked_writer() {
    let fixture = fixture();
    let (dialer_io, home_io) = tokio::io::duplex(4 * 1024 * 1024);
    let home = tokio::spawn(HomeConnection::accept(
        home_io,
        config(&fixture, verifier(fixture.ca.clone())),
    ));
    let connector = TlsConnector::from(Arc::new(client_config(&fixture)));
    let mut dialer = connector
        .connect(ServerName::try_from("spl.local").unwrap(), dialer_io)
        .await
        .unwrap();
    let mut home = home.await.unwrap().unwrap();

    dialer
        .write_all(&wire(Frame::new(1, FLAG_OPEN, Vec::new())))
        .await
        .unwrap();
    dialer.flush().await.unwrap();
    let stream1 = tokio::time::timeout(Duration::from_secs(2), home.accept_stream())
        .await
        .expect("stream 1 accept timed out")
        .unwrap();

    let writer = spawn_chunked_writer(
        stream1,
        INITIAL_WINDOW + MAX_STAGED_WRITE_BYTES_PER_STREAM + 1,
    );
    let mut decoder = FrameDecoder::new();
    let initial = drain_stream_bytes(&mut dialer, &mut decoder, 1, INITIAL_WINDOW).await;
    assert_eq!(initial, INITIAL_WINDOW);
    assert_quiet_stream(&mut dialer).await;
    assert!(!writer.is_finished());

    home.close().unwrap();

    let write_result = tokio::time::timeout(Duration::from_secs(2), writer)
        .await
        .expect("home.close() must wake credit-blocked writer promptly")
        .unwrap();
    let error = write_result.expect_err("closed carrier writer must fail");
    assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
    assert!(matches!(
        home.accept_stream().await,
        Err(HomeError::PeerGone)
    ));
    assert_eq!(home.carrier_counts().close, CarrierClose::LocalClose);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn legacy_driver_drop_wakes_credit_blocked_writer() {
    let fixture = fixture();
    let (dialer_io, home_io) = tokio::io::duplex(4 * 1024 * 1024);
    let home = tokio::spawn(HomeConnection::accept_with_driver(
        home_io,
        config(&fixture, verifier(fixture.ca.clone())),
    ));
    let connector = TlsConnector::from(Arc::new(client_config(&fixture)));
    let mut dialer = connector
        .connect(ServerName::try_from("spl.local").unwrap(), dialer_io)
        .await
        .unwrap();
    let (mut home, driver) = home.await.unwrap().unwrap();
    let driver_task = tokio::spawn(driver);

    dialer
        .write_all(&wire(Frame::new(1, FLAG_OPEN, Vec::new())))
        .await
        .unwrap();
    dialer.flush().await.unwrap();
    let stream1 = tokio::time::timeout(Duration::from_secs(2), home.accept_stream())
        .await
        .expect("stream 1 accept timed out")
        .unwrap();

    let writer = spawn_chunked_writer(
        stream1,
        INITIAL_WINDOW + MAX_STAGED_WRITE_BYTES_PER_STREAM + 1,
    );
    let mut decoder = FrameDecoder::new();
    let initial = drain_stream_bytes(&mut dialer, &mut decoder, 1, INITIAL_WINDOW).await;
    assert_eq!(initial, INITIAL_WINDOW);
    assert_quiet_stream(&mut dialer).await;
    assert!(!writer.is_finished());

    driver_task.abort();
    let join_err = driver_task
        .await
        .expect_err("aborted driver task must return cancellation error");
    assert!(join_err.is_cancelled());

    let write_result = tokio::time::timeout(Duration::from_secs(2), writer)
        .await
        .expect("driver drop must wake credit-blocked writer promptly")
        .unwrap();
    let error = write_result.expect_err("dropped driver writer must fail");
    assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
    assert!(matches!(
        home.accept_stream().await,
        Err(HomeError::PeerGone)
    ));
}

#[path = "listener_e2e/selection.rs"]
mod selection;
