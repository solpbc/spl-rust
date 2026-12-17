// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 sol pbc

#![expect(
    clippy::expect_used,
    clippy::panic,
    clippy::unwrap_used,
    reason = "the copied integration tests use explicit panics and unwraps to keep harness failures at their exact setup or assertion site"
)]

//! End-to-end SPL relay carrier tests over a real loopback WebSocket relay.
//!
//! The loopback relay intentionally uses `ws://127.0.0.1` rather than WSS, so it
//! does not exercise the production outer `WebPKI` leg. It is otherwise a dumb
//! opaque pump: WS binary frames are bridged to an in-memory byte stream whose
//! far side runs the same pinned inner TLS + PL framing server used by the LAN
//! round-trip tests.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use futures_util::{SinkExt, StreamExt};
use rcgen::{
    BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose,
    PKCS_ECDSA_P256_SHA256,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::server::danger::ClientCertVerifier;
use rustls::{ClientConfig, ServerConfig};
use serde_json::json;
use spl_core::bridge::BridgeNames;
use spl_core::frame::{
    FLAG_CLOSE, FLAG_DATA, FLAG_OPEN, FLAG_RESET, FLAG_WINDOW, Frame, FrameDecoder,
    RESET_FLOW_CONTROL_ERROR,
};
use spl_core::http::HttpResponse;
use spl_core::mux::INITIAL_WINDOW;
use spl_home::{HomeConfig, MuxLimits};
use spl_transport::client::{DialedCarrier, TokenPersistHook, TransportClient};
use spl_transport::credential::{Credential, EndpointAddr};
use spl_transport::home_relay::{
    HomeRelayClient, HomeRelayClientConfig, RelayEvent, RelayEventSink, RelayJitter, ServiceToken,
};
use spl_transport::journal_bridge::{self, BridgePolicy, CarrierOpener, JournalBridgeConfig};
use spl_transport::relay::{dial_relay_ws, request_once_over_ws, request_once_relay};
use spl_transport::tls::{mtls_config, pairing_config};
use spl_transport::{RelayError, RelayFence, TransportError, transport_error_code};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::handshake::server::{ErrorResponse, Request, Response};
use tokio_tungstenite::tungstenite::protocol::CloseFrame;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
use tokio_tungstenite::{WebSocketStream, accept_async, accept_hdr_async};

const RELAY_TOKEN: &str = "test-device-token";
const INSTANCE_ID: &str = "12345678-1234-5678-1234-567812345678";
const CARRIER_READ_BUF_BYTES: usize = 64 * 1024;
const LARGE_WS_FRAME_BYTES: usize = 256 * 1024;
const LARGE_RESPONSE_BYTES: usize = 512 * 1024 + 137;
const TEST_CAP_COOKIE_NAME: &str = "test-journal-cap";
const TEST_OBSERVER_HEADER_NAME: &str = "x-test-observer";

fn self_signed() -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let params = CertificateParams::new(vec!["spl.local".to_string()]).unwrap();
    let cert = params.self_signed(&key).unwrap();
    let cert_der = CertificateDer::from(cert.der().to_vec());
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
    (cert_der, key_der)
}

fn server_config(cert: CertificateDer<'static>, key: PrivateKeyDer<'static>) -> ServerConfig {
    ServerConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)
        .unwrap()
}

struct HomeTlsFixture {
    ca: CertificateDer<'static>,
    server_chain: Vec<CertificateDer<'static>>,
    server_key: PrivateKeyDer<'static>,
    client_chain: Vec<CertificateDer<'static>>,
    client_key: PrivateKeyDer<'static>,
}

fn home_tls_fixture() -> HomeTlsFixture {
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
    let mut client_params = CertificateParams::new(vec!["relay-test".to_owned()]).unwrap();
    client_params
        .extended_key_usages
        .push(ExtendedKeyUsagePurpose::ClientAuth);
    let client = client_params.signed_by(&client_key, &ca, &ca_key).unwrap();
    HomeTlsFixture {
        ca: ca_der.clone(),
        server_chain: vec![CertificateDer::from(server.der().to_vec()), ca_der.clone()],
        server_key: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(server_key.serialize_der())),
        client_chain: vec![CertificateDer::from(client.der().to_vec()), ca_der],
        client_key: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(client_key.serialize_der())),
    }
}

fn home_config(fixture: &HomeTlsFixture) -> HomeConfig {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(fixture.ca.clone()).unwrap();
    let verifier: Arc<dyn ClientCertVerifier> =
        rustls::server::WebPkiClientVerifier::builder_with_provider(
            Arc::new(roots),
            Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
        )
        .build()
        .unwrap();
    HomeConfig {
        certificate_chain: fixture.server_chain.clone(),
        private_key: fixture.server_key.clone_key(),
        client_cert_verifier: verifier,
        mux_limits: MuxLimits::default(),
    }
}

struct FixedRelayJitter;

impl RelayJitter for FixedRelayJitter {
    fn sample(&self) -> f64 {
        0.5
    }
}

struct TestRelayEvents;

impl RelayEventSink for TestRelayEvents {
    fn emit(&self, _event: RelayEvent) {}
}

struct DisconnectEvents(AtomicUsize);

impl RelayEventSink for DisconnectEvents {
    fn emit(&self, event: RelayEvent) {
        if matches!(event, RelayEvent::Disconnected) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }
}

fn client_config(pin: &[u8]) -> Arc<ClientConfig> {
    Arc::new(pairing_config(pin).unwrap())
}

fn unused_outer_config() -> Arc<ClientConfig> {
    client_config(&[0xAA; 16])
}

fn epoch_secs() -> i64 {
    #[expect(
        clippy::cast_possible_wrap,
        clippy::map_unwrap_or,
        reason = "the copied test clock intentionally falls back to zero and uses the process lifetime's representable epoch range"
    )]
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0)
}

fn base64url_no_pad(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    let mut index = 0;
    while index + 3 <= input.len() {
        let chunk = ((input[index] as u32) << 16)
            | ((input[index + 1] as u32) << 8)
            | input[index + 2] as u32;
        out.push(TABLE[((chunk >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((chunk >> 12) & 0x3F) as usize] as char);
        out.push(TABLE[((chunk >> 6) & 0x3F) as usize] as char);
        out.push(TABLE[(chunk & 0x3F) as usize] as char);
        index += 3;
    }
    match input.len() - index {
        1 => {
            let chunk = (input[index] as u32) << 16;
            out.push(TABLE[((chunk >> 18) & 0x3F) as usize] as char);
            out.push(TABLE[((chunk >> 12) & 0x3F) as usize] as char);
        }
        2 => {
            let chunk = ((input[index] as u32) << 16) | ((input[index + 1] as u32) << 8);
            out.push(TABLE[((chunk >> 18) & 0x3F) as usize] as char);
            out.push(TABLE[((chunk >> 12) & 0x3F) as usize] as char);
            out.push(TABLE[((chunk >> 6) & 0x3F) as usize] as char);
        }
        _ => {}
    }
    out
}

fn mint_jwt(iat: i64, exp: i64) -> String {
    let payload = serde_json::json!({"iss":"relay.test","sub":"device:legacy",
        "aud":"spl-relay","scope":"session.dial","instance_id":INSTANCE_ID,
        "device_fp":format!("sha256:{}", "a".repeat(64)),"jti":"legacy","iat":iat,"exp":exp})
    .to_string();
    format!(
        "{}.{}.sig",
        base64url_no_pad(b"{}"),
        base64url_no_pad(payload.as_bytes())
    )
}

fn relay_credential(
    pin: Vec<u8>,
    lan_port: u16,
    relay_origin: String,
    token: String,
) -> Credential {
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let params = CertificateParams::new(vec!["transport.test".to_string()]).unwrap();
    let cert = params.self_signed(&key).unwrap();
    let expires_at = spl_core::jwt::decode_unverified_claims(&token).map(|claims| claims.exp);
    Credential {
        client_key_pem: key.serialize_pem(),
        client_cert_pem: cert.pem(),
        ca_chain_pem: vec![cert.pem()],
        ca_fp_prefix: pin,
        instance_id: INSTANCE_ID.into(),
        home_label: "Home".into(),
        endpoints: vec![EndpointAddr {
            host: "127.0.0.1".into(),
            port: lan_port,
        }],
        home_attestation: None,
        local_endpoints: None,
        relay_origin: Some(relay_origin),
        device_token: Some(token),
        device_token_expires_at: expires_at,
    }
}

fn transport_client(
    credential: Credential,
    token_persist: Option<TokenPersistHook>,
) -> TransportClient {
    TransportClient::new(credential, token_persist).unwrap()
}

struct TestOpener {
    client: Arc<TransportClient>,
}

impl CarrierOpener for TestOpener {
    fn proxy_headers(
        &self,
        upstream_headers: &[(String, String)],
    ) -> Result<Vec<(String, String)>, TransportError> {
        let mut headers = upstream_headers.to_vec();
        headers.push(("x-test-observer".into(), "test-key".into()));
        headers.push(("x-test-protocol".into(), "2".into()));
        Ok(headers)
    }

    fn dial_carrier(
        &self,
    ) -> Pin<Box<dyn Future<Output = Result<DialedCarrier, TransportError>> + Send + '_>> {
        Box::pin(self.client.dial_carrier())
    }
}

fn neutral_bridge_names() -> BridgeNames {
    BridgeNames {
        capability_cookie_name: TEST_CAP_COOKIE_NAME.into(),
        upstream_cookie_prefix: "test_j_".into(),
        observer_header_name: "x-test-observer".into(),
        protocol_version_header_name: "x-test-protocol".into(),
    }
}

async fn start_relay_bridge(
    credential: Credential,
    token_persist: Option<TokenPersistHook>,
) -> journal_bridge::JournalBridgeHandle {
    let client = Arc::new(transport_client(credential, token_persist));
    journal_bridge::start(JournalBridgeConfig {
        opener: Arc::new(TestOpener { client }),
        bridge_names: neutral_bridge_names(),
        endpoint_hosts: vec!["127.0.0.1".into()],
        policy: BridgePolicy::default(),
    })
    .await
    .unwrap()
}

fn capability_from(handle: &journal_bridge::JournalBridgeHandle) -> String {
    handle
        .capability_cookie()
        .expect("default bridge has capability")
        .split(';')
        .next()
        .and_then(|pair| pair.split_once('='))
        .map(|(_, cap)| cap.to_string())
        .unwrap()
}

fn loopback_host(port: u16) -> String {
    format!("127.0.0.1:{port}")
}

fn cap_cookie(cap: &str) -> String {
    format!("{TEST_CAP_COOKIE_NAME}={cap}")
}

async fn raw_bridge_request(port: u16, target: &str, cap: &str) -> Vec<u8> {
    raw_bridge_request_with_method(port, "GET", target, cap, &[]).await
}

async fn raw_bridge_request_with_method(
    port: u16,
    method: &str,
    target: &str,
    cap: &str,
    body: &[u8],
) -> Vec<u8> {
    let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let request = format!(
        "{method} {target} HTTP/1.1\r\nHost: {}\r\nCookie: {}\r\nContent-Length: {}\r\n\r\n",
        loopback_host(port),
        cap_cookie(cap),
        body.len()
    );
    stream.write_all(request.as_bytes()).await.unwrap();
    stream.write_all(body).await.unwrap();
    stream.flush().await.unwrap();
    let mut response = Vec::new();
    stream.read_to_end(&mut response).await.unwrap();
    response
}

fn response_text(response: &[u8]) -> String {
    String::from_utf8_lossy(response).into_owned()
}

fn response_status(response: &[u8]) -> u16 {
    response_text(response)
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap()
}

fn response_body(response: &[u8]) -> String {
    response_text(response)
        .split_once("\r\n\r\n")
        .map(|(_, body)| body.to_string())
        .unwrap()
}

#[derive(Clone)]
struct CapturingSubscriber {
    lines: Arc<Mutex<Vec<String>>>,
}

impl tracing::Subscriber for CapturingSubscriber {
    fn enabled(&self, metadata: &tracing::Metadata<'_>) -> bool {
        metadata.target() == "journal_bridge"
    }

    fn new_span(&self, _span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }

    fn record(&self, _span: &tracing::span::Id, _values: &tracing::span::Record<'_>) {}

    fn record_follows_from(&self, _span: &tracing::span::Id, _follows: &tracing::span::Id) {}

    fn event(&self, event: &tracing::Event<'_>) {
        if !self.enabled(event.metadata()) {
            return;
        }
        let mut visitor = LogVisitor::default();
        event.record(&mut visitor);
        self.lines.lock().unwrap().push(visitor.line);
    }

    fn enter(&self, _span: &tracing::span::Id) {}

    fn exit(&self, _span: &tracing::span::Id) {}
}

#[derive(Default)]
struct LogVisitor {
    line: String,
}

impl LogVisitor {
    fn field(&mut self, name: &str, value: impl std::fmt::Display) {
        if !self.line.is_empty() {
            self.line.push(' ');
        }
        self.line.push_str(name);
        self.line.push('=');
        self.line.push_str(&value.to_string());
    }
}

impl tracing::field::Visit for LogVisitor {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        self.field(field.name(), format!("{value:?}"));
    }

    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
        self.field(field.name(), value);
    }

    fn record_u64(&mut self, field: &tracing::field::Field, value: u64) {
        self.field(field.name(), value);
    }

    fn record_i64(&mut self, field: &tracing::field::Field, value: i64) {
        self.field(field.name(), value);
    }

    fn record_bool(&mut self, field: &tracing::field::Field, value: bool) {
        self.field(field.name(), value);
    }
}

async fn pump_ws(
    ws: WebSocketStream<TcpStream>,
    relay_side: DuplexStream,
    capture_first_inbound: Option<Arc<Mutex<Vec<u8>>>>,
) -> io::Result<()> {
    let (mut ws_sink, mut ws_stream) = ws.split();
    let (mut relay_read, mut relay_write) = tokio::io::split(relay_side);

    let to_inner = async move {
        while let Some(message) = ws_stream.next().await {
            match message.map_err(|_| {
                io::Error::new(io::ErrorKind::BrokenPipe, "relay websocket receive failed")
            })? {
                Message::Binary(bytes) => {
                    if let Some(capture) = &capture_first_inbound {
                        let mut guard = capture.lock().unwrap();
                        if guard.is_empty() {
                            guard.extend_from_slice(&bytes);
                        }
                    }
                    relay_write.write_all(&bytes).await?;
                    relay_write.flush().await?;
                }
                Message::Close(_) => {
                    let _ = relay_write.shutdown().await;
                    return Ok(());
                }
                Message::Ping(_) | Message::Pong(_) => {}
                Message::Text(_) | Message::Frame(_) => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "relay tunnel received non-binary message",
                    ));
                }
            }
        }
        Ok(())
    };

    let to_ws = async move {
        let mut buf = [0u8; 512];
        loop {
            let n = relay_read.read(&mut buf).await?;
            if n == 0 {
                let _ = ws_sink.close().await;
                return Ok(());
            }
            ws_sink
                .send(Message::Binary(buf[..n].to_vec().into()))
                .await
                .map_err(|_| {
                    io::Error::new(io::ErrorKind::BrokenPipe, "relay websocket send failed")
                })?;
        }
    };

    tokio::select! {
        result = to_inner => result,
        result = to_ws => result,
    }
}

async fn pump_ws_large_response_frames(
    ws: WebSocketStream<TcpStream>,
    relay_side: DuplexStream,
    large_response_mode: Arc<AtomicBool>,
    sent_frame_sizes: Arc<Mutex<Vec<usize>>>,
) -> io::Result<()> {
    let (mut ws_sink, mut ws_stream) = ws.split();
    let (mut relay_read, mut relay_write) = tokio::io::split(relay_side);

    let to_inner = async move {
        while let Some(message) = ws_stream.next().await {
            match message.map_err(|_| {
                io::Error::new(io::ErrorKind::BrokenPipe, "relay websocket receive failed")
            })? {
                Message::Binary(bytes) => {
                    relay_write.write_all(&bytes).await?;
                    relay_write.flush().await?;
                }
                Message::Close(_) => {
                    let _ = relay_write.shutdown().await;
                    return Ok(());
                }
                Message::Ping(_) | Message::Pong(_) => {}
                Message::Text(_) | Message::Frame(_) => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "relay tunnel received non-binary message",
                    ));
                }
            }
        }
        Ok(())
    };

    let to_ws = async move {
        let mut buf = vec![0u8; LARGE_WS_FRAME_BYTES];
        let mut pending = Vec::new();
        loop {
            let n = relay_read.read(&mut buf).await?;
            if n == 0 {
                if !pending.is_empty() {
                    let frame = std::mem::take(&mut pending);
                    sent_frame_sizes.lock().unwrap().push(frame.len());
                    ws_sink
                        .send(Message::Binary(frame.into()))
                        .await
                        .map_err(|_| {
                            io::Error::new(io::ErrorKind::BrokenPipe, "relay websocket send failed")
                        })?;
                }
                let _ = ws_sink.close().await;
                return Ok(());
            }

            if !large_response_mode.load(Ordering::SeqCst) {
                ws_sink
                    .send(Message::Binary(buf[..n].to_vec().into()))
                    .await
                    .map_err(|_| {
                        io::Error::new(io::ErrorKind::BrokenPipe, "relay websocket send failed")
                    })?;
                continue;
            }

            pending.extend_from_slice(&buf[..n]);
            if pending.len() >= LARGE_WS_FRAME_BYTES {
                let frame = std::mem::take(&mut pending);
                sent_frame_sizes.lock().unwrap().push(frame.len());
                ws_sink
                    .send(Message::Binary(frame.into()))
                    .await
                    .map_err(|_| {
                        io::Error::new(io::ErrorKind::BrokenPipe, "relay websocket send failed")
                    })?;
            }
        }
    };

    tokio::select! {
        result = to_inner => result,
        result = to_ws => result,
    }
}

async fn accept_relay_stream(
    listener: TcpListener,
    capture_first_inbound: Option<Arc<Mutex<Vec<u8>>>>,
    duplex_capacity: usize,
) -> DuplexStream {
    let (tcp, _) = listener.accept().await.unwrap();
    let ws = accept_async(tcp).await.unwrap();
    let (relay_side, server_side) = tokio::io::duplex(duplex_capacity);
    tokio::spawn(async move {
        let _ = pump_ws(ws, relay_side, capture_first_inbound).await;
    });
    server_side
}

async fn accept_relay_stream_large_response_frames(
    listener: TcpListener,
    large_response_mode: Arc<AtomicBool>,
    sent_frame_sizes: Arc<Mutex<Vec<usize>>>,
) -> DuplexStream {
    let (tcp, _) = listener.accept().await.unwrap();
    let ws = accept_async(tcp).await.unwrap();
    let (relay_side, server_side) = tokio::io::duplex(LARGE_RESPONSE_BYTES);
    tokio::spawn(async move {
        let _ =
            pump_ws_large_response_frames(ws, relay_side, large_response_mode, sent_frame_sizes)
                .await;
    });
    server_side
}

async fn serve_stream_response<S>(
    stream: S,
    acceptor: TlsAcceptor,
    status: &'static str,
    body: &'static [u8],
) -> Vec<u8>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut tls = acceptor.accept(stream).await.unwrap();

    let mut decoder = FrameDecoder::new();
    let mut request = Vec::new();
    let mut stream_id = 1u32;
    let mut closed = false;
    #[expect(
        clippy::cast_possible_wrap,
        reason = "the protocol window constant is fixed well within i64"
    )]
    let mut recv_credit: i64 = INITIAL_WINDOW as i64;
    let mut unacked: i64 = 0;
    let mut buf = [0u8; 4096];
    while !closed {
        let n = tls.read(&mut buf).await.unwrap();
        if n == 0 {
            break;
        }
        decoder.feed(&buf[..n]);
        for frame in decoder.drain().unwrap() {
            stream_id = frame.stream_id;
            if frame.flags & FLAG_DATA != 0 {
                #[expect(
                    clippy::cast_possible_wrap,
                    reason = "the bounded test frame payload is well within i64"
                )]
                let len = frame.payload.len() as i64;
                if len > recv_credit {
                    let reset = Frame::new(stream_id, FLAG_RESET, vec![RESET_FLOW_CONTROL_ERROR]);
                    tls.write_all(&reset.encode().unwrap()).await.unwrap();
                    tls.flush().await.unwrap();
                    return request;
                }
                recv_credit -= len;
                unacked += len;
                request.extend_from_slice(&frame.payload);
                #[expect(
                    clippy::cast_possible_wrap,
                    reason = "the protocol window constant is fixed well within i64"
                )]
                if unacked >= (INITIAL_WINDOW as i64) / 2 {
                    #[expect(
                        clippy::cast_sign_loss,
                        reason = "the nonnegative threshold keeps the grant within the protocol's u32 window"
                    )]
                    let grant = unacked as u32;
                    recv_credit += unacked;
                    unacked = 0;
                    let window = Frame::new(stream_id, FLAG_WINDOW, grant.to_be_bytes().to_vec());
                    tls.write_all(&window.encode().unwrap()).await.unwrap();
                    tls.flush().await.unwrap();
                }
            }
            if frame.flags & FLAG_CLOSE != 0 {
                closed = true;
            }
        }
    }

    let response = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
        body.len(),
        String::from_utf8_lossy(body)
    );
    let frame = Frame::new(stream_id, FLAG_DATA | FLAG_CLOSE, response.into_bytes());
    tls.write_all(&frame.encode().unwrap()).await.unwrap();
    tls.flush().await.unwrap();
    let _ = tls.shutdown().await;
    request
}

async fn serve_stream_large_response<S>(
    stream: S,
    acceptor: TlsAcceptor,
    body: Vec<u8>,
    large_response_mode: Arc<AtomicBool>,
) -> Vec<u8>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut tls = acceptor.accept(stream).await.unwrap();

    let mut decoder = FrameDecoder::new();
    let mut request = Vec::new();
    let mut stream_id = 1u32;
    let mut closed = false;
    let mut buf = [0u8; 4096];
    while !closed {
        let n = tls.read(&mut buf).await.unwrap();
        if n == 0 {
            break;
        }
        decoder.feed(&buf[..n]);
        for frame in decoder.drain().unwrap() {
            stream_id = frame.stream_id;
            if frame.flags & FLAG_DATA != 0 {
                request.extend_from_slice(&frame.payload);
            }
            if frame.flags & FLAG_CLOSE != 0 {
                closed = true;
            }
        }
    }

    let mut response = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\n\r\n",
        body.len()
    )
    .into_bytes();
    response.extend_from_slice(&body);
    let frame = Frame::new(stream_id, FLAG_DATA | FLAG_CLOSE, response);
    large_response_mode.store(true, Ordering::SeqCst);
    tls.write_all(&frame.encode().unwrap()).await.unwrap();
    tls.flush().await.unwrap();
    let _ = tls.shutdown().await;
    request
}

async fn serve_stream_with_flow_control<S>(stream: S, acceptor: TlsAcceptor) -> Vec<u8>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut tls = acceptor.accept(stream).await.unwrap();

    let mut decoder = FrameDecoder::new();
    let mut request = Vec::new();
    let mut stream_id = 1u32;
    let mut closed = false;
    #[expect(
        clippy::cast_possible_wrap,
        reason = "the protocol window constant is fixed well within i64"
    )]
    let mut recv_credit: i64 = INITIAL_WINDOW as i64;
    let mut unacked: i64 = 0;
    let mut buf = [0u8; 16 * 1024];
    while !closed {
        let n = tls.read(&mut buf).await.unwrap();
        if n == 0 {
            break;
        }
        decoder.feed(&buf[..n]);
        for frame in decoder.drain().unwrap() {
            stream_id = frame.stream_id;
            if frame.flags & FLAG_DATA != 0 {
                #[expect(
                    clippy::cast_possible_wrap,
                    reason = "the bounded test frame payload is well within i64"
                )]
                let len = frame.payload.len() as i64;
                if len > recv_credit {
                    let reset = Frame::new(stream_id, FLAG_RESET, vec![RESET_FLOW_CONTROL_ERROR]);
                    tls.write_all(&reset.encode().unwrap()).await.unwrap();
                    tls.flush().await.unwrap();
                    return request;
                }
                recv_credit -= len;
                unacked += len;
                request.extend_from_slice(&frame.payload);
                #[expect(
                    clippy::cast_possible_wrap,
                    reason = "the protocol window constant is fixed well within i64"
                )]
                if unacked >= (INITIAL_WINDOW as i64) / 2 {
                    #[expect(
                        clippy::cast_sign_loss,
                        reason = "the preceding nonnegative threshold guarantees this grant fits the protocol's u32 window"
                    )]
                    let grant = unacked as u32;
                    recv_credit += unacked;
                    unacked = 0;
                    let window = Frame::new(stream_id, FLAG_WINDOW, grant.to_be_bytes().to_vec());
                    tls.write_all(&window.encode().unwrap()).await.unwrap();
                    tls.flush().await.unwrap();
                }
            }
            if frame.flags & FLAG_CLOSE != 0 {
                closed = true;
            }
        }
    }

    let body = b"{\"status\":\"accepted\"}";
    let response = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
        body.len(),
        String::from_utf8_lossy(body)
    );
    let frame = Frame::new(stream_id, FLAG_DATA | FLAG_CLOSE, response.into_bytes());
    tls.write_all(&frame.encode().unwrap()).await.unwrap();
    tls.flush().await.unwrap();
    let _ = tls.shutdown().await;
    request
}

async fn spawn_response_relay(
    acceptor: TlsAcceptor,
    status: &'static str,
    body: &'static [u8],
    capture_first_inbound: Option<Arc<Mutex<Vec<u8>>>>,
    duplex_capacity: usize,
) -> (String, JoinHandle<Vec<u8>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let task = tokio::spawn(async move {
        let stream = accept_relay_stream(listener, capture_first_inbound, duplex_capacity).await;
        serve_stream_response(stream, acceptor, status, body).await
    });
    (origin, task)
}

async fn spawn_flow_relay(acceptor: TlsAcceptor) -> (String, JoinHandle<Vec<u8>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    #[expect(
        clippy::large_futures,
        reason = "the copied transport future keeps its established stack layout; this site goes red if a later refactor shrinks it"
    )]
    let task = tokio::spawn(async move {
        let stream = accept_relay_stream(listener, None, 1024).await;
        serve_stream_with_flow_control(stream, acceptor).await
    });
    (origin, task)
}

async fn spawn_large_response_relay(
    acceptor: TlsAcceptor,
    body: Vec<u8>,
) -> (String, JoinHandle<Vec<u8>>, Arc<Mutex<Vec<usize>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let large_response_mode = Arc::new(AtomicBool::new(false));
    let sent_frame_sizes = Arc::new(Mutex::new(Vec::new()));
    let task = tokio::spawn({
        let large_response_mode = large_response_mode.clone();
        let sent_frame_sizes = sent_frame_sizes.clone();
        async move {
            let stream = accept_relay_stream_large_response_frames(
                listener,
                large_response_mode.clone(),
                sent_frame_sizes,
            )
            .await;
            serve_stream_large_response(stream, acceptor, body, large_response_mode).await
        }
    });
    (origin, task, sent_frame_sizes)
}

fn tls_pair_with_pin() -> (Vec<u8>, TlsAcceptor) {
    let (cert, key) = self_signed();
    let pin = spl_core::ca::sha256(cert.as_ref())[..16].to_vec();
    let acceptor = TlsAcceptor::from(Arc::new(server_config(cert, key)));
    (pin, acceptor)
}

fn tls_pair() -> (Arc<ClientConfig>, TlsAcceptor) {
    let (pin, acceptor) = tls_pair_with_pin();
    (client_config(&pin), acceptor)
}

fn assert_relay_error<T>(result: Result<T, TransportError>, expected: RelayError) {
    match result {
        Err(TransportError::Relay(actual)) => assert_eq!(actual, expected),
        Err(other) => panic!("expected relay error {expected:?}, got {other:?}"),
        Ok(_) => panic!("expected relay error {expected:?}, got success"),
    }
}

#[derive(Clone)]
enum CombinedWsMode {
    AcceptAny,
    ServeStatus(&'static str, &'static [u8]),
    FreshOnly,
    AlwaysUnauthorized,
    Close(u16),
    UpgradeReject(u16),
    InnerAlert(u8),
    ForwardRefusal,
    DropAfterInnerRead,
    DropOnceAfterInnerRead(Arc<AtomicBool>),
}

struct CombinedRelayState {
    acceptor: TlsAcceptor,
    mode: CombinedWsMode,
    fresh_token: String,
    tcp_accepts: AtomicUsize,
    ws_dials: AtomicUsize,
    refreshes: AtomicUsize,
    auth_headers: Mutex<Vec<String>>,
    inner_requests: Mutex<Vec<Vec<u8>>>,
}

struct CombinedRelay {
    origin: String,
    state: Arc<CombinedRelayState>,
    task: JoinHandle<()>,
}

impl CombinedRelay {
    fn abort(&self) {
        self.task.abort();
    }
}

async fn spawn_combined_relay(
    acceptor: TlsAcceptor,
    mode: CombinedWsMode,
    fresh_token: String,
) -> CombinedRelay {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let state = Arc::new(CombinedRelayState {
        acceptor,
        mode,
        fresh_token,
        tcp_accepts: AtomicUsize::new(0),
        ws_dials: AtomicUsize::new(0),
        refreshes: AtomicUsize::new(0),
        auth_headers: Mutex::new(Vec::new()),
        inner_requests: Mutex::new(Vec::new()),
    });
    let task = tokio::spawn({
        let state = state.clone();
        async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    break;
                };
                state.tcp_accepts.fetch_add(1, Ordering::SeqCst);
                let state = state.clone();
                tokio::spawn(async move {
                    let _ = handle_combined_connection(tcp, state).await;
                });
            }
        }
    });
    CombinedRelay {
        origin,
        state,
        task,
    }
}

async fn handle_combined_connection(
    tcp: TcpStream,
    state: Arc<CombinedRelayState>,
) -> io::Result<()> {
    let mut peek = [0u8; 512];
    let n = tcp.peek(&mut peek).await?;
    if String::from_utf8_lossy(&peek[..n]).starts_with("GET ") {
        handle_combined_ws(tcp, state).await
    } else {
        handle_combined_http(tcp, state).await
    }
}

#[allow(
    clippy::result_large_err,
    reason = "the copied relay harness must return tungstenite's full upgrade rejection response"
)]
#[expect(
    clippy::too_many_lines,
    reason = "the copied combined relay handler keeps the upgrade and close-mode harness in one readable state machine"
)]
async fn handle_combined_ws(tcp: TcpStream, state: Arc<CombinedRelayState>) -> io::Result<()> {
    let seen_auth = Arc::new(Mutex::new(String::new()));
    let seen_auth_for_cb = seen_auth.clone();
    let state_for_cb = state.clone();
    let mode = state.mode.clone();
    let mode_for_cb = mode.clone();
    #[expect(
        clippy::assigning_clones,
        reason = "the harness intentionally retains one authorization value and records a second owned copy"
    )]
    let result = accept_hdr_async(tcp, move |request: &Request, response: Response| {
        state_for_cb.ws_dials.fetch_add(1, Ordering::SeqCst);
        #[expect(
            clippy::map_unwrap_or,
            reason = "the copied relay harness keeps the optional query test explicit"
        )]
        let path_ok = request.uri().path() == "/session/dial"
            && request
                .uri()
                .query()
                .map(|query| query.contains(INSTANCE_ID))
                .unwrap_or(false);
        let auth = request
            .headers()
            .get("authorization")
            .and_then(|value| value.to_str().ok())
            .unwrap_or("")
            .to_string();
        *seen_auth_for_cb.lock().unwrap() = auth.clone();
        state_for_cb.auth_headers.lock().unwrap().push(auth);
        if !path_ok {
            let response: ErrorResponse = tokio_tungstenite::tungstenite::http::Response::builder()
                .status(400)
                .body(Some("bad path".to_string()))
                .unwrap();
            return Err(response);
        }
        if let CombinedWsMode::UpgradeReject(status) = mode_for_cb {
            let response: ErrorResponse = tokio_tungstenite::tungstenite::http::Response::builder()
                .status(status)
                .body(Some("rejected".to_string()))
                .unwrap();
            return Err(response);
        }
        Ok(response)
    })
    .await;

    #[expect(
        clippy::manual_let_else,
        reason = "the copied match keeps the successful WebSocket binding beside the early-return harness path"
    )]
    let mut ws = match result {
        Ok(ws) => ws,
        Err(_) => return Ok(()),
    };
    match &mode {
        CombinedWsMode::AcceptAny
        | CombinedWsMode::ServeStatus(_, _)
        | CombinedWsMode::ForwardRefusal
        | CombinedWsMode::InnerAlert(_)
        | CombinedWsMode::DropAfterInnerRead
        | CombinedWsMode::DropOnceAfterInnerRead(_) => {}
        CombinedWsMode::FreshOnly => {
            let expected = format!("Bearer {}", state.fresh_token);
            if *seen_auth.lock().unwrap() != expected {
                ws.send(Message::Close(Some(CloseFrame {
                    code: CloseCode::from(4401),
                    reason: "".into(),
                })))
                .await
                .map_err(io::Error::other)?;
                return Ok(());
            }
        }
        CombinedWsMode::AlwaysUnauthorized => {
            ws.send(Message::Close(Some(CloseFrame {
                code: CloseCode::from(4401),
                reason: "".into(),
            })))
            .await
            .map_err(io::Error::other)?;
            return Ok(());
        }
        CombinedWsMode::Close(code) => {
            ws.send(Message::Close(Some(CloseFrame {
                code: CloseCode::from(*code),
                reason: "".into(),
            })))
            .await
            .map_err(io::Error::other)?;
            return Ok(());
        }
        CombinedWsMode::UpgradeReject(_) => return Ok(()),
    }

    let (relay_side, server_side) = tokio::io::duplex(4096);
    tokio::spawn(async move {
        let _ = pump_ws(ws, relay_side, None).await;
    });
    if let CombinedWsMode::ForwardRefusal = mode {
        let mut server_side = server_side;
        if state.acceptor.accept(&mut server_side).await.is_ok() {
            return Err(io::Error::other("expected a refused handshake"));
        }
        // Keep the opaque relay alive until the peer receives the actual
        // alert. Dropping the duplex here lets a concurrent upload cancel
        // the reverse pump with a broken pipe before it forwards the alert.
        let _ = tokio::time::timeout(
            Duration::from_secs(5),
            tokio::io::copy(&mut server_side, &mut tokio::io::sink()),
        )
        .await;
        return Ok(());
    }
    if let CombinedWsMode::InnerAlert(description) = mode {
        let mut server_side = server_side;
        let mut header = [0u8; 5];
        server_side.read_exact(&mut header).await?;
        let mut hello = vec![0u8; u16::from_be_bytes([header[3], header[4]]) as usize];
        server_side.read_exact(&mut hello).await?;
        server_side
            .write_all(&[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, description])
            .await?;
        server_side.flush().await?;
        return Ok(());
    }
    if let CombinedWsMode::DropAfterInnerRead = mode {
        let mut tls = state.acceptor.accept(server_side).await?;
        let mut buf = [0u8; 1024];
        let _ = tls.read(&mut buf).await?;
        return Ok(());
    }
    if let CombinedWsMode::DropOnceAfterInnerRead(dropped) = mode {
        let mut tls = state.acceptor.accept(server_side).await?;
        let mut buf = [0u8; 1024];
        let _ = tls.read(&mut buf).await?;
        if !dropped.swap(true, Ordering::SeqCst) {
            return Ok(());
        }
        let resp = b"HTTP/1.1 200 OK\r\nContent-Length: 15\r\n\r\n{\"status\":\"ok\"}";
        let frame = Frame::new(1, FLAG_DATA | FLAG_CLOSE, resp.to_vec());
        tls.write_all(&frame.encode().unwrap()).await?;
        tls.flush().await?;
        let _ = tls.shutdown().await;
        return Ok(());
    }
    let (status_line, resp_body): (&str, &[u8]) = match &mode {
        CombinedWsMode::ServeStatus(status, body) => (*status, *body),
        _ => ("200 OK", b"{\"status\":\"ok\"}"),
    };
    let request =
        serve_stream_response(server_side, state.acceptor.clone(), status_line, resp_body).await;
    state.inner_requests.lock().unwrap().push(request);
    Ok(())
}

async fn handle_combined_http(
    mut tcp: TcpStream,
    state: Arc<CombinedRelayState>,
) -> io::Result<()> {
    let raw = read_http_request(&mut tcp).await?;
    let text = String::from_utf8_lossy(&raw);
    let path = text
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .unwrap_or("/");
    if path == "/token/refresh" {
        state.refreshes.fetch_add(1, Ordering::SeqCst);
        write_json(
            &mut tcp,
            200,
            json!({
                "device_token": state.fresh_token,
            }),
        )
        .await?;
    } else {
        write_json(&mut tcp, 404, json!({"error":"not_found"})).await?;
    }
    let _ = tcp.shutdown().await;
    Ok(())
}

async fn read_http_request<S>(stream: &mut S) -> io::Result<Vec<u8>>
where
    S: AsyncRead + Unpin,
{
    let mut raw = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        let n = stream.read(&mut buf).await?;
        if n == 0 {
            return Ok(raw);
        }
        raw.extend_from_slice(&buf[..n]);
        if request_complete(&raw) {
            return Ok(raw);
        }
    }
}

fn request_complete(raw: &[u8]) -> bool {
    let Some(split) = raw.windows(4).position(|window| window == b"\r\n\r\n") else {
        return false;
    };
    let head = String::from_utf8_lossy(&raw[..split]);
    let len = head
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.eq_ignore_ascii_case("content-length")
                .then(|| value.trim().parse::<usize>().ok())
                .flatten()
        })
        .unwrap_or(0);
    raw.len() >= split + 4 + len
}

async fn write_json<S>(stream: &mut S, status: u16, body: serde_json::Value) -> io::Result<()>
where
    S: AsyncWrite + Unpin,
{
    let body = body.to_string();
    let reason = if status == 200 { "OK" } else { "ERR" };
    let response = format!(
        "HTTP/1.1 {status} {reason}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(response.as_bytes()).await?;
    stream.flush().await
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && haystack
            .windows(needle.len())
            .any(|window| window == needle)
}

fn deterministic_bytes(len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| ((i.wrapping_mul(31) + (i / 7)) % 251) as u8)
        .collect()
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "the cycle assertion keeps the relay, mobile, and loopback milestones in one ordered test"
)]
#[allow(
    clippy::result_large_err,
    reason = "the WebSocket upgrade callbacks use tungstenite's required full rejection response type"
)]
async fn home_relay_attachment_forwards_bytes_and_observes_stream_close() {
    let relay_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let relay_origin = format!("http://{}", relay_listener.local_addr().unwrap());
    let app_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let app_port = app_listener.local_addr().unwrap().port();
    let (app_received_sender, app_received_receiver) = tokio::sync::oneshot::channel();
    let (close_sender, close_receiver) = tokio::sync::oneshot::channel();
    let app = tokio::spawn(async move {
        let (mut socket, _) = tokio::time::timeout(Duration::from_secs(1), app_listener.accept())
            .await
            .expect("relay pipe must dial the app")
            .unwrap();
        let mut request = [0_u8; 5];
        socket.read_exact(&mut request).await.unwrap();
        assert_eq!(request, *b"hello");
        app_received_sender.send(()).unwrap();
        socket.write_all(b"world").await.unwrap();
        close_receiver
            .await
            .expect("test must request app teardown after observing reply");
        socket.shutdown().await.unwrap();
    });
    let (mobile_sender, mobile_receiver) = tokio::sync::oneshot::channel();
    let relay = tokio::spawn(async move {
        let (listen_tcp, _) = relay_listener.accept().await.unwrap();
        let mut listen = accept_hdr_async(listen_tcp, |request: &Request, response: Response| {
            assert_eq!(request.uri().path(), "/session/listen");
            assert_eq!(
                request.headers().get("authorization").unwrap(),
                "Bearer test-service-token"
            );
            Ok(response)
        })
        .await
        .unwrap();
        listen
            .send(Message::Text(
                r#"{"type":"incoming","tunnel_id":"test-tunnel"}"#.into(),
            ))
            .await
            .unwrap();
        let (tunnel_tcp, _) = relay_listener.accept().await.unwrap();
        let tunnel = accept_hdr_async(tunnel_tcp, |request: &Request, response: Response| {
            assert_eq!(request.uri().path(), "/tunnel/test-tunnel");
            assert_eq!(
                request.headers().get("authorization").unwrap(),
                "Bearer test-service-token"
            );
            Ok(response)
        })
        .await
        .unwrap();
        let (relay_side, mobile_side) = tokio::io::duplex(2 * 1024 * 1024);
        mobile_sender.send(mobile_side).unwrap();
        let _ = pump_ws(tunnel, relay_side, None).await;
        let _ = listen.next().await;
    });
    let fixture = home_tls_fixture();
    let client = HomeRelayClient::new(HomeRelayClientConfig {
        relay_origin,
        service_token: ServiceToken::new("test-service-token".into()),
        home_config: home_config(&fixture),
        app_port,
        dispatch_read_deadline: Duration::from_secs(1),
        admission_ceiling: std::num::NonZeroUsize::new(1).unwrap(),
        jitter: Arc::new(FixedRelayJitter),
        events: Arc::new(TestRelayEvents),
    });
    let running = tokio::spawn({
        let client = client.clone();
        async move { client.run().await }
    });
    let mobile_io = tokio::time::timeout(Duration::from_secs(1), mobile_receiver)
        .await
        .expect("home must open the signaled tunnel")
        .unwrap();
    let config = mtls_config(
        &spl_core::ca::sha256(fixture.ca.as_ref())[..16],
        fixture.client_chain,
        fixture.client_key,
    )
    .unwrap();
    let mut mobile = TlsConnector::from(Arc::new(config))
        .connect(ServerName::try_from("spl.local").unwrap(), mobile_io)
        .await
        .unwrap();
    mobile
        .write_all(
            &Frame::new(1, FLAG_OPEN | FLAG_DATA, b"hello".to_vec())
                .encode()
                .unwrap(),
        )
        .await
        .unwrap();
    mobile.flush().await.unwrap();
    tokio::time::timeout(Duration::from_secs(1), app_received_receiver)
        .await
        .expect("tunnel bytes must reach the loopback app")
        .unwrap();
    let mut decoder = FrameDecoder::new();
    let mut buffer = [0_u8; 4096];
    let mut saw_reply = false;
    while !saw_reply {
        let count = tokio::time::timeout(Duration::from_secs(1), mobile.read(&mut buffer))
            .await
            .expect("full relay cycle must not stall")
            .unwrap();
        decoder.feed(&buffer[..count]);
        for frame in decoder.drain().unwrap() {
            saw_reply |= frame.payload == b"world";
        }
    }
    assert!(
        saw_reply,
        "mobile must receive loopback reply through relay"
    );
    close_sender.send(()).unwrap();
    let saw_close = tokio::time::timeout(Duration::from_secs(1), async {
        loop {
            let count = mobile.read(&mut buffer).await.unwrap();
            decoder.feed(&buffer[..count]);
            if decoder
                .drain()
                .unwrap()
                .into_iter()
                .any(|frame| frame.flags == FLAG_CLOSE)
            {
                return;
            }
        }
    })
    .await
    .is_ok();
    assert!(
        saw_close,
        "mobile must observe stream close after app teardown"
    );
    app.await.unwrap();
    client.stop().await;
    running.abort();
    relay.abort();
}

// Protocol: `.proto-ref/session.md` § 7. A home relay client that refuses a device must deliver
// the refusal through the tunnel. Falsified by dropping the refused carrier at once: the alert is
// still queued in the unflushed tunnel socket, and the dialer sees the tunnel close with no alert.
#[tokio::test]
async fn home_relay_delivers_its_refusal_to_the_dialer() {
    let relay_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let relay_origin = format!("http://{}", relay_listener.local_addr().unwrap());
    let (mobile_sender, mobile_receiver) = tokio::sync::oneshot::channel();
    let relay = tokio::spawn(async move {
        let (listen_tcp, _) = relay_listener.accept().await.unwrap();
        let mut listen = accept_async(listen_tcp).await.unwrap();
        listen
            .send(Message::Text(
                r#"{"type":"incoming","tunnel_id":"refused"}"#.into(),
            ))
            .await
            .unwrap();
        let (tunnel_tcp, _) = relay_listener.accept().await.unwrap();
        let tunnel = accept_async(tunnel_tcp).await.unwrap();
        let (relay_side, mobile_side) = tokio::io::duplex(2 * 1024 * 1024);
        mobile_sender.send(mobile_side).unwrap();
        let _ = pump_ws(tunnel, relay_side, None).await;
        let _ = listen.next().await;
    });
    let fixture = home_tls_fixture();
    let mut home = home_config(&fixture);
    home.client_cert_verifier = Arc::new(RefusingClientVerifier(
        rustls::CertificateError::ApplicationVerificationFailure,
    ));
    let client = HomeRelayClient::new(HomeRelayClientConfig {
        relay_origin,
        service_token: ServiceToken::new("test-service-token".into()),
        home_config: home,
        app_port: 1,
        dispatch_read_deadline: Duration::from_secs(1),
        admission_ceiling: std::num::NonZeroUsize::new(1).unwrap(),
        jitter: Arc::new(FixedRelayJitter),
        events: Arc::new(TestRelayEvents),
    });
    let running = tokio::spawn({
        let client = client.clone();
        async move { client.run().await }
    });
    let mobile_io = tokio::time::timeout(Duration::from_secs(1), mobile_receiver)
        .await
        .expect("home must open the signaled tunnel")
        .unwrap();
    let config = mtls_config(
        &spl_core::ca::sha256(fixture.ca.as_ref())[..16],
        fixture.client_chain,
        fixture.client_key,
    )
    .unwrap();
    let mut mobile = TlsConnector::from(Arc::new(config))
        .connect(ServerName::try_from("spl.local").unwrap(), mobile_io)
        .await
        .unwrap();
    let mut byte = [0_u8; 1];
    let verdict = tokio::time::timeout(Duration::from_secs(5), mobile.read(&mut byte))
        .await
        .expect("the dialer must hear the refusal");
    let alert = verdict.as_ref().err().and_then(|error| {
        error
            .get_ref()
            .and_then(|error| error.downcast_ref::<rustls::Error>())
            .cloned()
    });
    assert_eq!(
        alert,
        Some(rustls::Error::AlertReceived(
            rustls::AlertDescription::AccessDenied
        )),
        "{verdict:?}"
    );
    client.stop().await;
    running.abort();
    relay.abort();
}

#[tokio::test]
async fn stopped_home_relay_ignores_incoming_without_opening_a_tunnel() {
    let relay_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let relay_origin = format!("http://{}", relay_listener.local_addr().unwrap());
    let relay = tokio::spawn(async move {
        let (listen_tcp, _) = relay_listener.accept().await.unwrap();
        let mut listen = accept_async(listen_tcp).await.unwrap();
        listen
            .send(Message::Text(
                r#"{"type":"incoming","tunnel_id":"after-stop"}"#.into(),
            ))
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_millis(150), relay_listener.accept())
            .await
            .is_err()
    });
    let fixture = home_tls_fixture();
    let events = Arc::new(DisconnectEvents(AtomicUsize::new(0)));
    let client = HomeRelayClient::new(HomeRelayClientConfig {
        relay_origin,
        service_token: ServiceToken::new("test-service-token".into()),
        home_config: home_config(&fixture),
        app_port: 1,
        dispatch_read_deadline: Duration::from_secs(1),
        admission_ceiling: std::num::NonZeroUsize::new(1).unwrap(),
        jitter: Arc::new(FixedRelayJitter),
        events: events.clone(),
    });
    client.stop().await;
    assert_eq!(
        events.0.load(Ordering::SeqCst),
        1,
        "stop must announce the typed disconnect transition"
    );
    let running = tokio::spawn({
        let client = client.clone();
        async move { client.run().await }
    });
    assert!(relay.await.unwrap(), "stop must prevent the tunnel dial");
    running.abort();
}

#[allow(
    clippy::result_large_err,
    reason = "the copied relay harness must construct tungstenite's full upgrade rejection response"
)]
fn reject_upgrade(status: u16) -> impl Fn(&Request, Response) -> Result<Response, ErrorResponse> {
    move |_request: &Request, _response: Response| {
        let response: ErrorResponse = tokio_tungstenite::tungstenite::http::Response::builder()
            .status(status)
            .body(Some("rejected".to_string()))
            .unwrap();
        Err(response)
    }
}

#[tokio::test]
async fn relay_round_trips_small_body() {
    let (config, acceptor) = tls_pair();
    let (origin, server) =
        spawn_response_relay(acceptor, "200 OK", b"{\"status\":\"ok\"}", None, 4096).await;

    let response = request_once_relay(
        config,
        &origin,
        "inst-small",
        RELAY_TOKEN,
        "POST",
        "/app/observer/register",
        &[("Content-Type".to_string(), "application/json".to_string())],
        b"{\"device\":\"win\"}",
    )
    .await
    .expect("relay request should round-trip");

    assert_eq!(response.status, 200);
    assert_eq!(response.body_text(), "{\"status\":\"ok\"}");
    let received = server.await.unwrap();
    let received_text = String::from_utf8_lossy(&received);
    assert!(received_text.starts_with("POST /app/observer/register HTTP/1.1\r\n"));
    assert!(received_text.ends_with("{\"device\":\"win\"}"));
}

#[tokio::test]
async fn relay_streams_multi_mib_body_under_flow_control() {
    let (config, acceptor) = tls_pair();
    let (origin, server) = spawn_flow_relay(acceptor).await;
    let big_body = vec![0x7Cu8; INITIAL_WINDOW * 2 + INITIAL_WINDOW / 2 + 123];

    let response = request_once_relay(
        config,
        &origin,
        "inst-flow",
        RELAY_TOKEN,
        "POST",
        "/app/observer/ingest",
        &[(
            "Content-Type".to_string(),
            "application/octet-stream".to_string(),
        )],
        &big_body,
    )
    .await
    .expect("relay must preserve the windowed upload over partial byte reads");

    assert_eq!(response.status, 200);
    assert_eq!(response.body_text(), "{\"status\":\"accepted\"}");
    let received = server.await.unwrap();
    assert!(
        received.len() > INITIAL_WINDOW * 2,
        "server should receive the whole multi-MiB request, got {} bytes",
        received.len()
    );
    assert!(received.ends_with(&big_body));
}

#[tokio::test]
async fn relay_reassembles_large_response_across_partial_frames() {
    let (config, acceptor) = tls_pair();
    let expected_body = deterministic_bytes(LARGE_RESPONSE_BYTES);
    let (origin, server, sent_frame_sizes) =
        spawn_large_response_relay(acceptor, expected_body.clone()).await;

    let response = request_once_relay(
        config,
        &origin,
        "inst-large-response",
        RELAY_TOKEN,
        "GET",
        "/app/observer/large-response",
        &[],
        b"",
    )
    .await
    .expect("large relay response should round-trip");

    assert_eq!(response.status, 200);
    assert_eq!(response.body, expected_body);
    assert!(
        sent_frame_sizes
            .lock()
            .unwrap()
            .iter()
            .any(|size| *size > CARRIER_READ_BUF_BYTES),
        "test must deliver at least one inbound WS frame larger than the carrier read buffer"
    );
    let received = server.await.unwrap();
    let received_text = String::from_utf8_lossy(&received);
    assert!(received_text.starts_with("GET /app/observer/large-response HTTP/1.1\r\n"));
}

#[tokio::test]
async fn relay_is_blind_to_inner_http_and_tokens() {
    let (config, acceptor) = tls_pair();
    let captured = Arc::new(Mutex::new(Vec::new()));
    let instance_id = "instance-blind";
    let token = "blind-token-secret";
    let (origin, server) = spawn_response_relay(
        acceptor,
        "200 OK",
        b"{\"status\":\"ok\"}",
        Some(captured.clone()),
        4096,
    )
    .await;

    let response = request_once_relay(
        config,
        &origin,
        instance_id,
        token,
        "POST",
        "/app/observer/register",
        &[(TEST_OBSERVER_HEADER_NAME.into(), "observer-key".into())],
        b"{\"device\":\"win\"}",
    )
    .await
    .expect("relay request should round-trip");
    assert_eq!(response.status, 200);
    let _ = server.await.unwrap();

    let captured = captured.lock().unwrap().clone();
    assert!(captured.len() > 6, "expected a captured TLS record");
    assert_eq!(
        captured[0], 0x16,
        "first WS binary payload is a TLS handshake record"
    );
    assert_eq!(
        captured[5], 0x01,
        "first TLS handshake message is ClientHello"
    );
    assert!(!contains_bytes(&captured, b"POST"));
    assert!(!contains_bytes(&captured, token.as_bytes()));
    assert!(!contains_bytes(
        &captured,
        TEST_OBSERVER_HEADER_NAME.as_bytes()
    ));
    assert!(!contains_bytes(&captured, instance_id.as_bytes()));
}

#[tokio::test]
async fn relay_wrong_inner_pin_stays_tls_error() {
    let (cert, key) = self_signed();
    let acceptor = TlsAcceptor::from(Arc::new(server_config(cert, key)));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let _server = tokio::spawn(async move {
        let stream = accept_relay_stream(listener, None, 4096).await;
        let _ = acceptor.accept(stream).await;
    });

    let wrong_pin = vec![0xFFu8; 16];
    let result = request_once_relay(
        client_config(&wrong_pin),
        &origin,
        "inst-wrong-pin",
        RELAY_TOKEN,
        "GET",
        "/healthz",
        &[],
        b"",
    )
    .await;

    match result {
        Err(TransportError::Tls(_)) => {}
        Err(TransportError::Relay(err)) => panic!("wrong pin must not map to relay error: {err:?}"),
        Err(other) => panic!("wrong pin should surface as TLS, got {other:?}"),
        Ok(response) => panic!("wrong pin unexpectedly succeeded: {response:?}"),
    }
}

#[tokio::test]
async fn relay_upgrade_reject_maps_http_statuses() {
    for (status, expected) in [
        (503, RelayError::HomeOffline),
        (402, RelayError::Unpaid),
        (401, RelayError::Unauthorized),
        (404, RelayError::UnknownInstance),
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!(
            "ws://{}/session/dial?instance=inst",
            listener.local_addr().unwrap()
        );
        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let _ = accept_hdr_async(tcp, reject_upgrade(status)).await;
        });

        let result = dial_relay_ws(&url, RELAY_TOKEN, unused_outer_config()).await;
        assert_relay_error(result, expected);
        server.await.unwrap();
    }
}

#[tokio::test]
async fn relay_post_upgrade_close_maps_codes() {
    for (code, expected) in [
        (4401, RelayError::Unauthorized),
        (4402, RelayError::Unpaid),
        (1009, RelayError::Overflow),
        (1012, RelayError::Abnormal),
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!(
            "ws://{}/session/dial?instance=inst",
            listener.local_addr().unwrap()
        );
        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut ws = accept_async(tcp).await.unwrap();
            ws.send(Message::Close(Some(CloseFrame {
                code: CloseCode::from(code),
                reason: "".into(),
            })))
            .await
            .unwrap();
        });

        let ws = dial_relay_ws(&url, RELAY_TOKEN, unused_outer_config())
            .await
            .unwrap();
        let result = request_once_over_ws(
            ws,
            client_config(&[0xAA; 16]),
            Duration::from_secs(5),
            "GET",
            "/healthz",
            &[],
            b"",
        )
        .await;
        assert_relay_error(result, expected);
        server.await.unwrap();
    }
}

#[tokio::test]
async fn relay_abnormal_drop_maps_to_abnormal() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!(
        "ws://{}/session/dial?instance=inst",
        listener.local_addr().unwrap()
    );
    let server = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let ws = accept_async(tcp).await.unwrap();
        drop(ws);
    });

    let ws = dial_relay_ws(&url, RELAY_TOKEN, unused_outer_config())
        .await
        .unwrap();
    let result = request_once_over_ws(
        ws,
        client_config(&[0xAA; 16]),
        Duration::from_secs(5),
        "GET",
        "/healthz",
        &[],
        b"",
    )
    .await;

    assert_relay_error(result, RelayError::Abnormal);
    server.await.unwrap();
}

#[tokio::test]
async fn relay_inner_handshake_stall_maps_to_stalled() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!(
        "ws://{}/session/dial?instance=inst",
        listener.local_addr().unwrap()
    );
    let server = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let mut ws = accept_async(tcp).await.unwrap();
        let _ = ws.next().await;
        tokio::time::sleep(Duration::from_secs(5)).await;
    });

    let ws = dial_relay_ws(&url, RELAY_TOKEN, unused_outer_config())
        .await
        .unwrap();
    let result = request_once_over_ws(
        ws,
        client_config(&[0xAA; 16]),
        Duration::from_millis(200),
        "GET",
        "/healthz",
        &[],
        b"",
    )
    .await;

    assert_relay_error(result, RelayError::Stalled);
    server.abort();
}

#[tokio::test]
async fn relay_inner_app_503_returns_http_response_not_home_offline() {
    let (config, acceptor) = tls_pair();
    let (origin, server) = spawn_response_relay(
        acceptor,
        "503 Service Unavailable",
        b"{\"error\":\"busy\"}",
        None,
        4096,
    )
    .await;

    let response: HttpResponse = request_once_relay(
        config,
        &origin,
        "inst-inner-503",
        RELAY_TOKEN,
        "GET",
        "/app/observer/ingest",
        &[],
        b"",
    )
    .await
    .expect("inner app 503 stays an HTTP response inside the tunnel");

    assert_eq!(response.status, 503);
    assert!(!response.is_success());
    assert_eq!(response.body_text(), "{\"error\":\"busy\"}");
    let _ = server.await.unwrap();
}

#[tokio::test]
async fn relay_fallbacks_after_lan_unreachable() {
    let (pin, acceptor) = tls_pair_with_pin();
    let now = epoch_secs();
    let token = mint_jwt(now, now + 10_000);
    let relay = spawn_combined_relay(acceptor, CombinedWsMode::AcceptAny, token.clone()).await;
    let credential = relay_credential(pin, 9, relay.origin.clone(), token);
    let handle = start_relay_bridge(credential, None).await;
    let cap = capability_from(&handle);

    let _response = raw_bridge_request_with_method(
        handle.port(),
        "POST",
        "/app/observer/ingest/event",
        &cap,
        b"{}",
    )
    .await;

    {
        let requests = relay.state.inner_requests.lock().unwrap();
        assert_eq!(requests.len(), 1);
        let request_text = String::from_utf8_lossy(&requests[0]);
        assert!(request_text.starts_with("POST /app/observer/ingest/event HTTP/1.1\r\n"));
    }
    handle.shutdown_and_wait().await;
    relay.abort();
}

/// A home that finishes its side of TLS 1.3 and then refuses the client certificate.
#[derive(Debug)]
struct RefusingClientVerifier(rustls::CertificateError);

impl ClientCertVerifier for RefusingClientVerifier {
    fn root_hint_subjects(&self) -> &[rustls::DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::server::danger::ClientCertVerified, rustls::Error> {
        Err(rustls::Error::InvalidCertificate(self.0.clone()))
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::aws_lc_rs::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn refusing_home_with_pin(error: rustls::CertificateError) -> (Vec<u8>, TlsAcceptor) {
    let (cert, key) = self_signed();
    let pin = spl_core::ca::sha256(cert.as_ref())[..16].to_vec();
    let config = ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_client_cert_verifier(Arc::new(RefusingClientVerifier(error)))
    .with_single_cert(vec![cert], key)
    .unwrap();
    (pin, TlsAcceptor::from(Arc::new(config)))
}

// A home reached through the relay that is not the paired journal is named with no address and
// the journal ID it presented, and the sighting stays on the client. Falsified by leaving a
// relay pin failure unclassified, or by recording relay sightings under a direct address.
#[tokio::test]
#[expect(
    clippy::large_futures,
    reason = "the copied transport future keeps its established stack layout; this site goes red if a later refactor shrinks it"
)]
async fn relay_request_names_a_home_that_is_not_the_journal() {
    let (other_cert, other_key) = self_signed();
    let other_jid = spl_core::relay_window::jid_from_spki(
        &spl_core::ca::extract_spki_der(other_cert.as_ref()).unwrap(),
    )
    .unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(server_config(other_cert, other_key)));
    let (paired, _) = self_signed();
    let pin = spl_core::ca::sha256(paired.as_ref())[..16].to_vec();
    let now = epoch_secs();
    let token = mint_jwt(now, now + 10_000);
    let relay = spawn_combined_relay(acceptor, CombinedWsMode::AcceptAny, token.clone()).await;
    let client = TransportClient::new_relay_only(
        relay_only_credential(pin, relay.origin.clone(), token),
        None,
    )
    .unwrap();
    let expected = spl_transport::UnknownJournal {
        address: None,
        jid: Some(other_jid),
    };

    let err = client
        .request(
            "GET",
            "/test",
            &[],
            b"",
            spl_transport::RequestOptions::default(),
        )
        .await
        .unwrap_err();
    match err {
        spl_transport::RequestError::Transport(TransportError::UnknownJournal(unknown)) => {
            assert_eq!(unknown, expected);
        }
        other => panic!("expected an unknown journal, got {other:?}"),
    }
    assert_eq!(client.unknown_journals(), vec![expected]);
}

// Protocol: `.proto-ref/session.md` § 7. A home's refusal read through the relay proves the
// request was never read, so access denied is reported as the refusal itself, never as a replay
// hazard. Any other refusal proves nothing about that and keeps the replay guarantee. Falsified by
// applying the replay check first (access denied returns as `ReplayUnsafe`) or by dropping it for
// the other refusals.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[expect(
    clippy::large_futures,
    reason = "the copied transport future keeps its established stack layout; this site goes red if a later refactor shrinks it"
)]
async fn relay_request_reports_a_home_refusal_as_itself() {
    for (error, expected, body_len) in [
        (
            rustls::CertificateError::ApplicationVerificationFailure,
            "tls_access_denied",
            0,
        ),
        (rustls::CertificateError::UnknownIssuer, "tls_refused", 0),
        // A refused upload: the home closes while the body is still being written.
        (
            rustls::CertificateError::ApplicationVerificationFailure,
            "tls_access_denied",
            900 * 1024,
        ),
    ] {
        let (pin, acceptor) = refusing_home_with_pin(error);
        let now = epoch_secs();
        let token = mint_jwt(now, now + 10_000);
        let relay =
            spawn_combined_relay(acceptor, CombinedWsMode::ForwardRefusal, token.clone()).await;
        let mut credential = relay_credential(pin, 9, relay.origin.clone(), token);
        credential.endpoints.clear();
        let client = TransportClient::new_relay_only(credential, None).unwrap();

        let body = vec![0x5a; body_len];
        let method = if body.is_empty() { "GET" } else { "POST" };
        let err = client
            .request(
                method,
                "/test",
                &[],
                &body,
                spl_transport::RequestOptions::default(),
            )
            .await
            .unwrap_err();
        let code = match (&err, expected) {
            (spl_transport::RequestError::ReplayUnsafe(error), "tls_refused")
            | (spl_transport::RequestError::Transport(error), "tls_access_denied") => {
                Some(transport_error_code(error))
            }
            _ => None,
        };
        assert_eq!(
            code.as_deref(),
            Some(expected),
            "{body_len}-byte body: {err:?}"
        );
        assert_eq!(relay.state.ws_dials.load(Ordering::SeqCst), 1);
        relay.abort();
    }
}

// The relay pipe carries the inner handshake unauthenticated until the journal has proven its
// certificate, and a TLS 1.3 journal's verdict on ours arrives only after the dial. An alert read
// during the inner dial is therefore not a verdict. Falsified by trusting it: 49 would stop the
// device as unpaired and any other code would count as a refusal.
#[tokio::test]
async fn relay_inner_dial_time_alerts_are_not_verdicts() {
    for description in [49, 46, 80, 200] {
        let (pin, acceptor) = tls_pair_with_pin();
        let now = epoch_secs();
        let token = mint_jwt(now, now + 10_000);
        let relay = spawn_combined_relay(
            acceptor,
            CombinedWsMode::InnerAlert(description),
            token.clone(),
        )
        .await;
        let client = transport_client(relay_credential(pin, 9, relay.origin.clone(), token), None);

        assert!(
            matches!(
                Box::pin(client.dial_carrier()).await,
                Err(TransportError::Tls(_))
            ),
            "description {description} must stay a generic TLS error"
        );
        assert_eq!(relay.state.ws_dials.load(Ordering::SeqCst), 1);
        relay.abort();
    }
}

#[tokio::test]
async fn relay_bridge_streams_body_beyond_initial_window_byte_exactly() {
    // Protocol: `.proto-ref/framing.md`, "relationship to the relay" — the
    // relay is an opaque pump and framing flow control remains between the two
    // TLS endpoints.
    const TARGET: &str = "/app/observer/ingest/large";
    let (pin, acceptor) = tls_pair_with_pin();
    let now = epoch_secs();
    let token = mint_jwt(now, now + 10_000);
    let relay = spawn_combined_relay(acceptor, CombinedWsMode::AcceptAny, token.clone()).await;
    let credential = relay_credential(pin, 9, relay.origin.clone(), token);
    let handle = start_relay_bridge(credential, None).await;
    let cap = capability_from(&handle);
    let body = (0..INITIAL_WINDOW + 193_771)
        .map(|index| (index % 239) as u8)
        .collect::<Vec<_>>();

    let response = raw_bridge_request_with_method(handle.port(), "POST", TARGET, &cap, &body).await;
    assert_eq!(response_status(&response), 200);
    assert_eq!(response_body(&response), "{\"status\":\"ok\"}");

    {
        let requests = relay.state.inner_requests.lock().unwrap();
        assert_eq!(requests.len(), 1);
        let request = &requests[0];
        let split = request
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
            .unwrap()
            + 4;
        let expected_head = spl_core::http::build_request_head(
            "POST",
            TARGET,
            &[
                ("x-test-observer".into(), "test-key".into()),
                ("x-test-protocol".into(), "2".into()),
            ],
            body.len(),
        );
        assert_eq!(&request[..split], expected_head);
        assert_eq!(&request[split..], body);
    }

    let status = handle.shutdown_and_wait().await;
    assert_eq!(status.active_requests, 0);
    relay.abort();
}

#[tokio::test]
async fn relay_credential_without_lan_endpoints_rejected_at_new() {
    let (pin, _acceptor) = tls_pair_with_pin();
    let mut credential =
        relay_credential(pin, 7657, "http://127.0.0.1:1".into(), mint_jwt(100, 200));
    credential.endpoints.clear();

    match TransportClient::new(credential, None) {
        Err(TransportError::Pairing(message)) => {
            assert_eq!(message, "relay credential has no LAN endpoints");
        }
        Err(other) => panic!("expected Pairing error, got {other:?}"),
        Ok(_) => panic!("relay credential without LAN endpoints should fail"),
    }
}

#[tokio::test]
async fn relay_only_constructor_rejects_lan_endpoints_and_missing_relay_inputs() {
    let (pin, _acceptor) = tls_pair_with_pin();
    let token = mint_jwt(100, 200);

    let with_lan = relay_credential(
        pin.clone(),
        7657,
        "http://127.0.0.1:1".into(),
        token.clone(),
    );
    assert!(matches!(
        TransportClient::new_relay_only(with_lan, None),
        Err(TransportError::Pairing(message))
            if message
                == "relay-only credential has LAN endpoints; use TransportClient::new for a credential with LAN endpoints"
    ));

    let mut without_origin = relay_credential(
        pin.clone(),
        7657,
        "http://127.0.0.1:1".into(),
        token.clone(),
    );
    without_origin.endpoints.clear();
    without_origin.relay_origin = None;
    assert!(matches!(
        TransportClient::new_relay_only(without_origin, None),
        Err(TransportError::Pairing(message))
            if message == "relay-only credential has no relay origin"
    ));

    let mut without_token = relay_credential(pin, 7657, "http://127.0.0.1:1".into(), token);
    without_token.endpoints.clear();
    without_token.device_token = None;
    assert!(matches!(
        TransportClient::new_relay_only(without_token, None),
        Err(TransportError::Pairing(message))
            if message == "relay-only credential has no device token"
    ));
}

#[tokio::test]
async fn relay_proactive_refresh_before_first_dial() {
    let (pin, acceptor) = tls_pair_with_pin();
    let now = epoch_secs();
    let old_token = mint_jwt(100, 200);
    let fresh_token = mint_jwt(now, now + 10_000);
    let relay =
        spawn_combined_relay(acceptor, CombinedWsMode::FreshOnly, fresh_token.clone()).await;
    let client = transport_client(
        relay_credential(pin, 9, relay.origin.clone(), old_token),
        None,
    );

    #[expect(
        clippy::large_futures,
        reason = "the copied transport future keeps its established stack layout; this site goes red if a later refactor shrinks it"
    )]
    let _carrier = client.dial_carrier().await.unwrap();

    assert_eq!(relay.state.refreshes.load(Ordering::SeqCst), 1);
    assert_eq!(relay.state.ws_dials.load(Ordering::SeqCst), 1);
    assert_eq!(
        relay.state.auth_headers.lock().unwrap().as_slice(),
        [format!("Bearer {fresh_token}")]
    );
    relay.abort();
}

#[tokio::test]
async fn relay_unauthorized_refreshes_and_redials_once() {
    let (pin, acceptor) = tls_pair_with_pin();
    let now = epoch_secs();
    let old_token = mint_jwt(now, now + 10_000);
    let fresh_token = mint_jwt(now, now + 20_000);
    let relay =
        spawn_combined_relay(acceptor, CombinedWsMode::FreshOnly, fresh_token.clone()).await;
    let client = transport_client(
        relay_credential(pin, 9, relay.origin.clone(), old_token),
        None,
    );

    #[expect(
        clippy::large_futures,
        reason = "the copied transport future keeps its established stack layout; this site goes red if a later refactor shrinks it"
    )]
    let _carrier = client.dial_carrier().await.unwrap();

    assert_eq!(relay.state.ws_dials.load(Ordering::SeqCst), 2);
    assert_eq!(relay.state.refreshes.load(Ordering::SeqCst), 1);
    assert_eq!(
        relay.state.auth_headers.lock().unwrap().last().cloned(),
        Some(format!("Bearer {fresh_token}"))
    );
    relay.abort();
}

#[tokio::test]
async fn relay_bridge_carrier_refreshes_on_4401_then_succeeds() {
    let (pin, acceptor) = tls_pair_with_pin();
    let now = epoch_secs();
    let old_token = mint_jwt(now, now + 10_000);
    let fresh_token = mint_jwt(now, now + 20_000);
    let relay =
        spawn_combined_relay(acceptor, CombinedWsMode::FreshOnly, fresh_token.clone()).await;
    let credential = relay_credential(pin, 9, relay.origin.clone(), old_token);
    let handle = start_relay_bridge(credential, None).await;
    let cap = capability_from(&handle);

    let response = raw_bridge_request(handle.port(), "/journal", &cap).await;

    assert_eq!(response_status(&response), 200);
    assert_eq!(response_body(&response), "{\"status\":\"ok\"}");
    assert_eq!(relay.state.ws_dials.load(Ordering::SeqCst), 2);
    assert_eq!(relay.state.refreshes.load(Ordering::SeqCst), 1);
    assert_eq!(
        relay.state.auth_headers.lock().unwrap().last().cloned(),
        Some(format!("Bearer {fresh_token}"))
    );
    {
        let requests = relay.state.inner_requests.lock().unwrap();
        assert_eq!(requests.len(), 1);
        assert!(String::from_utf8_lossy(&requests[0]).starts_with("GET /journal HTTP/1.1\r\n"));
    }

    handle.shutdown_and_wait().await;
    relay.abort();
}

#[tokio::test]
async fn relay_bridge_initial_dial_failure_returns_502_and_next_request_redials() {
    let (pin, acceptor) = tls_pair_with_pin();
    let now = epoch_secs();
    let old_token = mint_jwt(now, now + 10_000);
    let fresh_token = mint_jwt(now, now + 20_000);
    let relay = spawn_combined_relay(
        acceptor,
        CombinedWsMode::AlwaysUnauthorized,
        fresh_token.clone(),
    )
    .await;
    let lines = Arc::new(Mutex::new(Vec::<String>::new()));
    let subscriber = CapturingSubscriber {
        lines: lines.clone(),
    };
    let _ = tracing::dispatcher::set_global_default(tracing::Dispatch::new(subscriber));
    let credential = relay_credential(pin, 9, relay.origin.clone(), old_token.clone());
    let handle = start_relay_bridge(credential, None).await;
    let cap = capability_from(&handle);

    let first = raw_bridge_request(handle.port(), "/fail", &cap).await;
    assert_eq!(response_status(&first), 502);
    let first_dials = relay.state.ws_dials.load(Ordering::SeqCst);
    assert!(first_dials >= 2);

    let second = raw_bridge_request(handle.port(), "/fail-again", &cap).await;
    assert_eq!(response_status(&second), 502);
    assert!(
        relay.state.ws_dials.load(Ordering::SeqCst) > first_dials,
        "failed relay carrier must not be cached as live"
    );

    handle.shutdown_and_wait().await;
    let logs = lines.lock().unwrap().join("\n");
    assert!(logs.contains("category=upstream_unreachable"));
    assert!(logs.contains("code=relay_unauthorized"));
    assert!(!logs.contains(&old_token));
    assert!(!logs.contains(&fresh_token));
    assert!(!logs.contains(&relay.origin));
    relay.abort();
}

// Multi-stream-over-relay does not get a separate live harness here: after
// `dial_carrier` returns, LAN and relay both feed the same transport-agnostic
// `MuxCarrier` coordinator. The duplex and persistent-TLS tests cover that mux
// behavior; these relay tests cover the relay-specific dial and refresh branch.

#[tokio::test]
#[expect(
    clippy::large_futures,
    reason = "the copied transport future keeps its established stack layout; this site goes red if a later refactor shrinks it"
)]
async fn relay_unauthorized_persists_after_refresh_is_terminal_no_storm() {
    let (pin, acceptor) = tls_pair_with_pin();
    let now = epoch_secs();
    let old_token = mint_jwt(now, now + 10_000);
    let fresh_token = mint_jwt(now, now + 20_000);
    let relay =
        spawn_combined_relay(acceptor, CombinedWsMode::AlwaysUnauthorized, fresh_token).await;
    let client = transport_client(
        relay_credential(pin, 9, relay.origin.clone(), old_token),
        None,
    );

    assert_relay_error(client.dial_carrier().await, RelayError::Unauthorized);
    assert_eq!(relay.state.ws_dials.load(Ordering::SeqCst), 2);
    assert_eq!(relay.state.refreshes.load(Ordering::SeqCst), 1);
    relay.abort();
}

#[tokio::test]
async fn relay_refresh_persists_token_for_restart() {
    let (pin, acceptor) = tls_pair_with_pin();
    let now = epoch_secs();
    let old_token = mint_jwt(now, now + 10_000);
    let fresh_token = mint_jwt(now, now + 20_000);
    let relay =
        spawn_combined_relay(acceptor, CombinedWsMode::FreshOnly, fresh_token.clone()).await;
    let credential = relay_credential(pin, 9, relay.origin.clone(), old_token);
    let persisted = Arc::new(Mutex::new(credential.clone()));
    let persisted_for_hook = persisted.clone();
    let hook: TokenPersistHook = Arc::new(move |token, expires_at| {
        let mut credential = persisted_for_hook.lock().unwrap();
        credential.device_token = Some(token.to_string());
        credential.device_token_expires_at = Some(expires_at);
    });
    let client = transport_client(credential, Some(hook));

    #[expect(
        clippy::large_futures,
        reason = "the copied transport future keeps its established stack layout; this site goes red if a later refactor shrinks it"
    )]
    let first_carrier = client.dial_carrier().await.unwrap();

    let persisted_credential = persisted.lock().unwrap().clone();
    assert_eq!(
        persisted_credential.device_token.as_deref(),
        Some(fresh_token.as_str())
    );
    assert_eq!(
        persisted_credential.device_token_expires_at,
        Some(now + 20_000)
    );
    assert_eq!(relay.state.refreshes.load(Ordering::SeqCst), 1);

    drop(first_carrier);
    let restarted = transport_client(persisted_credential, None);
    #[expect(
        clippy::large_futures,
        reason = "the copied transport future keeps its established stack layout; this site goes red if a later refactor shrinks it"
    )]
    let _restarted_carrier = restarted.dial_carrier().await.unwrap();
    assert_eq!(relay.state.refreshes.load(Ordering::SeqCst), 1);
    relay.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[expect(
    clippy::large_futures,
    reason = "the copied transport future keeps its established stack layout; this site goes red if a later refactor shrinks it"
)]
async fn relay_refresh_single_flight_across_concurrent_dials() {
    let (pin, acceptor) = tls_pair_with_pin();
    let now = epoch_secs();
    let old_token = mint_jwt(now, now + 10_000);
    let fresh_token = mint_jwt(now, now + 20_000);
    let relay =
        spawn_combined_relay(acceptor, CombinedWsMode::FreshOnly, fresh_token.clone()).await;
    let client = Arc::new(transport_client(
        relay_credential(pin, 9, relay.origin.clone(), old_token),
        None,
    ));

    let mut tasks = Vec::new();
    for _ in 0..3 {
        let client = client.clone();
        tasks.push(tokio::spawn(async move { client.dial_carrier().await }));
    }
    for task in tasks {
        task.await.unwrap().unwrap();
    }

    assert_eq!(relay.state.refreshes.load(Ordering::SeqCst), 1);
    assert_eq!(
        relay
            .state
            .auth_headers
            .lock()
            .unwrap()
            .iter()
            .filter(|auth| *auth == &format!("Bearer {fresh_token}"))
            .count(),
        3
    );
    relay.abort();
}

#[tokio::test]
#[expect(
    clippy::large_futures,
    reason = "the copied transport future keeps its established stack layout; this site goes red if a later refactor shrinks it"
)]
async fn relay_unpaid_is_terminal_bounded() {
    let (pin, acceptor) = tls_pair_with_pin();
    let now = epoch_secs();
    let token = mint_jwt(now, now + 10_000);
    let relay = spawn_combined_relay(acceptor, CombinedWsMode::Close(4402), token.clone()).await;
    let client = transport_client(relay_credential(pin, 9, relay.origin.clone(), token), None);

    assert_relay_error(client.dial_carrier().await, RelayError::Unpaid);
    assert_eq!(relay.state.ws_dials.load(Ordering::SeqCst), 1);
    assert_eq!(relay.state.refreshes.load(Ordering::SeqCst), 0);
    relay.abort();
}

#[tokio::test]
async fn relay_reasons_map_verbatim_and_redacted() {
    for (mode, expected) in [
        (CombinedWsMode::Close(4402), "relay_unpaid"),
        (CombinedWsMode::UpgradeReject(503), "relay_home_offline"),
    ] {
        let (pin, acceptor) = tls_pair_with_pin();
        let now = epoch_secs();
        let token = mint_jwt(now, now + 10_000);
        let relay = spawn_combined_relay(acceptor, mode, token.clone()).await;
        let client = transport_client(
            relay_credential(pin, 9, relay.origin.clone(), token.clone()),
            None,
        );

        #[expect(
            clippy::large_futures,
            clippy::manual_let_else,
            reason = "the copied transport future and explicit success/failure match preserve the established harness shape"
        )]
        let err = match client.dial_carrier().await {
            Err(error) => error,
            Ok(_) => panic!("expected relay failure"),
        };
        let code = transport_error_code(&err);

        assert_eq!(code, expected);
        assert!(!code.contains(&token));
        assert!(!code.contains(&relay.origin));
        assert!(!code.contains("https://"));
        assert!(!code.contains(INSTANCE_ID));
        relay.abort();
    }
}

struct TestFence {
    permit: std::sync::atomic::AtomicU8,
}

impl spl_transport::RelayFence for TestFence {
    fn permit(&self, _incarnation: u64) -> spl_transport::RelayPermit {
        match self.permit.load(Ordering::SeqCst) {
            0 => spl_transport::RelayPermit::Allow,
            1 => spl_transport::RelayPermit::Disabled,
            _ => spl_transport::RelayPermit::Retired,
        }
    }
    fn with_publication(&self, publication: &mut dyn FnMut()) {
        publication();
    }
}

struct TestTransaction {
    outcome: std::sync::atomic::AtomicU8,
    commits: std::sync::atomic::AtomicUsize,
}

impl spl_transport::TokenTransaction for TestTransaction {
    fn commit(&self, _ctx: spl_transport::TokenCommitContext<'_>) -> spl_transport::TokenCommit {
        self.commits.fetch_add(1, Ordering::SeqCst);
        match self.outcome.load(Ordering::SeqCst) {
            0 => spl_transport::TokenCommit::Committed { generation: 1 },
            1 => spl_transport::TokenCommit::Unchanged,
            _ => spl_transport::TokenCommit::Indeterminate,
        }
    }
}

fn relay_only_credential(pin: Vec<u8>, relay_origin: String, token: String) -> Credential {
    let mut cred = relay_credential(pin, 0, relay_origin, token);
    cred.endpoints.clear();
    cred
}

#[tokio::test]
#[expect(
    clippy::large_futures,
    reason = "the copied transport future keeps its established stack layout; this site goes red if a later refactor shrinks it"
)]
async fn relay_fence_denies_network_dial_when_disabled_or_retired() {
    let (pin, acceptor) = tls_pair_with_pin();
    let now = epoch_secs();
    let token = mint_jwt(now, now + 10_000);
    let relay = spawn_combined_relay(acceptor, CombinedWsMode::AcceptAny, token.clone()).await;
    let cred = relay_only_credential(pin, relay.origin.clone(), token);

    let fence = Arc::new(TestFence {
        permit: std::sync::atomic::AtomicU8::new(1), // Disabled
    });
    let tx = Arc::new(TestTransaction {
        outcome: std::sync::atomic::AtomicU8::new(0),
        commits: std::sync::atomic::AtomicUsize::new(0),
    });
    let pub_cfg = spl_transport::TokenPublication {
        transaction: tx,
        fence: Some(fence.clone()),
        incarnation: 1,
    };

    let client = TransportClient::new_relay_only_with_publication(cred, pub_cfg).unwrap();
    let options = spl_transport::RequestOptions::default();

    // Fence disabled: returns RelayDisabled without dialing network
    let err = client
        .request("GET", "/test", &[], b"", options.clone())
        .await
        .unwrap_err();
    assert!(matches!(err, spl_transport::RequestError::RelayDisabled));
    assert_eq!(relay.state.ws_dials.load(Ordering::SeqCst), 0);

    // Fence retired: returns RelayRetired without dialing network
    fence.permit.store(2, Ordering::SeqCst);
    let err = client
        .request("GET", "/test", &[], b"", options)
        .await
        .unwrap_err();
    assert!(matches!(err, spl_transport::RequestError::RelayRetired));
    assert_eq!(relay.state.ws_dials.load(Ordering::SeqCst), 0);

    relay.abort();
}

#[tokio::test]
#[expect(
    clippy::large_futures,
    reason = "the copied transport future keeps its established stack layout; this site goes red if a later refactor shrinks it"
)]
async fn relay_request_with_observer_records_path_attempts_and_bytes() {
    let (pin, acceptor) = tls_pair_with_pin();
    let now = epoch_secs();
    let token = mint_jwt(now, now + 10_000);
    let relay = spawn_combined_relay(acceptor, CombinedWsMode::AcceptAny, token.clone()).await;
    let cred = relay_only_credential(pin, relay.origin.clone(), token);
    let client = TransportClient::new_relay_only(cred, None).unwrap();

    let obs = spl_transport::OperationObserver::new();
    let options = spl_transport::RequestOptions {
        response_cap: 1024 * 1024,
        replay: spl_transport::ReplayPolicy::ForbidAfterWrite,
        observer: Some(&obs),
    };

    let outcome = client
        .request("POST", "/app/observer/test", &[], b"payload", options)
        .await
        .unwrap();

    assert_eq!(outcome.response.status, 200);
    assert_eq!(outcome.path, spl_transport::SelectedPath::Relay);
    assert_eq!(outcome.attempts, 1);
    assert_eq!(obs.dial_attempts(), 1);
    assert_eq!(obs.direct_successes(), 0);
    assert_eq!(obs.relay_successes(), 1);
    assert_eq!(
        obs.selected_path(),
        Some(spl_transport::SelectedPath::Relay)
    );
    assert!(obs.request_bytes_sent() > 0);
    assert!(obs.close_completed());
    assert!(!obs.legacy_enrollment_possible());
    assert_eq!(obs.enrollment_events(), 0);
    assert_eq!(
        obs.snapshot(),
        spl_transport::OperationSnapshot {
            dial_attempts: 1,
            direct_successes: 0,
            relay_successes: 1,
            request_bytes_sent: obs.request_bytes_sent(),
            close_completed: true,
            selected_path: Some(spl_transport::SelectedPath::Relay),
            enrollment_events: 0,
            legacy_enrollment_possible: false,
        }
    );

    relay.abort();
}

#[tokio::test]
#[expect(
    clippy::large_futures,
    reason = "the copied transport future keeps its established stack layout; this site goes red if a later refactor shrinks it"
)]
async fn relay_indeterminate_commit_latches_ineligible() {
    let (pin, acceptor) = tls_pair_with_pin();
    let now = epoch_secs();
    let expired_token = mint_jwt(now - 1000, now - 10);
    let fresh_token = mint_jwt(now, now + 10_000);
    let relay = spawn_combined_relay(acceptor, CombinedWsMode::AcceptAny, fresh_token).await;
    let cred = relay_only_credential(pin, relay.origin.clone(), expired_token);

    let tx = Arc::new(TestTransaction {
        outcome: std::sync::atomic::AtomicU8::new(2), // Indeterminate
        commits: std::sync::atomic::AtomicUsize::new(0),
    });
    let pub_cfg = spl_transport::TokenPublication {
        transaction: tx.clone(),
        fence: None,
        incarnation: 1,
    };

    let client = TransportClient::new_relay_only_with_publication(cred, pub_cfg).unwrap();
    let options = spl_transport::RequestOptions::default();

    // Proactive refresh on expired token triggers commit, which returns Indeterminate.
    // Client must return PublicationIndeterminate and become relay-ineligible.
    let err = client
        .request("GET", "/test", &[], b"", options.clone())
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        spl_transport::RequestError::PublicationIndeterminate
    ));
    assert_eq!(tx.commits.load(Ordering::SeqCst), 1);

    // Subsequent request is denied immediately because client is marked ineligible.
    let err2 = client
        .request("GET", "/test", &[], b"", options)
        .await
        .unwrap_err();
    assert!(matches!(
        err2,
        spl_transport::RequestError::PublicationIndeterminate
    ));

    relay.abort();
}

#[tokio::test]
#[expect(
    clippy::large_futures,
    reason = "the copied transport future keeps its established stack layout; this site goes red if a later refactor shrinks it"
)]
async fn relay_publication_unchanged_surfaces_rejected_and_keeps_old_token() {
    let (pin, acceptor) = tls_pair_with_pin();
    let now = epoch_secs();
    let expired_token = mint_jwt(now - 1000, now - 10);
    let fresh_token = mint_jwt(now, now + 10_000);
    let relay = spawn_combined_relay(acceptor, CombinedWsMode::AcceptAny, fresh_token).await;
    let cred = relay_only_credential(pin, relay.origin.clone(), expired_token.clone());

    let tx = Arc::new(TestTransaction {
        outcome: std::sync::atomic::AtomicU8::new(1), // Unchanged
        commits: std::sync::atomic::AtomicUsize::new(0),
    });
    let pub_cfg = spl_transport::TokenPublication {
        transaction: tx.clone(),
        fence: None,
        incarnation: 1,
    };

    let client = TransportClient::new_relay_only_with_publication(cred, pub_cfg).unwrap();
    let options = spl_transport::RequestOptions::default();

    let err = client
        .request("GET", "/test", &[], b"", options.clone())
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        spl_transport::RequestError::PublicationRejected
    ));
    assert_eq!(tx.commits.load(Ordering::SeqCst), 1);

    // Subsequent request still attempts refresh against unchanged token -> Rejected
    let err2 = client
        .request("GET", "/test", &[], b"", options)
        .await
        .unwrap_err();
    assert!(matches!(
        err2,
        spl_transport::RequestError::PublicationRejected
    ));
    assert_eq!(tx.commits.load(Ordering::SeqCst), 2);

    relay.abort();
}

struct OrderTrackingTx {
    committed_token: Mutex<Option<String>>,
    commit_order: AtomicUsize,
    live_token_mutex: Mutex<Option<Arc<tokio::sync::Mutex<String>>>>,
}

impl spl_transport::TokenTransaction for OrderTrackingTx {
    fn commit(&self, ctx: spl_transport::TokenCommitContext<'_>) -> spl_transport::TokenCommit {
        if let Some(mutex) = self.live_token_mutex.lock().unwrap().as_ref() {
            let current = mutex.blocking_lock();
            assert_eq!(
                current.as_str(),
                ctx.previous_token,
                "live token was already assigned before commit"
            );
        }
        self.commit_order.fetch_add(1, Ordering::SeqCst);
        *self.committed_token.lock().unwrap() = Some(ctx.token.to_string());
        spl_transport::TokenCommit::Committed { generation: 1 }
    }
}

#[tokio::test]
#[expect(
    clippy::large_futures,
    reason = "the copied transport future keeps its established stack layout; this site goes red if a later refactor shrinks it"
)]
async fn relay_publication_committed_verifies_durable_commit_before_live_assign() {
    let (pin, acceptor) = tls_pair_with_pin();
    let now = epoch_secs();
    let old_token = mint_jwt(now - 1000, now - 10);
    let fresh_token = mint_jwt(now, now + 10_000);
    let relay =
        spawn_combined_relay(acceptor, CombinedWsMode::AcceptAny, fresh_token.clone()).await;
    let cred = relay_only_credential(pin, relay.origin.clone(), old_token);

    let tx = Arc::new(OrderTrackingTx {
        committed_token: Mutex::new(None),
        commit_order: AtomicUsize::new(0),
        live_token_mutex: Mutex::new(None),
    });
    let pub_cfg = spl_transport::TokenPublication {
        transaction: tx.clone(),
        fence: None,
        incarnation: 1,
    };

    let client = TransportClient::new_relay_only_with_publication(cred, pub_cfg).unwrap();
    *tx.live_token_mutex.lock().unwrap() = client.live_token_mutex_for_test();
    let options = spl_transport::RequestOptions::default();
    let outcome = client
        .request("GET", "/test", &[], b"", options)
        .await
        .unwrap();
    assert_eq!(outcome.response.status, 200);

    // Verify durable transaction commit ran with the fresh token
    assert_eq!(
        tx.committed_token.lock().unwrap().as_deref(),
        Some(fresh_token.as_str())
    );
    assert_eq!(tx.commit_order.load(Ordering::SeqCst), 1);

    // Verify relay received the fresh token on the carrier dial
    assert_eq!(
        relay
            .state
            .auth_headers
            .lock()
            .unwrap()
            .last()
            .map(String::as_str),
        Some(format!("Bearer {fresh_token}").as_str())
    );

    relay.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[expect(
    clippy::large_futures,
    reason = "the copied transport future keeps its established stack layout; this site goes red if a later refactor shrinks it"
)]
async fn relay_concurrent_unauthorized_single_https_refresh_on_request() {
    let (pin, acceptor) = tls_pair_with_pin();
    let now = epoch_secs();
    let old_token = mint_jwt(now, now + 10_000);
    let fresh_token = mint_jwt(now, now + 20_000);
    let relay =
        spawn_combined_relay(acceptor, CombinedWsMode::FreshOnly, fresh_token.clone()).await;
    let cred = relay_only_credential(pin, relay.origin.clone(), old_token);
    let client = Arc::new(TransportClient::new_relay_only(cred, None).unwrap());

    let mut tasks = Vec::new();
    for _ in 0..3 {
        let client = client.clone();
        tasks.push(tokio::spawn(async move {
            let options = spl_transport::RequestOptions::default();
            client.request("GET", "/test", &[], b"", options).await
        }));
    }
    for task in tasks {
        let outcome = task.await.unwrap().unwrap();
        assert_eq!(outcome.response.status, 200);
    }

    assert_eq!(relay.state.refreshes.load(Ordering::SeqCst), 1);
    relay.abort();
}

#[tokio::test]
#[expect(
    clippy::large_futures,
    reason = "the copied transport future keeps its established stack layout; this site goes red if a later refactor shrinks it"
)]
async fn relay_mixed_client_lan_works_when_relay_disabled() {
    let (pin, acceptor) = tls_pair_with_pin();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();

    tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let mut tls = acceptor.accept(tcp).await.unwrap();
        let mut buf = [0u8; 1024];
        let _ = tls.read(&mut buf).await.unwrap();
        let resp = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
        let frame = spl_core::frame::Frame::new(
            1,
            spl_core::frame::FLAG_DATA | spl_core::frame::FLAG_CLOSE,
            resp.to_vec(),
        );
        tls.write_all(&frame.encode().unwrap()).await.unwrap();
    });

    let now = epoch_secs();
    let token = mint_jwt(now, now + 10_000);
    let mut cred = relay_credential(pin, port, "https://invalid.relay.test".into(), token);
    cred.endpoints = vec![EndpointAddr {
        host: "127.0.0.1".into(),
        port,
    }];

    let fence = Arc::new(TestFence {
        permit: std::sync::atomic::AtomicU8::new(1), // Disabled
    });
    let tx = Arc::new(TestTransaction {
        outcome: std::sync::atomic::AtomicU8::new(0),
        commits: std::sync::atomic::AtomicUsize::new(0),
    });
    let pub_cfg = spl_transport::TokenPublication {
        transaction: tx,
        fence: Some(fence),
        incarnation: 1,
    };

    let client = TransportClient::new_with_publication(cred, pub_cfg).unwrap();
    let options = spl_transport::RequestOptions::default();

    let outcome = client
        .request("GET", "/test", &[], b"", options)
        .await
        .unwrap();
    assert_eq!(outcome.path, spl_transport::SelectedPath::Direct);
    assert_eq!(outcome.response.status, 200);
}

#[tokio::test]
#[expect(
    clippy::large_futures,
    reason = "the copied transport future keeps its established stack layout; this site goes red if a later refactor shrinks it"
)]
async fn relay_exact_response_cap_succeeds() {
    let (pin, acceptor) = tls_pair_with_pin();
    let now = epoch_secs();
    let token = mint_jwt(now, now + 10_000);
    let relay = spawn_combined_relay(acceptor, CombinedWsMode::AcceptAny, token.clone()).await;
    let cred = relay_only_credential(pin, relay.origin.clone(), token);
    let client = TransportClient::new_relay_only(cred, None).unwrap();
    let options = spl_transport::RequestOptions {
        response_cap: 86,
        replay: spl_transport::ReplayPolicy::ForbidAfterWrite,
        observer: None,
    };

    let outcome = client
        .request("GET", "/test", &[], b"", options)
        .await
        .unwrap();
    assert_eq!(outcome.response.status, 200);
    assert_eq!(outcome.response.body.len(), 15);
    relay.abort();
}

#[tokio::test]
#[expect(
    clippy::large_futures,
    reason = "the copied transport future keeps its established stack layout; this site goes red if a later refactor shrinks it"
)]
async fn relay_response_cap_plus_one_returns_cap_exceeded_error() {
    let (pin, acceptor) = tls_pair_with_pin();
    let now = epoch_secs();
    let token = mint_jwt(now, now + 10_000);
    let relay = spawn_combined_relay(acceptor, CombinedWsMode::AcceptAny, token.clone()).await;
    let cred = relay_only_credential(pin, relay.origin.clone(), token);
    let client = TransportClient::new_relay_only(cred, None).unwrap();
    let options = spl_transport::RequestOptions {
        response_cap: 85,
        replay: spl_transport::ReplayPolicy::ForbidAfterWrite,
        observer: None,
    };

    let err = client
        .request("GET", "/test", &[], b"", options)
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        spl_transport::RequestError::Transport(TransportError::Mux(
            spl_core::mux::MuxError::CapExceeded
        ))
    ));
    relay.abort();
}

#[tokio::test]
#[expect(
    clippy::large_futures,
    reason = "the copied transport future keeps its established stack layout; this site goes red if a later refactor shrinks it"
)]
async fn relay_canonical_mixed_prewrite_six_attempts() {
    let (pin, acceptor) = tls_pair_with_pin();
    let now = epoch_secs();
    let expired_token = mint_jwt(now - 1000, now - 10);
    let fresh_token = mint_jwt(now, now + 10_000);
    let relay =
        spawn_combined_relay(acceptor, CombinedWsMode::FreshOnly, fresh_token.clone()).await;

    let unused_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let closed_port = unused_listener.local_addr().unwrap().port();
    drop(unused_listener);

    let mut cred = relay_credential(pin, closed_port, relay.origin.clone(), expired_token);
    cred.endpoints = vec![EndpointAddr {
        host: "127.0.0.1".into(),
        port: closed_port,
    }];

    let client = TransportClient::new(cred, None).unwrap();
    let obs = spl_transport::OperationObserver::new();
    let options = spl_transport::RequestOptions {
        response_cap: 1024 * 1024,
        replay: spl_transport::ReplayPolicy::ForbidAfterWrite,
        observer: Some(&obs),
    };

    let outcome = client
        .request("GET", "/test", &[], b"", options)
        .await
        .unwrap();

    assert_eq!(outcome.response.status, 200);
    // 5 LAN retries (MAX_ATTEMPTS) + 1 relay dial. Proactive HTTPS refresh is
    // not a request dial and is not counted.
    assert_eq!(outcome.attempts, 6);
    assert_eq!(obs.dial_attempts(), 6);
    assert_eq!(outcome.path, spl_transport::SelectedPath::Relay);
    assert_eq!(relay.state.refreshes.load(Ordering::SeqCst), 1);
    relay.abort();
}

#[tokio::test]
#[expect(
    clippy::large_futures,
    reason = "the copied transport future keeps its established stack layout; this site goes red if a later refactor shrinks it"
)]
async fn relay_request_replay_unsafe_after_partial_write() {
    let (pin, acceptor) = tls_pair_with_pin();
    let now = epoch_secs();
    let token = mint_jwt(now, now + 10_000);
    let relay =
        spawn_combined_relay(acceptor, CombinedWsMode::DropAfterInnerRead, token.clone()).await;
    let cred = relay_only_credential(pin, relay.origin.clone(), token);
    let client = TransportClient::new_relay_only(cred, None).unwrap();
    let obs = spl_transport::OperationObserver::new();
    let options = spl_transport::RequestOptions {
        response_cap: 1024 * 1024,
        replay: spl_transport::ReplayPolicy::ForbidAfterWrite,
        observer: Some(&obs),
    };

    let err = client
        .request("POST", "/test", &[], b"payload", options)
        .await
        .unwrap_err();

    assert!(matches!(err, spl_transport::RequestError::ReplayUnsafe(_)));
    assert_eq!(relay.state.ws_dials.load(Ordering::SeqCst), 1);
    assert_eq!(obs.dial_attempts(), 1);
    assert_eq!(obs.direct_successes(), 0);
    assert_eq!(obs.relay_successes(), 0);
    assert_eq!(obs.selected_path(), None);
    relay.abort();
}

#[tokio::test]
#[expect(
    clippy::large_futures,
    reason = "the copied transport future keeps its established stack layout; this site goes red if a later refactor shrinks it"
)]
async fn relay_request_observed_http_404_and_500_select_path() {
    let (pin, acceptor) = tls_pair_with_pin();
    let now = epoch_secs();
    let token = mint_jwt(now, now + 10_000);
    let relay = spawn_combined_relay(
        acceptor.clone(),
        CombinedWsMode::ServeStatus("404 Not Found", b"{\"error\":\"not_found\"}"),
        token.clone(),
    )
    .await;
    let cred = relay_only_credential(pin.clone(), relay.origin.clone(), token.clone());
    let client = TransportClient::new_relay_only(cred, None).unwrap();
    let obs = spl_transport::OperationObserver::new();
    let options = spl_transport::RequestOptions {
        response_cap: 1024 * 1024,
        replay: spl_transport::ReplayPolicy::ForbidAfterWrite,
        observer: Some(&obs),
    };

    let outcome = client
        .request("GET", "/test-404", &[], b"", options)
        .await
        .unwrap();

    assert_eq!(outcome.response.status, 404);
    assert_eq!(outcome.path, spl_transport::SelectedPath::Relay);
    assert_eq!(obs.dial_attempts(), 1);
    assert_eq!(obs.direct_successes(), 0);
    assert_eq!(obs.relay_successes(), 1);
    assert_eq!(
        obs.selected_path(),
        Some(spl_transport::SelectedPath::Relay)
    );
    relay.abort();

    let relay500 = spawn_combined_relay(
        acceptor,
        CombinedWsMode::ServeStatus("500 Internal Server Error", b"{\"error\":\"server_error\"}"),
        token.clone(),
    )
    .await;
    let cred500 = relay_only_credential(pin, relay500.origin.clone(), token);
    let client500 = TransportClient::new_relay_only(cred500, None).unwrap();
    let obs500 = spl_transport::OperationObserver::new();
    let options500 = spl_transport::RequestOptions {
        response_cap: 1024 * 1024,
        replay: spl_transport::ReplayPolicy::ForbidAfterWrite,
        observer: Some(&obs500),
    };

    let outcome500 = client500
        .request("GET", "/test-500", &[], b"", options500)
        .await
        .unwrap();

    assert_eq!(outcome500.response.status, 500);
    assert_eq!(outcome500.path, spl_transport::SelectedPath::Relay);
    assert_eq!(obs500.dial_attempts(), 1);
    assert_eq!(obs500.direct_successes(), 0);
    assert_eq!(obs500.relay_successes(), 1);
    assert_eq!(
        obs500.selected_path(),
        Some(spl_transport::SelectedPath::Relay)
    );
    relay500.abort();
}

#[tokio::test]
#[expect(
    clippy::large_futures,
    reason = "the copied transport future keeps its established stack layout; this site goes red if a later refactor shrinks it"
)]
async fn relay_request_replay_safe_retries_after_write_failure() {
    let (pin, acceptor) = tls_pair_with_pin();
    let now = epoch_secs();
    let token = mint_jwt(now, now + 10_000);
    let dropped = Arc::new(AtomicBool::new(false));
    let relay = spawn_combined_relay(
        acceptor,
        CombinedWsMode::DropOnceAfterInnerRead(dropped),
        token.clone(),
    )
    .await;
    let cred = relay_only_credential(pin, relay.origin.clone(), token);
    let client = TransportClient::new_relay_only(cred, None).unwrap();
    let obs = spl_transport::OperationObserver::new();
    let options = spl_transport::RequestOptions {
        response_cap: 1024 * 1024,
        replay: spl_transport::ReplayPolicy::ReplaySafe,
        observer: Some(&obs),
    };

    let outcome = client
        .request("POST", "/test", &[], b"payload", options)
        .await
        .unwrap();

    assert_eq!(outcome.response.status, 200);
    assert_eq!(outcome.attempts, 2);
    assert_eq!(obs.dial_attempts(), 2);
    relay.abort();
}

struct DroppedWaiterTx {
    entered: std::sync::mpsc::Sender<()>,
    release: std::sync::Mutex<std::sync::mpsc::Receiver<()>>,
}

impl spl_transport::TokenTransaction for DroppedWaiterTx {
    fn commit(&self, _ctx: spl_transport::TokenCommitContext<'_>) -> spl_transport::TokenCommit {
        let _ = self.entered.send(());
        let _ = self.release.lock().unwrap().recv();
        spl_transport::TokenCommit::Committed { generation: 1 }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[expect(
    clippy::large_futures,
    reason = "the copied transport future keeps its established stack layout; this site goes red if a later refactor shrinks it"
)]
async fn relay_dropped_waiter_commit_settles_and_updates_live_token() {
    let (pin, acceptor) = tls_pair_with_pin();
    let now = epoch_secs();
    let old_token = mint_jwt(now - 1000, now - 10);
    let fresh_token = mint_jwt(now, now + 10_000);
    let relay =
        spawn_combined_relay(acceptor, CombinedWsMode::FreshOnly, fresh_token.clone()).await;
    let cred = relay_only_credential(pin, relay.origin.clone(), old_token);

    let (enter_tx, enter_rx) = std::sync::mpsc::channel();
    let (rel_tx, rel_rx) = std::sync::mpsc::channel();
    let tx = Arc::new(DroppedWaiterTx {
        entered: enter_tx,
        release: std::sync::Mutex::new(rel_rx),
    });
    let pub_cfg = spl_transport::TokenPublication {
        transaction: tx,
        fence: None,
        incarnation: 1,
    };

    let client = Arc::new(TransportClient::new_relay_only_with_publication(cred, pub_cfg).unwrap());
    let options = spl_transport::RequestOptions::default();

    let client_clone = client.clone();
    let options_clone = options.clone();
    let join_handle = tokio::spawn(async move {
        client_clone
            .request("GET", "/test", &[], b"", options_clone)
            .await
    });

    // Wait until commit is entered in blocking thread
    enter_rx.recv().unwrap();

    // Drop/abort the request future
    join_handle.abort();

    // Release the commit
    rel_tx.send(()).unwrap();

    // Give background blocking task time to finish live token update
    tokio::time::sleep(Duration::from_millis(50)).await;

    // Follow-up request must succeed without refreshing again
    let outcome = client
        .request("GET", "/test", &[], b"", options)
        .await
        .unwrap();
    assert_eq!(outcome.response.status, 200);
    assert_eq!(relay.state.refreshes.load(Ordering::SeqCst), 1);
    relay.abort();
}

struct DynamicFence {
    permit: std::sync::atomic::AtomicU8,
}

impl spl_transport::RelayFence for DynamicFence {
    fn permit(&self, _incarnation: u64) -> spl_transport::RelayPermit {
        match self.permit.load(Ordering::SeqCst) {
            0 => spl_transport::RelayPermit::Allow,
            1 => spl_transport::RelayPermit::Disabled,
            _ => spl_transport::RelayPermit::Retired,
        }
    }
    fn with_publication(&self, f: &mut dyn FnMut()) {
        f();
    }
}

#[tokio::test]
#[expect(
    clippy::large_futures,
    reason = "the copied transport future keeps its established stack layout; this site goes red if a later refactor shrinks it"
)]
async fn relay_fence_disabled_during_backoff_aborts_retry() {
    let (pin, acceptor) = tls_pair_with_pin();
    let now = epoch_secs();
    let token = mint_jwt(now, now + 10_000);
    let relay =
        spawn_combined_relay(acceptor, CombinedWsMode::UpgradeReject(503), token.clone()).await;
    let cred = relay_only_credential(pin, relay.origin.clone(), token);

    let fence = Arc::new(DynamicFence {
        permit: std::sync::atomic::AtomicU8::new(0), // Allow initially
    });
    let tx = Arc::new(TestTransaction {
        outcome: std::sync::atomic::AtomicU8::new(0),
        commits: std::sync::atomic::AtomicUsize::new(0),
    });
    let pub_cfg = spl_transport::TokenPublication {
        transaction: tx,
        fence: Some(fence.clone()),
        incarnation: 1,
    };

    let client = TransportClient::new_relay_only_with_publication(cred, pub_cfg).unwrap();
    let options = spl_transport::RequestOptions {
        response_cap: 1024 * 1024,
        replay: spl_transport::ReplayPolicy::ReplaySafe,
        observer: None,
    };

    let fence_clone = fence.clone();
    let state_clone = relay.state.clone();
    tokio::spawn(async move {
        // Wait until first dial occurs, then disable fence during backoff
        while state_clone.ws_dials.load(Ordering::SeqCst) == 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        fence_clone.permit.store(1, Ordering::SeqCst); // Disabled
    });

    let err = client
        .request("GET", "/test", &[], b"", options)
        .await
        .unwrap_err();

    assert!(matches!(err, spl_transport::RequestError::RelayDisabled));
    assert_eq!(relay.state.ws_dials.load(Ordering::SeqCst), 1);
    relay.abort();
}

struct StaleIncarnationFence;

impl spl_transport::RelayFence for StaleIncarnationFence {
    fn permit(&self, incarnation: u64) -> spl_transport::RelayPermit {
        if incarnation == 2 {
            spl_transport::RelayPermit::Allow
        } else {
            spl_transport::RelayPermit::Retired
        }
    }
    fn with_publication(&self, f: &mut dyn FnMut()) {
        f();
    }
}

#[tokio::test]
#[expect(
    clippy::large_futures,
    reason = "the copied transport future keeps its established stack layout; this site goes red if a later refactor shrinks it"
)]
async fn relay_fence_stale_incarnation_retires() {
    let (pin, acceptor) = tls_pair_with_pin();
    let now = epoch_secs();
    let token = mint_jwt(now, now + 10_000);
    let relay = spawn_combined_relay(acceptor, CombinedWsMode::AcceptAny, token.clone()).await;
    let cred = relay_only_credential(pin, relay.origin.clone(), token);

    let tx = Arc::new(TestTransaction {
        outcome: std::sync::atomic::AtomicU8::new(0),
        commits: std::sync::atomic::AtomicUsize::new(0),
    });
    let pub_cfg = spl_transport::TokenPublication {
        transaction: tx,
        fence: Some(Arc::new(StaleIncarnationFence)),
        incarnation: 1, // client is incarnation 1, fence requires 2
    };

    let client = TransportClient::new_relay_only_with_publication(cred, pub_cfg).unwrap();
    let options = spl_transport::RequestOptions::default();

    let err = client
        .request("GET", "/test", &[], b"", options)
        .await
        .unwrap_err();

    assert!(matches!(err, spl_transport::RequestError::RelayRetired));
    assert_eq!(relay.state.ws_dials.load(Ordering::SeqCst), 0);
    relay.abort();
}

struct SplitGuardFence {
    lock: std::sync::Mutex<()>,
}

impl spl_transport::RelayFence for SplitGuardFence {
    fn permit(&self, _incarnation: u64) -> spl_transport::RelayPermit {
        spl_transport::RelayPermit::Allow
    }
    fn with_publication(&self, f: &mut dyn FnMut()) {
        let _guard = self.lock.lock().unwrap();
        f();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[expect(
    clippy::large_futures,
    reason = "the copied transport future keeps its established stack layout; this site goes red if a later refactor shrinks it"
)]
async fn relay_publication_split_guard_mutex_synchronizes_state() {
    let (pin, acceptor) = tls_pair_with_pin();
    let now = epoch_secs();
    let old_token = mint_jwt(now - 1000, now - 10);
    let fresh_token = mint_jwt(now, now + 10_000);
    let relay =
        spawn_combined_relay(acceptor, CombinedWsMode::AcceptAny, fresh_token.clone()).await;
    let cred = relay_only_credential(pin, relay.origin.clone(), old_token);

    let (enter_tx, enter_rx) = std::sync::mpsc::channel();
    let (rel_tx, rel_rx) = std::sync::mpsc::channel();
    let tx = Arc::new(DroppedWaiterTx {
        entered: enter_tx,
        release: std::sync::Mutex::new(rel_rx),
    });
    let fence = Arc::new(SplitGuardFence {
        lock: std::sync::Mutex::new(()),
    });
    let pub_cfg = spl_transport::TokenPublication {
        transaction: tx,
        fence: Some(fence.clone()),
        incarnation: 1,
    };

    let client = TransportClient::new_relay_only_with_publication(cred, pub_cfg).unwrap();
    let options = spl_transport::RequestOptions::default();

    let req_task =
        tokio::spawn(async move { client.request("GET", "/test", &[], b"", options).await });

    // Wait until commit is entered (which is inside with_publication)
    enter_rx.recv().unwrap();

    // Verify fence lock is currently held by with_publication
    assert!(
        fence.lock.try_lock().is_err(),
        "fence lock must be held during publication"
    );

    // Release commit
    rel_tx.send(()).unwrap();

    let outcome = req_task.await.unwrap().unwrap();
    assert_eq!(outcome.response.status, 200);

    // After publication finishes, fence lock is released
    assert!(fence.lock.try_lock().is_ok());
    relay.abort();
}

// // =========================================================================
// open_carrier AC1 / AC2 / AC3 / AC4 tests
// =========================================================================

#[tokio::test]
#[expect(
    clippy::large_futures,
    reason = "the copied transport future keeps its established stack layout; this site goes red if a later refactor shrinks it"
)]
async fn open_carrier_direct_succeeds_while_relay_disabled() {
    let (pin, acceptor) = tls_pair_with_pin();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();

    tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let _tls = acceptor.accept(tcp).await.unwrap();
    });

    let now = epoch_secs();
    let token = mint_jwt(now, now + 10_000);
    let mut cred = relay_credential(pin, port, "https://invalid.relay.test".into(), token);
    cred.endpoints = vec![EndpointAddr {
        host: "127.0.0.1".into(),
        port,
    }];

    let fence = Arc::new(TestFence {
        permit: std::sync::atomic::AtomicU8::new(1), // Disabled
    });
    let tx = Arc::new(TestTransaction {
        outcome: std::sync::atomic::AtomicU8::new(0),
        commits: std::sync::atomic::AtomicUsize::new(0),
    });
    let pub_cfg = spl_transport::TokenPublication {
        transaction: tx,
        fence: Some(fence),
        incarnation: 1,
    };

    let client = TransportClient::new_with_publication(cred, pub_cfg).unwrap();
    let obs = spl_transport::OperationObserver::new();

    let _carrier = client.open_carrier(Some(&obs)).await.unwrap();
    assert_eq!(obs.dial_attempts(), 1);
    assert_eq!(
        obs.selected_path(),
        Some(spl_transport::SelectedPath::Direct)
    );
}

#[tokio::test]
#[expect(
    clippy::large_futures,
    reason = "the copied transport future keeps its established stack layout; this site goes red if a later refactor shrinks it"
)]
async fn open_carrier_initial_relay_denial_does_not_dial() {
    let (pin, acceptor) = tls_pair_with_pin();
    let now = epoch_secs();
    let token = mint_jwt(now, now + 10_000);
    let relay = spawn_combined_relay(acceptor, CombinedWsMode::AcceptAny, token.clone()).await;
    let cred = relay_only_credential(pin, relay.origin.clone(), token);

    let fence = Arc::new(TestFence {
        permit: std::sync::atomic::AtomicU8::new(1), // Disabled
    });
    let tx = Arc::new(TestTransaction {
        outcome: std::sync::atomic::AtomicU8::new(0),
        commits: std::sync::atomic::AtomicUsize::new(0),
    });
    let pub_cfg = spl_transport::TokenPublication {
        transaction: tx,
        fence: Some(fence.clone()),
        incarnation: 1,
    };

    let client = TransportClient::new_relay_only_with_publication(cred, pub_cfg).unwrap();
    let obs = spl_transport::OperationObserver::new();

    // Fence disabled
    let Err(err) = client.open_carrier(Some(&obs)).await else {
        panic!("expected failure");
    };
    assert!(matches!(
        err,
        spl_transport::CarrierOpenError::RelayDisabled
    ));
    assert_eq!(relay.state.ws_dials.load(Ordering::SeqCst), 0);
    assert_eq!(obs.dial_attempts(), 0);
    assert_eq!(obs.selected_path(), None);

    // Fence retired
    fence.permit.store(2, Ordering::SeqCst);
    let obs2 = spl_transport::OperationObserver::new();
    let Err(err2) = client.open_carrier(Some(&obs2)).await else {
        panic!("expected failure");
    };
    assert!(matches!(
        err2,
        spl_transport::CarrierOpenError::RelayRetired
    ));
    assert_eq!(relay.state.ws_dials.load(Ordering::SeqCst), 0);
    assert_eq!(obs2.dial_attempts(), 0);
    assert_eq!(obs2.selected_path(), None);

    relay.abort();
}

#[tokio::test]
#[expect(
    clippy::large_futures,
    reason = "the copied transport future keeps its established stack layout; this site goes red if a later refactor shrinks it"
)]
async fn open_carrier_fence_disabled_during_backoff_aborts_retry() {
    let (pin, acceptor) = tls_pair_with_pin();
    let now = epoch_secs();
    let token = mint_jwt(now, now + 10_000);
    let relay =
        spawn_combined_relay(acceptor, CombinedWsMode::UpgradeReject(503), token.clone()).await;
    let cred = relay_only_credential(pin, relay.origin.clone(), token);

    let fence = Arc::new(TestFence {
        permit: std::sync::atomic::AtomicU8::new(0), // Allow
    });
    let tx = Arc::new(TestTransaction {
        outcome: std::sync::atomic::AtomicU8::new(0),
        commits: std::sync::atomic::AtomicUsize::new(0),
    });
    let pub_cfg = spl_transport::TokenPublication {
        transaction: tx,
        fence: Some(fence.clone()),
        incarnation: 1,
    };

    let client = TransportClient::new_relay_only_with_publication(cred, pub_cfg).unwrap();
    let fence_clone = fence.clone();
    let state_clone = relay.state.clone();

    tokio::spawn(async move {
        while state_clone.ws_dials.load(Ordering::SeqCst) == 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        fence_clone.permit.store(1, Ordering::SeqCst); // Disabled
    });

    let Err(err) = client.open_carrier(None).await else {
        panic!("expected failure");
    };
    assert!(matches!(
        err,
        spl_transport::CarrierOpenError::RelayDisabled
    ));
    assert_eq!(relay.state.ws_dials.load(Ordering::SeqCst), 1);

    relay.abort();
}

struct BarrierWaitFence {
    entered: std::sync::mpsc::Sender<()>,
    release: std::sync::Mutex<std::sync::mpsc::Receiver<()>>,
    permit_val: std::sync::atomic::AtomicU8,
}

impl spl_transport::RelayFence for BarrierWaitFence {
    fn permit(&self, _incarnation: u64) -> spl_transport::RelayPermit {
        match self.permit_val.load(Ordering::SeqCst) {
            0 => spl_transport::RelayPermit::Allow,
            1 => spl_transport::RelayPermit::Disabled,
            _ => spl_transport::RelayPermit::Retired,
        }
    }
    fn with_publication(&self, f: &mut dyn FnMut()) {
        let _ = self.entered.send(());
        self.release
            .lock()
            .unwrap()
            .recv_timeout(std::time::Duration::from_secs(30))
            .expect("barrier timed out");
        f();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[expect(
    clippy::large_futures,
    reason = "the copied transport future keeps its established stack layout; this site goes red if a later refactor shrinks it"
)]
async fn open_carrier_retirement_during_refresh_prevents_publication_and_redial() {
    let (pin, acceptor) = tls_pair_with_pin();
    let now = epoch_secs();
    let expired_token = mint_jwt(now - 1000, now - 10);
    let fresh_token = mint_jwt(now, now + 10_000);
    let relay =
        spawn_combined_relay(acceptor, CombinedWsMode::AcceptAny, fresh_token.clone()).await;
    let cred = relay_only_credential(pin, relay.origin.clone(), expired_token.clone());

    let (enter_tx, enter_rx) = std::sync::mpsc::channel();
    let (rel_tx, rel_rx) = std::sync::mpsc::channel();
    let tx = Arc::new(TestTransaction {
        outcome: std::sync::atomic::AtomicU8::new(0),
        commits: std::sync::atomic::AtomicUsize::new(0),
    });
    let fence = Arc::new(BarrierWaitFence {
        entered: enter_tx,
        release: std::sync::Mutex::new(rel_rx),
        permit_val: std::sync::atomic::AtomicU8::new(0), // Allow initially
    });
    let pub_cfg = spl_transport::TokenPublication {
        transaction: tx.clone(),
        fence: Some(fence.clone()),
        incarnation: 1,
    };

    let client = TransportClient::new_relay_only_with_publication(cred, pub_cfg).unwrap();
    let live_token_mutex = client.live_token_mutex_for_test().unwrap();
    let obs = spl_transport::OperationObserver::new();
    let obs_task = obs.clone();

    let open_task = tokio::spawn(async move { client.open_carrier(Some(&obs_task)).await });

    // Wait until with_publication is entered
    enter_rx
        .recv_timeout(std::time::Duration::from_secs(30))
        .expect("barrier timed out");

    // Retire the fence before with_publication body runs permit check
    fence.permit_val.store(2, Ordering::SeqCst); // Retired

    // Release with_publication
    rel_tx.send(()).unwrap();

    let res = open_task.await.unwrap();
    let Err(err) = res else {
        panic!("expected failure");
    };
    assert!(matches!(err, spl_transport::CarrierOpenError::RelayRetired));
    assert_eq!(tx.commits.load(Ordering::SeqCst), 0);
    assert_eq!(
        live_token_mutex.lock().await.as_str(),
        expired_token.as_str()
    );
    assert_eq!(relay.state.ws_dials.load(Ordering::SeqCst), 0);
    assert_eq!(obs.selected_path(), None);
    assert_eq!(obs.dial_attempts(), 0);
    relay.abort();
}

#[tokio::test]
#[expect(
    clippy::large_futures,
    reason = "the copied transport future keeps its established stack layout; this site goes red if a later refactor shrinks it"
)]
async fn open_carrier_remote_401_is_transport_unauthorized() {
    let (pin, acceptor) = tls_pair_with_pin();
    let now = epoch_secs();
    let token = mint_jwt(now, now + 10_000);
    let relay =
        spawn_combined_relay(acceptor, CombinedWsMode::AlwaysUnauthorized, token.clone()).await;
    let cred = relay_only_credential(pin, relay.origin.clone(), token);

    let fence = Arc::new(TestFence {
        permit: std::sync::atomic::AtomicU8::new(0), // Allow
    });
    let tx = Arc::new(TestTransaction {
        outcome: std::sync::atomic::AtomicU8::new(0),
        commits: std::sync::atomic::AtomicUsize::new(0),
    });
    let pub_cfg = spl_transport::TokenPublication {
        transaction: tx,
        fence: Some(fence),
        incarnation: 1,
    };

    let client = TransportClient::new_relay_only_with_publication(cred, pub_cfg).unwrap();

    let Err(err) = client.open_carrier(None).await else {
        panic!("expected failure");
    };
    assert!(matches!(
        err,
        spl_transport::CarrierOpenError::Transport(TransportError::Relay(RelayError::Unauthorized))
    ));
    relay.abort();
}

#[tokio::test]
#[expect(
    clippy::large_futures,
    reason = "the copied transport future keeps its established stack layout; this site goes red if a later refactor shrinks it"
)]
async fn open_carrier_proactive_publication_unchanged_surfaces_rejected() {
    let (pin, acceptor) = tls_pair_with_pin();
    let now = epoch_secs();
    let expired_token = mint_jwt(now - 1000, now - 10);
    let fresh_token = mint_jwt(now, now + 10_000);
    let relay = spawn_combined_relay(acceptor, CombinedWsMode::AcceptAny, fresh_token).await;
    let cred = relay_only_credential(pin, relay.origin.clone(), expired_token.clone());

    let tx = Arc::new(TestTransaction {
        outcome: std::sync::atomic::AtomicU8::new(1), // Unchanged
        commits: std::sync::atomic::AtomicUsize::new(0),
    });
    let pub_cfg = spl_transport::TokenPublication {
        transaction: tx.clone(),
        fence: None,
        incarnation: 1,
    };

    let client = TransportClient::new_relay_only_with_publication(cred, pub_cfg).unwrap();
    let live_token_mutex = client.live_token_mutex_for_test().unwrap();

    let Err(err) = client.open_carrier(None).await else {
        panic!("expected failure");
    };
    assert!(matches!(
        err,
        spl_transport::CarrierOpenError::PublicationRejected
    ));
    assert_eq!(tx.commits.load(Ordering::SeqCst), 1);
    assert_eq!(
        live_token_mutex.lock().await.as_str(),
        expired_token.as_str()
    );
    assert_eq!(relay.state.ws_dials.load(Ordering::SeqCst), 0);

    relay.abort();
}

#[tokio::test]
#[expect(
    clippy::large_futures,
    reason = "the copied transport future keeps its established stack layout; this site goes red if a later refactor shrinks it"
)]
async fn open_carrier_proactive_publication_indeterminate_latches_ineligible() {
    let (pin, acceptor) = tls_pair_with_pin();
    let now = epoch_secs();
    let expired_token = mint_jwt(now - 1000, now - 10);
    let fresh_token = mint_jwt(now, now + 10_000);
    let relay = spawn_combined_relay(acceptor, CombinedWsMode::AcceptAny, fresh_token).await;
    let cred = relay_only_credential(pin, relay.origin.clone(), expired_token.clone());

    let tx = Arc::new(TestTransaction {
        outcome: std::sync::atomic::AtomicU8::new(2), // Indeterminate
        commits: std::sync::atomic::AtomicUsize::new(0),
    });
    let pub_cfg = spl_transport::TokenPublication {
        transaction: tx.clone(),
        fence: None,
        incarnation: 1,
    };

    let client = TransportClient::new_relay_only_with_publication(cred, pub_cfg).unwrap();
    let live_token_mutex = client.live_token_mutex_for_test().unwrap();

    let Err(err) = client.open_carrier(None).await else {
        panic!("expected failure");
    };
    assert!(matches!(
        err,
        spl_transport::CarrierOpenError::PublicationIndeterminate
    ));
    assert_eq!(tx.commits.load(Ordering::SeqCst), 1);
    assert_eq!(
        live_token_mutex.lock().await.as_str(),
        expired_token.as_str()
    );
    assert_eq!(relay.state.ws_dials.load(Ordering::SeqCst), 0);

    // Subsequent open_carrier fails immediately because client is ineligible
    let Err(err2) = client.open_carrier(None).await else {
        panic!("expected failure");
    };
    assert!(matches!(
        err2,
        spl_transport::CarrierOpenError::PublicationIndeterminate
    ));
    assert_eq!(relay.state.ws_dials.load(Ordering::SeqCst), 0);

    relay.abort();
}

#[tokio::test]
#[expect(
    clippy::large_futures,
    reason = "the copied transport future keeps its established stack layout; this site goes red if a later refactor shrinks it"
)]
async fn open_carrier_reactive_publication_unchanged_surfaces_rejected() {
    let (pin, acceptor) = tls_pair_with_pin();
    let now = epoch_secs();
    let old_token = mint_jwt(now, now + 10_000);
    let fresh_token = mint_jwt(now, now + 20_000);
    let relay = spawn_combined_relay(acceptor, CombinedWsMode::FreshOnly, fresh_token).await;
    let cred = relay_only_credential(pin, relay.origin.clone(), old_token.clone());

    let tx = Arc::new(TestTransaction {
        outcome: std::sync::atomic::AtomicU8::new(1), // Unchanged
        commits: std::sync::atomic::AtomicUsize::new(0),
    });
    let pub_cfg = spl_transport::TokenPublication {
        transaction: tx.clone(),
        fence: None,
        incarnation: 1,
    };

    let client = TransportClient::new_relay_only_with_publication(cred, pub_cfg).unwrap();
    let live_token_mutex = client.live_token_mutex_for_test().unwrap();

    let Err(err) = client.open_carrier(None).await else {
        panic!("expected failure");
    };
    assert!(matches!(
        err,
        spl_transport::CarrierOpenError::PublicationRejected
    ));
    assert_eq!(tx.commits.load(Ordering::SeqCst), 1);
    assert_eq!(live_token_mutex.lock().await.as_str(), old_token.as_str());
    assert_eq!(relay.state.ws_dials.load(Ordering::SeqCst), 1);

    relay.abort();
}

#[tokio::test]
#[expect(
    clippy::large_futures,
    reason = "the copied transport future keeps its established stack layout; this site goes red if a later refactor shrinks it"
)]
async fn open_carrier_reactive_publication_indeterminate_latches_ineligible() {
    let (pin, acceptor) = tls_pair_with_pin();
    let now = epoch_secs();
    let old_token = mint_jwt(now, now + 10_000);
    let fresh_token = mint_jwt(now, now + 20_000);
    let relay = spawn_combined_relay(acceptor, CombinedWsMode::FreshOnly, fresh_token).await;
    let cred = relay_only_credential(pin, relay.origin.clone(), old_token.clone());

    let tx = Arc::new(TestTransaction {
        outcome: std::sync::atomic::AtomicU8::new(2), // Indeterminate
        commits: std::sync::atomic::AtomicUsize::new(0),
    });
    let pub_cfg = spl_transport::TokenPublication {
        transaction: tx.clone(),
        fence: None,
        incarnation: 1,
    };

    let client = TransportClient::new_relay_only_with_publication(cred, pub_cfg).unwrap();
    let live_token_mutex = client.live_token_mutex_for_test().unwrap();

    let Err(err) = client.open_carrier(None).await else {
        panic!("expected failure");
    };
    assert!(matches!(
        err,
        spl_transport::CarrierOpenError::PublicationIndeterminate
    ));
    assert_eq!(tx.commits.load(Ordering::SeqCst), 1);
    assert_eq!(live_token_mutex.lock().await.as_str(), old_token.as_str());
    assert_eq!(relay.state.ws_dials.load(Ordering::SeqCst), 1);

    // Subsequent open_carrier fails immediately because client is ineligible
    let Err(err2) = client.open_carrier(None).await else {
        panic!("expected failure");
    };
    assert!(matches!(
        err2,
        spl_transport::CarrierOpenError::PublicationIndeterminate
    ));
    assert_eq!(relay.state.ws_dials.load(Ordering::SeqCst), 1);

    relay.abort();
}

#[tokio::test]
#[expect(
    clippy::large_futures,
    reason = "the copied transport future keeps its established stack layout; this site goes red if a later refactor shrinks it"
)]
async fn open_carrier_ineligible_lan_recovery_and_subsequent_exhaustion() {
    let (pin, acceptor) = tls_pair_with_pin();
    let now = epoch_secs();
    let expired_token = mint_jwt(now - 1000, now - 10);
    let fresh_token = mint_jwt(now, now + 10_000);
    let relay =
        spawn_combined_relay(acceptor.clone(), CombinedWsMode::AcceptAny, fresh_token).await;

    let unused_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let lan_port = unused_listener.local_addr().unwrap().port();
    drop(unused_listener);

    let mut cred = relay_credential(pin, lan_port, relay.origin.clone(), expired_token);
    cred.endpoints = vec![EndpointAddr {
        host: "127.0.0.1".into(),
        port: lan_port,
    }];

    let tx = Arc::new(TestTransaction {
        outcome: std::sync::atomic::AtomicU8::new(2), // Indeterminate
        commits: std::sync::atomic::AtomicUsize::new(0),
    });
    let pub_cfg = spl_transport::TokenPublication {
        transaction: tx.clone(),
        fence: None,
        incarnation: 1,
    };

    let client = TransportClient::new_with_publication(cred, pub_cfg).unwrap();

    // Call 1: Direct LAN fails, falls back to relay, proactive refresh triggers Indeterminate commit
    let Err(err1) = client.open_carrier(None).await else {
        panic!("expected failure");
    };
    assert!(matches!(
        err1,
        spl_transport::CarrierOpenError::PublicationIndeterminate
    ));
    assert_eq!(tx.commits.load(Ordering::SeqCst), 1);
    assert_eq!(relay.state.ws_dials.load(Ordering::SeqCst), 0);

    // Call 2: Direct LAN recovers (bind listener). open_carrier must succeed directly despite relay ineligibility.
    let listener = TcpListener::bind(("127.0.0.1", lan_port)).await.unwrap();
    let acceptor_clone = acceptor.clone();
    let lan_task = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let _tls = acceptor_clone.accept(tcp).await.unwrap();
    });

    let obs = spl_transport::OperationObserver::new();
    let _carrier = client.open_carrier(Some(&obs)).await.unwrap();
    assert_eq!(
        obs.selected_path(),
        Some(spl_transport::SelectedPath::Direct)
    );
    assert_eq!(relay.state.ws_dials.load(Ordering::SeqCst), 0);
    lan_task.await.unwrap();

    // Call 3: LAN is down again. Direct LAN exhausted, ineligible flag returns PublicationIndeterminate with zero ws_dials.
    let Err(err3) = client.open_carrier(None).await else {
        panic!("expected failure");
    };
    assert!(matches!(
        err3,
        spl_transport::CarrierOpenError::PublicationIndeterminate
    ));
    assert_eq!(relay.state.ws_dials.load(Ordering::SeqCst), 0);

    relay.abort();
}

#[tokio::test]
#[expect(
    clippy::large_futures,
    reason = "the copied transport future keeps its established stack layout; this site goes red if a later refactor shrinks it"
)]
async fn open_carrier_fence_stale_incarnation_retires_and_fresh_succeeds() {
    let (pin, acceptor) = tls_pair_with_pin();
    let now = epoch_secs();
    let token = mint_jwt(now, now + 10_000);
    let relay = spawn_combined_relay(acceptor, CombinedWsMode::AcceptAny, token.clone()).await;
    let cred = relay_only_credential(pin, relay.origin.clone(), token);

    let tx = Arc::new(TestTransaction {
        outcome: std::sync::atomic::AtomicU8::new(0),
        commits: std::sync::atomic::AtomicUsize::new(0),
    });
    let shared_fence = Arc::new(StaleIncarnationFence);

    // Incarnation 1 is stale => Retired
    let pub_stale = spl_transport::TokenPublication {
        transaction: tx.clone(),
        fence: Some(shared_fence.clone()),
        incarnation: 1,
    };
    let stale_client =
        TransportClient::new_relay_only_with_publication(cred.clone(), pub_stale).unwrap();
    let Err(err) = stale_client.open_carrier(None).await else {
        panic!("expected failure");
    };
    assert!(matches!(err, spl_transport::CarrierOpenError::RelayRetired));
    assert_eq!(relay.state.ws_dials.load(Ordering::SeqCst), 0);

    // Incarnation 2 is active => Allowed and dials
    let pub_active = spl_transport::TokenPublication {
        transaction: tx,
        fence: Some(shared_fence),
        incarnation: 2,
    };
    let active_client = TransportClient::new_relay_only_with_publication(cred, pub_active).unwrap();
    let obs = spl_transport::OperationObserver::new();
    let _carrier = active_client.open_carrier(Some(&obs)).await.unwrap();
    assert_eq!(
        obs.selected_path(),
        Some(spl_transport::SelectedPath::Relay)
    );
    assert_eq!(relay.state.ws_dials.load(Ordering::SeqCst), 1);

    relay.abort();
}

struct RacingFence {
    lock: std::sync::Mutex<()>,
    retired: std::sync::atomic::AtomicBool,
    resume_publication: std::sync::Mutex<Option<std::sync::mpsc::Receiver<()>>>,
}

impl spl_transport::RelayFence for RacingFence {
    fn permit(&self, _incarnation: u64) -> spl_transport::RelayPermit {
        if self.retired.load(Ordering::SeqCst) {
            spl_transport::RelayPermit::Retired
        } else {
            spl_transport::RelayPermit::Allow
        }
    }
    fn with_publication(&self, f: &mut dyn FnMut()) {
        let resume = {
            let _guard = self.lock.lock().unwrap();
            let resume = self.resume_publication.lock().unwrap().take();
            f();
            resume
        };
        if let Some(resume) = resume {
            resume
                .recv_timeout(std::time::Duration::from_secs(30))
                .expect("retirement barrier timed out");
        }
    }
}

struct CapturingTx {
    entered: std::sync::mpsc::Sender<()>,
    release: std::sync::Mutex<std::sync::mpsc::Receiver<()>>,
    committed_token: std::sync::Mutex<Option<String>>,
}

impl spl_transport::TokenTransaction for CapturingTx {
    fn commit(&self, ctx: spl_transport::TokenCommitContext<'_>) -> spl_transport::TokenCommit {
        let _ = self.entered.send(());
        self.release
            .lock()
            .unwrap()
            .recv_timeout(std::time::Duration::from_secs(30))
            .expect("barrier timed out");
        *self.committed_token.lock().unwrap() = Some(ctx.token.to_string());
        spl_transport::TokenCommit::Committed { generation: 1 }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[expect(
    clippy::large_futures,
    reason = "the copied transport future keeps its established stack layout; this site goes red if a later refactor shrinks it"
)]
async fn open_carrier_publication_wins_race_updates_token_and_aborts_on_retired_fence() {
    let (pin, acceptor) = tls_pair_with_pin();
    let now = epoch_secs();
    let old_token = mint_jwt(now, now + 10_000);
    let fresh_token = mint_jwt(now, now + 20_000);
    let relay =
        spawn_combined_relay(acceptor, CombinedWsMode::FreshOnly, fresh_token.clone()).await;
    let cred = relay_only_credential(pin, relay.origin.clone(), old_token);

    let (enter_tx, enter_rx) = std::sync::mpsc::channel();
    let (rel_tx, rel_rx) = std::sync::mpsc::channel();
    let (resume_tx, resume_rx) = std::sync::mpsc::channel();
    let tx = Arc::new(CapturingTx {
        entered: enter_tx,
        release: std::sync::Mutex::new(rel_rx),
        committed_token: std::sync::Mutex::new(None),
    });
    let fence = Arc::new(RacingFence {
        lock: std::sync::Mutex::new(()),
        retired: std::sync::atomic::AtomicBool::new(false),
        resume_publication: std::sync::Mutex::new(Some(resume_rx)),
    });
    let pub_cfg = spl_transport::TokenPublication {
        transaction: tx.clone(),
        fence: Some(fence.clone()),
        incarnation: 1,
    };

    let client = TransportClient::new_relay_only_with_publication(cred, pub_cfg).unwrap();
    let live_token_mutex = client.live_token_mutex_for_test().unwrap();

    let open_task = tokio::spawn(async move { client.open_carrier(None).await });

    // Wait until commit is entered in blocking thread (inside with_publication)
    enter_rx
        .recv_timeout(std::time::Duration::from_secs(30))
        .expect("barrier timed out");

    // Spawn task to retire fence via with_publication (blocks until publication finishes)
    let fence_clone = fence.clone();
    let retire_task = tokio::task::spawn_blocking(move || {
        fence_clone.with_publication(&mut || {
            fence_clone.retired.store(true, Ordering::SeqCst);
        });
    });

    // Release commit so publication completes
    rel_tx.send(()).unwrap();
    retire_task.await.unwrap();
    // The caller must observe retirement before retrying the dial; scheduling the
    // retirement task alone does not establish that ordering.
    resume_tx.send(()).unwrap();

    let res = open_task.await.unwrap();
    let Err(err) = res else {
        panic!("expected failure");
    };
    assert!(matches!(err, spl_transport::CarrierOpenError::RelayRetired));
    assert_eq!(
        tx.committed_token.lock().unwrap().as_deref(),
        Some(fresh_token.as_str())
    );
    assert_eq!(live_token_mutex.lock().await.as_str(), fresh_token.as_str());
    assert_eq!(relay.state.ws_dials.load(Ordering::SeqCst), 1);

    relay.abort();
}

struct ReactiveRetireFence {
    lock: std::sync::Mutex<()>,
    entered_with_pub: std::sync::mpsc::Sender<()>,
    release_with_pub: std::sync::Mutex<std::sync::mpsc::Receiver<()>>,
    retired: std::sync::atomic::AtomicBool,
}

impl spl_transport::RelayFence for ReactiveRetireFence {
    fn permit(&self, _incarnation: u64) -> spl_transport::RelayPermit {
        if self.retired.load(Ordering::SeqCst) {
            spl_transport::RelayPermit::Retired
        } else {
            spl_transport::RelayPermit::Allow
        }
    }
    fn with_publication(&self, f: &mut dyn FnMut()) {
        let _guard = self.lock.lock().unwrap();
        let _ = self.entered_with_pub.send(());
        self.release_with_pub
            .lock()
            .unwrap()
            .recv_timeout(std::time::Duration::from_secs(30))
            .expect("barrier timed out");
        f();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[expect(
    clippy::large_futures,
    reason = "the copied transport future keeps its established stack layout; this site goes red if a later refactor shrinks it"
)]
async fn open_carrier_retirement_wins_before_permit_prevents_commit_and_redial() {
    let (pin, acceptor) = tls_pair_with_pin();
    let now = epoch_secs();
    let old_token = mint_jwt(now, now + 10_000);
    let fresh_token = mint_jwt(now, now + 20_000);
    let relay = spawn_combined_relay(acceptor, CombinedWsMode::FreshOnly, fresh_token).await;
    let cred = relay_only_credential(pin, relay.origin.clone(), old_token.clone());

    let (enter_pub_tx, enter_pub_rx) = std::sync::mpsc::channel();
    let (rel_pub_tx, rel_pub_rx) = std::sync::mpsc::channel();
    let fence = Arc::new(ReactiveRetireFence {
        lock: std::sync::Mutex::new(()),
        entered_with_pub: enter_pub_tx,
        release_with_pub: std::sync::Mutex::new(rel_pub_rx),
        retired: std::sync::atomic::AtomicBool::new(false),
    });
    let tx = Arc::new(TestTransaction {
        outcome: std::sync::atomic::AtomicU8::new(0),
        commits: std::sync::atomic::AtomicUsize::new(0),
    });
    let pub_cfg = spl_transport::TokenPublication {
        transaction: tx.clone(),
        fence: Some(fence.clone()),
        incarnation: 1,
    };

    let client = TransportClient::new_relay_only_with_publication(cred, pub_cfg).unwrap();
    let live_token_mutex = client.live_token_mutex_for_test().unwrap();

    let open_task = tokio::spawn(async move { client.open_carrier(None).await });

    // Wait until with_publication is entered (after initial 401 WS dial and HTTPS refresh)
    enter_pub_rx
        .recv_timeout(std::time::Duration::from_secs(30))
        .expect("barrier timed out");

    // Retire the fence while with_publication is paused before f()
    fence.retired.store(true, Ordering::SeqCst);

    // Release with_publication so f() runs and checks permit
    rel_pub_tx.send(()).unwrap();

    let res = open_task.await.unwrap();
    let Err(err) = res else {
        panic!("expected failure");
    };
    assert!(matches!(err, spl_transport::CarrierOpenError::RelayRetired));
    assert_eq!(tx.commits.load(Ordering::SeqCst), 0);
    assert_eq!(live_token_mutex.lock().await.as_str(), old_token.as_str());
    assert_eq!(relay.state.ws_dials.load(Ordering::SeqCst), 1);

    relay.abort();
}

#[tokio::test]
#[expect(
    clippy::large_futures,
    reason = "the copied transport future keeps its established stack layout; this site goes red if a later refactor shrinks it"
)]
async fn open_carrier_canonical_mixed_six_attempts_with_observer() {
    let (pin, acceptor) = tls_pair_with_pin();
    let now = epoch_secs();
    let expired_token = mint_jwt(now - 1000, now - 10);
    let fresh_token = mint_jwt(now, now + 10_000);
    let relay = spawn_combined_relay(acceptor, CombinedWsMode::FreshOnly, fresh_token).await;

    let unused_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let closed_port = unused_listener.local_addr().unwrap().port();
    drop(unused_listener);

    let mut cred = relay_credential(pin, closed_port, relay.origin.clone(), expired_token);
    cred.endpoints = vec![EndpointAddr {
        host: "127.0.0.1".into(),
        port: closed_port,
    }];

    let client = TransportClient::new(cred, None).unwrap();
    let obs = spl_transport::OperationObserver::new();

    let _carrier = client.open_carrier(Some(&obs)).await.unwrap();

    // 5 LAN retries + 1 relay dial = 6
    assert_eq!(obs.dial_attempts(), 6);
    assert_eq!(obs.direct_successes(), 0);
    assert_eq!(obs.relay_successes(), 1);
    assert_eq!(
        obs.selected_path(),
        Some(spl_transport::SelectedPath::Relay)
    );
    assert_eq!(relay.state.refreshes.load(Ordering::SeqCst), 1);
    assert_eq!(relay.state.ws_dials.load(Ordering::SeqCst), 1);

    relay.abort();
}

#[tokio::test]
#[expect(
    clippy::large_futures,
    reason = "the copied transport future keeps its established stack layout; this site goes red if a later refactor shrinks it"
)]
async fn open_carrier_observer_mixed_direct_then_relay_accumulates() {
    let (pin, acceptor) = tls_pair_with_pin();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let lan_accepts = Arc::new(AtomicUsize::new(0));
    let lan_accepts_clone = lan_accepts.clone();
    let acceptor_clone = acceptor.clone();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            lan_accepts_clone.fetch_add(1, Ordering::SeqCst);
            let acceptor = acceptor_clone.clone();
            tokio::spawn(async move {
                if let Ok(mut tls) = acceptor.accept(tcp).await {
                    let mut buf = [0u8; 1024];
                    let _ = tls.read(&mut buf).await;
                }
            });
        }
    });

    let mut cred_direct =
        relay_credential(pin.clone(), port, "http://unused".into(), String::new());
    cred_direct.relay_origin = None;
    cred_direct.device_token = None;
    let client_direct = TransportClient::new(cred_direct, None).unwrap();
    let obs = spl_transport::OperationObserver::new();

    let carrier1 = client_direct.open_carrier(Some(&obs)).await.unwrap();
    drop(carrier1);

    assert_eq!(lan_accepts.load(Ordering::SeqCst), 1);
    assert_eq!(obs.dial_attempts(), 1);
    assert_eq!(obs.direct_successes(), 1);
    assert_eq!(obs.relay_successes(), 0);
    assert_eq!(
        obs.selected_path(),
        Some(spl_transport::SelectedPath::Direct)
    );

    let now = epoch_secs();
    let token = mint_jwt(now, now + 10_000);
    let relay = spawn_combined_relay(acceptor, CombinedWsMode::AcceptAny, token.clone()).await;
    let cred_relay = relay_only_credential(pin, relay.origin.clone(), token);
    let client_relay = TransportClient::new_relay_only(cred_relay, None).unwrap();

    let carrier2 = client_relay.open_carrier(Some(&obs)).await.unwrap();
    drop(carrier2);

    assert_eq!(lan_accepts.load(Ordering::SeqCst), 1);
    assert_eq!(relay.state.ws_dials.load(Ordering::SeqCst), 1);
    assert_eq!(obs.dial_attempts(), 2);
    assert_eq!(obs.direct_successes(), 1);
    assert_eq!(obs.relay_successes(), 1);
    assert_eq!(
        obs.selected_path(),
        Some(spl_transport::SelectedPath::Relay)
    );

    relay.abort();
}

#[tokio::test]
#[expect(
    clippy::large_futures,
    reason = "the copied transport future keeps its established stack layout; this site goes red if a later refactor shrinks it"
)]
async fn open_carrier_observer_counts_match_ws_dials_not_tcp_accepts() {
    let (pin, acceptor) = tls_pair_with_pin();
    let now = epoch_secs();
    let expired_token = mint_jwt(now - 1000, now - 10);
    let fresh_token = mint_jwt(now, now + 10_000);
    let relay = spawn_combined_relay(acceptor, CombinedWsMode::FreshOnly, fresh_token).await;
    let cred = relay_only_credential(pin, relay.origin.clone(), expired_token);
    let client = TransportClient::new_relay_only(cred, None).unwrap();
    let obs = spl_transport::OperationObserver::new();

    let carrier = client.open_carrier(Some(&obs)).await.unwrap();
    drop(carrier);

    // 1 HTTPS refresh accept + 1 WS dial accept = 2 tcp accepts
    assert_eq!(relay.state.tcp_accepts.load(Ordering::SeqCst), 2);
    assert_eq!(relay.state.ws_dials.load(Ordering::SeqCst), 1);
    assert_eq!(obs.dial_attempts(), 1);
    assert_eq!(obs.direct_successes(), 0);
    assert_eq!(obs.relay_successes(), 1);
    assert_eq!(
        obs.selected_path(),
        Some(spl_transport::SelectedPath::Relay)
    );

    relay.abort();
}

#[tokio::test]
#[expect(
    clippy::large_futures,
    reason = "the copied transport future keeps its established stack layout; this site goes red if a later refactor shrinks it"
)]
async fn open_carrier_failed_and_denied_dials_leave_selected_path_unset() {
    // 1. LAN exhaustion
    let (pin, _acceptor) = tls_pair_with_pin();
    let unused_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let closed_port = unused_listener.local_addr().unwrap().port();
    drop(unused_listener);

    let now = epoch_secs();
    let token = mint_jwt(now, now + 10_000);
    let mut cred = relay_credential(
        pin.clone(),
        closed_port,
        "https://invalid.relay.test".into(),
        token.clone(),
    );
    cred.relay_origin = None;
    cred.endpoints = vec![EndpointAddr {
        host: "127.0.0.1".into(),
        port: closed_port,
    }];
    let client = TransportClient::new(cred, None).unwrap();
    let obs1 = spl_transport::OperationObserver::new();
    let _ = client.open_carrier(Some(&obs1)).await;
    assert_eq!(obs1.selected_path(), None);
    assert_eq!(obs1.dial_attempts(), 5);
    assert_eq!(obs1.direct_successes(), 0);
    assert_eq!(obs1.relay_successes(), 0);

    // 2. Fence denial
    let cred2 = relay_only_credential(
        pin.clone(),
        "https://invalid.relay.test".into(),
        token.clone(),
    );
    let fence = Arc::new(TestFence {
        permit: std::sync::atomic::AtomicU8::new(1), // Disabled
    });
    let tx = Arc::new(TestTransaction {
        outcome: std::sync::atomic::AtomicU8::new(0),
        commits: std::sync::atomic::AtomicUsize::new(0),
    });
    let pub_cfg = spl_transport::TokenPublication {
        transaction: tx,
        fence: Some(fence),
        incarnation: 1,
    };
    let client2 = TransportClient::new_relay_only_with_publication(cred2, pub_cfg).unwrap();
    let obs2 = spl_transport::OperationObserver::new();
    let _ = client2.open_carrier(Some(&obs2)).await;
    assert_eq!(obs2.selected_path(), None);
    assert_eq!(obs2.dial_attempts(), 0);
    assert_eq!(obs2.direct_successes(), 0);
    assert_eq!(obs2.relay_successes(), 0);

    // 3. Terminal relay error
    let (_pin3, acceptor3) = tls_pair_with_pin();
    let relay = spawn_combined_relay(acceptor3, CombinedWsMode::Close(4402), token.clone()).await;
    let cred3 = relay_only_credential(pin, relay.origin.clone(), token);
    let client3 = TransportClient::new_relay_only(cred3, None).unwrap();
    let obs3 = spl_transport::OperationObserver::new();
    let _ = client3.open_carrier(Some(&obs3)).await;
    assert_eq!(obs3.selected_path(), None);
    assert_eq!(obs3.dial_attempts(), 1);
    assert_eq!(obs3.direct_successes(), 0);
    assert_eq!(obs3.relay_successes(), 0);
    relay.abort();
}

#[tokio::test]
#[expect(
    clippy::large_futures,
    reason = "the copied transport future keeps its established stack layout; this site goes red if a later refactor shrinks it"
)]
async fn open_carrier_relay_transient_linear_retry() {
    let (pin, acceptor) = tls_pair_with_pin();
    let now = epoch_secs();
    let token = mint_jwt(now, now + 10_000);
    let relay =
        spawn_combined_relay(acceptor, CombinedWsMode::UpgradeReject(503), token.clone()).await;
    let cred = relay_only_credential(pin, relay.origin.clone(), token);
    let client = TransportClient::new_relay_only(cred, None).unwrap();

    let obs = spl_transport::OperationObserver::new();
    let Err(err) = client.open_carrier(Some(&obs)).await else {
        panic!("expected failure");
    };
    assert!(matches!(
        err,
        spl_transport::CarrierOpenError::Transport(TransportError::Relay(RelayError::HomeOffline))
    ));
    assert_eq!(relay.state.ws_dials.load(Ordering::SeqCst), 5);
    assert_eq!(obs.dial_attempts(), 5);
    assert_eq!(obs.selected_path(), None);

    relay.abort();
}

#[tokio::test]
#[expect(
    clippy::large_futures,
    reason = "the copied transport future keeps its established stack layout; this site goes red if a later refactor shrinks it"
)]
async fn open_carrier_persist_hook_reconstructed_client_does_not_refresh_again() {
    let (pin, acceptor) = tls_pair_with_pin();
    let now = epoch_secs();
    let old_token = mint_jwt(now, now + 10_000);
    let fresh_token = mint_jwt(now, now + 20_000);
    let relay =
        spawn_combined_relay(acceptor, CombinedWsMode::FreshOnly, fresh_token.clone()).await;
    let credential = relay_only_credential(pin, relay.origin.clone(), old_token);
    let persisted = Arc::new(Mutex::new(credential.clone()));
    let persisted_for_hook = persisted.clone();
    let hook: TokenPersistHook = Arc::new(move |token, expires_at| {
        let mut credential = persisted_for_hook.lock().unwrap();
        credential.device_token = Some(token.to_string());
        credential.device_token_expires_at = Some(expires_at);
    });
    let client = TransportClient::new_relay_only(credential, Some(hook)).unwrap();

    let first_carrier = client.open_carrier(None).await.unwrap();
    let persisted_credential = persisted.lock().unwrap().clone();
    assert_eq!(
        persisted_credential.device_token.as_deref(),
        Some(fresh_token.as_str())
    );
    assert_eq!(
        persisted_credential.device_token_expires_at,
        Some(now + 20_000)
    );
    assert_eq!(relay.state.refreshes.load(Ordering::SeqCst), 1);

    drop(first_carrier);
    let restarted = TransportClient::new_relay_only(persisted_credential, None).unwrap();
    let _restarted_carrier = restarted.open_carrier(None).await.unwrap();
    assert_eq!(relay.state.refreshes.load(Ordering::SeqCst), 1);
    relay.abort();
}

// ============================================================================
// Hosted-relay credit-stall, shutdown, and bodyless-HTTP regression tests
// ============================================================================

struct CountingWriteIo<S> {
    inner: S,
    written: Arc<AtomicUsize>,
}

impl<S: AsyncRead + Unpin> AsyncRead for CountingWriteIo<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for CountingWriteIo<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        bytes: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        match Pin::new(&mut self.inner).poll_write(cx, bytes) {
            std::task::Poll::Ready(Ok(count)) => {
                self.written.fetch_add(count, Ordering::SeqCst);
                std::task::Poll::Ready(Ok(count))
            }
            other => other,
        }
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

struct HomeBridgeFixture {
    ca_pem: String,
    client_cert_pem: String,
    client_key_pem: String,
    ca_fp_prefix: Vec<u8>,
    home_config: HomeConfig,
}

fn home_bridge_fixture() -> HomeBridgeFixture {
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
    let mut client_params = CertificateParams::new(vec!["relay-bridge-test".to_owned()]).unwrap();
    client_params
        .extended_key_usages
        .push(ExtendedKeyUsagePurpose::ClientAuth);
    let client = client_params.signed_by(&client_key, &ca, &ca_key).unwrap();

    let mut roots = rustls::RootCertStore::empty();
    roots.add(ca_der.clone()).unwrap();
    let verifier: Arc<dyn ClientCertVerifier> =
        rustls::server::WebPkiClientVerifier::builder_with_provider(
            Arc::new(roots),
            Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
        )
        .build()
        .unwrap();
    let home_config = HomeConfig {
        certificate_chain: vec![CertificateDer::from(server.der().to_vec()), ca_der.clone()],
        private_key: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(server_key.serialize_der())),
        client_cert_verifier: verifier,
        mux_limits: MuxLimits::default(),
    };
    let ca_fp_prefix = spl_core::ca::sha256(ca_der.as_ref())[..16].to_vec();
    HomeBridgeFixture {
        ca_pem: ca.pem(),
        client_cert_pem: client.pem(),
        client_key_pem: client_key.serialize_pem(),
        ca_fp_prefix,
        home_config,
    }
}

impl HomeBridgeFixture {
    fn relay_only_credential(&self, relay_origin: String) -> Credential {
        let now = epoch_secs();
        let token = mint_jwt(now, now + 10_000);
        let expires_at = spl_core::jwt::decode_unverified_claims(&token).map(|claims| claims.exp);
        Credential {
            client_key_pem: self.client_key_pem.clone(),
            client_cert_pem: self.client_cert_pem.clone(),
            ca_chain_pem: vec![self.ca_pem.clone()],
            ca_fp_prefix: self.ca_fp_prefix.clone(),
            instance_id: INSTANCE_ID.into(),
            home_label: "Home".into(),
            endpoints: Vec::new(),
            home_attestation: None,
            local_endpoints: None,
            relay_origin: Some(relay_origin),
            device_token: Some(token),
            device_token_expires_at: expires_at,
        }
    }
}

struct AcceptedRelayedHome {
    connection: spl_home::HomeConnection,
    home_written: Arc<AtomicUsize>,
    client_to_home_bytes: Arc<AtomicUsize>,
    pump_task: JoinHandle<()>,
}

struct HomeRelayServer {
    origin: String,
    ws_dials: Arc<AtomicUsize>,
    first_accept: Arc<std::sync::OnceLock<tokio::time::Instant>>,
    accepted: tokio::sync::mpsc::UnboundedReceiver<AcceptedRelayedHome>,
    task: JoinHandle<()>,
}

impl HomeRelayServer {
    async fn start(fixture: &HomeBridgeFixture) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let origin = format!("http://127.0.0.1:{port}");
        let ws_dials = Arc::new(AtomicUsize::new(0));
        let ws_dials_bg = ws_dials.clone();
        let first_accept = Arc::new(std::sync::OnceLock::new());
        let accepted_at = first_accept.clone();
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        let home_cfg = fixture.home_config.clone();
        let task = tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                accepted_at.get_or_init(tokio::time::Instant::now);
                let ws_dials_conn = ws_dials_bg.clone();
                let tx_conn = tx.clone();
                let home_cfg_conn = home_cfg.clone();
                tokio::spawn(async move {
                    let Ok(ws) = accept_async(tcp).await else {
                        return;
                    };
                    ws_dials_conn.fetch_add(1, Ordering::SeqCst);
                    let (relay_side, server_side) = tokio::io::duplex(4 * 1024 * 1024);
                    let client_to_home = Arc::new(AtomicUsize::new(0));
                    let client_to_home_pump = client_to_home.clone();
                    let pump_task = tokio::spawn(async move {
                        let _ = pump_ws_counted(ws, relay_side, client_to_home_pump).await;
                    });
                    let home_written = Arc::new(AtomicUsize::new(0));
                    let counted_home = CountingWriteIo {
                        inner: server_side,
                        written: home_written.clone(),
                    };
                    if let Ok(connection) =
                        spl_home::HomeConnection::accept(counted_home, home_cfg_conn).await
                    {
                        let _ = tx_conn.send(AcceptedRelayedHome {
                            connection,
                            home_written,
                            client_to_home_bytes: client_to_home,
                            pump_task,
                        });
                    }
                });
            }
        });
        Self {
            origin,
            ws_dials,
            first_accept,
            accepted: rx,
            task,
        }
    }

    async fn next_home(&mut self) -> AcceptedRelayedHome {
        tokio::time::timeout(Duration::from_secs(5), self.accepted.recv())
            .await
            .expect("timed out waiting for relayed HomeConnection")
            .expect("relay server channel closed")
    }

    fn abort(self) {
        self.task.abort();
    }
}

async fn pump_ws_counted(
    ws: WebSocketStream<TcpStream>,
    relay_side: DuplexStream,
    client_to_home_bytes: Arc<AtomicUsize>,
) -> io::Result<()> {
    let (mut ws_sink, mut ws_stream) = ws.split();
    let (mut relay_read, mut relay_write) = tokio::io::split(relay_side);

    let to_inner = async move {
        while let Some(message) = ws_stream.next().await {
            match message.map_err(|_| {
                io::Error::new(io::ErrorKind::BrokenPipe, "relay websocket receive failed")
            })? {
                Message::Binary(bytes) => {
                    client_to_home_bytes.fetch_add(bytes.len(), Ordering::SeqCst);
                    relay_write.write_all(&bytes).await?;
                    relay_write.flush().await?;
                }
                Message::Close(_) => {
                    let _ = relay_write.shutdown().await;
                    return Ok(());
                }
                Message::Ping(_) | Message::Pong(_) => {}
                Message::Text(_) | Message::Frame(_) => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "relay tunnel received non-binary message",
                    ));
                }
            }
        }
        Ok(())
    };

    let to_ws = async move {
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            let n = relay_read.read(&mut buf).await?;
            if n == 0 {
                let _ = ws_sink.close().await;
                return Ok(());
            }
            ws_sink
                .send(Message::Binary(buf[..n].to_vec().into()))
                .await
                .map_err(|_| {
                    io::Error::new(io::ErrorKind::BrokenPipe, "relay websocket send failed")
                })?;
        }
    };

    tokio::select! {
        result = to_inner => result,
        result = to_ws => result,
    }
}

async fn start_streaming_relay_bridge(
    credential: Credential,
) -> journal_bridge::JournalBridgeHandle {
    let client = Arc::new(TransportClient::new_relay_only(credential, None).unwrap());
    journal_bridge::start(JournalBridgeConfig {
        opener: Arc::new(TestOpener { client }),
        bridge_names: neutral_bridge_names(),
        endpoint_hosts: vec!["127.0.0.1".into()],
        policy: BridgePolicy {
            stream_response: Arc::new(|head| head.path().starts_with("/stream")),
            max_request_body_bytes: 128 * 1024 * 1024,
            ..BridgePolicy::default()
        },
    })
    .await
    .unwrap()
}

async fn read_home_request_head(stream: &mut spl_home::HomeStream) -> String {
    let mut raw = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        let n = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut buf))
            .await
            .expect("timed out reading request head on HomeStream")
            .unwrap();
        assert_ne!(n, 0, "stream closed before request head completed");
        raw.extend_from_slice(&buf[..n]);
        if raw.windows(4).any(|w| w == b"\r\n\r\n") {
            return String::from_utf8_lossy(&raw).into_owned();
        }
    }
}

async fn write_home_until_credit_parked(
    stream: &mut spl_home::HomeStream,
    client_paused: tokio::sync::oneshot::Receiver<()>,
    parked: tokio::sync::oneshot::Sender<usize>,
) -> io::Result<()> {
    let min_replenished = INITIAL_WINDOW + spl_home::MAX_STAGED_WRITE_BYTES_PER_STREAM;
    let chunk = vec![0x42u8; 64 * 1024];
    let mut total = 0usize;
    let mut parked = Some(parked);
    let mut paused = false;
    tokio::pin!(client_paused);
    loop {
        let write = stream.write_all(&chunk);
        tokio::pin!(write);
        loop {
            if parked.is_none() {
                write.await?;
                total += chunk.len();
                break;
            }
            if paused && total > min_replenished {
                tokio::select! {
                    result = &mut write => {
                        result?;
                        total += chunk.len();
                        break;
                    }
                    () = tokio::time::sleep(Duration::from_millis(200)) => {
                        if let Some(tx) = parked.take() {
                            let _ = tx.send(total);
                        }
                    }
                }
            } else {
                tokio::select! {
                    result = &mut write => {
                        result?;
                        total += chunk.len();
                        break;
                    }
                    res = &mut client_paused, if !paused => {
                        let _ = res;
                        paused = true;
                    }
                }
            }
        }
    }
}

async fn read_loopback_head_and_body_min(
    local: &mut TcpStream,
    min_body_bytes: usize,
) -> (u16, usize) {
    let mut buf = Vec::new();
    let mut chunk = vec![0u8; 16 * 1024];
    let head_end = loop {
        let n = tokio::time::timeout(Duration::from_secs(5), local.read(&mut chunk))
            .await
            .expect("timed out reading response head")
            .unwrap();
        assert_ne!(n, 0, "loopback closed before response head");
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
    };
    let status = response_status(&buf[..head_end]);
    let mut body_read = buf.len() - head_end;
    while body_read < min_body_bytes {
        let n = tokio::time::timeout(Duration::from_secs(5), local.read(&mut chunk))
            .await
            .expect("timed out reading initial streaming body")
            .unwrap();
        assert_ne!(n, 0, "loopback closed before min body arrived");
        body_read += n;
    }
    (status, body_read)
}

fn response_head_lower(response: &[u8]) -> String {
    let text = response_text(response);
    text.split_once("\r\n\r\n")
        .map_or(text.as_str(), |(head, _)| head)
        .to_ascii_lowercase()
}

fn header_values_ci(response: &[u8], name: &str) -> Vec<String> {
    let target = name.to_ascii_lowercase();
    let text = response_text(response);
    let head = text
        .split_once("\r\n\r\n")
        .map_or(text.as_str(), |(head, _)| head);
    head.lines()
        .skip(1)
        .filter_map(|line| {
            let (k, v) = line.split_once(':')?;
            k.trim()
                .eq_ignore_ascii_case(&target)
                .then(|| v.trim().to_string())
        })
        .collect()
}

fn spawn_relay_req(
    port: u16,
    method: &'static str,
    target: impl Into<String>,
    cap: &str,
) -> JoinHandle<Vec<u8>> {
    let target = target.into();
    let cap = cap.to_owned();
    tokio::spawn(
        async move { raw_bridge_request_with_method(port, method, &target, &cap, b"").await },
    )
}

async fn serve_relayed_ok_stream(home: &mut AcceptedRelayedHome, min_prev_id: u32) -> u32 {
    let mut stream = tokio::time::timeout(Duration::from_secs(5), home.connection.accept_stream())
        .await
        .expect("ok stream accept timed out")
        .unwrap();
    let id = stream.id();
    assert!(id > min_prev_id);
    let head = read_home_request_head(&mut stream).await;
    assert!(head.starts_with("GET /ok HTTP/1.1\r\n"), "{head}");
    stream
        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
        .await
        .unwrap();
    stream.shutdown().await.unwrap();
    id
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn relay_bridge_reset_at_stalled_credit_releases_home_writer_and_preserves_sibling() {
    let fixture = home_bridge_fixture();
    let mut relay = HomeRelayServer::start(&fixture).await;
    let bridge =
        start_streaming_relay_bridge(fixture.relay_only_credential(relay.origin.clone())).await;
    let port = bridge.port();
    let cap = capability_from(&bridge);

    let mut stalled_client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let req = format!(
        "GET /stream/stalled HTTP/1.1\r\nHost: {}\r\nCookie: {}\r\n\r\n",
        loopback_host(port),
        cap_cookie(&cap),
    );
    stalled_client.write_all(req.as_bytes()).await.unwrap();
    stalled_client.flush().await.unwrap();

    let mut home = relay.next_home().await;
    let mut stream1 = tokio::time::timeout(Duration::from_secs(5), home.connection.accept_stream())
        .await
        .expect("stream 1 accept timed out")
        .unwrap();
    let stalled_id = stream1.id();
    let head = read_home_request_head(&mut stream1).await;
    assert!(
        head.starts_with("GET /stream/stalled HTTP/1.1\r\n"),
        "{head}"
    );
    stream1
        .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n\r\n")
        .await
        .unwrap();

    let (paused_tx, paused_rx) = tokio::sync::oneshot::channel();
    let (parked_tx, parked_rx) = tokio::sync::oneshot::channel();
    let writer_task = tokio::spawn(async move {
        write_home_until_credit_parked(&mut stream1, paused_rx, parked_tx).await
    });

    // Explicitly read >= INITIAL_WINDOW / 2 (512 KiB) so journal_bridge emits >= 1 WINDOW grant
    // independently of OS loopback TCP buffer sizing, then stop reading.
    let (status, body_read) =
        read_loopback_head_and_body_min(&mut stalled_client, INITIAL_WINDOW / 2).await;
    assert_eq!(status, 200);
    assert!(body_read >= INITIAL_WINDOW / 2);
    let _ = paused_tx.send(());

    let total_written = tokio::time::timeout(Duration::from_secs(10), parked_rx)
        .await
        .expect("home writer never parked at zero credit")
        .unwrap();
    assert!(
        total_written > INITIAL_WINDOW + spl_home::MAX_STAGED_WRITE_BYTES_PER_STREAM,
        "expected >= 1 window replenishment before stalling, wrote {total_written}"
    );

    // Prove stream-level credit exhaustion (not a wedged carrier) with a concurrent sibling GET /ok.
    let live_sibling_client = spawn_relay_req(port, "GET", "/ok", &cap);
    let live_sibling_id = serve_relayed_ok_stream(&mut home, stalled_id).await;
    let sib_resp = tokio::time::timeout(Duration::from_secs(5), live_sibling_client)
        .await
        .expect("concurrent sibling response timed out")
        .unwrap();
    assert_eq!(response_status(&sib_resp), 200);
    assert_eq!(response_body(&sib_resp), "ok");
    assert!(
        !writer_task.is_finished(),
        "stalled writer must still be parked before client reset"
    );

    // Force TCP RST on stream 1 so journal_bridge sends FLAG_RESET(RESET_CANCEL) instead of SHUT_WR.
    stalled_client.set_zero_linger().unwrap();
    drop(stalled_client);

    let writer_err = tokio::time::timeout(Duration::from_secs(5), writer_task)
        .await
        .expect("client abort must release credit-blocked home writer promptly")
        .unwrap()
        .expect_err("reset home writer must fail");
    assert_eq!(
        writer_err.kind(),
        io::ErrorKind::ConnectionReset,
        "expected stream reset (ConnectionReset), not carrier death: {writer_err:?}"
    );

    // Follow-on GET /ok must traverse the exact same surviving relayed carrier.
    let follow_on_client = spawn_relay_req(port, "GET", "/ok", &cap);
    let _follow_id = serve_relayed_ok_stream(&mut home, live_sibling_id).await;
    let follow_resp = tokio::time::timeout(Duration::from_secs(5), follow_on_client)
        .await
        .expect("follow-on response timed out")
        .unwrap();
    assert_eq!(response_status(&follow_resp), 200);
    assert_eq!(response_body(&follow_resp), "ok");
    assert_eq!(relay.ws_dials.load(Ordering::SeqCst), 1);

    bridge.shutdown_and_wait().await;
    home.pump_task.abort();
    relay.abort();
}

fn spawn_stalled_relay_uploader(
    port: u16,
    cap: String,
    body_len: usize,
    mut head_read_rx: tokio::sync::oneshot::Receiver<()>,
    upload_parked_tx: tokio::sync::oneshot::Sender<()>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut local = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let req = format!(
            "POST /upload HTTP/1.1\r\nHost: {}\r\nCookie: {}\r\nContent-Length: {body_len}\r\n\r\n",
            loopback_host(port),
            cap_cookie(&cap),
        );
        local.write_all(req.as_bytes()).await.unwrap();
        let chunk = vec![0x33u8; 64 * 1024];
        let mut remaining = body_len;
        let mut sent = 0usize;
        let mut head_read = false;
        let mut parked = Some(upload_parked_tx);
        while remaining > 0 {
            let n = remaining.min(chunk.len());
            let write = local.write_all(&chunk[..n]);
            tokio::pin!(write);
            loop {
                if parked.is_none() {
                    if write.await.is_err() {
                        return;
                    }
                    remaining -= n;
                    sent += n;
                    break;
                }
                if head_read && sent >= INITIAL_WINDOW {
                    tokio::select! {
                        res = &mut write => {
                            if res.is_err() {
                                return;
                            }
                            remaining -= n;
                            sent += n;
                            break;
                        }
                        () = tokio::time::sleep(Duration::from_millis(200)) => {
                            if let Some(tx) = parked.take() {
                                let _ = tx.send(());
                            }
                        }
                    }
                } else {
                    tokio::select! {
                        res = &mut write => {
                            if res.is_err() {
                                return;
                            }
                            remaining -= n;
                            sent += n;
                            break;
                        }
                        res = &mut head_read_rx, if !head_read => {
                            let _ = res;
                            head_read = true;
                        }
                    }
                }
            }
        }
    })
}

async fn verify_fresh_relayed_tunnel(fixture: &HomeBridgeFixture, relay: &mut HomeRelayServer) {
    let fresh_bridge =
        start_streaming_relay_bridge(fixture.relay_only_credential(relay.origin.clone())).await;
    let fresh_port = fresh_bridge.port();
    let fresh_cap = capability_from(&fresh_bridge);
    let fresh_client = spawn_relay_req(fresh_port, "GET", "/ok", &fresh_cap);
    let mut fresh_home = relay.next_home().await;
    let mut fresh_stream = tokio::time::timeout(
        Duration::from_secs(5),
        fresh_home.connection.accept_stream(),
    )
    .await
    .expect("fresh tunnel accept timed out")
    .unwrap();
    let _ = read_home_request_head(&mut fresh_stream).await;
    fresh_stream
        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
        .await
        .unwrap();
    fresh_stream.shutdown().await.unwrap();
    let fresh_resp = tokio::time::timeout(Duration::from_secs(5), fresh_client)
        .await
        .expect("fresh tunnel response timed out")
        .unwrap();
    assert_eq!(response_status(&fresh_resp), 200);
    assert_eq!(response_body(&fresh_resp), "ok");
    fresh_bridge.shutdown_and_wait().await;
    fresh_home.pump_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn relay_bridge_shutdown_under_stalled_upload_drains_and_allows_fresh_tunnel() {
    let fixture = home_bridge_fixture();
    let mut relay = HomeRelayServer::start(&fixture).await;
    let bridge =
        start_streaming_relay_bridge(fixture.relay_only_credential(relay.origin.clone())).await;
    let port = bridge.port();
    let cap = capability_from(&bridge);

    let body_len = 64 * 1024 * 1024usize;
    let (head_read_tx, head_read_rx) = tokio::sync::oneshot::channel();
    let (upload_parked_tx, upload_parked_rx) = tokio::sync::oneshot::channel();
    let uploader =
        spawn_stalled_relay_uploader(port, cap, body_len, head_read_rx, upload_parked_tx);

    let mut home = relay.next_home().await;
    let mut stream1 = tokio::time::timeout(Duration::from_secs(5), home.connection.accept_stream())
        .await
        .expect("upload stream accept timed out")
        .unwrap();
    // Read only request headers (< 1 KiB << INITIAL_WINDOW / 2), guaranteeing zero WINDOW grants.
    let head = read_home_request_head(&mut stream1).await;
    assert!(head.starts_with("POST /upload HTTP/1.1\r\n"), "{head}");
    let _ = head_read_tx.send(());

    tokio::time::timeout(Duration::from_secs(10), upload_parked_rx)
        .await
        .expect("local upload write never stalled at zero upload credit")
        .unwrap();
    assert!(
        home.client_to_home_bytes.load(Ordering::SeqCst) >= INITIAL_WINDOW,
        "expected >= INITIAL_WINDOW upload ciphertext forwarded before stall"
    );
    assert!(
        !uploader.is_finished(),
        "uploader must stay stalled until bridge shutdown"
    );

    let final_status = tokio::time::timeout(Duration::from_secs(5), bridge.shutdown_and_wait())
        .await
        .expect("bridge shutdown stalled under zero upload credit");
    assert_eq!(final_status.active_requests, 0);
    assert!(!final_status.listener_active);
    tokio::time::timeout(Duration::from_secs(5), uploader)
        .await
        .expect("uploader must exit promptly after bridge shutdown")
        .unwrap();
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(5), home.connection.accept_stream())
            .await
            .expect("home accept_stream teardown timed out after bridge shutdown"),
        Err(spl_home::HomeError::PeerGone)
    ));
    let close = home.connection.carrier_counts().close;
    assert!(
        matches!(
            close,
            spl_home::CarrierClose::PeerEof { .. } | spl_home::CarrierClose::PeerReadFailed
        ),
        "expected peer carrier teardown after bridge shutdown, got {close:?}"
    );
    let mut discard = [0u8; 64];
    let stream_err = tokio::time::timeout(Duration::from_secs(5), stream1.read(&mut discard))
        .await
        .expect("home stream1 read teardown timed out after bridge shutdown")
        .expect_err("stalled upload stream must see reset or carrier teardown");
    assert!(
        matches!(
            stream_err.kind(),
            io::ErrorKind::ConnectionReset
                | io::ErrorKind::UnexpectedEof
                | io::ErrorKind::BrokenPipe
        ),
        "unexpected home stream1 error after bridge shutdown: {stream_err:?}"
    );
    drop(stream1);
    home.pump_task.abort();

    verify_fresh_relayed_tunnel(&fixture, &mut relay).await;
    relay.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn relay_bridge_home_close_under_stalled_download_releases_writer_and_allows_fresh_tunnel() {
    let fixture = home_bridge_fixture();
    let mut relay = HomeRelayServer::start(&fixture).await;
    let bridge =
        start_streaming_relay_bridge(fixture.relay_only_credential(relay.origin.clone())).await;
    let port = bridge.port();
    let cap = capability_from(&bridge);

    let mut local = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let req = format!(
        "GET /stream/close HTTP/1.1\r\nHost: {}\r\nCookie: {}\r\n\r\n",
        loopback_host(port),
        cap_cookie(&cap),
    );
    local.write_all(req.as_bytes()).await.unwrap();
    local.flush().await.unwrap();

    let mut home = relay.next_home().await;
    let mut stream1 = tokio::time::timeout(Duration::from_secs(5), home.connection.accept_stream())
        .await
        .expect("stream accept timed out")
        .unwrap();
    let _ = read_home_request_head(&mut stream1).await;
    stream1
        .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n\r\n")
        .await
        .unwrap();

    let (paused_tx, paused_rx) = tokio::sync::oneshot::channel();
    let (parked_tx, parked_rx) = tokio::sync::oneshot::channel();
    let writer_task = tokio::spawn(async move {
        write_home_until_credit_parked(&mut stream1, paused_rx, parked_tx).await
    });

    let (status, body_read) = read_loopback_head_and_body_min(&mut local, INITIAL_WINDOW / 2).await;
    assert_eq!(status, 200);
    assert!(body_read >= INITIAL_WINDOW / 2);
    let _ = paused_tx.send(());

    let total_written = tokio::time::timeout(Duration::from_secs(10), parked_rx)
        .await
        .expect("home writer never parked at zero credit")
        .unwrap();
    assert!(total_written > INITIAL_WINDOW + spl_home::MAX_STAGED_WRITE_BYTES_PER_STREAM);
    assert!(
        !writer_task.is_finished(),
        "stalled writer must still be parked before home.close()"
    );

    home.connection.close().unwrap();

    let writer_err = tokio::time::timeout(Duration::from_secs(5), writer_task)
        .await
        .expect("home.close() must wake credit-blocked writer promptly")
        .unwrap()
        .expect_err("closed home writer must fail");
    assert_eq!(writer_err.kind(), io::ErrorKind::BrokenPipe);
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(5), home.connection.accept_stream())
            .await
            .expect("accept_stream drain timed out"),
        Err(spl_home::HomeError::PeerGone)
    ));
    assert_eq!(
        home.connection.carrier_counts().close,
        spl_home::CarrierClose::LocalClose
    );

    let mut rest = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), local.read_to_end(&mut rest))
        .await
        .expect("client read must end after home.close()")
        .expect("loopback read should reach clean EOF after home.close()");
    bridge.shutdown_and_wait().await;
    home.pump_task.abort();

    verify_fresh_relayed_tunnel(&fixture, &mut relay).await;
    relay.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn relay_bridge_abrupt_carrier_drop_under_stalled_download_releases_writer_and_allows_fresh_tunnel()
 {
    let fixture = home_bridge_fixture();
    let mut relay = HomeRelayServer::start(&fixture).await;
    let bridge =
        start_streaming_relay_bridge(fixture.relay_only_credential(relay.origin.clone())).await;
    let port = bridge.port();
    let cap = capability_from(&bridge);

    let mut local = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let req = format!(
        "GET /stream/drop HTTP/1.1\r\nHost: {}\r\nCookie: {}\r\n\r\n",
        loopback_host(port),
        cap_cookie(&cap),
    );
    local.write_all(req.as_bytes()).await.unwrap();
    local.flush().await.unwrap();

    let mut home = relay.next_home().await;
    let mut stream1 = tokio::time::timeout(Duration::from_secs(5), home.connection.accept_stream())
        .await
        .expect("stream accept timed out")
        .unwrap();
    let _ = read_home_request_head(&mut stream1).await;
    stream1
        .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n\r\n")
        .await
        .unwrap();

    let (paused_tx, paused_rx) = tokio::sync::oneshot::channel();
    let (parked_tx, parked_rx) = tokio::sync::oneshot::channel();
    let writer_task = tokio::spawn(async move {
        write_home_until_credit_parked(&mut stream1, paused_rx, parked_tx).await
    });

    let (status, body_read) = read_loopback_head_and_body_min(&mut local, INITIAL_WINDOW / 2).await;
    assert_eq!(status, 200);
    assert!(body_read >= INITIAL_WINDOW / 2);
    let _ = paused_tx.send(());

    let total_written = tokio::time::timeout(Duration::from_secs(10), parked_rx)
        .await
        .expect("home writer never parked at zero credit")
        .unwrap();
    assert!(total_written > INITIAL_WINDOW + spl_home::MAX_STAGED_WRITE_BYTES_PER_STREAM);
    assert!(
        !writer_task.is_finished(),
        "stalled writer must still be parked before abrupt carrier drop"
    );

    // Abruptly kill the relayed WebSocket pump task (not JournalBridgeHandle graceful shutdown).
    home.pump_task.abort();
    assert!(
        home.pump_task
            .await
            .expect_err("aborted pump task must cancel")
            .is_cancelled()
    );

    let writer_err = tokio::time::timeout(Duration::from_secs(5), writer_task)
        .await
        .expect("abrupt carrier drop must wake credit-blocked writer promptly")
        .unwrap()
        .expect_err("dropped carrier writer must fail");
    assert_eq!(writer_err.kind(), io::ErrorKind::BrokenPipe);
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(5), home.connection.accept_stream())
            .await
            .expect("accept_stream drain timed out"),
        Err(spl_home::HomeError::PeerGone)
    ));
    let close = home.connection.carrier_counts().close;
    assert!(
        matches!(
            close,
            spl_home::CarrierClose::PeerEof { .. }
                | spl_home::CarrierClose::PeerReadFailed
                | spl_home::CarrierClose::WriteFailed
        ),
        "unexpected close reason after abrupt relay drop: {close:?}"
    );
    drop(local);
    bridge.shutdown_and_wait().await;

    verify_fresh_relayed_tunnel(&fixture, &mut relay).await;
    relay.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn relay_bridge_head_and_date_age_preserve_single_carrier() {
    for prefix in ["/buffered", "/stream"] {
        let fixture = home_bridge_fixture();
        let mut relay = HomeRelayServer::start(&fixture).await;
        let bridge =
            start_streaming_relay_bridge(fixture.relay_only_credential(relay.origin.clone())).await;
        let port = bridge.port();
        let cap = capability_from(&bridge);

        let head_target = format!("{prefix}/head");
        let head_client = spawn_relay_req(port, "HEAD", head_target, &cap);
        let mut home = relay.next_home().await;
        let mut s1 = tokio::time::timeout(Duration::from_secs(5), home.connection.accept_stream())
            .await
            .expect("HEAD stream accept timed out")
            .unwrap();
        let id1 = s1.id();
        let _ = read_home_request_head(&mut s1).await;
        s1.write_all(
            b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\nDate: Mon, 14 Dec 2026 08:00:00 GMT\r\nAge: 12\r\n\r\n",
        )
        .await
        .unwrap();
        s1.shutdown().await.unwrap();
        let resp1 = tokio::time::timeout(Duration::from_secs(5), head_client)
            .await
            .expect("HEAD response timed out")
            .unwrap();
        assert_eq!(response_status(&resp1), 200, "prefix={prefix}");
        assert_eq!(response_body(&resp1), "", "prefix={prefix}");
        assert_eq!(header_values_ci(&resp1, "content-length"), vec!["7"]);
        assert_eq!(
            header_values_ci(&resp1, "date"),
            vec!["Mon, 14 Dec 2026 08:00:00 GMT"]
        );
        assert_eq!(header_values_ci(&resp1, "age"), vec!["12"]);

        let get_target = format!("{prefix}/after");
        let get_client = spawn_relay_req(port, "GET", get_target, &cap);
        let mut s2 = tokio::time::timeout(Duration::from_secs(5), home.connection.accept_stream())
            .await
            .expect("follow-on GET accept timed out")
            .unwrap();
        let id2 = s2.id();
        assert!(id2 > id1);
        let _ = read_home_request_head(&mut s2).await;
        s2.write_all(
            b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\nDate: Mon, 14 Dec 2026 08:00:00 GMT\r\nAge: 12\r\n\r\njournal",
        )
        .await
        .unwrap();
        s2.shutdown().await.unwrap();
        let resp2 = tokio::time::timeout(Duration::from_secs(5), get_client)
            .await
            .expect("follow-on GET response timed out")
            .unwrap();
        assert_eq!(response_status(&resp2), 200, "prefix={prefix}");
        assert_eq!(response_body(&resp2), "journal", "prefix={prefix}");
        assert_eq!(header_values_ci(&resp2, "content-length"), vec!["7"]);
        assert_eq!(
            header_values_ci(&resp2, "date"),
            vec!["Mon, 14 Dec 2026 08:00:00 GMT"]
        );
        assert_eq!(header_values_ci(&resp2, "age"), vec!["12"]);
        assert_eq!(relay.ws_dials.load(Ordering::SeqCst), 1);

        bridge.shutdown_and_wait().await;
        home.pump_task.abort();
        relay.abort();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn relay_bridge_bodyless_statuses_omit_content_length_and_preserve_single_carrier() {
    for prefix in ["/buffered", "/stream"] {
        let fixture = home_bridge_fixture();
        let mut relay = HomeRelayServer::start(&fixture).await;
        let bridge =
            start_streaming_relay_bridge(fixture.relay_only_credential(relay.origin.clone())).await;
        let port = bridge.port();
        let cap = capability_from(&bridge);

        let mut home_opt: Option<AcceptedRelayedHome> = None;
        let mut last_id = 0u32;

        for (method, path_suffix, status_line, expected_status) in [
            ("GET", "s304", "304 Not Modified", 304u16),
            ("GET", "s204", "204 No Content", 204),
            ("GET", "s103", "103 Early Hints", 103),
            ("HEAD", "h304", "304 Not Modified", 304),
        ] {
            let target = format!("{prefix}/{path_suffix}");
            let client = spawn_relay_req(port, method, target, &cap);
            let home = if let Some(h) = home_opt.as_mut() {
                h
            } else {
                home_opt = Some(relay.next_home().await);
                home_opt.as_mut().unwrap()
            };
            let mut stream =
                tokio::time::timeout(Duration::from_secs(5), home.connection.accept_stream())
                    .await
                    .expect("bodyless stream accept timed out")
                    .unwrap();
            assert!(stream.id() > last_id);
            last_id = stream.id();
            let _ = read_home_request_head(&mut stream).await;
            let raw = format!("HTTP/1.1 {status_line}\r\nContent-Length: 7\r\n\r\n");
            stream.write_all(raw.as_bytes()).await.unwrap();
            stream.shutdown().await.unwrap();
            let resp = tokio::time::timeout(Duration::from_secs(5), client)
                .await
                .expect("bodyless response timed out")
                .unwrap();
            assert_eq!(
                response_status(&resp),
                expected_status,
                "prefix={prefix} {method} {status_line}"
            );
            assert_eq!(response_body(&resp), "");
            assert!(
                header_values_ci(&resp, "content-length").is_empty(),
                "bodyless response must omit Content-Length: {}",
                response_head_lower(&resp)
            );
        }

        let home = home_opt.as_mut().unwrap();
        let follow_target = format!("{prefix}/after");
        let follow_client = spawn_relay_req(port, "GET", follow_target, &cap);
        let mut follow =
            tokio::time::timeout(Duration::from_secs(5), home.connection.accept_stream())
                .await
                .expect("follow-on stream accept timed out")
                .unwrap();
        assert!(follow.id() > last_id);
        let _ = read_home_request_head(&mut follow).await;
        follow
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\njournal")
            .await
            .unwrap();
        follow.shutdown().await.unwrap();
        let follow_resp = tokio::time::timeout(Duration::from_secs(5), follow_client)
            .await
            .expect("follow-on response timed out")
            .unwrap();
        assert_eq!(response_status(&follow_resp), 200);
        assert_eq!(response_body(&follow_resp), "journal");
        assert_eq!(relay.ws_dials.load(Ordering::SeqCst), 1);

        bridge.shutdown_and_wait().await;
        home_opt.unwrap().pump_task.abort();
        relay.abort();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn relay_bridge_bodyless_stray_bytes_fail_closed_and_preserve_single_carrier() {
    for prefix in ["/buffered", "/stream"] {
        let fixture = home_bridge_fixture();
        let mut relay = HomeRelayServer::start(&fixture).await;
        let bridge =
            start_streaming_relay_bridge(fixture.relay_only_credential(relay.origin.clone())).await;
        let port = bridge.port();
        let cap = capability_from(&bridge);

        // Deliberately omit Content-Length so buffered mode cannot reject on a CL mismatch
        // instead of the bodyless-status invariant.
        let stray_target = format!("{prefix}/stray204");
        let stray_client = spawn_relay_req(port, "GET", stray_target, &cap);
        let mut home = relay.next_home().await;
        let mut s1 = tokio::time::timeout(Duration::from_secs(5), home.connection.accept_stream())
            .await
            .expect("stray stream accept timed out")
            .unwrap();
        let id1 = s1.id();
        let _ = read_home_request_head(&mut s1).await;
        s1.write_all(b"HTTP/1.1 204 No Content\r\n\r\nsmuggled")
            .await
            .unwrap();
        let shutdown = s1.shutdown().await;
        assert!(
            shutdown.is_ok()
                || shutdown
                    .as_ref()
                    .is_err_and(|err| err.kind() == io::ErrorKind::ConnectionReset),
            "unexpected shutdown result on stray 204 stream: {shutdown:?}"
        );
        let resp1 = tokio::time::timeout(Duration::from_secs(5), stray_client)
            .await
            .expect("stray 204 response timed out")
            .unwrap();
        assert_eq!(
            response_status(&resp1),
            502,
            "stray body on 204 must fail closed with 502 (prefix={prefix})"
        );

        let follow_target = format!("{prefix}/after");
        let follow_client = spawn_relay_req(port, "GET", follow_target, &cap);
        let mut s2 = tokio::time::timeout(Duration::from_secs(5), home.connection.accept_stream())
            .await
            .expect("follow-on stream accept timed out")
            .unwrap();
        assert!(s2.id() > id1);
        let _ = read_home_request_head(&mut s2).await;
        s2.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\njournal")
            .await
            .unwrap();
        s2.shutdown().await.unwrap();
        let resp2 = tokio::time::timeout(Duration::from_secs(5), follow_client)
            .await
            .expect("follow-on response timed out")
            .unwrap();
        assert_eq!(response_status(&resp2), 200);
        assert_eq!(response_body(&resp2), "journal");
        assert_eq!(relay.ws_dials.load(Ordering::SeqCst), 1);

        bridge.shutdown_and_wait().await;
        home.pump_task.abort();
        relay.abort();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn relay_bridge_streaming_bodyless_reset_after_head_fails_closed_and_preserves_single_carrier()
 {
    let fixture = home_bridge_fixture();
    let mut relay = HomeRelayServer::start(&fixture).await;
    let bridge =
        start_streaming_relay_bridge(fixture.relay_only_credential(relay.origin.clone())).await;
    let port = bridge.port();
    let cap = capability_from(&bridge);

    // Warmup GET 200 flushes TLS 1.3 NewSessionTicket records so CountingWriteIo observes
    // only our 304 response head write below.
    let warm_client = spawn_relay_req(port, "GET", "/buffered/warm", &cap);
    let mut home = relay.next_home().await;
    let mut warm_stream =
        tokio::time::timeout(Duration::from_secs(5), home.connection.accept_stream())
            .await
            .expect("warmup stream accept timed out")
            .unwrap();
    let warm_id = warm_stream.id();
    let _ = read_home_request_head(&mut warm_stream).await;
    warm_stream
        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nwarm")
        .await
        .unwrap();
    warm_stream.shutdown().await.unwrap();
    let warm_resp = tokio::time::timeout(Duration::from_secs(5), warm_client)
        .await
        .expect("warmup response timed out")
        .unwrap();
    assert_eq!(response_status(&warm_resp), 200);
    assert_eq!(response_body(&warm_resp), "warm");

    let client_304 = spawn_relay_req(port, "GET", "/stream/reset304", &cap);
    let mut stream_304 =
        tokio::time::timeout(Duration::from_secs(5), home.connection.accept_stream())
            .await
            .expect("304 stream accept timed out")
            .unwrap();
    let id_304 = stream_304.id();
    assert!(id_304 > warm_id);
    let _ = read_home_request_head(&mut stream_304).await;

    let before_bytes = home.home_written.load(Ordering::SeqCst);
    stream_304
        .write_all(b"HTTP/1.1 304 Not Modified\r\nContent-Length: 7\r\n\r\n")
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(2), async {
        while home.home_written.load(Ordering::SeqCst) == before_bytes {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("304 response head must reach HomeConnection wire before reset");
    stream_304
        .reset(spl_home::ResetReason::InternalError)
        .unwrap();

    let resp_304 = tokio::time::timeout(Duration::from_secs(5), client_304)
        .await
        .expect("streaming 304+reset response timed out")
        .unwrap();
    assert_eq!(
        response_status(&resp_304),
        502,
        "streaming 304 followed by stream reset must fail closed with 502"
    );

    let follow_client = spawn_relay_req(port, "GET", "/stream/after", &cap);
    let mut follow_stream =
        tokio::time::timeout(Duration::from_secs(5), home.connection.accept_stream())
            .await
            .expect("follow-on stream accept timed out")
            .unwrap();
    assert!(follow_stream.id() > id_304);
    let _ = read_home_request_head(&mut follow_stream).await;
    follow_stream
        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\njournal")
        .await
        .unwrap();
    follow_stream.shutdown().await.unwrap();
    let follow_resp = tokio::time::timeout(Duration::from_secs(5), follow_client)
        .await
        .expect("follow-on response timed out")
        .unwrap();
    assert_eq!(response_status(&follow_resp), 200);
    assert_eq!(response_body(&follow_resp), "journal");
    assert_eq!(relay.ws_dials.load(Ordering::SeqCst), 1);

    bridge.shutdown_and_wait().await;
    home.pump_task.abort();
    relay.abort();
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "end-to-end stalled-download stop test verifies relay, mobile, and loopback app teardown together"
)]
async fn home_relay_client_stop_under_stalled_download_closes_tunnel() {
    let relay_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let relay_origin = format!("http://{}", relay_listener.local_addr().unwrap());
    let app_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let app_port = app_listener.local_addr().unwrap().port();

    let min_stalled_write = INITIAL_WINDOW + spl_home::MAX_STAGED_WRITE_BYTES_PER_STREAM;
    let total_app_target = min_stalled_write + 16 * 1024 * 1024;
    let app_written = Arc::new(AtomicUsize::new(0));
    let app_written_task = Arc::clone(&app_written);

    let app = tokio::spawn(async move {
        let (mut socket, _) = tokio::time::timeout(Duration::from_secs(2), app_listener.accept())
            .await
            .expect("relay pipe must dial the loopback app")
            .unwrap();
        let mut request = [0_u8; 5];
        socket.read_exact(&mut request).await.unwrap();
        assert_eq!(request, *b"hello");
        let chunk = vec![0x5Au8; 64 * 1024];
        let mut written = 0usize;
        while written < total_app_target {
            match socket.write_all(&chunk).await {
                Ok(()) => {
                    written += chunk.len();
                    app_written_task.store(written, Ordering::SeqCst);
                }
                Err(_) => break,
            }
        }
    });

    let (mobile_sender, mobile_receiver) = tokio::sync::oneshot::channel();
    let (pump_done_tx, pump_done_rx) = tokio::sync::oneshot::channel();
    let relay = tokio::spawn(async move {
        let (listen_tcp, _) = relay_listener.accept().await.unwrap();
        let mut listen = accept_hdr_async(listen_tcp, |request: &Request, response: Response| {
            assert_eq!(request.uri().path(), "/session/listen");
            Ok(response)
        })
        .await
        .unwrap();
        listen
            .send(Message::Text(
                r#"{"type":"incoming","tunnel_id":"stalled-stop-tunnel"}"#.into(),
            ))
            .await
            .unwrap();
        let (tunnel_tcp, _) = relay_listener.accept().await.unwrap();
        let tunnel = accept_hdr_async(tunnel_tcp, |request: &Request, response: Response| {
            assert_eq!(request.uri().path(), "/tunnel/stalled-stop-tunnel");
            Ok(response)
        })
        .await
        .unwrap();
        let (relay_side, mobile_side) = tokio::io::duplex(2 * 1024 * 1024);
        mobile_sender.send(mobile_side).unwrap();
        let _ = pump_ws(tunnel, relay_side, None).await;
        let _ = pump_done_tx.send(());
        // Keep listen WS open independently so tunnel teardown cannot rely on listen close.
        let _ = listen.next().await;
    });

    let fixture = home_tls_fixture();
    let client = HomeRelayClient::new(HomeRelayClientConfig {
        relay_origin,
        service_token: ServiceToken::new("test-service-token".into()),
        home_config: home_config(&fixture),
        app_port,
        dispatch_read_deadline: Duration::from_secs(2),
        admission_ceiling: std::num::NonZeroUsize::new(1).unwrap(),
        jitter: Arc::new(FixedRelayJitter),
        events: Arc::new(TestRelayEvents),
    });
    let running = tokio::spawn({
        let client = client.clone();
        async move { client.run().await }
    });

    let mobile_io = tokio::time::timeout(Duration::from_secs(2), mobile_receiver)
        .await
        .expect("home must open the signaled tunnel")
        .unwrap();
    let config = mtls_config(
        &spl_core::ca::sha256(fixture.ca.as_ref())[..16],
        fixture.client_chain,
        fixture.client_key,
    )
    .unwrap();
    let mut mobile = TlsConnector::from(Arc::new(config))
        .connect(ServerName::try_from("spl.local").unwrap(), mobile_io)
        .await
        .unwrap();
    mobile
        .write_all(
            &Frame::new(1, FLAG_OPEN | FLAG_DATA, b"hello".to_vec())
                .encode()
                .unwrap(),
        )
        .await
        .unwrap();
    mobile.flush().await.unwrap();

    // Drain all DATA frames the initial window permits without sending any WINDOW grant,
    // stopping once a 150 ms quiet window proves genuine credit exhaustion.
    let mut decoder = FrameDecoder::new();
    let mut buffer = [0_u8; 16 * 1024];
    let mut received = 0usize;
    let stall_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        assert!(
            tokio::time::Instant::now() < stall_deadline,
            "stream failed to reach credit-exhausted quiet window; received={received}"
        );
        match tokio::time::timeout(Duration::from_millis(150), mobile.read(&mut buffer)).await {
            Ok(Ok(0)) => panic!("unexpected EOF before credit exhaustion (received={received})"),
            Ok(Ok(count)) => {
                decoder.feed(&buffer[..count]);
                for frame in decoder.drain().unwrap() {
                    if frame.stream_id == 1 && (frame.flags & FLAG_DATA) != 0 {
                        received += frame.payload.len();
                    }
                }
            }
            Ok(Err(e)) => panic!("unexpected mobile read error before stall: {e:?}"),
            Err(_) => {
                if received > INITIAL_WINDOW - spl_core::frame::RECOMMENDED_CHUNK {
                    break;
                }
            }
        }
    }
    assert!(received > INITIAL_WINDOW - spl_core::frame::RECOMMENDED_CHUNK);
    assert!(received <= INITIAL_WINDOW);

    // Verify the loopback app writer has filled past INITIAL_WINDOW + staging
    // and remains parked under credit exhaustion before stop().
    tokio::time::timeout(Duration::from_secs(2), async {
        while app_written.load(Ordering::SeqCst) <= min_stalled_write {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("app writer must push past INITIAL_WINDOW + MAX_STAGED_WRITE_BYTES_PER_STREAM");
    assert!(
        !app.is_finished(),
        "loopback app writer must remain parked under credit exhaustion before stop()"
    );

    // Stop HomeRelayClient without mobile disconnecting: stop(), relay pump_ws,
    // mobile read, and the blocked loopback app writer must all terminate within <= 2s.
    tokio::time::timeout(Duration::from_secs(2), client.stop())
        .await
        .expect("HomeRelayClient::stop() must complete promptly under stalled credit");

    tokio::time::timeout(Duration::from_secs(2), pump_done_rx)
        .await
        .expect("relay pump_ws tunnel task must close after HomeRelayClient::stop()")
        .unwrap();

    let mobile_end = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            match mobile.read(&mut buffer).await {
                Ok(0) => return Ok(()),
                Ok(_) => {}
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::UnexpectedEof
                            | std::io::ErrorKind::BrokenPipe
                            | std::io::ErrorKind::ConnectionReset
                    ) =>
                {
                    return Ok(());
                }
                Err(e) => return Err(e),
            }
        }
    })
    .await
    .expect("stalled mobile read must unblock cleanly after HomeRelayClient::stop()");
    assert!(
        mobile_end.is_ok(),
        "unexpected mobile read error after stop: {mobile_end:?}"
    );

    tokio::time::timeout(Duration::from_secs(2), app)
        .await
        .expect("blocked loopback app writer must unblock and exit after HomeRelayClient::stop()")
        .unwrap();

    running.abort();
    relay.abort();
}

// Real sockets and a wall-clock watchdog. Run explicitly with
// cargo test -p spl-transport --test relay_round_trip session_routes -- --ignored
mod session_routes {
    use super::*;
    use spl_transport::SelectedPath;
    use spl_transport::client::ClientDialPolicy;
    use spl_transport::session::{SessionConfig, SessionEvent, SplSession};

    async fn assert_losers_closed(listeners: Vec<TcpListener>) {
        // Winning must close all the losing sockets, including a pending handshake.
        tokio::time::timeout(Duration::from_secs(2), async {
            for listener in listeners {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut hello = Vec::new();
                socket.read_to_end(&mut hello).await.unwrap();
                assert!(!hello.is_empty());
            }
        })
        .await
        .expect("a silent candidate was skipped or left open");
    }

    async fn connect(silent: usize, direct: bool, allow_relay: bool) {
        let fixture = home_bridge_fixture();
        let relay = HomeRelayServer::start(&fixture).await;
        let mut cred = fixture.relay_only_credential(relay.origin.clone());
        let mut listeners = Vec::new();
        // The kernel accepts TCP, but nobody answers the TLS ClientHello.
        for _ in 0..(silent + usize::from(direct)) {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            cred.endpoints.push(EndpointAddr {
                host: "127.0.0.1".into(),
                port: listener.local_addr().unwrap().port(),
            });
            listeners.push(listener);
        }
        let expected = if direct {
            listeners.last().unwrap().local_addr().unwrap().to_string()
        } else {
            relay.origin.clone()
        };
        let started = tokio::time::Instant::now();
        let server = direct.then(|| {
            let listener = listeners.pop().unwrap();
            tokio::spawn(async move {
                let (tcp, _) = listener.accept().await.unwrap();
                let dial_time = started.elapsed();
                if !allow_relay {
                    tokio::time::sleep(Duration::from_millis(5500)).await;
                }
                let home = spl_home::HomeConnection::accept(tcp, fixture.home_config)
                    .await
                    .unwrap();
                (dial_time, home)
            })
        });
        let client = TransportClient::new_with_policy(
            cred,
            None,
            ClientDialPolicy {
                allow_relay,
                max_direct_attempts: 1,
                max_relay_attempts: 1,
                auto_refresh: false,
                ..ClientDialPolicy::default()
            },
        )
        .unwrap();
        let session = SplSession::new(Arc::new(client), SessionConfig::default());
        let info = tokio::time::timeout(Duration::from_secs(20), session.connect(None))
            .await
            .expect("session missed the 20-second deadline")
            .unwrap();
        let elapsed = started.elapsed();
        eprintln!("{silent} silent, {:?} ready after {elapsed:?}", info.route);
        assert_eq!(info.endpoint.as_deref(), Some(expected.as_str()));
        assert_eq!(
            info.route,
            if direct {
                SelectedPath::Direct
            } else {
                SelectedPath::Relay
            }
        );
        assert_eq!(relay.ws_dials.load(Ordering::SeqCst), usize::from(!direct));
        assert!(elapsed < Duration::from_secs(8));
        if direct {
            assert!(relay.first_accept.get().is_none());
            let dials: Vec<_> = session
                .poll_events(64)
                .into_iter()
                .filter_map(|event| match event {
                    SessionEvent::AttemptEvent(record) if record.phase == "dial" => Some(record),
                    _ => None,
                })
                .collect();
            let successes: Vec<_> = dials
                .iter()
                .filter(|record| record.failure_class.is_none())
                .collect();
            assert_eq!(successes.len(), 1);
            assert_eq!(successes[0].endpoint, info.endpoint);
        } else {
            let delay = relay.first_accept.get().unwrap().duration_since(started);
            assert!(
                (Duration::from_secs(5)..Duration::from_secs(6)).contains(&delay),
                "relay TCP accept at {delay:?}"
            );
        }
        assert_losers_closed(listeners).await;
        session.shutdown().await;
        if let Some(task) = server {
            let (dial_time, _home) = task.await.unwrap();
            assert!(dial_time < Duration::from_secs(if silent <= 2 { 2 } else { 5 }));
        }
        relay.abort();
    }

    #[tokio::test]
    #[ignore = "explicit loopback connection deadline test"]
    async fn later_direct() {
        connect(2, true, true).await;
    }

    #[tokio::test]
    #[ignore = "explicit loopback connection deadline test"]
    async fn relay_after_silence() {
        connect(2, false, true).await;
    }

    #[tokio::test]
    #[ignore = "explicit loopback connection deadline test"]
    async fn prompt_home() {
        connect(0, true, true).await;
    }

    #[tokio::test]
    #[ignore = "explicit loopback connection deadline test"]
    async fn tail_direct() {
        connect(8, true, true).await;
    }

    #[tokio::test]
    #[ignore = "explicit loopback connection deadline test"]
    async fn direct_only_keeps_its_handshake_budget() {
        connect(0, true, false).await;
    }

    #[tokio::test]
    #[ignore = "explicit loopback connection deadline test"]
    async fn cancelling_drops_every_pending_dial() {
        let fixture = home_bridge_fixture();
        let relay = HomeRelayServer::start(&fixture).await;
        let mut cred = fixture.relay_only_credential(relay.origin.clone());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        for host in ["127.0.0.1", "localhost"] {
            cred.endpoints.push(EndpointAddr {
                host: host.into(),
                port,
            });
        }
        let client = transport_client(cred, None);
        let mut dial = Box::pin(client.dial_carrier_with_meta());
        let sockets = tokio::time::timeout(Duration::from_secs(3), async {
            tokio::select! {
                _ = &mut dial => panic!("silent peers cannot win"),
                sockets = async { [listener.accept().await.unwrap().0, listener.accept().await.unwrap().0] } => sockets,
            }
        }).await.unwrap();
        drop(dial);
        tokio::time::timeout(Duration::from_secs(2), async {
            for mut socket in sockets {
                socket.read_to_end(&mut Vec::new()).await.unwrap();
            }
        })
        .await
        .unwrap();
        assert_eq!(relay.ws_dials.load(Ordering::SeqCst), 0);
        relay.abort();
    }

    #[tokio::test]
    #[ignore = "explicit loopback connection deadline test"]
    async fn delayed_wrong_journal_outranks_fast_connect_failure() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let wrong = listener.local_addr().unwrap();
        let closed = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let unreachable = closed.local_addr().unwrap();
        drop(closed);
        let (_, acceptor) = tls_pair_with_pin();
        let peer = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            tokio::time::sleep(Duration::from_millis(300)).await;
            let _ = acceptor.accept(tcp).await;
        });
        let mut cred = home_bridge_fixture().relay_only_credential("http://127.0.0.1:1".into());
        for addr in [wrong, unreachable] {
            cred.endpoints.push(EndpointAddr {
                host: addr.ip().to_string(),
                port: addr.port(),
            });
        }
        let client = TransportClient::new_with_policy(
            cred,
            None,
            ClientDialPolicy {
                allow_relay: false,
                max_direct_attempts: 1,
                ..ClientDialPolicy::default()
            },
        )
        .unwrap();
        let failure = Box::pin(client.dial_carrier_with_meta())
            .await
            .err()
            .unwrap();
        assert!(matches!(failure.error, TransportError::UnknownJournal(_)));
        assert_eq!(failure.attempts.len(), 2);
        for (index, addr, class) in [(0, wrong, "unknown_journal"), (1, unreachable, "io")] {
            let record = &failure.attempts[index];
            assert_eq!(record.ordinal, index);
            assert_eq!(record.endpoint, Some(addr.to_string()));
            assert_eq!(record.failure_class.as_deref(), Some(class));
        }
        peer.await.unwrap();
    }
}
