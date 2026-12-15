// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 sol pbc

#![allow(
    dead_code,
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    reason = "shared integration test harness helpers are selectively used across test binaries"
)]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use futures_util::{SinkExt, StreamExt};
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    KeyUsagePurpose, PKCS_ECDSA_P256_SHA256,
};
use rustls::ServerConfig;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use serde_json::{Value, json};
use spl_core::ca::sha256;
use spl_core::crockford;
use spl_core::frame::{
    FLAG_CLOSE, FLAG_DATA, FLAG_OPEN, FLAG_PING, FLAG_PONG, FLAG_RESET, Frame, FrameDecoder,
};
use spl_core::mux::INITIAL_WINDOW;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tokio_tungstenite::accept_hdr_async;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::handshake::server::{ErrorResponse, Request, Response};
use tokio_tungstenite::tungstenite::protocol::CloseFrame;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
use zeroize::Zeroizing;

pub fn test_rt() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("test mock server runtime")
}

pub fn on_ffi_thread<T: Send>(f: impl FnOnce() -> T + Send) -> T {
    tokio::task::block_in_place(|| {
        std::thread::scope(|s| s.spawn(f).join().expect("ffi thread panicked"))
    })
}

pub fn call_ok_ffi(f: impl FnOnce() -> Zeroizing<Vec<u8>> + Send) -> Value {
    call_ok(on_ffi_thread(f))
}

pub fn call_err_ffi(f: impl FnOnce() -> Zeroizing<Vec<u8>> + Send) -> Value {
    call_err(on_ffi_thread(f))
}

pub fn parse_env(bytes: &[u8]) -> Value {
    serde_json::from_slice(bytes).expect("valid JSON envelope")
}

#[expect(
    clippy::needless_pass_by_value,
    reason = "consumes Zeroizing<Vec<u8>> so callers drop and wipe the ABI return buffer immediately"
)]
pub fn call_ok(bytes: Zeroizing<Vec<u8>>) -> Value {
    let env = parse_env(&bytes);
    assert_eq!(
        env["ok"],
        Value::Bool(true),
        "expected ok=true envelope, got {env}"
    );
    env["value"].clone()
}

#[expect(
    clippy::needless_pass_by_value,
    reason = "consumes Zeroizing<Vec<u8>> so callers drop and wipe the ABI return buffer immediately"
)]
pub fn call_err(bytes: Zeroizing<Vec<u8>>) -> Value {
    let env = parse_env(&bytes);
    assert_eq!(
        env["ok"],
        Value::Bool(false),
        "expected ok=false envelope, got {env}"
    );
    env["error"].clone()
}

pub fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_secs()).ok())
        .unwrap_or(1_800_000_000)
}

pub const EXP_2099: i64 = 4_070_908_800;
pub const EXP_2099_RFC3339: &str = "2099-01-01T00:00:00Z";

pub fn make_jwt(instance_id: &str, iat: i64, exp: i64, v2: bool, jti: &str) -> String {
    let hdr = URL_SAFE_NO_PAD.encode(b"{\"alg\":\"EdDSA\",\"typ\":\"JWT\"}");
    let payload = if v2 {
        json!({
            "aud": "spl-relay",
            "scope": "session.dial",
            "iss": "relay.test",
            "sub": format!("instance:{instance_id}"),
            "jti": jti,
            "instance_id": instance_id,
            "ver": 2,
            "iat": iat,
            "exp": exp,
        })
    } else {
        json!({
            "aud": "spl-relay",
            "scope": "session.dial",
            "iss": "relay.test",
            "sub": format!("device:{jti}"),
            "jti": jti,
            "instance_id": instance_id,
            "device_fp": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "iat": iat,
            "exp": exp,
        })
    };
    let body = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&payload).unwrap());
    let sig = URL_SAFE_NO_PAD.encode(format!("sig-secret-{jti}").as_bytes());
    format!("{hdr}.{body}.{sig}")
}

pub struct JournalPki {
    pub ca_cert: Certificate,
    pub ca_key: KeyPair,
    pub ca_pem: String,
    pub ca_der: CertificateDer<'static>,
    pub ca_fp_prefix: Vec<u8>,
    pub ca_fp_spki: Vec<u8>,
    pub instance_id: String,
    pub server_chain: Vec<CertificateDer<'static>>,
    pub server_key: PrivateKeyDer<'static>,
    pub client_cert_pem: String,
    pub client_key_pem: String,
}

impl JournalPki {
    pub fn generate() -> Self {
        let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::DigitalSignature,
        ];
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let ca_pem = ca_cert.pem();
        let ca_der = CertificateDer::from(ca_cert.der().to_vec());
        let ca_fp_prefix = sha256(ca_der.as_ref())[..16].to_vec();
        let spki = spl_core::ca::extract_spki_der(ca_der.as_ref()).unwrap();
        let ca_fp_spki = sha256(&spki)[..16].to_vec();
        let instance_id = spl_core::relay_window::jid_from_spki(&spki).unwrap();

        let srv_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let mut srv_params = CertificateParams::new(vec!["spl.local".to_string()]).unwrap();
        srv_params
            .extended_key_usages
            .push(ExtendedKeyUsagePurpose::ServerAuth);
        let srv_cert = srv_params.signed_by(&srv_key, &ca_cert, &ca_key).unwrap();

        let cli_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let mut cli_params = CertificateParams::new(vec!["device-1".to_string()]).unwrap();
        cli_params
            .extended_key_usages
            .push(ExtendedKeyUsagePurpose::ClientAuth);
        let cli_cert = cli_params.signed_by(&cli_key, &ca_cert, &ca_key).unwrap();

        Self {
            ca_cert,
            ca_key,
            ca_pem,
            ca_der: ca_der.clone(),
            ca_fp_prefix,
            ca_fp_spki,
            instance_id,
            server_chain: vec![CertificateDer::from(srv_cert.der().to_vec()), ca_der],
            server_key: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(srv_key.serialize_der())),
            client_cert_pem: cli_cert.pem(),
            client_key_pem: cli_key.serialize_pem(),
        }
    }

    pub fn server_config(&self) -> Arc<ServerConfig> {
        Arc::new(
            ServerConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(self.server_chain.clone(), self.server_key.clone_key())
            .unwrap(),
        )
    }

    pub fn sign_csr_pem(&self, csr_pem: &str) -> String {
        let csr = rcgen::CertificateSigningRequestParams::from_pem(csr_pem).unwrap();
        csr.signed_by(&self.ca_cert, &self.ca_key).unwrap().pem()
    }

    pub fn credential_json(
        &self,
        endpoints: Vec<(&str, u16)>,
        relay_origin: Option<&str>,
        device_token: Option<&str>,
    ) -> Value {
        let eps: Vec<Value> = endpoints
            .into_iter()
            .map(|(h, p)| json!({ "host": h, "port": p }))
            .collect();
        json!({
            "instance_id": self.instance_id,
            "home_label": "test-home",
            "client_cert_pem": self.client_cert_pem,
            "client_key_pem": self.client_key_pem,
            "ca_chain_pem": [self.ca_pem],
            "ca_fp_prefix": self.ca_fp_prefix,
            "endpoints": eps,
            "relay_origin": relay_origin,
            "device_token": device_token,
        })
    }
}

pub fn encode_v04_link(ip: [u8; 4], port: u16, nonce: [u8; 16], ca_fp: &[u8]) -> String {
    let mut blob = Vec::with_capacity(40);
    blob.push(0x04);
    blob.push(0x01);
    blob.extend_from_slice(&ip);
    blob.extend_from_slice(&port.to_be_bytes());
    blob.extend_from_slice(&nonce);
    blob.extend_from_slice(&ca_fp[..16]);
    format!("https://go.solstone.app/p#{}", crockford::encode(&blob))
}

pub fn encode_v05_link(ips: &[[u8; 4]], port: u16, nonce: [u8; 16], ca_fp: &[u8]) -> String {
    let mut blob = Vec::new();
    blob.push(0x05);
    blob.push(0x01);
    blob.push(u8::try_from(ips.len()).unwrap());
    blob.extend_from_slice(&port.to_be_bytes());
    for ip in ips {
        blob.extend_from_slice(ip);
    }
    blob.extend_from_slice(&nonce);
    blob.extend_from_slice(&ca_fp[..16]);
    format!("https://go.solstone.app/p#{}", crockford::encode(&blob))
}

pub fn encode_v06_link(s: [u8; 8], ca_fp_spki: &[u8], custom_origin: Option<&str>) -> String {
    let mut blob = Vec::new();
    blob.push(0x06);
    blob.extend_from_slice(&s);
    blob.push(0x01);
    blob.extend_from_slice(&ca_fp_spki[..16]);
    match custom_origin {
        None => blob.push(0x00),
        Some(origin) => {
            blob.push(u8::try_from(origin.len()).unwrap());
            blob.extend_from_slice(origin.as_bytes());
        }
    }
    format!("https://go.solstone.app/p#{}", crockford::encode(&blob))
}

pub fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Serve a minimal framing mux server on an already-accepted TLS stream.
/// Handles stream-0 PING/PONG, accumulates each opened stream's full request
/// (granting WINDOW credit as bytes arrive), and sends back the wire HTTP bytes
/// returned by `responder(stream_id, raw_request_bytes)`.
pub async fn serve_basic_mux_carrier<S, F>(
    stream: S,
    ping_count: Arc<AtomicUsize>,
    opened_streams: Arc<AtomicUsize>,
    responder: Arc<F>,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    F: Fn(u32, Vec<u8>) -> Vec<u8> + Send + Sync + 'static + ?Sized,
{
    let (mut reader, mut writer) = tokio::io::split(stream);
    let mut decoder = FrameDecoder::new();
    let mut buf = vec![0u8; 64 * 1024];
    let mut streams: std::collections::HashMap<u32, Vec<u8>> = std::collections::HashMap::new();
    let mut received_window: std::collections::HashMap<u32, u32> = std::collections::HashMap::new();

    loop {
        let n = match reader.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => n,
        };
        decoder.feed(&buf[..n]);
        while let Ok(Some(frame)) = decoder.next_frame() {
            if frame.stream_id == 0 {
                if (frame.flags & FLAG_PING) != 0 {
                    ping_count.fetch_add(1, Ordering::SeqCst);
                    let pong = Frame::new(0, FLAG_PONG, frame.payload).encode().unwrap();
                    if writer.write_all(&pong).await.is_err() {
                        return;
                    }
                    let _ = writer.flush().await;
                }
                continue;
            }
            if (frame.flags & FLAG_RESET) != 0 {
                streams.remove(&frame.stream_id);
                received_window.remove(&frame.stream_id);
                continue;
            }
            if (frame.flags & FLAG_OPEN) != 0 {
                opened_streams.fetch_add(1, Ordering::SeqCst);
                streams.entry(frame.stream_id).or_default();
                received_window.insert(frame.stream_id, 0);
            }
            if (frame.flags & FLAG_DATA) != 0
                && let Some(entry) = streams.get_mut(&frame.stream_id)
            {
                entry.extend_from_slice(&frame.payload);
                let grant = u32::try_from(frame.payload.len()).unwrap_or(0);
                if let Some(acc) = received_window.get_mut(&frame.stream_id) {
                    *acc = acc.saturating_add(grant);
                    if *acc >= u32::try_from(INITIAL_WINDOW / 2).unwrap() {
                        let win = Frame::window(frame.stream_id, *acc).encode().unwrap();
                        *acc = 0;
                        if writer.write_all(&win).await.is_err() {
                            return;
                        }
                        let _ = writer.flush().await;
                    }
                }
            }
            if (frame.flags & FLAG_CLOSE) != 0
                && let Some(req_bytes) = streams.remove(&frame.stream_id)
            {
                received_window.remove(&frame.stream_id);
                let resp_wire = responder(frame.stream_id, req_bytes);
                let mut offset = 0usize;
                let max_chunk = 32 * 1024;
                while offset < resp_wire.len() {
                    let end = (offset + max_chunk).min(resp_wire.len());
                    let is_last = end == resp_wire.len();
                    let flags = if is_last {
                        FLAG_DATA | FLAG_CLOSE
                    } else {
                        FLAG_DATA
                    };
                    let f = Frame::new(frame.stream_id, flags, resp_wire[offset..end].to_vec())
                        .encode()
                        .unwrap();
                    if writer.write_all(&f).await.is_err() {
                        return;
                    }
                    offset = end;
                }
                if resp_wire.is_empty() {
                    let f = Frame::new(frame.stream_id, FLAG_CLOSE, Vec::new())
                        .encode()
                        .unwrap();
                    if writer.write_all(&f).await.is_err() {
                        return;
                    }
                }
                let _ = writer.flush().await;
            }
        }
    }
}

pub struct BasicJournalServer {
    pub port: u16,
    pub accepted_carriers: Arc<AtomicUsize>,
    pub opened_streams: Arc<AtomicUsize>,
    pub ping_count: Arc<AtomicUsize>,
    pub task: tokio::task::JoinHandle<()>,
}

impl Drop for BasicJournalServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

pub async fn spawn_basic_journal<F>(pki: &JournalPki, responder: F) -> BasicJournalServer
where
    F: Fn(u32, Vec<u8>) -> Vec<u8> + Send + Sync + 'static,
{
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let acceptor = TlsAcceptor::from(pki.server_config());
    let accepted_carriers = Arc::new(AtomicUsize::new(0));
    let opened_streams = Arc::new(AtomicUsize::new(0));
    let ping_count = Arc::new(AtomicUsize::new(0));
    let responder = Arc::new(responder);

    let acc_c = Arc::clone(&accepted_carriers);
    let open_c = Arc::clone(&opened_streams);
    let ping_c = Arc::clone(&ping_count);
    let task = tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            let acc_c = Arc::clone(&acc_c);
            let open_c = Arc::clone(&open_c);
            let ping_c = Arc::clone(&ping_c);
            let responder = Arc::clone(&responder);
            tokio::spawn(async move {
                if let Ok(tls) = acceptor.accept(tcp).await {
                    acc_c.fetch_add(1, Ordering::SeqCst);
                    serve_basic_mux_carrier(tls, ping_c, open_c, responder).await;
                }
            });
        }
    });

    BasicJournalServer {
        port,
        accepted_carriers,
        opened_streams,
        ping_count,
        task,
    }
}

/// Bridge a loopback WebSocket server connection to an in-memory duplex stream.
pub async fn pump_ws_to_duplex(
    ws: tokio_tungstenite::WebSocketStream<tokio::net::TcpStream>,
    duplex: tokio::io::DuplexStream,
) {
    let (mut ws_sink, mut ws_stream) = ws.split();
    let (mut dup_read, mut dup_write) = tokio::io::split(duplex);

    let to_dup = tokio::spawn(async move {
        while let Some(Ok(msg)) = ws_stream.next().await {
            match msg {
                Message::Binary(data) => {
                    if dup_write.write_all(&data).await.is_err() {
                        break;
                    }
                    let _ = dup_write.flush().await;
                }
                Message::Close(_) => break,
                _ => {}
            }
        }
        let _ = dup_write.shutdown().await;
    });

    let to_ws = tokio::spawn(async move {
        let mut buf = vec![0u8; 32 * 1024];
        loop {
            match dup_read.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if ws_sink
                        .send(Message::Binary(buf[..n].to_vec().into()))
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
            }
        }
        let _ = ws_sink.close().await;
    });

    let _ = tokio::join!(to_dup, to_ws);
}

/// Spawn a loopback WS relay that either returns a scripted upgrade status,
/// accepts and sends a scripted close frame, or bridges to an inner TLS server.
pub enum RelayDialAction {
    RejectHttp(u16),
    CloseWs(u16),
    DropWsAbruptly,
    BridgeToJournal(
        Arc<ServerConfig>,
        Arc<dyn Fn(u32, Vec<u8>) -> Vec<u8> + Send + Sync>,
    ),
}

pub struct ScriptedRelayServer {
    pub origin: String,
    pub dial_count: Arc<AtomicUsize>,
    pub ping_count: Arc<AtomicUsize>,
    pub opened_streams: Arc<AtomicUsize>,
    pub task: tokio::task::JoinHandle<()>,
}

impl Drop for ScriptedRelayServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

pub async fn spawn_scripted_relay<F>(action_fn: F) -> ScriptedRelayServer
where
    F: Fn(usize) -> RelayDialAction + Send + Sync + 'static,
{
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let dial_count = Arc::new(AtomicUsize::new(0));
    let ping_count = Arc::new(AtomicUsize::new(0));
    let opened_streams = Arc::new(AtomicUsize::new(0));
    let action_fn = Arc::new(action_fn);

    let dial_c = Arc::clone(&dial_count);
    let ping_c = Arc::clone(&ping_count);
    let open_c = Arc::clone(&opened_streams);
    let task = tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let ordinal = dial_c.fetch_add(1, Ordering::SeqCst);
            let action = action_fn(ordinal);
            let ping_c = Arc::clone(&ping_c);
            let open_c = Arc::clone(&open_c);
            tokio::spawn(async move {
                match action {
                    RelayDialAction::RejectHttp(status) => {
                        let _ = accept_hdr_async(tcp, |_req: &Request, _resp: Response| {
                            let err = ErrorResponse::new(Some("rejected".into()));
                            let (mut parts, body) = err.into_parts();
                            parts.status =
                                tokio_tungstenite::tungstenite::http::StatusCode::from_u16(status)
                                    .unwrap();
                            Err(ErrorResponse::from_parts(parts, body))
                        })
                        .await;
                    }
                    RelayDialAction::CloseWs(code) => {
                        if let Ok(mut ws) =
                            accept_hdr_async(tcp, |_req: &Request, resp: Response| Ok(resp)).await
                        {
                            let _ = ws
                                .send(Message::Close(Some(CloseFrame {
                                    code: CloseCode::from(code),
                                    reason: "scripted".into(),
                                })))
                                .await;
                            let _ = ws.flush().await;
                        }
                    }
                    RelayDialAction::DropWsAbruptly => {
                        if let Ok(ws) =
                            accept_hdr_async(tcp, |_req: &Request, resp: Response| Ok(resp)).await
                        {
                            drop(ws);
                        }
                    }
                    RelayDialAction::BridgeToJournal(server_cfg, responder) => {
                        if let Ok(ws) =
                            accept_hdr_async(tcp, |_req: &Request, resp: Response| Ok(resp)).await
                        {
                            let (client_side, server_side) = tokio::io::duplex(256 * 1024);
                            let acceptor = TlsAcceptor::from(server_cfg);
                            let srv = tokio::spawn(async move {
                                if let Ok(tls) = acceptor.accept(server_side).await {
                                    serve_basic_mux_carrier(tls, ping_c, open_c, responder).await;
                                }
                            });
                            pump_ws_to_duplex(ws, client_side).await;
                            let _ = srv.await;
                        }
                    }
                }
            });
        }
    });

    ScriptedRelayServer {
        origin: format!("http://{addr}"),
        dial_count,
        ping_count,
        opened_streams,
        task,
    }
}
