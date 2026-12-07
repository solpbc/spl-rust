// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 sol pbc

//! In-process duplex control-splice tests replacing the ephemeral loopback control listener.

#![expect(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "integration tests assert directly on controlled in-process fixtures"
)]

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::num::NonZeroUsize;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::{Signer, SigningKey};
use rcgen::{Certificate, CertificateParams, KeyPair, date_time_ymd};
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use serde::Serialize;
use serde::de::DeserializeOwned;
use spl_bridge::pop_auth::{
    Challenge, ChallengeResponse, FixtureTokenVerifier, PopAuthenticator, RegistrationRequest,
};
use spl_bridge::registry::Registry;
use spl_bridge::{
    ControlConnector, DEFAULT_ADMISSION_DEADLINE, DEFAULT_CONTROL_CHANNEL_CAPACITY,
    DEFAULT_CONTROL_DUPLEX_BYTES, RESERVED_CONTROL_SNI, TokioControlConnector,
    duplex_control_channel, handle_client, pem_certificate_chain, pem_private_key,
    run_client_listener, run_control_listener, server_tls_config,
};
use spl_home::{MuxAcceptor, MuxEvent, MuxLimits};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio_rustls::TlsConnector;

const BRIDGE_ID: &str = "bridge-duplex-test";
const HOSTNAME: &str = "aaaqeaye.solstone.me";
const INSTANCE_ID: &str = "8488ae64-b592-80a3-97c6-490e995daa85";
const PAYLOAD_BYTES: usize = 256 * 1024;
const SPLICE_CONNECT_DEADLINE: Duration = Duration::from_secs(3);
const HELD_REFUSAL_PERMITS: usize = 16;

#[derive(Clone)]
struct LogBuffer(Arc<Mutex<Vec<u8>>>);

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for LogBuffer {
    type Writer = LogWriter;

    fn make_writer(&'a self) -> Self::Writer {
        LogWriter(Arc::clone(&self.0))
    }
}

struct LogWriter(Arc<Mutex<Vec<u8>>>);

impl io::Write for LogWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn generate_control_tls() -> (Arc<rustls::ServerConfig>, Arc<ClientConfig>) {
    let ca_key = KeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::new(vec![String::from("Test Root CA")]).unwrap();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca_cert: Certificate = ca_params.self_signed(&ca_key).unwrap();

    let leaf_key = KeyPair::generate().unwrap();
    let mut leaf_params = CertificateParams::new(vec![String::from(RESERVED_CONTROL_SNI)]).unwrap();
    leaf_params.not_before = date_time_ymd(2020, 1, 1);
    leaf_params.not_after = date_time_ymd(2035, 1, 1);
    let leaf_cert = leaf_params.signed_by(&leaf_key, &ca_cert, &ca_key).unwrap();

    let cert_pem = format!("{}\n{}", leaf_cert.pem(), ca_cert.pem()).into_bytes();
    let key_pem = leaf_key.serialize_pem().into_bytes();
    let server = server_tls_config(
        pem_certificate_chain(&cert_pem).unwrap(),
        pem_private_key(&key_pem).unwrap(),
    )
    .unwrap();

    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from(ca_cert.der().to_vec()))
        .unwrap();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let client = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();

    (Arc::new(server), Arc::new(client))
}

fn reserved_client_hello() -> Vec<u8> {
    let hostname = RESERVED_CONTROL_SNI.as_bytes();
    let mut names = vec![0];
    names.extend_from_slice(&(u16::try_from(hostname.len()).unwrap()).to_be_bytes());
    names.extend_from_slice(hostname);
    let mut server_name = Vec::new();
    server_name.extend_from_slice(&(u16::try_from(names.len()).unwrap()).to_be_bytes());
    server_name.extend_from_slice(&names);
    let mut extensions = Vec::new();
    extensions.extend_from_slice(&0_u16.to_be_bytes());
    extensions.extend_from_slice(&(u16::try_from(server_name.len()).unwrap()).to_be_bytes());
    extensions.extend_from_slice(&server_name);

    let mut body = vec![0x03, 0x03];
    body.extend([0x55; 32]);
    body.push(0);
    body.extend_from_slice(&2_u16.to_be_bytes());
    body.extend([0x13, 0x01, 1, 0]);
    body.extend_from_slice(&(u16::try_from(extensions.len()).unwrap()).to_be_bytes());
    body.extend_from_slice(&extensions);
    let mut handshake = vec![1];
    handshake.extend_from_slice(&[
        (body.len() >> 16) as u8,
        (body.len() >> 8) as u8,
        body.len() as u8,
    ]);
    handshake.extend_from_slice(&body);
    let mut record = vec![0x16, 0x03, 0x01];
    record.extend_from_slice(&(u16::try_from(handshake.len()).unwrap()).to_be_bytes());
    record.extend_from_slice(&handshake);
    record
}

async fn write_pop_message<S, T>(stream: &mut S, value: &T)
where
    S: AsyncWrite + Unpin,
    T: Serialize,
{
    let bytes = serde_json::to_vec(value).unwrap();
    stream
        .write_u32(u32::try_from(bytes.len()).unwrap())
        .await
        .unwrap();
    stream.write_all(&bytes).await.unwrap();
    stream.flush().await.unwrap();
}

async fn read_pop_message<S, T>(stream: &mut S) -> T
where
    S: AsyncRead + Unpin,
    T: DeserializeOwned,
{
    let len = usize::try_from(stream.read_u32().await.unwrap()).unwrap();
    let mut bytes = vec![0_u8; len];
    stream.read_exact(&mut bytes).await.unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

fn unix_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

async fn tcp_pair() -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let client = TcpStream::connect(addr).await.unwrap();
    let (server, _) = listener.accept().await.unwrap();
    (client, server)
}

#[expect(
    clippy::too_many_lines,
    reason = "end-to-end current_thread TLS, PoP registration, and 256 KiB bidirectional mux exchange"
)]
#[tokio::test(flavor = "current_thread")]
async fn current_thread_duplex_splice_completes_tls_pop_auth_and_streams_256_kib_bidirectionally() {
    assert!(PAYLOAD_BYTES > 2 * DEFAULT_CONTROL_DUPLEX_BYTES.get());

    let (server_tls, client_tls) = generate_control_tls();
    let issuer = SigningKey::from_bytes(&[11; 32]);
    let pop_key = SigningKey::from_bytes(&[29; 32]);
    let verifier = FixtureTokenVerifier::new(
        HashMap::from([(String::from("fixture"), issuer)]),
        String::from(BRIDGE_ID),
    );
    let now = unix_seconds();
    let token = verifier
        .mint(
            "fixture",
            INSTANCE_ID,
            HOSTNAME,
            now,
            now + 600,
            &pop_key.verifying_key(),
        )
        .unwrap();
    let authenticator = PopAuthenticator::new(Arc::new(verifier), String::from(BRIDGE_ID));
    let registry = Registry::default();

    let (control_acceptor, control_connector) = duplex_control_channel(
        DEFAULT_CONTROL_CHANNEL_CAPACITY,
        DEFAULT_CONTROL_DUPLEX_BYTES,
    );
    let client_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client_addr = client_listener.local_addr().unwrap();

    let (shutdown_tx, control_shutdown_rx) = tokio::sync::watch::channel(false);
    let client_shutdown_rx = shutdown_tx.subscribe();

    let control_task = tokio::spawn(run_control_listener(
        control_acceptor,
        server_tls,
        registry.clone(),
        authenticator,
        DEFAULT_ADMISSION_DEADLINE,
        control_shutdown_rx,
    ));
    let client_task = tokio::spawn(run_client_listener(
        client_listener,
        registry.clone(),
        SocketAddr::from(([127, 0, 0, 1], 0)),
        None,
        Duration::from_secs(5),
        control_connector,
        TokioControlConnector,
        client_shutdown_rx,
    ));

    let raw = TcpStream::connect(client_addr).await.unwrap();
    let connector = TlsConnector::from(client_tls);
    let server_name = ServerName::try_from(RESERVED_CONTROL_SNI).unwrap();
    let mut carrier = connector.connect(server_name, raw).await.unwrap();

    write_pop_message(
        &mut carrier,
        &RegistrationRequest {
            token,
            hostname: String::from(HOSTNAME),
        },
    )
    .await;
    let challenge: Challenge = read_pop_message(&mut carrier).await;
    let nonce = URL_SAFE_NO_PAD.decode(&challenge.nonce).unwrap();
    let mut signed = Vec::with_capacity(nonce.len() + challenge.bridge_id.len() + 8);
    signed.extend_from_slice(&nonce);
    signed.extend_from_slice(challenge.bridge_id.as_bytes());
    signed.extend_from_slice(&challenge.timestamp.to_be_bytes());
    let signature = pop_key.sign(&signed);
    write_pop_message(
        &mut carrier,
        &ChallengeResponse {
            signature: URL_SAFE_NO_PAD.encode(signature.to_bytes()),
        },
    )
    .await;

    let journal = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Some(entry) = registry.lookup(HOSTNAME).await {
                return entry;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("journal registered over in-process duplex control splice");

    let bridge_to_journal: Vec<u8> = (0..PAYLOAD_BYTES)
        .map(|i| (i.wrapping_mul(31)) as u8)
        .collect();
    let journal_to_bridge: Vec<u8> = (0..PAYLOAD_BYTES)
        .map(|i| (i.wrapping_mul(17) ^ 0xA5) as u8)
        .collect();
    let expected_from_bridge = bridge_to_journal.clone();
    let expected_from_journal = journal_to_bridge.clone();

    let (mut carrier_reader, mut carrier_writer) = tokio::io::split(carrier);
    let peer_task = tokio::spawn(async move {
        let mut mux = MuxAcceptor::new(MuxLimits::default()).unwrap();
        let mut received = Vec::with_capacity(PAYLOAD_BYTES);
        let mut send_offset = 0_usize;
        let mut stream_opened = false;
        let mut read_closed = false;
        let mut write_closed = false;
        let mut buf = vec![0_u8; 32 * 1024];

        while !(read_closed && write_closed) {
            if stream_opened && send_offset < journal_to_bridge.len() {
                let end = (send_offset + 8 * 1024).min(journal_to_bridge.len());
                let chunk = journal_to_bridge[send_offset..end].to_vec();
                if let Some(output) = mux.try_send_data(3, chunk).unwrap() {
                    for frame in &output.frames {
                        carrier_writer
                            .write_all(&frame.encode().unwrap())
                            .await
                            .unwrap();
                    }
                    carrier_writer.flush().await.unwrap();
                    send_offset = end;
                    if send_offset == journal_to_bridge.len() && !write_closed {
                        let out = mux.close_write(3).unwrap();
                        for frame in &out.frames {
                            carrier_writer
                                .write_all(&frame.encode().unwrap())
                                .await
                                .unwrap();
                        }
                        carrier_writer.flush().await.unwrap();
                        write_closed = true;
                    }
                    continue;
                }
            }

            let count = carrier_reader.read(&mut buf).await.unwrap();
            assert_ne!(count, 0, "unexpected EOF on journal carrier");
            let output = mux.feed(&buf[..count]).unwrap();
            for frame in &output.frames {
                carrier_writer
                    .write_all(&frame.encode().unwrap())
                    .await
                    .unwrap();
            }
            for event in output.events {
                match event {
                    MuxEvent::Opened { stream_id: 3 } => stream_opened = true,
                    MuxEvent::Data {
                        stream_id: 3,
                        bytes,
                    } => {
                        received.extend_from_slice(&bytes);
                        if let Ok(credit) = mux.consume(3, bytes.len()) {
                            for frame in &credit.frames {
                                carrier_writer
                                    .write_all(&frame.encode().unwrap())
                                    .await
                                    .unwrap();
                            }
                        }
                    }
                    MuxEvent::ReadClosed { stream_id: 3 } => read_closed = true,
                    _ => {}
                }
            }
            carrier_writer.flush().await.unwrap();
        }
        assert_eq!(received, expected_from_bridge);
        drop(carrier_writer);
        drop(carrier_reader);
    });

    let stream = journal.open_stream().await.unwrap();
    assert_eq!(stream.id(), 3);
    let (mut stream_reader, mut stream_writer) = tokio::io::split(stream);
    let writer_task = tokio::spawn(async move {
        stream_writer.write_all(&bridge_to_journal).await.unwrap();
        stream_writer.shutdown().await.unwrap();
    });
    let reader_task = tokio::spawn(async move {
        let mut received = Vec::with_capacity(PAYLOAD_BYTES);
        stream_reader.read_to_end(&mut received).await.unwrap();
        received
    });

    tokio::time::timeout(Duration::from_secs(10), async {
        writer_task.await.unwrap();
        let from_journal = reader_task.await.unwrap();
        assert_eq!(from_journal, expected_from_journal);
        peer_task.await.unwrap();
    })
    .await
    .expect("bidirectional 256 KiB exchange completed without stalling");

    shutdown_tx.send_replace(true);
    registry.shutdown_all().await;
    tokio::time::timeout(Duration::from_secs(5), async {
        client_task.await.unwrap();
        control_task.await.unwrap();
    })
    .await
    .expect("bridge listeners drained cleanly");
}

#[tokio::test(flavor = "current_thread")]
async fn clean_shutdown_dropping_connector_first_emits_no_accept_error() {
    let logs = LogBuffer(Arc::new(Mutex::new(Vec::new())));
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .without_time()
        .with_writer(logs.clone())
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);

    let (server_tls, _client_tls) = generate_control_tls();
    let verifier = FixtureTokenVerifier::new(HashMap::new(), String::from(BRIDGE_ID));
    let authenticator = PopAuthenticator::new(Arc::new(verifier), String::from(BRIDGE_ID));
    let (control_acceptor, control_connector) = duplex_control_channel(
        DEFAULT_CONTROL_CHANNEL_CAPACITY,
        DEFAULT_CONTROL_DUPLEX_BYTES,
    );
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);

    let control_task = tokio::spawn(run_control_listener(
        control_acceptor,
        server_tls,
        Registry::default(),
        authenticator,
        DEFAULT_ADMISSION_DEADLINE,
        shutdown_rx,
    ));
    tokio::task::yield_now().await;

    // Simulate client_handle exiting and dropping the last connector before shutdown wins select!.
    drop(control_connector);
    tokio::task::yield_now().await;
    shutdown_tx.send_replace(true);

    tokio::time::timeout(Duration::from_secs(1), control_task)
        .await
        .expect("control listener exited cleanly")
        .unwrap();

    let output = String::from_utf8(logs.0.lock().unwrap().clone()).unwrap();
    assert!(
        !output.contains("control listener accept failed"),
        "unexpected accept error on clean connector drop: {output}"
    );
}

#[tokio::test(start_paused = true)]
async fn dropping_all_connectors_without_shutdown_exits_control_listener_promptly() {
    let logs = LogBuffer(Arc::new(Mutex::new(Vec::new())));
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .without_time()
        .with_writer(logs.clone())
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);

    let (server_tls, _client_tls) = generate_control_tls();
    let verifier = FixtureTokenVerifier::new(HashMap::new(), String::from(BRIDGE_ID));
    let authenticator = PopAuthenticator::new(Arc::new(verifier), String::from(BRIDGE_ID));
    let (control_acceptor, control_connector) = duplex_control_channel(
        DEFAULT_CONTROL_CHANNEL_CAPACITY,
        DEFAULT_CONTROL_DUPLEX_BYTES,
    );
    let (_shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);

    let control_task = tokio::spawn(run_control_listener(
        control_acceptor,
        server_tls,
        Registry::default(),
        authenticator,
        DEFAULT_ADMISSION_DEADLINE,
        shutdown_rx,
    ));
    tokio::task::yield_now().await;

    drop(control_connector);
    tokio::time::timeout(Duration::from_millis(25), control_task)
        .await
        .expect("control listener must exit immediately without backoff when channel closes")
        .unwrap();

    let output = String::from_utf8(logs.0.lock().unwrap().clone()).unwrap();
    assert!(!output.contains("control listener accept failed"));
}

#[tokio::test(start_paused = true)]
async fn dial_during_drain_refuses_immediately() {
    let logs = LogBuffer(Arc::new(Mutex::new(Vec::new())));
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .without_time()
        .with_writer(logs.clone())
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);

    let (server_tls, _client_tls) = generate_control_tls();
    let verifier = FixtureTokenVerifier::new(HashMap::new(), String::from(BRIDGE_ID));
    let authenticator = PopAuthenticator::new(Arc::new(verifier), String::from(BRIDGE_ID));
    let (control_acceptor, control_connector) = duplex_control_channel(
        DEFAULT_CONTROL_CHANNEL_CAPACITY,
        DEFAULT_CONTROL_DUPLEX_BYTES,
    );
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);

    let control_task = tokio::spawn(run_control_listener(
        control_acceptor,
        server_tls,
        Registry::default(),
        authenticator,
        DEFAULT_ADMISSION_DEADLINE,
        shutdown_rx,
    ));

    // Keep one silent admission task alive so run_control_listener enters join_set drain.
    let hanging_client = control_connector
        .connect(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .unwrap();
    tokio::task::yield_now().await;
    tokio::task::yield_now().await;

    shutdown_tx.send_replace(true);
    tokio::task::yield_now().await;
    tokio::task::yield_now().await;
    assert!(
        !control_task.is_finished(),
        "control listener should still be draining the active admission task"
    );

    let err = control_connector
        .connect(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::ConnectionRefused);

    let (mut client_end, server_end) = tcp_pair().await;
    client_end
        .write_all(&reserved_client_hello())
        .await
        .unwrap();
    tokio::time::timeout(
        Duration::from_millis(100),
        handle_client(
            server_end,
            SocketAddr::from(([127, 0, 0, 1], 0)),
            Registry::default(),
            SocketAddr::from(([127, 0, 0, 1], 0)),
            None,
            Duration::from_secs(1),
            Arc::new(Semaphore::new(1)),
            Arc::new(Semaphore::new(HELD_REFUSAL_PERMITS)),
            control_connector.clone(),
            TokioControlConnector,
        ),
    )
    .await
    .expect("in-flight RESERVED_CONTROL_SNI dial during drain must fail immediately");

    let drain_logs = String::from_utf8(logs.0.lock().unwrap().clone()).unwrap();
    assert!(drain_logs.contains("control splice dial failed"));
    assert!(!drain_logs.contains("control splice connected"));

    drop(hanging_client);
    tokio::time::timeout(Duration::from_secs(1), control_task)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test(start_paused = true)]
async fn full_channel_with_stalled_acceptor_times_out() {
    let logs = LogBuffer(Arc::new(Mutex::new(Vec::new())));
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .without_time()
        .with_writer(logs.clone())
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);

    let (_stalled_acceptor, full_connector) =
        duplex_control_channel(NonZeroUsize::MIN, DEFAULT_CONTROL_DUPLEX_BYTES);
    let _filled_slot = full_connector
        .connect(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .unwrap();

    let (mut client_full, server_full) = tcp_pair().await;
    client_full
        .write_all(&reserved_client_hello())
        .await
        .unwrap();
    let timed_out_task = tokio::spawn(handle_client(
        server_full,
        SocketAddr::from(([127, 0, 0, 1], 0)),
        Registry::default(),
        SocketAddr::from(([127, 0, 0, 1], 0)),
        None,
        Duration::from_secs(1),
        Arc::new(Semaphore::new(1)),
        Arc::new(Semaphore::new(HELD_REFUSAL_PERMITS)),
        full_connector,
        TokioControlConnector,
    ));
    tokio::task::yield_now().await;
    tokio::time::advance(SPLICE_CONNECT_DEADLINE).await;
    tokio::time::timeout(Duration::from_secs(1), timed_out_task)
        .await
        .unwrap()
        .unwrap();

    let all_logs = String::from_utf8(logs.0.lock().unwrap().clone()).unwrap();
    assert!(all_logs.contains("control splice dial timed out"));
}
