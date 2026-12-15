// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 sol pbc

//! Integration tests for TLS 1.3 verdict window, outer-relay barrier, direct &
//! relay pairing, token refresh, 6-case `session_request_upgrade` matrix,
//! streaming mux HTTP framing, single-leg `is_poisoned`, cross-thread
//! cancellation, and post-shutdown event draining via `spl_client::abi`.

#![expect(
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines,
    clippy::unwrap_used,
    reason = "integration tests assert ABI contract invariants directly"
)]

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use common::{
    JournalPki, RelayDialAction, call_err_ffi, call_ok_ffi, encode_v05_link, hex_lower, make_jwt,
    now_unix_secs, pump_ws_to_duplex, serve_basic_mux_carrier, spawn_basic_journal,
    spawn_scripted_relay,
};
use rustls::client::danger::HandshakeSignatureValid;
use rustls::pki_types::{CertificateDer, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{CertificateError, DigitallySignedStruct, DistinguishedName, Error, ServerConfig};
use serde_json::{Value, json};
use spl_client::abi;
use spl_core::frame::{
    FLAG_CLOSE, FLAG_DATA, FLAG_OPEN, FLAG_PING, FLAG_PONG, FLAG_RESET, Frame, FrameDecoder,
    RESET_CANCEL,
};
use spl_core::mux::INITIAL_WINDOW;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tokio_tungstenite::accept_hdr_async;
use tokio_tungstenite::tungstenite::handshake::server::{Request, Response};

#[derive(Debug)]
struct ScriptedClientCertVerifier {
    error: Option<CertificateError>,
    mandatory: bool,
}

impl ClientCertVerifier for ScriptedClientCertVerifier {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, Error> {
        match &self.error {
            Some(err) => Err(Error::InvalidCertificate(err.clone())),
            None => Ok(ClientCertVerified::assertion()),
        }
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::aws_lc_rs::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }

    fn client_auth_mandatory(&self) -> bool {
        self.mandatory
    }
}

fn refusing_server_config(pki: &JournalPki, error: CertificateError) -> Arc<ServerConfig> {
    Arc::new(
        ServerConfig::builder_with_provider(
            Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
        )
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_client_cert_verifier(Arc::new(ScriptedClientCertVerifier {
            error: Some(error),
            mandatory: true,
        }))
        .with_single_cert(pki.server_chain.clone(), pki.server_key.clone_key())
        .unwrap(),
    )
}

fn cert_required_server_config(pki: &JournalPki) -> Arc<ServerConfig> {
    Arc::new(
        ServerConfig::builder_with_provider(
            Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
        )
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_client_cert_verifier(Arc::new(ScriptedClientCertVerifier {
            error: None,
            mandatory: true,
        }))
        .with_single_cert(pki.server_chain.clone(), pki.server_key.clone_key())
        .unwrap(),
    )
}

async fn spawn_alert_server(cfg: Arc<ServerConfig>) -> (u16, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let acceptor = TlsAcceptor::from(cfg);
    let task = tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let _ = acceptor.accept(tcp).await;
            });
        }
    });
    (port, task)
}

fn sign_pair_response_json(
    pki: &JournalPki,
    req_body: &[u8],
    home_attestation: Option<&str>,
    relay_access: Option<Value>,
) -> Value {
    let body: Value = serde_json::from_slice(req_body).unwrap();
    let csr_pem = body["csr"].as_str().unwrap();
    let signed_pem = pki.sign_csr_pem(csr_pem);
    let parsed_certs = spl_transport::tls::parse_certs(&signed_pem).unwrap();
    let fp = format!(
        "sha256:{}",
        hex_lower(&spl_core::ca::sha256(parsed_certs[0].as_ref()))
    );
    let mut out = json!({
        "client_cert": signed_pem,
        "ca_chain": [pki.ca_pem],
        "instance_id": pki.instance_id,
        "home_label": "test-home",
        "fingerprint": fp,
        "local_endpoints": { "direct": [{ "host": "127.0.0.1", "port": 7657 }] },
    });
    if let Some(att) = home_attestation {
        out["home_attestation"] = json!(att);
    }
    if let Some(ra) = relay_access {
        out["relay_access"] = ra;
    }
    out
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn verdict_window_alerts_close_notify_dial_time_and_outer_relay_barrier() {
    let pki = JournalPki::generate();
    let other_pki = JournalPki::generate();
    let now_ms: i64 = 1_750_000_000_000;

    // 1. Direct post-Finished alerts 49 (AccessDenied), 46 (CertificateUnknown), 48 (UnknownCA -> TlsRefused).
    for (cert_err, expected_code, expected_alert, expected_refusals, expected_stop) in [
        (
            CertificateError::ApplicationVerificationFailure,
            "tls_access_denied",
            49u64,
            0u64,
            Some("tls_access_denied"),
        ),
        (
            CertificateError::Other(rustls::OtherError(Arc::new(std::io::Error::other("err")))),
            "tls_certificate_unknown",
            46u64,
            0u64,
            None,
        ),
        (
            CertificateError::UnknownIssuer,
            "tls_refused",
            48u64,
            1u64,
            None,
        ),
    ] {
        let (port, task) = spawn_alert_server(refusing_server_config(&pki, cert_err)).await;
        let cred = pki.credential_json(vec![("127.0.0.1", port)], None, None);
        let sid = call_ok_ffi(|| {
            abi::session_create(
                &serde_json::to_vec(&json!({
                    "credential": cred,
                    "mode": "direct_only",
                    "now_unix_ms": now_ms,
                }))
                .unwrap(),
            )
        })["session_id"]
            .as_u64()
            .unwrap();
        let err = call_err_ffi(|| abi::session_connect(sid, b"{}"));
        assert_eq!(err["failure"], expected_code);
        assert_eq!(err["alert_code"], expected_alert);
        let st = call_ok_ffi(|| abi::session_status(sid, now_ms));
        assert_eq!(st["refusals"]["refusals"], expected_refusals);
        assert_eq!(
            st["refusals"]["stop"].as_str(),
            expected_stop,
            "stop mismatch for {expected_code}"
        );
        let _ = call_ok_ffi(|| abi::session_destroy(sid));
        task.abort();
    }

    // 2. Relay post-Finished alert 49 surfaces exact alert_code=49 over relay!
    let refuse49_cfg =
        refusing_server_config(&pki, CertificateError::ApplicationVerificationFailure);
    let relay_49 = spawn_scripted_relay(move |_| {
        RelayDialAction::BridgeToJournal(Arc::clone(&refuse49_cfg), Arc::new(|_, _| Vec::new()))
    })
    .await;
    let now = now_unix_secs();
    let tok = make_jwt(&pki.instance_id, now - 10, now + 3600, true, "verdict-r49");
    let r_cred = pki.credential_json(Vec::new(), Some(&relay_49.origin), Some(&tok));
    let r_sid = call_ok_ffi(|| {
        abi::session_create(
            &serde_json::to_vec(&json!({
                "credential": r_cred,
                "mode": "relay_only",
                "strict_https_relay": false,
                "auto_refresh": false,
            }))
            .unwrap(),
        )
    })["session_id"]
        .as_u64()
        .unwrap();
    let r_err = call_err_ffi(|| abi::session_connect(r_sid, b"{}"));
    assert_eq!(r_err["failure"], "tls_access_denied");
    assert_eq!(r_err["alert_code"], 49);
    let _ = call_ok_ffi(|| abi::session_destroy(r_sid));

    // 3. Unknown journal (different CA) surfaces `unknown_journal` + `jid`.
    let other_journal = spawn_basic_journal(&other_pki, |_, _| Vec::new()).await;
    let unk_cred = pki.credential_json(vec![("127.0.0.1", other_journal.port)], None, None);
    let unk_sid = call_ok_ffi(|| {
        abi::session_create(
            &serde_json::to_vec(&json!({
                "credential": unk_cred,
                "mode": "direct_only",
            }))
            .unwrap(),
        )
    })["session_id"]
        .as_u64()
        .unwrap();
    let unk_err = call_err_ffi(|| abi::session_connect(unk_sid, b"{}"));
    assert_eq!(unk_err["failure"], "unknown_journal");
    assert_eq!(unk_err["unknown_journal"]["jid"], other_pki.instance_id);
    let _ = call_ok_ffi(|| abi::session_destroy(unk_sid));

    // 4. Negative twin: pre-Finished (dial-time) plaintext alert(49) does NOT latch tls_access_denied!
    let dial_alert_listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let dial_alert_port = dial_alert_listener.local_addr().unwrap().port();
    let dial_alert_task = tokio::spawn(async move {
        if let Ok((mut tcp, _)) = dial_alert_listener.accept().await {
            let mut buf = [0u8; 512];
            let _ = tcp.read(&mut buf).await;
            // Plaintext TLS fatal alert record: AccessDenied (49) before ServerHello/Finished.
            let _ = tcp
                .write_all(&[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 49])
                .await;
            let _ = tcp.shutdown().await;
        }
    });
    let dial_cred = pki.credential_json(vec![("127.0.0.1", dial_alert_port)], None, None);
    let dial_sid = call_ok_ffi(|| {
        abi::session_create(
            &serde_json::to_vec(&json!({
                "credential": dial_cred,
                "mode": "direct_only",
            }))
            .unwrap(),
        )
    })["session_id"]
        .as_u64()
        .unwrap();
    let dial_err = call_err_ffi(|| abi::session_connect(dial_sid, b"{}"));
    assert_ne!(dial_err["failure"], "tls_access_denied");
    let dial_st = call_ok_ffi(|| abi::session_status(dial_sid, now_ms));
    assert_eq!(dial_st["refusals"]["refusals"], 0);
    assert_eq!(dial_st["refusals"]["stop"], Value::Null);
    let _ = call_ok_ffi(|| abi::session_destroy(dial_sid));
    dial_alert_task.abort();

    // 5. Negative twin: clean post-Finished send_close_notify -> unreachable, alert_code: null, refusals: 0!
    let cn_listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let cn_port = cn_listener.local_addr().unwrap().port();
    let cn_acceptor = TlsAcceptor::from(pki.server_config());
    let cn_task = tokio::spawn(async move {
        if let Ok((tcp, _)) = cn_listener.accept().await
            && let Ok(mut tls) = cn_acceptor.accept(tcp).await
        {
            tls.get_mut().1.send_close_notify();
            let _ = tls.shutdown().await;
        }
    });
    let cn_cred = pki.credential_json(vec![("127.0.0.1", cn_port)], None, None);
    let cn_sid = call_ok_ffi(|| {
        abi::session_create(
            &serde_json::to_vec(&json!({
                "credential": cn_cred,
                "mode": "direct_only",
            }))
            .unwrap(),
        )
    })["session_id"]
        .as_u64()
        .unwrap();
    let cn_err = call_err_ffi(|| abi::session_connect(cn_sid, b"{}"));
    assert_eq!(cn_err["failure"], "unreachable");
    assert_eq!(cn_err["alert_code"], Value::Null);
    let cn_st = call_ok_ffi(|| abi::session_status(cn_sid, now_ms));
    assert_eq!(cn_st["refusals"]["refusals"], 0);
    assert_eq!(cn_st["refusals"]["stop"], Value::Null);
    let _ = call_ok_ffi(|| abi::session_destroy(cn_sid));
    cn_task.abort();

    // 6. Outer relay 4401, 4402, 503, and abrupt WS drop leave RefusalTracker untouched (0 / null).
    for (action_kind, expect_close, expect_status) in [
        ("close4401", Some(4401u64), None),
        ("close4402", Some(4402u64), None),
        ("http503", None, Some(503u64)),
        ("drop", None, None),
    ] {
        let relay = spawn_scripted_relay(move |_| match action_kind {
            "close4401" => RelayDialAction::CloseWs(4401),
            "close4402" => RelayDialAction::CloseWs(4402),
            "http503" => RelayDialAction::RejectHttp(503),
            _ => RelayDialAction::DropWsAbruptly,
        })
        .await;
        let cred = pki.credential_json(Vec::new(), Some(&relay.origin), Some(&tok));
        let sid = call_ok_ffi(|| {
            abi::session_create(
                &serde_json::to_vec(&json!({
                    "credential": cred,
                    "mode": "relay_only",
                    "strict_https_relay": false,
                    "auto_refresh": false,
                }))
                .unwrap(),
            )
        })["session_id"]
            .as_u64()
            .unwrap();
        let err = call_err_ffi(|| abi::session_connect(sid, b"{}"));
        if let Some(code) = expect_close {
            assert_eq!(err["relay_ws_close"], code, "case {action_kind}: {err}");
        }
        if let Some(status) = expect_status {
            assert_eq!(
                err["relay_upgrade_status"], status,
                "case {action_kind}: {err}"
            );
        }
        let st = call_ok_ffi(|| abi::session_status(sid, now_ms));
        assert_eq!(st["refusals"]["refusals"], 0, "case {action_kind}");
        assert_eq!(st["refusals"]["stop"], Value::Null, "case {action_kind}");
        let _ = call_ok_ffi(|| abi::session_destroy(sid));
    }

    // 7. Persisted refusal state round-trip through session_create + session_status.
    let cred = pki.credential_json(vec![("127.0.0.1", 1)], None, None);
    let p_sid = call_ok_ffi(|| {
        abi::session_create(
            &serde_json::to_vec(&json!({
                "credential": cred,
                "mode": "direct_only",
                "initial_refusals": {
                    "refusals": 3,
                    "last_counted_unix_ms": now_ms - 10_000,
                    "stop": null,
                },
                "now_unix_ms": now_ms,
            }))
            .unwrap(),
        )
    })["session_id"]
        .as_u64()
        .unwrap();
    let p_st = call_ok_ffi(|| abi::session_status(p_sid, now_ms));
    assert_eq!(p_st["refusals"]["refusals"], 3);
    let _ = call_ok_ffi(|| abi::session_destroy(p_sid));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn direct_and_relay_pairing_skip_enroll_503_cancel_and_refresh() {
    let pki = Arc::new(JournalPki::generate());
    let nonce = [0x77u8; 16];

    // 1. Direct pair_start: candidate 0 closed, candidate 1 answers 201 with additional_fields
    //    AND insecure http:// relay_access (stripped under strict_https=true -> relay_access_rejected).
    let closed = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let closed_port = closed.local_addr().unwrap().port();
    drop(closed);

    let saw_extra = Arc::new(AtomicBool::new(false));
    let saw_extra_c = Arc::clone(&saw_extra);
    let pki_c = Arc::clone(&pki);
    let pair_journal = spawn_basic_journal(&pki, move |_sid, raw_req| {
        let split = raw_req.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let req_body = &raw_req[split + 4..];
        let parsed: Value = serde_json::from_slice(req_body).unwrap();
        if parsed["platform"] == "test-client" {
            saw_extra_c.store(true, Ordering::SeqCst);
        }
        let bad_tok = make_jwt(
            &pki_c.instance_id,
            now_unix_secs() - 10,
            common::EXP_2099,
            true,
            "strip-me",
        );
        let resp_json = sign_pair_response_json(
            &pki_c,
            req_body,
            None,
            Some(json!({
                "protocol_version": 2,
                "status": "ready",
                "relay_origin": "http://insecure.relay.example",
                "instance_id": pki_c.instance_id,
                "device_token": bad_tok,
                "expires_at": common::EXP_2099_RFC3339,
            })),
        );
        let bytes = serde_json::to_vec(&resp_json).unwrap();
        format!(
            "HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
            bytes.len()
        )
        .into_bytes()
        .into_iter()
        .chain(bytes)
        .collect()
    })
    .await;

    let direct_ok = call_ok_ffi(|| {
        abi::pair_start(
            &serde_json::to_vec(&json!({
                "direct": {
                    "candidates": [
                        { "host": "127.0.0.1", "port": closed_port },
                        { "host": "127.0.0.1", "port": pair_journal.port },
                    ],
                    "nonce_hex": hex_lower(&nonce),
                    "ca_fp_prefix_hex": hex_lower(&pki.ca_fp_prefix),
                },
                "device_label": "direct-dev",
                "additional_fields": { "platform": "test-client" },
                "stagger_ms": 50,
                "strict_https": true,
            }))
            .unwrap(),
        )
    });
    assert_eq!(direct_ok["kind"], "direct");
    assert_eq!(direct_ok["pair_status"], 201);
    assert_eq!(direct_ok["winning_endpoint"]["port"], pair_journal.port);
    assert!(saw_extra.load(Ordering::SeqCst));
    assert_eq!(direct_ok["credential"]["relay_origin"], Value::Null);
    assert_eq!(direct_ok["credential"]["device_token"], Value::Null);
    assert!(direct_ok["relay_access_rejected"].is_string());
    let outcomes = direct_ok["outcomes"].as_array().unwrap();
    assert_eq!(outcomes.len(), 2);
    assert_eq!(outcomes[0]["port"], closed_port);
    assert_eq!(outcomes[0]["succeeded"], false);
    assert_eq!(outcomes[1]["port"], pair_journal.port);
    assert_eq!(outcomes[1]["succeeded"], true);

    // 2. Direct pair_start TLS 116 (CertificateRequired) & HTTP 403/410 -> window_closed=true!
    let (p116, t116) = spawn_alert_server(cert_required_server_config(&pki)).await;
    let err116 = call_err_ffi(|| {
        abi::pair_start(
            &serde_json::to_vec(&json!({
                "link": encode_v05_link(&[[127, 0, 0, 1]], p116, nonce, &pki.ca_fp_prefix),
                "device_label": "wclosed",
            }))
            .unwrap(),
        )
    });
    assert_eq!(err116["code"], "pair_window_closed");
    assert_eq!(err116["window_closed"], true);
    t116.abort();

    // Direct HTTP 403 -> window_closed=true ONLY when body mentions "pairing window closed",
    // false for unrelated 403; HTTP 410 -> window_closed=true.
    for (status, body, expect_closed) in [
        (403u16, "{\"error\":\"pairing window closed\"}", true),
        (403u16, "{\"error\":\"forbidden\"}", false),
        (410u16, "{}", true),
    ] {
        let body_owned = body.to_string();
        let j = spawn_basic_journal(&pki, move |_, _| {
            format!(
                "HTTP/1.1 {status} Rejected\r\nContent-Length: {}\r\n\r\n{body_owned}",
                body_owned.len()
            )
            .into_bytes()
        })
        .await;
        let err = call_err_ffi(|| {
            abi::pair_start(
                &serde_json::to_vec(&json!({
                    "link": encode_v05_link(&[[127, 0, 0, 1]], j.port, nonce, &pki.ca_fp_prefix),
                    "device_label": "wclosed-http",
                }))
                .unwrap(),
            )
        });
        assert_eq!(err["http_status"], status);
        assert_eq!(
            err["window_closed"], expect_closed,
            "status={status} body={body} err={err}"
        );
    }

    // 3. Cross-thread pair_cancel cancels a hanging pair_start cleanly!
    let hang_listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let hang_port = hang_listener.local_addr().unwrap().port();
    let hang_task = tokio::spawn(async move {
        if let Ok((_tcp, _)) = hang_listener.accept().await {
            tokio::time::sleep(Duration::from_secs(30)).await;
        }
    });
    let op_id: u64 = 9001;
    let ca_fp_hex = hex_lower(&pki.ca_fp_prefix);
    let nonce_str = hex_lower(&nonce);
    let pair_thread = std::thread::spawn(move || {
        abi::pair_start(
            &serde_json::to_vec(&json!({
                "op_id": op_id,
                "direct": {
                    "candidates": [{ "host": "127.0.0.1", "port": hang_port }],
                    "nonce_hex": nonce_str,
                    "ca_fp_prefix_hex": ca_fp_hex,
                },
                "device_label": "cancel-me",
            }))
            .unwrap(),
        )
    });
    tokio::time::sleep(Duration::from_millis(80)).await;
    let cancel_res = call_ok_ffi(|| abi::pair_cancel(op_id));
    assert_eq!(cancel_res["cancelled"], true);
    let cancelled_err = common::call_err(pair_thread.join().unwrap());
    assert_eq!(cancelled_err["code"], "cancelled");
    hang_task.abort();

    // 4. Relay pair_start: (a) skip_enroll=true -> 0 /enroll/device hits + enroll_device follow-up,
    //    AND (b) /enroll/device 503 still returns ok=true with verified credential + enroll_error!
    let enroll_hits = Arc::new(AtomicUsize::new(0));
    let enroll_status_code = Arc::new(AtomicUsize::new(200));
    let relay_listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let relay_addr = relay_listener.local_addr().unwrap();
    let enroll_hits_c = Arc::clone(&enroll_hits);
    let enroll_status_c = Arc::clone(&enroll_status_code);
    let pki_relay = Arc::clone(&pki);
    let now = now_unix_secs();
    let enrolled_jwt = make_jwt(
        &pki.instance_id,
        now - 10,
        common::EXP_2099,
        true,
        "enrolled-tok",
    );
    let enrolled_jwt_c = enrolled_jwt.clone();

    let relay_pair_mode = Arc::new(AtomicUsize::new(0)); // 0=201 ok, 1=403 window closed, 2=403 unrelated
    let relay_pair_mode_c = Arc::clone(&relay_pair_mode);
    let relay_task = tokio::spawn(async move {
        while let Ok((mut tcp, _)) = relay_listener.accept().await {
            let mut peek = [0u8; 512];
            let Ok(n) = tcp.peek(&mut peek).await else {
                continue;
            };
            let head = String::from_utf8_lossy(&peek[..n]).into_owned();
            if head.starts_with("GET /session/pair-dial") {
                let pki_c = Arc::clone(&pki_relay);
                let pair_mode = relay_pair_mode_c.load(Ordering::SeqCst);
                tokio::spawn(async move {
                    if let Ok(ws) =
                        accept_hdr_async(tcp, |_req: &Request, resp: Response| Ok(resp)).await
                    {
                        let (client_side, server_side) = tokio::io::duplex(128 * 1024);
                        let acceptor = TlsAcceptor::from(pki_c.server_config());
                        let srv = tokio::spawn(async move {
                            if let Ok(tls) = acceptor.accept(server_side).await {
                                let pki_inner = Arc::clone(&pki_c);
                                serve_basic_mux_carrier(
                                    tls,
                                    Arc::new(AtomicUsize::new(0)),
                                    Arc::new(AtomicUsize::new(0)),
                                    Arc::new(move |_sid, raw_req: Vec<u8>| {
                                        if pair_mode == 1 {
                                            return b"HTTP/1.1 403 Forbidden\r\nContent-Length: 21\r\n\r\npairing window closed".to_vec();
                                        }
                                        if pair_mode == 2 {
                                            return b"HTTP/1.1 403 Forbidden\r\nContent-Length: 9\r\n\r\nforbidden".to_vec();
                                        }
                                        let split = raw_req
                                            .windows(4)
                                            .position(|w| w == b"\r\n\r\n")
                                            .unwrap();
                                        let resp_json = sign_pair_response_json(
                                            &pki_inner,
                                            &raw_req[split + 4..],
                                            Some("fresh-attestation-token"),
                                            None,
                                        );
                                        let bytes = serde_json::to_vec(&resp_json).unwrap();
                                        format!(
                                            "HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
                                            bytes.len()
                                        )
                                        .into_bytes()
                                        .into_iter()
                                        .chain(bytes)
                                        .collect()
                                    }),
                                )
                                .await;
                            }
                        });
                        pump_ws_to_duplex(ws, client_side).await;
                        let _ = srv.await;
                    }
                });
            } else if head.starts_with("POST /enroll/device") {
                enroll_hits_c.fetch_add(1, Ordering::SeqCst);
                let code = enroll_status_c.load(Ordering::SeqCst);
                let jwt = enrolled_jwt_c.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let _ = tcp.read(&mut buf).await;
                    if code == 200 {
                        let body = serde_json::to_vec(&json!({
                            "device_token": jwt,
                            "expires_at": "2099-01-01T00:00:00Z",
                            "protocol_version": 2,
                        }))
                        .unwrap();
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
                            body.len()
                        );
                        let _ = tcp.write_all(resp.as_bytes()).await;
                        let _ = tcp.write_all(&body).await;
                    } else {
                        let _ = tcp
                            .write_all(
                                b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 2\r\n\r\n{}",
                            )
                            .await;
                    }
                });
            } else if head.starts_with("POST /token/refresh") {
                let code = enroll_status_c.load(Ordering::SeqCst);
                let legacy_tok = make_jwt(
                    &pki_relay.instance_id,
                    now - 10,
                    now + 3600,
                    false,
                    "downgrade",
                );
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let _ = tcp.read(&mut buf).await;
                    if code == 200 {
                        // Return a legacy token without protocol_version=2 to test downgrade block!
                        let body =
                            serde_json::to_vec(&json!({ "device_token": legacy_tok })).unwrap();
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
                            body.len()
                        );
                        let _ = tcp.write_all(resp.as_bytes()).await;
                        let _ = tcp.write_all(&body).await;
                    } else {
                        let body = if code == 401 {
                            "{\"reason\":\"expired\"}"
                        } else {
                            "{}"
                        };
                        let resp = format!(
                            "HTTP/1.1 {code} Status\r\nContent-Length: {}\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = tcp.write_all(resp.as_bytes()).await;
                    }
                });
            }
        }
    });

    let relay_origin = format!("http://{relay_addr}");
    let s = [0x55u8; 8];

    // (a) skip_enroll=true stops before /enroll/device (0 hits), then enroll_device completes it!
    let skip_out = call_ok_ffi(|| {
        abi::pair_start(
            &serde_json::to_vec(&json!({
                "relay": {
                    "s_hex": hex_lower(&s),
                    "ca_fp_spki_hex": hex_lower(&pki.ca_fp_spki),
                    "relay_origin": relay_origin,
                },
                "device_label": "relay-skip",
                "strict_https": false,
                "skip_enroll": true,
            }))
            .unwrap(),
        )
    });
    assert_eq!(enroll_hits.load(Ordering::SeqCst), 0);
    assert_eq!(skip_out["pair_status"], 201);
    assert_eq!(skip_out["enroll_status"], Value::Null);
    assert_eq!(skip_out["enroll_error"], Value::Null);
    assert_eq!(
        skip_out["credential"]["home_attestation"],
        "fresh-attestation-token"
    );

    let enrolled = call_ok_ffi(|| {
        abi::enroll_device(
            &serde_json::to_vec(&json!({
                "relay_origin": relay_origin,
                "instance_id": pki.instance_id,
                "home_attestation": "fresh-attestation-token",
                "strict_https": false,
            }))
            .unwrap(),
        )
    });
    assert_eq!(enroll_hits.load(Ordering::SeqCst), 1);
    assert_eq!(enrolled["status"], 200);
    assert_eq!(enrolled["device_token"], enrolled_jwt);

    // (b) skip_enroll=false with /enroll/device 503 returns ok=true with verified credential + enroll_error!
    enroll_status_code.store(503, Ordering::SeqCst);
    let enroll_503 = call_ok_ffi(|| {
        abi::pair_start(
            &serde_json::to_vec(&json!({
                "relay": {
                    "s_hex": hex_lower(&s),
                    "ca_fp_spki_hex": hex_lower(&pki.ca_fp_spki),
                    "relay_origin": relay_origin,
                },
                "device_label": "relay-503",
                "strict_https": false,
                "skip_enroll": false,
            }))
            .unwrap(),
        )
    });
    assert_eq!(enroll_503["pair_status"], 201);
    assert_eq!(enroll_503["credential"]["instance_id"], pki.instance_id);
    assert_eq!(enroll_503["enroll_error"]["http_status"], 503);

    // (c) Relay HTTP 403 "pairing window closed" sets window_closed=true; unrelated 403 sets false!
    relay_pair_mode.store(1, Ordering::SeqCst);
    let relay_403_closed = call_err_ffi(|| {
        abi::pair_start(
            &serde_json::to_vec(&json!({
                "relay": {
                    "s_hex": hex_lower(&s),
                    "ca_fp_spki_hex": hex_lower(&pki.ca_fp_spki),
                    "relay_origin": relay_origin,
                },
                "device_label": "relay-403-closed",
                "strict_https": false,
                "skip_enroll": true,
            }))
            .unwrap(),
        )
    });
    assert_eq!(relay_403_closed["http_status"], 403);
    assert_eq!(relay_403_closed["window_closed"], true);

    relay_pair_mode.store(2, Ordering::SeqCst);
    let relay_403_other = call_err_ffi(|| {
        abi::pair_start(
            &serde_json::to_vec(&json!({
                "relay": {
                    "s_hex": hex_lower(&s),
                    "ca_fp_spki_hex": hex_lower(&pki.ca_fp_spki),
                    "relay_origin": relay_origin,
                },
                "device_label": "relay-403-other",
                "strict_https": false,
                "skip_enroll": true,
            }))
            .unwrap(),
        )
    });
    assert_eq!(relay_403_other["http_status"], 403);
    assert_eq!(relay_403_other["window_closed"], false);
    relay_pair_mode.store(0, Ordering::SeqCst);

    // 5. refresh_device_token: 410 transient, 401/403/404 reconnect_needed, v2->legacy blocked!
    enroll_status_code.store(410, Ordering::SeqCst);
    let r410 = call_ok_ffi(|| {
        abi::refresh_device_token(
            &serde_json::to_vec(&json!({
                "relay_origin": relay_origin,
                "current_token": enrolled_jwt,
                "strict_https": false,
            }))
            .unwrap(),
        )
    });
    assert_eq!(r410["outcome"], "transient_error");

    for code in [401usize, 403, 404] {
        enroll_status_code.store(code, Ordering::SeqCst);
        let r = call_ok_ffi(|| {
            abi::refresh_device_token(
                &serde_json::to_vec(&json!({
                    "relay_origin": relay_origin,
                    "current_token": enrolled_jwt,
                    "strict_https": false,
                }))
                .unwrap(),
            )
        });
        assert_eq!(r["outcome"], "reconnect_needed", "status {code}");
    }

    // Server returns legacy token when current_token is v2 -> rejected as transient_error (never refreshed)!
    enroll_status_code.store(200, Ordering::SeqCst);
    let downgrade = call_ok_ffi(|| {
        abi::refresh_device_token(
            &serde_json::to_vec(&json!({
                "relay_origin": relay_origin,
                "current_token": enrolled_jwt,
                "strict_https": false,
            }))
            .unwrap(),
        )
    });
    assert_eq!(downgrade["outcome"], "transient_error");

    relay_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn streaming_http_framing_1xx_during_upload_trailers_cancel_poisoned_and_shutdown_events() {
    let pki = JournalPki::generate();
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let acceptor = TlsAcceptor::from(pki.server_config());

    let saw_unsolicited_accept = Arc::new(AtomicBool::new(false));
    let saw_cancel_reset = Arc::new(AtomicBool::new(false));
    let saw_accept_c = Arc::clone(&saw_unsolicited_accept);
    let saw_reset_c = Arc::clone(&saw_cancel_reset);

    let server_task = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let tls = acceptor.accept(tcp).await.unwrap();
        let (mut reader, mut writer) = tokio::io::split(tls);
        let mut decoder = FrameDecoder::new();
        let mut buf = vec![0u8; 64 * 1024];
        let mut req_bufs: std::collections::HashMap<u32, Vec<u8>> =
            std::collections::HashMap::new();
        let mut req_paths: std::collections::HashMap<u32, String> =
            std::collections::HashMap::new();
        let mut ungranted: std::collections::HashMap<u32, u32> = std::collections::HashMap::new();
        let mut sent_103: std::collections::HashSet<u32> = std::collections::HashSet::new();
        let mut pending_chunks: std::collections::HashMap<u32, (Vec<u8>, usize, usize)> =
            std::collections::HashMap::new();

        loop {
            let n = match reader.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => n,
            };
            decoder.feed(&buf[..n]);
            while let Ok(Some(frame)) = decoder.next_frame() {
                if frame.stream_id == 0 {
                    if (frame.flags & FLAG_PING) != 0 {
                        let pong = Frame::new(0, FLAG_PONG, frame.payload).encode().unwrap();
                        let _ = writer.write_all(&pong).await;
                        let _ = writer.flush().await;
                    }
                    continue;
                }
                if (frame.flags & spl_core::frame::FLAG_WINDOW) != 0
                    && frame.payload.len() == 4
                    && let Some((wire, off, credit)) = pending_chunks.get_mut(&frame.stream_id)
                {
                    let grant = u32::from_be_bytes([
                        frame.payload[0],
                        frame.payload[1],
                        frame.payload[2],
                        frame.payload[3],
                    ]) as usize;
                    *credit += grant;
                    let mut finished = false;
                    while *off < wire.len() && *credit > 0 {
                        let send_len = (*credit).min(24 * 1024).min(wire.len() - *off);
                        let end = *off + send_len;
                        let is_last = end == wire.len();
                        let flags = if is_last {
                            FLAG_DATA | FLAG_CLOSE
                        } else {
                            FLAG_DATA
                        };
                        let f = Frame::new(frame.stream_id, flags, wire[*off..end].to_vec())
                            .encode()
                            .unwrap();
                        let _ = writer.write_all(&f).await;
                        *off = end;
                        *credit -= send_len;
                        if is_last {
                            finished = true;
                        }
                    }
                    let _ = writer.flush().await;
                    if finished {
                        pending_chunks.remove(&frame.stream_id);
                    }
                    continue;
                }
                if (frame.flags & FLAG_RESET) != 0 {
                    if frame.payload.first().copied() == Some(RESET_CANCEL) {
                        saw_reset_c.store(true, Ordering::SeqCst);
                    }
                    req_bufs.remove(&frame.stream_id);
                    req_paths.remove(&frame.stream_id);
                    ungranted.remove(&frame.stream_id);
                    continue;
                }
                if (frame.flags & FLAG_OPEN) != 0 {
                    req_bufs.insert(frame.stream_id, Vec::new());
                    ungranted.insert(frame.stream_id, 0);
                }
                if (frame.flags & FLAG_DATA) != 0 {
                    let entry = req_bufs.entry(frame.stream_id).or_default();
                    let was_head = req_paths.contains_key(&frame.stream_id);
                    entry.extend_from_slice(&frame.payload);
                    if !was_head && let Some(pos) = entry.windows(4).position(|w| w == b"\r\n\r\n")
                    {
                        let head_str = String::from_utf8_lossy(&entry[..pos]).into_owned();
                        if head_str.contains("/no-accept-check")
                            && head_str.to_ascii_lowercase().contains("\r\naccept:")
                        {
                            saw_accept_c.store(true, Ordering::SeqCst);
                        }
                        let path = head_str
                            .lines()
                            .next()
                            .and_then(|l| l.split_whitespace().nth(1))
                            .unwrap_or("/")
                            .to_string();
                        req_paths.insert(frame.stream_id, path.clone());
                        // For /upload-with-103, send 103 Early Hints BEFORE client finishes upload!
                        if path == "/upload-with-103" && sent_103.insert(frame.stream_id) {
                            let f = Frame::new(
                                frame.stream_id,
                                FLAG_DATA,
                                b"HTTP/1.1 103 Early Hints\r\nLink: </a.css>; rel=preload\r\n\r\n"
                                    .to_vec(),
                            )
                            .encode()
                            .unwrap();
                            let _ = writer.write_all(&f).await;
                            let _ = writer.flush().await;
                        }
                    }
                    // Trigger early final responses deterministically AFTER the first
                    // body chunk arrives (so `stream_write` already returned `Ok`, while
                    // the upload is still unfinished).
                    if let Some(pos) = entry.windows(4).position(|w| w == b"\r\n\r\n")
                        && entry.len() > pos + 4
                        && let Some(path) = req_paths.get(&frame.stream_id)
                    {
                        if path == "/early-413-upload" && sent_103.insert(frame.stream_id) {
                            let f = Frame::new(
                                frame.stream_id,
                                FLAG_DATA | FLAG_CLOSE,
                                b"HTTP/1.1 413 Payload Too Large\r\nContent-Length: 0\r\n\r\n"
                                    .to_vec(),
                            )
                            .encode()
                            .unwrap();
                            let _ = writer.write_all(&f).await;
                            let _ = writer.flush().await;
                        } else if path == "/early-200-upload" && sent_103.insert(frame.stream_id) {
                            let f = Frame::new(
                                frame.stream_id,
                                FLAG_DATA | FLAG_CLOSE,
                                b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".to_vec(),
                            )
                            .encode()
                            .unwrap();
                            let _ = writer.write_all(&f).await;
                            let _ = writer.flush().await;
                        }
                    }
                    let g = ungranted.entry(frame.stream_id).or_insert(0);
                    *g = g.saturating_add(u32::try_from(frame.payload.len()).unwrap_or(0));
                    if *g >= u32::try_from(INITIAL_WINDOW / 2).unwrap() {
                        let win = Frame::window(frame.stream_id, *g).encode().unwrap();
                        *g = 0;
                        let _ = writer.write_all(&win).await;
                        let _ = writer.flush().await;
                    }
                }
                if (frame.flags & FLAG_CLOSE) != 0 {
                    let raw = req_bufs.remove(&frame.stream_id).unwrap_or_default();
                    let path = req_paths.remove(&frame.stream_id).unwrap_or_default();
                    ungranted.remove(&frame.stream_id);
                    let sid = frame.stream_id;

                    match path.as_str() {
                        "/no-accept-check" => {
                            // Single-frame FLAG_DATA|FLAG_CLOSE chunked response (<= INITIAL_WINDOW)
                            // with custom reason, Date, Age, repeated headers, chunk, and trailers!
                            let body_chunk = "A".repeat(16 * 1024);
                            let wire = format!(
                                "HTTP/1.1 200 Custom Good\r\nDate: Mon, 14 Dec 2026 00:00:00 GMT\r\nAge: 42\r\nX-Multi: one\r\nX-Multi: two\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{body_chunk}\r\n0\r\nX-Checksum: sha256-ok\r\n\r\n",
                                body_chunk.len()
                            );
                            let f = Frame::new(sid, FLAG_DATA | FLAG_CLOSE, wire.into_bytes())
                                .encode()
                                .unwrap();
                            let _ = writer.write_all(&f).await;
                            let _ = writer.flush().await;
                        }
                        "/split-frame-trailers" => {
                            // Two-frame chunked response: FLAG_DATA carries terminal chunk + trailers,
                            // flushed separately BEFORE a later FLAG_CLOSE frame arrives!
                            let wire = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\nX-Split-Trailer: intact\r\n\r\n";
                            let f_data =
                                Frame::new(sid, FLAG_DATA, wire.to_vec()).encode().unwrap();
                            let _ = writer.write_all(&f_data).await;
                            let _ = writer.flush().await;
                            tokio::time::sleep(Duration::from_millis(25)).await;
                            let f_close = Frame::new(sid, FLAG_CLOSE, Vec::new()).encode().unwrap();
                            let _ = writer.write_all(&f_close).await;
                            let _ = writer.flush().await;
                        }
                        "/chunk-over-64k" => {
                            // Single 96 KiB HTTP chunk (> 64 KiB INITIAL_WINDOW) streamed under
                            // flow control to prove incremental ChunkedDecoder emits before chunk
                            // end so WINDOW grants flow without stalling!
                            let big_chunk = "B".repeat(96 * 1024);
                            let wire = format!(
                                "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{big_chunk}\r\n0\r\nX-BigChunk: yes\r\n\r\n",
                                big_chunk.len()
                            )
                            .into_bytes();
                            let mut off = 0usize;
                            let mut credit = INITIAL_WINDOW;
                            while off < wire.len() && credit > 0 {
                                let send_len = credit.min(24 * 1024).min(wire.len() - off);
                                let end = off + send_len;
                                let is_last = end == wire.len();
                                let flags = if is_last {
                                    FLAG_DATA | FLAG_CLOSE
                                } else {
                                    FLAG_DATA
                                };
                                let f = Frame::new(sid, flags, wire[off..end].to_vec())
                                    .encode()
                                    .unwrap();
                                let _ = writer.write_all(&f).await;
                                off = end;
                                credit -= send_len;
                            }
                            let _ = writer.flush().await;
                            if off < wire.len() {
                                pending_chunks.insert(sid, (wire, off, credit));
                            }
                        }
                        "/oversize-trailer" => {
                            let huge_trailer = "t".repeat(70 * 1024);
                            let wire = format!(
                                "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nhi\r\n0\r\nX-Big: {huge_trailer}\r\n\r\n"
                            );
                            let f = Frame::new(sid, FLAG_DATA | FLAG_CLOSE, wire.into_bytes())
                                .encode()
                                .unwrap();
                            let _ = writer.write_all(&f).await;
                            let _ = writer.flush().await;
                        }
                        "/upload-with-103" => {
                            let head_end =
                                raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
                            let body_len = raw.len() - head_end;
                            let body = format!("{{\"len\":{body_len}}}");
                            let wire = format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                                body.len()
                            );
                            let f = Frame::new(sid, FLAG_DATA | FLAG_CLOSE, wire.into_bytes())
                                .encode()
                                .unwrap();
                            let _ = writer.write_all(&f).await;
                            let _ = writer.flush().await;
                        }
                        "/head-200" => {
                            let wire = b"HTTP/1.1 200 OK\r\nContent-Length: 145\r\n\r\n";
                            let f = Frame::new(sid, FLAG_DATA | FLAG_CLOSE, wire.to_vec())
                                .encode()
                                .unwrap();
                            let _ = writer.write_all(&f).await;
                            let _ = writer.flush().await;
                        }
                        "/204-stray" => {
                            let wire = b"HTTP/1.1 204 No Content\r\n\r\nSTRAY";
                            let f = Frame::new(sid, FLAG_DATA | FLAG_CLOSE, wire.to_vec())
                                .encode()
                                .unwrap();
                            let _ = writer.write_all(&f).await;
                            let _ = writer.flush().await;
                        }
                        "/304-stray" => {
                            let wire = b"HTTP/1.1 304 Not Modified\r\n\r\nSTRAY";
                            let f = Frame::new(sid, FLAG_DATA | FLAG_CLOSE, wire.to_vec())
                                .encode()
                                .unwrap();
                            let _ = writer.write_all(&f).await;
                            let _ = writer.flush().await;
                        }
                        "/103-stray" => {
                            let wire = b"HTTP/1.1 103 Early Hints\r\n\r\n0\r\n\r\n";
                            let f = Frame::new(sid, FLAG_DATA | FLAG_CLOSE, wire.to_vec())
                                .encode()
                                .unwrap();
                            let _ = writer.write_all(&f).await;
                            let _ = writer.flush().await;
                        }
                        "/204-reset-before-close" => {
                            let f1 = Frame::new(
                                sid,
                                FLAG_DATA,
                                b"HTTP/1.1 204 No Content\r\n\r\n".to_vec(),
                            )
                            .encode()
                            .unwrap();
                            let f2 = Frame::reset(sid, RESET_CANCEL).encode().unwrap();
                            let _ = writer.write_all(&f1).await;
                            let _ = writer.write_all(&f2).await;
                            let _ = writer.flush().await;
                        }
                        "/hang-for-cancel" => {
                            // Never reply; wait for client stream_cancel or session_destroy!
                        }
                        "/big-upload" => {
                            let head_end =
                                raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
                            let body_len = raw.len() - head_end;
                            let body = format!("{body_len}");
                            let wire = format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                                body.len()
                            );
                            let f = Frame::new(sid, FLAG_DATA | FLAG_CLOSE, wire.into_bytes())
                                .encode()
                                .unwrap();
                            let _ = writer.write_all(&f).await;
                            let _ = writer.flush().await;
                        }
                        _ => {
                            let f = Frame::new(
                                sid,
                                FLAG_DATA | FLAG_CLOSE,
                                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_vec(),
                            )
                            .encode()
                            .unwrap();
                            let _ = writer.write_all(&f).await;
                            let _ = writer.flush().await;
                        }
                    }
                }
            }
        }
    });

    let cred = pki.credential_json(vec![("127.0.0.1", port)], None, None);
    let sid = call_ok_ffi(|| {
        abi::session_create(
            &serde_json::to_vec(&json!({
                "credential": cred,
                "mode": "direct_only",
                "no_redial_on_drop": true,
            }))
            .unwrap(),
        )
    })["session_id"]
        .as_u64()
        .unwrap();
    let _ = call_ok_ffi(|| abi::session_connect(sid, b"{}"));
    assert_eq!(
        call_ok_ffi(|| abi::session_status(sid, 0))["is_poisoned"],
        false
    );

    // 1. Single-frame FLAG_DATA|FLAG_CLOSE chunked response: no unsolicited Accept, custom reason,
    //    Date/Age/repeated headers in wire order, > 64 KiB chunk, trailers, Complete!
    let opened = call_ok_ffi(|| {
        abi::stream_open(
            sid,
            &serde_json::to_vec(&json!({
                "method": "GET",
                "path": "/no-accept-check",
                "content_length": 0,
            }))
            .unwrap(),
        )
    });
    let h = opened["stream_handle"].as_u64().unwrap();
    assert!(opened["stream_id"].as_u64().unwrap() > 0);
    let _ = call_ok_ffi(|| abi::stream_finish_write(h));

    let head = call_ok_ffi(|| abi::stream_read(h));
    assert_eq!(head["kind"], "head");
    assert_eq!(head["status"], 200);
    assert_eq!(head["reason"], "Custom Good");
    let hdrs = head["headers"].as_array().unwrap();
    assert!(hdrs.iter().any(|p| p[0] == "date"));
    assert!(hdrs.iter().any(|p| p[0] == "age" && p[1] == "42"));
    let multi: Vec<&str> = hdrs
        .iter()
        .filter(|p| p[0] == "x-multi")
        .map(|p| p[1].as_str().unwrap())
        .collect();
    assert_eq!(multi, vec!["one", "two"]);

    let mut total_body = 0usize;
    let mut saw_trailers = false;
    loop {
        let ev = call_ok_ffi(|| abi::stream_read(h));
        match ev["kind"].as_str().unwrap() {
            "chunk" => {
                total_body += B64.decode(ev["data_b64"].as_str().unwrap()).unwrap().len();
            }
            "trailers" => {
                saw_trailers = true;
                assert_eq!(ev["trailers"][0][0], "x-checksum");
                assert_eq!(ev["trailers"][0][1], "sha256-ok");
            }
            "complete" => break,
            other => panic!("unexpected stream event: {other}"),
        }
    }
    assert_eq!(total_body, 16 * 1024);
    assert!(saw_trailers);
    assert!(
        !saw_unsolicited_accept.load(Ordering::SeqCst),
        "stream_open must not inject unsolicited Accept: application/json"
    );

    // 1a. Two-frame chunked trailers (FLAG_DATA flushed separately before FLAG_CLOSE) must be preserved!
    let split_h = call_ok_ffi(|| {
        abi::stream_open(
            sid,
            &serde_json::to_vec(&json!({ "method": "GET", "path": "/split-frame-trailers" }))
                .unwrap(),
        )
    })["stream_handle"]
        .as_u64()
        .unwrap();
    let _ = call_ok_ffi(|| abi::stream_finish_write(split_h));
    assert_eq!(call_ok_ffi(|| abi::stream_read(split_h))["status"], 200);
    let mut split_body = Vec::new();
    let mut saw_split_trailer = false;
    loop {
        let ev = call_ok_ffi(|| abi::stream_read(split_h));
        match ev["kind"].as_str().unwrap() {
            "chunk" => {
                split_body.extend(B64.decode(ev["data_b64"].as_str().unwrap()).unwrap());
            }
            "trailers" => {
                saw_split_trailer = true;
                assert_eq!(ev["trailers"][0][0], "x-split-trailer");
                assert_eq!(ev["trailers"][0][1], "intact");
            }
            "complete" => break,
            other => panic!("unexpected split-frame event: {other}"),
        }
    }
    assert_eq!(split_body, b"hello");
    assert!(
        saw_split_trailer,
        "trailers arriving on FLAG_DATA before a separate FLAG_CLOSE must not be dropped"
    );

    // 1b. > 64 KiB single HTTP chunk (96 KiB) streamed incrementally across WINDOW grants!
    let ch96 = call_ok_ffi(|| {
        abi::stream_open(
            sid,
            &serde_json::to_vec(&json!({ "method": "GET", "path": "/chunk-over-64k" })).unwrap(),
        )
    })["stream_handle"]
        .as_u64()
        .unwrap();
    let _ = call_ok_ffi(|| abi::stream_finish_write(ch96));
    assert_eq!(call_ok_ffi(|| abi::stream_read(ch96))["status"], 200);
    let mut big_total = 0usize;
    let mut saw_big_trailer = false;
    loop {
        let ev = call_ok_ffi(|| abi::stream_read(ch96));
        match ev["kind"].as_str().unwrap() {
            "chunk" => {
                big_total += B64.decode(ev["data_b64"].as_str().unwrap()).unwrap().len();
            }
            "trailers" => {
                saw_big_trailer = true;
                assert_eq!(ev["trailers"][0][0], "x-bigchunk");
                assert_eq!(ev["trailers"][0][1], "yes");
            }
            "complete" => break,
            other => panic!("unexpected stream event: {other}"),
        }
    }
    assert_eq!(big_total, 96 * 1024);
    assert!(saw_big_trailer);

    // 2. Oversized trailer block (> 64 KiB) fails closed!
    let oh = call_ok_ffi(|| {
        abi::stream_open(
            sid,
            &serde_json::to_vec(&json!({ "method": "GET", "path": "/oversize-trailer" })).unwrap(),
        )
    })["stream_handle"]
        .as_u64()
        .unwrap();
    let _ = call_ok_ffi(|| abi::stream_finish_write(oh));
    let mut saw_trailer_err = false;
    for _ in 0..8 {
        let raw = common::on_ffi_thread(|| abi::stream_read(oh));
        let env = common::parse_env(&raw);
        if env["ok"] == false {
            saw_trailer_err = true;
            break;
        }
        if env["value"]["kind"] == "complete" {
            break;
        }
    }
    assert!(saw_trailer_err, "oversized trailer block must fail closed");

    // 3. Interim 103 Early Hints during active upload -> Head(103), then finish upload -> Head(200)+Chunk+Complete!
    let u103 = call_ok_ffi(|| {
        abi::stream_open(
            sid,
            &serde_json::to_vec(&json!({
                "method": "POST",
                "path": "/upload-with-103",
                "content_length": 10,
            }))
            .unwrap(),
        )
    })["stream_handle"]
        .as_u64()
        .unwrap();
    let _ = call_ok_ffi(|| abi::stream_write(u103, b"hello"));
    let ev103 = call_ok_ffi(|| abi::stream_read(u103));
    assert_eq!(ev103["kind"], "head");
    assert_eq!(ev103["status"], 103);
    // Still writing the remaining 5 bytes works after 103!
    let _ = call_ok_ffi(|| abi::stream_write(u103, b"world"));
    let _ = call_ok_ffi(|| abi::stream_finish_write(u103));
    let ev200 = call_ok_ffi(|| abi::stream_read(u103));
    assert_eq!(ev200["kind"], "head");
    assert_eq!(ev200["status"], 200);
    let ev_body = call_ok_ffi(|| abi::stream_read(u103));
    assert_eq!(ev_body["kind"], "chunk");
    assert_eq!(
        B64.decode(ev_body["data_b64"].as_str().unwrap()).unwrap(),
        b"{\"len\":10}"
    );
    assert_eq!(call_ok_ffi(|| abi::stream_read(u103))["kind"], "complete");

    // 3b. EarlyFinal during active upload: 413 yields Head(413) -> Complete (NOT carrier_closed);
    //     illegal early 200 fails closed with protocol; carrier stays healthy afterward!
    let u413 = call_ok_ffi(|| {
        abi::stream_open(
            sid,
            &serde_json::to_vec(&json!({
                "method": "POST",
                "path": "/early-413-upload",
                "content_length": 10,
            }))
            .unwrap(),
        )
    })["stream_handle"]
        .as_u64()
        .unwrap();
    let _ = call_ok_ffi(|| abi::stream_write(u413, b"hello"));
    let ev413 = call_ok_ffi(|| abi::stream_read(u413));
    assert_eq!(ev413["kind"], "head");
    assert_eq!(ev413["status"], 413);
    assert_eq!(
        call_ok_ffi(|| abi::stream_read(u413))["kind"],
        "complete",
        "EarlyFinal 413 must complete cleanly instead of returning carrier_closed"
    );

    let u200 = call_ok_ffi(|| {
        abi::stream_open(
            sid,
            &serde_json::to_vec(&json!({
                "method": "POST",
                "path": "/early-200-upload",
                "content_length": 10,
            }))
            .unwrap(),
        )
    })["stream_handle"]
        .as_u64()
        .unwrap();
    let _ = call_ok_ffi(|| abi::stream_write(u200, b"hello"));
    let err200 = call_err_ffi(|| abi::stream_read(u200));
    assert_eq!(
        err200["code"], "protocol",
        "illegal EarlyFinal 200 before upload completion must fail closed as protocol: {err200}"
    );

    // 4. Bodyless-status checks: HEAD 200 CL=145 body=0 succeeds; 204/304/103 stray bytes & 204 reset fail closed!
    let head_resp = call_ok_ffi(|| {
        abi::session_request(
            sid,
            &serde_json::to_vec(&json!({ "method": "HEAD", "path": "/head-200" })).unwrap(),
        )
    });
    assert_eq!(head_resp["status"], 200);
    assert_eq!(head_resp["body_b64"], "");

    for bad_path in [
        "/204-stray",
        "/304-stray",
        "/103-stray",
        "/204-reset-before-close",
    ] {
        let err = call_err_ffi(|| {
            abi::session_request(
                sid,
                &serde_json::to_vec(&json!({ "method": "GET", "path": bad_path })).unwrap(),
            )
        });
        assert!(
            matches!(err["code"].as_str(), Some("protocol" | "peer_reset")),
            "expected fail-closed error for {bad_path}, got {err}"
        );
    }

    // 5. > 8 MiB (9 MiB) streaming upload under credit, PLUS short finish_write & over-declared write errors!
    let big_len: u64 = 9 * 1024 * 1024;
    let bh = call_ok_ffi(|| {
        abi::stream_open(
            sid,
            &serde_json::to_vec(&json!({
                "method": "POST",
                "path": "/big-upload",
                "content_length": big_len,
            }))
            .unwrap(),
        )
    })["stream_handle"]
        .as_u64()
        .unwrap();
    let chunk_512k = vec![0x33u8; 512 * 1024];
    for _ in 0..18 {
        let _ = call_ok_ffi(|| abi::stream_write(bh, &chunk_512k));
    }
    let _ = call_ok_ffi(|| abi::stream_finish_write(bh));
    assert_eq!(call_ok_ffi(|| abi::stream_read(bh))["status"], 200);
    let big_body = call_ok_ffi(|| abi::stream_read(bh));
    assert_eq!(
        String::from_utf8(B64.decode(big_body["data_b64"].as_str().unwrap()).unwrap()).unwrap(),
        big_len.to_string()
    );
    assert_eq!(call_ok_ffi(|| abi::stream_read(bh))["kind"], "complete");

    // Over-declared write & short finish_write both return invalid_input (+ short sends RESET_CANCEL).
    let sh = call_ok_ffi(|| {
        abi::stream_open(
            sid,
            &serde_json::to_vec(&json!({
                "method": "POST",
                "path": "/short-check",
                "content_length": 10,
            }))
            .unwrap(),
        )
    })["stream_handle"]
        .as_u64()
        .unwrap();
    let over_err = call_err_ffi(|| abi::stream_write(sh, &[0u8; 11]));
    assert_eq!(over_err["code"], "invalid_input");
    let _ = call_ok_ffi(|| abi::stream_write(sh, &[0u8; 4]));
    let short_err = call_err_ffi(|| abi::stream_finish_write(sh));
    assert_eq!(short_err["code"], "invalid_input");
    let _ = call_ok_ffi(|| abi::stream_cancel(sh));

    // 6. Cross-thread stream_cancel unblocks blocked reader, sibling survives, is_poisoned stays false!
    let ch = call_ok_ffi(|| {
        abi::stream_open(
            sid,
            &serde_json::to_vec(&json!({ "method": "GET", "path": "/hang-for-cancel" })).unwrap(),
        )
    })["stream_handle"]
        .as_u64()
        .unwrap();
    let _ = call_ok_ffi(|| abi::stream_finish_write(ch));
    let reader_thread = std::thread::spawn(move || abi::stream_read(ch));
    tokio::time::sleep(Duration::from_millis(60)).await;
    let _ = call_ok_ffi(|| abi::stream_cancel(ch));
    let cancelled = common::call_err(reader_thread.join().unwrap());
    assert_eq!(cancelled["code"], "cancelled");
    tokio::time::sleep(Duration::from_millis(40)).await;
    assert!(saw_cancel_reset.load(Ordering::SeqCst));
    assert_eq!(
        call_ok_ffi(|| abi::session_status(sid, 0))["is_poisoned"],
        false
    );
    // Sibling stream still succeeds 200 OK!
    let sibling = call_ok_ffi(|| {
        abi::session_request(
            sid,
            &serde_json::to_vec(&json!({ "method": "GET", "path": "/ok" })).unwrap(),
        )
    });
    assert_eq!(sibling["status"], 200);

    // 7. Concurrent session_destroy unblocks a waiting stream_read with zero deadlock,
    //    and session_poll_events stays drainable after session_shutdown before session_destroy!
    let dh = call_ok_ffi(|| {
        abi::stream_open(
            sid,
            &serde_json::to_vec(&json!({ "method": "GET", "path": "/hang-for-cancel" })).unwrap(),
        )
    })["stream_handle"]
        .as_u64()
        .unwrap();
    let _ = call_ok_ffi(|| abi::stream_finish_write(dh));
    let blocked_read = std::thread::spawn(move || abi::stream_read(dh));
    tokio::time::sleep(Duration::from_millis(60)).await;
    let _ = call_ok_ffi(|| abi::session_shutdown(sid));
    let _ = common::call_err(blocked_read.join().unwrap());
    // After shutdown, is_poisoned == true and session_poll_events is STILL drainable before destroy!
    assert_eq!(
        call_ok_ffi(|| abi::session_status(sid, 0))["is_poisoned"],
        true
    );
    let post_shutdown_events = call_ok_ffi(|| abi::session_poll_events(sid, 64));
    assert!(post_shutdown_events["events"].is_array());
    let _ = call_ok_ffi(|| abi::session_destroy(sid));
    server_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn session_request_upgrade_six_case_matrix_and_draining_cleanup() {
    let pki = JournalPki::generate();
    let other_pki = JournalPki::generate();
    let now = now_unix_secs();
    let tok = make_jwt(&pki.instance_id, now - 10, now + 3600, true, "upg-tok");
    let now_ms: i64 = 1_750_000_000_000;

    // Shared healthy relay that can hold one stream open until released so we prove
    // an in-flight relay stream completes while new streams route to the upgraded direct carrier!
    let (hold_entered_tx, hold_entered_rx) = tokio::sync::oneshot::channel::<()>();
    let (hold_release_tx, hold_release_rx) = tokio::sync::oneshot::channel::<()>();
    let hold_entered = Arc::new(tokio::sync::Mutex::new(Some(hold_entered_tx)));
    let hold_release = Arc::new(tokio::sync::Mutex::new(Some(hold_release_rx)));
    let relay_srv_cfg = pki.server_config();

    let relay_listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let relay_origin = format!("http://{}", relay_listener.local_addr().unwrap());
    let relay_task = tokio::spawn(async move {
        while let Ok((tcp, _)) = relay_listener.accept().await {
            let cfg = Arc::clone(&relay_srv_cfg);
            let entered = Arc::clone(&hold_entered);
            let release = Arc::clone(&hold_release);
            tokio::spawn(async move {
                if let Ok(ws) =
                    accept_hdr_async(tcp, |_req: &Request, resp: Response| Ok(resp)).await
                {
                    let (client_side, server_side) = tokio::io::duplex(128 * 1024);
                    let acceptor = TlsAcceptor::from(cfg);
                    let srv = tokio::spawn(async move {
                        if let Ok(tls) = acceptor.accept(server_side).await {
                            let (mut reader, mut writer) = tokio::io::split(tls);
                            let mut dec = FrameDecoder::new();
                            let mut buf = [0u8; 8192];
                            let mut req_bufs: std::collections::HashMap<u32, Vec<u8>> =
                                std::collections::HashMap::new();
                            let mut held_sid: Option<u32> = None;
                            let mut release_rx: Option<tokio::sync::oneshot::Receiver<()>> = None;
                            loop {
                                tokio::select! {
                                    () = async {
                                        if let Some(rx) = release_rx.as_mut() {
                                            let _ = rx.await;
                                        } else {
                                            std::future::pending::<()>().await;
                                        }
                                    }, if held_sid.is_some() => {
                                        if let Some(sid) = held_sid.take() {
                                            let f = Frame::new(
                                                sid,
                                                FLAG_DATA | FLAG_CLOSE,
                                                b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nrelay".to_vec(),
                                            ).encode().unwrap();
                                            let _ = writer.write_all(&f).await;
                                            let _ = writer.flush().await;
                                        }
                                        release_rx = None;
                                    }
                                    res = reader.read(&mut buf) => {
                                        let Ok(n) = res else { break };
                                        if n == 0 { break; }
                                        dec.feed(&buf[..n]);
                                        while let Ok(Some(frame)) = dec.next_frame() {
                                            if frame.stream_id == 0 {
                                                if (frame.flags & FLAG_PING) != 0 {
                                                    let pong = Frame::new(0, FLAG_PONG, frame.payload).encode().unwrap();
                                                    let _ = writer.write_all(&pong).await;
                                                    let _ = writer.flush().await;
                                                }
                                                continue;
                                            }
                                            if (frame.flags & FLAG_DATA) != 0 {
                                                req_bufs
                                                    .entry(frame.stream_id)
                                                    .or_default()
                                                    .extend_from_slice(&frame.payload);
                                            }
                                            if (frame.flags & FLAG_CLOSE) != 0 {
                                                let raw = req_bufs.remove(&frame.stream_id).unwrap_or_default();
                                                let s = String::from_utf8_lossy(&raw);
                                                if s.contains("/hold-relay") {
                                                    held_sid = Some(frame.stream_id);
                                                    release_rx = release.lock().await.take();
                                                    if let Some(tx) = entered.lock().await.take() {
                                                        let _ = tx.send(());
                                                    }
                                                } else {
                                                    let f = Frame::new(
                                                        frame.stream_id,
                                                        FLAG_DATA | FLAG_CLOSE,
                                                        b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nrelay".to_vec(),
                                                    ).encode().unwrap();
                                                    let _ = writer.write_all(&f).await;
                                                    let _ = writer.flush().await;
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    });
                    pump_ws_to_duplex(ws, client_side).await;
                    let _ = srv.await;
                }
            });
        }
    });

    // Helper: create a session starting on relay (by pointing direct endpoint to port 1,
    // which is always ECONNREFUSED on loopback and never reused as an ephemeral port).
    let closed_port: u16 = 1;

    let make_relay_connected_session = |initial_refusals: Option<Value>| -> u64 {
        let cred = pki.credential_json(
            vec![("127.0.0.1", closed_port)],
            Some(&relay_origin),
            Some(&tok),
        );
        let sid = call_ok_ffi(|| {
            abi::session_create(
                &serde_json::to_vec(&json!({
                    "credential": cred,
                    "mode": "auto",
                    "max_direct_attempts": 1,
                    "max_relay_attempts": 1,
                    "auto_refresh": false,
                    "strict_https_relay": false,
                    "initial_refusals": initial_refusals,
                    "now_unix_ms": now_ms,
                }))
                .unwrap(),
            )
        })["session_id"]
            .as_u64()
            .unwrap();
        let conn = call_ok_ffi(|| abi::session_connect(sid, b"{}"));
        assert_eq!(conn["route"], "relay");
        sid
    };

    // Case (b): Unreachable direct -> keeps relay!
    let sid_b = make_relay_connected_session(None);
    let up_b = call_ok_ffi(|| abi::session_request_upgrade(sid_b, b"{}"));
    assert_eq!(up_b["outcome"], "unreachable");
    assert_eq!(
        call_ok_ffi(|| abi::session_status(sid_b, now_ms))["route"],
        "relay"
    );
    let _ = call_ok_ffi(|| abi::session_destroy(sid_b));

    // Case (c): UnknownJournal -> keeps relay + records unknown_journals sighting!
    let unk_journal = spawn_basic_journal(&other_pki, |_, _| Vec::new()).await;
    let sid_c = make_relay_connected_session(None);
    let _ = call_ok_ffi(|| {
        abi::session_update_endpoints(
            sid_c,
            &serde_json::to_vec(&json!({
                "endpoints": [{ "host": "127.0.0.1", "port": unk_journal.port }]
            }))
            .unwrap(),
        )
    });
    let up_c = call_ok_ffi(|| abi::session_request_upgrade(sid_c, b"{}"));
    assert_eq!(up_c["outcome"], "unknown_journal");
    assert_eq!(up_c["unknown_journal"]["jid"], other_pki.instance_id);
    let st_c = call_ok_ffi(|| abi::session_status(sid_c, now_ms));
    assert_eq!(st_c["route"], "relay");
    assert_eq!(st_c["unknown_journals"][0]["jid"], other_pki.instance_id);
    let _ = call_ok_ffi(|| abi::session_destroy(sid_c));

    // Case (d): TlsCertificateUnknown (46) -> keeps relay, refusals stays 0!
    let (p46, t46) = spawn_alert_server(refusing_server_config(
        &pki,
        CertificateError::Other(rustls::OtherError(Arc::new(std::io::Error::other("46")))),
    ))
    .await;
    let sid_d = make_relay_connected_session(None);
    let _ = call_ok_ffi(|| {
        abi::session_update_endpoints(
            sid_d,
            &serde_json::to_vec(&json!({ "endpoints": [{ "host": "127.0.0.1", "port": p46 }] }))
                .unwrap(),
        )
    });
    let up_d = call_ok_ffi(|| abi::session_request_upgrade(sid_d, b"{}"));
    assert_eq!(up_d["outcome"], "certificate_unknown");
    let ev_d = call_ok_ffi(|| abi::session_poll_events(sid_d, 64))["events"]
        .as_array()
        .unwrap()
        .clone();
    assert!(
        ev_d.iter().any(|e| e["type"] == "attempt_event"
            && e["phase"] == "verdict"
            && e["alert_code"] == 46),
        "request_upgrade must emit verdict AttemptEvent with alert_code=46: {ev_d:?}"
    );
    let st_d = call_ok_ffi(|| abi::session_status(sid_d, now_ms));
    assert_eq!(st_d["route"], "relay");
    assert_eq!(st_d["refusals"]["refusals"], 0);
    let _ = call_ok_ffi(|| abi::session_destroy(sid_d));
    t46.abort();

    // Case (e): TlsRefused (48) increments refusals & keeps relay, then reaching limit latches stop!
    let (p48, t48) = spawn_alert_server(refusing_server_config(
        &pki,
        CertificateError::UnknownIssuer,
    ))
    .await;
    let sid_e = make_relay_connected_session(None);
    let _ = call_ok_ffi(|| {
        abi::session_update_endpoints(
            sid_e,
            &serde_json::to_vec(&json!({ "endpoints": [{ "host": "127.0.0.1", "port": p48 }] }))
                .unwrap(),
        )
    });
    let up_e = call_ok_ffi(|| abi::session_request_upgrade(sid_e, b"{}"));
    assert_eq!(up_e["outcome"], "refused");
    assert_eq!(up_e["alert_code"], 48);
    assert_eq!(up_e["stopped"], Value::Null);
    let st_e = call_ok_ffi(|| abi::session_status(sid_e, now_ms));
    assert_eq!(st_e["route"], "relay");
    assert_eq!(st_e["refusals"]["refusals"], 1);
    let _ = call_ok_ffi(|| abi::session_destroy(sid_e));

    // Stopped sessions (RefusalsExhausted or TlsAccessDenied) must return their exact
    // terminal reason with ZERO direct network dials on session_request_upgrade!
    let dial_counter = Arc::new(AtomicUsize::new(0));
    let dc = Arc::clone(&dial_counter);
    let count_listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let count_port = count_listener.local_addr().unwrap().port();
    let count_task = tokio::spawn(async move {
        while let Ok((_sock, _)) = count_listener.accept().await {
            dc.fetch_add(1, Ordering::SeqCst);
        }
    });

    let stopped_cred = pki.credential_json(
        vec![("127.0.0.1", count_port)],
        Some(&relay_origin),
        Some(&tok),
    );
    let sid_exhausted = call_ok_ffi(|| {
        abi::session_create(
            &serde_json::to_vec(&json!({
                "credential": stopped_cred,
                "mode": "auto",
                "strict_https_relay": false,
                "initial_refusals": {
                    "refusals": 5,
                    "last_counted_unix_ms": now_ms,
                    "stop": "refusals_exhausted",
                },
                "now_unix_ms": now_ms,
            }))
            .unwrap(),
        )
    })["session_id"]
        .as_u64()
        .unwrap();
    let up_exhausted = call_ok_ffi(|| abi::session_request_upgrade(sid_exhausted, b"{}"));
    assert_eq!(up_exhausted["outcome"], "refused");
    assert_eq!(up_exhausted["alert_code"], Value::Null);
    assert_eq!(up_exhausted["stopped"], "refusals_exhausted");
    let _ = call_ok_ffi(|| abi::session_destroy(sid_exhausted));

    let sid_denied = call_ok_ffi(|| {
        abi::session_create(
            &serde_json::to_vec(&json!({
                "credential": pki.credential_json(
                    vec![("127.0.0.1", count_port)],
                    Some(&relay_origin),
                    Some(&tok),
                ),
                "mode": "auto",
                "strict_https_relay": false,
                "initial_refusals": {
                    "refusals": 1,
                    "last_counted_unix_ms": now_ms,
                    "stop": "tls_access_denied",
                },
                "now_unix_ms": now_ms,
            }))
            .unwrap(),
        )
    })["session_id"]
        .as_u64()
        .unwrap();
    let up_denied = call_ok_ffi(|| abi::session_request_upgrade(sid_denied, b"{}"));
    assert_eq!(up_denied["outcome"], "access_denied");
    assert_eq!(up_denied["alert_code"], 49);
    assert_eq!(up_denied["stopped"], "tls_access_denied");
    let _ = call_ok_ffi(|| abi::session_destroy(sid_denied));

    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(
        dial_counter.load(Ordering::SeqCst),
        0,
        "request_upgrade on a stopped session must not dial direct endpoints"
    );
    count_task.abort();
    t48.abort();

    // Case (f): TlsAccessDenied (49) latches stop immediately!
    let (p49, t49) = spawn_alert_server(refusing_server_config(
        &pki,
        CertificateError::ApplicationVerificationFailure,
    ))
    .await;
    let sid_f = make_relay_connected_session(None);
    let _ = call_ok_ffi(|| {
        abi::session_update_endpoints(
            sid_f,
            &serde_json::to_vec(&json!({ "endpoints": [{ "host": "127.0.0.1", "port": p49 }] }))
                .unwrap(),
        )
    });
    let up_f = call_ok_ffi(|| abi::session_request_upgrade(sid_f, b"{}"));
    assert_eq!(up_f["outcome"], "access_denied");
    assert_eq!(up_f["alert_code"], 49);
    assert_eq!(up_f["stopped"], "tls_access_denied");
    let st_f = call_ok_ffi(|| abi::session_status(sid_f, now_ms));
    assert_eq!(st_f["refusals"]["stop"], "tls_access_denied");
    let _ = call_ok_ffi(|| abi::session_destroy(sid_f));
    t49.abort();

    // Case (a): Direct success finishes in-flight relay stream, routes new streams to direct,
    //           and session_shutdown tears down draining relay carrier cleanly!
    let direct_journal = spawn_basic_journal(&pki, |_sid, _req| {
        b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\ndirect".to_vec()
    })
    .await;
    let sid_a = make_relay_connected_session(None);
    let _ = call_ok_ffi(|| {
        abi::session_update_endpoints(
            sid_a,
            &serde_json::to_vec(&json!({
                "endpoints": [{ "host": "127.0.0.1", "port": direct_journal.port }]
            }))
            .unwrap(),
        )
    });

    // Start an in-flight stream on relay before upgrading.
    let inflight_req = std::thread::spawn(move || {
        abi::session_request(
            sid_a,
            &serde_json::to_vec(&json!({ "method": "GET", "path": "/hold-relay" })).unwrap(),
        )
    });
    tokio::time::timeout(Duration::from_secs(3), hold_entered_rx)
        .await
        .expect("relay stream reached server")
        .unwrap();

    // Upgrade to direct while relay stream is STILL in flight!
    let up_a = call_ok_ffi(|| abi::session_request_upgrade(sid_a, b"{}"));
    assert_eq!(up_a["outcome"], "upgraded");
    assert_eq!(
        call_ok_ffi(|| abi::session_status(sid_a, now_ms))["route"],
        "direct"
    );

    // New request routes immediately to direct!
    let direct_resp = call_ok_ffi(|| {
        abi::session_request(
            sid_a,
            &serde_json::to_vec(&json!({ "method": "GET", "path": "/after-upgrade" })).unwrap(),
        )
    });
    assert_eq!(
        B64.decode(direct_resp["body_b64"].as_str().unwrap())
            .unwrap(),
        b"direct"
    );

    // Release the held relay stream -> finishes cleanly on the draining relay carrier!
    let _ = hold_release_tx.send(());
    let relay_resp = common::call_ok(inflight_req.join().unwrap());
    assert_eq!(
        B64.decode(relay_resp["body_b64"].as_str().unwrap())
            .unwrap(),
        b"relay"
    );

    // Also prove session_request_upgrade returns `already_direct` once on direct.
    let up_again = call_ok_ffi(|| abi::session_request_upgrade(sid_a, b"{}"));
    assert_eq!(up_again["outcome"], "already_direct");

    let _ = call_ok_ffi(|| abi::session_shutdown(sid_a));
    let _ = call_ok_ffi(|| abi::session_destroy(sid_a));
    relay_task.abort();
}
