// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 sol pbc

//! Dedicated cross-thread secret-hygiene integration test binary.
//!
//! Installs a process-global `tracing` subscriber BEFORE `spl_client` spawns
//! its `OnceLock` Tokio runtime so events emitted on background worker threads
//! are captured and verified for:
//! 1. Non-zero worker-thread event capture from production `spl-transport` /
//!    `journal_bridge` targets.
//! 2. Zero leakage of private key PEM bodies, JWT payloads/signatures, pairing
//!    secrets (`s`, `derive_rk(s)`), pairing nonces, `home_attestation`, or
//!    loopback `fixed_capability` cookies in any captured log event or returned
//!    error JSON envelope.
//! 3. A negative-control sentinel test proving the scanner rejects a deliberate
//!    secret leak.

#![expect(
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines,
    clippy::unwrap_used,
    reason = "integration tests assert secret-hygiene invariants directly"
)]

mod common;

use std::fmt;
use std::sync::{Arc, Mutex};
use std::thread::ThreadId;

use common::{
    JournalPki, call_err, call_ok, encode_v04_link, encode_v06_link, hex_lower, make_jwt,
    now_unix_secs, spawn_basic_journal,
};
use serde_json::json;
use spl_client::abi;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Id, Record};
use tracing::{Event, Metadata, Subscriber};

#[derive(Clone, Debug)]
struct CapturedEvent {
    target: String,
    thread_id: ThreadId,
    rendered: String,
}

struct FieldCollector(String);

impl Visit for FieldCollector {
    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        use fmt::Write as _;
        let _ = write!(self.0, " {}={:?}", field.name(), value);
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        use fmt::Write as _;
        let _ = write!(self.0, " {}={}", field.name(), value);
    }
}

struct CaptureSubscriber {
    events: Arc<Mutex<Vec<CapturedEvent>>>,
}

impl Subscriber for CaptureSubscriber {
    fn enabled(&self, _metadata: &Metadata<'_>) -> bool {
        true
    }

    fn new_span(&self, _span: &Attributes<'_>) -> Id {
        Id::from_u64(1)
    }

    fn record(&self, _span: &Id, _values: &Record<'_>) {}

    fn record_follows_from(&self, _span: &Id, _follows: &Id) {}

    fn event(&self, event: &Event<'_>) {
        let mut collector = FieldCollector(String::new());
        event.record(&mut collector);
        let entry = CapturedEvent {
            target: event.metadata().target().to_string(),
            thread_id: std::thread::current().id(),
            rendered: collector.0,
        };
        if let Ok(mut guard) = self.events.lock() {
            guard.push(entry);
        }
    }

    fn enter(&self, _span: &Id) {}
    fn exit(&self, _span: &Id) {}
}

fn scan_for_secrets(haystacks: &[String], secrets: &[(&str, String)]) -> Result<(), Vec<String>> {
    let mut leaks = Vec::new();
    for (label, secret) in secrets {
        if secret.len() < 8 {
            continue;
        }
        for (idx, text) in haystacks.iter().enumerate() {
            if text.contains(secret.as_str()) {
                leaks.push(format!(
                    "secret `{label}` leaked in haystack #{idx} (len={})",
                    text.len()
                ));
            }
        }
    }
    if leaks.is_empty() { Ok(()) } else { Err(leaks) }
}

fn extract_pem_body_slice(pem: &str) -> String {
    let body: String = pem
        .lines()
        .filter(|line| !line.starts_with("-----"))
        .collect();
    assert!(body.len() >= 40, "PEM body unexpectedly short");
    body[8..40].to_string()
}

fn extract_jwt_parts(jwt: &str) -> (String, String) {
    let parts: Vec<&str> = jwt.split('.').collect();
    assert_eq!(parts.len(), 3, "expected 3-segment JWT");
    (parts[1].to_string(), parts[2].to_string())
}

#[test]
fn cross_thread_secret_hygiene_and_negative_control_sentinel() {
    let events: Arc<Mutex<Vec<CapturedEvent>>> = Arc::new(Mutex::new(Vec::new()));
    let subscriber = CaptureSubscriber {
        events: Arc::clone(&events),
    };
    tracing::subscriber::set_global_default(subscriber)
        .expect("dedicated binary must install global tracing subscriber before runtime init");
    let main_thread = std::thread::current().id();

    let mut secrets: Vec<(&str, String)> = Vec::new();
    let mut error_envelopes: Vec<String> = Vec::new();

    // 1. CSR key generation & key-binding check (registers real P-256 private key PEM slice).
    let csr_val = call_ok(abi::generate_csr(
        &serde_json::to_vec(&json!({ "device_label": "hygiene-device" })).unwrap(),
    ));
    let csr_key_pem = csr_val["key_pem"].as_str().unwrap().to_string();
    secrets.push(("csr_private_key_body", extract_pem_body_slice(&csr_key_pem)));

    // 2. Pair-link parsing & direct + relay pairing secrets (`nonce`, `s`, `derive_rk(s)`).
    let pki = JournalPki::generate();
    secrets.push((
        "client_private_key_body",
        extract_pem_body_slice(&pki.client_key_pem),
    ));

    let nonce = [0x42u8; 16];
    let nonce_hex = hex_lower(&nonce);
    secrets.push(("direct_pair_nonce", nonce_hex));

    let relay_s = [0x9au8; 8];
    let s_hex = hex_lower(&relay_s);
    let rk_hex = hex_lower(&spl_core::relay_window::derive_rk(&relay_s));
    secrets.push(("relay_pair_s", s_hex));
    secrets.push(("relay_pair_rk", rk_hex));

    let direct_link = encode_v04_link([127, 0, 0, 1], 1, nonce, &pki.ca_fp_prefix);
    let _parsed_direct = call_ok(abi::parse_pair_link(
        &serde_json::to_vec(&json!({ "link": direct_link })).unwrap(),
    ));
    let relay_link = encode_v06_link(relay_s, &pki.ca_fp_spki, Some("http://127.0.0.1:9"));
    let bad_link_err =
        abi::parse_pair_link(&serde_json::to_vec(&json!({ "link": relay_link })).unwrap());
    error_envelopes.push(String::from_utf8_lossy(&bad_link_err).into_owned());

    // 3. Token refresh error & success paths with real JWT payload + signature secrets.
    let now = now_unix_secs();
    let old_jwt = make_jwt(
        &pki.instance_id,
        now - 60,
        now + 3600,
        true,
        "hygiene-old-tok",
    );
    let (old_payload, old_sig) = extract_jwt_parts(&old_jwt);
    secrets.push(("old_jwt_payload", old_payload));
    secrets.push(("old_jwt_sig", old_sig));

    let new_jwt = make_jwt(
        &pki.instance_id,
        now,
        common::EXP_2099,
        true,
        "hygiene-new-tok",
    );
    let (new_payload, new_sig) = extract_jwt_parts(&new_jwt);
    secrets.push(("new_jwt_payload", new_payload));
    secrets.push(("new_jwt_sig", new_sig));

    let home_attestation = "home-attestation-secret-payload-9f8e7d6c5b4a";
    secrets.push(("home_attestation", home_attestation.to_string()));

    // Pre-dial strict-HTTPS refusal on refresh & enroll must not echo token or attestation.
    let refresh_err = abi::refresh_device_token(
        &serde_json::to_vec(&json!({
            "relay_origin": "http://127.0.0.1:9",
            "current_token": old_jwt,
            "strict_https": true,
        }))
        .unwrap(),
    );
    error_envelopes.push(String::from_utf8_lossy(&refresh_err).into_owned());

    let enroll_err = abi::enroll_device(
        &serde_json::to_vec(&json!({
            "relay_origin": "http://127.0.0.1:9",
            "instance_id": pki.instance_id,
            "home_attestation": home_attestation,
            "strict_https": true,
        }))
        .unwrap(),
    );
    error_envelopes.push(String::from_utf8_lossy(&enroll_err).into_owned());

    // 4. Spin up a real loopback journal & mock refresh server, run session + loopback bridge
    //    so `journal_bridge` emits real `tracing::info!` & `tracing::warn!` events on worker threads.
    let rt = common::test_rt();

    let fixed_capability = "cap-secret-256bit-deadbeefcafebabe0123456789abcdef";
    secrets.push(("fixed_capability", fixed_capability.to_string()));

    // Mock refresh endpoint returning 200 with `new_jwt`.
    let new_jwt_clone = new_jwt.clone();
    let (refresh_addr, refresh_task) = rt.block_on(async move {
        let refresh_listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let refresh_addr = refresh_listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            if let Ok((mut sock, _)) = refresh_listener.accept().await {
                let mut buf = [0u8; 2048];
                let _ = sock.read(&mut buf).await;
                let body = serde_json::to_vec(&json!({
                    "device_token": new_jwt_clone,
                    "expires_at": "2099-01-01T00:00:00Z",
                    "protocol_version": 2,
                }))
                .unwrap();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.write_all(&body).await;
            }
        });
        (refresh_addr, task)
    });

    let refreshed = call_ok(abi::refresh_device_token(
        &serde_json::to_vec(&json!({
            "relay_origin": format!("http://{refresh_addr}"),
            "current_token": old_jwt,
            "strict_https": false,
        }))
        .unwrap(),
    ));
    assert_eq!(refreshed["outcome"], "refreshed");
    let _ = rt.block_on(refresh_task);

    let journal = rt.block_on(spawn_basic_journal(&pki, |_sid, _req| {
        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 11\r\n\r\n{\"ok\":true}".to_vec()
    }));

    let cred = pki.credential_json(
        vec![("127.0.0.1", journal.port)],
        Some("https://link.solstone.app"),
        Some(&new_jwt),
    );
    let created = call_ok(abi::session_create(
        &serde_json::to_vec(&json!({
            "credential": cred,
            "mode": "direct_only",
            "auto_refresh": false,
            "strict_https_relay": true,
        }))
        .unwrap(),
    ));
    let session_id = created["session_id"].as_u64().unwrap();

    let _connected = call_ok(abi::session_connect(session_id, b"{}"));
    let bridge = call_ok(abi::session_start_bridge(
        session_id,
        &serde_json::to_vec(&json!({
            "port": 0,
            "fixed_capability": fixed_capability,
            "refusal_header_name": "X-SPL-Loopback-Refused",
        }))
        .unwrap(),
    ));
    let bridge_port = u16::try_from(bridge["port"].as_u64().unwrap()).unwrap();

    rt.block_on(async {
        // Valid loopback request -> emits `journal_bridge` `tracing::info!` on Tokio worker thread.
        let mut s1 = TcpStream::connect(("127.0.0.1", bridge_port)).await.unwrap();
        let req1 = format!(
            "GET /api/system/about HTTP/1.1\r\nHost: 127.0.0.1:{bridge_port}\r\nCookie: spl_loopback={fixed_capability}\r\nConnection: close\r\n\r\n"
        );
        s1.write_all(req1.as_bytes()).await.unwrap();
        let mut resp1 = Vec::new();
        s1.read_to_end(&mut resp1).await.unwrap();
        assert!(String::from_utf8_lossy(&resp1).starts_with("HTTP/1.1 200"));

        // Refused loopback request (wrong cookie) -> emits `journal_bridge` `tracing::warn!` on worker thread.
        let mut s2 = TcpStream::connect(("127.0.0.1", bridge_port)).await.unwrap();
        let req2 = format!(
            "GET /api/system/about HTTP/1.1\r\nHost: 127.0.0.1:{bridge_port}\r\nCookie: spl_loopback=wrong\r\nConnection: close\r\n\r\n"
        );
        s2.write_all(req2.as_bytes()).await.unwrap();
        let mut resp2 = Vec::new();
        s2.read_to_end(&mut resp2).await.unwrap();
        assert!(String::from_utf8_lossy(&resp2).starts_with("HTTP/1.1 403"));
    });

    // Strict-HTTPS error path on session_update_relay must not echo new token.
    let upd_err = abi::session_update_relay(
        session_id,
        &serde_json::to_vec(&json!({
            "relay_origin": "http://insecure.example",
            "device_token": new_jwt,
        }))
        .unwrap(),
    );
    assert_eq!(call_err(upd_err.clone())["code"], "pair_link");
    error_envelopes.push(String::from_utf8_lossy(&upd_err).into_owned());

    let _ = call_ok(abi::session_stop_bridge(session_id));
    let _ = call_ok(abi::session_shutdown(session_id));
    let _ = call_ok(abi::session_destroy(session_id));
    drop(journal);
    drop(rt);

    // 5. Verify captured production worker-thread events > 0 and ZERO secret leaks.
    let snapshot = events.lock().unwrap().clone();
    let captured_worker_events = snapshot
        .iter()
        .filter(|e| {
            e.thread_id != main_thread
                && (e.target == "journal_bridge"
                    || e.target.starts_with("spl_transport")
                    || e.target.starts_with("spl_client"))
        })
        .count();
    assert!(
        captured_worker_events > 0,
        "expected production spl-transport/journal_bridge tracing events from OnceLock Tokio worker threads, captured 0 (total={})",
        snapshot.len()
    );

    let mut haystacks: Vec<String> = snapshot
        .iter()
        .map(|e| format!("[{}] {}", e.target, e.rendered))
        .collect();
    haystacks.extend(error_envelopes);

    if let Err(leaks) = scan_for_secrets(&haystacks, &secrets) {
        panic!("secret hygiene violation(s): {leaks:?}");
    }

    // 6. Negative-control sentinel test: injecting a deliberate sentinel into tracing MUST be caught!
    let sentinel = "NEG-CONTROL-SENTINEL-SECRET-9876543210";
    tracing::warn!(target: "secret_hygiene_sentinel", leaked = sentinel, "deliberate negative control");
    let post_sentinel_haystacks: Vec<String> = events
        .lock()
        .unwrap()
        .iter()
        .map(|e| format!("[{}] {}", e.target, e.rendered))
        .collect();
    let sentinel_check = scan_for_secrets(
        &post_sentinel_haystacks,
        &[("negative_control_sentinel", sentinel.to_string())],
    );
    assert!(
        sentinel_check.is_err(),
        "negative-control sentinel MUST trigger scanner failure"
    );
}
