// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 sol pbc

//! Integration tests for the shared Mac/iOS loopback bridge contract over
//! `spl_client::abi`:
//! - single-carrier reuse (`accepted_carriers == 1`) & `stop_bridge` keeping carrier alive
//! - `preferred_port_fallback` + `preferred_port_retry_ms`
//! - `BridgeNames` empty reserved headers preserving `X-Solstone-Protocol-Version: 3`
//! - `fixed_capability` disabling `/_bridge/bootstrap`, `403` + `X-SPL-Loopback-Refused:<reason>`
//!   (`bad_host`, `bad_capability`, `oversize`) + bounded unread-body drain on streaming uploads
//! - lazy stream OPEN (16 idle TCP connections -> 0 remote mux streams)
//! - large streaming upload (`>= 130 MiB`, configurable up to `4 GiB`) + credit-stall keepalive
//!   survival + `stream_all_responses: true`
//! - 16 held streams -> 17th `RESET(0x03)` -> `PeerStreamReset(stream_limit_exceeded)` +
//!   `stream_limit_refusals` + recovery on release
//! - `KeepalivePolicy { run_on_relay: false }`, dynamic `session_set_keepalive` shrinking and
//!   persisting across reconnect, and `session_is_transferring` true/false branches.

#![expect(
    clippy::expect_used,
    clippy::too_many_lines,
    clippy::unwrap_used,
    reason = "integration tests assert loopback bridge contract invariants directly"
)]

mod common;

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use common::{
    JournalPki, RelayDialAction, call_ok_ffi, make_jwt, now_unix_secs, spawn_basic_journal,
    spawn_scripted_relay,
};
use serde_json::json;
use spl_client::abi;
use spl_core::frame::{
    FLAG_CLOSE, FLAG_DATA, FLAG_OPEN, FLAG_PING, FLAG_PONG, Frame, FrameDecoder,
    RESET_STREAM_LIMIT_EXCEEDED,
};
use spl_core::mux::{
    CarrierDemux, INITIAL_WINDOW, ResetReason, StreamEnd, StreamEvent, StreamItem,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;

async fn http_exchange(port: u16, raw_request: &[u8]) -> String {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    stream.write_all(raw_request).await.unwrap();
    let _ = stream.shutdown().await;
    let mut resp = Vec::new();
    stream.read_to_end(&mut resp).await.unwrap();
    String::from_utf8_lossy(&resp).into_owned()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bridge_reuses_carrier_stops_listener_only_handles_refusals_and_lazy_open() {
    let pki = JournalPki::generate();
    let journal = spawn_basic_journal(&pki, |_sid, req| {
        let req_str = String::from_utf8_lossy(&req).into_owned();
        let has_proto = req_str
            .to_ascii_lowercase()
            .contains("x-solstone-protocol-version: 3");
        let body = format!("{{\"proto3\":{has_proto}}}");
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
        .into_bytes()
    })
    .await;

    let cred = pki.credential_json(vec![("127.0.0.1", journal.port)], None, None);
    let session_id = call_ok_ffi(|| {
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

    // Connect opens exactly 1 carrier.
    let _ = call_ok_ffi(|| abi::session_connect(session_id, b"{}"));
    assert_eq!(journal.accepted_carriers.load(Ordering::SeqCst), 1);

    // Reserve a free preferred port, then release it so start_bridge binds it cleanly.
    let probe = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let preferred_port = probe.local_addr().unwrap().port();
    drop(probe);

    let cap = "a".repeat(64);
    let b1 = call_ok_ffi(|| {
        abi::session_start_bridge(
            session_id,
            &serde_json::to_vec(&json!({
                "port": preferred_port,
                "preferred_port_fallback": true,
                "preferred_port_retry_ms": 150,
                "capability_cookie_name": "spl_loopback",
                "upstream_cookie_prefix": "",
                "observer_header_name": "",
                "protocol_version_header_name": "",
                "fixed_capability": cap,
                "refusal_header_name": "X-SPL-Loopback-Refused",
                "stream_all_responses": true,
            }))
            .unwrap(),
        )
    });
    assert_eq!(b1["port"], preferred_port);
    assert_eq!(b1["used_preferred"], true);
    // Attaching the bridge did NOT open a second carrier!
    assert_eq!(journal.accepted_carriers.load(Ordering::SeqCst), 1);

    // Lazy stream OPEN: 16 idle TCP connections open ZERO remote mux streams.
    let mut idle_conns = Vec::new();
    for _ in 0..16 {
        idle_conns.push(
            TcpStream::connect(("127.0.0.1", preferred_port))
                .await
                .unwrap(),
        );
    }
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(
        journal.opened_streams.load(Ordering::SeqCst),
        0,
        "16 idle loopback connections must open 0 remote mux streams"
    );
    drop(idle_conns);

    // Valid Host + spl_loopback forwards X-Solstone-Protocol-Version: 3 intact!
    let ok_resp = http_exchange(
        preferred_port,
        format!(
            "GET /api/check HTTP/1.1\r\nHost: 127.0.0.1:{preferred_port}\r\nCookie: spl_loopback={cap}\r\nX-Solstone-Protocol-Version: 3\r\nConnection: close\r\n\r\n"
        )
        .as_bytes(),
    )
    .await;
    assert!(ok_resp.starts_with("HTTP/1.1 200"));
    assert!(
        ok_resp.contains("\"proto3\":true"),
        "X-Solstone-Protocol-Version: 3 must not be stripped: {ok_resp}"
    );
    assert_eq!(journal.opened_streams.load(Ordering::SeqCst), 1);

    // fixed_capability disables /_bridge/bootstrap -> 403 + X-SPL-Loopback-Refused.
    let boot_resp = http_exchange(
        preferred_port,
        format!(
            "GET /_bridge/bootstrap HTTP/1.1\r\nHost: 127.0.0.1:{preferred_port}\r\nConnection: close\r\n\r\n"
        )
        .as_bytes(),
    )
    .await;
    assert!(boot_resp.starts_with("HTTP/1.1 403"), "got {boot_resp}");
    assert!(
        boot_resp
            .to_ascii_lowercase()
            .contains("x-spl-loopback-refused: bad_capability"),
        "expected X-SPL-Loopback-Refused: bad_capability, got {boot_resp}"
    );

    // Bad Host -> 403 + X-SPL-Loopback-Refused: bad_host.
    let bad_host = http_exchange(
        preferred_port,
        format!(
            "GET /api/check HTTP/1.1\r\nHost: evil.example\r\nCookie: spl_loopback={cap}\r\nConnection: close\r\n\r\n"
        )
        .as_bytes(),
    )
    .await;
    assert!(bad_host.starts_with("HTTP/1.1 403"), "got {bad_host}");
    assert!(
        bad_host
            .to_ascii_lowercase()
            .contains("x-spl-loopback-refused: bad_host"),
        "got {bad_host}"
    );

    // Oversize head (> 64 KiB) -> 403 + X-SPL-Loopback-Refused: oversize.
    let huge_hdr = "x".repeat(70 * 1024);
    let oversize = http_exchange(
        preferred_port,
        format!(
            "GET /api/check HTTP/1.1\r\nHost: 127.0.0.1:{preferred_port}\r\nCookie: spl_loopback={cap}\r\nX-Pad: {huge_hdr}\r\nConnection: close\r\n\r\n"
        )
        .as_bytes(),
    )
    .await;
    assert!(oversize.starts_with("HTTP/1.1 403"), "got {oversize}");
    assert!(
        oversize
            .to_ascii_lowercase()
            .contains("x-spl-loopback-refused: oversize"),
        "got {oversize}"
    );

    // Refused streaming POST upload reads 403 cleanly without ECONNRESET (bounded unread-body drain).
    let mut upload_conn = TcpStream::connect(("127.0.0.1", preferred_port))
        .await
        .unwrap();
    let upload_body = vec![b'z'; 256 * 1024];
    let upload_head = format!(
        "POST /api/upload HTTP/1.1\r\nHost: 127.0.0.1:{preferred_port}\r\nCookie: spl_loopback=wrong\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        upload_body.len()
    );
    upload_conn.write_all(upload_head.as_bytes()).await.unwrap();
    // Write body in chunks while server responds 403 and drains unread body cleanly.
    for chunk in upload_body.chunks(16 * 1024) {
        if upload_conn.write_all(chunk).await.is_err() {
            break;
        }
    }
    let _ = upload_conn.shutdown().await;
    let mut upload_resp = Vec::new();
    upload_conn.read_to_end(&mut upload_resp).await.unwrap();
    let upload_resp_str = String::from_utf8_lossy(&upload_resp);
    assert!(
        upload_resp_str.starts_with("HTTP/1.1 403"),
        "expected clean 403 on refused streaming POST, got {upload_resp_str}"
    );
    assert!(
        upload_resp_str
            .to_ascii_lowercase()
            .contains("x-spl-loopback-refused: bad_capability"),
        "got {upload_resp_str}"
    );

    let status_before_stop = call_ok_ffi(|| abi::session_status(session_id, 1_750_000_000_000));
    assert!(
        status_before_stop["stats"]["capability_refusals"]
            .as_u64()
            .unwrap()
            >= 4
    );

    // stop_bridge closes ONLY the loopback listener synchronously; MuxCarrier stays alive!
    let stopped = call_ok_ffi(|| abi::session_stop_bridge(session_id));
    assert_eq!(stopped["stopped"], true);

    // Preferred port is IMMEDIATELY free to bind by another holder!
    let occupier = TcpListener::bind(("127.0.0.1", preferred_port))
        .await
        .expect("preferred port must be unbound synchronously by stop_bridge");

    // Starting the bridge again while preferred_port is occupied retries and falls back to ephemeral,
    // still reusing the exact same MuxCarrier (`accepted_carriers == 1`)!
    let b2 = call_ok_ffi(|| {
        abi::session_start_bridge(
            session_id,
            &serde_json::to_vec(&json!({
                "port": preferred_port,
                "preferred_port_fallback": true,
                "preferred_port_retry_ms": 150,
                "fixed_capability": cap,
                "refusal_header_name": "X-SPL-Loopback-Refused",
            }))
            .unwrap(),
        )
    });
    let fallback_port = u16::try_from(b2["port"].as_u64().unwrap()).unwrap();
    assert_eq!(b2["used_preferred"], false);
    assert_ne!(fallback_port, preferred_port);
    assert_eq!(journal.accepted_carriers.load(Ordering::SeqCst), 1);

    let after_rebind = http_exchange(
        fallback_port,
        format!(
            "GET /api/check HTTP/1.1\r\nHost: 127.0.0.1:{fallback_port}\r\nCookie: spl_loopback={cap}\r\nConnection: close\r\n\r\n"
        )
        .as_bytes(),
    )
    .await;
    assert!(after_rebind.starts_with("HTTP/1.1 200"));
    assert_eq!(
        journal.accepted_carriers.load(Ordering::SeqCst),
        1,
        "carrier must stay alive across stop_bridge + start_bridge"
    );

    drop(occupier);
    let _ = call_ok_ffi(|| abi::session_shutdown(session_id));
    let _ = call_ok_ffi(|| abi::session_destroy(session_id));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bridge_large_130mib_upload_credit_stall_ping_survival_and_stream_all_responses() {
    let pki = JournalPki::generate();
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let journal_port = listener.local_addr().unwrap().port();
    let acceptor = TlsAcceptor::from(pki.server_config());

    let total_body_received = Arc::new(AtomicU64::new(0));
    let pings_during_upload = Arc::new(AtomicUsize::new(0));
    let saw_ping = Arc::new(AtomicBool::new(false));
    let body_c = Arc::clone(&total_body_received);
    let ping_c = Arc::clone(&pings_during_upload);
    let saw_ping_c = Arc::clone(&saw_ping);

    let (release_stream_chunk2_tx, release_stream_chunk2_rx) =
        tokio::sync::oneshot::channel::<()>();
    let release_rx = Arc::new(tokio::sync::Mutex::new(Some(release_stream_chunk2_rx)));

    let server_task = tokio::spawn(async move {
        struct UploadAcc {
            head_done: bool,
            head_buf: Vec<u8>,
            body_bytes: u64,
            ungranted: u32,
            is_stream_resp: bool,
            stalled_once: bool,
        }

        let (tcp, _) = listener.accept().await.unwrap();
        let tls = acceptor.accept(tcp).await.unwrap();
        let (mut reader, mut writer) = tokio::io::split(tls);
        let mut decoder = FrameDecoder::new();
        let mut buf = vec![0u8; 64 * 1024];
        let mut streams: HashMap<u32, UploadAcc> = HashMap::new();
        let mut pending_stall_stream: Option<u32> = None;

        loop {
            let n = match reader.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => n,
            };
            decoder.feed(&buf[..n]);
            while let Ok(Some(frame)) = decoder.next_frame() {
                if frame.stream_id == 0 {
                    if (frame.flags & FLAG_PING) != 0 {
                        let count = ping_c.fetch_add(1, Ordering::SeqCst) + 1;
                        let pong = Frame::new(0, FLAG_PONG, frame.payload).encode().unwrap();
                        if writer.write_all(&pong).await.is_err() {
                            return;
                        }
                        let _ = writer.flush().await;
                        // Release held credit once a keepalive PING arrives during the credit stall!
                        if count >= 2
                            && let Some(stalled_sid) = pending_stall_stream.take()
                            && let Some(acc) = streams.get_mut(&stalled_sid)
                        {
                            saw_ping_c.store(true, Ordering::SeqCst);
                            let grant = acc.ungranted.max(u32::try_from(INITIAL_WINDOW).unwrap());
                            acc.ungranted = 0;
                            let win = Frame::window(stalled_sid, grant).encode().unwrap();
                            let _ = writer.write_all(&win).await;
                            let _ = writer.flush().await;
                        }
                    }
                    continue;
                }
                if (frame.flags & FLAG_OPEN) != 0 {
                    streams.insert(
                        frame.stream_id,
                        UploadAcc {
                            head_done: false,
                            head_buf: Vec::new(),
                            body_bytes: 0,
                            ungranted: 0,
                            is_stream_resp: false,
                            stalled_once: false,
                        },
                    );
                }
                if (frame.flags & FLAG_DATA) != 0
                    && let Some(acc) = streams.get_mut(&frame.stream_id)
                {
                    if acc.head_done {
                        acc.body_bytes += frame.payload.len() as u64;
                    } else {
                        acc.head_buf.extend_from_slice(&frame.payload);
                        if let Some(pos) = acc.head_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            let head_end = pos + 4;
                            let head_str = String::from_utf8_lossy(&acc.head_buf[..head_end]);
                            acc.is_stream_resp = head_str.contains("/api/stream-export");
                            let rem = acc.head_buf.len() - head_end;
                            acc.body_bytes += rem as u64;
                            acc.head_done = true;
                            acc.head_buf.clear();
                        }
                    }
                    acc.ungranted = acc
                        .ungranted
                        .saturating_add(u32::try_from(frame.payload.len()).unwrap_or(0));

                    // Hold credit once on the first upload window until a keepalive PING arrives.
                    let init_win = u32::try_from(INITIAL_WINDOW).unwrap();
                    if !acc.is_stream_resp && !acc.stalled_once && acc.ungranted >= init_win / 2 {
                        acc.stalled_once = true;
                        pending_stall_stream = Some(frame.stream_id);
                    } else if pending_stall_stream != Some(frame.stream_id)
                        && acc.ungranted >= init_win / 2
                    {
                        let grant = acc.ungranted;
                        acc.ungranted = 0;
                        let win = Frame::window(frame.stream_id, grant).encode().unwrap();
                        if writer.write_all(&win).await.is_err() {
                            return;
                        }
                        let _ = writer.flush().await;
                    }
                }
                if (frame.flags & FLAG_CLOSE) != 0
                    && let Some(acc) = streams.remove(&frame.stream_id)
                {
                    if acc.is_stream_resp {
                        // Send chunk 1 immediately (non-SSE content-type) and wait for client proof
                        // that it received chunk 1 BEFORE chunk 2 is sent!
                        let part1 = b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nFIRST\r\n";
                        let f1 = Frame::new(frame.stream_id, FLAG_DATA, part1.to_vec())
                            .encode()
                            .unwrap();
                        let _ = writer.write_all(&f1).await;
                        let _ = writer.flush().await;
                        if let Some(rx) = release_rx.lock().await.take() {
                            let _ = rx.await;
                        }
                        let part2 = b"6\r\nSECOND\r\n0\r\n\r\n";
                        let f2 =
                            Frame::new(frame.stream_id, FLAG_DATA | FLAG_CLOSE, part2.to_vec())
                                .encode()
                                .unwrap();
                        let _ = writer.write_all(&f2).await;
                        let _ = writer.flush().await;
                    } else {
                        body_c.store(acc.body_bytes, Ordering::SeqCst);
                        let payload = format!("{{\"received\":{}}}", acc.body_bytes);
                        let wire = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{payload}",
                            payload.len()
                        );
                        let f =
                            Frame::new(frame.stream_id, FLAG_DATA | FLAG_CLOSE, wire.into_bytes())
                                .encode()
                                .unwrap();
                        let _ = writer.write_all(&f).await;
                        let _ = writer.flush().await;
                    }
                }
            }
        }
    });

    let cred = pki.credential_json(vec![("127.0.0.1", journal_port)], None, None);
    let session_id = call_ok_ffi(|| {
        abi::session_create(
            &serde_json::to_vec(&json!({
                "credential": cred,
                "mode": "direct_only",
                "keepalive": {
                    "interval_ms": 120,
                    "deadline_ms": 2000,
                    "missed_limit": 3,
                    "run_on_relay": true,
                },
            }))
            .unwrap(),
        )
    })["session_id"]
        .as_u64()
        .unwrap();

    let _ = call_ok_ffi(|| abi::session_connect(session_id, b"{}"));
    let cap = "b".repeat(64);
    let bridge = call_ok_ffi(|| {
        abi::session_start_bridge(
            session_id,
            &serde_json::to_vec(&json!({
                "port": 0,
                "fixed_capability": cap,
                "stream_all_responses": true,
                "max_request_body_bytes": 4_294_967_296u64,
            }))
            .unwrap(),
        )
    });
    let bridge_port = u16::try_from(bridge["port"].as_u64().unwrap()).unwrap();

    // 1. Stream a real 130 MiB upload over the loopback bridge (with an initial credit stall
    //    released ONLY when a concurrent stream-0 keepalive PING arrives and receives PONG!).
    let upload_size: u64 = 130 * 1024 * 1024;
    let mut conn = TcpStream::connect(("127.0.0.1", bridge_port))
        .await
        .unwrap();
    let head = format!(
        "POST /api/big HTTP/1.1\r\nHost: 127.0.0.1:{bridge_port}\r\nCookie: spl_loopback={cap}\r\nContent-Length: {upload_size}\r\nConnection: close\r\n\r\n"
    );
    conn.write_all(head.as_bytes()).await.unwrap();
    let chunk = vec![0x5au8; 256 * 1024];
    let mut remaining = upload_size;
    while remaining > 0 {
        let to_write = usize::try_from(remaining.min(chunk.len() as u64)).unwrap();
        conn.write_all(&chunk[..to_write]).await.unwrap();
        remaining -= to_write as u64;
    }
    let _ = conn.shutdown().await;
    let mut resp = Vec::new();
    conn.read_to_end(&mut resp).await.unwrap();
    let resp_str = String::from_utf8_lossy(&resp);
    assert!(resp_str.starts_with("HTTP/1.1 200"), "got {resp_str}");
    assert_eq!(total_body_received.load(Ordering::SeqCst), upload_size);
    assert!(
        saw_ping.load(Ordering::SeqCst),
        "keepalive PING/PONG must survive active credit-stalled 130 MiB upload"
    );

    // 2. stream_all_responses: true streams non-SSE responses incrementally (FIRST arrives BEFORE
    //    SECOND is ever written by the journal!).
    let mut s_conn = TcpStream::connect(("127.0.0.1", bridge_port))
        .await
        .unwrap();
    let s_req = format!(
        "GET /api/stream-export HTTP/1.1\r\nHost: 127.0.0.1:{bridge_port}\r\nCookie: spl_loopback={cap}\r\nConnection: close\r\n\r\n"
    );
    s_conn.write_all(s_req.as_bytes()).await.unwrap();
    let mut partial = Vec::new();
    let mut tmp = [0u8; 512];
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        let n = tokio::time::timeout(Duration::from_secs(2), s_conn.read(&mut tmp))
            .await
            .unwrap()
            .unwrap();
        assert!(n > 0, "unexpected EOF before FIRST chunk");
        partial.extend_from_slice(&tmp[..n]);
        if String::from_utf8_lossy(&partial).contains("FIRST") {
            break;
        }
    }
    assert!(
        String::from_utf8_lossy(&partial).contains("FIRST"),
        "FIRST chunk must arrive incrementally before server finishes"
    );
    // While stream is still open & transferring, session_is_transferring must be true!
    let transferring = call_ok_ffi(|| abi::session_is_transferring(session_id, 5_000, 10_000));
    assert_eq!(transferring["transferring"], true);

    // Release SECOND chunk and verify completion + idle `is_transferring == false`.
    let _ = release_stream_chunk2_tx.send(());
    s_conn.read_to_end(&mut partial).await.unwrap();
    assert!(String::from_utf8_lossy(&partial).contains("SECOND"));

    tokio::time::sleep(Duration::from_millis(60)).await;
    let idle = call_ok_ffi(|| abi::session_is_transferring(session_id, 10, 10));
    assert_eq!(idle["transferring"], false);

    let _ = call_ok_ffi(|| abi::session_shutdown(session_id));
    let _ = call_ok_ffi(|| abi::session_destroy(session_id));
    server_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bridge_stream_limit_reset_0x03_emits_event_increments_counter_and_recovers() {
    // Verify legacy `spl_core::mux::ResetReason` stays unchanged on 0x03.
    let mut legacy_demux = CarrierDemux::new();
    legacy_demux.open_stream(1);
    let reset_bytes = Frame::reset(1, RESET_STREAM_LIMIT_EXCEEDED)
        .encode()
        .unwrap();
    let legacy_out = legacy_demux.feed(&reset_bytes).unwrap();
    assert_eq!(
        legacy_out.stream_events,
        vec![(
            1,
            StreamEvent {
                item: StreamItem::End(StreamEnd::Reset(ResetReason::Unspecified)),
                wire_cost: 0,
            }
        )]
    );

    let pki = JournalPki::generate();
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let journal_port = listener.local_addr().unwrap().port();
    let acceptor = TlsAcceptor::from(pki.server_config());
    let accepted_carriers = Arc::new(AtomicUsize::new(0));
    let acc_c = Arc::clone(&accepted_carriers);
    let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
    let release_rx = Arc::new(tokio::sync::Mutex::new(Some(release_rx)));

    let server_task = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let tls = acceptor.accept(tcp).await.unwrap();
        acc_c.fetch_add(1, Ordering::SeqCst);
        let (mut reader, mut writer) = tokio::io::split(tls);
        let mut decoder = FrameDecoder::new();
        let mut buf = vec![0u8; 32 * 1024];
        let mut held_streams: Vec<u32> = Vec::new();
        let mut release_rx = release_rx.lock().await.take().unwrap();
        let mut released = false;

        loop {
            tokio::select! {
                _ = &mut release_rx, if !released => {
                    released = true;
                    for sid in held_streams.drain(..) {
                        let wire = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
                        let f = Frame::new(sid, FLAG_DATA | FLAG_CLOSE, wire.to_vec())
                            .encode()
                            .unwrap();
                        let _ = writer.write_all(&f).await;
                    }
                    let _ = writer.flush().await;
                }
                res = reader.read(&mut buf) => {
                    let Ok(n) = res else { break };
                    if n == 0 { break; }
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
                        if (frame.flags & FLAG_CLOSE) != 0 {
                            if !released && held_streams.len() >= 16 {
                                let reset = Frame::reset(frame.stream_id, RESET_STREAM_LIMIT_EXCEEDED)
                                    .encode()
                                    .unwrap();
                                let _ = writer.write_all(&reset).await;
                                let _ = writer.flush().await;
                            } else if !released {
                                held_streams.push(frame.stream_id);
                            } else {
                                let wire = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
                                let f = Frame::new(frame.stream_id, FLAG_DATA | FLAG_CLOSE, wire.to_vec())
                                    .encode()
                                    .unwrap();
                                let _ = writer.write_all(&f).await;
                                let _ = writer.flush().await;
                            }
                        }
                    }
                }
            }
        }
    });

    let cred = pki.credential_json(vec![("127.0.0.1", journal_port)], None, None);
    let session_id = call_ok_ffi(|| {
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

    let _ = call_ok_ffi(|| abi::session_connect(session_id, b"{}"));
    let cap = "c".repeat(64);
    let bridge = call_ok_ffi(|| {
        abi::session_start_bridge(
            session_id,
            &serde_json::to_vec(&json!({
                "port": 0,
                "fixed_capability": cap,
            }))
            .unwrap(),
        )
    });
    let bridge_port = u16::try_from(bridge["port"].as_u64().unwrap()).unwrap();

    // Open 16 concurrent held streams over loopback bridge.
    let mut held_tasks = Vec::new();
    for i in 0..16 {
        let cap_c = cap.clone();
        held_tasks.push(tokio::spawn(async move {
            http_exchange(
                bridge_port,
                format!(
                    "GET /hold/{i} HTTP/1.1\r\nHost: 127.0.0.1:{bridge_port}\r\nCookie: spl_loopback={cap_c}\r\nConnection: close\r\n\r\n"
                )
                .as_bytes(),
            )
            .await
        }));
    }
    tokio::time::sleep(Duration::from_millis(200)).await;

    // 17th stream gets RESET(0x03) -> 502 from bridge, PeerStreamReset(stream_limit_exceeded)
    // in session_poll_events, stats.stream_limit_refusals == 1, accepted_carriers == 1!
    let resp17 = http_exchange(
        bridge_port,
        format!(
            "GET /hold/17 HTTP/1.1\r\nHost: 127.0.0.1:{bridge_port}\r\nCookie: spl_loopback={cap}\r\nConnection: close\r\n\r\n"
        )
        .as_bytes(),
    )
    .await;
    assert!(resp17.starts_with("HTTP/1.1 502"), "got {resp17}");

    let events = call_ok_ffi(|| abi::session_poll_events(session_id, 64))["events"]
        .as_array()
        .unwrap()
        .clone();
    assert!(
        events.iter().any(|e| {
            e["type"] == "peer_stream_reset"
                && e["reason"] == "stream_limit_exceeded"
                && e["code"] == 3
        }),
        "expected PeerStreamReset(stream_limit_exceeded, 3), got {events:?}"
    );

    let status = call_ok_ffi(|| abi::session_status(session_id, 1_750_000_000_000));
    assert_eq!(status["stats"]["stream_limit_refusals"], 1);
    assert_eq!(accepted_carriers.load(Ordering::SeqCst), 1);

    // Release the 16 held streams and verify all complete + 18th request succeeds 200 OK!
    let _ = release_tx.send(());
    for task in held_tasks {
        let r = task.await.unwrap();
        assert!(r.starts_with("HTTP/1.1 200"), "held stream failed: {r}");
    }
    let recovered = http_exchange(
        bridge_port,
        format!(
            "GET /ok HTTP/1.1\r\nHost: 127.0.0.1:{bridge_port}\r\nCookie: spl_loopback={cap}\r\nConnection: close\r\n\r\n"
        )
        .as_bytes(),
    )
    .await;
    assert!(recovered.starts_with("HTTP/1.1 200"), "got {recovered}");
    assert_eq!(accepted_carriers.load(Ordering::SeqCst), 1);

    let _ = call_ok_ffi(|| abi::session_shutdown(session_id));
    let _ = call_ok_ffi(|| abi::session_destroy(session_id));
    server_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn keepalive_run_on_relay_false_and_dynamic_set_keepalive_persists_across_reconnect() {
    let pki = JournalPki::generate();
    let srv_cfg = pki.server_config();

    // 1. Relay with `run_on_relay: false` sends 1 verdict PING on connect and 0 periodic PINGs!
    let relay = spawn_scripted_relay(move |_| {
        RelayDialAction::BridgeToJournal(
            Arc::clone(&srv_cfg),
            Arc::new(|_sid, _req| b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_vec()),
        )
    })
    .await;

    let now = now_unix_secs();
    let tok = make_jwt(&pki.instance_id, now - 10, now + 3600, true, "ka-relay");
    let relay_cred = pki.credential_json(Vec::new(), Some(&relay.origin), Some(&tok));
    let relay_sid = call_ok_ffi(|| {
        abi::session_create(
            &serde_json::to_vec(&json!({
                "credential": relay_cred,
                "mode": "relay_only",
                "strict_https_relay": false,
                "keepalive": {
                    "interval_ms": 100,
                    "deadline_ms": 100,
                    "missed_limit": 2,
                    "run_on_relay": false,
                },
            }))
            .unwrap(),
        )
    })["session_id"]
        .as_u64()
        .unwrap();

    let _ = call_ok_ffi(|| abi::session_connect(relay_sid, b"{}"));
    assert_eq!(
        relay.ping_count.load(Ordering::SeqCst),
        1,
        "connect sends exactly one verdict PING"
    );
    tokio::time::sleep(Duration::from_millis(450)).await;
    assert_eq!(
        relay.ping_count.load(Ordering::SeqCst),
        1,
        "run_on_relay=false must send 0 periodic keepalive PINGs on relay"
    );
    let _ = call_ok_ffi(|| abi::session_shutdown(relay_sid));
    let _ = call_ok_ffi(|| abi::session_destroy(relay_sid));

    // 2. Dynamic `session_set_keepalive` shrinking 18 s -> 120 ms detects silent peer quickly
    //    AND persists across `session_request_reconnect`!
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let acceptor = TlsAcceptor::from(pki.server_config());
    let server_task = tokio::spawn(async move {
        // Accept two connections (initial + reconnect). Each answers ONLY the first verdict PING,
        // then ignores all subsequent keepalive PINGs so keepalive timeout trips!
        for _ in 0..2 {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                if let Ok(mut tls) = acceptor.accept(tcp).await {
                    let mut dec = FrameDecoder::new();
                    let mut buf = [0u8; 4096];
                    let mut answered_verdict = false;
                    while let Ok(n) = tls.read(&mut buf).await {
                        if n == 0 {
                            break;
                        }
                        dec.feed(&buf[..n]);
                        while let Ok(Some(frame)) = dec.next_frame() {
                            if frame.stream_id == 0
                                && (frame.flags & FLAG_PING) != 0
                                && !answered_verdict
                            {
                                answered_verdict = true;
                                let pong =
                                    Frame::new(0, FLAG_PONG, frame.payload).encode().unwrap();
                                let _ = tls.write_all(&pong).await;
                                let _ = tls.flush().await;
                            }
                        }
                    }
                }
            });
        }
    });

    let direct_cred = pki.credential_json(vec![("127.0.0.1", port)], None, None);
    let direct_sid = call_ok_ffi(|| {
        abi::session_create(
            &serde_json::to_vec(&json!({
                "credential": direct_cred,
                "mode": "direct_only",
                "no_redial_on_drop": true,
                "keepalive": {
                    "interval_ms": 18_000,
                    "deadline_ms": 10_000,
                    "missed_limit": 2,
                    "run_on_relay": true,
                },
            }))
            .unwrap(),
        )
    })["session_id"]
        .as_u64()
        .unwrap();

    let _ = call_ok_ffi(|| abi::session_connect(direct_sid, b"{}"));

    // Shrink keepalive dynamically from 18 s -> 120 ms (deadline 100 ms, missed_limit 2).
    let start = Instant::now();
    let _ = call_ok_ffi(|| {
        abi::session_set_keepalive(
            direct_sid,
            &serde_json::to_vec(&json!({
                "interval_ms": 120,
                "deadline_ms": 100,
                "missed_limit": 2,
                "run_on_relay": true,
            }))
            .unwrap(),
        )
    });

    let mut dropped = false;
    while start.elapsed() < Duration::from_secs(3) {
        let st = call_ok_ffi(|| abi::session_status(direct_sid, 1_750_000_000_000));
        if st["connected"] == false {
            dropped = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        dropped && start.elapsed() < Duration::from_secs(3),
        "dynamic keepalive shrink must detect silent peer well before 18s (elapsed={:?})",
        start.elapsed()
    );

    // Reconnect and verify the shrunken 120 ms keepalive persisted across reconnect!
    let _ = call_ok_ffi(|| abi::session_request_reconnect(direct_sid, b"{}"));
    let reconnect_start = Instant::now();
    let mut dropped_again = false;
    while reconnect_start.elapsed() < Duration::from_secs(3) {
        let st = call_ok_ffi(|| abi::session_status(direct_sid, 1_750_000_000_000));
        if st["connected"] == false {
            dropped_again = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        dropped_again && reconnect_start.elapsed() < Duration::from_secs(3),
        "shrunken keepalive must persist across reconnect (elapsed={:?})",
        reconnect_start.elapsed()
    );

    let _ = call_ok_ffi(|| abi::session_shutdown(direct_sid));
    let _ = call_ok_ffi(|| abi::session_destroy(direct_sid));
    server_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bridge_streaming_103_then_200_forwards_body_and_reconnect_clears_no_redial_poison() {
    let pki = JournalPki::generate();
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let journal_port = listener.local_addr().unwrap().port();
    let acceptor = TlsAcceptor::from(pki.server_config());
    let (drop_first_tx, drop_first_rx) = tokio::sync::oneshot::channel::<()>();
    let drop_rx = Arc::new(tokio::sync::Mutex::new(Some(drop_first_rx)));

    let server_task = tokio::spawn(async move {
        for conn_idx in 0..2 {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            let drop_rx = Arc::clone(&drop_rx);
            tokio::spawn(async move {
                if let Ok(tls) = acceptor.accept(tcp).await {
                    let (mut reader, mut writer) = tokio::io::split(tls);
                    let mut dec = FrameDecoder::new();
                    let mut buf = [0u8; 8192];
                    let mut req_bufs: HashMap<u32, Vec<u8>> = HashMap::new();
                    let mut my_drop = if conn_idx == 0 {
                        drop_rx.lock().await.take()
                    } else {
                        None
                    };
                    loop {
                        tokio::select! {
                            () = async {
                                if let Some(rx) = my_drop.as_mut() {
                                    let _ = rx.await;
                                } else {
                                    std::future::pending::<()>().await;
                                }
                            } => {
                                let _ = writer.shutdown().await;
                                break;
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
                                    if !frame.payload.is_empty() {
                                        req_bufs
                                            .entry(frame.stream_id)
                                            .or_default()
                                            .extend_from_slice(&frame.payload);
                                    }
                                    if (frame.flags & FLAG_CLOSE) != 0 {
                                        let req_bytes = req_bufs.remove(&frame.stream_id).unwrap_or_default();
                                        let is_head = req_bytes.starts_with(b"HEAD ");
                                        // Send 103 Early Hints followed by 200 OK!
                                        let f1 = Frame::new(
                                            frame.stream_id,
                                            FLAG_DATA,
                                            b"HTTP/1.1 103 Early Hints\r\nLink: </x.css>; rel=preload\r\n\r\n".to_vec(),
                                        ).encode().unwrap();
                                        let final_wire: Vec<u8> = if is_head {
                                            b"HTTP/1.1 200 OK\r\nContent-Length: 145\r\n\r\n".to_vec()
                                        } else {
                                            b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\n\r\nhello-world".to_vec()
                                        };
                                        let f2 = Frame::new(
                                            frame.stream_id,
                                            FLAG_DATA | FLAG_CLOSE,
                                            final_wire,
                                        ).encode().unwrap();
                                        let _ = writer.write_all(&f1).await;
                                        let _ = writer.write_all(&f2).await;
                                        let _ = writer.flush().await;
                                    }
                                }
                            }
                        }
                    }
                }
            });
        }
    });

    let cred = pki.credential_json(vec![("127.0.0.1", journal_port)], None, None);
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

    let cap = "d".repeat(64);
    let bridge = call_ok_ffi(|| {
        abi::session_start_bridge(
            sid,
            &serde_json::to_vec(&json!({
                "port": 0,
                "fixed_capability": cap,
                "stream_all_responses": true,
            }))
            .unwrap(),
        )
    });
    let port = u16::try_from(bridge["port"].as_u64().unwrap()).unwrap();

    // 1. Streaming mode forwards 103 -> 200 AND preserves the full 200 body ("hello-world")!
    let r1 = http_exchange(
        port,
        format!(
            "GET /early HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nCookie: spl_loopback={cap}\r\nConnection: close\r\n\r\n"
        )
        .as_bytes(),
    )
    .await;
    assert!(r1.starts_with("HTTP/1.1 200"), "expected 200 OK, got {r1}");
    assert!(
        r1.ends_with("hello-world"),
        "Streaming 103->200 must forward the 200 body, got {r1}"
    );

    // 1b. Streaming mode on HEAD defers 103 so the client receives final 200 (not 103 + 200)!
    let r_head = http_exchange(
        port,
        format!(
            "HEAD /early HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nCookie: spl_loopback={cap}\r\nConnection: close\r\n\r\n"
        )
        .as_bytes(),
    )
    .await;
    assert!(
        r_head.starts_with("HTTP/1.1 200"),
        "Streaming HEAD 103->200 must emit 200 OK, got {r_head}"
    );
    assert!(
        r_head.to_ascii_lowercase().contains("content-length: 145"),
        "HEAD 200 must preserve declared Content-Length: 145, got {r_head}"
    );
    assert!(
        r_head.ends_with("\r\n\r\n"),
        "HEAD 200 must have empty body, got {r_head}"
    );

    // 2. Drop the first carrier while bridge stays bound (no_redial_on_drop=true):
    //    bridge stays listening and returns 502; is_poisoned becomes true!
    let _ = drop_first_tx.send(());
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(
        call_ok_ffi(|| abi::session_status(sid, 0))["is_poisoned"],
        true
    );
    let r_dropped = http_exchange(
        port,
        format!(
            "GET /early HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nCookie: spl_loopback={cap}\r\nConnection: close\r\n\r\n"
        )
        .as_bytes(),
    )
    .await;
    assert!(
        r_dropped.starts_with("HTTP/1.1 502"),
        "bound bridge must return 502 while carrier is dropped under no_redial_on_drop: {r_dropped}"
    );

    // 3. Explicit session_request_reconnect clears poison and restores 200 OK on the SAME bound bridge!
    let _ = call_ok_ffi(|| abi::session_request_reconnect(sid, b"{}"));
    assert_eq!(
        call_ok_ffi(|| abi::session_status(sid, 0))["is_poisoned"],
        false
    );
    let r2 = http_exchange(
        port,
        format!(
            "GET /early HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nCookie: spl_loopback={cap}\r\nConnection: close\r\n\r\n"
        )
        .as_bytes(),
    )
    .await;
    assert!(
        r2.starts_with("HTTP/1.1 200") && r2.ends_with("hello-world"),
        "got {r2}"
    );

    let _ = call_ok_ffi(|| abi::session_shutdown(sid));
    let _ = call_ok_ffi(|| abi::session_destroy(sid));
    server_task.abort();
}

async fn reserved_peer(label: &'static str) -> (common::BasicJournalServer, u64) {
    let pki = JournalPki::generate();
    let journal = spawn_basic_journal(&pki, move |_, _| {
        format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{label}",
            label.len()
        )
        .into_bytes()
    })
    .await;
    let cred = pki.credential_json(vec![("127.0.0.1", journal.port)], None, None);
    let id = call_ok_ffi(|| {
        abi::session_create(
            &serde_json::to_vec(&json!({
                "credential": cred, "mode": "direct_only"
            }))
            .unwrap(),
        )
    })["session_id"]
        .as_u64()
        .unwrap();
    call_ok_ffi(|| abi::session_connect(id, b"{}"));
    (journal, id)
}

async fn check_serving(port: u16, key: &str, label: &str) {
    let host = format!("127.0.0.1:{port}");
    for (authority, cookie, expected) in [
        ("invalid.example", key, "403"),
        (host.as_str(), "", "403"),
        (host.as_str(), key, "200"),
    ] {
        let header = if cookie.is_empty() {
            String::new()
        } else {
            format!("Cookie: spl_loopback={cookie}\r\n")
        };
        let response = http_exchange(
            port,
            format!(
                "GET /check HTTP/1.1\r\nHost: {authority}\r\n{header}Connection: close\r\n\r\n"
            )
            .as_bytes(),
        )
        .await;
        assert!(response.starts_with(&format!("HTTP/1.1 {expected}")));
        if expected == "200" {
            assert!(response.ends_with(label));
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reserved_loopback_survives_failed_install_rejects_competitors_and_parks() {
    let (a, first) = reserved_peer("first").await;
    let (b, second) = reserved_peer("second").await;
    let owner = abi::LoopbackReservation::default();
    let occupied = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let busy = occupied.local_addr().unwrap().port();
    let key = "a".repeat(64);
    let start = |id, port: u16| {
        abi::session_start_reserved_bridge(
            id,
            &serde_json::to_vec(&json!({
                "fixed_capability":key,"port":port,"preferred_port_retry_ms":0
            }))
            .unwrap(),
            &owner,
        )
    };
    let bound = call_ok_ffi(|| start(first, busy));
    let port = u16::try_from(bound["port"].as_u64().unwrap()).unwrap();
    assert_ne!(busy, port);
    assert_eq!(bound["used_preferred"], false);
    let addr = ("127.0.0.1", port);
    assert!(TcpListener::bind(addr).await.is_err());
    // Roll back a failed installation before the consumer persisted the port.
    call_ok_ffi(|| abi::session_stop_bridge(first));
    let retry = call_ok_ffi(|| start(first, 0));
    assert_eq!(retry["port"], port);
    assert_eq!(retry["used_preferred"], true);
    assert!(retry["fallback_reason"].is_null());
    common::call_err_ffi(|| start(first, port));
    common::call_err_ffi(|| start(second, port));
    check_serving(port, &key, "first").await;
    assert_eq!(b.opened_streams.load(Ordering::SeqCst), 0);
    call_ok_ffi(|| abi::session_stop_bridge(first));
    assert!(TcpListener::bind(addr).await.is_err());
    common::call_err_ffi(|| {
        abi::session_start_reserved_bridge(second, br#"{"capability_gate":false}"#, &owner)
    });
    common::call_err_ffi(|| {
        abi::session_start_reserved_bridge(second, br#"{"fixed_capability":""}"#, &owner)
    });
    let mut idle = TcpStream::connect(addr).await.unwrap();
    expect_closed(&mut idle).await;
    let mut parked = TcpStream::connect(addr).await.unwrap();
    let _ = parked.write_all(format!("GET /check HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nCookie: spl_loopback={key}\r\n\r\n").as_bytes()).await;
    let resumed = call_ok_ffi(|| start(second, busy));
    assert_eq!(resumed["port"], port);
    expect_closed(&mut parked).await;
    call_ok_ffi(|| abi::session_shutdown(first));
    check_serving(port, &key, "second").await;
    assert_eq!(a.opened_streams.load(Ordering::SeqCst), 1);
    assert_eq!(b.opened_streams.load(Ordering::SeqCst), 1);
    call_ok_ffi(|| abi::session_stop_bridge(second));
    common::call_err_ffi(|| start(first, 0));
    assert!(TcpListener::bind(addr).await.is_err());
    common::on_ffi_thread(|| owner.release());
    common::call_err_ffi(|| start(second, 0));
    assert!(TcpListener::bind(addr).await.is_ok());
    call_ok_ffi(|| abi::session_shutdown(second));
    for id in [first, second] {
        call_ok_ffi(|| abi::session_destroy(id));
    }
}

async fn expect_closed(parked: &mut TcpStream) {
    let closed = tokio::time::timeout(Duration::from_secs(2), parked.read_u8())
        .await
        .unwrap()
        .unwrap_err();
    assert!(matches!(
        closed.kind(),
        std::io::ErrorKind::UnexpectedEof | std::io::ErrorKind::ConnectionReset
    ));
}
