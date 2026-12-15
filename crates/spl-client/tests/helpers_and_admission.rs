// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 sol pbc

//! Integration tests for pure helpers, pair-link strict admission, and pre-dial
//! strict-HTTPS enforcement across `spl_client::abi`.

#![expect(
    clippy::too_many_lines,
    clippy::unwrap_used,
    reason = "integration tests assert ABI envelope shapes directly"
)]

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use common::{
    JournalPki, call_err, call_ok, encode_v04_link, encode_v05_link, encode_v06_link, hex_lower,
    make_jwt, now_unix_secs,
};
use rcgen::{CertificateParams, KeyPair, PKCS_ED25519};
use serde_json::{Value, json};
use spl_client::abi;
use spl_core::crockford;
use tokio::net::TcpListener;

#[test]
fn pair_link_strict_admission_exact_lengths_ports_and_https_origins() {
    let pki = JournalPki::generate();
    let nonce = [0x11u8; 16];
    let s = [0x22u8; 8];

    // v04 exact 40 B with port=0: normalize_zero_port=false preserves 0; true normalizes to 7657.
    let v04_zero = encode_v04_link([192, 168, 1, 10], 0, nonce, &pki.ca_fp_prefix);
    let parsed_raw = call_ok(abi::parse_pair_link(
        &serde_json::to_vec(&json!({
            "link": v04_zero,
            "admission": "strict_native",
            "normalize_zero_port": false,
        }))
        .unwrap(),
    ));
    assert_eq!(parsed_raw["kind"], "direct");
    assert_eq!(parsed_raw["candidates"][0]["host"], "192.168.1.10");
    assert_eq!(parsed_raw["candidates"][0]["port"], 0);
    assert_eq!(parsed_raw["nonce_hex"], hex_lower(&nonce));

    let parsed_norm = call_ok(abi::parse_pair_link(
        &serde_json::to_vec(&json!({
            "link": v04_zero,
            "admission": "strict_native",
            "normalize_zero_port": true,
        }))
        .unwrap(),
    ));
    assert_eq!(parsed_norm["candidates"][0]["port"], 7657);

    // v04 with trailing surplus byte: passes legacy_permissive, fails strict_native with length_mismatch.
    let mut v04_surplus = Vec::with_capacity(41);
    v04_surplus.push(0x04);
    v04_surplus.push(0x01);
    v04_surplus.extend_from_slice(&[10, 0, 0, 5]);
    v04_surplus.extend_from_slice(&7657u16.to_be_bytes());
    v04_surplus.extend_from_slice(&nonce);
    v04_surplus.extend_from_slice(&pki.ca_fp_prefix[..16]);
    v04_surplus.push(0x99);
    let surplus_link = format!(
        "https://go.solstone.app/p#{}",
        crockford::encode(&v04_surplus)
    );

    let legacy_ok = call_ok(abi::parse_pair_link(
        &serde_json::to_vec(&json!({
            "link": surplus_link,
            "admission": "legacy_permissive",
        }))
        .unwrap(),
    ));
    assert_eq!(legacy_ok["kind"], "direct");

    let strict_err = call_err(abi::parse_pair_link(
        &serde_json::to_vec(&json!({
            "link": surplus_link,
            "admission": "strict_native",
        }))
        .unwrap(),
    ));
    assert_eq!(strict_err["code"], "pair_link");
    assert_eq!(strict_err["pair_link"]["kind"], "length_mismatch");
    assert_eq!(strict_err["pair_link"]["expected"], 40);
    assert_eq!(strict_err["pair_link"]["got"], 41);

    // Truncated v04 returns structured truncated fields.
    let trunc_link = format!(
        "https://go.solstone.app/p#{}",
        crockford::encode(&v04_surplus[..20])
    );
    let trunc_err = call_err(abi::parse_pair_link(
        &serde_json::to_vec(&json!({ "link": trunc_link })).unwrap(),
    ));
    assert_eq!(trunc_err["pair_link"]["kind"], "truncated");
    assert_eq!(trunc_err["pair_link"]["expected"], 40);
    assert_eq!(trunc_err["pair_link"]["got"], 20);

    // v05 valid multi-IPv4, disallowed IPv4 (0.x / 224.x), and invalid candidate counts (0 / 5).
    let v05_ok = encode_v05_link(
        &[[10, 0, 0, 1], [10, 0, 0, 2]],
        7657,
        nonce,
        &pki.ca_fp_prefix,
    );
    let parsed_v05 = call_ok(abi::parse_pair_link(
        &serde_json::to_vec(&json!({ "link": v05_ok })).unwrap(),
    ));
    assert_eq!(parsed_v05["candidates"].as_array().unwrap().len(), 2);

    let v05_bad_ip = encode_v05_link(
        &[[10, 0, 0, 1], [224, 0, 0, 1]],
        7657,
        nonce,
        &pki.ca_fp_prefix,
    );
    let bad_ip_err = call_err(abi::parse_pair_link(
        &serde_json::to_vec(&json!({ "link": v05_bad_ip })).unwrap(),
    ));
    assert_eq!(bad_ip_err["pair_link"]["kind"], "disallowed_direct_ipv4");
    assert_eq!(bad_ip_err["pair_link"]["address"], "224.0.0.1");

    for bad_count in [0u8, 5u8] {
        let mut blob = vec![0x05, 0x01, bad_count, 0x1d, 0xe9];
        blob.extend(std::iter::repeat_n(10u8, usize::from(bad_count) * 4));
        blob.extend_from_slice(&nonce);
        blob.extend_from_slice(&pki.ca_fp_prefix[..16]);
        let link = format!("https://go.solstone.app/p#{}", crockford::encode(&blob));
        let err = call_err(abi::parse_pair_link(
            &serde_json::to_vec(&json!({ "link": link })).unwrap(),
        ));
        assert_eq!(err["pair_link"]["kind"], "invalid_candidate_count");
        assert_eq!(err["pair_link"]["count"], bad_count);
    }

    // v06 well-known origin (selector 0x00) -> relay_origin: null, effective_relay_origin: default.
    let v06_default = encode_v06_link(s, &pki.ca_fp_spki, None);
    let parsed_v06 = call_ok(abi::parse_pair_link(
        &serde_json::to_vec(&json!({ "link": v06_default })).unwrap(),
    ));
    assert_eq!(parsed_v06["kind"], "relay");
    assert_eq!(parsed_v06["relay_origin"], Value::Null);
    assert_eq!(
        parsed_v06["effective_relay_origin"],
        "https://link.solstone.app"
    );
    assert_eq!(parsed_v06["s_hex"], hex_lower(&s));
    assert_eq!(
        parsed_v06["rk_hex"],
        hex_lower(&spl_core::relay_window::derive_rk(&s))
    );

    // v06 custom origin uppercase HTTPS canonicalizes cleanly.
    let v06_upper = encode_v06_link(s, &pki.ca_fp_spki, Some("HTTPS://relay.example:8443"));
    let parsed_upper = call_ok(abi::parse_pair_link(
        &serde_json::to_vec(&json!({ "link": v06_upper })).unwrap(),
    ));
    assert_eq!(parsed_upper["relay_origin"], "https://relay.example:8443");
    assert_eq!(
        parsed_upper["effective_relay_origin"],
        "https://relay.example:8443"
    );

    // v06 non-HTTPS, trailing-slash, userinfo, path, query, empty host, port 0 -> bad_relay_origin.
    for bad_origin in [
        "http://relay.example",
        "ws://relay.example",
        "https://relay.example/",
        "https://user@relay.example",
        "https://relay.example/path",
        "https://relay.example?q=1",
        "https://",
        "https://relay.example:0",
    ] {
        let link = encode_v06_link(s, &pki.ca_fp_spki, Some(bad_origin));
        let err = call_err(abi::parse_pair_link(
            &serde_json::to_vec(&json!({ "link": link })).unwrap(),
        ));
        assert_eq!(
            err["pair_link"]["kind"], "bad_relay_origin",
            "expected bad_relay_origin for {bad_origin}"
        );
    }

    // Invalid Crockford base32 symbol surfaces exact offending char in `pair_link.symbol`.
    let bad_sym_err = call_err(abi::parse_pair_link(
        &serde_json::to_vec(&json!({ "link": "https://go.solstone.app/p#000U000" })).unwrap(),
    ));
    assert_eq!(bad_sym_err["pair_link"]["kind"], "invalid_symbol");
    assert_eq!(bad_sym_err["pair_link"]["symbol"], "U");
}

#[test]
fn pure_crypto_mark_jwt_and_relay_access_helpers() {
    let pki = JournalPki::generate();

    // derive_mark from jid and from ca_pem match spl_core::mark::mark_from_jid.
    let expected_mark = spl_core::mark::mark_from_jid(&pki.instance_id)
        .unwrap()
        .to_render_spec();
    let by_jid = call_ok(abi::derive_mark(
        &serde_json::to_vec(&json!({ "jid": pki.instance_id })).unwrap(),
    ));
    let by_ca = call_ok(abi::derive_mark(
        &serde_json::to_vec(&json!({ "ca_pem": pki.ca_pem })).unwrap(),
    ));
    assert_eq!(
        by_jid["icon1"],
        serde_json::to_value(&expected_mark.icon1).unwrap()
    );
    assert_eq!(
        by_jid["icon2"],
        serde_json::to_value(&expected_mark.icon2).unwrap()
    );
    assert_eq!(
        by_jid["words"],
        serde_json::to_value(&expected_mark.words).unwrap()
    );
    assert_eq!(by_ca, by_jid);

    // extract_ca_jid accepts self-signed P-256 CA, rejects non-self-signed leaf & non-P-256 CA.
    let extracted = call_ok(abi::extract_ca_jid(
        &serde_json::to_vec(&json!({ "ca_pem": pki.ca_pem })).unwrap(),
    ));
    assert_eq!(extracted["jid"], pki.instance_id);

    let leaf_err = call_err(abi::extract_ca_jid(
        &serde_json::to_vec(&json!({ "ca_pem": pki.client_cert_pem })).unwrap(),
    ));
    assert_eq!(leaf_err["code"], "pairing");

    let ed_key = KeyPair::generate_for(&PKCS_ED25519).unwrap();
    let ed_ca = CertificateParams::new(Vec::<String>::new())
        .unwrap()
        .self_signed(&ed_key)
        .unwrap();
    let ed_err = call_err(abi::extract_ca_jid(
        &serde_json::to_vec(&json!({ "ca_pem": ed_ca.pem() })).unwrap(),
    ));
    assert!(matches!(
        ed_err["code"].as_str(),
        Some("pairing" | "crypto")
    ));

    // generate_csr + sign + verify_key_binding (match=true, mismatch=false, malformed=err).
    let csr_out = call_ok(abi::generate_csr(
        &serde_json::to_vec(&json!({ "device_label": "helper-test" })).unwrap(),
    ));
    let key_pem = csr_out["key_pem"].as_str().unwrap();
    let csr_pem = csr_out["csr_pem"].as_str().unwrap();
    assert!(key_pem.contains("BEGIN PRIVATE KEY"));
    assert!(csr_pem.contains("BEGIN CERTIFICATE REQUEST"));
    let signed_cert = pki.sign_csr_pem(csr_pem);

    let bind_ok = call_ok(abi::verify_key_binding(
        &serde_json::to_vec(&json!({
            "cert_pem": signed_cert,
            "key_pem": key_pem,
        }))
        .unwrap(),
    ));
    assert_eq!(bind_ok["matches"], true);

    let bind_mismatch = call_ok(abi::verify_key_binding(
        &serde_json::to_vec(&json!({
            "cert_pem": signed_cert,
            "key_pem": pki.client_key_pem,
        }))
        .unwrap(),
    ));
    assert_eq!(bind_mismatch["matches"], false);

    let bind_bad = call_err(abi::verify_key_binding(
        &serde_json::to_vec(&json!({
            "cert_pem": "not-a-cert",
            "key_pem": key_pem,
        }))
        .unwrap(),
    ));
    assert!(!bind_bad["code"].as_str().unwrap().is_empty());

    // cert_chain_fingerprints matches SHA-256 fixtures.
    let fps = call_ok(abi::cert_chain_fingerprints(
        &serde_json::to_vec(&json!({ "pem_chain": [pki.ca_pem] })).unwrap(),
    ));
    let expected_fp = format!(
        "sha256:{}",
        hex_lower(&spl_core::ca::sha256(pki.ca_der.as_ref()))
    );
    assert_eq!(fps["fingerprints"][0], expected_fp);

    // parse_relay_token_claims & validate_relay_access (v2, legacy, strict HTTPS, downgrade refusal).
    let now = now_unix_secs();
    let v2_tok = make_jwt(&pki.instance_id, now - 10, common::EXP_2099, true, "tok-v2");
    let legacy_tok = make_jwt(
        &pki.instance_id,
        now - 10,
        common::EXP_2099,
        false,
        "tok-leg",
    );

    let claims = call_ok(abi::parse_relay_token_claims(
        &serde_json::to_vec(&json!({
            "token": v2_tok,
            "now_unix": now,
        }))
        .unwrap(),
    ));
    assert_eq!(claims["ver"], 2);
    assert_eq!(claims["instance_id"], pki.instance_id);
    assert_eq!(claims["should_refresh"], false);

    let valid_v2 = call_ok(abi::validate_relay_access(
        &serde_json::to_vec(&json!({
            "relay_access": {
                "protocol_version": 2,
                "status": "ready",
                "relay_origin": "HTTPS://link.solstone.app",
                "instance_id": pki.instance_id,
                "device_token": v2_tok,
                "expires_at": common::EXP_2099_RFC3339,
            },
            "instance_id": pki.instance_id,
            "strict_https": true,
            "now_unix": now,
        }))
        .unwrap(),
    ));
    assert_eq!(valid_v2["relay_origin"], "https://link.solstone.app");
    assert_eq!(valid_v2["protocol_version"], 2);

    let valid_legacy = call_ok(abi::validate_relay_access(
        &serde_json::to_vec(&json!({
            "relay_access": {
                "relay_origin": "https://link.solstone.app",
                "device_token": legacy_tok,
            },
            "instance_id": pki.instance_id,
            "strict_https": true,
            "now_unix": now,
        }))
        .unwrap(),
    ));
    assert_eq!(valid_legacy["protocol_version"], Value::Null);

    // Strict HTTPS rejects http:// relay_access.
    let http_err = call_err(abi::validate_relay_access(
        &serde_json::to_vec(&json!({
            "relay_access": {
                "relay_origin": "http://link.solstone.app",
                "device_token": legacy_tok,
            },
            "instance_id": pki.instance_id,
            "strict_https": true,
            "now_unix": now,
        }))
        .unwrap(),
    ));
    assert_eq!(http_err["code"], "pair_link");
    assert_eq!(http_err["pair_link"]["kind"], "bad_relay_origin");

    // Multi-byte UTF-8 input whose byte 7/8 falls mid-character must reject cleanly (never panic).
    let utf8_err = call_err(abi::validate_relay_access(
        &serde_json::to_vec(&json!({
            "relay_access": {
                "relay_origin": "€€€",
                "device_token": legacy_tok,
            },
            "instance_id": pki.instance_id,
            "strict_https": true,
            "now_unix": now,
        }))
        .unwrap(),
    ));
    assert_eq!(utf8_err["code"], "pair_link");
    assert_eq!(utf8_err["pair_link"]["kind"], "bad_relay_origin");

    // Malformed or out-of-range protocol_version values must fail closed (never fall through to legacy).
    for bad_version in [json!(300), json!(-1), json!("2"), json!(true)] {
        let ver_err = call_err(abi::validate_relay_access(
            &serde_json::to_vec(&json!({
                "relay_access": {
                    "protocol_version": bad_version,
                    "relay_origin": "https://link.solstone.app",
                    "device_token": legacy_tok,
                },
                "instance_id": pki.instance_id,
                "strict_https": true,
                "now_unix": now,
            }))
            .unwrap(),
        ));
        assert_eq!(
            ver_err["code"], "invalid_relay_access",
            "protocol_version {bad_version} must fail closed"
        );
    }

    // v2 -> legacy downgrade is refused when current_token is v2.
    let downgrade_err = call_err(abi::validate_relay_access(
        &serde_json::to_vec(&json!({
            "relay_access": {
                "relay_origin": "https://link.solstone.app",
                "device_token": legacy_tok,
            },
            "instance_id": pki.instance_id,
            "current_token": v2_tok,
            "strict_https": true,
            "now_unix": now,
        }))
        .unwrap(),
    ));
    assert_eq!(downgrade_err["code"], "downgrade_rejected");
}

#[test]
fn strict_https_enforces_zero_tcp_accepts_pre_dial_everywhere() {
    let rt = common::test_rt();
    let pki = JournalPki::generate();
    let accepts = Arc::new(AtomicUsize::new(0));
    let acc_c = Arc::clone(&accepts);
    let (addr, sink_task) = rt.block_on(async move {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            while let Ok((_sock, _)) = listener.accept().await {
                acc_c.fetch_add(1, Ordering::SeqCst);
            }
        });
        (addr, task)
    });

    let http_origin = format!("http://{addr}");
    let s = [0x33u8; 8];
    let now = now_unix_secs();
    let tok = make_jwt(&pki.instance_id, now - 10, now + 3600, true, "predial");

    // 1. pair_start (relay) with http:// under strict_https=true -> 0 TCP accepts.
    let pair_err = call_err(abi::pair_start(
        &serde_json::to_vec(&json!({
            "relay": {
                "s_hex": hex_lower(&s),
                "ca_fp_spki_hex": hex_lower(&pki.ca_fp_spki),
                "relay_origin": http_origin,
            },
            "device_label": "predial",
            "strict_https": true,
        }))
        .unwrap(),
    ));
    assert_eq!(pair_err["code"], "pair_link");

    // 2. enroll_device with http:// under strict_https=true -> 0 TCP accepts.
    let enroll_err = call_err(abi::enroll_device(
        &serde_json::to_vec(&json!({
            "relay_origin": http_origin,
            "instance_id": pki.instance_id,
            "home_attestation": "attest-dummy",
            "strict_https": true,
        }))
        .unwrap(),
    ));
    assert_eq!(enroll_err["code"], "pair_link");

    // 3. refresh_device_token with http:// under strict_https=true -> 0 TCP accepts.
    let refresh_err = call_err(abi::refresh_device_token(
        &serde_json::to_vec(&json!({
            "relay_origin": http_origin,
            "current_token": tok,
            "strict_https": true,
        }))
        .unwrap(),
    ));
    assert_eq!(refresh_err["code"], "pair_link");

    // 4. session_create with http:// under strict_https_relay=true -> 0 TCP accepts.
    let bad_cred = pki.credential_json(Vec::new(), Some(&http_origin), Some(&tok));
    let create_err = call_err(abi::session_create(
        &serde_json::to_vec(&json!({
            "credential": bad_cred,
            "mode": "relay_only",
            "strict_https_relay": true,
        }))
        .unwrap(),
    ));
    assert_eq!(create_err["code"], "pair_link");

    // 5. session_update_relay with http:// rejects pre-dial and preserves prior relay config.
    let good_cred = pki.credential_json(Vec::new(), Some("https://link.solstone.app"), Some(&tok));
    let session_id = call_ok(abi::session_create(
        &serde_json::to_vec(&json!({
            "credential": good_cred,
            "mode": "relay_only",
            "strict_https_relay": true,
        }))
        .unwrap(),
    ))["session_id"]
        .as_u64()
        .unwrap();

    let upd_err = call_err(abi::session_update_relay(
        session_id,
        &serde_json::to_vec(&json!({
            "relay_origin": http_origin,
            "device_token": tok,
        }))
        .unwrap(),
    ));
    assert_eq!(upd_err["code"], "pair_link");

    let _ = call_ok(abi::session_destroy(session_id));

    // Yield briefly so any rogue accept would have registered.
    std::thread::sleep(std::time::Duration::from_millis(50));
    assert_eq!(
        accepts.load(Ordering::SeqCst),
        0,
        "strict_https must reject http:// before any TCP connect"
    );
    sink_task.abort();
}

#[test]
fn abi_catches_panics_without_leaking_text_and_handles_cleared_relay_token_without_panicking() {
    // Calling a runtime-entering ABI function from inside an active Tokio runtime
    // triggers Tokio's nested `block_on` panic; `catch_abi` must contain it and
    // return a constant secret-free `internal_panic` envelope instead of unwinding.
    let pki = JournalPki::generate();
    let now = now_unix_secs();
    let tok = make_jwt(&pki.instance_id, now - 10, now + 3600, true, "panic-test");
    let cred = pki.credential_json(Vec::new(), Some("https://link.solstone.app"), Some(&tok));
    let sid = call_ok(abi::session_create(
        &serde_json::to_vec(&json!({
            "credential": cred,
            "mode": "relay_only",
            "strict_https_relay": true,
        }))
        .unwrap(),
    ))["session_id"]
        .as_u64()
        .unwrap();

    let rt = common::test_rt();
    let panic_err = rt.block_on(async { call_err(abi::session_connect(sid, b"{}")) });
    assert_eq!(panic_err["code"], "internal_panic");
    assert_eq!(panic_err["message"], "internal error");

    // Clearing the live relay token via `session_update_relay(..., null)` must
    // fail closed with `no_endpoint` on connect rather than panicking.
    let _ = call_ok(abi::session_update_relay(
        sid,
        &serde_json::to_vec(&json!({
            "relay_origin": "https://link.solstone.app",
            "device_token": null,
        }))
        .unwrap(),
    ));
    let cleared_err = call_err(abi::session_connect(sid, b"{}"));
    assert_eq!(cleared_err["code"], "unreachable");

    let _ = call_ok(abi::session_destroy(sid));
}
