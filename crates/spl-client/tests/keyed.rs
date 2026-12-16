// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 sol pbc

//! Native intake and display, proto/spl2.md, Pairing links and window,
//! `PAIR_HOME` and local mark approval.

#![expect(clippy::unwrap_used, reason = "test fixtures and fixed ABI envelopes")]

mod common;

use common::{JournalPki, call_err, call_ok, encode_v04_link, encode_v05_link, encode_v06_link};
use rcgen::{CertificateParams, KeyPair};
use spl_client::{
    abi,
    keyed::{comparison, invitation},
};
use spl_core::{
    ca, crockford,
    mark::mark_from_jid,
    pairlink::v2::{Route, encode},
};

fn rejects(input: &[u8]) {
    let refusal = invitation(b"");
    assert_eq!(call_err(invitation(b""))["code"], "invalid_input");
    assert!(invitation(input).as_slice().eq(refusal.as_slice()));
}

#[test]
fn only_the_route_crosses_the_boundary() {
    let route = Route::Direct {
        addresses: vec![[10, 0, 0, 1].into(), [192, 168, 1, 2].into()],
        port: 7657,
    };
    let link = encode(&route, [1; 16], &[2; 32]).unwrap();
    let text = link.expose();
    assert_eq!(call_ok(invitation(text.as_bytes())), "direct");
    let alias = text
        .to_ascii_lowercase()
        .replace('0', "o")
        .replace('1', "l");
    assert_eq!(
        call_ok(invitation(
            format!("https://go.solstone.app/p#-{alias}").as_bytes()
        )),
        "direct"
    );
    for prefix in [
        "#",
        "https://go.solstone.app/p?#",
        "http://go.solstone.app/p#",
        "https://example.org/p#",
        "solstone://pair#",
    ] {
        rejects(format!("{prefix}{text}").as_bytes());
    }
    rejects(&[0xff]);
    let wire = crockford::decode(text).unwrap();
    for (offset, value) in [(9, 224), (2, 1)] {
        let mut bad = wire.clone();
        bad[offset] = value;
        rejects(crockford::encode(&bad).as_bytes());
    }
    let mut zero = wire;
    zero[3..5].fill(0);
    rejects(crockford::encode(&zero).as_bytes());
}

#[test]
fn maximum_selector_and_raw_paste_limits_are_independent() {
    let origin = format!(
        "https://{}{}",
        format!("{}.", "a".repeat(61)).repeat(3),
        "b".repeat(61)
    );
    assert_eq!(origin.len(), 255);
    let link = encode(&Route::Relay(origin), [1; 16], &[2; 32]).unwrap();
    let bare = link.expose();
    let url = format!("https://go.solstone.app/p#{bare}");
    assert_eq!(url.len(), 514);
    for input in [bare, &url] {
        assert_eq!(call_ok(invitation(input.as_bytes())), "relay");
    }
    let full = format!("{}{}", url, "-".repeat(1024 - url.len()));
    assert_eq!(call_ok(invitation(full.as_bytes())), "relay");
    rejects(format!("{full}-").as_bytes());
    let mut wire = crockford::decode(bare).unwrap();
    wire[49] -= 1;
    rejects(crockford::encode(&wire).as_bytes());
    wire[49] += 1;
    wire.remove(54); // https -> http
    wire[49] -= 1;
    rejects(crockford::encode(&wire).as_bytes());
}

#[test]
fn no_cross_protocol_acceptance() {
    let addr = [10, 0, 0, 1];
    let pin = [3; 16];
    for old in [
        encode_v04_link(addr, 7657, [1; 16], &pin),
        encode_v05_link(&[addr], 7657, [1; 16], &pin),
        encode_v06_link([1; 8], &pin, None),
    ] {
        let request = serde_json::json!({"link":old}).to_string();
        assert_eq!(
            common::parse_env(&abi::parse_pair_link(request.as_bytes()))["ok"],
            true
        );
        rejects(old.as_bytes());
    }
    for route in [
        Route::Direct {
            addresses: vec![addr.into()],
            port: 7657,
        },
        Route::Relay("https://link.solstone.app".into()),
    ] {
        let link = encode(&route, [1; 16], &[2; 32]).unwrap();
        let request = serde_json::json!({"link":link.expose()}).to_string();
        assert_eq!(
            common::parse_env(&abi::parse_pair_link(request.as_bytes()))["ok"],
            false
        );
    }
}

#[test]
fn render_only_the_locally_verified_mark() {
    let home = JournalPki::generate();
    let ca = home.ca_der.as_ref();
    let device = KeyPair::generate().unwrap();
    let cert = CertificateParams::new(Vec::<String>::new())
        .unwrap()
        .signed_by(&device, &home.ca_cert, &home.ca_key)
        .unwrap();
    let leaf = cert.der().as_ref();
    let spki = device.public_key_der();
    let leaf_digest = ca::sha256(leaf);
    let jid = home.instance_id.as_str();
    let rendered = call_ok(comparison(ca, leaf, &spki, jid, &leaf_digest));
    let expected = mark_from_jid(jid).unwrap().to_render_spec();
    assert_eq!(rendered, serde_json::to_value(expected).unwrap());

    let other = JournalPki::generate();
    let refusal = comparison(&[], &[], &[], "", &[0; 32]);
    assert_eq!(common::parse_env(&refusal)["ok"], false);
    let damage = |der: &[u8]| {
        let mut bytes = der.to_vec();
        *bytes.last_mut().unwrap() ^= 1;
        bytes
    };
    let bad_leaf = damage(leaf);
    for bad in [
        comparison(ca, leaf, &spki, &other.instance_id, &leaf_digest),
        comparison(ca, leaf, &spki, jid, &[0; 32]),
        comparison(
            ca,
            leaf,
            &KeyPair::generate().unwrap().public_key_der(),
            jid,
            &leaf_digest,
        ),
        comparison(ca, ca, &home.ca_key.public_key_der(), jid, &ca::sha256(ca)),
        comparison(&other.ca_der, leaf, &spki, &other.instance_id, &leaf_digest),
        comparison(&damage(ca), leaf, &spki, jid, &leaf_digest),
        comparison(ca, &bad_leaf, &spki, jid, &ca::sha256(&bad_leaf)),
        comparison(&ca[..ca.len() - 1], leaf, &spki, jid, &leaf_digest),
    ] {
        assert!(bad.as_slice().eq(refusal.as_slice()));
    }
}
