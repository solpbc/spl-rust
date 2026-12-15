// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 sol pbc

//! SPL/2 Pairing links and window, through the production paste boundary.
#![expect(clippy::unwrap_used, reason = "synthetic fixtures must decode")]
use serde_json::Value;
use spl_core::{
    crockford,
    pairing::{Hello, Secret, Version},
    pairlink::{
        self, DEFAULT_RELAY_ORIGIN,
        v2::{Route, canonical_origin, encode, parse},
    },
};
use std::{net::Ipv4Addr, sync::Arc};

fn bytes(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap()).unwrap()
}

#[test]
fn frozen_links_through_writer_paste_and_hello() {
    let root: Value =
        serde_json::from_str(include_str!("../../../conformance/bundle/spl2.json")).unwrap();
    let vectors = root["vectors"].as_array().unwrap();
    let mut kinds = std::collections::BTreeSet::new();
    for case in vectors.iter().filter(|v| v["operation"] == "parse_link") {
        let wire = bytes(&case["inputs"]["wire"]);
        let text = crockford::encode(&wire);
        let expected = &case["expected"];
        let version = wire[0];
        let route = match expected["route"].as_str().unwrap() {
            "reject" => {
                assert!(parse(&text).is_none(), "{}", case["id"]);
                continue;
            }
            "direct" => Route::Direct {
                addresses: expected["candidates"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|v| v.as_str().unwrap().parse().unwrap())
                    .collect(),
                port: u16::try_from(expected["port"].as_u64().unwrap()).unwrap(),
            },
            "relay" => Route::Relay(expected["origin"].as_str().unwrap().to_owned()),
            _ => unreachable!(),
        };
        kinds.insert(version);
        let window = bytes(&expected["w"]).try_into().unwrap();
        let secret = bytes(&expected["psec"]).try_into().unwrap();
        let fragment = encode(&route, window, &secret).unwrap();
        // Keep the full pairing material out of assertion diagnostics.
        assert!(fragment.expose().eq(text.as_str()));
        let pair = vectors
            .iter()
            .find(|v| v["operation"] == "pair" && v["inputs"]["version"] == version)
            .unwrap();
        let cb = bytes(&root["fixture"]["cb"]).try_into().unwrap();
        let aliases = text.to_lowercase().replace('0', "o").replace('1', "l");
        for pasted in [format!("https://go.solstone.app/p#{text}"), aliases, text] {
            let parsed = parse(&pasted).unwrap();
            assert!(parsed.route() == &route && parsed.window() == window);
            let (_, hello) = parsed.begin(cb).unwrap();
            assert!(
                hello
                    .as_slice()
                    .eq(bytes(&pair["expected"]["hello"]).as_slice())
            );
        }
    }
    assert_eq!(kinds, [7, 8].into());
}

#[test]
fn binding_and_window_are_not_interchangeable() {
    let route = Route::Direct {
        addresses: vec![Ipv4Addr::LOCALHOST, Ipv4Addr::new(192, 0, 2, 9)],
        port: 65535,
    };
    let base = encode(&route, [2; 16], &[3; 32]).unwrap();
    let invitation = parse(base.expose()).unwrap();
    let (_, first) = invitation.begin([4; 32]).unwrap();
    let (_, next) = invitation.begin([5; 32]).unwrap();
    let secret = Arc::new(Secret::new([3; 32]));
    assert!(Hello::verify(Version::Direct, [2; 16], &secret, [5; 32], &next).is_some());
    assert!(Hello::verify(Version::Direct, [2; 16], &secret, [4; 32], &next).is_none());
    for (w, s) in [(1, 3), (2, 1)] {
        let changed = encode(&route, [w; 16], &[s; 32]).unwrap();
        let (_, hello) = parse(changed.expose()).unwrap().begin([4; 32]).unwrap();
        assert_eq!(hello[1..17], [w; 16]);
        assert_eq!(first[17..] == hello[17..], s == 3);
        assert!(
            Hello::verify(
                Version::Direct,
                [w; 16],
                &Arc::new(Secret::new([s; 32])),
                [4; 32],
                &hello
            )
            .is_some()
        );
    }
}

#[test]
fn no_legacy_interpretation_or_partial_direct_result() {
    for mut wire in [
        vec![4, 1, 127, 0, 0, 1, 0, 1],
        vec![5, 1, 1, 0, 1, 127, 0, 0, 1],
        vec![6],
    ] {
        if wire[0] == 6 {
            wire.extend([1; 25]);
            wire.push(0);
        } else {
            wire.extend([2; 32]);
        }
        assert!(pairlink::parse_blob(&wire).is_ok());
        assert!(parse(&crockford::encode(&wire)).is_none());
    }
    for count in [0u8, 1, 4, 5] {
        let mut wire = vec![7, 1, count, 0, 1];
        for n in 0..count {
            wire.extend([192, 0, 2, n]);
        }
        wire.extend([7; 48]);
        let read = |raw: &[u8]| parse(&crockford::encode(raw));
        if count == 0 || count > 4 {
            assert!(read(&wire).is_none());
            continue;
        }
        assert!(read(&wire).is_some());
        for (index, bad) in [
            (1, 2),
            (4, 0),
            (5, 0),
            (5 + 4 * (usize::from(count) - 1), 224),
        ] {
            let mut changed = wire.clone();
            changed[index] = bad;
            assert!(read(&changed).is_none());
        }
        for n in 0..wire.len() {
            assert!(read(&wire[..n]).is_none());
        }
        wire.push(0);
        assert!(read(&wire).is_none());
    }
}

#[test]
fn exact_envelope_and_selector() {
    let fragment = encode(
        &Route::Relay(DEFAULT_RELAY_ORIGIN.to_owned()),
        [0; 16],
        &[0; 32],
    )
    .unwrap();
    let raw = fragment.expose();
    for bad in [
        format!("https://example.org/p#{raw}"),
        format!("{raw}#"),
        format!("{raw}0"),
        format!("{raw}!"),
    ] {
        assert!(parse(&bad).is_none());
    }
    let mut padded = encode(&Route::Relay("https://a".to_owned()), [0; 16], &[0; 32])
        .unwrap()
        .expose()
        .to_owned();
    padded.pop();
    padded.push('Z');
    assert!(parse(&padded).is_none());
    for good in [
        "https://192.0.2.4:1",
        "https://example.org:65535",
        "https://[::1]",
    ] {
        assert!(canonical_origin(good));
    }
    for bad in [
        "http://localhost",
        "https://127.1",
        "https://127.0.01.1",
        "https://0x7f000001",
        "https://relay:443",
        "https://relay:+1",
        "https://relay:65536",
        "https://[0::1]",
        "https://user@relay",
        "https://relay:0",
        "https://relay/",
        "https://a..b",
        "https://-a.com",
        "https://a-.com",
    ] {
        assert!(!canonical_origin(bad), "{bad}");
    }
    for n in [255usize, 256] {
        let origin = format!(
            "https://{}{}",
            format!("{}.", "a".repeat(61)).repeat(3),
            "b".repeat(n - 8 - 186)
        );
        assert!(canonical_origin(&origin));
        let jid = hex::decode(JID.replace('-', ""))
            .unwrap()
            .try_into()
            .unwrap();
        let host = origin.strip_prefix("https://").unwrap();
        let wire = bundle(
            &origin,
            HEADER,
            &CLAIMS.replace("link.solstone.app", host),
            "",
        );
        let token = std::str::from_utf8(&wire[5 + n..wire.len() - 8]).unwrap();
        let access = pairlink::v2::RelayBundle::new(&origin, jid, token, 40, 30);
        assert_eq!(access.is_some(), n == 255);
        let route = Route::Relay(origin);
        let link = encode(&route, [1; 16], &[2; 32]);
        if n == 255 {
            let text = link.unwrap();
            assert_eq!(crockford::decode(text.expose()).unwrap()[49], 255);
            assert!(parse(text.expose()).unwrap().route() == &route);
        } else {
            assert!(link.is_none());
        }
    }
}

#[test]
fn writer_rejects_invalid_routes_before_emitting_a_fragment() {
    let ip = Ipv4Addr::LOCALHOST;
    for (addresses, port) in [
        (vec![], 1),
        (vec![ip; 5], 1),
        (vec![ip], 0),
        (vec![ip, Ipv4Addr::UNSPECIFIED, ip], 1),
    ] {
        assert!(encode(&Route::Direct { addresses, port }, [1; 16], &[2; 32]).is_none());
    }
    for origin in [
        "https://xn--0.example",
        "http://example.com",
        "https://example.com:443",
    ] {
        assert!(encode(&Route::Relay(origin.to_owned()), [1; 16], &[2; 32]).is_none());
        let mut wire = vec![8];
        wire.extend([1; 48]);
        wire.push(u8::try_from(origin.len()).unwrap());
        wire.extend(origin.as_bytes());
        assert!(parse(&crockford::encode(&wire)).is_none());
    }
}

const JID: &str = "5620bab1-476a-88df-93d4-f4f525b991dd";
const HEADER: &str = r#"{"typ":"JWT","alg":"EdDSA","kid":"018bcfe5-6800-7000-8000-000000000002"}"#;
const CLAIMS: &str = r#"{"iss":"link.solstone.app","sub":"instance:5620bab1-476a-88df-93d4-f4f525b991dd","aud":"spl-relay","scope":"session.dial","ver":2,"instance_id":"5620bab1-476a-88df-93d4-f4f525b991dd","iat":20,"exp":40,"jti":"018bcfe5-6800-7000-8000-000000000001"}"#;

fn bundle(origin: &str, header: &str, claims: &str, end: &str) -> Vec<u8> {
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD as B64};
    let token = format!(
        "{}.{}.{}{end}",
        B64.encode(header),
        B64.encode(claims),
        B64.encode([0; 64])
    );
    let mut wire = vec![2];
    for s in [origin, token.as_str()] {
        wire.extend(u16::try_from(s.len()).unwrap().to_be_bytes());
        wire.extend(s.as_bytes());
    }
    wire.extend(40u64.to_be_bytes());
    wire
}

#[test]
fn supplied_access_requires_the_selected_origin_identity_and_freshness() {
    use pairlink::v2::Access;
    let origin = DEFAULT_RELAY_ORIGIN;
    let relay = Route::Relay(origin.to_owned());
    let direct = Route::Direct {
        addresses: vec![Ipv4Addr::LOCALHOST],
        port: 1,
    };
    let other = "https://relay.example";
    let good = bundle(origin, HEADER, CLAIMS, "");
    for route in [&relay, &direct] {
        let access = Access::decode(&good, route, JID, 30).unwrap();
        assert_eq!(access.origin(), origin);
        assert!(access.bearer(origin, 39).is_some());
        assert!(access.bearer(other, 39).is_none());
        assert!(access.bearer(origin, 40).is_none());
        assert!(Access::decode(&good, route, JID, 40).is_none());
        assert!(Access::decode(&good, route, "other", 30).is_none());
        for bad in ["http://link.solstone.app", "https://link.solstone.app/"] {
            assert!(Access::decode(&bundle(bad, HEADER, CLAIMS, ""), route, JID, 30).is_none());
        }
    }
    assert!(Access::decode(&good, &Route::Relay(other.to_owned()), JID, 30).is_none());
    let reject = |wire: &[u8]| assert!(Access::decode(wire, &relay, JID, 30).is_none());
    for end in ["=", ".more", "a"] {
        reject(&bundle(origin, HEADER, CLAIMS, end));
    }
    for (i, b) in good.iter().enumerate() {
        if i == 0 || i == 2 || i == good.len() - 1 {
            let mut damaged = good.clone();
            damaged[i] = *b ^ 1;
            reject(&damaged);
        }
        reject(&good[..i]);
    }
    let mut extra = good;
    extra.push(0);
    reject(&extra);
    for (from, to) in [
        ("EdDSA", "none"),
        ("JWT", "JWS"),
        ("7000", "4000"),
        ("{", r#"{"typ":"JWT","#),
        ("{", r#"{"other":1,"#),
    ] {
        reject(&bundle(origin, &HEADER.replace(from, to), CLAIMS, ""));
    }
    for (from, to) in [
        ("link.solstone.app", "relay.example"),
        ("instance:", "other:"),
        ("spl-relay", "other"),
        ("session.dial", "session.listen"),
        ("7000", "4000"),
        ("8000", "1000"),
        (":20,", ":40,"),
        (":20,", ":20.0,"),
        (":2,", ":2.0,"),
        (":2,", ":1,"),
        (":40,", ":41,"),
        ("instance_id", "name"),
        (r#""instance_id":"5"#, r#""instance_id":"6"#),
        ("{", r#"{"ver":2,"#),
        ("{", r#"{"other":1,"#),
    ] {
        reject(&bundle(origin, HEADER, &CLAIMS.replace(from, to), ""));
    }
}

// SPL/2 Pairing transcript, relay_bundle inside PAIR_HOME.
#[test]
fn home_bundle_matches_the_independent_client_fixture_and_current_destination() {
    use pairlink::v2::{Access, RelayBundle};
    let jid: [u8; 16] = hex::decode(JID.replace('-', ""))
        .unwrap()
        .try_into()
        .unwrap();
    for (origin, host) in [
        (DEFAULT_RELAY_ORIGIN, "link.solstone.app"),
        ("https://relay.example:7443", "relay.example"),
    ] {
        let expected = bundle(
            origin,
            HEADER,
            &CLAIMS.replace("link.solstone.app", host),
            "",
        );
        let token = std::str::from_utf8(&expected[5 + origin.len()..expected.len() - 8]).unwrap();
        let make = |exp, now| RelayBundle::new(origin, jid, token, exp, now);
        let access = make(40, 30).unwrap();
        let wire = access.wire(origin, jid, 39).unwrap();
        assert!(wire.eq(expected.as_slice()));
        let route = Route::Relay(origin.to_owned());
        assert!(Access::decode(wire, &route, JID, 39).is_some());
        assert!(access.wire(origin, jid, 40).is_none());
        assert!(
            access
                .wire(&format!("https://{host}:8443"), jid, 30)
                .is_none()
        );
        let mut other = jid;
        other[0] ^= 1;
        assert!(access.wire(origin, other, 30).is_none());
        assert!(RelayBundle::new(origin, other, token, 40, 30).is_none());
        assert!(RelayBundle::new("https://other.example", jid, token, 40, 30).is_none());
        assert!(make(39, 30).is_none());
        assert!(make(40, 40).is_none());
    }
}

#[test]
fn home_bundle_checks_both_fields_and_the_whole_vector_before_copying() {
    use pairlink::v2::RelayBundle;
    let origin = DEFAULT_RELAY_ORIGIN;
    let jid: [u8; 16] = hex::decode(JID.replace('-', ""))
        .unwrap()
        .try_into()
        .unwrap();
    let make = |padding| {
        let padded = format!("{}{}", " ".repeat(padding), CLAIMS);
        let expected = bundle(origin, HEADER, &padded, "");
        let token = std::str::from_utf8(&expected[5 + origin.len()..expected.len() - 8]).unwrap();
        (expected.len(), RelayBundle::new(origin, jid, token, 40, 30))
    };
    // Whitespace before a JSON object changes length without changing claims.
    let limit = usize::from(u16::MAX);
    let padding = (limit - make(0).0) * 3 / 4;
    let (small, fitting) = make(padding - 2);
    let (large, excess) = make(padding + 2);
    assert!(small <= limit && fitting.is_some());
    assert!(large > limit && excess.is_none());
    assert!(RelayBundle::new(origin, jid, &"a".repeat(limit + 1), 40, 30).is_none());
}
