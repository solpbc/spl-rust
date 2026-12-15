// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 sol pbc

use super::*;
use crate::keyed::tests::{closed, compressed_ca, server};
use rcgen::{CertificateParams, KeyPair};
use rustls::{SignatureScheme, crypto::aws_lc_rs::default_provider, pki_types::PrivatePkcs8KeyDer};
use serde_json::Value;
use spl_core::{
    pairing::{Hello, Secret, Version},
    pairlink::v2::{encode, parse},
    relay_window::jid_from_spki,
};
use std::{sync::Arc, time::Duration};
use tokio::io::duplex;

pub(super) const W: [u8; 16] = [33; 16];
pub(super) const KEY: [u8; 32] = [89; 32];
pub(super) const ID: [u8; 16] = [52; 16];
pub(super) fn direct() -> Route {
    Route::Direct {
        addresses: vec![[192, 168, 0, 2].into()],
        port: 443,
    }
}
fn bytes(text: &Value) -> Vec<u8> {
    let hex = text.as_str().unwrap();
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}
#[test]
fn published_home_frames() {
    let corpus: Value =
        serde_json::from_str(include_str!("../../../../../conformance/bundle/spl2.json")).unwrap();
    let fixture = &corpus["fixture"];
    let mut seen = vec![];
    for v in corpus["vectors"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|x| x["operation"] == "pair")
    {
        let (version, route, expires) = match v["inputs"]["version"].as_u64().unwrap() {
            7 => (Version::Direct, direct(), None),
            8 => (
                Version::Relay,
                Route::Relay("https://relay.example".into()),
                Some(2_051_222_400),
            ),
            _ => unreachable!(),
        };
        seen.push(version as u8);
        let secret = Arc::new(Secret::new(bytes(&fixture["psec"]).try_into().unwrap()));
        let (pending, _) = Pending::begin(
            version,
            bytes(&fixture["w"]).try_into().unwrap(),
            secret,
            bytes(&fixture["cb"]).try_into().unwrap(),
        )
        .unwrap();
        let result = verify(
            pending,
            &bytes(&v["expected"]["home"]),
            &route,
            1_700_000_001,
        )
        .unwrap();
        assert_eq!(result.journal.jid.as_slice(), bytes(&v["expected"]["jid"]));
        assert_eq!(result.ca, bytes(&fixture["ca"]));
        assert_eq!(result.relay.as_ref().map(Access::expires), expires);
    }
    assert_eq!(seen, [7, 8]);
}

fn response(case: &str, hello: Hello, key: &KeyPair) -> (Vec<u8>, Vec<u8>) {
    let signer = default_provider()
        .key_provider
        .load_private_key(PrivatePkcs8KeyDer::from(key.serialize_der()).into())
        .unwrap()
        .choose_scheme(&[SignatureScheme::ECDSA_NISTP256_SHA256])
        .unwrap();
    let ca = CertificateParams::default().self_signed(key).unwrap();
    let mut der = match case {
        "issuer" => {
            let mut params = CertificateParams::default();
            params
                .distinguished_name
                .push(rcgen::DnType::CommonName, "Other");
            params.signed_by(key, &ca, key).unwrap().der().to_vec()
        }
        "compressed" => compressed_ca(key).der().to_vec(),
        _ => ca.der().to_vec(),
    };
    match case {
        "self" => *der.last_mut().unwrap() ^= 1,
        "trailing" => der.push(0),
        _ => {}
    }
    let mut input = hello.identity_input().unwrap();
    if case == "window" {
        *input.last_mut().unwrap() ^= 1;
    }
    if case == "binding" {
        let n = input.len() - 19;
        input[n] ^= 1;
    }
    let mut sig = signer.sign(&input).unwrap();
    if case == "signature" {
        sig.push(0);
    }
    let bundle: &[u8] = if case == "bundle" { &[2, 0, 0] } else { &[] };
    let (mut wire, _) = hello.respond(ID, &der, &sig, bundle).unwrap();
    if case == "tag" {
        *wire.last_mut().unwrap() ^= 1;
    }
    if case == "type" {
        wire[0] = 0;
    }
    (wire, der)
}

#[tokio::test(start_paused = true)]
async fn only_a_verified_home_can_progress_on_its_own_channel() {
    let fragment = encode(&direct(), W, &KEY).unwrap();
    let invitation = Arc::new(parse(fragment.expose()).unwrap());
    let key = KeyPair::generate().unwrap();
    let secret = Arc::new(Secret::new(KEY));
    for case in [
        "cancel",
        "stall",
        "self",
        "trailing",
        "signature",
        "issuer",
        "window",
        "binding",
        "bundle",
        "tag",
        "type",
        "compressed",
        "valid",
    ] {
        let (a, b) = duplex(65536);
        let link = invitation.clone();
        let client = tokio::spawn(async move {
            pair_home(a, &link, Instant::now() + Duration::from_secs(3)).await
        });
        let mut tls = server(true).accept(b).await.unwrap();
        let cb = tls
            .get_ref()
            .1
            .export_keying_material([0; 32], b"EXPORTER-Channel-Binding", Some(&[]))
            .unwrap();
        let mut wire = [0; 49];
        tls.read_exact(&mut wire).await.unwrap();
        let hello = Hello::verify(Version::Direct, W, &secret, cb, &wire).unwrap();
        if case == "cancel" {
            client.abort();
            assert!(client.await.is_err_and(|e| e.is_cancelled()));
        } else {
            let (reply, der) = response(case, hello, &key);
            if case != "stall" {
                tls.write_all(&reply).await.unwrap();
                tls.flush().await.unwrap();
            }
            let result = client.await.unwrap();
            if matches!(case, "compressed" | "valid") {
                let verified = result.ok().unwrap();
                assert_eq!(verified.ca(), der);
                assert_eq!(verified.id(), ID);
                assert_eq!(
                    verified.jid(),
                    jid_from_spki(&key.public_key_der()).unwrap()
                );
                assert_eq!(verified.relay_expiry(), None);
                if case == "valid" {
                    assert!(verified.mark().is_ok());
                }
            } else {
                assert!(matches!(result, Err(Failure::Unavailable)), "{case}");
            }
        }
        closed(&mut tls).await;
    }
}

#[test]
fn declared_certificate_digest_is_independent_of_transcript_digest() {
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    // Synthetic openssl req -x509 -sha384 with a fresh P-256 key, discarded.
    let mut der = STANDARD
        .decode(concat!(
            "MIIBeTCCAR+gAwIBAgIURkBITlPRfEwfFLvXwFHnNSFgVb8wCgYIKoZIzj0EAwMwEjEQMA4GA1UEAwwH",
            "Rml4dHVyZTAeFw0yNjEyMTQyMzUwNDhaFw0yNzAxMTMyMzUwNDhaMBIxEDAOBgNVBAMMB0ZpeHR1cmUw",
            "WTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAAQ8E6lvr22GV9hMaB0dSBa2pRFrI9wHvXj9FLjn4E9XpqmT",
            "wEolCELGKvispaQMb2XfqCoUwaReNZ+WXNWvClqAo1MwUTAdBgNVHQ4EFgQUFcuXoPxyfeiUkfHi6mOX",
            "PNhPPAwwHwYDVR0jBBgwFoAUFcuXoPxyfeiUkfHi6mOXPNhPPAwwDwYDVR0TAQH/BAUwAwEB/zAKBggq",
            "hkjOPQQDAwNIADBFAiEAls4Pzg/WeMx7tKZHqH/F/gas7YdMIBCsGG/7r0mYmcoCIEJfiZrd//D0S4xZ",
            "p28gcj2F997Qqc7iG5alEv4/tXgc",
        ))
        .unwrap();
    let verified = Journal::from_ca(&der).unwrap();
    let (tbs, sig) = spl_core::ca::extract_tbs_and_signature(&der).unwrap();
    assert!(verified.verify(&tbs, &sig).is_none());
    let alg = spl_core::ca::signature_algorithm(&der).unwrap();
    let index = der.windows(alg.len()).rposition(|w| w == alg).unwrap() + alg.len() - 1;
    der[index] = 2;
    assert!(Journal::from_ca(&der).is_none());
}
