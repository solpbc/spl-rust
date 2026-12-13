// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 sol pbc

//! SPL/2 Pairing transcript and Conventions.
#![expect(clippy::unwrap_used, reason = "fail on malformed published fixtures")]

use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1, UnparsedPublicKey};
use serde_json::Value;
use spl_core::{
    ca::sha256,
    pairing::{Hello, Pending, Secret, Staged, Transcript, Version},
};
use std::sync::Arc;
use x509_parser::prelude::*;

fn bytes(value: &Value) -> Vec<u8> {
    hex::decode(value.as_str().unwrap()).unwrap()
}
fn field<const N: usize>(value: &Value) -> [u8; N] {
    bytes(value).try_into().unwrap()
}
fn corpus() -> Value {
    serde_json::from_str(include_str!("../../../conformance/bundle/spl2.json")).unwrap()
}

#[test]
fn frozen_pairings() {
    let root = corpus();
    let fixture = &root["fixture"];
    let mut seen = vec![];
    for case in root["vectors"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|c| c["operation"] == "pair")
    {
        let input = &case["inputs"];
        let expected = &case["expected"];
        let version = match input["version"].as_u64().unwrap() {
            7 => Version::Direct,
            8 => Version::Relay,
            _ => unreachable!(),
        };
        seen.push(version as u8);
        let (w, cb, id, jid) = (
            field(&fixture["w"]),
            field(&fixture["cb"]),
            field(&fixture["handle"]),
            field(&expected["jid"]),
        );
        let secret = Arc::new(Secret::new(field(&fixture["psec"])));
        let (pending, hello) = Pending::begin(version, w, secret.clone(), cb).unwrap();
        assert_eq!(hello, field(&expected["hello"]));
        let verified = Hello::verify(version, w, &secret, cb, &bytes(&expected["hello"])).unwrap();
        let message = verified.identity_input().unwrap();
        let ca = bytes(&fixture["ca"]);
        let signature = bytes(&fixture["signature"]);
        let bundle = bytes(&input["relay_bundle"]);
        let (_, cert) = X509Certificate::from_der(&ca).unwrap();
        UnparsedPublicKey::new(
            &ECDSA_P256_SHA256_ASN1,
            cert.public_key().subject_public_key.data.as_ref(),
        )
        .verify(&message, &signature)
        .unwrap();
        let (reply, server) = verified.respond(id, &ca, &signature, &bundle).unwrap();
        assert_eq!(reply, bytes(&expected["home"]));
        let client = pending.verify_home(&reply).unwrap();
        assert_eq!(client.ca, ca);
        assert_eq!(client.signature, signature);
        assert_eq!(client.identity_input, message);
        assert_eq!(client.bundle, bundle);
        assert_eq!(client.transcript.id(), id);
        let calls = std::cell::Cell::new(0);
        let export = |label: &[u8], context: &[u8; 32]| {
            calls.set(calls.get() + 1);
            assert_eq!(label, b"EXPERIMENTAL-solstone-spl-kdf-v2");
            assert_eq!(*context, field(&expected["ctx"]));
            Some(field(&fixture["ekdf"]))
        };
        let csr = bytes(&fixture["csr"]);
        let leaf = bytes(&fixture["leaf"]);
        let staged = client.transcript.stage(jid, &csr, &leaf, export).unwrap();
        assert_eq!(calls.get(), 1);
        assert_eq!(staged.commit, field(&expected["commit"]));
        let provisional = server
            .issued(jid, &csr, &leaf, export)
            .unwrap()
            .verify(&bytes(&expected["commit"]))
            .unwrap();
        assert_eq!(calls.get(), 2);
        for parents in [staged.parents, provisional] {
            assert_eq!(parents.dev, field(&expected["kdev"]));
            assert_eq!(parents.mig, field(&expected["kmig"]));
        }
    }
    assert_eq!(seen, [7, 8]);
}

#[test]
fn frozen_authenticated_invalid_bodies() {
    let root = corpus();
    let fixture = &root["fixture"];
    let mut seen = 0;
    for case in root["vectors"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|c| c["operation"] == "pair_body")
    {
        let input = &case["inputs"];
        let (device, hello) = Pending::begin(
            Version::Relay,
            field(&fixture["w"]),
            Arc::new(Secret::new(field(&fixture["psec"]))),
            field(&input["cb"]),
        )
        .unwrap();
        assert_eq!(hello[17..], bytes(&input["tag_c"]));
        let body = bytes(&input["body"]);
        let wire = [
            &[0x12][..],
            &(body.len() as u16).to_be_bytes(),
            &body,
            &bytes(&input["tag_h"]),
        ]
        .concat();
        assert_eq!(
            device.verify_home(&wire).is_some(),
            case["expected"]["valid"]
        );
        seen += 1;
    }
    assert_eq!(seen, 5);
}

fn attempt(version: Version) -> (Pending, Hello) {
    let key = Arc::new(Secret::new([1; 32]));
    let (pending, frame) = Pending::begin(version, [2; 16], key.clone(), [3; 32]).unwrap();
    let hello = Hello::verify(version, [2; 16], &key, [3; 32], &frame).unwrap();
    (pending, hello)
}

#[test]
fn authenticate_exact_hello_and_home_before_accepting_fields() {
    let version = Version::Direct;
    let secret = Arc::new(Secret::new([1; 32]));
    let (_, hello) = Pending::begin(version, [2; 16], secret.clone(), [3; 32]).unwrap();
    for (ver, w, key, cb) in [
        (Version::Relay, [2; 16], secret.clone(), [3; 32]),
        (version, [0; 16], secret.clone(), [3; 32]),
        (version, [2; 16], Arc::new(Secret::new([0; 32])), [3; 32]),
        (version, [2; 16], secret.clone(), [0; 32]),
    ] {
        assert!(Hello::verify(ver, w, &key, cb, &hello).is_none());
    }
    for index in 0..hello.len() {
        let mut bad = hello;
        bad[index] ^= 1;
        assert!(Hello::verify(version, [2; 16], &secret, [3; 32], &bad).is_none());
        assert!(Hello::verify(version, [2; 16], &secret, [3; 32], &hello[..index]).is_none());
    }
    assert!(
        Hello::verify(
            version,
            [2; 16],
            &secret,
            [3; 32],
            &[hello.as_slice(), &[0]].concat()
        )
        .is_none()
    );
    let (pending, verified) = attempt(version);
    let (mut reply, _) = verified.respond([4; 16], b"ca", b"sig", b"relay").unwrap();
    assert_eq!(pending.verify_home(&reply).unwrap().bundle, b"relay");
    for index in 0..reply.len() {
        let mut bad = reply.clone();
        bad[index] ^= 1;
        assert!(attempt(version).0.verify_home(&bad).is_none());
        assert!(attempt(version).0.verify_home(&reply[..index]).is_none());
    }
    reply.push(0);
    assert!(attempt(version).0.verify_home(&reply).is_none());
    assert!(
        attempt(Version::Relay)
            .1
            .respond([4; 16], b"ca", b"sig", &[])
            .is_none()
    );
}

fn transcripts(id: u8, ca: u8) -> (Transcript, Transcript) {
    let (pending, hello) = attempt(Version::Direct);
    let (frame, home) = hello.respond([id; 16], &[ca], &[2], &[]).unwrap();
    (pending.verify_home(&frame).unwrap().transcript, home)
}

fn staged(parts: [u8; 6]) -> Staged {
    transcripts(parts[0], parts[1])
        .0
        .stage([parts[2]; 16], &[parts[3]], &[parts[4]], |_, ctx| {
            let mut out = sha256(ctx);
            out[0] ^= parts[5];
            Some(out)
        })
        .unwrap()
}

#[test]
fn no_cross_commit_even_when_only_exporter_output_changes() {
    let issue = || {
        transcripts(4, 4)
            .1
            .issued([4; 16], &[4], &[4], |_, ctx| {
                let mut out = sha256(ctx);
                out[0] ^= 4;
                Some(out)
            })
            .unwrap()
    };
    let valid = staged([4; 6]).commit;
    let baseline = issue().verify(&valid).unwrap();
    for change in 0..6 {
        let mut fields = [4; 6];
        fields[change] = 5;
        let other = staged(fields);
        assert_ne!(other.parents.dev, baseline.dev);
        assert_ne!(other.parents.mig, baseline.mig);
        assert!(issue().verify(&other.commit).is_none());
    }
    for index in [0, 1, 32] {
        let mut bad = valid;
        bad[index] ^= 1;
        assert!(issue().verify(&bad).is_none());
    }
    assert!(issue().verify(&valid[..32]).is_none());
    assert!(issue().verify(&[valid.as_slice(), &[0]].concat()).is_none());
    assert!(
        transcripts(4, 4)
            .1
            .issued([4; 16], &[4], &[4], |_, _| None)
            .is_none()
    );
}

#[test]
fn body_and_csr_boundaries_are_independent() {
    let version = Version::Direct;
    let (pending, hello) = attempt(version);
    let (wire, home) = hello
        .respond([0; 16], &[1], &[2], &vec![3; 65535 - 24])
        .unwrap();
    assert_eq!(wire.len(), 65535 + 35);
    let _peer = pending.verify_home(&wire).unwrap();
    assert!(
        attempt(version)
            .1
            .respond([0; 16], &[1], &[2], &vec![3; 65536 - 24])
            .is_none()
    );
    assert!(
        home.issued([1; 16], &vec![3; 65535], &[2], |_, _| Some([1; 32]))
            .is_some()
    );
    for invalid in [vec![], vec![3; 65536]] {
        assert!(
            transcripts(4, 4)
                .1
                .issued([1; 16], &invalid, &[2], |_, _| unreachable!())
                .is_none()
        );
    }
}

#[test]
fn reject_missing_der_before_export_or_reply() {
    for (ca, signature) in [(b"ca".as_slice(), b"".as_slice()), (b"", b"sig")] {
        assert!(
            attempt(Version::Direct)
                .1
                .respond([4; 16], ca, signature, &[])
                .is_none()
        );
    }
    let (device, home) = transcripts(4, 4);
    assert!(
        device
            .stage([4; 16], &[4], &[], |_, _| unreachable!())
            .is_none()
    );
    assert!(
        home.issued([4; 16], &[4], &[], |_, _| unreachable!())
            .is_none()
    );
}
