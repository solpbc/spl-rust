// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 sol pbc

//! proto/spl2.md Phone move and revocation. Production code against frozen inputs.
#![expect(
    clippy::unwrap_used,
    reason = "malformed conformance fixtures must fail the test"
)]

use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1, UnparsedPublicKey};
use serde_json::Value;
use spl_core::{
    ca::sha256,
    movement::{MoveRequest, Moved, Receipt, identity_input},
};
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
fn frozen_move_exchange_and_derivation() {
    let root = corpus();
    let cases = root["vectors"].as_array().unwrap();
    let f = &root["fixture"];
    let case = cases.iter().find(|x| x["id"] == "lineage.move").unwrap();
    let pair = cases.iter().find(|x| x["id"] == "pair.direct").unwrap();
    let e = &case["expected"];
    let request =
        MoveRequest::encode(&field(&f["op"]), &field(&f["nd"]), &bytes(&f["new_csr"])).unwrap();
    assert_eq!(request, bytes(&e["request"]));
    let original = MoveRequest::decode(&request).unwrap();
    let issued = Moved::issue(
        &original,
        field(&f["new_handle"]),
        field(&f["nh"]),
        &bytes(&f["new_leaf"]),
    )
    .unwrap();
    assert_eq!(issued.wire().unwrap(), bytes(&e["response"]));
    let moved = Moved::decode(&bytes(&e["response"])).unwrap();
    assert_eq!(sha256(moved.leaf()), field(&e["new_cid"]));
    let jid = field(&pair["expected"]["jid"]);
    let old = field(&case["inputs"]["parent_mig"]);
    let parents = moved.parents(&original, &old, &jid).unwrap();
    assert_eq!(parents.dev, field(&e["kdev"]));
    assert_eq!(parents.mig, field(&e["kmig"]));
    let mut different = bytes(&e["response"]);
    different[1] ^= 1;
    let changed = Moved::decode(&different).unwrap();
    assert!(changed.parents(&original, &old, &jid).is_none());
    assert!(Receipt::new(field(&f["handle"]), original, changed).is_none());
}

#[test]
fn frozen_replay_checks_every_byte_and_parent() {
    let root = corpus();
    let mut count = 0;
    for case in root["vectors"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|c| c["operation"] == "move_retry")
    {
        let i = &case["inputs"];
        let parent = field(&root["fixture"]["handle"]);
        let original = MoveRequest::decode(&bytes(&i["original"])).unwrap();
        let reply = Moved::decode(&bytes(&i["cached"])).unwrap();
        let cache = Receipt::new(parent, original.clone(), reply).unwrap();
        let retry = MoveRequest::decode(&bytes(&i["retry"])).unwrap();
        let actual = cache.response_for(parent, &retry).and_then(Moved::wire);
        assert_eq!(actual.is_some(), case["expected"]["result"] == "replay");
        if let Some(actual) = actual {
            assert_eq!(actual, bytes(&case["expected"]["response"]));
        }
        let mut other = parent;
        other[0] ^= 1;
        assert!(cache.response_for(other, &original).is_none());
        assert!(cache.protected_wires(other).is_none());
        let (request, response) = cache.protected_wires(parent).unwrap();
        assert!(request == bytes(&i["original"]) && response == bytes(&i["cached"]));
        let restored = Receipt::new(
            parent,
            MoveRequest::decode(&request).unwrap(),
            Moved::decode(&response).unwrap(),
        )
        .unwrap();
        assert!(
            restored
                .response_for(parent, &original)
                .and_then(Moved::wire)
                .is_some_and(|wire| wire == response)
        );
        let mut wrong = original.wire().unwrap();
        wrong[51] ^= 1;
        assert!(
            cache
                .response_for(parent, &MoveRequest::decode(&wrong).unwrap())
                .is_none()
        );
        count += 1;
    }
    assert_eq!(count, 3);
}

#[test]
fn frozen_identity_signature_binds_predecessor_and_session() {
    let root = corpus();
    let mut checked = 0;
    for case in root["vectors"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|c| c["operation"] == "move_identity")
    {
        let i = &case["inputs"];
        let input = identity_input(&field(&i["cb"]), &field(&i["handle"])).unwrap();
        let spki = bytes(&i["spki"]);
        let ([], key) = SubjectPublicKeyInfo::from_der(&spki).unwrap() else {
            unreachable!()
        };
        let wire = bytes(&i["wire"]);
        let valid = matches!(wire.as_slice(),[0x33,high,low,sig @ ..] if u16::from_be_bytes([*high,*low]) as usize == sig.len() &&
            UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1,key.subject_public_key.data.as_ref()).verify(&input,sig).is_ok());
        assert_eq!(valid, case["expected"]["send_move"]);
        checked += 1;
    }
    assert_eq!(checked, 8);
}

#[test]
fn exact_nonempty_fields_and_u16_limits() {
    let max = vec![1; 65535];
    let request = MoveRequest::encode(&[0; 16], &[1; 32], &max).unwrap();
    let original = MoveRequest::decode(&request).unwrap();
    assert_eq!(original.csr(), max);
    let response = Moved::issue(&original, [2; 16], [3; 32], &max)
        .unwrap()
        .wire()
        .unwrap();
    assert_eq!(Moved::decode(&response).unwrap().leaf(), max);
    for invalid in [vec![], vec![0; 65536]] {
        assert!(MoveRequest::encode(&[0; 16], &[1; 32], &invalid).is_none());
        assert!(Moved::issue(&original, [2; 16], [3; 32], &invalid).is_none());
    }
    for mut wire in [request, response] {
        let prefix = if wire[0] == 0x31 { 51 } else { 67 };
        for n in (0..=prefix).chain([wire.len() - 1]) {
            assert!(
                MoveRequest::decode(&wire[..n]).is_none() && Moved::decode(&wire[..n]).is_none()
            );
        }
        wire.push(1);
        assert!(MoveRequest::decode(&wire).is_none() && Moved::decode(&wire).is_none());
        wire.pop();
        wire[0] = 0x33;
        assert!(MoveRequest::decode(&wire).is_none() && Moved::decode(&wire).is_none());
    }
}
