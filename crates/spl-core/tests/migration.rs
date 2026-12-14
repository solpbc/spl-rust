// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 sol pbc

//! proto/spl2.md Legacy migration. Exercise both endpoints on the frozen bytes.
#![expect(clippy::unwrap_used, reason = "a malformed fixture fails the test")]

use serde_json::Value;
use spl_core::{ca::sha256, generation::Parents, migration::Migration};

fn bytes(value: &Value) -> Vec<u8> {
    hex::decode(value.as_str().unwrap()).unwrap()
}
fn field<const N: usize>(value: &Value) -> [u8; N] {
    bytes(value).try_into().unwrap()
}
fn corpus() -> Value {
    serde_json::from_str(include_str!("../../../conformance/bundle/spl2.json")).unwrap()
}

const LABEL: &[u8] = b"EXPERIMENTAL-solstone-spl-migrate-v2";

#[test]
fn legacy_migrate_on_both_endpoints() {
    let root = corpus();
    let f = &root["fixture"];
    let cases = root["vectors"].as_array().unwrap();
    let e = &cases.iter().find(|v| v["id"] == "legacy.migrate").unwrap()["expected"];
    let jid = field(&cases.iter().find(|v| v["id"] == "pair.direct").unwrap()["expected"]["jid"]);
    let cid = sha256(&bytes(&f["leaf"]));
    let id = field(&f["handle"]);
    let (device, request) = Migration::start(jid, cid, field(&f["nd"]));
    assert_eq!(request, field(&e["request"]));
    let mut calls = 0;
    let mut export = |label: &[u8], ctx: &[u8; 32]| {
        calls += 1;
        assert_eq!(label, LABEL);
        assert_eq!(*ctx, field(&e["context"]));
        Some(field(&f["ekdf_mig"]))
    };
    let home = Migration::receive(jid, cid, &request).unwrap();
    let (reply, theirs) = home.issue(id, field(&f["nh"]), &mut export).unwrap();
    assert_eq!(reply, field(&e["response"]));
    let (received, ours) = device.accept(&reply, export).unwrap();
    assert_eq!(calls, 2);
    assert_eq!(received, id);
    for parents in [theirs, ours] {
        assert!(parents.dev == field(&e["kdev"]) && parents.mig == field(&e["kmig"]));
    }
}

#[test]
fn all_frozen_echo_cases_check_identity_before_export() {
    let mut count = 0;
    for case in corpus()["vectors"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|v| v["operation"] == "migration_echo")
    {
        let i = &case["inputs"];
        let (attempt, _) = Migration::start(field(&i["jid"]), field(&i["cid"]), field(&i["nd"]));
        let mut called = false;
        let result = attempt.accept(&bytes(&i["response"]), |_, _| {
            called = true;
            Some([1; 32])
        });
        assert_eq!(result.is_some(), case["expected"]["valid"]);
        assert_eq!(called, result.is_some());
        count += 1;
    }
    assert_eq!(count, 4);
}

fn exchange(id: [u8; 16], home: [u8; 32], key: [u8; 32]) -> ([u8; 129], [u8; 32], Parents) {
    let (device, wire) = Migration::start([1; 16], [2; 32], [3; 32]);
    let server = Migration::receive([1; 16], [2; 32], &wire).unwrap();
    let mut context = None;
    let (reply, parents) = server
        .issue(id, home, |label, ctx| {
            assert_eq!(label, LABEL);
            context = Some(*ctx);
            Some(key)
        })
        .unwrap();
    let context = context.unwrap();
    let (handle, local) = device
        .accept(&reply, |label, ctx| {
            assert_eq!(label, LABEL);
            assert_eq!(*ctx, context);
            Some(key)
        })
        .unwrap();
    assert_eq!(id, handle);
    assert!(local.dev == parents.dev && local.mig == parents.mig);
    (reply, context, local)
}

#[test]
fn changing_handle_nonce_or_exporter_separates_both_parents() {
    let (original, context, parents) = exchange([4; 16], [5; 32], [6; 32]);
    for (reply, ctx, other) in [
        exchange([8; 16], [5; 32], [6; 32]),
        exchange([4; 16], [8; 32], [6; 32]),
    ] {
        assert_ne!(reply, original);
        assert_ne!(ctx, context);
        assert!(parents.dev != other.dev && parents.mig != other.mig);
    }
    let (reply, ctx, other) = exchange([4; 16], [5; 32], [8; 32]);
    assert_eq!(reply, original);
    assert_eq!(ctx, context);
    assert!(parents.dev != other.dev && parents.mig != other.mig);
}

#[test]
fn failures_never_return_a_generation() {
    let start = || Migration::start([1; 16], [2; 32], [3; 32]);
    let receive = |wire: &[u8]| Migration::receive([1; 16], [2; 32], wire);
    let (device, request) = start();
    for len in 0..request.len() {
        assert!(receive(&request[..len]).is_none());
    }
    let mut wrong = request;
    wrong[0] ^= 1;
    assert!(receive(&wrong).is_none());
    assert!(receive(&[request.as_slice(), &[0]].concat()).is_none());
    assert!(
        receive(&request)
            .unwrap()
            .issue([4; 16], [5; 32], |_, _| None)
            .is_none()
    );
    let (response, _, _) = exchange([4; 16], [5; 32], [6; 32]);
    assert!(device.accept(&response, |_, _| None).is_none());
    let reject = |bytes: &[u8]| assert!(start().0.accept(bytes, |_, _| unreachable!()).is_none());
    for len in 0..response.len() {
        reject(&response[..len]);
    }
    reject(&[response.as_slice(), &[0]].concat());
    for i in [0, 16, 64, 97, 128] {
        let mut wrong = response;
        wrong[i] ^= 1;
        reject(&wrong);
    }
}
