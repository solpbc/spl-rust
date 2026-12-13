// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 sol pbc

//! proto/spl2.md, Device and home proof and Phone move and revocation.
//! Drive production code directly from the frozen bytes.
#![expect(
    clippy::unwrap_used,
    clippy::panic,
    reason = "abort the test on malformed frozen fixtures or impossible proof outcomes"
)]

use serde_json::Value;
use spl_core::proof::{Auth, Lookup, Outcome, Pending, ProofKind, Refusal, Tombstone, Verified};

fn bundle() -> Value {
    serde_json::from_str(include_str!("../../../conformance/bundle/spl2.json")).unwrap()
}

fn bytes(value: &Value) -> Vec<u8> {
    hex::decode(value.as_str().unwrap()).unwrap()
}

fn field<const N: usize>(value: &Value) -> [u8; N] {
    bytes(value).try_into().unwrap()
}

#[test]
fn frozen_exchange() {
    let root = bundle();
    let cases = root["vectors"].as_array().unwrap();
    let keys = &cases.iter().find(|v| v["id"] == "pair.direct").unwrap()["expected"];
    let dev = field(&keys["kdev"]);
    let mig = field(&keys["kmig"]);
    let id = field(&root["fixture"]["handle"]);
    let retired = Tombstone::derive(&dev, &mig).unwrap();
    assert_eq!(retired.d, field(&keys["d2h"]));
    assert_eq!(retired.md, field(&keys["md2h"]));
    assert_eq!(retired.rt, field(&keys["rt"]));
    assert_eq!(retired.rm, field(&keys["rm"]));
    let live = Lookup::Live {
        id,
        dev: &dev,
        mig: &mig,
    };
    let mut counts = (0, 0);
    for case in cases {
        match case["operation"].as_str() {
            Some("proof") => counts.0 += 1,
            Some("check_proof") => counts.1 += 1,
            _ => continue,
        }
        let input = &case["inputs"];
        let expected = &case["expected"];
        let action = &expected["action"];
        let wire = bytes(&input["auth"]);
        let cb = field(&input["cb"]);
        let Some(auth) = Auth::decode(&wire, cb) else {
            assert_eq!(action, "close");
            continue;
        };
        let (_, kind) = auth.lookup();
        let screened = auth.screen(live);
        assert!(screened == auth.screen(Lookup::Retired(id, &retired)));
        let Ok(Verified::Live(proof)) = auth.verify(live) else {
            assert!(matches!(screened, Err(Refusal::Unknown)));
            assert_eq!(action, "unknown");
            assert!(matches!(
                Auth::decode(&wire, cb).unwrap().verify(live),
                Err(Refusal::Unknown)
            ));
            continue;
        };
        assert!(screened.is_ok());
        for index in [2, 50] {
            let mut altered = wire.clone();
            altered[index] ^= 1;
            let invalid = Auth::decode(&altered, cb).unwrap();
            assert!(matches!(invalid.screen(live), Err(Refusal::Unknown)));
            assert!(matches!(
                invalid.screen(Lookup::Retired(id, &retired)),
                Err(Refusal::Unknown)
            ));
        }
        assert!(proof.request() == (id, kind));
        let parent = match kind {
            ProofKind::Traffic => &dev,
            ProofKind::Move => &mig,
        };
        let (pending, generated) = Pending::begin(kind, id, cb, parent).unwrap();
        assert_eq!(wire, generated);
        let verdict = bytes(&input["verdict"]);
        let outcome = pending.finish(&verdict);
        if case["operation"] == "check_proof" {
            assert_eq!(action, "retry");
            assert!(outcome == Outcome::Retry);
            continue;
        }
        assert_eq!(generated, field(&expected["auth"]));
        let reply = if action == "discard" {
            let result = Auth::decode(&wire, cb)
                .unwrap()
                .verify(Lookup::Retired(id, &retired));
            let Ok(Verified::Revoked(frame)) = result else {
                panic!("expected revoked")
            };
            assert!(outcome == Outcome::Revoked(id));
            frame
        } else {
            assert!(match kind {
                ProofKind::Traffic => action == "admit" && outcome == Outcome::Traffic(id),
                ProofKind::Move => action == "move-only" && outcome == Outcome::MoveOnly(id),
            });
            proof.authorized()
        };
        assert_eq!(verdict, reply);
        assert_eq!(reply, field(&expected["verdict"]));
    }
    assert_eq!(counts, (4, 9));
}

#[test]
fn frozen_retired_rows_with_only_retained_keys() {
    let root = bundle();
    let mut checked = 0;
    for case in root["vectors"].as_array().unwrap() {
        let i = &case["inputs"];
        if case["operation"] != "home_state"
            || i["row"] != "revoked"
            || case["id"] == "state.tombstone-expired"
        {
            continue;
        }
        let k = &i["keys"];
        let keys = Tombstone {
            d: field(&k["d2h"]),
            md: field(&k["md2h"]),
            rt: field(&k["rt"]),
            rm: field(&k["rm"]),
        };
        let auth = Auth::decode(&bytes(&i["auth"]), field(&i["cb"])).unwrap();
        let result = auth.verify(Lookup::Retired(field(&i["handle"]), &keys));
        if case["id"] == "state.tombstone-bad-tag" {
            assert!(matches!(result, Err(Refusal::Unknown)));
        } else {
            let Ok(Verified::Revoked(frame)) = result else {
                panic!("expected revoked")
            };
            assert_eq!(frame, field(&case["expected"]["verdict"]));
        }
        checked += 1;
    }
    assert_eq!(checked, 9);
}

#[test]
fn reject_crossed_transcripts_and_corruption() {
    let (dev, mig, id, cb) = ([1; 32], [2; 32], [3; 16], [4; 32]);
    let keys = Tombstone::derive(&dev, &mig).unwrap();
    let live = Lookup::Live {
        id,
        dev: &dev,
        mig: &mig,
    };
    let dead = Lookup::Retired(id, &keys);
    for (kind, parent, other) in [
        (ProofKind::Traffic, &dev, &mig),
        (ProofKind::Move, &mig, &dev),
    ] {
        let begin = || Pending::begin(kind, id, cb, parent).unwrap();
        let (_, wire) = begin();
        let auth = || Auth::decode(&wire, cb).unwrap();
        for n in 0..wire.len() {
            assert!(Auth::decode(&wire[..n], cb).is_none());
        }
        assert!(Auth::decode(&[&wire[..], &[0]].concat(), cb).is_none());
        for i in 0..3 {
            let mut bad = wire;
            bad[i] ^= 2;
            assert!(Auth::decode(&bad, cb).is_none());
        }
        for row in [
            Lookup::Unknown,
            Lookup::Live {
                id: [9; 16],
                dev: &dev,
                mig: &mig,
            },
            Lookup::Retired([9; 16], &keys),
            Lookup::Live {
                id,
                dev: &mig,
                mig: &dev,
            },
        ] {
            assert!(matches!(auth().verify(row), Err(Refusal::Unknown)));
        }
        assert!(matches!(
            auth().verify(Lookup::Unavailable),
            Err(Refusal::Unavailable)
        ));
        for row in [live, dead] {
            for i in [2, 3, 18, 19, 50] {
                let mut bad = wire;
                bad[i] ^= 1;
                assert!(matches!(
                    Auth::decode(&bad, cb).unwrap().verify(row),
                    Err(Refusal::Unknown)
                ));
            }
            assert!(matches!(
                Auth::decode(&wire, [9; 32]).unwrap().verify(row),
                Err(Refusal::Unknown)
            ));
            let frame = match auth().verify(row) {
                Ok(Verified::Live(proof)) => proof.authorized(),
                Ok(Verified::Revoked(reply)) => reply,
                Err(Refusal::Unknown | Refusal::Unavailable) => {
                    panic!("expected authenticated verdict")
                }
            };
            for n in 0..frame.len() {
                assert!(begin().0.finish(&frame[..n]) == Outcome::Retry);
            }
            assert!(begin().0.finish(&[&frame[..], &[0]].concat()) == Outcome::Retry);
            for i in [0, 1, 2, 33] {
                let mut bad = frame;
                bad[i] ^= 1;
                assert!(begin().0.finish(&bad) == Outcome::Retry);
            }
            for (handle, binding, key) in [
                ([9; 16], cb, parent),
                (id, [9; 32], parent),
                (id, cb, other),
            ] {
                let (pending, _) = Pending::begin(kind, handle, binding, key).unwrap();
                assert!(pending.finish(&frame) == Outcome::Retry);
            }
        }
        for (status, reason) in [(2, Refusal::Unknown), (3, Refusal::Unavailable)] {
            let reply = reason.encode([7; 32]);
            assert_eq!(reply[..2], [2, status]);
            assert_eq!(reply[2..], [7; 32]);
            assert!(begin().0.finish(&reply) == Outcome::Retry);
        }
    }
}
