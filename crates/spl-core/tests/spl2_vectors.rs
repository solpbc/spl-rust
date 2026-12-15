// SPDX-License-Identifier: AGPL-3.0-only
//! Conformance to the draft SPL/2 wire contract, entirely outside product entry points.
#![expect(
    clippy::unwrap_used,
    clippy::panic,
    reason = "this integration test stops on invalid fixture data or an unexpected peer exchange"
)]
use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1, UnparsedPublicKey};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use serde_json::{Value as J, json};
use sha2::{Digest, Sha256};
use spl_core::{mark::mark_from_jid, relay_window::jid_from_spki};
use std::collections::BTreeMap;
use x509_parser::prelude::*;

type Bytes = Vec<u8>;
type Keys = BTreeMap<String, Bytes>;

fn b(j: &J, name: &str) -> Bytes {
    hex::decode(j[name].as_str().unwrap()).unwrap()
}
fn fields(parts: &[&[u8]]) -> Bytes {
    let mut out = vec![];
    for part in parts {
        out.extend(u16::try_from(part.len()).unwrap().to_be_bytes());
        out.extend(*part);
    }
    out
}
fn h(data: &[u8]) -> Bytes {
    Sha256::digest(data).to_vec()
}
fn mac(k: &[u8], data: &[u8]) -> Bytes {
    let mut h = Hmac::<Sha256>::new_from_slice(k).unwrap();
    h.update(data);
    h.finalize().into_bytes().to_vec()
}
fn extract(salt: &[u8], input: &[u8]) -> Bytes {
    Hkdf::<Sha256>::extract(Some(salt), input).0.to_vec()
}
fn expand(prk: &[u8], info: &[u8]) -> Bytes {
    let mut result = vec![0; 32];
    Hkdf::<Sha256>::from_prk(prk)
        .unwrap()
        .expand(info, &mut result)
        .unwrap();
    result
}
fn framed(tag: u8, args: &[&[u8]]) -> Bytes {
    [&[tag][..], &args.concat()].concat()
}
fn object(items: &[(&str, Bytes)]) -> J {
    let mut j = json!({});
    for (name, value) in items {
        j[name] = hex::encode(value).into();
    }
    j
}
fn generation(root: &[u8], jid: &[u8], id: &[u8], cid: &[u8]) -> Keys {
    let mut keys = Keys::new();
    for k in ["kdev", "kmig"] {
        keys.insert(
            k.into(),
            expand(
                root,
                &fields(&[format!("solstone/spl/{k}/v2").as_bytes(), jid, id, cid]),
            ),
        );
    }
    for (key, parent, name) in [
        ("d2h", "kdev", "d2h"),
        ("h2d", "kdev", "h2d"),
        ("md2h", "kmig", "move/d2h"),
        ("mh2d", "kmig", "move/h2d"),
        ("rt", "kdev", "revoked/traffic"),
        ("rm", "kmig", "revoked/move"),
    ] {
        keys.insert(
            key.into(),
            expand(
                &keys[parent],
                &fields(&[format!("solstone/spl/{name}/v2").as_bytes()]),
            ),
        );
    }
    keys
}
fn add_keys(mut out: J, keys: &Keys) -> J {
    for (k, v) in keys {
        out[k] = hex::encode(v).into();
    }
    out
}
fn jid(f: &J) -> Bytes {
    hex::decode(jid_from_spki(&b(f, "spki")).unwrap().replace('-', "")).unwrap()
}
fn pair(f: &J, version: u8, bundle: &[u8]) -> (J, Keys) {
    let (cb, w, id) = (b(f, "cb"), b(f, "w"), b(f, "handle"));
    let ca = b(f, "ca");
    let (remain, cert) = X509Certificate::from_der(&ca).unwrap();
    assert!(remain.is_empty());
    cert.verify_signature(None).unwrap();
    assert_eq!(cert.public_key().raw, b(f, "spki"));
    let sig = b(f, "signature");
    UnparsedPublicKey::new(
        &ECDSA_P256_SHA256_ASN1,
        &*cert.public_key().subject_public_key.data,
    )
    .verify(&fields(&[b"solstone/spl/pair/ident/v2", &cb, &w]), &sig)
    .unwrap();
    let csr = b(f, "csr");
    let (remain, request) = X509CertificationRequest::from_der(&csr).unwrap();
    assert!(remain.is_empty());
    request.verify_signature().unwrap();
    let leaf = b(f, "leaf");
    let (remain, issued) = X509Certificate::from_der(&leaf).unwrap();
    assert!(remain.is_empty());
    issued.verify_signature(Some(cert.public_key())).unwrap();
    assert_eq!(
        issued.public_key().raw,
        request.certification_request_info.subject_pki.raw
    );
    let jid = jid(f);
    let cid = h(&leaf);
    let psec = b(f, "psec");
    let pair_prk = extract(b"solstone/spl/pair/v2", &psec);
    let kc = expand(&pair_prk, &fields(&[b"device"]));
    let kh = expand(&pair_prk, &fields(&[b"home"]));
    let tc = mac(
        &kc,
        &fields(&[b"solstone/spl/pair/device/v2", &[version], &cb]),
    );
    let body = [id.as_slice(), &fields(&[&ca, &sig, bundle])].concat();
    let th = mac(
        &kh,
        &fields(&[b"solstone/spl/pair/home/v2", &cb, &tc, &h(&body)]),
    );
    let ctx = h(&fields(&[&tc, &h(&body), &csr]));
    let prk = extract(&b(f, "ekdf"), &psec);
    let keys = generation(&prk, &jid, &id, &cid);
    let commit = framed(
        0x13,
        &[&mac(
            &keys["d2h"],
            &fields(&[b"solstone/spl/commit/v2", &cb]),
        )],
    );
    let hello = framed(0x11, &[&w, &tc]);
    let home = framed(0x12, &[&fields(&[&body]), &th]);
    (
        add_keys(
            object(&[
                ("pair_prk", pair_prk),
                ("kc", kc),
                ("kh", kh),
                ("tag_c", tc),
                ("body", body),
                ("tag_h", th),
                ("ctx", ctx),
                ("prk", prk),
                ("jid", jid),
                ("cid", cid),
                ("hello", hello),
                ("home", home),
                ("commit", commit),
            ]),
            &keys,
        ),
        keys,
    )
}

fn derive_transition(f: &J, input: &J, migration: bool) -> J {
    let (nd, nh, jid) = (b(f, "nd"), b(f, "nh"), jid(f));
    if migration {
        let (id, cid) = (b(f, "handle"), h(&b(f, "leaf")));
        let ctx = h(&fields(&[&jid, &id, &cid, &nh, &nd]));
        let prk = extract(&b(f, "ekdf_mig"), &[nh.as_slice(), &nd].concat());
        let base = expand(
            &prk,
            &fields(&[b"solstone/spl/migrate/v2", &jid, &id, &cid]),
        );
        let keys = generation(&base, &jid, &id, &cid);
        add_keys(
            object(&[
                ("context", ctx),
                ("prk", prk),
                ("base", base),
                ("request", framed(0x21, &[&nd])),
                ("response", framed(0x22, &[&jid, &id, &cid, &nh, &nd])),
            ]),
            &keys,
        )
    } else {
        let (id, op, cert) = (b(f, "new_handle"), b(f, "op"), b(f, "new_leaf"));
        let cid = h(&cert);
        let prk = extract(&[nd.as_slice(), &nh].concat(), &b(input, "parent_mig"));
        let base = expand(&prk, &fields(&[b"solstone/spl/rekey/v2", &op, &id]));
        let keys = generation(&base, &jid, &id, &cid);
        add_keys(
            object(&[
                ("new_cid", cid),
                ("prk", prk),
                ("base", base),
                (
                    "request",
                    framed(0x31, &[&op, &nd, &fields(&[&b(f, "new_csr")])]),
                ),
                (
                    "response",
                    framed(0x32, &[&op, &id, &nh, &fields(&[&cert])]),
                ),
            ]),
            &keys,
        )
    }
}
fn proof_auth(keys: &Keys, id: &[u8], cb: &[u8], kind: u8) -> Bytes {
    let tag = mac(
        &keys[if kind == 0 { "d2h" } else { "md2h" }],
        &fields(&[b"solstone/spl/device/v2", cb, id, &[kind]]),
    );
    framed(1, &[&[2, kind], id, &tag])
}
fn verdict(keys: &Keys, id: &[u8], cb: &[u8], auth: &[u8], status: u8) -> Bytes {
    let k = if status == 1 {
        if auth[2] == 1 { "rm" } else { "rt" }
    } else if auth[2] == 1 {
        "mh2d"
    } else {
        "h2d"
    };
    framed(
        2,
        &[
            &[status],
            &mac(
                &keys[k],
                &fields(&[
                    b"solstone/spl/home/v2",
                    cb,
                    id,
                    &auth[2..3],
                    &[status],
                    &auth[19..],
                ]),
            ),
        ],
    )
}
fn verify_auth(keys: &Keys, id: &[u8], cb: &[u8], a: &[u8]) -> Result<(), &'static str> {
    if a.len() != 51 || a[..2] != [1, 2] || a[2] > 1 {
        return Err("close");
    }
    if &a[3..19] != id {
        return Err("unknown");
    }
    let k = &keys[if a[2] == 1 { "md2h" } else { "d2h" }];
    let mut h = Hmac::<Sha256>::new_from_slice(k).unwrap();
    h.update(&fields(&[b"solstone/spl/device/v2", cb, id, &a[2..3]]));
    h.verify_slice(&a[19..]).map_err(|_| "unknown")
}
fn action(keys: &Keys, id: &[u8], cb: &[u8], a: &[u8], v: &[u8]) -> &'static str {
    if let Err(err) = verify_auth(keys, id, cb, a) {
        return err;
    }
    if v.len() != 34 || v[0] != 2 || v[1] > 1 {
        return "retry";
    }
    let expected = verdict(keys, id, cb, a, v[1]);
    if aws_lc_rs::constant_time::verify_slices_are_equal(&expected, v).is_err() {
        return "retry";
    }
    if v[1] == 1 {
        "discard"
    } else if a[2] == 1 {
        "move-only"
    } else {
        "admit"
    }
}
fn canonical_origin(origin: &str, url: &url::Url) -> bool {
    let valid_host = match url.host() {
        Some(url::Host::Domain(name)) => {
            name.len() <= 253
                && name.split('.').all(|label| {
                    (1..=63).contains(&label.len())
                        && !label.starts_with('-')
                        && !label.ends_with('-')
                        && label
                            .bytes()
                            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
                })
        }
        Some(_) => true,
        None => false,
    };
    valid_host
        && url.scheme() == "https"
        && url.port() != Some(0)
        && url.origin().ascii_serialization() == origin
}
fn parse(w: &[u8]) -> Option<J> {
    match *w.first()? {
        7 if w.len() >= 5 && w[1] == 1 && (1..=4).contains(&w[2]) => {
            let end = 5 + 4 * usize::from(w[2]);
            let port = u16::from_be_bytes([w[3], w[4]]);
            if w.len() != end + 48 || port == 0 {
                return None;
            }
            let mut ips = vec![];
            for ip in w[5..end].as_chunks::<4>().0 {
                if ip[0] == 0 || ip[0] >= 224 {
                    return None;
                }
                ips.push(std::net::Ipv4Addr::new(ip[0], ip[1], ip[2], ip[3]).to_string());
            }
            Some(
                json!({"route":"direct","port":port,"candidates":ips,"w":hex::encode(&w[end..end+16]),"psec":hex::encode(&w[end+16..])}),
            )
        }
        8 if w.len() >= 50 && w.len() == 50 + usize::from(w[49]) => {
            let origin = if w[49] == 0 {
                "https://link.solstone.app"
            } else {
                std::str::from_utf8(&w[50..]).ok()?
            };
            let u = url::Url::parse(origin).ok()?;
            if !canonical_origin(origin, &u) {
                return None;
            }
            Some(
                json!({"route":"relay","origin":origin,"w":hex::encode(&w[1..17]),"psec":hex::encode(&w[17..49])}),
            )
        }
        _ => None,
    }
}
fn home_state(i: &J, id: &[u8]) -> J {
    let limited: Keys = i["keys"]
        .as_object()
        .unwrap()
        .iter()
        .map(|(k, _)| (k.clone(), b(&i["keys"], k)))
        .collect();
    let a = b(i, "auth");
    let cb = b(i, "cb");
    let age = i["age"].as_u64().unwrap();
    let row = i["row"].as_str().unwrap();
    if verify_auth(&limited, id, &cb, &a).is_err()
        || (matches!(row, "provisional" | "pending_move") && age >= 900)
        || (matches!(row, "provisional" | "pending_move" | "pending_migration") && a[2] != 0)
        || (row == "revoked" && age >= 90 * 86400)
    {
        return json!({"action":"unknown"});
    }
    let state = match row {
        "revoked" => "revoke",
        "provisional" | "pending_move" | "pending_migration" => "promote",
        _ if a[2] == 1 => "move-only",
        _ => "admit",
    };
    json!({"action":state,"verdict":hex::encode(verdict(&limited,id,&cb,&a,u8::from(row=="revoked")))})
}
fn run(fixture: &J, keys: &Keys, case: &J) -> J {
    let i = &case["inputs"];
    let id = b(fixture, "handle");
    match case["operation"].as_str().unwrap() {
        "parse_link" => parse(&b(i, "wire")).unwrap_or(json!({"route":"reject"})),
        "field" => {
            let parts: Vec<_> = i["parts"]
                .as_array()
                .unwrap()
                .iter()
                .map(|x| hex::decode(x.as_str().unwrap()).unwrap())
                .collect();
            json!({"wire":hex::encode(fields(&parts.iter().map(Vec::as_slice).collect::<Vec<_>>()))})
        }
        "pair" => {
            pair(
                fixture,
                i["version"].as_u64().unwrap() as u8,
                &b(i, "relay_bundle"),
            )
            .0
        }
        "migration" => derive_transition(fixture, i, true),
        "move" => derive_transition(fixture, i, false),
        "identity" => {
            let spki = b(i, "spki");
            let Ok(j) = jid_from_spki(&spki) else {
                return json!({"result":"reject"});
            };
            let (_, parsed) = SubjectPublicKeyInfo::from_der(&spki).unwrap();
            let ok =
                UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, &*parsed.subject_public_key.data)
                    .verify(
                        &fields(&[b"solstone/spl/pair/ident/v2", &b(i, "cb"), &b(fixture, "w")]),
                        &b(fixture, "signature"),
                    )
                    .is_ok();
            if ok {
                json!({"result":"verified","jid":j.replace('-', "")})
            } else {
                json!({"result":"reject"})
            }
        }
        "mark" => {
            let j = hex::encode(b(i, "jid"));
            let uuid = format!(
                "{}-{}-{}-{}-{}",
                &j[..8],
                &j[8..12],
                &j[12..16],
                &j[16..20],
                &j[20..]
            );
            let m = mark_from_jid(&uuid).unwrap().to_render_spec();
            json!({"words":m.words,"colors":[m.icon1.color.name,m.icon2.color.name],"glyphs":[m.icon1.name,m.icon2.name],"rotations":[m.icon1.rot,m.icon2.rot]})
        }
        "proof" => {
            let cb = b(i, "cb");
            let a = proof_auth(keys, &id, &cb, i["kind"].as_u64().unwrap() as u8);
            let response = verdict(keys, &id, &cb, &a, i["status"].as_u64().unwrap() as u8);
            json!({"auth":hex::encode(&a),"verdict":hex::encode(&response),"action":action(keys,&id,&cb,&a,&response)})
        }
        "check_proof" => {
            let a = action(keys, &id, &b(i, "cb"), &b(i, "auth"), &b(i, "verdict"));
            json!({"action":a,"keep":a!="discard"})
        }
        "home_state" => home_state(i, &id),
        "move_retry" => {
            let original = b(i, "original");
            let retry = b(i, "retry");
            let mut pending = BTreeMap::new();
            pending.insert(&original[1..17], (&original, b(i, "cached")));
            let response = pending
                .get(&retry[1..17])
                .filter(|(request, _)| *request == &retry);
            match response {
                Some((_, cached)) => json!({"result":"replay", "response":hex::encode(cached)}),
                None => json!({"result":"reject", "response":""}),
            }
        }
        other => checks::check(other, i),
    }
}
#[test]
fn draft_spl2_corpus() {
    let corpus: J = serde_json::from_str(include_str!("spl2/vectors.json")).unwrap();
    println!(
        "CORPUS_SHA256 {}",
        hex::encode(h(include_bytes!("spl2/vectors.json")))
    );
    let f = &corpus["fixture"];
    let (_, keys) = pair(f, 7, &[]);
    let mut seen = std::collections::BTreeSet::new();
    for v in corpus["vectors"].as_array().unwrap() {
        assert!(seen.insert(v["id"].as_str().unwrap()));
        assert_eq!(run(f, &keys, v), v["expected"], "{}", v["id"]);
        println!("PASS {}", v["id"]);
    }
    assert!(!seen.is_empty());
}

#[path = "spl2/live.rs"]
mod live;

#[path = "spl2/restore.rs"]
mod restore;

#[path = "spl2/boundaries.rs"]
mod boundaries;

#[path = "spl2/checks.rs"]
mod checks;
