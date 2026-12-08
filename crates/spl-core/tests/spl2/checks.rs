//! Draft-only validators for the conformance corpus.
use super::*;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};

fn field<'a>(input: &mut &'a [u8]) -> Option<&'a [u8]> {
    let (size, rest) = input.split_at_checked(2)?;
    let (value, tail) = rest.split_at_checked(u16::from_be_bytes(size.try_into().ok()?) as usize)?;
    *input = tail;
    Some(value)
}
pub(super) fn move_identity(wire: &[u8], cb: &[u8], id: &[u8], spki: &[u8]) -> bool {
    let Some(mut data) = wire.strip_prefix(&[0x33]) else {
        return false;
    };
    let Some(sig) = field(&mut data) else {
        return false;
    };
    let Ok(([], key)) = SubjectPublicKeyInfo::from_der(spki) else {
        return false;
    };
    data.is_empty()
        && jid_from_spki(spki).is_ok()
        && UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, &*key.subject_public_key.data)
            .verify(&fields(&[b"solstone/spl/move/ident/v2", cb, id]), sig)
            .is_ok()
}
pub(super) fn moved_check(wire: &[u8], op: &[u8], csr: &[u8], ca: &[u8]) -> bool {
    if wire.first() != Some(&0x32) || wire.get(1..17) != Some(op) {
        return false;
    }
    let Some(mut data) = wire.get(65..) else {
        return false;
    };
    let Some(leaf) = field(&mut data) else {
        return false;
    };
    let (Ok(([], leaf)), Ok(([], ca)), Ok(([], csr))) = (
        X509Certificate::from_der(leaf),
        X509Certificate::from_der(ca),
        X509CertificationRequest::from_der(csr),
    ) else {
        return false;
    };
    data.is_empty()
        && ca.subject() == leaf.issuer()
        && leaf.verify_signature(Some(ca.public_key())).is_ok()
        && csr.verify_signature().is_ok()
        && leaf.public_key().raw == csr.certification_request_info.subject_pki.raw
}
fn pair_body(i: &J) -> Option<()> {
    let body = b(i, "body");
    let mut mac = Hmac::<Sha256>::new_from_slice(&b(i, "kh")).ok()?;
    mac.update(&fields(&[
        b"solstone/spl/pair/home/v2",
        &b(i, "cb"),
        &b(i, "tag_c"),
        &h(&body),
    ]));
    mac.verify_slice(&b(i, "tag_h")).ok()?;
    let mut bytes = body.get(16..)?;
    let ca = field(&mut bytes)?;
    let sig = field(&mut bytes)?;
    field(&mut bytes)?;
    (bytes.is_empty() && !ca.is_empty() && !sig.is_empty()).then_some(())
}
fn relay_access(i: &J) -> Option<()> {
    let buf = b(i, "bundle");
    let mut bytes = buf.strip_prefix(&[2])?;
    let origin = std::str::from_utf8(field(&mut bytes)?).ok()?;
    if origin != i["origin"].as_str()? {
        return None;
    }
    let url = url::Url::parse(origin).ok()?;
    if !super::canonical_origin(origin, &url) {
        return None;
    }
    let token = std::str::from_utf8(field(&mut bytes)?).ok()?;
    let mut jwt = token.split('.');
    let header: J = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(jwt.next()?).ok()?).ok()?;
    let claims: J = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(jwt.next()?).ok()?).ok()?;
    let signature = URL_SAFE_NO_PAD.decode(jwt.next()?).ok()?;
    let exp = u64::from_be_bytes(bytes.try_into().ok()?);
    let raw = hex::encode(b(i, "jid"));
    if raw.len() != 32 {
        return None;
    }
    let id = format!(
        "{}-{}-{}-{}-{}",
        &raw[..8],
        &raw[8..12],
        &raw[12..16],
        &raw[16..20],
        &raw[20..]
    );
    let parsed = spl_core::relay_access::instance_claims(token, &id, i["now"].as_i64()?)?;
    (jwt.next().is_none()
        && signature.len() == 64
        && header["alg"] == "EdDSA"
        && header["typ"] == "JWT"
        && claims["iss"] == url.host_str()?
        && parsed.exp == i64::try_from(exp).ok()?)
    .then_some(())
}
fn lifecycle(i: &J) -> J {
    let moving = i["start"] == "move";
    let mut legacy = i["start"] == "migration";
    let mut predecessor = moving;
    let mut pending = "";
    let mut active = "";
    let mut lineage = false;
    let mut revoked_a = false;
    for event in i["events"].as_array().unwrap() {
        match event.as_str().unwrap() {
            "issue-a" => pending = "a",
            "issue-b" => pending = "b",
            "expire" => pending = "",
            "promote" => {
                assert!(!pending.is_empty());
                active = pending;
                pending = "";
                lineage |= moving;
                predecessor = false;
                legacy = false;
            }
            "revoke" => {
                revoked_a = pending == "a" || active == "a";
                pending = "";
                active = "";
                lineage = true;
                legacy = false;
                predecessor = false;
            }
            "age91" => revoked_a = false,
            other => panic!("unknown event {other}"),
        }
    }
    json!({"pending":pending,"predecessor":predecessor,"cache":moving && !pending.is_empty(),"legacy":legacy,
        "old_auth":if revoked_a {"revoked"}else if active=="a"{"ok"}else{"unknown"},"lineage":lineage})
}
pub(super) fn check(op: &str, i: &J) -> J {
    match op {
        "move_identity" => {
            json!({"send_move":move_identity(&b(i,"wire"),&b(i,"cb"),&b(i,"handle"),&b(i,"spki"))})
        }
        "move_eligibility" => json!({"open_move":i["kdev"]=="absent" && i["kmig"]==true}),
        "approval" => {
            json!({"approved":i["verified_peer"]==true && b(i,"ipc_jid")==b(i,"local_jid")})
        }
        "lifecycle" => lifecycle(i),
        "restore_floor" => {
            let matched = i["match"] != "none";
            let blocked = matched
                && (i["reason"] == "revoked"
                    || (i["reason"] == "replaced" && i["match"] != "ancestor")
                    || (i["legacy_only"] == true && i["enforced"] == true));
            json!({"admit":!blocked})
        }
        "relay_access" => json!({"usable":relay_access(i).is_some()}),
        "pair_body" => json!({"valid":pair_body(i).is_some()}),
        "migration_echo" => {
            let wire = b(i, "response");
            json!({"valid":wire.len()==129 && wire[0]==0x22 && wire[1..17]==b(i,"jid")
                && wire[33..65]==b(i,"cid") && wire[97..]==b(i,"nd")})
        }
        "moved_check" => {
            json!({"valid":moved_check(&b(i,"response"),&b(i,"operation_id"),&b(i,"csr"),&b(i,"ca"))})
        }
        "backup_projection" => {
            let fields = i["stored"].as_array().unwrap();
            let local = if i["successor_verified"] == true {
                vec![]
            } else {
                fields.clone()
            };
            let backup = local
                .iter()
                .filter(|v| matches!(v.as_str(), Some("mig" | "handle" | "jid" | "ca" | "dial")))
                .collect::<Vec<_>>();
            json!({"local":local,"backup":backup})
        }
        "window_retry" => {
            let available = i["age_seconds"].as_u64().unwrap() < 300
                && i["committed"] == false
                && i["closed"] == true;
            json!({"reregister":available && i["broker_consumed"]==true,"next_hello":available})
        }
        "legacy_enforce" => {
            let permitted = i["source"] == "migration" && i["event"] == "issue";
            let mut result = json!({});
            for name in ["legacy_cids", "carriers", "issuances"] {
                let rows = i[name]
                    .as_array()
                    .unwrap()
                    .iter()
                    .filter(|cid| permitted || **cid != i["target"])
                    .collect::<Vec<_>>();
                result[name] = json!(rows);
            }
            result
        }
        "transport_leaf" => {
            let chain = i["chain"].as_array().unwrap();
            let valid = chain.len() == 1 && {
                let der = hex::decode(chain[0].as_str().unwrap()).unwrap();
                X509Certificate::from_der(&der).is_ok_and(|(tail, cert)| {
                    tail.is_empty()
                        && cert.subject() == cert.issuer()
                        && cert.public_key().algorithm.algorithm.to_id_string()
                            == "1.2.840.10045.2.1"
                        && cert
                            .public_key()
                            .algorithm
                            .parameters
                            .as_ref()
                            .and_then(|p| p.as_oid().ok())
                            .is_some_and(|curve| curve.to_id_string() == "1.3.132.0.34")
                        && cert.verify_signature(None).is_ok()
                })
            };
            json!({"accept":valid})
        }
        other => panic!("unimplemented operation {other}"),
    }
}
