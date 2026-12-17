// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 sol pbc

use super::super::{
    pair_home,
    tests::{ID, KEY, W, direct},
};
use super::*;
use rcgen::{CertificateParams, CertificateSigningRequestParams, KeyPair};
use rustls::pki_types::{CertificateSigningRequestDer, PrivatePkcs8KeyDer, pem::PemObject};
use serde_json::{Value, json};
use spl_core::{
    pairing::{Secret, Version},
    pairlink::v2::{encode, parse},
    relay_window::{jid_bytes_from_spki, jid_from_spki},
};
use spl_home::{HomeError, InnerTls, JournalSigner, Persistence, SelectedTls, Window};
use std::{sync::Arc, time::Duration};
use tokio::{
    io::{DuplexStream, duplex},
    sync::oneshot,
    time::timeout,
};

const ACK: &[u8] = b"HTTP/1.1 204 No Content\r\n\r\n";

fn body<'a>(bytes: &'a [u8], path: &str, mime: &str) -> Option<&'a [u8]> {
    let end = bytes.windows(4).position(|s| s == b"\r\n\r\n")?;
    let mut lines = std::str::from_utf8(&bytes[..end]).unwrap().split("\r\n");
    assert_eq!(lines.next().unwrap(), format!("POST {path} HTTP/1.1"));
    let mut size = None;
    let mut kind = None;
    for line in lines {
        let (k, v) = line.split_once(": ").unwrap();
        match k {
            "content-type" => kind = Some(v),
            "content-length" => size = Some(v.parse::<usize>().unwrap()),
            _ => {}
        }
    }
    assert_eq!(kind, Some(mime));
    let b = &bytes[end + 4..];
    assert!(b.len() <= size.unwrap());
    (b.len() == size.unwrap()).then_some(b)
}

fn read_issuance(bytes: &[u8]) -> Result<Option<Vec<u8>>, HomeError> {
    let Some(data) = body(bytes, "/app/network/pair", "application/json") else {
        return Ok(None);
    };
    let input: Value = serde_json::from_slice(data).unwrap();
    assert_eq!(input["device_label"], "Desk");
    assert_eq!(input["platform"], "linux");
    assert_eq!(input["client_label"], "Test");
    assert_eq!(input.as_object().unwrap().len(), 4);
    let csr =
        CertificateSigningRequestDer::from_pem_slice(input["csr"].as_str().unwrap().as_bytes())
            .map_err(|_| HomeError::Closed)?;
    Ok(Some(csr.to_vec()))
}

fn issue(csr: &[u8], ca: &rcgen::Certificate, key: &KeyPair, case: &str) -> (Vec<u8>, Vec<u8>) {
    let request = CertificateSigningRequestParams::from_der(&csr.into()).unwrap();
    let cert = match case {
        "key" => CertificateParams::default()
            .signed_by(&KeyPair::generate().unwrap(), ca, key)
            .unwrap(),
        "issuer" => {
            let mut params = CertificateParams::default();
            params
                .distinguished_name
                .push(rcgen::DnType::CommonName, "Other");
            let other = params.self_signed(key).unwrap();
            request.signed_by(&other, key).unwrap()
        }
        "signature" => request
            .signed_by(ca, &KeyPair::generate().unwrap())
            .unwrap(),
        _ => request.signed_by(ca, key).unwrap(),
    };
    let mut cid = format!("sha256:{}", ca::sha256_hex(cert.der()));
    if case == "cid" {
        cid.make_ascii_uppercase();
    }
    if case == "wrong-cid" {
        let digit = if cid.ends_with('0') { "1" } else { "0" };
        cid.replace_range(cid.len() - 1.., digit);
    }
    let mut pem = cert.pem();
    if case == "double" {
        pem.push_str(&cert.pem());
    }
    let mut payload = json!({"client_cert":pem,"cid":cid}).to_string();
    let length = payload.len();
    if case == "trailing" {
        payload.push(' ');
    }
    (
        cert.der().to_vec(),
        format!("HTTP/1.1 200 OK\r\nContent-Length: {length}\r\n\r\n{payload}").into_bytes(),
    )
}

async fn client(
    io: DuplexStream,
    save: oneshot::Sender<Unconfirmed>,
    release: oneshot::Receiver<bool>,
    expired: Arc<AtomicBool>,
    deadline: Instant,
) -> Result<(), Failure> {
    let link = encode(&direct(), W, &KEY).unwrap();
    let leg = pair_home(io, &parse(link.expose()).unwrap(), deadline).await?;
    let key = KeyPair::generate().unwrap();
    let csr = CertificateParams::default()
        .serialize_request(&key)
        .unwrap();
    let device = Enrollment {
        csr: csr.der(),
        spki: &key.public_key_der(),
        device_label: "Desk",
        platform: Some("linux"),
        client_label: Some("Test"),
    };
    let stage = |record| async move {
        assert!(save.send(record).is_ok());
        release.await.unwrap()
    };
    leg.enroll_at(device, stage, deadline, || {
        if expired.load(Ordering::Acquire) {
            UNIX_EPOCH + Duration::from_secs(5_000_000_000)
        } else {
            SystemTime::now()
        }
    })
    .await
}

async fn publish(
    verified: spl_home::VerifiedCommit<DuplexStream>,
    saved: &Unconfirmed,
    case: &str,
) {
    let mut published = None;
    let ack = verified
        .persist(|parents| {
            published = Some(parents);
            Persistence::Stored
        })
        .ok()
        .unwrap();
    let actual = published.unwrap();
    assert!(saved.parents.dev == actual.dev && saved.parents.mig == actual.mig);
    match case {
        "lost" => drop(ack),
        "refused" => ack.send(b"HTTP/1.1 503 Unavailable\r\n\r\n").await.unwrap(),
        "badack" => ack
            .send(b"HTTP/1.1 204 No Content\r\n\r\nextra")
            .await
            .unwrap(),
        _ => ack.send(ACK).await.unwrap(),
    }
}

async fn exercise(case: &str) {
    let (a, b) = duplex(65536);
    let deadline = Instant::now() + Duration::from_secs(10);
    let (save, stored) = oneshot::channel();
    let (release, wait) = oneshot::channel();
    let expired = Arc::new(AtomicBool::new(false));
    let task = tokio::spawn(client(a, save, wait, expired.clone(), deadline));
    let SelectedTls::Pair(leg) = InnerTls::new()
        .unwrap()
        .select(b, || None, deadline)
        .await
        .unwrap()
    else {
        panic!()
    };
    let window = Window::open(Version::Direct, W, Secret::new(KEY));
    let key = KeyPair::generate().unwrap();
    let signer = JournalSigner::new(PrivatePkcs8KeyDer::from(key.serialize_der()).into()).unwrap();
    let ca = CertificateParams::default().self_signed(&key).unwrap();
    let jid = jid_from_spki(&key.public_key_der()).unwrap();
    let access = if case == "expiry" {
        crate::keyed::tests::relay_bundle(&jid, "https://relay.example")
    } else {
        Vec::new()
    };
    let pair = window
        .direct(leg)
        .unwrap()
        .begin(&signer, ID, ca.der(), &access)
        .await
        .unwrap();
    let (csr, issuance) = pair.request(read_issuance).await.unwrap();
    let (leaf, response) = issue(&csr, &ca, &key, case);
    let commit = issuance
        .issued(
            jid_bytes_from_spki(&key.public_key_der()).unwrap(),
            &csr,
            &leaf,
            &response,
        )
        .await
        .unwrap();
    let saw_bytes = AtomicBool::new(false);
    let mut received = Box::pin(commit.request(|wire| {
        saw_bytes.store(true, Ordering::Relaxed);
        Ok(
            body(wire, "/app/network/pair/commit", "application/octet-stream")
                .map(|b| b.try_into().unwrap()),
        )
    }));
    if matches!(
        case,
        "cid" | "wrong-cid" | "key" | "issuer" | "signature" | "trailing" | "double"
    ) {
        assert!(stored.await.is_err());
        assert!(matches!(task.await.unwrap(), Err(Failure::Unavailable)));
        assert!(received.await.is_err());
        assert!(!saw_bytes.load(Ordering::Relaxed));
        return;
    }
    let saved = stored.await.ok().unwrap();
    assert_eq!(saved.jid, jid);
    assert_eq!(saved.id, ID);
    assert!(saved.leaf == leaf && saved.ca == ca.der().as_ref());
    assert!(
        timeout(Duration::from_millis(5), received.as_mut())
            .await
            .is_err()
    );
    assert!(!saw_bytes.load(Ordering::Relaxed));
    if case == "cancel" {
        task.abort();
        assert!(task.await.is_err_and(|e| e.is_cancelled()));
        assert!(received.await.is_err());
        assert!(!saw_bytes.load(Ordering::Relaxed));
        return;
    }
    expired.store(case == "expiry", Ordering::Release);
    release.send(case != "failure").unwrap();
    if matches!(case, "failure" | "expiry") {
        assert!(matches!(task.await.unwrap(), Err(Failure::Unavailable)));
        assert!(received.await.is_err());
        assert!(!saw_bytes.load(Ordering::Relaxed));
        return;
    }
    publish(received.await.unwrap(), &saved, case).await;
    let result = task.await.unwrap();
    if case == "ok" {
        assert!(result.is_ok());
    } else {
        assert!(matches!(result, Err(Failure::Uncertain)));
    }
}

#[tokio::test(start_paused = true)]
async fn same_leg_stages_both_parents_before_commit_and_retains_on_lost_ack() {
    for case in [
        "ok",
        "lost",
        "badack",
        "refused",
        "wrong-cid",
        "failure",
        "cancel",
        "expiry",
        "cid",
        "key",
        "issuer",
        "signature",
        "trailing",
        "double",
    ] {
        exercise(case).await;
    }
}

#[tokio::test]
async fn enroll_leg_skips_persist_and_commit_when_relay_bundle_fails() {
    use super::super::{DeviceInfo, enroll_leg};
    use spl_core::pairlink::v2::Route;
    use std::sync::atomic::AtomicUsize;

    let (a, b) = duplex(65536);
    let deadline = Instant::now() + Duration::from_secs(10);
    let link_text = encode(&direct(), W, &KEY).unwrap();
    let link = parse(link_text.expose()).unwrap();
    let persist_calls = Arc::new(AtomicUsize::new(0));
    let persist_seen = persist_calls.clone();
    let client_task = tokio::spawn(async move {
        let leg = pair_home(a, &link, deadline).await.ok().unwrap();
        let wrong_relay = Route::Relay("https://other.example".into());
        let info = DeviceInfo {
            device_label: "Desk",
            platform: Some("linux"),
            client_label: Some("Test"),
        };
        enroll_leg(leg, &wrong_relay, info, deadline, |_, _, _| {
            persist_seen.fetch_add(1, Ordering::AcqRel);
            true
        })
        .await
    });

    let SelectedTls::Pair(leg) = InnerTls::new()
        .unwrap()
        .select(b, || None, deadline)
        .await
        .unwrap()
    else {
        panic!()
    };
    let window = Window::open(Version::Direct, W, Secret::new(KEY));
    let key = KeyPair::generate().unwrap();
    let signer = JournalSigner::new(PrivatePkcs8KeyDer::from(key.serialize_der()).into()).unwrap();
    let ca = CertificateParams::default().self_signed(&key).unwrap();
    let jid = jid_from_spki(&key.public_key_der()).unwrap();
    // Supply a valid bundle for https://relay.example (mismatched with https://other.example).
    let access = crate::keyed::tests::relay_bundle(&jid, "https://relay.example");
    let pair = window
        .direct(leg)
        .unwrap()
        .begin(&signer, ID, ca.der(), &access)
        .await
        .unwrap();
    let (csr, issuance) = pair.request(read_issuance).await.unwrap();
    let (leaf, response) = issue(&csr, &ca, &key, "ok");
    let commit = issuance
        .issued(
            jid_bytes_from_spki(&key.public_key_der()).unwrap(),
            &csr,
            &leaf,
            &response,
        )
        .await
        .unwrap();
    let saw_commit_bytes = AtomicBool::new(false);
    let commit_res = commit
        .request(|_wire| {
            saw_commit_bytes.store(true, Ordering::Release);
            Ok(None)
        })
        .await;
    assert!(commit_res.is_err());
    assert!(!saw_commit_bytes.load(Ordering::Acquire));
    assert!(matches!(
        client_task.await.unwrap(),
        Err(Failure::Unavailable)
    ));
    assert_eq!(persist_calls.load(Ordering::Acquire), 0);
}
