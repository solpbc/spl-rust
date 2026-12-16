// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 sol pbc

//! Protocol fixture for the synchronous native boundary, proto/spl2.md.
#![expect(clippy::unwrap_used, reason = "synthetic loopback fixtures")]

use crate::{
    HostResolver,
    keyed::{Commit, Platform, enroll},
    register_host_resolver,
};
use rcgen::{CertificateParams, CertificateSigningRequestParams, KeyPair};
use rustls::pki_types::{CertificateSigningRequestDer, PrivatePkcs8KeyDer, pem::PemObject};
use serde_json::{Value, json};
use spl_core::{
    ca,
    pairing::{Secret, Version},
    pairlink::v2::{Route, encode},
    relay_window::{jid_bytes_from_spki, jid_from_spki},
};
use spl_home::{HomeError, InnerTls, JournalSigner, Persistence, SelectedTls, Window};
use std::{
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    net::TcpListener,
    time::{Instant, timeout},
};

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
    assert_eq!(input["device_label"], "Phone");
    assert!(matches!(
        input["platform"].as_str(),
        Some("ios" | "macos" | "android")
    ));
    assert_eq!(input.as_object().unwrap().len(), 3);
    let csr =
        CertificateSigningRequestDer::from_pem_slice(input["csr"].as_str().unwrap().as_bytes())
            .map_err(|_| HomeError::Closed)?;
    Ok(Some(csr.to_vec()))
}

fn relay_bundle(jid: &str, origin: &str) -> Vec<u8> {
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
    use serde_json::json;
    let header = json!({"typ":"JWT","alg":"EdDSA","kid":"018bcfe5-6800-7000-8000-000000000002"});
    let issuer = origin
        .strip_prefix("https://")
        .unwrap()
        .split(':')
        .next()
        .unwrap();
    let claims = json!({"iss":issuer,"sub":format!("instance:{jid}"),"aud":"spl-relay","scope":"session.dial","ver":2,"instance_id":jid,"iat":20,"exp":5_000_000_000u64,"jti":"018bcfe5-6800-7000-8000-000000000001"});
    let token = format!(
        "{}.{}.{}",
        B64.encode(header.to_string()),
        B64.encode(claims.to_string()),
        B64.encode([0; 64])
    );
    let mut wire = vec![2];
    for value in [origin, &token] {
        wire.extend(u16::try_from(value.len()).unwrap().to_be_bytes());
        wire.extend(value.as_bytes());
    }
    wire.extend(5_000_000_000u64.to_be_bytes());
    wire
}

struct Lookup {
    target: SocketAddr,
    hosts: Mutex<Vec<String>>,
}
impl HostResolver for Lookup {
    fn resolve(&self, host: &str, _: u16) -> std::io::Result<Vec<SocketAddr>> {
        self.hosts.lock().unwrap().push(host.to_owned());
        Ok(vec![self.target])
    }
}

#[derive(PartialEq, Clone, Copy)]
enum Case {
    Lost,
    Refuse,
    Stalled,
    Late,
}

#[expect(clippy::panic, reason = "wrong protocol selected by fixture")]
async fn home(
    server: &TcpListener,
    case: Case,
) -> (Commit, String, Option<spl_core::generation::Parents>) {
    let (stream, _) = server.accept().await.unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    let SelectedTls::Pair(leg) = InnerTls::new()
        .unwrap()
        .select(stream, || None, deadline)
        .await
        .unwrap()
    else {
        panic!()
    };
    let window = Window::open(Version::Direct, [1; 16], Secret::new([2; 32]));
    let key = KeyPair::generate().unwrap();
    let signer = JournalSigner::new(PrivatePkcs8KeyDer::from(key.serialize_der()).into()).unwrap();
    let ca = CertificateParams::default().self_signed(&key).unwrap();
    let jid = jid_from_spki(&key.public_key_der()).unwrap();
    let access = relay_bundle(&jid, "https://relay.example");
    let pair = window
        .direct(leg)
        .unwrap()
        .begin(&signer, [3; 16], ca.der(), &access)
        .await
        .unwrap();
    let (csr, issuance) = pair.request(read_issuance).await.unwrap();
    let cert = CertificateSigningRequestParams::from_der(&csr.as_slice().into())
        .unwrap()
        .signed_by(&ca, &key)
        .unwrap();
    let cid = format!("sha256:{}", ca::sha256_hex(cert.der()));
    let payload = json!({"client_cert":cert.pem(),"cid":cid}).to_string();
    let response = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{payload}",
        payload.len()
    );
    let commit = issuance
        .issued(
            jid_bytes_from_spki(&key.public_key_der()).unwrap(),
            &csr,
            cert.der(),
            response.as_bytes(),
        )
        .await
        .unwrap();
    let mut saw_bytes = false;
    let received = commit
        .request(|wire| {
            saw_bytes = true;
            Ok(
                body(wire, "/app/network/pair/commit", "application/octet-stream")
                    .map(|b| b.try_into().unwrap()),
            )
        })
        .await;
    let mut published = None;
    let expected = if matches!(case, Case::Refuse | Case::Late) {
        assert!(!saw_bytes);
        assert!(received.is_err());
        Commit::NotAttempted
    } else {
        let ack = received
            .unwrap()
            .persist(|parents| {
                published = Some(parents);
                Persistence::Stored
            })
            .ok()
            .unwrap();
        if case == Case::Lost {
            drop(ack);
            Commit::Uncertain
        } else {
            ack.send(b"HTTP/1.1 204 No Content\r\n\r\n").await.unwrap();
            Commit::Acknowledged
        }
    };
    (expected, jid, published)
}

async fn ceremony(case: Case, platform: Platform) {
    let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let lookup = Arc::new(Lookup {
        target: server.local_addr().unwrap(),
        hosts: Mutex::default(),
    });
    register_host_resolver(Some(lookup.clone()));
    let addresses = vec![
        [10, 0, 0, 1].into(),
        [10, 0, 0, 2].into(),
        [10, 0, 0, 3].into(),
    ];
    let route = Route::Direct {
        addresses,
        port: 12345,
    };
    let link = encode(&route, [1; 16], &[2; 32]).unwrap();
    let client = tokio::task::spawn_blocking(move || {
        let mut saved = None;
        let budget = if case == Case::Late {
            Duration::from_secs(2)
        } else {
            Duration::from_secs(20)
        };
        let outcome = super::enroll_with_budget(
            link.expose().as_bytes(),
            "Phone",
            platform,
            |stage| {
                if case == Case::Late {
                    // A blocking native write cannot be detached by the Tokio deadline.
                    std::thread::sleep(budget);
                }
                let key =
                    KeyPair::from_pem(std::str::from_utf8(stage.private_key).unwrap()).unwrap();
                assert!(key.public_key_der().as_slice().eq(stage.spki));
                assert!(
                    ca::extract_spki_der(stage.leaf)
                        .unwrap()
                        .as_slice()
                        .eq(stage.spki)
                );
                assert!(stage.cid.eq(&ca::sha256(stage.leaf)));
                assert!(stage.handle == &[3; 16] && stage.route == &route);
                assert!(stage.bundle.is_none());
                assert_eq!(stage.move_key.is_some(), platform == Platform::Ios);
                saved = Some((
                    *stage.device_key,
                    stage.move_key.copied(),
                    stage.jid.to_owned(),
                ));
                case != Case::Refuse
            },
            budget,
        );
        (outcome, saved.unwrap())
    });
    let _held = if case == Case::Stalled {
        Some(server.accept().await.unwrap())
    } else {
        None
    };
    let (expected, jid, published) = home(&server, case).await;
    let (outcome, (dev, mig, journal)) = client.await.unwrap();
    assert_eq!(outcome, expected);
    assert!(journal.eq(&jid));
    if let Some(saved) = published {
        assert!(dev.eq(&saved.dev));
        if let Some(key) = mig {
            assert!(key.eq(&saved.mig));
        }
    }
    let hosts = lookup.hosts.lock().unwrap();
    let order = if case == Case::Stalled {
        vec!["10.0.0.1", "10.0.0.2"]
    } else {
        vec!["10.0.0.1"]
    };
    assert_eq!(*hosts, order);
}

#[tokio::test]
async fn one_issuance_and_only_a_durable_stage_allows_commit() {
    timeout(Duration::from_secs(45), async {
        ceremony(Case::Stalled, Platform::Ios).await;
        ceremony(Case::Lost, Platform::Android).await;
        ceremony(Case::Refuse, Platform::Mac).await;
        ceremony(Case::Late, Platform::Ios).await;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let lookup = Arc::new(Lookup {
            target: listener.local_addr().unwrap(),
            hosts: Mutex::default(),
        });
        register_host_resolver(Some(lookup.clone()));
        let route = Route::Relay("https://relay.example".into());
        let link = encode(&route, [1; 16], &[2; 32]).unwrap();
        let test = tokio::task::spawn_blocking(move || {
            let mut staged = false;
            for (bytes, label) in [
                (b"bad".as_slice(), "Phone"),
                (link.expose().as_bytes(), ""),
                (link.expose().as_bytes(), "Phone"),
            ] {
                assert_eq!(
                    enroll(bytes, label, Platform::Ios, |_| {
                        staged = true;
                        false
                    }),
                    Commit::NotAttempted
                );
                assert!(!staged);
            }
        });
        drop(listener.accept().await.unwrap());
        test.await.unwrap();
        assert_eq!(*lookup.hosts.lock().unwrap(), vec!["relay.example"]);
        register_host_resolver(None);
    })
    .await
    .unwrap();
}
