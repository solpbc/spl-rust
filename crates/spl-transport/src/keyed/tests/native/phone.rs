// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 sol pbc

//! proto/spl2.md, Phone move and revocation. Exercise the guarded native
//! route boundary against real inner TLS and a synthetic journal signer.
use super::*;
use spl_core::{
    movement::{MoveRequest, Moved},
    relay_window::{jid_bytes_from_spki, jid_from_spki},
};

struct Home {
    key: KeyPair,
    ca: rcgen::Certificate,
    jid: String,
    device: KeyPair,
    csr: Vec<u8>,
    spki: Vec<u8>,
    pem: String,
}

impl Home {
    fn new() -> Self {
        let key = KeyPair::generate().unwrap();
        let ca = CertificateParams::default().self_signed(&key).unwrap();
        let device = KeyPair::generate().unwrap();
        Self {
            jid: jid_from_spki(&key.public_key_der()).unwrap(),
            spki: device.public_key_der(),
            pem: device.serialize_pem(),
            csr: CertificateParams::default()
                .serialize_request(&device)
                .unwrap()
                .der()
                .to_vec(),
            key,
            ca,
            device,
        }
    }

    fn attempt<'a>(&'a self, route: &'a NativeRoute) -> NativeMove<'a> {
        NativeMove {
            jid: &self.jid,
            predecessor: Restored {
                id: ID,
                migration: &[0; 32],
                ca_der: self.ca.der(),
            },
            route,
            operation: Operation {
                id: [7; 16],
                nonce: &DEV,
                csr: &self.csr,
                spki: &self.spki,
            },
            private_key: self.pem.as_bytes(),
        }
    }
}

fn direct() -> NativeRoute {
    NativeRoute::Direct(vec![[10, 0, 0, 1].into(), [10, 0, 0, 2].into()], 7657)
}

#[tokio::test]
async fn malformed_or_stale_move_never_dials() {
    let home = Home::new();
    let other = Home::new();
    let route = direct();
    let (_, _, lookup, _) = fixture().await;
    let options = DialOptions {
        resolver: Some(lookup.clone()),
        ..DialOptions::default()
    };
    let mut bad = home.attempt(&route);
    bad.operation.csr = &other.csr;
    let mut damaged = home.csr.clone();
    *damaged.last_mut().unwrap() ^= 1;
    let mut damaged_signature = home.attempt(&route);
    damaged_signature.operation.csr = &damaged;
    let relay = NativeRoute::Relay {
        origin: "https://example.com".into(),
        jid: other.jid.clone(),
        bundle: Zeroizing::new(vec![1]),
    };
    for attempt in [
        bad,
        damaged_signature,
        NativeMove {
            private_key: other.pem.as_bytes(),
            ..home.attempt(&route)
        },
        NativeMove {
            jid: &other.jid,
            ..home.attempt(&route)
        },
        home.attempt(&relay),
        home.attempt(&NativeRoute::Direct(vec![], 0)),
    ] {
        assert!(attempt.exchange(&options, || panic!()).await.is_err());
    }
    assert!(
        home.attempt(&route)
            .exchange(&options, || false)
            .await
            .is_err()
    );
    assert_eq!(lookup.1.load(Ordering::Acquire), 0);
}

#[tokio::test]
async fn retry_moves_only_on_permitted_legs() {
    let home = Home::new();
    let signer = default_provider()
        .key_provider
        .load_private_key(PrivatePkcs8KeyDer::from(home.key.serialize_der()).into())
        .unwrap()
        .choose_scheme(&[SignatureScheme::ECDSA_NISTP256_SHA256])
        .unwrap();
    let leaf = CertificateParams::default()
        .signed_by(&home.device, &home.ca, &home.key)
        .unwrap();
    let expected = MoveRequest::encode(&[7; 16], &DEV, &home.csr).unwrap();
    let request = MoveRequest::decode(&expected).unwrap();
    let moved = Moved::issue(&request, [9; 16], [5; 32], leaf.der()).unwrap();
    let parents = moved
        .parents(
            &request,
            &[0; 32],
            &jid_bytes_from_spki(&home.key.public_key_der()).unwrap(),
        )
        .unwrap();
    let response = moved.wire().unwrap();
    let route = direct();
    for case in [
        "revoked",
        "cancel",
        "lost",
        "exhausted",
        "wrong-binding",
        "stall",
    ] {
        let (listener, _, lookup, _) = fixture().await;
        let options = DialOptions {
            resolver: Some(lookup.clone()),
            ..DialOptions::default()
        };
        let current = AtomicBool::new(true);
        let peer = serve(
            &listener,
            case,
            &current,
            signer.as_ref(),
            &expected,
            &response,
        );
        let attempt = home.attempt(&route);
        let exchange = attempt.exchange(&options, || current.load(Ordering::Acquire));
        let (result, ()) = timeout(Duration::from_secs(19), async {
            tokio::join!(exchange, peer)
        })
        .await
        .unwrap();
        assert_eq!(
            lookup.1.load(Ordering::Acquire),
            if matches!(case, "revoked" | "cancel") {
                1
            } else {
                2
            }
        );
        match case {
            "revoked" => assert!(result.err() == Some(Failure::Revoked(ID))),
            "cancel" | "exhausted" => assert!(result.err() == Some(Failure::Uncertain)),
            _ => assert!(
                result.is_ok_and(|r| r.response.wire().as_ref() == Some(&response)
                    && r.cid == ca::sha256(leaf.der())
                    && r.parents.dev == parents.dev
                    && r.parents.mig == parents.mig
                    && r.parents.dev != r.parents.mig)
            ),
        }
    }
}

async fn serve(
    listener: &TcpListener,
    case: &str,
    current: &AtomicBool,
    signer: &dyn rustls::sign::Signer,
    expected: &[u8],
    response: &[u8],
) {
    let mut stalled = None;
    for first in [true, false] {
        let (mut tcp, _) = if stalled.is_some() {
            timeout(Duration::from_secs(1), listener.accept())
                .await
                .unwrap()
                .unwrap()
        } else {
            listener.accept().await.unwrap()
        };
        if case == "stall" && first {
            tcp.read_u8().await.unwrap();
            tokio::time::pause();
            stalled = Some(tcp);
            tokio::time::advance(Duration::from_millis(5050)).await;
            tokio::time::resume();
            continue;
        }
        drop(stalled.take());
        if !first && case == "exhausted" {
            return;
        }
        let (tls, auth) = receive_kind(tcp, ProofKind::Move).await;
        let check = if first { case } else { "valid" };
        let mut tls = match send_identity(tls, auth, check, signer).await {
            Ok(tls) => tls,
            Err(_) if case == "revoked" => return,
            Err(_) => continue,
        };
        let mut bytes = vec![0; expected.len()];
        tls.read_exact(&mut bytes).await.unwrap();
        assert_eq!(ca::sha256(&bytes), ca::sha256(expected));
        if first && case == "cancel" {
            current.store(false, Ordering::Release);
            return;
        }
        if first {
            continue;
        }
        current.store(false, Ordering::Release);
        tls.write_all(response).await.unwrap();
        tls.flush().await.unwrap();
        closed(&mut tls).await;
    }
}
