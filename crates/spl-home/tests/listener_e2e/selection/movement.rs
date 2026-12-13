// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 sol pbc

//! SPL/2 Phone move and revocation. The test client verifies the CA before MOVE.

use super::*;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1, UnparsedPublicKey};
use spl_core::movement::{MoveRequest, Moved, Receipt};
use spl_home::{JournalSigner, MoveLeg};

type Peer = TlsStream<DuplexStream>;

async fn admitted() -> (MoveLeg<Gate>, Peer, oneshot::Sender<()>, OnFlush) {
    let Attempt {
        leg,
        mut peer,
        pending,
        on_flush,
        ..
    } = attempt(ProofKind::Move, None).await;
    let (tx, rx) = oneshot::channel();
    let Admission::Move(leg) = leg
        .decide(LIVE, MuxLimits::default(), |_, _| Ok(rx))
        .unwrap()
        .finish(deadline())
        .await
        .unwrap()
    else {
        unreachable!()
    };
    assert!(pending.finish(&verdict(&mut peer).await) == Outcome::MoveOnly(ID));
    (*leg, peer, tx, on_flush)
}

fn issuer() -> (JournalSigner, KeyPair) {
    let ca = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let signer = JournalSigner::new(PrivatePkcs8KeyDer::from(ca.serialize_der()).into()).unwrap();
    (signer, ca)
}

async fn identity(peer: &mut Peer, ca: &KeyPair) {
    let binding = peer
        .get_ref()
        .1
        .export_keying_material([0; 32], b"EXPORTER-Channel-Binding", Some(&[]))
        .unwrap();
    assert_eq!(peer.read_u8().await.unwrap(), 0x33);
    let mut sig = vec![0; peer.read_u16().await.unwrap() as usize];
    peer.read_exact(&mut sig).await.unwrap();
    for (cb, id, valid) in [
        (binding, ID, true),
        ([0; 32], ID, false),
        (binding, [0; 16], false),
    ] {
        let mut message = vec![];
        for field in [b"solstone/spl/move/ident/v2".as_slice(), &cb, &id] {
            message.extend((field.len() as u16).to_be_bytes());
            message.extend_from_slice(field);
        }
        let key = UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, ca.public_key_raw());
        assert_eq!(key.verify(&message, &sig).is_ok(), valid);
    }
}

fn request() -> Vec<u8> {
    MoveRequest::encode(&[3; 16], &[4; 32], b"opaque csr").unwrap()
}

#[tokio::test]
async fn identity_precedes_move_and_exact_replay_on_a_new_leg() {
    let (signer, ca) = issuer();
    let wrong = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
    assert!(JournalSigner::new(PrivatePkcs8KeyDer::from(wrong.serialize_der()).into()).is_err());
    let original = MoveRequest::decode(&request()).unwrap();
    let response = Moved::issue(&original, [5; 16], [6; 32], b"opaque leaf").unwrap();
    let expected = response.wire().unwrap();
    let receipt = Receipt::new(ID, original, response).unwrap();
    for round in 0..4 {
        let (leg, mut peer, tx, on_flush) = admitted().await;
        let (exchange, ()) = tokio::join!(leg.receive(&signer, deadline()), async {
            identity(&mut peer, &ca).await;
            let mut wire = request();
            if round == 2 {
                wire[51] ^= 1;
            }
            for part in wire.chunks(7) {
                peer.write_all(part).await.unwrap();
                peer.flush().await.unwrap();
            }
        });
        let exchange = exchange.unwrap();
        let (id, input) = exchange.request();
        assert_eq!(id, ID);
        assert_eq!(input.operation(), [3; 16]);
        if round == 3 {
            *on_flush.lock().unwrap() = Some(tx);
            assert!(exchange.respond(&receipt).await.is_err());
            assert!(on_flush.lock().unwrap().is_none());
        } else if round == 2 {
            assert!(exchange.respond(&receipt).await.is_err());
            assert!(peer.read_u8().await.is_err());
        } else {
            exchange.respond(&receipt).await.unwrap();
            let mut response = vec![0; expected.len()];
            peer.read_exact(&mut response).await.unwrap();
            assert_eq!(response, expected);
            assert!(peer.read_u8().await.is_err());
        }
    }
}

#[tokio::test(start_paused = true)]
async fn no_move_after_timeout_or_cancel_or_malformed_frame() {
    let (signer, ca) = issuer();
    for round in 0..6 {
        let (leg, mut peer, tx, _) = admitted().await;
        if round == 0 {
            drop(tx);
            assert!(leg.receive(&signer, deadline()).await.is_err());
            assert!(peer.read_u8().await.is_err());
            continue;
        }
        let end = deadline();
        let (result, ()) = tokio::join!(leg.receive(&signer, end), async {
            identity(&mut peer, &ca).await;
            match round {
                1 => {
                    tx.send(()).unwrap();
                }
                2 => {
                    tokio::time::advance(Duration::from_secs(6)).await;
                }
                3 => {
                    peer.write_all(&[vec![0x01], request()].concat())
                        .await
                        .unwrap();
                    peer.flush().await.unwrap();
                }
                4 => {
                    peer.write_all(&request()[..52]).await.unwrap();
                    peer.shutdown().await.unwrap();
                }
                _ => {
                    let mut frame = request();
                    frame[49..51].fill(0);
                    peer.write_all(&frame).await.unwrap();
                    peer.flush().await.unwrap();
                }
            }
        });
        assert!(result.is_err());
        assert_eq!(Clock::now() >= end, round == 2);
    }
}
