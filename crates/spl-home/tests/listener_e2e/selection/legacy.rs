// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 sol pbc

//! SPL/2 Legacy migration, over the selector and a live mux.

use super::*;
use spl_core::migration::Migration;
use spl_home::{
    HomeStream, LegacyLeg, LegacyStop, MigrationIdentity, MigrationSource, ResetReason,
};
use tokio::io::DuplexStream;
use tokio::task::JoinHandle;

type Peer = tokio_rustls::client::TlsStream<DuplexStream>;
type Group = &'static dyn rustls::crypto::SupportedKxGroup;
const ID: [u8; 16] = [8; 16];
const NONCE: [u8; 32] = [7; 32];

fn identity(f: &Fixture) -> MigrationIdentity {
    MigrationIdentity {
        jid: [6; 16],
        cid: sha256(f.client_chain[0].as_ref()),
    }
}

async fn select(f: &Fixture, group: Group, cert: bool) -> (LegacyLeg<DuplexStream>, Peer) {
    let listener = InnerTls::new().unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(f.ca.clone()).unwrap();
    let (policy, client) = if cert {
        (
            verifier(f.ca.clone()),
            device_client_with_groups(f, vec![group]),
        )
    } else {
        (
            rustls::server::WebPkiClientVerifier::no_client_auth(),
            ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth(),
        )
    };
    let (client_io, server_io) = duplex(65536);
    let connector = TlsConnector::from(Arc::new(client));
    let (leg, peer) = tokio::join!(
        listener.select(server_io, || Some(config(f, policy)), deadline()),
        connector.connect("spl.local".try_into().unwrap(), client_io),
    );
    let SelectedTls::Legacy(leg) = leg.unwrap() else {
        unreachable!()
    };
    (leg, peer.unwrap())
}

struct Carrier {
    peer: Peer,
    connection: HomeConnection,
    source: MigrationSource,
    driver: JoinHandle<()>,
    stop: LegacyStop,
}

impl Carrier {
    async fn start(f: &Fixture, group: Group) -> Self {
        let (leg, peer) = select(f, group, true).await;
        assert_eq!(
            peer.get_ref()
                .1
                .negotiated_key_exchange_group()
                .unwrap()
                .name(),
            group.name()
        );
        let admission = leg.admit(Some(identity(f))).unwrap();
        Self {
            peer,
            connection: admission.connection,
            source: admission.migration.unwrap(),
            driver: tokio::spawn(admission.driver),
            stop: admission.stop,
        }
    }

    async fn open(&mut self, id: u32, body: &[u8]) -> HomeStream {
        let frame = Frame::new(id, FLAG_OPEN | FLAG_DATA | FLAG_CLOSE, body.to_vec());
        self.peer.write_all(&wire(frame)).await.unwrap();
        self.peer.flush().await.unwrap();
        let mut stream = self.connection.accept_stream().await.unwrap();
        let mut input = Vec::new();
        stream.read_to_end(&mut input).await.unwrap();
        assert_eq!(input, body);
        stream
    }
}

#[tokio::test]
async fn opt_in_requires_the_actual_verified_leaf() {
    let f = fixture();
    for cert in [true, false] {
        let (leg, _peer) = select(&f, kx_group::SECP384R1, cert).await;
        let mut auth = identity(&f);
        if cert {
            auth.cid[31] ^= 1;
        }
        assert!(leg.admit(Some(auth)).is_err());
    }
    let (leg, mut peer) = select(&f, kx_group::SECP384R1, true).await;
    let mut accepted = leg.admit(Some(identity(&f))).unwrap();
    peer.write_all(&wire(Frame::new(1, FLAG_OPEN, vec![])))
        .await
        .unwrap();
    peer.flush().await.unwrap();
    drop(accepted.stop);
    accepted.driver.await;
    assert!(accepted.connection.accept_stream().await.is_err());
}

#[tokio::test]
async fn migration_only_on_the_original_inner_connection() {
    let f = fixture();
    let auth = identity(&f);
    for group in [kx_group::SECP384R1, kx_group::X25519MLKEM768] {
        let mut left = Carrier::start(&f, group).await;
        let mut right = Carrier::start(&f, group).await;
        let (device, request) = Migration::start(auth.jid, auth.cid, [4; 32]);
        let mut a = left.open(1, &request).await;
        let b = right.open(1, &request).await;
        assert!(left.source.bind(&b).is_none());
        assert!(right.source.bind(&a).is_none());
        let source = left.source.bind(&a).unwrap();
        assert!(
            source
                .prepare(&request[..32], ID, NONCE, deadline())
                .await
                .is_err()
        );
        assert!(
            source
                .prepare(&request, ID, NONCE, Clock::now())
                .await
                .is_err()
        );
        let pending = source
            .prepare(&request, ID, NONCE, deadline())
            .await
            .unwrap();
        let mut stored = None;
        let reply = pending
            .publish(|peer, id, parents| {
                assert!(auth.jid == peer.jid && auth.cid == peer.cid && id == ID);
                stored = Some(parents);
                true
            })
            .unwrap();
        a.write_all(&reply).await.unwrap();
        let response = read_frames(&mut left.peer, &mut FrameDecoder::new()).await;
        assert!(
            response
                .iter()
                .eq(&[Frame::new(1, FLAG_DATA, reply.to_vec())])
        );
        let (received, local) = device
            .accept(&response[0].payload, |label, ctx| {
                left.peer
                    .get_ref()
                    .1
                    .export_keying_material([0; 32], label, Some(ctx))
                    .ok()
            })
            .unwrap();
        let parents = stored.unwrap();
        assert!(received == ID && local.dev == parents.dev && local.mig == parents.mig);
        let other = right.source.bind(&b).unwrap();
        let different = other
            .prepare(&request, ID, NONCE, deadline())
            .await
            .unwrap();
        let (device, _) = Migration::start(auth.jid, auth.cid, [4; 32]);
        let (_, remote) = device
            .accept(&reply, |label, ctx| {
                right
                    .peer
                    .get_ref()
                    .1
                    .export_keying_material([0; 32], label, Some(ctx))
                    .ok()
            })
            .unwrap();
        assert!(remote.dev != local.dev && remote.mig != local.mig);
        assert!(
            different
                .publish(|_, _, p| {
                    assert!(remote.dev == p.dev && remote.mig == p.mig);
                    false
                })
                .is_none()
        );
        drop((left.stop, right.stop));
        left.driver.await.unwrap();
        right.driver.await.unwrap();
    }
}

#[tokio::test(start_paused = true)]
async fn pending_cannot_outlive_its_stream_or_carrier() {
    let f = fixture();
    let auth = identity(&f);
    let (_, request) = Migration::start(auth.jid, auth.cid, [4; 32]);
    for mode in 0..8 {
        let mut home = Carrier::start(&f, kx_group::SECP384R1).await;
        let mut stream = home.open(1, &request).await;
        let source = home.source.bind(&stream).unwrap();
        let pending = source
            .prepare(&request, ID, NONCE, deadline())
            .await
            .unwrap();
        match mode {
            0 => stream.shutdown().await.unwrap(),
            1 => stream.reset(ResetReason::Cancel).unwrap(),
            2 => drop(stream),
            3 => {
                home.peer
                    .write_all(&wire(Frame::reset(1, RESET_CANCEL)))
                    .await
                    .unwrap();
                home.peer.flush().await.unwrap();
            }
            4 => tokio::time::advance(Duration::from_secs(6)).await,
            5 => home.connection.close().unwrap(),
            6 => {
                home.driver.abort();
                assert!(home.driver.await.is_err());
                assert!(pending.publish(|_, _, _| unreachable!()).is_none());
                continue;
            }
            _ => {
                let mut saved = false;
                assert!(
                    pending
                        .publish(|_, _, _| {
                            saved = true;
                            drop(home.stop);
                            true
                        })
                        .is_none()
                );
                assert!(saved);
                home.driver.await.unwrap();
                continue;
            }
        }
        if mode < 4 {
            let next = home.open(3, b"unrelated").await;
            assert!(home.source.bind(&next).is_some());
            assert!(
                source
                    .prepare(&request, ID, NONCE, deadline())
                    .await
                    .is_err()
            );
        }
        assert!(pending.publish(|_, _, _| unreachable!()).is_none());
        drop(home.stop);
        home.driver.await.unwrap();
    }
}

#[tokio::test(start_paused = true)]
async fn stalled_driver_cannot_hold_migration_past_deadline() {
    let f = fixture();
    let auth = identity(&f);
    let (leg, mut peer) = select(&f, kx_group::SECP384R1, true).await;
    let mut accepted = leg.admit(Some(auth)).unwrap();
    let (_, request) = Migration::start(auth.jid, auth.cid, [4; 32]);
    peer.write_all(&wire(Frame::new(
        1,
        FLAG_OPEN | FLAG_DATA | FLAG_CLOSE,
        request.to_vec(),
    )))
    .await
    .unwrap();
    peer.flush().await.unwrap();
    let mut stream = tokio::select! {
        () = &mut accepted.driver => unreachable!(),
        s = accepted.connection.accept_stream() => s.unwrap(),
    };
    let mut received = Vec::new();
    stream.read_to_end(&mut received).await.unwrap();
    assert_eq!(request.as_slice(), received);
    let bound = accepted.migration.unwrap().bind(&stream).unwrap();
    let limit = deadline();
    let mut pending = std::pin::pin!(bound.prepare(&request, ID, NONCE, limit));
    tokio::select! {
        biased;
        _ = &mut pending => unreachable!(),
        () = tokio::task::yield_now() => {}
    }
    let result = tokio::time::timeout_at(limit + Duration::from_secs(1), pending)
        .await
        .unwrap();
    assert!(result.is_err());
    assert!(Clock::now() >= limit);
    drop(accepted.stop);
    accepted.driver.await;
}
