// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 sol pbc

//! SPL/2 Pairing links and window, Pairing transcript.

use super::*;
use spl_core::pairing::{Pending, Secret, Staged, Version};
use spl_home::{
    Claimed, CommitExchange, Issuance, JournalSigner, PairExchange, PairLeg, Persistence,
    VerifiedCommit, Window,
};
use tokio::io::{AsyncRead, AsyncWrite, DuplexStream};

const W: [u8; 16] = [3; 16];
const SECRET: [u8; 32] = [5; 32];

type Peer = tokio_rustls::client::TlsStream<DuplexStream>;

fn open(version: Version) -> Window {
    Window::open(version, W, Secret::new(SECRET))
}

async fn hello(
    version: Version,
    w: [u8; 16],
    damage: usize,
) -> (PairLeg<DuplexStream>, Peer, Pending) {
    hello_over(version, w, damage, |io| io).await
}

async fn hello_over<S: AsyncRead + AsyncWrite + Unpin>(
    version: Version,
    w: [u8; 16],
    damage: usize,
    wrap: impl FnOnce(DuplexStream) -> S,
) -> (PairLeg<S>, Peer, Pending) {
    let boot = InnerTls::new().unwrap();
    let dial = device(vec![kx_group::SECP384R1], false);
    let (c, s) = duplex(65536);
    let (leg, (peer, pending)) = tokio::join!(boot.select(wrap(s), || None, deadline()), async {
        let mut peer = dial
            .connect("spl.local".try_into().unwrap(), c)
            .await
            .unwrap();
        let mut cb = peer
            .get_ref()
            .1
            .export_keying_material([0; 32], b"EXPORTER-Channel-Binding", Some(&[]))
            .unwrap();
        if damage == 1 {
            cb[0] ^= 1;
        }
        let (pending, mut wire) =
            Pending::begin(version, w, Arc::new(Secret::new(SECRET)), cb).unwrap();
        if damage == 2 {
            wire[17] ^= 1;
        }
        peer.write_all(&wire).await.unwrap();
        peer.flush().await.unwrap();
        (peer, pending)
    });
    let SelectedTls::Pair(leg) = leg.unwrap() else {
        unreachable!()
    };
    (leg, peer, pending)
}

async fn begun<S: AsyncRead + AsyncWrite + Unpin>(
    claim: Claimed<S>,
    mut peer: Peer,
    pending: Pending,
) -> (PairExchange<S>, Staged, Peer) {
    let ca = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let signer = JournalSigner::new(PrivatePkcs8KeyDer::from(ca.serialize_der()).into()).unwrap();
    let exchange = claim
        .begin(&signer, [4; 16], b"ca", b"bundle")
        .await
        .unwrap();
    assert_eq!(peer.read_u8().await.unwrap(), 0x12);
    let len = peer.read_u16().await.unwrap();
    let mut wire = vec![0; 35 + len as usize];
    wire[0] = 0x12;
    wire[1..3].copy_from_slice(&len.to_be_bytes());
    peer.read_exact(&mut wire[3..]).await.unwrap();
    let home = pending.verify_home(&wire).unwrap();
    aws_lc_rs::signature::UnparsedPublicKey::new(
        &aws_lc_rs::signature::ECDSA_P256_SHA256_ASN1,
        ca.public_key_raw(),
    )
    .verify(&home.identity_input, home.signature)
    .unwrap();
    let staged = home
        .transcript
        .stage([6; 16], b"csr", b"leaf", |label, ctx| {
            peer.get_ref()
                .1
                .export_keying_material([0; 32], label, Some(ctx))
                .ok()
        })
        .unwrap();
    (exchange, staged, peer)
}

fn csr(input: &[u8]) -> Result<Option<()>, HomeError> {
    match input {
        b"csr" => Ok(Some(())),
        b"c" | b"cs" => Ok(None),
        _ => Err(HomeError::Closed),
    }
}

fn body(input: &[u8]) -> Result<Option<[u8; 33]>, HomeError> {
    if input.len() < 33 {
        return Ok(None);
    }
    input.try_into().map(Some).map_err(|_| HomeError::Closed)
}

async fn transmit(peer: &mut Peer, bytes: &[u8]) {
    peer.write_all(bytes).await.unwrap();
    peer.flush().await.unwrap();
}

async fn expect_frames(peer: &mut Peer, expected: &[Frame]) {
    let mut decoder = FrameDecoder::new();
    let mut received = vec![];
    while received.len() < expected.len() {
        let more = read_frames(peer, &mut decoder).await;
        assert!(!more.is_empty());
        received.extend(more);
    }
    assert!(received.iter().eq(expected));
}

fn data(id: u32, flags: u8, bytes: &[u8]) -> Frame {
    Frame::new(id, flags | FLAG_DATA, bytes.to_vec())
}

async fn issue<S: AsyncRead + AsyncWrite + Unpin>(
    claim: Claimed<S>,
    peer: Peer,
    pending: Pending,
    half_close: bool,
) -> (Issuance<S>, Staged, Peer) {
    let (exchange, staged, mut peer) = Box::pin(begun(claim, peer, pending)).await;
    let flags = if half_close { FLAG_CLOSE } else { 0 };
    let mut bytes = wire(data(1, FLAG_OPEN, b"c"));
    // framing.md ordering guarantees apply to the control stream too.
    bytes.extend(wire(Frame::control_ping([4; 8])));
    bytes.extend(wire(Frame::control_ping([5; 8])));
    bytes.extend(wire(Frame::window(1, 42)));
    bytes.extend(wire(data(1, flags, b"sr")));
    transmit(&mut peer, &bytes[..5]).await;
    transmit(&mut peer, &bytes[5..]).await;
    let ((), issue) = exchange.request(csr).await.unwrap();
    expect_frames(
        &mut peer,
        &[
            Frame::new(0, FLAG_PONG, vec![4; 8]),
            Frame::new(0, FLAG_PONG, vec![5; 8]),
        ],
    )
    .await;
    (issue, staged, peer)
}

async fn issued(
    claim: Claimed<DuplexStream>,
    peer: Peer,
    pending: Pending,
) -> (CommitExchange<DuplexStream>, Staged, Peer) {
    let (issue, staged, mut peer) = Box::pin(issue(claim, peer, pending, false)).await;
    let exchange = issue
        .issued([6; 16], b"csr", b"leaf", b"issued")
        .await
        .unwrap();
    expect_frames(&mut peer, &[data(1, 0, b"issued")]).await;
    (exchange, staged, peer)
}

async fn commit(
    exchange: CommitExchange<DuplexStream>,
    peer: &mut Peer,
    proof: &[u8],
) -> Result<VerifiedCommit<DuplexStream>, HomeError> {
    transmit(peer, &wire(data(1, 0, proof))).await;
    exchange.request(body).await
}

#[tokio::test(start_paused = true)]
async fn invalid_proof_never_claims_or_consumes() {
    let direct = open(Version::Direct);
    assert!(direct.register().is_none());
    for (version, w, damage) in [
        (Version::Relay, W, 0),
        (Version::Direct, [7; 16], 0),
        (Version::Direct, W, 1),
        (Version::Direct, W, 2),
    ] {
        assert!(direct.direct(hello(version, w, damage).await.0).is_none());
    }
    let active = direct.direct(hello(Version::Direct, W, 0).await.0).unwrap();
    assert!(
        direct
            .direct(hello(Version::Direct, W, 0).await.0)
            .is_none()
    );
    drop(active);
    assert!(
        direct
            .direct(hello(Version::Direct, W, 0).await.0)
            .is_some()
    );
    let relay = open(Version::Relay);
    let other = Window::open(Version::Relay, [8; 16], Secret::new(SECRET));
    let registration = relay.register().unwrap();
    assert!(relay.register().is_none());
    assert!(
        registration
            .claim(hello(Version::Relay, [8; 16], 0).await.0)
            .is_none()
    );
    assert!(
        other
            .register()
            .unwrap()
            .claim(hello(Version::Relay, [8; 16], 0).await.0)
            .is_some()
    );
    assert!(
        relay
            .register()
            .unwrap()
            .claim(hello(Version::Relay, W, 0).await.0)
            .is_some()
    );
    assert!(relay.direct(hello(Version::Relay, W, 0).await.0).is_none());
    relay.close();
    assert!(relay.register().is_none());
}

#[tokio::test(start_paused = true)]
async fn frozen_window_retries_use_original_deadline() {
    let corpus: serde_json::Value =
        serde_json::from_str(include_str!("../../../../../conformance/bundle/spl2.json")).unwrap();
    let mut count = 0;
    for case in corpus["vectors"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|c| c["operation"] == "window_retry")
    {
        let input = &case["inputs"];
        let relay = input["broker_consumed"].as_bool().unwrap();
        let version = if relay {
            Version::Relay
        } else {
            Version::Direct
        };
        let window = open(version);
        let original = window.deadline();
        let (leg, peer, pending) = hello(version, W, 0).await;
        let mut active = if relay {
            window.register().unwrap().claim(leg)
        } else {
            window.direct(leg)
        };
        assert!(active.is_some());
        if input["committed"] == true {
            let (exchange, staged, mut peer) =
                Box::pin(issued(active.take().unwrap(), peer, pending)).await;
            assert!(
                commit(exchange, &mut peer, &staged.commit)
                    .await
                    .unwrap()
                    .persist(|_| Persistence::Stored)
                    .is_ok()
            );
        }
        tokio::time::advance(Duration::from_secs(input["age_seconds"].as_u64().unwrap())).await;
        if input["closed"] == true {
            drop(active.take());
        }
        let lease = window.register();
        assert_eq!(lease.is_some(), case["expected"]["reregister"]);
        if let Some(lease) = &lease {
            assert_eq!(lease.rendezvous(), Some((W, original)));
        }
        let next = hello(version, W, 0).await.0;
        let claim = if relay {
            lease.and_then(|ticket| ticket.claim(next))
        } else {
            window.direct(next)
        };
        assert_eq!(claim.is_some(), case["expected"]["next_hello"]);
        count += 1;
    }
    assert_eq!(count, 5);
}

#[tokio::test(start_paused = true)]
async fn only_proven_current_exchange_can_publish() {
    let mut crossed = None;
    for mode in 0..7 {
        let window = open(Version::Relay);
        let (leg, peer, pending) = hello(Version::Relay, W, 0).await;
        let claim = window.register().unwrap().claim(leg).unwrap();
        let (exchange, staged, mut peer) = Box::pin(issued(claim, peer, pending)).await;
        let mut wire = staged.commit;
        match mode {
            0 => crossed = Some(wire),
            1 => wire[32] ^= 1,
            2 => wire = crossed.unwrap(),
            3 => window.expire().await,
            4 => window.close(),
            _ => {}
        }
        let mut calls = 0;
        let outcome = commit(exchange, &mut peer, &wire)
            .await
            .ok()
            .map(|verified| {
                verified
                    .persist(|parents| {
                        calls += 1;
                        assert!(
                            parents.dev == staged.parents.dev && parents.mig == staged.parents.mig
                        );
                        match mode {
                            0 => Persistence::Stored,
                            5 => Persistence::Uncertain,
                            6 => Persistence::NoWrite,
                            _ => unreachable!(),
                        }
                    })
                    .err()
                    .unwrap_or(Persistence::Stored)
            });
        assert_eq!(calls, usize::from(matches!(mode, 0 | 5 | 6)));
        assert!(
            outcome
                == match mode {
                    0 => Some(Persistence::Stored),
                    5 => Some(Persistence::Uncertain),
                    6 => Some(Persistence::NoWrite),
                    _ => None,
                }
        );
        assert_eq!(window.register().is_some(), matches!(mode, 1 | 2 | 6));
    }
}

#[tokio::test(start_paused = true)]
async fn interrupted_store_cannot_release_the_claim_for_reuse() {
    let window = open(Version::Relay);
    let (leg, peer, pending) = hello(Version::Relay, W, 0).await;
    let claim = window.register().unwrap().claim(leg).unwrap();
    let (exchange, staged, mut peer) = Box::pin(issued(claim, peer, pending)).await;
    let verified = commit(exchange, &mut peer, &staged.commit).await.unwrap();
    let interrupted = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        verified.persist(|_| std::panic::resume_unwind(Box::new(())))
    }));
    assert!(interrupted.is_err());
    assert!(window.register().is_none());
}

async fn ceremony() -> (Window, Claimed<DuplexStream>, Peer, Pending) {
    let window = open(Version::Relay);
    let (leg, peer, pending) = hello(Version::Relay, W, 0).await;
    let claim = window.register().unwrap().claim(leg).unwrap();
    (window, claim, peer, pending)
}

#[tokio::test(start_paused = true)]
async fn both_framings_acknowledge_only_durable_success() {
    for half_close in [false, true] {
        let (window, claim, peer, pending) = ceremony().await;
        let (issue, staged, mut peer) = Box::pin(issue(claim, peer, pending, half_close)).await;
        let exchange = issue
            .issued([6; 16], b"csr", b"leaf", b"issued")
            .await
            .unwrap();
        let expected = vec![data(1, if half_close { FLAG_CLOSE } else { 0 }, b"issued")];
        expect_frames(&mut peer, &expected).await;
        let (id, flags) = if half_close { (3, FLAG_OPEN) } else { (1, 0) };
        let mut request = wire(data(id, flags, &[]));
        request.extend(wire(Frame::new(0, FLAG_PONG, vec![8; 8])));
        request.extend(wire(data(id, 0, &staged.commit[..1])));
        request.extend(wire(data(id, FLAG_CLOSE, &staged.commit[1..])));
        transmit(&mut peer, &request).await;
        let verified = exchange.request(body).await.unwrap();
        let ack = verified.persist(|_| Persistence::Stored).ok().unwrap();
        assert!(window.register().is_none());
        ack.send(b"204").await.unwrap();
        expect_frames(&mut peer, &[data(id, FLAG_CLOSE, b"204")]).await;
        assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
    }
}

#[tokio::test(start_paused = true)]
async fn readable_surplus_cannot_reach_publication() {
    for extra in [
        data(1, 0, b"extra"),
        Frame::new(3, FLAG_OPEN, vec![]),
        Frame::window(7, 1),
        Frame::reset(1, 1),
        data(3, FLAG_OPEN, b"csr"),
    ] {
        let (window, claim, peer, pending) = ceremony().await;
        let (exchange, staged, mut peer) = Box::pin(issued(claim, peer, pending)).await;
        let mut request = wire(data(1, 0, &staged.commit));
        request.extend(wire(extra));
        transmit(&mut peer, &request).await;
        assert!(exchange.request(body).await.is_err());
        assert!(window.register().is_some());
    }
}

#[tokio::test(start_paused = true)]
async fn early_and_pipelined_requests_close_the_leg() {
    for mode in 0..6 {
        let (window, claim, mut peer, pending) = ceremony().await;
        let mut request = wire(data(1, FLAG_OPEN, b"csr"));
        if mode == 0 || mode == 5 {
            if mode == 5 {
                request = wire(Frame::control_ping([1; 8]));
            }
            transmit(&mut peer, &request).await;
            let ca = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
            let signer =
                JournalSigner::new(PrivatePkcs8KeyDer::from(ca.serialize_der()).into()).unwrap();
            assert!(
                claim
                    .begin(&signer, [4; 16], b"ca", b"bundle")
                    .await
                    .is_err()
            );
            assert!(peer.read_u8().await.is_err());
        } else if mode == 1 {
            let (issue, staged, mut peer) = Box::pin(issue(claim, peer, pending, false)).await;
            transmit(&mut peer, &wire(data(3, FLAG_OPEN, &staged.commit))).await;
            assert!(
                issue
                    .issued([6; 16], b"csr", b"leaf", b"issued")
                    .await
                    .is_err()
            );
        } else {
            let (exchange, staged, mut peer) = Box::pin(begun(claim, peer, pending)).await;
            match mode {
                2 => request.extend(wire(data(1, 0, &staged.commit))),
                3 => request = wire(data(1, FLAG_OPEN, b"csrcsr")),
                _ => request = wire(data(1, FLAG_OPEN | FLAG_CLOSE, b"c")),
            }
            transmit(&mut peer, &request).await;
            assert!(exchange.request(csr).await.is_err());
        }
        assert!(window.register().is_some());
    }
}

#[tokio::test(start_paused = true)]
async fn stalled_response_remembers_early_header_but_permits_ping() {
    for ping in [false, true] {
        let (window, claim, peer, pending) = ceremony().await;
        let (issue, staged, mut peer) = Box::pin(issue(claim, peer, pending, false)).await;
        let frame = if ping {
            Frame::control_ping([9; 8])
        } else {
            data(1, 0, &staged.commit)
        };
        let encoded = wire(frame);
        let payload = vec![42; 65536];
        let reply = wire(data(1, 0, &payload));
        let mut actual = vec![0; reply.len()];
        let (result, ()) = tokio::join!(issue.issued([6; 16], b"csr", b"leaf", &payload), async {
            peer.read_exact(&mut actual[..1]).await.unwrap();
            transmit(&mut peer, &encoded[..1]).await;
            peer.read_exact(&mut actual[1..]).await.unwrap();
        });
        assert_eq!(actual, reply);
        let mut tail = encoded[1..].to_vec();
        if ping {
            tail.extend(wire(data(1, 0, &staged.commit)));
        }
        transmit(&mut peer, &tail).await;
        let verified = result.unwrap().request(body).await;
        assert_eq!(verified.is_ok(), ping);
        if ping {
            expect_frames(&mut peer, &[Frame::new(0, FLAG_PONG, vec![9; 8])]).await;
        }
        drop(verified);
        assert!(window.register().is_some());
    }
}

#[tokio::test(start_paused = true)]
async fn closed_expired_and_interrupted_responses() {
    for mode in 0..7 {
        let (window, claim, peer, pending) = ceremony().await;
        if mode == 0 {
            let (issue, _, peer) = Box::pin(issue(claim, peer, pending, false)).await;
            drop(peer);
            assert!(
                issue
                    .issued([6; 16], b"csr", b"leaf", b"issued")
                    .await
                    .is_err()
            );
            assert!(window.register().is_some());
            continue;
        }
        let (exchange, staged, mut peer) = Box::pin(issued(claim, peer, pending)).await;
        if mode == 1 {
            let mut truncated = wire(data(1, 0, &staged.commit));
            truncated.push(0);
            transmit(&mut peer, &truncated).await;
            assert!(exchange.request(body).await.is_err());
            assert!(Clock::now() >= window.deadline());
            continue;
        }
        let verified = commit(exchange, &mut peer, &staged.commit).await.unwrap();
        if mode < 4 {
            if mode == 2 {
                window.close();
            } else {
                window.expire().await;
            }
            assert!(verified.persist(|_| unreachable!()).is_err());
        } else if mode == 4 {
            let ack = verified.persist(|_| Persistence::Stored).ok().unwrap();
            drop(peer);
            assert!(ack.send(b"204").await.is_err());
        } else if mode == 5 {
            let ack = verified.persist(|_| Persistence::Stored).ok().unwrap();
            let start = Clock::now();
            assert!(ack.send(&vec![5; 65536]).await.is_err());
            assert_eq!(Clock::now() - start, Duration::from_secs(5));
        } else {
            let original = window.deadline();
            tokio::time::advance(Duration::from_secs(42)).await;
            assert!(matches!(
                verified.persist(|_| Persistence::NoWrite),
                Err(Persistence::NoWrite)
            ));
            assert_eq!(window.register().unwrap().rendezvous(), Some((W, original)));
            assert!(peer.read_u8().await.is_err());
            continue;
        }
        assert!(window.register().is_none());
    }
}

#[tokio::test(start_paused = true)]
async fn live_half_closed_stream_still_receives_reset_and_credit() {
    for reset in [true, false] {
        let (window, claim, peer, pending) = ceremony().await;
        let (issue, staged, mut peer) = Box::pin(issue(claim, peer, pending, true)).await;
        let terminal = Frame::reset(1, 1);
        let update = if reset {
            Frame::reset(1, 1)
        } else {
            Frame::window(1, 1)
        };
        transmit(&mut peer, &wire(update)).await;
        let reply = issue.issued([6; 16], b"csr", b"leaf", b"issued").await;
        if reset {
            assert!(reply.is_err());
            assert!(peer.read_u8().await.is_err());
            assert!(window.register().is_some());
        } else {
            expect_frames(&mut peer, &[data(1, FLAG_CLOSE, b"issued")]).await;
            let mut request = wire(terminal);
            request.extend(wire(data(3, FLAG_OPEN, &staged.commit)));
            transmit(&mut peer, &request).await;
            let verified = reply.unwrap().request(body).await.unwrap();
            transmit(&mut peer, &wire(Frame::new(3, FLAG_CLOSE, vec![]))).await;
            let ack = verified.persist(|_| Persistence::Stored).ok().unwrap();
            ack.send(b"204").await.unwrap();
            expect_frames(&mut peer, &[data(3, FLAG_CLOSE, b"204")]).await;
            assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
        }
    }
}

#[tokio::test(start_paused = true)]
async fn immediate_peer_need_not_wait_an_extra_turn_after_issuance() {
    for half_close in [false, true] {
        let (_window, claim, peer, pending) = ceremony().await;
        let (issue, staged, mut peer) = Box::pin(issue(claim, peer, pending, half_close)).await;
        let (id, flags) = if half_close { (3, FLAG_OPEN) } else { (1, 0) };
        let (verified, ()) = tokio::join!(biased;
            async {
                let exchange = issue.issued([6;16],b"csr",b"leaf",b"issued").await.unwrap();
                exchange.request(body).await
            },
            async {
                let close = if half_close { FLAG_CLOSE } else { 0 };
                expect_frames(&mut peer,&[data(1,close,b"issued")]).await;
                transmit(&mut peer,&wire(data(id,flags,&staged.commit))).await;
            }
        );
        assert!(verified.is_ok());
    }
}

#[tokio::test(start_paused = true)]
async fn persistence_owns_the_window_until_storage_returns() {
    use std::sync::mpsc::{RecvTimeoutError, channel};
    let (window, claim, peer, pending) = ceremony().await;
    let (exchange, staged, mut peer) = Box::pin(issued(claim, peer, pending)).await;
    let verified = commit(exchange, &mut peer, &staged.commit).await.unwrap();
    let (begin, go) = channel();
    let (signal, waiting) = channel();
    let (done, closed) = channel();
    let owner = &window;
    std::thread::scope(|scope| {
        scope.spawn(move || {
            go.recv_timeout(Duration::from_secs(5)).unwrap();
            signal.send(()).unwrap();
            owner.close();
            done.send(()).unwrap();
        });
        let ack = verified.persist(|_| {
            begin.send(()).unwrap();
            waiting.recv_timeout(Duration::from_secs(5)).unwrap();
            assert_eq!(
                closed.recv_timeout(Duration::from_millis(100)),
                Err(RecvTimeoutError::Timeout)
            );
            Persistence::Stored
        });
        assert!(ack.is_ok());
        closed.recv_timeout(Duration::from_secs(5)).unwrap();
    });
    assert!(window.register().is_none());
}

#[tokio::test(start_paused = true)]
async fn verified_commit_checks_the_original_deadline_without_an_expiry_task() {
    for remaining in [Duration::ZERO, Duration::from_millis(1)] {
        let (window, claim, peer, pending) = ceremony().await;
        let (exchange, staged, mut peer) = Box::pin(issued(claim, peer, pending)).await;
        let verified = commit(exchange, &mut peer, &staged.commit).await.unwrap();
        tokio::time::advance(
            (window.deadline() - Clock::now())
                .checked_sub(remaining)
                .unwrap(),
        )
        .await;
        let mut entered = false;
        let outcome = verified.persist(|_| {
            entered = true;
            Persistence::Stored
        });
        assert_eq!(entered, !remaining.is_zero());
        if entered {
            assert!(outcome.is_ok());
        } else {
            assert!(matches!(outcome, Err(Persistence::NoWrite)));
        }
        assert!(window.register().is_none());
    }
}

#[path = "window/immediate.rs"]
mod immediate;
