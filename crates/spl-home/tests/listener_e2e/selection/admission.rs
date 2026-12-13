// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 sol pbc

//! proto/spl2.md Device and home proof. No journal or stored credentials.

use super::*;
use spl_core::proof::{Lookup, Outcome, Pending, Refusal, Tombstone};
use spl_home::{Admission, AuthLeg, MAX_STAGED_WRITE_BYTES_PER_STREAM};
use tokio::io::{AsyncRead, AsyncWrite, DuplexStream, ReadBuf};
use tokio::sync::oneshot;
use tokio_rustls::client::TlsStream;

const DEV: [u8; 32] = [41; 32];
const MIG: [u8; 32] = [51; 32];
const ID: [u8; 16] = [1; 16];
const LIVE: Lookup<'static> = Lookup::Live {
    id: ID,
    dev: &DEV,
    mig: &MIG,
};

const PASS: usize = 0;
const STALL: usize = 1;
const FAIL: usize = 2;
const WRITE_FAIL: usize = 3;
const WRITE_STALL: usize = 4;
type OnFlush = Arc<std::sync::Mutex<Option<oneshot::Sender<()>>>>;
struct Gate(DuplexStream, Arc<AtomicUsize>, OnFlush);
impl AsyncRead for Gate {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}
impl AsyncWrite for Gate {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.1.load(Ordering::SeqCst) == WRITE_STALL {
            return Poll::Pending;
        }
        if self.1.load(Ordering::SeqCst) == WRITE_FAIL {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        Pin::new(&mut self.0).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.1.load(Ordering::SeqCst) {
            STALL => Poll::Pending,
            FAIL => Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
            _ => {
                let completion = Pin::new(&mut self.0).poll_flush(cx);
                if matches!(completion, Poll::Ready(Ok(())))
                    && let Some(tx) = self.2.lock().unwrap().take()
                {
                    tx.send(()).unwrap();
                }
                completion
            }
        }
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

struct Attempt {
    peer: TlsStream<DuplexStream>,
    pending: Pending,
    leg: AuthLeg<Gate>,
    gate: Arc<AtomicUsize>,
    on_flush: OnFlush,
    original: [u8; 51],
}
async fn attempt(kind: ProofKind, replay: Option<[u8; 51]>) -> Attempt {
    let boot = InnerTls::new().unwrap();
    let connector = device(vec![kx_group::SECP384R1], false);
    let (c, s) = duplex(65536);
    let on_flush = OnFlush::default();
    let gate = Arc::new(AtomicUsize::new(PASS));
    let (result, (peer, pending, original)) = tokio::join!(
        boot.select(Gate(s, gate.clone(), on_flush.clone()), || None, deadline()),
        async {
            let mut peer = connector
                .connect("spl.local".try_into().unwrap(), c)
                .await
                .unwrap();
            let binding = peer
                .get_ref()
                .1
                .export_keying_material([0; 32], b"EXPORTER-Channel-Binding", Some(&[]))
                .unwrap();
            let parent = match kind {
                ProofKind::Traffic => &DEV,
                ProofKind::Move => &MIG,
            };
            let (pending, original) = Pending::begin(kind, ID, binding, parent).unwrap();
            let frame = match kind {
                ProofKind::Traffic => wire(Frame::new(1, FLAG_OPEN | FLAG_DATA, b"next".to_vec())),
                ProofKind::Move => Vec::new(),
            };
            let auth = replay.unwrap_or(original);
            peer.write_all(&auth[..3]).await.unwrap();
            peer.flush().await.unwrap();
            peer.write_all(&[&auth[3..], &frame].concat())
                .await
                .unwrap();
            peer.flush().await.unwrap();
            (peer, pending, original)
        }
    );
    let SelectedTls::Auth(leg) = result.unwrap() else {
        unreachable!()
    };
    assert!(leg.lookup() == (ID, kind));
    Attempt {
        peer,
        pending,
        leg,
        gate,
        on_flush,
        original,
    }
}

async fn verdict(peer: &mut TlsStream<DuplexStream>) -> [u8; 34] {
    let mut frame = [0; 34];
    peer.read_exact(&mut frame).await.unwrap();
    frame
}

#[tokio::test]
async fn only_live_authorized_proof_gets_its_kind_after_flush() {
    for kind in [ProofKind::Traffic, ProofKind::Move] {
        let Attempt {
            mut peer,
            pending,
            leg,
            ..
        } = attempt(kind, None).await;
        assert!(leg.request().screen(LIVE).is_ok());
        let (tx, rx) = oneshot::channel();
        let mut calls = 0;
        let reply = leg
            .decide(LIVE, MuxLimits::default(), |id, requested| {
                assert!((id, requested) == (ID, kind));
                calls += 1;
                Ok(rx)
            })
            .unwrap();
        assert_eq!(calls, 1);
        let owner = reply.finish(deadline()).await.unwrap();
        let outcome = pending.finish(&verdict(&mut peer).await);
        match owner {
            Admission::Traffic {
                id,
                mut connection,
                driver,
            } => {
                assert!(kind == ProofKind::Traffic && outcome == Outcome::Traffic(id) && id == ID);
                let task = tokio::spawn(driver);
                let mut stream = tokio::time::timeout_at(deadline(), connection.accept_stream())
                    .await
                    .unwrap()
                    .unwrap();
                let mut data = [0; 4];
                stream.read_exact(&mut data).await.unwrap();
                assert_eq!(data, *b"next");
                tx.send(()).unwrap();
                task.await.unwrap();
                assert!(connection.accept_stream().await.is_err());
                assert_eq!(connection.carrier_counts().close, CarrierClose::LocalClose);
            }
            Admission::Move(leg) => {
                assert!(kind == ProofKind::Move && outcome == Outcome::MoveOnly(ID));
                assert_eq!(leg.predecessor(), ID);
                tx.send(()).unwrap();
            }
            Admission::Closed => unreachable!(),
        }
    }
}

#[tokio::test]
async fn refusal_status_and_closure_precede_any_stream() {
    let retired = Tombstone::derive(&DEV, &MIG).unwrap();
    let wrong = Lookup::Live {
        id: ID,
        dev: &MIG,
        mig: &DEV,
    };
    let changed = Tombstone::derive(&MIG, &DEV).unwrap();
    let mut padding = Vec::new();
    for kind in [ProofKind::Traffic, ProofKind::Move] {
        let previous = attempt(kind, None).await.original;
        for (row, old, denial, status) in [
            (LIVE, Some(previous), None, 2),
            (Lookup::Retired(ID, &retired), Some(previous), None, 2),
            (Lookup::Retired(ID, &retired), None, None, 1),
            (wrong, None, None, 2),
            (Lookup::Retired(ID, &changed), None, None, 2),
            (Lookup::Unknown, None, None, 2),
            (Lookup::Unavailable, None, None, 3),
            (LIVE, None, Some(Refusal::Unavailable), 3),
            (LIVE, None, Some(Refusal::Unknown), 2),
        ] {
            let Attempt {
                mut peer,
                pending,
                leg,
                ..
            } = attempt(kind, old).await;
            let mut other = ID;
            other[0] ^= 1;
            for mismatch in [
                Lookup::Live {
                    id: other,
                    dev: &DEV,
                    mig: &MIG,
                },
                Lookup::Retired(other, &retired),
                Lookup::Unknown,
            ] {
                assert!(matches!(
                    leg.request().screen(mismatch),
                    Err(Refusal::Unknown)
                ));
            }
            assert!(matches!(
                leg.request().screen(Lookup::Unavailable),
                Err(Refusal::Unavailable)
            ));
            assert_eq!(
                leg.request().screen(Lookup::Retired(ID, &retired)).is_ok(),
                old.is_none()
            );
            assert_eq!(
                leg.request().screen(row).is_ok(),
                status == 1 || denial.is_some()
            );
            // The last screen is live, even if the current key or posture
            // has changed by the time the serialized decision runs.
            assert_eq!(leg.request().screen(LIVE).is_ok(), old.is_none());
            let mut called = false;
            let expected = denial.is_some();
            let reply = leg
                .decide(row, MuxLimits::default(), |id, requested| {
                    called = true;
                    assert!((id, requested) == (ID, kind));
                    Err(denial.unwrap())
                })
                .unwrap();
            assert_eq!(called, expected);
            assert!(matches!(
                reply.finish(deadline()).await.unwrap(),
                Admission::Closed
            ));
            let frame = verdict(&mut peer).await;
            assert_eq!(&frame[..2], &[2, status]);
            if status == 1 {
                assert!(pending.finish(&frame) == Outcome::Revoked(ID));
            } else {
                assert!(pending.finish(&frame) == Outcome::Retry);
                assert!(!padding.iter().any(|v: &Vec<u8>| v == &frame[2..]));
                padding.push(frame[2..].to_vec());
            }
            assert!(peer.read_u8().await.is_err());
        }
    }
}

#[tokio::test(start_paused = true)]
async fn no_handoff_on_lost_verdict_or_expiry() {
    for kind in [ProofKind::Traffic, ProofKind::Move] {
        for mode in [WRITE_FAIL, FAIL, STALL, PASS] {
            let Attempt {
                leg, gate, peer, ..
            } = attempt(kind, None).await;
            let (_tx, rx) = oneshot::channel();
            let reply = leg
                .decide(LIVE, MuxLimits::default(), |_, _| Ok(rx))
                .unwrap();
            gate.store(mode, Ordering::SeqCst);
            let end = if mode == PASS {
                Clock::now()
            } else {
                deadline()
            };
            assert!(reply.finish(end).await.is_err());
            if mode == STALL {
                assert!(Clock::now() >= end);
            }
            drop(peer);
        }
        let Attempt {
            leg, gate, peer, ..
        } = attempt(kind, None).await;
        let (_tx, rx) = oneshot::channel();
        let reply = leg
            .decide(LIVE, MuxLimits::default(), |_, _| Ok(rx))
            .unwrap();
        gate.store(STALL, Ordering::SeqCst);
        let mut finish = std::pin::pin!(reply.finish(deadline()));
        tokio::select! {biased; _=&mut finish=>unreachable!(), ()=tokio::task::yield_now()=>{}}
        tokio::time::advance(Duration::from_secs(6)).await;
        gate.store(PASS, Ordering::SeqCst);
        assert!(finish.await.is_err());
        drop(peer);
    }
}

#[tokio::test]
async fn cancellation_beats_flush_and_buffered_open() {
    for phase in 0..3 {
        for signal in [true, false] {
            let Attempt {
                leg,
                gate,
                mut peer,
                ..
            } = attempt(ProofKind::Traffic, None).await;
            let (tx, rx) = oneshot::channel();
            let reply = leg
                .decide(LIVE, MuxLimits::default(), |_, _| Ok(rx))
                .unwrap();
            let cancel = move || {
                if signal {
                    tx.send(()).unwrap();
                } else {
                    drop(tx);
                }
            };
            if phase == 0 {
                cancel();
                assert!(reply.finish(deadline()).await.is_err());
                assert!(peer.read_u8().await.is_err());
            } else if phase == 1 {
                gate.store(STALL, Ordering::SeqCst);
                let mut finish = std::pin::pin!(reply.finish(deadline()));
                tokio::select! {biased; _=&mut finish=>unreachable!(), ()=tokio::task::yield_now()=>{}}
                cancel();
                gate.store(PASS, Ordering::SeqCst);
                assert!(finish.await.is_err());
            } else {
                let Admission::Traffic {
                    mut connection,
                    driver,
                    ..
                } = reply.finish(deadline()).await.unwrap()
                else {
                    unreachable!()
                };
                cancel();
                tokio::time::timeout_at(deadline(), driver).await.unwrap();
                assert!(connection.accept_stream().await.is_err());
                assert_eq!(connection.carrier_counts().close, CarrierClose::LocalClose);
            }
        }
    }
}

#[tokio::test]
async fn cancellation_wakes_writer_blocked_on_full_staging() {
    blocked_writer(Stop::Cancel).await;
}

#[tokio::test]
async fn peer_reset_wakes_writer_blocked_on_full_staging() {
    blocked_writer(Stop::Reset).await;
}

#[tokio::test]
async fn peer_reset_wakes_writer_before_stalled_pong() {
    blocked_writer(Stop::StalledPong).await;
}

enum Stop {
    Cancel,
    Reset,
    StalledPong,
}

async fn blocked_writer(stop: Stop) {
    let Attempt {
        leg,
        mut peer,
        gate,
        ..
    } = attempt(ProofKind::Traffic, None).await;
    let (tx, rx) = oneshot::channel();
    let reply = leg
        .decide(LIVE, MuxLimits::default(), |_, _| Ok(rx))
        .unwrap();
    let Admission::Traffic {
        mut connection,
        driver,
        ..
    } = reply.finish(deadline()).await.unwrap()
    else {
        unreachable!()
    };
    let task = tokio::spawn(driver);
    let mut stream = tokio::time::timeout_at(deadline(), connection.accept_stream())
        .await
        .unwrap()
        .unwrap();
    // Consume the full stream window, then deliberately withhold WINDOW.
    let _ = verdict(&mut peer).await;
    stream.write_all(&vec![0; INITIAL_WINDOW]).await.unwrap();
    tokio::time::timeout_at(deadline(), async {
        let mut decoder = FrameDecoder::new();
        let mut count = 0;
        while count < INITIAL_WINDOW {
            for frame in read_frames(&mut peer, &mut decoder).await {
                assert_eq!(frame.flags, FLAG_DATA);
                count += frame.payload.len();
            }
        }
        assert_eq!(count, INITIAL_WINDOW);
    })
    .await
    .unwrap();
    let (ready, waiting) = oneshot::channel();
    let writer = tokio::spawn(async move {
        stream
            .write_all(&vec![0; MAX_STAGED_WRITE_BYTES_PER_STREAM])
            .await
            .unwrap();
        let mut write = std::pin::pin!(stream.write_all(b"x"));
        tokio::select! {biased; _=&mut write=>unreachable!(), ()=std::future::ready(())=>{}}
        ready.send(()).unwrap();
        write.await
    });
    waiting.await.unwrap();
    if matches!(stop, Stop::Cancel) {
        tx.send(()).unwrap();
        assert!(
            tokio::time::timeout_at(deadline(), writer)
                .await
                .unwrap()
                .unwrap()
                .is_err()
        );
    } else {
        let mut bytes = wire(Frame::reset(1, RESET_CANCEL));
        let stall = matches!(stop, Stop::StalledPong);
        if stall {
            gate.store(WRITE_STALL, Ordering::SeqCst);
            bytes.extend(wire(Frame::control_ping([9; 8])));
        } else {
            bytes.extend(wire(Frame::new(3, FLAG_OPEN | FLAG_DATA, b"ok".to_vec())));
        }
        peer.write_all(&bytes).await.unwrap();
        peer.flush().await.unwrap();
        if !stall {
            tokio::time::timeout_at(deadline(), async {
                let mut next = connection.accept_stream().await.unwrap();
                assert_eq!(next.id(), 3);
                let mut buf = [0; 2];
                next.read_exact(&mut buf).await.unwrap();
                assert_eq!(&buf, b"ok");
            })
            .await
            .unwrap();
        }
        let err = tokio::time::timeout_at(deadline(), writer)
            .await
            .unwrap()
            .unwrap()
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::ConnectionReset);
        tx.send(()).unwrap();
    }
    tokio::time::timeout_at(deadline(), task)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(connection.carrier_counts().close, CarrierClose::LocalClose);
    drop(peer);
}

#[tokio::test]
async fn cancellation_inside_successful_flush_prevents_handoff() {
    for kind in [ProofKind::Traffic, ProofKind::Move] {
        let Attempt {
            leg,
            on_flush,
            peer,
            ..
        } = attempt(kind, None).await;
        let (tx, rx) = oneshot::channel();
        let reply = leg
            .decide(LIVE, MuxLimits::default(), |_, _| Ok(rx))
            .unwrap();
        *on_flush.lock().unwrap() = Some(tx);
        assert!(matches!(
            reply.finish(deadline()).await,
            Err(HomeError::Closed)
        ));
        assert!(on_flush.lock().unwrap().is_none());
        drop(peer);
    }
}

#[tokio::test(start_paused = true)]
async fn expired_blocked_write_sends_no_verdict() {
    for kind in [ProofKind::Traffic, ProofKind::Move] {
        let Attempt {
            leg,
            gate,
            mut peer,
            ..
        } = attempt(kind, None).await;
        let (_tx, rx) = oneshot::channel();
        let reply = leg
            .decide(LIVE, MuxLimits::default(), |_, _| Ok(rx))
            .unwrap();
        gate.store(WRITE_STALL, Ordering::SeqCst);
        {
            let mut finish = std::pin::pin!(reply.finish(deadline()));
            tokio::select! {biased; _=&mut finish=>unreachable!(), ()=tokio::task::yield_now()=>{}}
            tokio::time::advance(Duration::from_secs(6)).await;
            gate.store(PASS, Ordering::SeqCst);
            assert!(matches!(finish.await, Err(HomeError::Closed)));
        }
        assert!(
            tokio::time::timeout_at(deadline(), peer.read_u8())
                .await
                .unwrap()
                .is_err()
        );
    }
}

#[path = "movement.rs"]
mod movement;
