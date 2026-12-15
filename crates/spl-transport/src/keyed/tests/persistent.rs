// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 sol pbc

//! SPL/2 traffic admission through the persistent mux.
use super::*;
use crate::{
    TransportError,
    client::{CarrierIo, CarrierKind, DialedCarrier},
    journal_bridge::{CarrierOpener, new_status},
    journal_bridge_carrier::MuxCarrier,
};
use spl_core::mux::{StreamEnd, StreamItem};
use std::{
    future::{pending, ready},
    pin::Pin,
    sync::Mutex,
};
use tokio::{net::TcpListener, sync::oneshot, time::timeout};

fn generation() -> Generation<'static> {
    Generation {
        id: ID,
        device: &DEV,
    }
}
fn deadline() -> Instant {
    Instant::now() + LIMIT
}

fn connection(io: DuplexStream) -> impl Future<Output = Result<Box<dyn CarrierIo>, Failure>> {
    ready(Ok(Box::new(io) as Box<dyn CarrierIo>))
}

async fn admitted(set: &Carriers, relay: bool) -> (DialedCarrier, TlsStream<DuplexStream>) {
    let (a, b) = duplex(65536);
    let client = set.open(connection(a), relay, generation(), deadline(), |id| {
        ready(id == ID)
    });
    let (result, tls) = tokio::join!(client, async {
        let (mut tls, auth) = receive(b).await;
        tls.write_all(&approve(auth)).await.unwrap();
        tls.flush().await.unwrap();
        tls
    });
    (result.ok().unwrap(), tls)
}

struct Once(Mutex<Option<DialedCarrier>>);
impl CarrierOpener for Once {
    fn proxy_headers(
        &self,
        h: &[(String, String)],
    ) -> Result<Vec<(String, String)>, TransportError> {
        Ok(h.to_vec())
    }
    fn dial_carrier(
        &self,
    ) -> Pin<Box<dyn Future<Output = Result<DialedCarrier, TransportError>> + Send + '_>> {
        Box::pin(ready(Ok(self
            .0
            .lock()
            .unwrap()
            .take()
            .expect("only one proof"))))
    }
}

#[tokio::test]
async fn keyed_direct_preserves_ping_and_reuses_one_admission() {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let std::net::SocketAddr::V4(addr) = listener.local_addr().unwrap() else {
        panic!()
    };
    let server = tokio::spawn(async move {
        let (mut tls, auth) =
            receive_kind(listener.accept().await.unwrap().0, ProofKind::Traffic).await;
        let ping = Frame::control_ping([4; 8]).encode().unwrap();
        tls.write_all(&[approve(auth).as_slice(), &ping].concat())
            .await
            .unwrap();
        tls.flush().await.unwrap();
        let mut decoder = FrameDecoder::new();
        let mut streams = Vec::new();
        let mut pong = false;
        let mut buf = [0; 1024];
        while streams.len() < 2 || !pong {
            let n = tls.read(&mut buf).await.unwrap();
            assert_ne!(n, 0);
            decoder.feed(&buf[..n]);
            for frame in decoder.drain().unwrap() {
                pong |= frame.control_pong_nonce() == Some([4; 8]);
                if frame.flags & FLAG_OPEN != 0 {
                    assert!(frame.payload.starts_with(b"GET /who HTTP/1.1"));
                    assert!(!streams.contains(&frame.stream_id));
                    streams.push(frame.stream_id);
                    let data = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_vec();
                    for (flags, body) in [(FLAG_DATA, data), (FLAG_CLOSE, vec![])] {
                        tls.write_all(&Frame::new(frame.stream_id, flags, body).encode().unwrap())
                            .await
                            .unwrap();
                    }
                    tls.flush().await.unwrap();
                }
            }
        }
        tls
    });
    let set = Carriers::new(ID);
    let mut confirmed = false;
    let dial = set
        .request_after_admission(CarrierRoute::Direct(addr), generation(), deadline(), |id| {
            confirmed = id == ID;
            ready(confirmed)
        })
        .await
        .ok()
        .unwrap();
    assert!(confirmed);
    let mux = MuxCarrier::new(Arc::new(Once(Mutex::new(Some(dial)))), new_status());
    timeout(LIMIT, async {
        for _ in 0..2 {
            let mut rx = mux
                .open_stream("GET", "/who", &[], 0)
                .await
                .unwrap()
                .response;
            assert!(matches!(rx.recv().await, Some(StreamItem::Head(_))));
            assert!(matches!(rx.recv().await,Some(StreamItem::Body(b)) if b==b"ok"));
            assert!(matches!(
                rx.recv().await,
                Some(StreamItem::End(StreamEnd::Close))
            ));
        }
        let _peer = server.await.unwrap();
        mux.shutdown().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn keyed_revocation_closes_siblings_and_pending_admission() {
    let set = Arc::new(Carriers::new(ID));
    let (first, mut peer) = admitted(&set, false).await;
    let (mut io, kind) = first.into_parts();
    assert!(matches!(kind, CarrierKind::Keyed { relay: false }));
    let (idle, mut idle_peer) = admitted(&set, true).await;
    let next = Carriers::new(ID);
    let (other, mut other_peer) = admitted(&next, true).await;
    let (a, b) = duplex(65536);
    let (entered, waiting) = oneshot::channel();
    let old = set.clone();
    let opening = tokio::spawn(async move {
        old.open(connection(a), true, generation(), deadline(), |_| {
            entered.send(()).unwrap();
            pending()
        })
        .await
    });
    let (mut blocked, auth) = receive(b).await;
    blocked.write_all(&approve(auth)).await.unwrap();
    blocked.flush().await.unwrap();
    timeout(LIMIT, waiting).await.unwrap().unwrap();
    let read = tokio::spawn(async move { io.read_u8().await });
    let (a, b) = duplex(65536);
    let attempt = set.open(
        connection(a),
        false,
        generation(),
        deadline(),
        |_| -> std::future::Ready<bool> { panic!() },
    );
    let (result, mut retired) = tokio::join!(attempt, async {
        let (mut tls, auth) = receive(b).await;
        let tomb = Tombstone::derive(&DEV, &[0; 32]).unwrap();
        let Ok(Verified::Revoked(wire)) = auth.verify(Lookup::Retired(ID, &tomb)) else {
            panic!()
        };
        tls.write_all(&wire).await.unwrap();
        tls.flush().await.unwrap();
        tls
    });
    assert!(matches!(result, Err(Failure::Revoked(ID))));
    assert!(timeout(LIMIT, read).await.unwrap().unwrap().is_err());
    assert!(matches!(
        timeout(LIMIT, opening).await.unwrap().unwrap(),
        Err(Failure::Unavailable)
    ));
    for tls in [&mut peer, &mut idle_peer, &mut blocked, &mut retired] {
        closed(tls).await;
    }
    let (mut stream, kind) = idle.into_parts();
    assert!(matches!(kind, CarrierKind::Keyed { relay: true }));
    assert!(stream.write_all(b"x").await.is_err());
    let no_dial = set
        .open(
            async { panic!("retired") },
            true,
            generation(),
            deadline(),
            |_| ready(true),
        )
        .await;
    assert!(matches!(no_dial, Err(Failure::Unavailable)));
    let (mut live, _) = other.into_parts();
    live.write_all(b"y").await.unwrap();
    live.flush().await.unwrap();
    assert_eq!(other_peer.read_u8().await.unwrap(), b'y');
    drop(next);
    closed(&mut other_peer).await;
}

#[tokio::test(start_paused = true)]
async fn keyed_incomplete_or_rejected_never_publishes_or_retires() {
    let set = Carriers::new(ID);
    let wrong = Generation {
        id: [9; 16],
        device: &DEV,
    };
    assert!(
        set.open(
            async { panic!("wrong generation") },
            false,
            wrong,
            deadline(),
            |_| ready(true)
        )
        .await
        .is_err()
    );
    let bad = RelayDevice {
        origin: "https://example.invalid",
        jid: "",
        bundle: &[],
    };
    let refused = set
        .request_after_admission(
            CarrierRoute::Relay(bad),
            generation(),
            deadline(),
            |_| -> std::future::Ready<bool> { panic!() },
        )
        .await;
    assert!(matches!(refused, Err(Failure::Unavailable)));
    for case in 0..4 {
        let (a, b) = duplex(65536);
        let mut called = false;
        let client = set.open(connection(a), true, generation(), deadline(), |_| {
            called = true;
            async move {
                if case == 3 {
                    pending::<()>().await;
                }
                false
            }
        });
        let (result, ()) = tokio::join!(client, async {
            let (mut tls, auth) = receive(b).await;
            let mut wire = approve(auth);
            if case == 0 {
                wire[33] ^= 1;
            }
            tls.write_all(if case == 1 { &wire[..33] } else { &wire })
                .await
                .unwrap();
            tls.flush().await.unwrap();
            closed(&mut tls).await;
        });
        assert_eq!(called, case >= 2);
        assert!(matches!(result, Err(Failure::Unavailable)));
    }
    let (live, mut peer) = admitted(&set, true).await;
    drop(live);
    closed(&mut peer).await;
}

#[tokio::test(start_paused = true)]
async fn keyed_last_poll_revocation_still_retires() {
    let set = Carriers::new(ID);
    let (idle, mut peer) = admitted(&set, false).await;
    let (a, b) = duplex(65536);
    let mut opening = Box::pin(
        set.open(connection(a), false, generation(), deadline(), |_| {
            ready(true)
        }),
    );
    let (mut tls, auth) = tokio::select! {
        result=&mut opening=>panic!("unexpected early outcome {}",result.is_ok()),
        received=receive(b)=>received,
    };
    let tomb = Tombstone::derive(&DEV, &[0; 32]).unwrap();
    let Ok(Verified::Revoked(wire)) = auth.verify(Lookup::Retired(ID, &tomb)) else {
        panic!()
    };
    tls.write_all(&wire).await.unwrap();
    tls.flush().await.unwrap();
    tokio::time::advance(LIMIT).await;
    assert!(matches!(opening.await, Err(Failure::Revoked(ID))));
    closed(&mut peer).await;
    drop(idle);
}

#[tokio::test]
async fn keyed_cancellation_and_explicit_retirement() {
    let set = Arc::new(Carriers::new(ID));
    let (a, b) = duplex(65536);
    let holder = set.clone();
    let attempt = tokio::spawn(async move {
        holder
            .open(connection(a), false, generation(), deadline(), |_| {
                ready(true)
            })
            .await
    });
    let (mut tls, _) = receive(b).await;
    attempt.abort();
    assert!(attempt.await.is_err_and(|e| e.is_cancelled()));
    closed(&mut tls).await;
    let (live, mut peer) = admitted(&set, false).await;
    let (mut reader, mut writer) = tokio::io::split(live.into_parts().0);
    let (read_tx, read_rx) = oneshot::channel();
    let (write_tx, write_rx) = oneshot::channel();
    let reading = tokio::spawn(async move {
        let mut read = Box::pin(reader.read_u8());
        std::future::poll_fn(|cx| {
            assert!(read.as_mut().poll(cx).is_pending());
            std::task::Poll::Ready(())
        })
        .await;
        read_tx.send(()).unwrap();
        assert!(read.await.is_err());
    });
    let writing = tokio::spawn(async move {
        let data = vec![0; 512 * 1024];
        let mut write = Box::pin(writer.write_all(&data));
        std::future::poll_fn(|cx| {
            assert!(write.as_mut().poll(cx).is_pending());
            std::task::Poll::Ready(())
        })
        .await;
        write_tx.send(()).unwrap();
        assert!(write.await.is_err());
    });
    read_rx.await.unwrap();
    write_rx.await.unwrap();
    set.retire();
    timeout(LIMIT, reading).await.unwrap().unwrap();
    timeout(LIMIT, writing).await.unwrap().unwrap();
    let mut data = Vec::new();
    let _ = timeout(LIMIT, peer.read_to_end(&mut data)).await.unwrap();
    assert!(!data.is_empty() && data.len() < 512 * 1024);
}

#[tokio::test]
async fn keyed_retire_closes_a_parked_admission_before_repoll() {
    let set = Carriers::new(ID);
    let (a, b) = duplex(65536);
    let (entered, waiting) = oneshot::channel();
    let mut attempt = Box::pin(
        set.open(connection(a), false, generation(), deadline(), |_| {
            entered.send(()).unwrap();
            pending()
        }),
    );
    let mut peer = tokio::select! {
        _=&mut attempt=>panic!("unexpected handoff"),
        peer=async {
            let (mut tls,auth)=receive(b).await;
            tls.write_all(&approve(auth)).await.unwrap();
            tls.flush().await.unwrap();
            waiting.await.unwrap();
            tls
        }=>peer,
    };
    set.retire();
    closed(&mut peer).await;
    assert!(matches!(attempt.await, Err(Failure::Unavailable)));
}

#[tokio::test]
async fn keyed_hosted_connect_uses_the_bound_origin_only_while_live() {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let origin = format!("https://{}", listener.local_addr().unwrap());
    let jid = "018bcfe5-6800-8000-8000-000000000001";
    let bundle = relay_bundle(jid, &origin);
    let set = Carriers::new(ID);
    let dial = || {
        set.request_after_admission(
            CarrierRoute::Relay(RelayDevice {
                origin: &origin,
                jid,
                bundle: &bundle,
            }),
            generation(),
            deadline(),
            |_| async { panic!() },
        )
    };
    let mut opening = Box::pin(dial());
    let mut peer = tokio::select! {
        _=&mut opening=>panic!("missing relay connection"),
        peer=async{
            let mut socket=listener.accept().await.unwrap().0;
            assert_eq!(socket.read_u8().await.unwrap(),22);
            socket
        }=>peer,
    };
    set.retire();
    let mut rest = Vec::new();
    timeout(LIMIT, peer.read_to_end(&mut rest))
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(opening.await, Err(Failure::Unavailable)));
    assert!(matches!(dial().await, Err(Failure::Unavailable)));
    assert!(
        timeout(Duration::from_millis(50), listener.accept())
            .await
            .is_err()
    );
}
