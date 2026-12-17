// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 sol pbc

use super::*;
use crate::{
    DialOptions, HostResolver,
    session::{NativeProof, NativeRoute, NativeSlot, SessionUpgradeResult, SplSession},
};
use std::{net::SocketAddr, sync::atomic::AtomicUsize};
use tokio::{net::TcpListener, time::timeout};
use zeroize::Zeroizing;

#[derive(Default)]
struct Slot {
    stale: AtomicBool,
    fail: AtomicBool,
    current_calls: AtomicUsize,
    proof_calls: AtomicUsize,
    admitted: AtomicUsize,
    confirmed: AtomicBool,
    removed: AtomicBool,
}

impl NativeSlot for Slot {
    fn current(&self) -> bool {
        self.current_calls.fetch_add(1, Ordering::AcqRel);
        !self.stale.load(Ordering::Acquire) && !self.removed.load(Ordering::Acquire)
    }
    fn proof(&self) -> Option<NativeProof> {
        self.proof_calls.fetch_add(1, Ordering::AcqRel);
        self.current().then(|| NativeProof {
            id: ID,
            device: Zeroizing::new(DEV),
            route: NativeRoute::Direct(vec![[10, 0, 0, 1].into(), [10, 0, 0, 2].into()], 7657),
        })
    }
    fn admitted(&self) -> bool {
        if !self.current() || self.fail.load(Ordering::Acquire) {
            return false;
        }
        let earlier = self.admitted.fetch_add(1, Ordering::AcqRel);
        assert_eq!(self.confirmed.swap(true, Ordering::AcqRel), earlier > 0);
        true
    }
    fn revoked(&self) {
        assert!(!self.removed.swap(true, Ordering::AcqRel));
    }
}

struct Lookup(SocketAddr, AtomicUsize);
impl HostResolver for Lookup {
    fn resolve(&self, host: &str, port: u16) -> std::io::Result<Vec<SocketAddr>> {
        assert!(matches!(host, "10.0.0.1" | "10.0.0.2"));
        assert_eq!(port, 7657);
        self.1.fetch_add(1, Ordering::AcqRel);
        Ok(vec![self.0])
    }
}
async fn fixture() -> (TcpListener, Arc<Slot>, Arc<Lookup>, Arc<SplSession>) {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let slot = Arc::new(Slot::default());
    let lookup = Arc::new(Lookup(listener.local_addr().unwrap(), AtomicUsize::new(0)));
    let session = Arc::new(SplSession::new_keyed(
        ID,
        slot.clone(),
        DialOptions {
            resolver: Some(lookup.clone()),
            ..DialOptions::default()
        },
    ));
    (listener, slot, lookup, session)
}

async fn peer(listener: &TcpListener, code: u8) -> TlsStream<tokio::net::TcpStream> {
    let (mut tls, auth) =
        receive_kind(listener.accept().await.unwrap().0, ProofKind::Traffic).await;
    let wire = if code == 0 {
        approve(auth)
    } else {
        let tomb = Tombstone::derive(&DEV, &[0; 32]).unwrap();
        let Ok(Verified::Revoked(mut wire)) = auth.verify(LookupProof::Retired(ID, &tomb)) else {
            panic!()
        };
        wire[1] = code;
        wire
    };
    tls.write_all(&wire).await.unwrap();
    tls.flush().await.unwrap();
    tls
}
use spl_core::proof::Lookup as LookupProof;

async fn eof(tls: &mut TlsStream<tokio::net::TcpStream>) {
    assert!(!matches!(timeout(LIMIT,tls.read(&mut [0;1])).await.unwrap(),Ok(n) if n>0));
}

async fn serve_n(tls: &mut TlsStream<tokio::net::TcpStream>, expected_requests: usize) {
    let mut decoder = FrameDecoder::new();
    let mut buf = [0; 2048];
    let mut seen = (0, 0);
    loop {
        let count = match tls.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => n,
        };
        decoder.feed(&buf[..count]);
        for frame in decoder.drain().unwrap() {
            if let Some(pong) = frame.control_pong() {
                assert_eq!(seen.1, 0);
                tls.write_all(&pong.encode().unwrap()).await.unwrap();
                seen.0 += 1;
            }
            if frame.flags & FLAG_OPEN != 0 {
                let headers = std::str::from_utf8(&frame.payload)
                    .unwrap()
                    .to_ascii_lowercase();
                assert!(headers.starts_with("get /who http/1.1"));
                assert!(headers.contains("x-test: kept"));
                assert!(!headers.contains("authorization:"));
                let data = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_vec();
                for (flags, payload) in [(FLAG_DATA, data), (FLAG_CLOSE, vec![])] {
                    tls.write_all(
                        &Frame::new(frame.stream_id, flags, payload)
                            .encode()
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                }
                seen.1 += 1;
            }
            tls.flush().await.unwrap();
        }
    }
    assert!((1..=2).contains(&seen.0));
    assert_eq!(seen.1, expected_requests);
}

#[tokio::test]
async fn recheck_existing_carrier_before_ping_or_new_stream() {
    for ping in [true, false] {
        let (listener, slot, lookup, session) = fixture().await;
        let server = async {
            let mut first = peer(&listener, 2).await;
            eof(&mut first).await;
            let mut active = peer(&listener, 0).await;
            serve_n(&mut active, 1).await;
        };
        let client = async {
            session.connect(None).await.unwrap();
            assert!(slot.confirmed.load(Ordering::Acquire));
            session.connect(None).await.unwrap();
            assert!(matches!(
                session.request_upgrade(None).await,
                SessionUpgradeResult::Unreachable
            ));
            assert!(session.update_relay(None, None).await.is_err());
            let headers = [
                ("aUthorization".into(), "hidden".into()),
                ("PROXY-AUTHORIZATION".into(), "hidden".into()),
                ("X-Test".into(), "kept".into()),
            ];
            let response = session
                .request("GET", "/who", &headers, &[], 10, true)
                .await
                .unwrap();
            assert_eq!(response.status, 200);
            if ping {
                slot.stale.store(true, Ordering::Release);
                assert!(session.connect(None).await.is_err());
                session.shutdown().await;
            } else {
                // Push-based retirement rejects subsequent streams without
                // calling NativeSlot::current().
                let before = slot.current_calls.load(Ordering::Acquire);
                session.shutdown().await;
                assert!(
                    session
                        .request("GET", "/who", &[], &[], 10, true)
                        .await
                        .is_err()
                );
                assert_eq!(slot.current_calls.load(Ordering::Acquire), before);
            }
            assert_eq!(lookup.1.load(Ordering::Acquire), 2);
            assert_eq!(slot.admitted.load(Ordering::Acquire), 1);
            assert!(!slot.removed.load(Ordering::Acquire));
        };
        timeout(LIMIT, async { tokio::join!(client, server) })
            .await
            .unwrap();
    }
}

#[tokio::test]
async fn steady_state_requests_do_not_call_slot_current() {
    let (listener, slot, lookup, session) = fixture().await;
    let server = async {
        let mut active = peer(&listener, 0).await;
        serve_n(&mut active, 5).await;
    };
    let client = async {
        session.connect(None).await.unwrap();
        assert_eq!(lookup.1.load(Ordering::Acquire), 1);
        assert_eq!(slot.proof_calls.load(Ordering::Acquire), 1);
        assert_eq!(slot.admitted.load(Ordering::Acquire), 1);
        let calls_after_connect = slot.current_calls.load(Ordering::Acquire);
        let headers = [("X-Test".into(), "kept".into())];
        for i in 0..5 {
            if i == 3 {
                // Flipping stale without calling shutdown() must not invoke
                // current() during steady-state stream opens.
                slot.stale.store(true, Ordering::Release);
            }
            let response = session
                .request("GET", "/who", &headers, &[], 10, true)
                .await
                .unwrap();
            assert_eq!(response.status, 200);
        }
        assert_eq!(
            slot.current_calls.load(Ordering::Acquire),
            calls_after_connect
        );
        session.shutdown().await;
    };
    timeout(LIMIT, async { tokio::join!(client, server) })
        .await
        .unwrap();
}

#[tokio::test]
async fn owner_retires_when_slot_flips_stale_between_candidates() {
    let (listener, slot, lookup, session) = fixture().await;
    let server = async {
        let mut first = peer(&listener, 2).await;
        slot.stale.store(true, Ordering::Release);
        eof(&mut first).await;
    };
    let client = async {
        assert!(session.connect(None).await.is_err());
        assert_eq!(lookup.1.load(Ordering::Acquire), 1);
        assert_eq!(slot.proof_calls.load(Ordering::Acquire), 1);
        // Flip stale back to false: the permanent retirement latch must still
        // reject the second connect without calling current() or proof().
        slot.stale.store(false, Ordering::Release);
        let calls_after_retire = slot.current_calls.load(Ordering::Acquire);
        assert!(session.connect(None).await.is_err());
        assert_eq!(slot.proof_calls.load(Ordering::Acquire), 1);
        assert_eq!(
            slot.current_calls.load(Ordering::Acquire),
            calls_after_retire
        );
        session.shutdown().await;
    };
    timeout(LIMIT, async { tokio::join!(client, server) })
        .await
        .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shutdown_waits_for_in_flight_admitted_after_abort() {
    use std::sync::{Mutex, mpsc};
    struct HeldAdmit {
        slot: Slot,
        entered: tokio::sync::Notify,
        release: Mutex<mpsc::Receiver<()>>,
        finished: AtomicBool,
    }
    impl NativeSlot for HeldAdmit {
        fn current(&self) -> bool {
            self.slot.current()
        }
        fn proof(&self) -> Option<NativeProof> {
            self.slot.proof()
        }
        fn admitted(&self) -> bool {
            self.entered.notify_one();
            self.release.lock().unwrap().recv_timeout(LIMIT).unwrap();
            self.finished.store(true, Ordering::Release);
            true
        }
        fn revoked(&self) {
            panic!()
        }
    }
    timeout(LIMIT, async {
        let (server, _, lookup, _) = fixture().await;
        let (release, rx) = mpsc::channel();
        let held = Arc::new(HeldAdmit {
            slot: Slot::default(),
            entered: tokio::sync::Notify::new(),
            release: Mutex::new(rx),
            finished: AtomicBool::new(false),
        });
        let session = Arc::new(SplSession::new_keyed(
            ID,
            held.clone(),
            DialOptions {
                resolver: Some(lookup),
                ..DialOptions::default()
            },
        ));
        let other = session.clone();
        let opening = tokio::spawn(async move { other.connect(None).await });
        let mut tls = peer(&server, 0).await;
        held.entered.notified().await;
        // Abort and join `opening` first so the `dialing` guard is dropped
        // before polling `shutdown()`, proving `in_flight` holds it.
        opening.abort();
        assert!(opening.await.unwrap_err().is_cancelled());
        let mut shutdown = Box::pin(session.shutdown());
        tokio::select! {
            biased;
            () = &mut shutdown => panic!("shutdown returned while admitted() was still running"),
            () = std::future::ready(()) => {}
        }
        assert!(!held.finished.load(Ordering::Acquire));
        release.send(()).unwrap();
        shutdown.await;
        assert!(held.finished.load(Ordering::Acquire));
        eof(&mut tls).await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn refuse_local_failure_and_revoke_only_after_authenticated_reply() {
    for code in [0, 1] {
        let (listener, slot, lookup, session) = fixture().await;
        slot.fail.store(true, Ordering::Release);
        let server = async { eof(&mut peer(&listener, code).await).await };
        let client = async {
            assert!(session.connect(None).await.is_err());
            assert!(session.request_reconnect(None).await.is_err());
            assert_eq!(lookup.1.load(Ordering::Acquire), 1);
            assert_eq!(slot.removed.load(Ordering::Acquire), code == 1);
            session.shutdown().await;
        };
        timeout(LIMIT, async { tokio::join!(client, server) })
            .await
            .unwrap();
    }
}

#[tokio::test]
async fn shutdown_interrupts_pending_admission() {
    timeout(LIMIT, async {
        let (listener, slot, _, session) = fixture().await;
        let other = session.clone();
        let opening = tokio::spawn(async move { other.connect(None).await });
        let (mut tls, _) =
            receive_kind(listener.accept().await.unwrap().0, ProofKind::Traffic).await;
        session.shutdown().await;
        eof(&mut tls).await;
        assert!(opening.await.unwrap().is_err());
        assert!(!slot.removed.load(Ordering::Acquire));
    })
    .await
    .unwrap();
}

async fn respond(tls: &mut TlsStream<tokio::net::TcpStream>, before_pong: impl FnOnce()) {
    let mut decoder = FrameDecoder::new();
    let mut buf = [0; 1024];
    loop {
        let count = tls.read(&mut buf).await.unwrap();
        assert_ne!(count, 0);
        decoder.feed(&buf[..count]);
        if let Some(pong) = decoder
            .drain()
            .unwrap()
            .into_iter()
            .find_map(|f| f.control_pong())
        {
            before_pong();
            tls.write_all(&pong.encode().unwrap()).await.unwrap();
            tls.flush().await.unwrap();
            break;
        }
    }
}

#[tokio::test]
async fn slot_changes_while_waiting_for_pong() {
    let (listener, slot, lookup, session) = fixture().await;
    let server = async {
        let mut tls = peer(&listener, 0).await;
        respond(&mut tls, || slot.stale.store(true, Ordering::Release)).await;
        eof(&mut tls).await;
    };
    let client = async {
        assert!(session.connect(None).await.is_err());
        assert_eq!(lookup.1.load(Ordering::Acquire), 1);
        assert!(!slot.removed.load(Ordering::Acquire));
        session.shutdown().await;
    };
    timeout(LIMIT, async { tokio::join!(client, server) })
        .await
        .unwrap();
}

#[tokio::test]
async fn confirmed_reconnect_proves_again_without_reissuing() {
    let (listener, slot, lookup, session) = fixture().await;
    let server = async {
        for _ in 0..2 {
            let mut tls = peer(&listener, 0).await;
            respond(&mut tls, || {}).await;
            eof(&mut tls).await;
        }
    };
    let client = async {
        session.connect(None).await.unwrap();
        session.request_reconnect(None).await.unwrap();
        assert_eq!(lookup.1.load(Ordering::Acquire), 2);
        assert_eq!(slot.admitted.load(Ordering::Acquire), 2);
        session.shutdown().await;
    };
    timeout(LIMIT, async { tokio::join!(client, server) })
        .await
        .unwrap();
}

struct Hosted {
    origin: &'static str,
}
impl NativeSlot for Hosted {
    fn current(&self) -> bool {
        true
    }
    fn proof(&self) -> Option<NativeProof> {
        let jid = "018bcfe5-6800-8000-8000-000000000001";
        Some(NativeProof {
            id: ID,
            device: Zeroizing::new(DEV),
            route: NativeRoute::Relay {
                origin: self.origin.to_owned(),
                jid: jid.to_owned(),
                bundle: Zeroizing::new(relay_bundle(jid, "https://relay.example")),
            },
        })
    }
    fn admitted(&self) -> bool {
        panic!()
    }
    fn revoked(&self) {
        panic!()
    }
}

#[tokio::test]
async fn validate_route_before_resolution_and_honor_native_lookup() {
    struct Empty(AtomicUsize);
    impl HostResolver for Empty {
        fn resolve(&self, host: &str, port: u16) -> std::io::Result<Vec<SocketAddr>> {
            assert_eq!((host, port), ("relay.example", 443));
            self.0.fetch_add(1, Ordering::AcqRel);
            Ok(vec![])
        }
    }
    let resolver = Arc::new(Empty(AtomicUsize::new(0)));
    for origin in [
        "https://relay.example/",
        "https://other.example",
        "https://relay.example",
    ] {
        let s = SplSession::new_keyed(
            ID,
            Arc::new(Hosted { origin }),
            DialOptions {
                resolver: Some(resolver.clone()),
                ..DialOptions::default()
            },
        );
        assert!(s.connect(None).await.is_err());
        s.shutdown().await;
        assert_eq!(
            resolver.0.load(Ordering::Acquire),
            usize::from(origin == "https://relay.example")
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn disposal_waits_for_a_verified_revoke_without_removing_a_successor() {
    use std::sync::{Mutex, mpsc};
    struct Held {
        slot: Slot,
        entered: tokio::sync::Notify,
        release: Mutex<mpsc::Receiver<()>>,
        delivered: AtomicUsize,
    }
    impl NativeSlot for Held {
        fn current(&self) -> bool {
            self.slot.current()
        }
        fn proof(&self) -> Option<NativeProof> {
            self.slot.proof()
        }
        fn admitted(&self) -> bool {
            panic!()
        }
        fn revoked(&self) {
            self.entered.notify_one();
            self.release.lock().unwrap().recv_timeout(LIMIT).unwrap();
            self.delivered.fetch_add(1, Ordering::AcqRel);
            if self.current() {
                self.slot.revoked();
            }
        }
    }
    timeout(LIMIT, async {
        let (server, _, lookup, _) = fixture().await;
        let (release, rx) = mpsc::channel();
        let held = Arc::new(Held {
            slot: Slot::default(),
            entered: tokio::sync::Notify::new(),
            release: Mutex::new(rx),
            delivered: AtomicUsize::new(0),
        });
        let session = Arc::new(SplSession::new_keyed(
            ID,
            held.clone(),
            DialOptions {
                resolver: Some(lookup),
                ..DialOptions::default()
            },
        ));
        let other = session.clone();
        let opening = tokio::spawn(async move { other.connect(None).await });
        let mut tls = peer(&server, 1).await;
        held.entered.notified().await;
        let mut shutdown = Box::pin(session.shutdown());
        tokio::select! {
            biased;
            ()=&mut shutdown=>panic!(),
            ()=std::future::ready(())=>{}
        }
        held.slot.stale.store(true, Ordering::Release);
        release.send(()).unwrap();
        shutdown.await;
        eof(&mut tls).await;
        assert_eq!(held.delivered.load(Ordering::Acquire), 1);
        assert!(opening.await.unwrap().is_err());
        assert!(!held.slot.removed.load(Ordering::Acquire));
    })
    .await
    .unwrap();
}

mod phone;
