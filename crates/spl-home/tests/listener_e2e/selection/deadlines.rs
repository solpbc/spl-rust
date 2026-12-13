// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 sol pbc

//! proto/spl2.md Transport. Count waiting and `ClientHello` against
//! the protocol selected on this connection.

use super::*;
use tokio::time::advance;

const HOST: Duration = Duration::from_secs(30);
const SECOND: Duration = Duration::from_secs(1);

#[tokio::test(start_paused = true)]
async fn legacy_receives_the_remaining_ten_seconds_only() {
    let boot = InnerTls::new().unwrap();
    let f = fixture();
    for (elapsed, prepare, host, ok) in [
        (6, 3, HOST, true),
        (6, 4, HOST, false),
        (10, 0, HOST, false),
        (1, 1, SECOND * 2, false),
        (1, 0, SECOND * 2, true),
    ] {
        let (client, server) = duplex(65536);
        let written = Arc::new(AtomicUsize::new(0));
        let server = CountingIo::new(server, written.clone());
        let start = Clock::now();
        let dial = TlsConnector::from(Arc::new(client_config(&f)));
        let cfg = config(&f, verifier(f.ca.clone()));
        let (result, peer) = tokio::join!(
            boot.select_at(
                server,
                || async move {
                    advance(SECOND * prepare).await;
                    Some(cfg)
                },
                start,
                host
            ),
            async {
                advance(SECOND * elapsed).await;
                dial.connect("spl.local".try_into().unwrap(), client).await
            }
        );
        if ok {
            assert!(peer.is_ok() && matches!(result, Ok(SelectedTls::Legacy(_))));
            assert!(written.load(Ordering::SeqCst) > 0);
        } else {
            assert!(peer.is_err() && result.is_err());
            assert_eq!(written.load(Ordering::SeqCst), 0);
        }
    }
}

#[tokio::test(start_paused = true)]
async fn hybrid_retry_and_first_frame_share_one_accept_budget() {
    let boot = InnerTls::new().unwrap();
    for (elapsed, host, remaining) in [(4, HOST, 1), (1, SECOND * 2, 1)] {
        for late in [true, false] {
            // A reused rustls client remembers the negotiated group.
            let dial = retry_device();
            let (client, server) = duplex(65536);
            let start = Clock::now();
            advance(SECOND * elapsed).await;
            let mut selecting =
                std::pin::pin!(boot.select_at(server, || async { unreachable!() }, start, host));
            let mut peer = tokio::select! {
                _=&mut selecting=>unreachable!(),
                r=dial.connect("spl.local".try_into().unwrap(),client)=>r.unwrap(),
            };
            assert_eq!(
                peer.get_ref().1.handshake_kind(),
                Some(HandshakeKind::FullWithHelloRetryRequest)
            );
            assert_hybrid(peer.get_ref().1);
            peer.write_all(&[0x11; 49]).await.unwrap();
            peer.flush().await.unwrap();
            if late {
                advance(SECOND * remaining).await;
            }
            if late {
                assert!(matches!(selecting.await, Err(HomeError::Tls)));
            } else {
                assert!(matches!(selecting.await, Ok(SelectedTls::Pair(_))));
            }
        }
    }
}

#[tokio::test(start_paused = true)]
async fn late_spl_offer_cannot_borrow_legacy_time() {
    let boot = InnerTls::new().unwrap();
    let dial = device(vec![kx_group::SECP384R1], false);
    for (elapsed, host) in [(5, HOST), (7, HOST), (2, SECOND * 2)] {
        let (client, server) = duplex(65536);
        let written = Arc::new(AtomicUsize::new(0));
        let server = CountingIo::new(server, written.clone());
        let start = Clock::now();
        let (result, peer) = tokio::join!(
            boot.select_at(server, || async { unreachable!() }, start, host),
            async {
                advance(SECOND * elapsed).await;
                dial.connect("spl.local".try_into().unwrap(), client).await
            }
        );
        assert!(result.is_err() && peer.is_err());
        assert_eq!(written.load(Ordering::SeqCst), 0);
    }
}

#[tokio::test(start_paused = true)]
async fn stalled_preparation_and_frame_are_cancelled_at_the_original_deadline() {
    let boot = InnerTls::new().unwrap();
    let f = fixture();
    for legacy in [false, true] {
        let (client, server) = duplex(65536);
        let start = Clock::now();
        advance(SECOND * 4).await;
        let dial = if legacy {
            TlsConnector::from(Arc::new(client_config(&f)))
        } else {
            device(vec![kx_group::SECP384R1], false)
        };
        let task = async {
            boot.select_at(
                server,
                || async {
                    assert!(legacy);
                    std::future::pending().await
                },
                start,
                HOST,
            )
            .await
        };
        let mut task = std::pin::pin!(task);
        let connect = dial.connect("spl.local".try_into().unwrap(), client);
        let mut connect = std::pin::pin!(connect);
        tokio::select! {
            r=&mut task=>assert!(legacy && r.is_err()),
            peer=&mut connect=>{
                assert!(!legacy);
                let _held=peer.unwrap();
                assert!(task.await.is_err());
            }
        }
        let end = start + SECOND * if legacy { 10 } else { 5 };
        assert!(Clock::now() >= end && Clock::now() <= end + Duration::from_millis(2));
    }
}

#[tokio::test(start_paused = true)]
async fn legacy_configuration_refusal_stays_distinct_and_silent() {
    let boot = InnerTls::new().unwrap();
    let f = fixture();
    for split in [true, false] {
        let (client, server) = duplex(65536);
        let written = Arc::new(AtomicUsize::new(0));
        let server = CountingIo::new(server, written.clone());
        let mut cfg = config(&f, verifier(f.ca.clone()));
        cfg.certificate_chain.clear();
        let dial = TlsConnector::from(Arc::new(client_config(&f)));
        let selecting = async {
            if split {
                boot.select_at(server, || async { Some(cfg) }, Clock::now(), HOST)
                    .await
            } else {
                boot.select(server, || Some(cfg), deadline()).await
            }
        };
        let (result, peer) = tokio::join!(
            selecting,
            dial.connect("spl.local".try_into().unwrap(), client)
        );
        assert!(matches!(result, Err(HomeError::TlsConfig)) && peer.is_err());
        assert_eq!(written.load(Ordering::SeqCst), 0);
    }
}
