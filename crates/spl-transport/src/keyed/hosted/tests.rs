// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 sol pbc

use super::*;
use crate::keyed::tests::relay_bundle;
use spl_core::pairlink::{
    DEFAULT_RELAY_ORIGIN,
    v2::{encode, parse},
};

const ORIGIN: &str = "https://relay.example:8443";
const JID: &str = "018bcfe5-6800-8000-8000-000000000001";

fn invitation(route: &Route) -> Invitation {
    let fragment = encode(route, [0xab; 16], &[33; 32]).unwrap();
    parse(fragment.expose()).unwrap()
}

#[test]
fn invitation_selects_only_its_own_pair_window() {
    for (origin, target) in [
        (ORIGIN, "wss://relay.example:8443/session/pair-dial"),
        (
            DEFAULT_RELAY_ORIGIN,
            "wss://link.solstone.app/session/pair-dial",
        ),
    ] {
        let link = invitation(&Route::Relay(origin.into()));
        let (url, window) = pair_target(&link).unwrap();
        assert_eq!(url, target);
        assert!(window.as_str().eq(&"ab".repeat(16)));
    }
    let direct = invitation(&Route::Direct {
        addresses: vec![[192, 168, 0, 2].into()],
        port: 443,
    });
    assert!(pair_target(&direct).is_none());
}

#[test]
fn traffic_binds_the_saved_authority_home_and_expiration() {
    let bundle = relay_bundle(JID, ORIGIN);
    let device = RelayDevice {
        origin: ORIGIN,
        jid: JID,
        bundle: &bundle,
    };
    let (url, _) = device.target(4_999_999_999).unwrap();
    assert_eq!(
        url,
        format!("wss://relay.example:8443/session/dial?instance={JID}")
    );
    assert!(device.target(5_000_000_000).is_none());
    for origin in [
        "https://relay.example",
        "http://relay.example:8443",
        DEFAULT_RELAY_ORIGIN,
    ] {
        assert!(RelayDevice { origin, ..device }.target(100).is_none());
    }
    assert!(
        RelayDevice {
            jid: "other",
            ..device
        }
        .target(100)
        .is_none()
    );
    assert!(
        RelayDevice {
            bundle: &bundle[..bundle.len() - 1],
            ..device
        }
        .target(100)
        .is_none()
    );
}

#[tokio::test]
async fn no_callback_or_retirement_on_unusable_access() {
    let device = RelayDevice {
        origin: ORIGIN,
        jid: JID,
        bundle: &[],
    };
    let result = device
        .request_after_admission(
            Generation {
                id: [1; 16],
                device: &[2; 32],
            },
            Request {
                method: "GET",
                path: "/",
                headers: &[],
                body: &[],
            },
            Instant::now() + std::time::Duration::from_secs(5),
            |_| async { panic!("no admission") },
        )
        .await;
    assert!(result.err() == Some(Failure::Unavailable));
}

#[tokio::test]
async fn expired_pair_never_opens_the_outer_connection() {
    use std::time::Duration;
    use tokio::{net::TcpListener, time::timeout};

    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let origin = format!("https://{}", listener.local_addr().unwrap());
    let link = invitation(&Route::Relay(origin));
    let expired = timeout(
        Duration::from_secs(1),
        pair_relay_home(&link, Instant::now()),
    )
    .await
    .unwrap();
    assert!(expired.err() == Some(Failure::Unavailable));
    assert!(
        timeout(Duration::from_millis(50), listener.accept())
            .await
            .is_err()
    );

    let deadline = Instant::now() + Duration::from_secs(5);
    tokio::select! {
        socket = listener.accept() => { socket.unwrap(); }
        _ = pair_relay_home(&link, deadline) => panic!("live leg ended before dial"),
    }
}
