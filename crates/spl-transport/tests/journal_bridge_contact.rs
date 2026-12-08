// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 sol pbc

#![expect(
    clippy::expect_used,
    clippy::unwrap_used,
    reason = "the copied integration test uses direct assertions to identify failed harness steps"
)]

//! Loopback listener contact-state integration coverage.

use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use spl_core::bridge::BridgeNames;
use spl_transport::TransportError;
use spl_transport::client::DialedCarrier;
use spl_transport::journal_bridge::{
    self, AuthenticatedBridgeConfig, AuthenticatedConnections, BROWSER_GRANT_ROUTE, BootstrapMode,
    BridgePolicy, BridgeStopped, CapabilityGate, CarrierOpener, JournalBridgeConfig,
    JournalBridgeHandle, JournalBridgeStatus, LocalResponse,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

struct InertOpener;

impl CarrierOpener for InertOpener {
    fn proxy_headers(
        &self,
        upstream_headers: &[(String, String)],
    ) -> Result<Vec<(String, String)>, TransportError> {
        Ok(upstream_headers.to_vec())
    }

    fn dial_carrier(
        &self,
    ) -> Pin<Box<dyn Future<Output = Result<DialedCarrier, TransportError>> + Send + '_>> {
        Box::pin(async { Err(TransportError::NoEndpoint) })
    }
}

struct CountingOpener {
    dials: Arc<AtomicUsize>,
}

impl CarrierOpener for CountingOpener {
    fn proxy_headers(
        &self,
        upstream_headers: &[(String, String)],
    ) -> Result<Vec<(String, String)>, TransportError> {
        Ok(upstream_headers.to_vec())
    }

    fn dial_carrier(
        &self,
    ) -> Pin<Box<dyn Future<Output = Result<DialedCarrier, TransportError>> + Send + '_>> {
        self.dials.fetch_add(1, Ordering::SeqCst);
        Box::pin(async { Err(TransportError::NoEndpoint) })
    }
}

struct AccessDeniedOpener {
    dials: Arc<AtomicUsize>,
}

impl CarrierOpener for AccessDeniedOpener {
    fn proxy_headers(
        &self,
        upstream_headers: &[(String, String)],
    ) -> Result<Vec<(String, String)>, TransportError> {
        Ok(upstream_headers.to_vec())
    }

    fn dial_carrier(
        &self,
    ) -> Pin<Box<dyn Future<Output = Result<DialedCarrier, TransportError>> + Send + '_>> {
        self.dials.fetch_add(1, Ordering::SeqCst);
        Box::pin(async { Err(TransportError::TlsAccessDenied) })
    }
}

fn neutral_bridge_names() -> BridgeNames {
    BridgeNames {
        capability_cookie_name: "test-journal-cap".into(),
        upstream_cookie_prefix: "test_j_".into(),
        observer_header_name: "x-test-observer".into(),
        protocol_version_header_name: "x-test-protocol".into(),
    }
}

async fn raw_request(port: u16, target: &str, cookie: Option<&str>) -> Vec<u8> {
    raw_method_request(port, "GET", target, cookie).await
}

async fn raw_method_request(
    port: u16,
    method: &str,
    target: &str,
    cookie: Option<&str>,
) -> Vec<u8> {
    let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("connect to bridge");
    let mut request = format!("{method} {target} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n");
    if let Some(cookie) = cookie {
        request.push_str("Cookie: ");
        request.push_str(cookie);
        request.push_str("\r\n");
    }
    request.push_str("Content-Length: 0\r\n\r\n");
    stream
        .write_all(request.as_bytes())
        .await
        .expect("write bridge request");
    let mut response = Vec::new();
    stream
        .read_to_end(&mut response)
        .await
        .expect("read bridge response");
    response
}

fn response_status(response: &[u8]) -> u16 {
    String::from_utf8_lossy(response)
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|status| status.parse().ok())
        .expect("response status")
}

fn capability_from(handle: &JournalBridgeHandle) -> String {
    handle
        .capability_cookie()
        .expect("bridge has capability")
        .split(';')
        .next()
        .and_then(|pair| pair.split_once('='))
        .map(|(_, value)| value.to_string())
        .expect("capability cookie value")
}

#[tokio::test]
async fn contacted_flips_on_first_accept_before_http_parse() {
    let handle = journal_bridge::start(JournalBridgeConfig {
        opener: Arc::new(InertOpener),
        bridge_names: neutral_bridge_names(),
        endpoint_hosts: vec!["127.0.0.1".into()],
        policy: BridgePolicy::default(),
    })
    .await
    .expect("bridge start");

    // Flag starts false before any connection.
    assert!(!handle.contacted(), "flag must start false");

    let port = handle.port();
    // Bare TCP connection that sends NO parseable HTTP request. The flag must
    // still flip, proving the seam is at accept (not after HTTP parse).
    let stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("connect to bridge");

    // accept + flag store happen in the spawned accept_loop; bounded poll.
    let mut flipped = false;
    for _ in 0..200 {
        if handle.contacted() {
            flipped = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(
        flipped,
        "contacted() must flip true on the first accepted TCP connection"
    );

    drop(stream);
    handle.begin_shutdown();
}

#[tokio::test]
async fn journal_bridge_local_response_is_authorized_and_uses_coherent_status() {
    let calls = Arc::new(AtomicUsize::new(0));
    let seen = Arc::new(Mutex::new(None::<JournalBridgeStatus>));
    let calls_for_hook = calls.clone();
    let seen_for_hook = seen.clone();
    let policy = BridgePolicy {
        local_response: Arc::new(move |_head, status| {
            calls_for_hook.fetch_add(1, Ordering::SeqCst);
            *seen_for_hook.lock().unwrap() = Some(*status);
            Some(LocalResponse {
                status: 200,
                content_type: "application/json".into(),
                body: br#"{"status":"local"}"#.to_vec(),
            })
        }),
        ..BridgePolicy::default()
    };
    let dials = Arc::new(AtomicUsize::new(0));
    let handle = journal_bridge::start(JournalBridgeConfig {
        opener: Arc::new(CountingOpener {
            dials: dials.clone(),
        }),
        bridge_names: neutral_bridge_names(),
        endpoint_hosts: Vec::new(),
        policy,
    })
    .await
    .expect("bridge start");
    let port = handle.port();
    assert!(handle.bootstrap_url().is_none());
    let capability = capability_from(&handle);
    let authorizer = handle
        .browser_authorizer()
        .expect("default policy enables one-time browser authorizer");

    let rejected = raw_request(port, "/_status", None).await;
    assert_eq!(response_status(&rejected), 403);
    assert_eq!(calls.load(Ordering::SeqCst), 0);

    // Default policy refuses static ?cap= bootstrap URLs.
    let static_refused = raw_request(
        port,
        &format!("{}?cap={capability}", spl_core::bridge::BOOTSTRAP_ROUTE),
        None,
    )
    .await;
    assert_eq!(response_status(&static_refused), 403);
    assert_eq!(calls.load(Ordering::SeqCst), 0);

    let one_time_url = authorizer.issue_url().expect("one-time bootstrap URL");
    let one_time_target = one_time_url
        .strip_prefix(&format!("http://127.0.0.1:{port}"))
        .expect("loopback origin");
    let bootstrap = raw_request(port, one_time_target, None).await;
    assert_eq!(response_status(&bootstrap), 302);
    assert_eq!(calls.load(Ordering::SeqCst), 0);

    let cookie = format!("test-journal-cap={capability}");
    let local = raw_request(port, "/_status", Some(&cookie)).await;
    assert_eq!(response_status(&local), 200);
    assert!(String::from_utf8_lossy(&local).contains("Content-Type: application/json\r\n"));
    assert!(local.ends_with(br#"{"status":"local"}"#));
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(dials.load(Ordering::SeqCst), 0);

    let during = seen.lock().unwrap().expect("hook status");
    assert!(during.listener_active);
    assert!(during.contacted);
    assert!(!during.carrier_live);
    assert_eq!(during.active_requests, 1);

    for _ in 0..200 {
        if handle.status().active_requests == 0 {
            break;
        }
        tokio::task::yield_now().await;
    }
    let after = handle.status();
    assert!(after.listener_active);
    assert!(after.contacted);
    assert!(!after.carrier_live);
    assert_eq!(after.active_requests, 0);

    handle.shutdown_and_wait().await;
}

// Falsified by removing the get_or_dial latch-on-error branch: the second request increments
// the opener count to two instead of returning the existing local 502 without another dial.
#[tokio::test]
async fn access_denied_setup_latches_and_short_circuits_later_requests() {
    let dials = Arc::new(AtomicUsize::new(0));
    let handle = journal_bridge::start(JournalBridgeConfig {
        opener: Arc::new(AccessDeniedOpener {
            dials: dials.clone(),
        }),
        bridge_names: neutral_bridge_names(),
        endpoint_hosts: Vec::new(),
        policy: BridgePolicy::default(),
    })
    .await
    .expect("bridge start");
    let port = handle.port();
    let capability = capability_from(&handle);
    let cookie = format!("test-journal-cap={capability}");

    let first = raw_request(port, "/healthz", Some(&cookie)).await;
    assert_eq!(response_status(&first), 502);
    assert_eq!(dials.load(Ordering::SeqCst), 1);
    assert_eq!(
        handle.status().terminal_reason,
        Some(journal_bridge::JournalBridgeTerminalReason::TlsAccessDenied)
    );

    let second = raw_request(port, "/healthz", Some(&cookie)).await;
    assert_eq!(response_status(&second), 502);
    assert_eq!(dials.load(Ordering::SeqCst), 1);
    handle.shutdown_and_wait().await;
}

#[tokio::test]
async fn fixed_port_binds_only_ipv4_loopback() {
    let probe = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .expect("reserve fixed port");
    let port = probe.local_addr().expect("probe address").port();
    drop(probe);

    let policy = BridgePolicy {
        port,
        ..BridgePolicy::default()
    };
    let handle = journal_bridge::start(JournalBridgeConfig {
        opener: Arc::new(InertOpener),
        bridge_names: neutral_bridge_names(),
        endpoint_hosts: vec!["127.0.0.1".into()],
        policy,
    })
    .await
    .expect("bridge start");

    assert_eq!(handle.port(), port);
    let stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("connect to fixed bridge port");
    assert_eq!(
        stream.peer_addr().expect("bridge peer address"),
        std::net::SocketAddr::from(([127, 0, 0, 1], port))
    );

    drop(stream);
    handle.shutdown_and_wait().await;
}

#[tokio::test]
async fn current_device_mutations_require_bridge_capability_on_actual_listener() {
    let calls = Arc::new(AtomicUsize::new(0));
    let observed = calls.clone();
    let handle = journal_bridge::start(JournalBridgeConfig {
        opener: Arc::new(InertOpener),
        bridge_names: neutral_bridge_names(),
        endpoint_hosts: Vec::new(),
        policy: BridgePolicy {
            local_response: Arc::new(move |_, _| {
                observed.fetch_add(1, Ordering::SeqCst);
                Some(LocalResponse {
                    status: 200,
                    content_type: "text/plain".into(),
                    body: Vec::new(),
                })
            }),
            ..BridgePolicy::default()
        },
    })
    .await
    .unwrap();
    let capability = capability_from(&handle);
    let cookie = format!("test-journal-cap={capability}");
    for method in ["PUT", "DELETE"] {
        for path in [
            "/app/network/api/clients/self",
            "/app/link/api/clients/self",
        ] {
            for missing_or_wrong in [None, Some("test-journal-cap=wrong")] {
                assert_eq!(
                    response_status(
                        &raw_method_request(handle.port(), method, path, missing_or_wrong).await
                    ),
                    403
                );
            }
        }
    }
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    for method in ["PUT", "DELETE"] {
        for path in [
            "/app/network/api/clients/self",
            "/app/link/api/clients/self",
        ] {
            assert_eq!(
                response_status(
                    &raw_method_request(handle.port(), method, path, Some(&cookie)).await
                ),
                200
            );
        }
    }
    assert_eq!(calls.load(Ordering::SeqCst), 4);
    // Holding the capability is the whole check: any path takes any method.
    for method in ["PUT", "DELETE"] {
        assert_eq!(
            response_status(
                &raw_method_request(handle.port(), method, "/other", Some(&cookie)).await
            ),
            200
        );
    }
    assert_eq!(calls.load(Ordering::SeqCst), 6);
    handle.begin_shutdown();
}

#[tokio::test]
async fn one_time_browser_links_exchange_once_and_cookie_replays_go_home() {
    let handle = journal_bridge::start(JournalBridgeConfig {
        opener: Arc::new(InertOpener),
        bridge_names: neutral_bridge_names(),
        endpoint_hosts: vec![],
        policy: BridgePolicy {
            bootstrap_mode: journal_bridge::BootstrapMode::OneTimeToken,
            local_response: Arc::new(|_, _| {
                Some(LocalResponse {
                    status: 200,
                    content_type: "text/plain".into(),
                    body: b"journal".to_vec(),
                })
            }),
            ..BridgePolicy::default()
        },
    })
    .await
    .unwrap();
    assert!(handle.bootstrap_url().is_none());
    let issuer = handle.browser_authorizer().unwrap();
    let first = issuer.issue_url().unwrap();
    let second = issuer.issue_url().unwrap();
    assert_ne!(first, second);
    let origin = format!("http://127.0.0.1:{}", handle.port());
    let first = first.strip_prefix(&origin).unwrap();
    let second = second.strip_prefix(&origin).unwrap();
    let cookie = handle.capability_cookie().unwrap();
    let cookie = cookie.split(';').next().unwrap();
    let cap = cookie.split_once('=').unwrap().1;
    assert!(!first.contains(cap));
    let legacy = format!("/_bridge/bootstrap?cap={cap}");
    assert_eq!(
        response_status(&raw_request(handle.port(), &legacy, None).await),
        403
    );
    assert_eq!(
        response_status(&raw_method_request(handle.port(), "POST", first, None).await),
        405
    );
    let (a, b) = tokio::join!(
        raw_request(handle.port(), first, None),
        raw_request(handle.port(), first, None)
    );
    let mut statuses = [response_status(&a), response_status(&b)];
    statuses.sort_unstable();
    assert_eq!(statuses, [302, 403]);
    let response = if response_status(&a) == 302 { a } else { b };
    let response = String::from_utf8(response).unwrap();
    assert!(response.contains(&format!(
        "Set-Cookie: {cookie}; Path=/; HttpOnly; SameSite=Strict"
    )));
    assert!(response.contains("Cache-Control: no-store"));
    assert!(response.contains("Referrer-Policy: no-referrer"));
    assert_eq!(
        response_status(&raw_request(handle.port(), first, Some(cookie)).await),
        302
    );
    assert_eq!(
        response_status(
            &raw_request(
                handle.port(),
                "/_bridge/bootstrap?token=expired",
                Some(cookie)
            )
            .await
        ),
        302
    );
    assert_eq!(
        response_status(&raw_request(handle.port(), second, None).await),
        302
    );
    assert_eq!(
        response_status(&raw_request(handle.port(), second, None).await),
        403
    );
    assert_eq!(
        response_status(&raw_request(handle.port(), "/", Some(cookie)).await),
        200
    );
    assert_eq!(
        response_status(&raw_request(handle.port(), "/", None).await),
        403
    );
    let warm = issuer.issue_url().unwrap();
    let warm = warm.strip_prefix(&origin).unwrap();
    assert_eq!(
        response_status(&raw_request(handle.port(), warm, Some(cookie)).await),
        302
    );
    assert_eq!(
        response_status(&raw_request(handle.port(), warm, None).await),
        403
    );
    handle.shutdown_and_wait().await;
}

#[tokio::test]
async fn browser_link_destinations_are_bound_to_the_token_not_the_request() {
    let handle = journal_bridge::start(JournalBridgeConfig {
        opener: Arc::new(InertOpener),
        bridge_names: neutral_bridge_names(),
        endpoint_hosts: vec![],
        policy: BridgePolicy {
            bootstrap_mode: journal_bridge::BootstrapMode::OneTimeToken,
            ..BridgePolicy::default()
        },
    })
    .await
    .unwrap();
    let issuer = handle.browser_authorizer().unwrap();
    for invalid in [
        "",
        "https://other.example/",
        "//other.example/",
        "/\\other.example/",
        "/ok\r\nLocation: https://other.example/",
        "/has space",
        "/non-ascii/é",
    ] {
        assert!(issuer.issue_url_for_path(invalid).is_err());
    }
    let origin = format!("http://127.0.0.1:{}", handle.port());
    let cookie = handle.capability_cookie().unwrap();
    let cookie = cookie.split(';').next().unwrap();
    let first = issuer
        .issue_url_for_path("/app/open/opaque~123456")
        .unwrap();
    let second = issuer.issue_url_for_path("/app/open/another").unwrap();
    assert!(!first.contains("opaque"));
    for (url, destination, browser_cookie) in [
        (&first, "/app/open/opaque~123456", None),
        (&second, "/app/open/another", Some(cookie)),
    ] {
        let target = format!(
            "{}&path=//other.example/&destination=/wrong",
            url.strip_prefix(&origin).unwrap()
        );
        let response =
            String::from_utf8(raw_request(handle.port(), &target, browser_cookie).await).unwrap();
        assert!(response.starts_with("HTTP/1.1 302 "));
        assert!(response.contains(&format!("\r\nLocation: {destination}\r\n")));
        // A replay with the cookie keeps the legacy root behavior, not the spent destination.
        let replay =
            String::from_utf8(raw_request(handle.port(), &target, Some(cookie)).await).unwrap();
        assert!(replay.contains("\r\nLocation: /\r\n"));
        assert_eq!(
            response_status(&raw_request(handle.port(), &target, None).await),
            403
        );
    }
    handle.shutdown_and_wait().await;
}

async fn start_counting_bridge(policy: BridgePolicy) -> (JournalBridgeHandle, Arc<AtomicUsize>) {
    let dials = Arc::new(AtomicUsize::new(0));
    let handle = journal_bridge::start(JournalBridgeConfig {
        opener: Arc::new(CountingOpener {
            dials: dials.clone(),
        }),
        bridge_names: neutral_bridge_names(),
        endpoint_hosts: vec![],
        policy: BridgePolicy {
            local_response: Arc::new(|head, _| {
                (head.path() == "/local").then(|| LocalResponse {
                    status: 200,
                    content_type: "text/plain".into(),
                    body: b"journal".to_vec(),
                })
            }),
            ..policy
        },
    })
    .await
    .unwrap();
    (handle, dials)
}

/// One request over a consumer-authenticated stream: no Host and no cookie.
async fn authenticated_request_via(
    connections: &AuthenticatedConnections,
    method: &str,
    target: &str,
) -> Vec<u8> {
    let (mut client, server) = tokio::io::duplex(64 * 1024);
    connections
        .serve(server)
        .await
        .expect("bridge accepts the stream");
    client
        .write_all(format!("{method} {target} HTTP/1.1\r\nContent-Length: 0\r\n\r\n").as_bytes())
        .await
        .unwrap();
    let mut response = Vec::new();
    tokio::time::timeout(Duration::from_secs(3), client.read_to_end(&mut response))
        .await
        .expect("authenticated response")
        .unwrap();
    response
}

/// One request over a consumer-authenticated stream: no Host and no cookie.
async fn authenticated_request(
    handle: &JournalBridgeHandle,
    method: &str,
    target: &str,
) -> Vec<u8> {
    authenticated_request_via(&handle.authenticated_connections(), method, target).await
}

fn response_body(response: &[u8]) -> String {
    let text = String::from_utf8_lossy(response);
    text.split_once("\r\n\r\n")
        .map(|(_, body)| body.to_string())
        .unwrap()
}

fn header_value(response: &[u8], name: &str) -> Option<String> {
    let text = String::from_utf8_lossy(response);
    let head = text.split_once("\r\n\r\n")?.0.to_string();
    head.lines().find_map(|line| {
        let (key, value) = line.split_once(':')?;
        key.eq_ignore_ascii_case(name)
            .then(|| value.trim().to_string())
    })
}

fn one_time_policy() -> BridgePolicy {
    BridgePolicy {
        bootstrap_mode: journal_bridge::BootstrapMode::OneTimeToken,
        ..BridgePolicy::default()
    }
}

#[tokio::test]
async fn an_authenticated_grant_is_a_single_use_link_to_its_destination() {
    let (handle, dials) = start_counting_bridge(one_time_policy()).await;
    let port = handle.port();
    let origin = format!("http://127.0.0.1:{port}");
    let grant = format!("{BROWSER_GRANT_ROUTE}?path=%2Fapp%3Fx%3D1%26y%3D2");
    let response = authenticated_request(&handle, "POST", &grant).await;
    assert_eq!(response_status(&response), 200);
    assert_eq!(
        header_value(&response, "cache-control").as_deref(),
        Some("no-store")
    );
    let url = response_body(&response);
    let link = url
        .strip_prefix(&origin)
        .expect("link names this bridge's loopback origin");
    assert!(link.starts_with("/_bridge/bootstrap?token="));
    let cookie = handle.capability_cookie().unwrap();
    let cap = cookie
        .split(';')
        .next()
        .unwrap()
        .split_once('=')
        .unwrap()
        .1
        .to_string();
    assert!(
        !url.contains(&cap),
        "a grant never carries the reusable capability"
    );
    assert!(!url.contains("app"), "the destination stays in memory");

    let redeemed = raw_request(port, link, None).await;
    assert_eq!(response_status(&redeemed), 302);
    assert_eq!(
        header_value(&redeemed, "location").as_deref(),
        Some("/app?x=1&y=2")
    );
    assert_eq!(response_status(&raw_request(port, link, None).await), 403);
    assert_eq!(dials.load(Ordering::SeqCst), 0);
    handle.shutdown_and_wait().await;
}

// Loopback callers never mint: with or without the cookie, the route is a local 404
// that never reaches the journal.
#[tokio::test]
async fn loopback_callers_get_no_browser_grant_and_authenticated_callers_get_no_bootstrap() {
    let (handle, dials) = start_counting_bridge(one_time_policy()).await;
    let port = handle.port();
    let cookie = handle.capability_cookie().unwrap();
    let cookie = cookie.split(';').next().unwrap().to_string();
    for presented in [None, Some(cookie.as_str())] {
        let response = raw_method_request(port, "POST", BROWSER_GRANT_ROUTE, presented).await;
        assert_eq!(response_status(&response), 404);
    }
    let bootstrap = authenticated_request(&handle, "GET", "/_bridge/bootstrap?token=x").await;
    assert_eq!(response_status(&bootstrap), 404);
    assert_eq!(
        response_status(&authenticated_request(&handle, "GET", BROWSER_GRANT_ROUTE).await),
        405
    );
    for bad in [
        "path=%2F%2Fevil",
        "path=%zz",
        "path=a",
        "path=%2Fa&path=%2Fb",
        "other=1",
    ] {
        let target = format!("{BROWSER_GRANT_ROUTE}?{bad}");
        let response = authenticated_request(&handle, "POST", &target).await;
        assert_eq!(response_status(&response), 400, "{bad}");
    }
    assert_eq!(dials.load(Ordering::SeqCst), 0);
    handle.shutdown_and_wait().await;
}

#[tokio::test]
async fn a_grant_on_an_open_bridge_is_the_plain_url_and_a_static_bridge_refuses() {
    let open = BridgePolicy {
        capability_gate: CapabilityGate::Disabled,
        ..BridgePolicy::default()
    };
    let (handle, _) = start_counting_bridge(open).await;
    let origin = format!("http://127.0.0.1:{}", handle.port());
    let plain = authenticated_request(&handle, "POST", BROWSER_GRANT_ROUTE).await;
    assert_eq!(response_status(&plain), 200);
    assert_eq!(response_body(&plain), format!("{origin}/"));
    let target = format!("{BROWSER_GRANT_ROUTE}?path=%2Fx%3Fy%3D1");
    let with_path = authenticated_request(&handle, "POST", &target).await;
    assert_eq!(response_body(&with_path), format!("{origin}/x?y=1"));
    handle.shutdown_and_wait().await;

    // Default policy uses OneTimeToken: POST /_bridge/browser-grant mints a single-use token URL.
    let (default_handle, _) = start_counting_bridge(BridgePolicy::default()).await;
    assert!(default_handle.bootstrap_url().is_none());
    assert!(default_handle.browser_authorizer().is_some());
    let default_grant = authenticated_request(&default_handle, "POST", BROWSER_GRANT_ROUTE).await;
    assert_eq!(response_status(&default_grant), 200);
    let default_origin = format!("http://127.0.0.1:{}", default_handle.port());
    let default_url = response_body(&default_grant);
    let default_link = default_url
        .strip_prefix(&default_origin)
        .expect("default grant names loopback origin");
    assert!(default_link.starts_with("/_bridge/bootstrap?token="));
    assert_eq!(
        response_status(&raw_request(default_handle.port(), default_link, None).await),
        302
    );
    default_handle.shutdown_and_wait().await;

    // Explicit StaticCapability opt-in keeps ?cap= bootstrap and refuses browser-grant with 409.
    let static_policy = BridgePolicy {
        bootstrap_mode: BootstrapMode::StaticCapability,
        ..BridgePolicy::default()
    };
    let (handle, _) = start_counting_bridge(static_policy).await;
    assert!(handle.browser_authorizer().is_none());
    let static_url = handle
        .bootstrap_url()
        .expect("explicit StaticCapability exposes bootstrap_url");
    let static_target = static_url
        .strip_prefix(&format!("http://127.0.0.1:{}", handle.port()))
        .expect("loopback origin");
    let static_bootstrap = raw_request(handle.port(), static_target, None).await;
    assert_eq!(response_status(&static_bootstrap), 302);
    assert!(
        header_value(&static_bootstrap, "set-cookie")
            .as_deref()
            .is_some_and(|cookie| cookie.contains("SameSite=Strict") && cookie.contains("HttpOnly"))
    );
    let refused = authenticated_request(&handle, "POST", BROWSER_GRANT_ROUTE).await;
    assert_eq!(response_status(&refused), 409);
    assert!(!response_body(&refused).contains(&handle.capability_cookie().unwrap()));
    handle.shutdown_and_wait().await;
}

#[tokio::test]
async fn authenticated_streams_skip_loopback_admission_and_leave_contacted_alone() {
    let (handle, _) = start_counting_bridge(one_time_policy()).await;
    let response = authenticated_request(&handle, "GET", "/local").await;
    assert_eq!(response_status(&response), 200);
    assert_eq!(response_body(&response), "journal");
    assert!(
        !handle.contacted(),
        "contacted reports loopback TCP use only"
    );
    let refused = raw_request(handle.port(), "/local", None).await;
    assert_eq!(response_status(&refused), 403);
    assert!(handle.contacted());
    handle.shutdown_and_wait().await;
}

#[tokio::test]
async fn a_stopped_bridge_refuses_authenticated_streams() {
    let (handle, _) = start_counting_bridge(one_time_policy()).await;
    let connections = handle.authenticated_connections();
    let status = handle.shutdown_and_wait().await;
    assert_eq!(status.active_requests, 0);
    let (_client, server) = tokio::io::duplex(1024);
    assert_eq!(connections.serve(server).await, Err(BridgeStopped));
}

#[tokio::test]
async fn listenerless_authenticated_bridge_serves_local_routes_and_enforces_reserved_rules() {
    let dials = Arc::new(AtomicUsize::new(0));
    let seen = Arc::new(Mutex::new(None::<JournalBridgeStatus>));
    let seen_for_hook = seen.clone();
    let mut config = AuthenticatedBridgeConfig::new(
        Arc::new(CountingOpener {
            dials: dials.clone(),
        }),
        neutral_bridge_names(),
    );
    config.local_response = Arc::new(move |head, status| {
        if head.path() != "/local" {
            return None;
        }
        *seen_for_hook.lock().unwrap() = Some(*status);
        Some(LocalResponse {
            status: 200,
            content_type: "text/plain".into(),
            body: b"in-process".to_vec(),
        })
    });
    let handle = journal_bridge::start_authenticated(config);
    let connections = handle.authenticated_connections();
    let reader = handle.status_reader();
    assert!(reader.status().listener_active);
    assert!(!reader.status().contacted);

    let local = authenticated_request_via(&connections, "GET", "/local").await;
    assert_eq!(response_status(&local), 200);
    assert_eq!(response_body(&local), "in-process");
    let during = seen.lock().unwrap().expect("hook observed status");
    assert!(during.listener_active);
    assert!(!during.contacted);
    assert_eq!(during.active_requests, 1);

    // Reserved routes on a listenerless bridge keep 405/400 precedence and return 409 for valid grants.
    assert_eq!(
        response_status(&authenticated_request_via(&connections, "GET", BROWSER_GRANT_ROUTE).await),
        405
    );
    assert_eq!(
        response_status(
            &authenticated_request_via(
                &connections,
                "POST",
                "/_bridge/browser-grant?path=%2F%2Fevil"
            )
            .await
        ),
        400
    );
    for grant in [BROWSER_GRANT_ROUTE, "/_bridge/browser-grant?path=%2Fok"] {
        let resp = authenticated_request_via(&connections, "POST", grant).await;
        assert_eq!(response_status(&resp), 409, "{grant}");
        assert!(!response_body(&resp).contains("127.0.0.1"));
    }
    assert_eq!(
        response_status(
            &authenticated_request_via(&connections, "GET", "/_bridge/bootstrap?token=x").await
        ),
        404
    );
    assert_eq!(dials.load(Ordering::SeqCst), 0);

    // Dropping the cloned sender while the bridge is running does not spin or hang shutdown.
    drop(connections);
    tokio::time::sleep(Duration::from_millis(20)).await;
    let late = handle.authenticated_connections();
    let final_status = handle.shutdown_and_wait().await;
    assert!(!final_status.listener_active);
    assert!(!final_status.contacted);
    assert_eq!(final_status.active_requests, 0);
    let (_client, server) = tokio::io::duplex(1024);
    assert_eq!(late.serve(server).await, Err(BridgeStopped));
}

#[tokio::test]
async fn listenerless_authenticated_bridge_latches_access_denied_into_status() {
    let dials = Arc::new(AtomicUsize::new(0));
    let handle = journal_bridge::start_authenticated(AuthenticatedBridgeConfig::new(
        Arc::new(AccessDeniedOpener {
            dials: dials.clone(),
        }),
        neutral_bridge_names(),
    ));
    let reader = handle.status_reader();
    let mut subscription = reader.subscribe();
    let connections = handle.authenticated_connections();

    let first = authenticated_request_via(&connections, "GET", "/healthz").await;
    assert_eq!(response_status(&first), 502);
    assert_eq!(dials.load(Ordering::SeqCst), 1);
    assert_eq!(
        reader.status().terminal_reason,
        Some(journal_bridge::JournalBridgeTerminalReason::TlsAccessDenied)
    );
    let observed = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let next = subscription.recv().await.unwrap();
            if next.terminal_reason
                == Some(journal_bridge::JournalBridgeTerminalReason::TlsAccessDenied)
            {
                break next;
            }
        }
    })
    .await
    .expect("subscription observed latched refusal");
    assert!(!observed.contacted);

    let second = authenticated_request_via(&connections, "GET", "/healthz").await;
    assert_eq!(response_status(&second), 502);
    assert_eq!(dials.load(Ordering::SeqCst), 1);

    let final_status = handle.shutdown_and_wait().await;
    assert!(!final_status.listener_active);
    assert_eq!(final_status.active_requests, 0);
}
