// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 sol pbc

//! Plain HTTP/HTTPS JSON POSTs to the relay control plane.

use std::io;
use std::sync::Arc;
use std::time::Duration;

use rustls::ClientConfig;
use rustls::pki_types::ServerName;
use spl_core::http::{self, HttpResponse};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio_rustls::TlsConnector;
use zeroize::{Zeroize, Zeroizing};

use crate::socket_util::{self, DialOptions};
use crate::{TransportError, relay};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Upper bound on the control-plane TLS handshake. This leg crosses the public
/// internet rather than a LAN, so it carries the same budget as the relay carrier's
/// inner handshake rather than the tighter direct-dial one.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);
#[expect(
    clippy::duration_suboptimal_units,
    reason = "the copied relay timeout remains expressed in protocol-facing seconds"
)]
const READ_TIMEOUT: Duration = Duration::from_secs(60);
const READ_BUF: usize = 16 * 1024;

#[derive(PartialEq, Eq)]
enum RelayScheme {
    Http,
    Https,
}

struct RelayOrigin {
    scheme: RelayScheme,
    host: String,
    port: u16,
    authority: String,
}

#[cfg(test)]
#[allow(dead_code)]
pub(crate) async fn relay_https_post_json(
    relay_origin: &str,
    path_and_query: &str,
    body: &[u8],
) -> Result<HttpResponse, TransportError> {
    #[expect(
        clippy::large_futures,
        reason = "the deadline owns and cancels the entire control operation"
    )]
    relay_https_post_json_with_options(
        relay_origin,
        path_and_query,
        body,
        false,
        &DialOptions::default(),
    )
    .await
}

pub(crate) async fn relay_https_post_json_with_options(
    relay_origin: &str,
    path_and_query: &str,
    body: &[u8],
    strict_https: bool,
    options: &DialOptions,
) -> Result<HttpResponse, TransportError> {
    #[expect(
        clippy::large_futures,
        reason = "the deadline owns and cancels the entire control operation"
    )]
    let response = control_deadline(
        Duration::from_secs(15),
        relay_https_post_json_inner(
            relay_origin,
            path_and_query,
            body,
            strict_https,
            options,
            None,
        ),
    )
    .await;
    response
}

#[cfg(test)]
#[allow(dead_code)]
pub(crate) async fn relay_https_post_json_with_outer_for_test(
    relay_origin: &str,
    path_and_query: &str,
    body: &[u8],
    strict_https: bool,
    options: &DialOptions,
    outer: Arc<ClientConfig>,
) -> Result<HttpResponse, TransportError> {
    #[expect(
        clippy::large_futures,
        reason = "the deadline owns and cancels the entire control operation"
    )]
    control_deadline(
        Duration::from_secs(15),
        relay_https_post_json_inner(
            relay_origin,
            path_and_query,
            body,
            strict_https,
            options,
            Some(outer),
        ),
    )
    .await
}

async fn control_deadline<T>(
    duration: Duration,
    operation: impl std::future::Future<Output = Result<T, TransportError>>,
) -> Result<T, TransportError> {
    tokio::time::timeout(duration, operation)
        .await
        .map_err(|_| {
            TransportError::Io(io::Error::new(
                io::ErrorKind::TimedOut,
                "relay control deadline exceeded",
            ))
        })?
}

async fn relay_https_post_json_inner(
    relay_origin: &str,
    path_and_query: &str,
    body: &[u8],
    strict_https: bool,
    options: &DialOptions,
    outer_override: Option<Arc<ClientConfig>>,
) -> Result<HttpResponse, TransportError> {
    if !path_and_query.starts_with('/') {
        return Err(TransportError::PairLink("relay request path".into()));
    }

    let origin = parse_relay_origin_with_policy(relay_origin, strict_https)?;
    match origin.scheme {
        RelayScheme::Http => {
            let tcp = socket_util::connect_tcp(&origin.host, origin.port, CONNECT_TIMEOUT, options)
                .await?;
            #[expect(
                clippy::large_futures,
                reason = "the copied transport future keeps its established stack layout; this site goes red if a later refactor shrinks it"
            )]
            let response =
                post_json_over_stream(tcp, &origin.authority, path_and_query, body).await;
            response
        }
        RelayScheme::Https => {
            let tcp = socket_util::connect_tcp(&origin.host, origin.port, CONNECT_TIMEOUT, options)
                .await?;
            let server_name = ServerName::try_from(origin.host.clone())
                .map_err(|_| TransportError::Tls("relay server name".into()))?;
            let connector = TlsConnector::from(outer_override.unwrap_or_else(relay::outer_config));
            // Bounded for the same reason the carrier's handshake is: reaching the peer
            // and completing a handshake with it are separate things, and a peer that
            // accepts the connection then goes silent must not park a control request
            // for longer than the request itself is allowed.
            let tls =
                match tokio::time::timeout(HANDSHAKE_TIMEOUT, connector.connect(server_name, tcp))
                    .await
                {
                    Err(_) => {
                        return Err(TransportError::Io(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "relay control tls handshake timed out",
                        )));
                    }
                    Ok(result) => result
                        .map_err(|e| TransportError::Tls(format!("relay control tls: {e}")))?,
                };
            #[expect(
                clippy::large_futures,
                reason = "the copied transport future keeps its established stack layout; this site goes red if a later refactor shrinks it"
            )]
            let response =
                post_json_over_stream(tls, &origin.authority, path_and_query, body).await;
            response
        }
    }
}

/// Validate a bare relay origin using the transport control-plane policy.
///
/// # Errors
/// Returns a pair-link error for an unsupported scheme or malformed authority.
pub fn validate_relay_origin(origin: &str) -> Result<(), TransportError> {
    parse_relay_origin(origin).map(|_| ())
}

/// Compare validated relay origins after normalizing authority and default ports.
///
/// # Errors
/// Returns a pair-link error if either origin violates the transport policy.
pub fn same_relay_origin(left: &str, right: &str) -> Result<bool, TransportError> {
    let left = parse_relay_origin(left)?;
    let right = parse_relay_origin(right)?;
    Ok(left.scheme == right.scheme
        && left.host.eq_ignore_ascii_case(&right.host)
        && left.port == right.port)
}

fn parse_relay_origin_with_policy(
    origin: &str,
    strict_https: bool,
) -> Result<RelayOrigin, TransportError> {
    if strict_https {
        let canonical = spl_core::pairlink::canonicalize_strict_https_origin(origin)
            .map_err(|e| TransportError::PairLink(format!("relay origin: {e}")))?;
        return parse_relay_origin(&canonical);
    }
    parse_relay_origin(origin)
}

fn parse_relay_origin(origin: &str) -> Result<RelayOrigin, TransportError> {
    let (scheme, rest, default_port) = if origin
        .as_bytes()
        .get(..8)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"https://"))
    {
        (RelayScheme::Https, &origin[8..], 443)
    } else if origin
        .as_bytes()
        .get(..7)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"http://"))
    {
        (RelayScheme::Http, &origin[7..], 80)
    } else {
        return Err(TransportError::PairLink(
            "unsupported relay origin scheme".into(),
        ));
    };

    let authority = rest.strip_suffix('/').unwrap_or(rest);
    if authority.is_empty()
        || authority.contains('/')
        || authority.contains('?')
        || authority.contains('#')
        || authority.contains('@')
        || authority
            .chars()
            .any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(TransportError::PairLink("relay origin must be bare".into()));
    }

    let (host, port) = parse_authority(authority, default_port)?;
    Ok(RelayOrigin {
        scheme,
        host,
        port,
        authority: authority.to_string(),
    })
}

fn parse_authority(authority: &str, default_port: u16) -> Result<(String, u16), TransportError> {
    if let Some(rest) = authority.strip_prefix('[') {
        let end = rest
            .find(']')
            .ok_or_else(|| TransportError::PairLink("bad relay origin host".into()))?;
        let host = rest[..end].to_string();
        if host.parse::<std::net::Ipv6Addr>().is_err() {
            return Err(TransportError::PairLink("bad relay origin host".into()));
        }
        let after = &rest[end + 1..];
        let port = if let Some(port) = after.strip_prefix(':') {
            parse_port(port)?
        } else if after.is_empty() {
            default_port
        } else {
            return Err(TransportError::PairLink("bad relay origin port".into()));
        };
        return Ok((host, port));
    }

    let (host, port) = match authority.rsplit_once(':') {
        Some((host, port)) if !host.contains(':') => (host.to_string(), parse_port(port)?),
        _ => (authority.to_string(), default_port),
    };
    if host.is_empty() || host.contains(':') || host.contains('[') || host.contains(']') {
        return Err(TransportError::PairLink("bad relay origin host".into()));
    }
    ServerName::try_from(host.clone())
        .map_err(|_| TransportError::PairLink("bad relay origin host".into()))?;
    Ok((host, port))
}

fn parse_port(port: &str) -> Result<u16, TransportError> {
    let port = port
        .parse::<u16>()
        .map_err(|_| TransportError::PairLink("bad relay origin port".into()))?;
    if port == 0 {
        Err(TransportError::PairLink("bad relay origin port".into()))
    } else {
        Ok(port)
    }
}

async fn post_json_over_stream<S>(
    mut stream: S,
    authority: &str,
    path_and_query: &str,
    body: &[u8],
) -> Result<HttpResponse, TransportError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let request = Zeroizing::new(build_request(authority, path_and_query, body));
    stream.write_all(&request).await?;
    stream.flush().await?;

    let mut raw = Zeroizing::new(Vec::new());
    let mut buf = [0u8; READ_BUF];
    let result = loop {
        match tokio::time::timeout(READ_TIMEOUT, stream.read(&mut buf)).await {
            Err(_) => {
                break Err(TransportError::Io(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "relay control read timed out",
                )));
            }
            Ok(Ok(0)) => break Ok(()),
            Ok(Ok(n)) => {
                if raw.len().saturating_add(n) > 64 * 1024 {
                    break Err(TransportError::Pairing(
                        "relay control response too large".into(),
                    ));
                }
                raw.extend_from_slice(&buf[..n]);
                if let Ok(response) = http::parse_response(&raw) {
                    if (100..200).contains(&response.status) {
                        break Err(TransportError::Pairing(
                            "relay control response malformed".into(),
                        ));
                    }
                    if response_is_complete(&response, &raw) {
                        buf.zeroize();
                        return Ok(response);
                    }
                }
            }
            Ok(Err(e)) if e.kind() == io::ErrorKind::UnexpectedEof => break Ok(()),
            Ok(Err(e)) => break Err(TransportError::Io(e)),
        }
    };
    buf.zeroize();
    result?;

    let response = http::parse_response(&raw)
        .map_err(|_| TransportError::Pairing("relay control response malformed".into()))?;
    if (100..200).contains(&response.status) {
        return Err(TransportError::Pairing(
            "relay control response malformed".into(),
        ));
    }
    if response
        .header("transfer-encoding")
        .is_some_and(|value| value.eq_ignore_ascii_case("chunked"))
        && !response_is_complete(&response, &raw)
    {
        return Err(TransportError::Pairing(
            "relay control response malformed".into(),
        ));
    }
    Ok(response)
}

fn build_request(authority: &str, path_and_query: &str, body: &[u8]) -> Vec<u8> {
    let head = format!(
        "POST {path_and_query} HTTP/1.1\r\n\
         host: {authority}\r\n\
         accept: application/json\r\n\
         content-type: application/json\r\n\
         content-length: {}\r\n\
         connection: close\r\n\r\n",
        body.len()
    );
    let mut request = head.into_bytes();
    request.extend_from_slice(body);
    request
}

fn response_is_complete(response: &HttpResponse, raw: &[u8]) -> bool {
    if matches!(response.status, 204 | 304) {
        return true;
    }
    if response
        .header("transfer-encoding")
        .is_some_and(|value| value.eq_ignore_ascii_case("chunked"))
    {
        let Some(split) = raw.windows(4).position(|window| window == b"\r\n\r\n") else {
            return false;
        };
        let mut decoder = http::ChunkedDecoder::new();
        return decoder.push(&raw[split + 4..]).is_ok() && decoder.is_complete();
    }
    #[expect(
        clippy::map_unwrap_or,
        reason = "the copied completeness predicate keeps missing or invalid lengths as an explicit false fallback"
    )]
    response
        .header("content-length")
        .and_then(|value| value.parse::<usize>().ok())
        .map(|len| response.body.len() >= len)
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

    #[tokio::test]
    async fn chunked_response_split_across_reads_waits_for_eof() {
        let (client, mut server) = duplex(1024);
        let server_task = tokio::spawn(async move {
            let mut request = Vec::new();
            let mut buf = [0u8; 256];
            loop {
                let n = server.read(&mut buf).await.unwrap();
                assert_ne!(n, 0);
                request.extend_from_slice(&buf[..n]);
                if request.windows(4).any(|window| window == b"\r\n\r\n") {
                    break;
                }
            }

            server
                .write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nWiki\r\n")
                .await
                .unwrap();
            tokio::task::yield_now().await;
            server.write_all(b"5\r\npedia\r\n0\r\n\r\n").await.unwrap();
            server.shutdown().await.unwrap();
        });

        let response = post_json_over_stream(client, "relay.test", "/x", b"{}")
            .await
            .unwrap();
        assert_eq!(response.status, 200);
        assert_eq!(response.body, b"Wikipedia");
        server_task.await.unwrap();
    }
    #[test]
    fn origin_comparison_normalizes_default_ports_and_rejects_injection() {
        assert!(same_relay_origin("https://Relay.Example/", "https://relay.example:443").unwrap());
        assert!(!same_relay_origin("http://relay.example", "https://relay.example").unwrap());
        for origin in [
            "https://user@relay.example",
            "https://relay.example/extra",
            "https://relay.example\r\nx: y",
            "https://[not-ipv6]",
        ] {
            assert!(validate_relay_origin(origin).is_err());
        }
    }

    #[tokio::test(start_paused = true)]
    async fn total_deadline_cancels_blocked_write_and_progressing_reads() {
        let (client, mut server) = duplex(1);
        let result = Box::pin(control_deadline(
            Duration::from_millis(40),
            post_json_over_stream(client, "relay.test", "/x", b"{}"),
        ))
        .await;
        assert!(
            matches!(result, Err(TransportError::Io(e)) if e.kind() == io::ErrorKind::TimedOut)
        );
        let mut remainder = Vec::new();
        server.read_to_end(&mut remainder).await.unwrap();
        assert!(!remainder.is_empty());

        let (client, mut server) = duplex(1024);
        let sender = tokio::spawn(async move {
            let mut request = vec![0; build_request("relay.test", "/x", b"{}").len()];
            server.read_exact(&mut request).await.unwrap();
            for byte in b"HTTP/1.1 200 OK\r\ncontent-length: 100\r\n\r\nslow" {
                tokio::time::sleep(Duration::from_millis(10)).await;
                if server.write_all(&[*byte]).await.is_err() {
                    return;
                }
            }
        });
        let started = tokio::time::Instant::now();
        let result = Box::pin(control_deadline(
            Duration::from_millis(40),
            post_json_over_stream(client, "relay.test", "/x", b"{}"),
        ))
        .await;
        assert!(
            matches!(result, Err(TransportError::Io(e)) if e.kind() == io::ErrorKind::TimedOut)
        );
        assert_eq!(started.elapsed(), Duration::from_millis(40));
        sender.await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn complete_chunked_response_returns_without_eof() {
        let (client, mut server) = duplex(1024);
        let sender = tokio::spawn(async move {
            let mut request = vec![0; build_request("relay.test", "/x", b"{}").len()];
            server.read_exact(&mut request).await.unwrap();
            server.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\nX-Trailer: ignored\r\n\r\n").await.unwrap();
            let mut byte = [0];
            assert_eq!(server.read(&mut byte).await.unwrap(), 0);
        });
        let response = Box::pin(control_deadline(
            Duration::from_millis(40),
            post_json_over_stream(client, "relay.test", "/x", b"{}"),
        ))
        .await
        .unwrap();
        assert_eq!(response.body, b"{}");
        sender.await.unwrap();
    }
    #[tokio::test]
    async fn control_body_limit_and_framing_errors_return_fixed_classifications() {
        for wire in [
            b"HTTP/1.1 private-control-sentinel\r\n\r\n".to_vec(),
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n".to_vec(),
            {
                let mut wire = b"HTTP/1.1 200 OK\r\nContent-Length: 70000\r\n\r\n".to_vec();
                wire.extend(vec![b'x'; 70_000]);
                wire
            },
        ] {
            let (client, mut server) = duplex(1024);
            let sender = tokio::spawn(async move {
                let mut request = vec![0; build_request("relay.test", "/x", b"{}").len()];
                server.read_exact(&mut request).await.unwrap();
                let _ = server.write_all(&wire).await;
            });
            let error = Box::pin(control_deadline(
                Duration::from_secs(1),
                post_json_over_stream(client, "relay.test", "/x", b"{}"),
            ))
            .await
            .unwrap_err();
            assert!(matches!(error, TransportError::Pairing(_)));
            assert!(!format!("{error:?} {error}").contains("private-control-sentinel"));
            sender.await.unwrap();
        }
    }

    #[tokio::test(start_paused = true)]
    async fn bodyless_204_and_304_return_without_eof_and_1xx_fails_closed() {
        for (status, wire) in [
            (204u16, &b"HTTP/1.1 204 No Content\r\n\r\n"[..]),
            (
                204,
                &b"HTTP/1.1 204 No Content\r\nContent-Length: 64\r\n\r\n"[..],
            ),
            (
                204,
                &b"HTTP/1.1 204 No Content\r\nTransfer-Encoding: chunked\r\n\r\n"[..],
            ),
            (
                304,
                &b"HTTP/1.1 304 Not Modified\r\nETag: \"v1\"\r\n\r\n"[..],
            ),
            (
                304,
                &b"HTTP/1.1 304 Not Modified\r\nContent-Length: 64\r\n\r\n"[..],
            ),
            (
                304,
                &b"HTTP/1.1 304 Not Modified\r\nTransfer-Encoding: chunked\r\n\r\n"[..],
            ),
        ] {
            let (client, mut server) = duplex(1024);
            let sender = tokio::spawn(async move {
                let mut request = vec![0; build_request("relay.test", "/x", b"{}").len()];
                server.read_exact(&mut request).await.unwrap();
                server.write_all(wire).await.unwrap();
                // Keep the stream open until the client closes it; completion must not wait for EOF.
                let mut byte = [0];
                assert_eq!(server.read(&mut byte).await.unwrap(), 0);
            });
            let response = Box::pin(control_deadline(
                Duration::from_millis(40),
                post_json_over_stream(client, "relay.test", "/x", b"{}"),
            ))
            .await
            .unwrap();
            assert_eq!(response.status, status);
            assert!(response.body.is_empty());
            sender.await.unwrap();
        }

        for (wire, close_after_write) in [
            (
                &b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}"[..],
                false,
            ),
            (
                &b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}"[..],
                true,
            ),
            (
                &b"HTTP/1.1 100 Continue\r\nContent-Length: 0\r\n\r\n"[..],
                false,
            ),
        ] {
            let (client, mut server) = duplex(1024);
            let sender = tokio::spawn(async move {
                let mut request = vec![0; build_request("relay.test", "/x", b"{}").len()];
                server.read_exact(&mut request).await.unwrap();
                let _ = server.write_all(wire).await;
                if !close_after_write {
                    let mut byte = [0];
                    let _ = server.read(&mut byte).await;
                }
            });
            let error = Box::pin(control_deadline(
                Duration::from_millis(40),
                post_json_over_stream(client, "relay.test", "/x", b"{}"),
            ))
            .await
            .unwrap_err();
            assert!(
                matches!(error, TransportError::Pairing(_)),
                "expected Pairing error for 1xx (close_after_write={close_after_write}), got {error:?}"
            );
            sender.await.unwrap();
        }
    }

    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "positive and negative SNI/WebPKI twins share one test CA fixture"
    )]
    async fn host_resolver_preserves_sni_and_webpki_hostname_for_relay_https_control() {
        use std::net::SocketAddr;
        use std::sync::{Arc, Mutex};

        use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair, PKCS_ECDSA_P256_SHA256};
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
        use rustls::{ClientConfig, RootCertStore, ServerConfig};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;
        use tokio_rustls::TlsAcceptor;

        use crate::socket_util::{DialOptions, HostResolver};

        struct FixedResolver(SocketAddr);
        impl HostResolver for FixedResolver {
            fn resolve(&self, _host: &str, _port: u16) -> io::Result<Vec<SocketAddr>> {
                Ok(vec![self.0])
            }
        }

        let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let ca_der = CertificateDer::from(ca_cert.der().to_vec());

        let mut roots = RootCertStore::empty();
        roots.add(ca_der).unwrap();
        let outer = Arc::new(
            ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth(),
        );

        // Positive twin: certificate SAN matches original DNS hostname while TCP dials loopback.
        let leaf_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let leaf_params = CertificateParams::new(vec!["relay.synthetic.test".to_string()]).unwrap();
        let leaf_cert = leaf_params.signed_by(&leaf_key, &ca_cert, &ca_key).unwrap();
        let server_cfg = Arc::new(
            ServerConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(leaf_cert.der().to_vec())],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der())),
            )
            .unwrap(),
        );
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let observed_sni: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
        let observed_sni_task = Arc::clone(&observed_sni);
        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut tls = TlsAcceptor::from(server_cfg).accept(tcp).await.unwrap();
            *observed_sni_task.lock().unwrap() = tls.get_ref().1.server_name().map(str::to_owned);
            let mut buf = [0u8; 512];
            let _ = tls.read(&mut buf).await.unwrap();
            tls.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}")
                .await
                .unwrap();
            let _ = tls.shutdown().await;
        });

        let options = DialOptions {
            bind_ifindex: None,
            resolver: Some(Arc::new(FixedResolver(addr))),
        };
        let origin = format!("HTTPS://relay.synthetic.test:{}", addr.port());
        let resp = relay_https_post_json_with_outer_for_test(
            &origin,
            "/token/refresh",
            b"{}",
            true,
            &options,
            Arc::clone(&outer),
        )
        .await
        .unwrap();
        assert_eq!(resp.status, 200);
        server.await.unwrap();
        assert_eq!(
            observed_sni.lock().unwrap().as_deref(),
            Some("relay.synthetic.test")
        );

        // Negative twin: server cert is for a different hostname -> WebPKI hostname check fails.
        let wrong_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let wrong_params =
            CertificateParams::new(vec!["wrong.synthetic.test".to_string()]).unwrap();
        let wrong_cert = wrong_params
            .signed_by(&wrong_key, &ca_cert, &ca_key)
            .unwrap();
        let wrong_cfg = Arc::new(
            ServerConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(wrong_cert.der().to_vec())],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(wrong_key.serialize_der())),
            )
            .unwrap(),
        );
        let wrong_listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let wrong_addr = wrong_listener.local_addr().unwrap();
        let wrong_server = tokio::spawn(async move {
            let (tcp, _) = wrong_listener.accept().await.unwrap();
            let _ = TlsAcceptor::from(wrong_cfg).accept(tcp).await;
        });
        let wrong_options = DialOptions {
            bind_ifindex: None,
            resolver: Some(Arc::new(FixedResolver(wrong_addr))),
        };
        let wrong_origin = format!("https://relay.synthetic.test:{}", wrong_addr.port());
        let err = relay_https_post_json_with_outer_for_test(
            &wrong_origin,
            "/token/refresh",
            b"{}",
            true,
            &wrong_options,
            outer,
        )
        .await
        .unwrap_err();
        assert!(
            matches!(err, TransportError::Tls(_)),
            "expected TLS hostname error, got {err:?}"
        );
        let _ = wrong_server.await;
    }

    #[test]
    fn parse_relay_origin_rejects_multibyte_utf8_without_panicking() {
        for multibyte in [
            "€€€",
            "€€€€",
            "https€://link.solstone.app",
            "http€://link.solstone.app",
        ] {
            assert!(
                matches!(
                    validate_relay_origin(multibyte),
                    Err(TransportError::PairLink(_))
                ),
                "multibyte UTF-8 origin {multibyte:?} must reject cleanly"
            );
        }
    }
}
