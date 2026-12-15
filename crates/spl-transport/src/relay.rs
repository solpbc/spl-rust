// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 sol pbc

//! SPL relay carrier over a relay-blind WebSocket tunnel.
//!
//! Relay requests use two TLS legs. The outer leg is public-WebPKI WSS to the
//! relay edge with no client certificate and no CA-fingerprint pinning. The
//! inner leg is the same CA-fp-pinned mTLS stream used for direct LAN transport,
//! carried over an opaque WS binary byte-duplex so the relay sees only TLS
//! records. One-shot relay helpers use a fresh connection; the transport client
//! can instead retain the stream as a persistent mux carrier.

use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex, OnceLock};
use std::task::{Context, Poll};
use std::time::Duration;

use futures_util::{Sink, Stream};
use rustls::pki_types::CertificateDer;
use rustls::{ClientConfig, RootCertStore};
use spl_core::http::HttpResponse;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio_rustls::{TlsConnector, client::TlsStream};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::error::Error as WsError;
use tokio_tungstenite::tungstenite::handshake::client::Request;
use tokio_tungstenite::tungstenite::http::header::{AUTHORIZATION, HeaderName, HeaderValue};
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
use tokio_tungstenite::{Connector, MaybeTlsStream, WebSocketStream, client_async_tls_with_config};
use zeroize::Zeroizing;

use crate::connection::run_request_over_stream;
use crate::socket_util::{self, DialOptions};
use crate::tls::pinned_server_name;
use crate::{RelayError, TransportError, classify_dial_refusal};

/// Inner mTLS progress bound. This is not a presence-hold wait; a live relay
/// path should produce the journal's TLS response well before this.
pub(crate) const RELAY_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);
/// Outer relay dial bound. This mirrors the direct TCP connect hygiene and is
/// separate from the typed inner-handshake stalled outcome.
const DIAL_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_WS_CHUNK_BYTES: usize = 64 * 1024;

pub(crate) fn outer_config() -> Arc<ClientConfig> {
    static CONFIG: OnceLock<Arc<ClientConfig>> = OnceLock::new();
    CONFIG
        .get_or_init(|| {
            #[expect(
                clippy::from_iter_instead_of_collect,
                reason = "the copied TLS-root construction keeps its target store type explicit"
            )]
            let roots = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            #[expect(
                clippy::expect_used,
                reason = "the pinned aws-lc-rs provider is required to support rustls safe default protocol versions"
            )]
            let config =
                ClientConfig::builder_with_provider(Arc::new(
                    rustls::crypto::aws_lc_rs::default_provider(),
                ))
                .with_safe_default_protocol_versions()
                .expect("aws-lc-rs provider supports rustls safe default protocol versions")
                .with_root_certificates(roots)
                .with_no_client_auth();
            Arc::new(
                config,
            )
        })
        .clone()
}

#[derive(Clone, Copy)]
enum WsTermination {
    Close(u16),
    Abnormal,
}

fn relay_error_from_close(code: u16) -> RelayError {
    #[expect(
        clippy::match_same_arms,
        reason = "known abnormal close codes remain enumerated separately from unknown closes for protocol review"
    )]
    match code {
        4401 => RelayError::Unauthorized,
        4402 => RelayError::Unpaid,
        1009 => RelayError::Overflow,
        1006 | 1012 => RelayError::Abnormal,
        _ => RelayError::Abnormal,
    }
}

fn relay_error_from_upgrade_status(status: u16) -> RelayError {
    match status {
        503 => RelayError::HomeOffline,
        401 => RelayError::Unauthorized,
        402 => RelayError::Unpaid,
        404 => RelayError::UnknownInstance,
        _ => RelayError::UpgradeRejected,
    }
}

fn relay_error_from_pair_upgrade_status(status: u16) -> RelayError {
    match status {
        401 => RelayError::PairWindowClosed,
        _ => RelayError::UpgradeRejected,
    }
}

fn relay_error_from_termination(termination: WsTermination) -> RelayError {
    match termination {
        WsTermination::Close(code) => relay_error_from_close(code),
        WsTermination::Abnormal => RelayError::Abnormal,
    }
}

fn current_termination(termination: &Arc<Mutex<Option<WsTermination>>>) -> Option<WsTermination> {
    #[expect(
        clippy::expect_used,
        reason = "relay termination state is process-local and poisoning is an invariant failure"
    )]
    *termination
        .lock()
        .expect("relay termination mutex poisoned")
}

fn record_termination(termination: &Arc<Mutex<Option<WsTermination>>>, value: WsTermination) {
    #[expect(
        clippy::expect_used,
        reason = "relay termination state is process-local and poisoning is an invariant failure"
    )]
    let mut guard = termination
        .lock()
        .expect("relay termination mutex poisoned");
    if guard.is_none() {
        *guard = Some(value);
    }
}

fn ws_io_error(kind: io::ErrorKind, message: &'static str) -> io::Error {
    io::Error::new(kind, message)
}

#[derive(Clone)]
pub(crate) struct RelayTerminationHandle(Arc<Mutex<Option<WsTermination>>>);

impl RelayTerminationHandle {
    pub(crate) fn new() -> Self {
        Self(Arc::new(Mutex::new(None)))
    }

    fn current(&self) -> Option<WsTermination> {
        current_termination(&self.0)
    }

    pub(crate) fn current_error(&self) -> Option<RelayError> {
        self.current().map(relay_error_from_termination)
    }

    pub(crate) fn close_code(&self) -> Option<u16> {
        match self.current() {
            Some(WsTermination::Close(code)) => Some(code),
            _ => None,
        }
    }

    fn record(&self, value: WsTermination) {
        record_termination(&self.0, value);
    }

    #[cfg(test)]
    pub(crate) fn record_close_for_test(&self, close_code: u16) {
        self.record(WsTermination::Close(close_code));
    }
}

pub(crate) struct WsByteDuplex {
    ws: WebSocketStream<MaybeTlsStream<TcpStream>>,
    read_tail: Vec<u8>,
    read_pos: usize,
    termination: RelayTerminationHandle,
}

impl WsByteDuplex {
    pub(crate) fn new(
        ws: WebSocketStream<MaybeTlsStream<TcpStream>>,
    ) -> (Self, RelayTerminationHandle) {
        let termination = RelayTerminationHandle::new();
        (
            Self {
                ws,
                read_tail: Vec::new(),
                read_pos: 0,
                termination: termination.clone(),
            },
            termination,
        )
    }

    fn copy_tail(&mut self, buf: &mut ReadBuf<'_>) -> bool {
        if self.read_pos >= self.read_tail.len() {
            self.read_tail.clear();
            self.read_pos = 0;
            return false;
        }

        let n = buf
            .remaining()
            .min(self.read_tail.len().saturating_sub(self.read_pos));
        if n == 0 {
            return true;
        }
        buf.put_slice(&self.read_tail[self.read_pos..self.read_pos + n]);
        self.read_pos += n;
        if self.read_pos == self.read_tail.len() {
            self.read_tail.clear();
            self.read_pos = 0;
        }
        true
    }
}

impl AsyncRead for WsByteDuplex {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if self.copy_tail(buf) {
            return Poll::Ready(Ok(()));
        }

        loop {
            match Stream::poll_next(Pin::new(&mut self.ws), cx) {
                Poll::Ready(Some(Ok(Message::Binary(bytes)))) => {
                    if bytes.is_empty() {
                        continue;
                    }
                    self.read_tail = bytes.to_vec();
                    self.read_pos = 0;
                    let _ = self.copy_tail(buf);
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Some(Ok(Message::Ping(_) | Message::Pong(_)))) => {
                    // tungstenite auto-queues the Pong; the next sink flush sends it.
                    #[expect(
                        clippy::needless_continue,
                        reason = "the explicit continue documents that control frames do not satisfy a pending byte read"
                    )]
                    continue;
                }
                Poll::Ready(Some(Ok(Message::Close(frame)))) => {
                    #[expect(
                        clippy::map_unwrap_or,
                        reason = "the copied close mapping keeps absent close-frame handling explicit"
                    )]
                    let code = frame
                        .map(|close| u16::from(close.code))
                        .unwrap_or_else(|| u16::from(CloseCode::Normal));
                    self.termination.record(WsTermination::Close(code));
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Some(Ok(Message::Text(_) | Message::Frame(_)))) => {
                    self.termination.record(WsTermination::Abnormal);
                    return Poll::Ready(Err(ws_io_error(
                        io::ErrorKind::InvalidData,
                        "unexpected relay websocket message",
                    )));
                }
                Poll::Ready(Some(Err(_))) => {
                    self.termination.record(WsTermination::Abnormal);
                    return Poll::Ready(Err(ws_io_error(
                        io::ErrorKind::BrokenPipe,
                        "relay websocket read failed",
                    )));
                }
                Poll::Ready(None) => return Poll::Ready(Ok(())),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl AsyncWrite for WsByteDuplex {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        let mut ws = Pin::new(&mut self.ws);
        match Sink::poll_ready(ws.as_mut(), cx) {
            Poll::Ready(Ok(())) => {
                let n = buf.len().min(MAX_WS_CHUNK_BYTES);
                let message = Message::Binary(buf[..n].to_vec().into());
                match Sink::start_send(ws, message) {
                    Ok(()) => Poll::Ready(Ok(n)),
                    Err(_) => Poll::Ready(Err(ws_io_error(
                        io::ErrorKind::BrokenPipe,
                        "relay websocket write failed",
                    ))),
                }
            }
            Poll::Ready(Err(_)) => Poll::Ready(Err(ws_io_error(
                io::ErrorKind::BrokenPipe,
                "relay websocket not ready",
            ))),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Sink::poll_flush(Pin::new(&mut self.ws), cx).map(|result| {
            result
                .map_err(|_| ws_io_error(io::ErrorKind::BrokenPipe, "relay websocket flush failed"))
        })
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Sink::poll_close(Pin::new(&mut self.ws), cx).map(|result| {
            result
                .map_err(|_| ws_io_error(io::ErrorKind::BrokenPipe, "relay websocket close failed"))
        })
    }
}

#[derive(Debug)]
pub(crate) struct RelayDialError {
    pub(crate) error: TransportError,
    pub(crate) upgrade_status: Option<u16>,
    pub(crate) close_code: Option<u16>,
}

impl From<TransportError> for RelayDialError {
    fn from(error: TransportError) -> Self {
        Self {
            error,
            upgrade_status: None,
            close_code: None,
        }
    }
}

fn ws_host_port(request: &Request) -> Result<(String, u16), TransportError> {
    let uri = request.uri();
    let scheme = uri.scheme_str().unwrap_or("");
    let default_port = if scheme.eq_ignore_ascii_case("wss") {
        443
    } else if scheme.eq_ignore_ascii_case("ws") {
        80
    } else {
        return Err(TransportError::PairLink(
            "unsupported relay websocket scheme".into(),
        ));
    };
    let host_raw = uri
        .host()
        .ok_or_else(|| TransportError::PairLink("relay websocket URL missing host".into()))?;
    let host = host_raw
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_string();
    let port = uri.port_u16().unwrap_or(default_port);
    Ok((host, port))
}

async fn connect_ws_with_options(
    request: Request,
    outer: Arc<ClientConfig>,
    options: &DialOptions,
    map_http_status: fn(u16) -> RelayError,
) -> Result<WebSocketStream<MaybeTlsStream<TcpStream>>, RelayDialError> {
    let (host, port) = ws_host_port(&request)?;
    let deadline = tokio::time::Instant::now() + DIAL_TIMEOUT;
    let tcp = socket_util::connect_tcp(&host, port, DIAL_TIMEOUT, options).await?;
    // `request` preserves the original URL host, so `client_async_tls_with_config`
    // uses the original DNS hostname for outer TLS SNI and WebPKI verification,
    // never the resolved SocketAddr IP.
    let dial = client_async_tls_with_config(request, tcp, None, Some(Connector::Rustls(outer)));
    match tokio::time::timeout_at(deadline, dial).await {
        Err(_) => Err(RelayDialError::from(TransportError::Io(io::Error::new(
            io::ErrorKind::TimedOut,
            "relay ws dial timed out",
        )))),
        Ok(Ok((ws, _response))) => Ok(ws),
        Ok(Err(WsError::Http(response))) => {
            let status = response.status().as_u16();
            Err(RelayDialError {
                error: TransportError::Relay(map_http_status(status)),
                upgrade_status: Some(status),
                close_code: None,
            })
        }
        Ok(Err(e)) => Err(RelayDialError::from(TransportError::Tls(format!(
            "relay ws upgrade: {e}"
        )))),
    }
}

/// Dial an authenticated relay WebSocket for an established device.
///
/// # Errors
///
/// Returns a typed relay rejection or a TLS, URL, timeout, or WebSocket error.
pub async fn dial_relay_ws(
    url: &str,
    device_token: &str,
    outer: Arc<ClientConfig>,
) -> Result<WebSocketStream<MaybeTlsStream<TcpStream>>, TransportError> {
    dial_relay_ws_with_options(url, device_token, outer, &DialOptions::default())
        .await
        .map_err(|err| err.error)
}

pub(crate) async fn dial_relay_ws_with_options(
    url: &str,
    device_token: &str,
    outer: Arc<ClientConfig>,
    options: &DialOptions,
) -> Result<WebSocketStream<MaybeTlsStream<TcpStream>>, RelayDialError> {
    let mut request = url
        .into_client_request()
        .map_err(|e| TransportError::Tls(format!("relay dial request: {e}")))?;
    let auth_value = Zeroizing::new(format!("Bearer {device_token}"));
    let authorization = auth_value
        .as_str()
        .parse()
        .map_err(|_| TransportError::Tls("relay authorization header".into()))?;
    request.headers_mut().insert(AUTHORIZATION, authorization);
    connect_ws_with_options(request, outer, options, relay_error_from_upgrade_status).await
}

fn build_pair_dial_request(url: &str, rk_hex: &str) -> Result<Request, TransportError> {
    let mut request = url
        .into_client_request()
        .map_err(|e| TransportError::Tls(format!("relay pair-dial request: {e}")))?;
    let key = HeaderValue::from_str(rk_hex)
        .map_err(|_| TransportError::Tls("relay pair key header".into()))?;
    request
        .headers_mut()
        .insert(HeaderName::from_static("sec-pair-key"), key);
    Ok(request)
}

/// Dial a relay WebSocket authorized by the one-shot relay pairing key.
///
/// # Errors
///
/// Returns a typed pair-window rejection or a TLS, URL, timeout, or WebSocket
/// error.
#[cfg(test)]
#[allow(dead_code)]
pub(crate) async fn dial_pair_relay_ws(
    url: &str,
    rk_hex: &str,
    outer: Arc<ClientConfig>,
) -> Result<WebSocketStream<MaybeTlsStream<TcpStream>>, TransportError> {
    dial_pair_relay_ws_with_options(url, rk_hex, outer, &DialOptions::default())
        .await
        .map_err(|err| err.error)
}

pub(crate) async fn dial_pair_relay_ws_with_options(
    url: &str,
    rk_hex: &str,
    outer: Arc<ClientConfig>,
    options: &DialOptions,
) -> Result<WebSocketStream<MaybeTlsStream<TcpStream>>, RelayDialError> {
    let request = build_pair_dial_request(url, rk_hex)?;
    connect_ws_with_options(
        request,
        outer,
        options,
        relay_error_from_pair_upgrade_status,
    )
    .await
}

/// Send one HTTP request over an already-established relay WebSocket.
///
/// A journal's refusal of this device is not named here (it reads as an I/O
/// error); use [`crate::client::TransportClient::request`] for that.
///
/// # Errors
///
/// Returns an inner TLS, mux, HTTP, timeout, or typed relay error.
pub async fn request_once_over_ws(
    ws: WebSocketStream<MaybeTlsStream<TcpStream>>,
    inner_config: Arc<ClientConfig>,
    handshake_timeout: Duration,
    method: &str,
    path: &str,
    headers: &[(String, String)],
    body: &[u8],
) -> Result<HttpResponse, TransportError> {
    request_once_over_ws_inner(
        ws,
        inner_config,
        handshake_timeout,
        method,
        path,
        headers,
        body,
    )
    .await
    .map(|(response, _peer_leaf)| response)
}

pub(crate) struct RelayCarrier {
    pub(crate) stream: TlsStream<WsByteDuplex>,
    pub(crate) termination: RelayTerminationHandle,
}

#[cfg(test)]
#[allow(dead_code)]
pub(crate) async fn dial_relay_carrier(
    inner_config: Arc<ClientConfig>,
    relay_origin: &str,
    instance_id: &str,
    device_token: &str,
) -> Result<RelayCarrier, TransportError> {
    dial_relay_carrier_with_options(
        inner_config,
        relay_origin,
        instance_id,
        device_token,
        false,
        &DialOptions::default(),
    )
    .await
    .map_err(|err| err.error)
}

pub(crate) async fn dial_relay_carrier_with_options(
    inner_config: Arc<ClientConfig>,
    relay_origin: &str,
    instance_id: &str,
    device_token: &str,
    strict_https: bool,
    options: &DialOptions,
) -> Result<RelayCarrier, RelayDialError> {
    let origin_checked = if strict_https {
        spl_core::pairlink::canonicalize_strict_https_origin(relay_origin)
            .map_err(|e| TransportError::PairLink(format!("relay origin: {e}")))?
    } else {
        relay_origin.to_string()
    };
    let url = spl_core::relay::dial_url(&origin_checked, instance_id)
        .map_err(|e| TransportError::PairLink(format!("relay origin: {e}")))?;
    let ws = dial_relay_ws_with_options(&url, device_token, outer_config(), options).await?;
    let (duplex, termination) = WsByteDuplex::new(ws);
    let connector = TlsConnector::from(inner_config);
    let tls = match tokio::time::timeout(
        RELAY_HANDSHAKE_TIMEOUT,
        connector.connect(pinned_server_name(), duplex),
    )
    .await
    {
        Err(_) => {
            return Err(RelayDialError {
                error: TransportError::Relay(RelayError::Stalled),
                upgrade_status: None,
                close_code: termination.close_code(),
            });
        }
        Ok(Ok(tls)) => tls,
        Ok(Err(error)) => {
            return Err(RelayDialError {
                error: inner_handshake_error(&termination, &error),
                upgrade_status: None,
                close_code: termination.close_code(),
            });
        }
    };

    Ok(RelayCarrier {
        stream: tls,
        termination,
    })
}

/// A relay pairing handshake the home-CA pin refused, as the pairing failure it is.
fn relay_pairing_pin_refusal(error: &io::Error) -> Option<TransportError> {
    let Some(rustls::Error::InvalidCertificate(rustls::CertificateError::Other(other))) = error
        .get_ref()
        .and_then(|source| source.downcast_ref::<rustls::Error>())
    else {
        return None;
    };
    let rejected = other
        .0
        .downcast_ref::<crate::tls::RelayPairingPinRejected>()?;
    Some(TransportError::Pairing(rejected.0.into()))
}

fn inner_handshake_error(
    termination: &RelayTerminationHandle,
    error: &io::Error,
) -> TransportError {
    if let Some(error) = termination.current_error() {
        return TransportError::Relay(error);
    }
    classify_dial_refusal(error, None)
        .unwrap_or_else(|| TransportError::Tls(format!("inner relay handshake: {error}")))
}

async fn request_once_over_ws_inner(
    ws: WebSocketStream<MaybeTlsStream<TcpStream>>,
    inner_config: Arc<ClientConfig>,
    handshake_timeout: Duration,
    method: &str,
    path: &str,
    headers: &[(String, String)],
    body: &[u8],
) -> Result<(HttpResponse, Option<CertificateDer<'static>>), TransportError> {
    let (duplex, termination) = WsByteDuplex::new(ws);
    match request_once_over_stream_with_peer_leaf(
        duplex,
        inner_config,
        handshake_timeout,
        method,
        path,
        headers,
        body,
    )
    .await
    {
        Ok(result) => Ok(result),
        Err(error) => {
            if let Some(value) = termination.current() {
                Err(TransportError::Relay(relay_error_from_termination(value)))
            } else {
                Err(error)
            }
        }
    }
}

pub(crate) async fn request_once_over_stream_with_peer_leaf<S>(
    io: S,
    inner_config: Arc<ClientConfig>,
    handshake_timeout: Duration,
    method: &str,
    path: &str,
    headers: &[(String, String)],
    body: &[u8],
) -> Result<(HttpResponse, Option<CertificateDer<'static>>), TransportError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let connector = TlsConnector::from(inner_config);
    let tls = match tokio::time::timeout(
        handshake_timeout,
        connector.connect(pinned_server_name(), io),
    )
    .await
    {
        Err(_) => return Err(TransportError::Relay(RelayError::Stalled)),
        Ok(Ok(tls)) => tls,
        Ok(Err(e)) => {
            return Err(relay_pairing_pin_refusal(&e)
                .unwrap_or_else(|| TransportError::Tls(format!("inner relay handshake: {e}"))));
        }
    };
    let peer_leaf = tls
        .get_ref()
        .1
        .peer_certificates()
        .and_then(|certs| certs.first())
        .cloned();

    run_request_over_stream(tls, method, path, headers, body)
        .await
        .map(|response| (response, peer_leaf))
}

#[expect(
    clippy::too_many_arguments,
    reason = "the relay request entry point mirrors the explicit TLS, routing, authorization, and HTTP inputs"
)]
/// Send one HTTP request through a newly dialed authenticated relay carrier.
///
/// A journal's refusal of this device is not named here (it reads as an I/O
/// error); use [`crate::client::TransportClient::request`] for that.
///
/// # Errors
///
/// Returns a relay-origin, relay-upgrade, inner TLS, mux, or HTTP error.
pub async fn request_once_relay(
    inner_config: Arc<ClientConfig>,
    relay_origin: &str,
    instance_id: &str,
    device_token: &str,
    method: &str,
    path: &str,
    headers: &[(String, String)],
    body: &[u8],
) -> Result<HttpResponse, TransportError> {
    let url = spl_core::relay::dial_url(relay_origin, instance_id)
        .map_err(|e| TransportError::PairLink(format!("relay origin: {e}")))?;
    let ws = dial_relay_ws(&url, device_token, outer_config()).await?;
    request_once_over_ws(
        ws,
        inner_config,
        RELAY_HANDSHAKE_TIMEOUT,
        method,
        path,
        headers,
        body,
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_pair_dial_request_sets_pair_key_without_authorization() {
        let rk_hex = "e34481a4cde647ba9c9fb29a59e18271";
        let request =
            build_pair_dial_request("wss://link.solstone.app/session/pair-dial", rk_hex).unwrap();

        assert!(request.uri().query().is_none());
        assert_eq!(
            request.headers().get("sec-pair-key").unwrap(),
            HeaderValue::from_str(rk_hex).unwrap()
        );
        assert!(request.headers().get(AUTHORIZATION).is_none());
    }

    #[test]
    fn pair_upgrade_401_maps_to_pair_window_closed() {
        assert_eq!(
            relay_error_from_pair_upgrade_status(401),
            RelayError::PairWindowClosed
        );
    }

    // Falsified by checking the TLS error before the recorded relay close: a relay that closed
    // the tunnel would be reported as a journal certificate refusal.
    #[test]
    fn recorded_relay_termination_precedes_a_dial_time_refusal() {
        let termination = RelayTerminationHandle::new();
        termination.record_close_for_test(4401);
        let error = io::Error::new(
            io::ErrorKind::InvalidData,
            rustls::Error::InvalidCertificate(rustls::CertificateError::Other(rustls::OtherError(
                Arc::new(crate::tls::JournalIdentityMismatch { jid: None }),
            ))),
        );

        assert!(matches!(
            inner_handshake_error(&termination, &error),
            TransportError::Relay(RelayError::Unauthorized)
        ));
        assert!(matches!(
            inner_handshake_error(&RelayTerminationHandle::new(), &error),
            TransportError::UnknownJournal(crate::UnknownJournal {
                address: None,
                jid: None
            })
        ));
    }

    // A dial-time alert is not the journal's verdict, with or without a relay close.
    #[test]
    fn a_dial_time_alert_is_not_named_over_the_relay() {
        let error = io::Error::new(
            io::ErrorKind::InvalidData,
            rustls::Error::AlertReceived(rustls::AlertDescription::AccessDenied),
        );
        assert!(matches!(
            inner_handshake_error(&RelayTerminationHandle::new(), &error),
            TransportError::Tls(_)
        ));
    }

    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "positive and negative SNI/WebPKI twins share one test CA fixture"
    )]
    async fn host_resolver_preserves_sni_and_webpki_hostname_for_relay_ws() {
        use std::net::SocketAddr;

        use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair, PKCS_ECDSA_P256_SHA256};
        use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
        use rustls::{RootCertStore, ServerConfig};
        use tokio::net::TcpListener;
        use tokio_rustls::TlsAcceptor;
        use tokio_tungstenite::accept_async;

        use crate::socket_util::HostResolver;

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

        // Positive twin: WSS cert SAN matches original DNS hostname while TCP dials loopback.
        let leaf_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let leaf_params =
            CertificateParams::new(vec!["ws-relay.synthetic.test".to_string()]).unwrap();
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
            let tls = TlsAcceptor::from(server_cfg).accept(tcp).await.unwrap();
            *observed_sni_task.lock().unwrap() = tls.get_ref().1.server_name().map(str::to_owned);
            let _ws = accept_async(tls).await.unwrap();
        });

        let options = DialOptions {
            bind_ifindex: None,
            resolver: Some(Arc::new(FixedResolver(addr))),
        };
        let url = format!(
            "wss://ws-relay.synthetic.test:{}/session/dial/test-instance",
            addr.port()
        );
        let ws = dial_relay_ws_with_options(&url, "tok", Arc::clone(&outer), &options)
            .await
            .unwrap();
        drop(ws);
        server.await.unwrap();
        assert_eq!(
            observed_sni.lock().unwrap().as_deref(),
            Some("ws-relay.synthetic.test")
        );

        // Negative twin: wrong hostname cert fails WebPKI verification on WSS.
        let wrong_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let wrong_params =
            CertificateParams::new(vec!["other-relay.synthetic.test".to_string()]).unwrap();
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
        let wrong_url = format!(
            "wss://ws-relay.synthetic.test:{}/session/dial/test-instance",
            wrong_addr.port()
        );
        let err = dial_relay_ws_with_options(&wrong_url, "tok", outer, &wrong_options)
            .await
            .unwrap_err();
        assert!(
            matches!(err.error, TransportError::Tls(_)),
            "expected TLS hostname failure, got {:?}",
            err.error
        );
        let _ = wrong_server.await;
    }
}
