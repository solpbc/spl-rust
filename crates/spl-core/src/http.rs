// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 sol pbc

//! HTTP/1.1 over PL — request build + response parse.
//!
//! Frames the HTTP request shape shared by SPL transports so the journal sees
//! identical bytes: a `host: spl.local` line the transport owns,
//! an `accept` line (caller-overridable), the caller's headers, then a
//! transport-owned `content-length`. Response parsing lowercases header keys,
//! honors `content-length`, and de-chunks `transfer-encoding: chunked`.

use crate::frame::MAX_PAYLOAD;
use thiserror::Error;

/// A parsed HTTP response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpResponse {
    /// Numeric HTTP response status.
    pub status: u16,
    /// Response headers with lowercase names in wire order.
    pub headers: Vec<(String, String)>,
    /// Decoded response body bytes.
    pub body: Vec<u8>,
}

impl HttpResponse {
    /// Return the first response header matching `name`, ignoring name case.
    pub fn header(&self, name: &str) -> Option<&str> {
        let lower = name.to_ascii_lowercase();
        self.headers
            .iter()
            .find(|(k, _)| *k == lower)
            .map(|(_, v)| v.as_str())
    }

    /// Decode the body as UTF-8, replacing malformed sequences.
    pub fn body_text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }

    /// Whether the status is in the successful 2xx range.
    pub fn is_success(&self) -> bool {
        (200..300).contains(&self.status)
    }
}

/// Errors produced while parsing HTTP response bytes.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum HttpError {
    /// The header block has no terminating empty line.
    #[error("HTTP response missing header terminator")]
    MissingTerminator,
    /// The response head has no status line.
    #[error("HTTP response missing status line")]
    MissingStatusLine,
    /// The response status line does not contain a numeric status.
    #[error("bad HTTP status line: {0}")]
    BadStatusLine(String),
    /// `Content-Length` exceeds the received body length.
    #[error("HTTP response body truncated")]
    TruncatedBody,
    /// Chunked transfer framing is malformed or exceeds the frame limit.
    #[error("chunked body is malformed: {0}")]
    BadChunkedBody(String),
}

fn parse_chunk_size(line: &str) -> Result<usize, HttpError> {
    let size_field = line.split(';').next().unwrap_or("").trim();
    let size = usize::from_str_radix(size_field, 16)
        .map_err(|_| HttpError::BadChunkedBody(format!("bad chunk size {size_field:?}")))?;
    if size > MAX_PAYLOAD {
        return Err(HttpError::BadChunkedBody(format!(
            "chunk size {size} exceeds max {MAX_PAYLOAD}"
        )));
    }
    Ok(size)
}

/// Maximum bytes buffered while collecting chunked HTTP trailers (or a chunk size line).
pub const MAX_TRAILER_BLOCK_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ChunkState {
    Size,
    Data(usize),
    DataCrlf,
    Trailer,
    Done,
    Failed,
}

/// Incremental decoder for `Transfer-Encoding: chunked` response bodies.
///
/// `push` buffers partial size lines, chunk data, and terminators across calls,
/// streaming decoded body bytes incrementally as they arrive. The terminal
/// zero-size chunk collects optional trailer headers (capped at
/// [`MAX_TRAILER_BLOCK_BYTES`]) which callers can retrieve via
/// [`take_trailers`](Self::take_trailers). Each declared chunk is capped at
/// [`MAX_PAYLOAD`].
#[derive(Debug, PartialEq, Eq)]
pub struct ChunkedDecoder {
    buf: Vec<u8>,
    state: ChunkState,
    trailers: Vec<(String, String)>,
    incremental: bool,
}

impl Default for ChunkedDecoder {
    fn default() -> Self {
        Self {
            buf: Vec::new(),
            state: ChunkState::Size,
            trailers: Vec::new(),
            incremental: false,
        }
    }
}

impl ChunkedDecoder {
    /// Construct an empty chunked-body decoder preserving whole-chunk emission
    /// for existing callers.
    pub fn new() -> Self {
        Self::default()
    }

    /// Construct a streaming chunked-body decoder that emits decoded chunk
    /// payload slices incrementally as frames arrive, preventing flow-control
    /// stalls on chunks larger than `INITIAL_WINDOW`.
    pub fn new_streaming() -> Self {
        Self {
            incremental: true,
            ..Self::default()
        }
    }

    /// Whether the terminal chunk and complete trailer terminator were received.
    pub fn is_complete(&self) -> bool {
        self.state == ChunkState::Done
    }

    /// Take any parsed chunked trailer headers collected after the terminal
    /// zero-size chunk, lowercasing header names and preserving wire order.
    pub fn take_trailers(&mut self) -> Vec<(String, String)> {
        std::mem::take(&mut self.trailers)
    }

    fn fail(&mut self, err: HttpError) -> HttpError {
        self.state = ChunkState::Failed;
        self.buf.clear();
        self.trailers.clear();
        err
    }

    /// Append encoded body bytes and return newly decoded payload bytes.
    ///
    /// # Errors
    ///
    /// Returns [`HttpError::BadChunkedBody`] for malformed size lines, chunks
    /// larger than [`MAX_PAYLOAD`], invalid chunk terminators, or malformed /
    /// oversized trailer blocks. Once failed, the decoder remains failed.
    pub fn push(&mut self, bytes: &[u8]) -> Result<Vec<u8>, HttpError> {
        if self.state == ChunkState::Done {
            return Ok(Vec::new());
        }
        if self.state == ChunkState::Failed {
            return Err(HttpError::BadChunkedBody(
                "decoder previously failed".into(),
            ));
        }

        self.buf.extend_from_slice(bytes);
        let mut out = Vec::new();

        loop {
            match self.state {
                ChunkState::Size => {
                    let Some(line_end) = find_subsequence(&self.buf, b"\r\n") else {
                        if self.buf.len() > MAX_TRAILER_BLOCK_BYTES {
                            let err =
                                HttpError::BadChunkedBody("chunk size line exceeds limit".into());
                            return Err(self.fail(err));
                        }
                        break;
                    };
                    let size_text = String::from_utf8_lossy(&self.buf[..line_end]);
                    let size = match parse_chunk_size(&size_text) {
                        Ok(size) => size,
                        Err(err) => return Err(self.fail(err)),
                    };
                    self.buf.drain(..line_end + 2);
                    self.state = if size == 0 {
                        ChunkState::Trailer
                    } else {
                        ChunkState::Data(size)
                    };
                }
                ChunkState::Data(remaining) => {
                    if self.incremental {
                        if self.buf.is_empty() {
                            break;
                        }
                        let take = self.buf.len().min(remaining);
                        out.extend_from_slice(&self.buf[..take]);
                        self.buf.drain(..take);
                        let left = remaining - take;
                        self.state = if left == 0 {
                            ChunkState::DataCrlf
                        } else {
                            ChunkState::Data(left)
                        };
                    } else {
                        if self.buf.len() < remaining {
                            break;
                        }
                        out.extend_from_slice(&self.buf[..remaining]);
                        self.buf.drain(..remaining);
                        self.state = ChunkState::DataCrlf;
                    }
                }
                ChunkState::DataCrlf => {
                    if self.buf.len() < 2 {
                        break;
                    }
                    if &self.buf[..2] != b"\r\n" {
                        let err = HttpError::BadChunkedBody("missing chunk terminator".into());
                        return Err(self.fail(err));
                    }
                    self.buf.drain(..2);
                    self.state = ChunkState::Size;
                }
                ChunkState::Trailer => {
                    if self.parse_trailer_block()? {
                        break;
                    }
                    break;
                }
                ChunkState::Done | ChunkState::Failed => break,
            }
        }

        Ok(out)
    }

    fn parse_trailer_block(&mut self) -> Result<bool, HttpError> {
        if self.buf.starts_with(b"\r\n") {
            self.buf.clear();
            self.state = ChunkState::Done;
            return Ok(true);
        }
        let Some(trailer_end) = find_subsequence(&self.buf, b"\r\n\r\n") else {
            if self.buf.len() > MAX_TRAILER_BLOCK_BYTES {
                let err = HttpError::BadChunkedBody("chunked trailers exceed limit".into());
                return Err(self.fail(err));
            }
            return Ok(false);
        };
        if trailer_end + 4 > MAX_TRAILER_BLOCK_BYTES {
            let err = HttpError::BadChunkedBody("chunked trailers exceed limit".into());
            return Err(self.fail(err));
        }
        let raw_trailers = String::from_utf8_lossy(&self.buf[..trailer_end]);
        for line in raw_trailers.split("\r\n") {
            if line.is_empty() {
                continue;
            }
            let Some((name, value)) = line.split_once(':') else {
                let err = HttpError::BadChunkedBody("malformed chunked trailer line".into());
                return Err(self.fail(err));
            };
            let key = name.trim().to_ascii_lowercase();
            if key.is_empty() {
                let err = HttpError::BadChunkedBody("empty chunked trailer name".into());
                return Err(self.fail(err));
            }
            self.trailers.push((key, value.trim().to_string()));
        }
        self.buf.drain(..trailer_end + 4);
        self.buf.clear();
        self.state = ChunkState::Done;
        Ok(true)
    }
}

/// The default pinned TLS server name, and the `host` every journal-facing
/// request carries unless explicitly overridden.
pub const DEFAULT_HTTP_HOST: &str = "spl.local";

fn is_framing_owned(name: &str) -> bool {
    name.eq_ignore_ascii_case("host")
        || name.eq_ignore_ascii_case("content-length")
        || name.eq_ignore_ascii_case("accept")
}

fn build_request_head_inner(
    method: &str,
    path: &str,
    host: &str,
    headers: &[(String, String)],
    content_length: u64,
    default_accept: Option<&str>,
) -> Vec<u8> {
    let mut head = String::new();
    head.push_str(method);
    head.push(' ');
    head.push_str(path);
    head.push_str(" HTTP/1.1\r\n");
    head.push_str("host: ");
    head.push_str(host);
    head.push_str("\r\n");

    if let Some(fallback_accept) = default_accept {
        if let Some((k, v)) = headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("accept"))
        {
            head.push_str(k);
            head.push_str(": ");
            head.push_str(v);
            head.push_str("\r\n");
        } else {
            head.push_str("accept: ");
            head.push_str(fallback_accept);
            head.push_str("\r\n");
        }
        for (name, value) in headers {
            if !is_framing_owned(name) {
                head.push_str(name);
                head.push_str(": ");
                head.push_str(value);
                head.push_str("\r\n");
            }
        }
    } else {
        for (name, value) in headers {
            if !name.eq_ignore_ascii_case("host") && !name.eq_ignore_ascii_case("content-length") {
                head.push_str(name);
                head.push_str(": ");
                head.push_str(value);
                head.push_str("\r\n");
            }
        }
    }

    head.push_str("content-length: ");
    head.push_str(&content_length.to_string());
    head.push_str("\r\n\r\n");

    head.into_bytes()
}

/// Build the HTTP/1.1 request head for a single PL stream with an explicit `host`
/// and a `u64` content length, injecting `accept: application/json` when omitted.
pub fn build_request_head_with_host_u64(
    method: &str,
    path: &str,
    host: &str,
    headers: &[(String, String)],
    content_length: u64,
) -> Vec<u8> {
    build_request_head_inner(
        method,
        path,
        host,
        headers,
        content_length,
        Some("application/json"),
    )
}

/// Build the HTTP/1.1 request head for a single PL stream with the default
/// `spl.local` host and a `u64` content length, injecting `accept: application/json`
/// when omitted.
pub fn build_request_head_u64(
    method: &str,
    path: &str,
    headers: &[(String, String)],
    content_length: u64,
) -> Vec<u8> {
    build_request_head_with_host_u64(method, path, DEFAULT_HTTP_HOST, headers, content_length)
}

/// Build the HTTP/1.1 request head for a single PL stream without injecting an
/// unsolicited `accept` header when the caller omits one. Framing-owned `host`
/// and `content-length` remain transport-owned.
pub fn build_request_head_raw_u64(
    method: &str,
    path: &str,
    host: &str,
    headers: &[(String, String)],
    content_length: u64,
) -> Vec<u8> {
    build_request_head_inner(method, path, host, headers, content_length, None)
}

/// Build the HTTP/1.1 request head for a single PL stream with an explicit `host`.
/// `headers` are the caller's extra headers (e.g. auth, content-type); `host`,
/// `content-length`, and a default `accept` are added by the transport, `accept` overridable.
pub fn build_request_head_with_host(
    method: &str,
    path: &str,
    host: &str,
    headers: &[(String, String)],
    content_length: usize,
) -> Vec<u8> {
    build_request_head_with_host_u64(method, path, host, headers, content_length as u64)
}

/// Build the HTTP/1.1 request head for a single PL stream with the default `spl.local` host.
pub fn build_request_head(
    method: &str,
    path: &str,
    headers: &[(String, String)],
    content_length: usize,
) -> Vec<u8> {
    build_request_head_with_host(method, path, DEFAULT_HTTP_HOST, headers, content_length)
}

/// Build the complete HTTP/1.1 request bytes for a single PL stream with an explicit `host`.
pub fn build_request_with_host(
    method: &str,
    path: &str,
    host: &str,
    headers: &[(String, String)],
    body: &[u8],
) -> Vec<u8> {
    let mut out = build_request_head_with_host(method, path, host, headers, body.len());
    out.extend_from_slice(body);
    out
}

/// Build the complete HTTP/1.1 request bytes for a single PL stream.
///
/// This is the complete-body convenience wrapper around
/// [`build_request_head`].
pub fn build_request(
    method: &str,
    path: &str,
    headers: &[(String, String)],
    body: &[u8],
) -> Vec<u8> {
    build_request_with_host(method, path, DEFAULT_HTTP_HOST, headers, body)
}

pub(crate) fn find_subsequence(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

/// Whether an HTTP response with this status code can carry a message body
/// (RFC 9112 section 6.3). Statuses `1xx`, `204`, and `304` are always bodyless.
pub fn status_permits_body(status: u16) -> bool {
    !matches!(status, 100..=199 | 204 | 304)
}

/// Parse a complete HTTP/1.1 response (headers + body) off a PL stream.
///
/// # Errors
///
/// Returns [`HttpError`] when the response head, declared body length, or
/// chunked transfer framing is malformed.
#[expect(
    clippy::map_unwrap_or,
    reason = "the explicit transfer-encoding lookup preserves the parsing steps"
)]
pub fn parse_response(raw: &[u8]) -> Result<HttpResponse, HttpError> {
    let split = find_subsequence(raw, b"\r\n\r\n").ok_or(HttpError::MissingTerminator)?;
    let (status, headers) = parse_head(&raw[..split])?;
    let mut body = raw[split + 4..].to_vec();
    let header_lookup = |name: &str| {
        headers
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    };

    if !status_permits_body(status) {
        body.clear();
    } else if header_lookup("transfer-encoding")
        .map(|v| v.eq_ignore_ascii_case("chunked"))
        .unwrap_or(false)
    {
        body = dechunk(&body)?;
    } else if let Some(len) = header_lookup("content-length").and_then(|v| v.parse::<usize>().ok())
    {
        if len < body.len() {
            body.truncate(len);
        } else if len > body.len() {
            return Err(HttpError::TruncatedBody);
        }
    }

    Ok(HttpResponse {
        status,
        headers,
        body,
    })
}

/// Parsed HTTP/1.1 response head carrying `(status, reason_phrase, headers)`.
pub type ParsedHeadWithReason = (u16, String, Vec<(String, String)>);

/// Parse an HTTP/1.1 response head without the trailing `\r\n\r\n`, returning
/// `(status, reason_phrase, headers)`.
///
/// # Errors
///
/// Returns [`HttpError::MissingStatusLine`] or [`HttpError::BadStatusLine`]
/// when a numeric response status cannot be read.
pub fn parse_head_with_reason(head_bytes: &[u8]) -> Result<ParsedHeadWithReason, HttpError> {
    // Headers are ASCII/latin-1; lossy is safe and matches the reference parser.
    let head = String::from_utf8_lossy(head_bytes);
    let mut lines = head.split("\r\n");

    let status_line = lines.next().ok_or(HttpError::MissingStatusLine)?;
    let mut status_parts = status_line.splitn(3, ' ');
    let _http = status_parts.next();
    let status = status_parts
        .next()
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| HttpError::BadStatusLine(status_line.to_string()))?;
    let reason = status_parts.next().unwrap_or("").trim().to_string();

    let mut headers = Vec::new();
    for line in lines {
        if let Some(colon) = line.find(':') {
            let key = line[..colon].trim().to_ascii_lowercase();
            let value = line[colon + 1..].trim().to_string();
            headers.push((key, value));
        }
    }

    Ok((status, reason, headers))
}

/// Parse an HTTP/1.1 response head without the trailing `\r\n\r\n`.
///
/// # Errors
///
/// Returns [`HttpError::MissingStatusLine`] or [`HttpError::BadStatusLine`]
/// when a numeric response status cannot be read.
pub fn parse_head(head_bytes: &[u8]) -> Result<(u16, Vec<(String, String)>), HttpError> {
    let (status, _reason, headers) = parse_head_with_reason(head_bytes)?;
    Ok((status, headers))
}

/// Decode a `chunked` transfer-encoding body.
/// Each declared chunk is capped at [`MAX_PAYLOAD`].
///
/// # Errors
///
/// Returns [`HttpError::BadChunkedBody`] when a size line, chunk payload, or
/// terminal chunk is malformed.
pub fn dechunk(raw: &[u8]) -> Result<Vec<u8>, HttpError> {
    let mut out = Vec::new();
    let mut index = 0;
    while index < raw.len() {
        let line_end = find_subsequence(&raw[index..], b"\r\n")
            .map(|p| index + p)
            .ok_or_else(|| HttpError::BadChunkedBody("missing size line".into()))?;
        let size_text = String::from_utf8_lossy(&raw[index..line_end]);
        let size = parse_chunk_size(&size_text)?;
        index = line_end + 2;
        if size == 0 {
            return Ok(out);
        }
        let Some(data_end) = index.checked_add(size) else {
            return Err(HttpError::BadChunkedBody("truncated chunk".into()));
        };
        if data_end > raw.len() {
            return Err(HttpError::BadChunkedBody("truncated chunk".into()));
        }
        if raw.len() - data_end < 2 || &raw[data_end..data_end + 2] != b"\r\n" {
            return Err(HttpError::BadChunkedBody("missing chunk terminator".into()));
        }
        out.extend_from_slice(&raw[index..data_end]);
        index = data_end + 2;
    }
    Err(HttpError::BadChunkedBody("missing terminal chunk".into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_request_default_host_byte_identical() {
        let headers = vec![("X-Custom".to_string(), "val".to_string())];
        let bytes_default = build_request("GET", "/test", &headers, b"");
        let expected = b"GET /test HTTP/1.1\r\nhost: spl.local\r\naccept: application/json\r\nX-Custom: val\r\ncontent-length: 0\r\n\r\n";
        assert_eq!(bytes_default, expected);
    }

    #[test]
    fn build_request_with_host_emits_explicit_host_once() {
        let headers = vec![
            ("Host".to_string(), "spoofed.host".to_string()),
            ("HOST".to_string(), "another.host".to_string()),
            ("host".to_string(), "lowercase.host".to_string()),
        ];
        let bytes = build_request_with_host("GET", "/test", "127.0.0.1:8080", &headers, b"");
        let text = String::from_utf8(bytes).unwrap();
        assert!(text.contains("host: 127.0.0.1:8080\r\n"));
        assert!(!text.contains("spoofed.host"));
        assert!(!text.contains("another.host"));
        assert!(!text.contains("lowercase.host"));
        assert_eq!(
            text.matches("host:").count()
                + text.matches("Host:").count()
                + text.matches("HOST:").count(),
            1
        );
    }

    #[test]
    fn build_request_owns_host_accept_and_content_length() {
        let headers = vec![
            ("Content-Type".to_string(), "application/json".to_string()),
            ("X-Solstone-Observer".to_string(), "handle123".to_string()),
            // Caller attempts to set framing-owned headers — must be dropped.
            ("host".to_string(), "evil".to_string()),
            ("content-length".to_string(), "999".to_string()),
        ];
        let bytes = build_request("POST", "/app/observer/ingest", &headers, b"payload");
        let text = String::from_utf8(bytes).unwrap();
        assert!(text.starts_with("POST /app/observer/ingest HTTP/1.1\r\n"));
        assert!(text.contains("host: spl.local\r\n"));
        assert!(text.contains("accept: application/json\r\n"));
        assert!(text.contains("Content-Type: application/json\r\n"));
        assert!(text.contains("X-Solstone-Observer: handle123\r\n"));
        assert!(text.contains("content-length: 7\r\n"));
        // The caller's spoofed host/content-length never reach the wire.
        assert!(!text.contains("host: evil"));
        assert!(!text.contains("content-length: 999"));
        assert!(text.ends_with("\r\n\r\npayload"));
    }

    #[test]
    fn build_request_with_host_matches_default() {
        let headers = vec![("Content-Type".to_string(), "application/json".to_string())];
        let req1 = build_request("POST", "/test", &headers, b"payload");
        let req2 =
            build_request_with_host("POST", "/test", DEFAULT_HTTP_HOST, &headers, b"payload");
        assert_eq!(req1, req2);

        let head1 = build_request_head("POST", "/test", &headers, 7);
        let head2 = build_request_head_with_host("POST", "/test", DEFAULT_HTTP_HOST, &headers, 7);
        assert_eq!(head1, head2);
    }

    #[test]
    fn build_request_with_custom_host_overrides_host_header() {
        let headers = vec![
            ("Host".to_string(), "caller-host".to_string()),
            ("Content-Type".to_string(), "application/json".to_string()),
        ];
        let bytes = build_request_with_host("GET", "/status", "custom.relay.net", &headers, b"");
        let text = String::from_utf8(bytes).unwrap();
        assert!(text.contains("host: custom.relay.net\r\n"));
        assert!(!text.contains("caller-host"));
        assert_eq!(text.matches("host:").count(), 1);
    }

    #[test]
    fn request_builder_is_head_builder_plus_body() {
        let headers = vec![
            ("Accept".to_string(), "text/plain".to_string()),
            (
                "Content-Type".to_string(),
                "application/octet-stream".to_string(),
            ),
        ];
        let body = b"payload";
        let mut expected = build_request_head("POST", "/objects", &headers, body.len());
        expected.extend_from_slice(body);

        assert_eq!(build_request("POST", "/objects", &headers, body), expected);
    }

    #[test]
    fn caller_can_override_accept() {
        let headers = vec![("Accept".to_string(), "*/*".to_string())];
        let text = String::from_utf8(build_request("GET", "/x", &headers, b"")).unwrap();
        assert!(text.contains("Accept: */*\r\n"));
        assert!(!text.contains("accept: application/json"));
    }

    #[test]
    fn parses_content_length_response() {
        let raw = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 4\r\n\r\n{ok}trailing-garbage";
        let resp = parse_response(raw).unwrap();
        assert_eq!(resp.status, 200);
        assert_eq!(resp.body, b"{ok}");
        assert_eq!(resp.header("content-type"), Some("application/json"));
    }

    #[test]
    fn short_content_length_is_an_error() {
        let raw = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nhi";
        assert_eq!(parse_response(raw).unwrap_err(), HttpError::TruncatedBody);
    }

    #[test]
    fn parse_response_treats_bodyless_statuses_as_empty() {
        for status in [100u16, 103, 199, 204, 304] {
            let with_cl =
                format!("HTTP/1.1 {status} Status\r\nETag: \"v1\"\r\nContent-Length: 64\r\n\r\n");
            let resp = parse_response(with_cl.as_bytes()).unwrap();
            assert_eq!(resp.status, status);
            assert!(resp.body.is_empty(), "status={status} with Content-Length");

            for tail in ["", "5\r\n", "not-a-chunk"] {
                let with_chunked =
                    format!("HTTP/1.1 {status} Status\r\nTransfer-Encoding: chunked\r\n\r\n{tail}");
                let resp = parse_response(with_chunked.as_bytes()).unwrap();
                assert_eq!(resp.status, status);
                assert!(
                    resp.body.is_empty(),
                    "status={status} chunked tail={tail:?}"
                );
            }

            let with_stray = format!("HTTP/1.1 {status} Status\r\n\r\nstray-bytes");
            let resp = parse_response(with_stray.as_bytes()).unwrap();
            assert_eq!(resp.status, status);
            assert!(resp.body.is_empty(), "status={status} stray trailing bytes");
        }
    }

    #[test]
    fn parses_chunked_response() {
        let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nWiki\r\n5\r\npedia\r\n0\r\n\r\n";
        let resp = parse_response(raw).unwrap();
        assert_eq!(resp.body, b"Wikipedia");
    }

    #[test]
    fn chunked_response_without_terminal_chunk_is_an_error() {
        let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nWiki\r\n";
        assert_eq!(
            parse_response(raw).unwrap_err(),
            HttpError::BadChunkedBody("missing terminal chunk".into())
        );
    }

    #[test]
    fn dechunk_rejects_missing_or_invalid_chunk_terminator() {
        for raw in [&b"4\r\nWikiXX0\r\n\r\n"[..], &b"4\r\nWiki"[..]] {
            assert_eq!(
                dechunk(raw).unwrap_err(),
                HttpError::BadChunkedBody("missing chunk terminator".into())
            );
        }
    }

    #[test]
    fn parses_401_with_body() {
        let raw = b"HTTP/1.1 401 UNAUTHORIZED\r\nContent-Length: 16\r\n\r\n{\"error\":\"auth\"}";
        let resp = parse_response(raw).unwrap();
        assert_eq!(resp.status, 401);
        assert!(!resp.is_success());
    }

    #[test]
    fn parse_head_lowercases_headers() {
        let (status, headers) =
            parse_head(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream").unwrap();
        assert_eq!(status, 200);
        assert_eq!(
            headers,
            vec![("content-type".to_string(), "text/event-stream".to_string())]
        );
    }

    #[test]
    fn parse_head_accepts_401() {
        let (status, headers) =
            parse_head(b"HTTP/1.1 401 UNAUTHORIZED\r\nWWW-Authenticate: Bearer").unwrap();
        assert_eq!(status, 401);
        assert_eq!(
            headers,
            vec![("www-authenticate".to_string(), "Bearer".to_string())]
        );
    }

    #[test]
    fn chunked_decoder_byte_at_a_time_reconstructs_body() {
        let raw = b"4\r\nWiki\r\n5\r\npedia\r\n0\r\n\r\n";
        let mut decoder = ChunkedDecoder::new();
        let mut out = Vec::new();
        for byte in raw {
            out.extend(decoder.push(&[*byte]).unwrap());
        }
        assert_eq!(out, b"Wikipedia");
    }

    #[test]
    fn chunked_decoder_handles_arbitrary_splits() {
        let mut decoder = ChunkedDecoder::new();
        let mut out = Vec::new();
        out.extend(decoder.push(b"4\r\nWi").unwrap());
        out.extend(decoder.push(b"ki\r\n5").unwrap());
        out.extend(decoder.push(b"\r\npedia\r\n0\r").unwrap());
        out.extend(decoder.push(b"\n\r\nignored").unwrap());
        assert_eq!(out, b"Wikipedia");
        assert_eq!(decoder.push(b"more").unwrap(), Vec::<u8>::new());
    }

    #[test]
    fn dechunk_rejects_usize_max_chunk_size() {
        assert_eq!(
            dechunk(b"ffffffffffffffff\r\nshort").unwrap_err(),
            HttpError::BadChunkedBody(format!(
                "chunk size {} exceeds max {MAX_PAYLOAD}",
                usize::MAX
            ))
        );
    }

    #[test]
    fn dechunk_rejects_first_over_cap_size_before_truncated_chunk() {
        assert_eq!(
            dechunk(b"1000000\r\nshort").unwrap_err(),
            HttpError::BadChunkedBody(format!(
                "chunk size {} exceeds max {MAX_PAYLOAD}",
                MAX_PAYLOAD + 1
            ))
        );
    }

    #[test]
    fn dechunk_accepts_chunk_at_max_payload() {
        let mut raw = format!("{MAX_PAYLOAD:x}\r\n").into_bytes();
        let body_start = raw.len();
        raw.resize(body_start + MAX_PAYLOAD, b'x');
        raw.extend_from_slice(b"\r\n0\r\n\r\n");

        let body = dechunk(&raw).unwrap();

        assert_eq!(body.len(), MAX_PAYLOAD);
        assert_eq!(body[0], b'x');
        assert_eq!(body[MAX_PAYLOAD / 2], b'x');
        assert_eq!(body[MAX_PAYLOAD - 1], b'x');
    }

    #[test]
    fn chunked_decoder_rejects_over_cap_size_and_latches_failure() {
        let mut decoder = ChunkedDecoder::new();

        assert_eq!(
            decoder.push(b"2000000\r\n").unwrap_err(),
            HttpError::BadChunkedBody(format!(
                "chunk size {} exceeds max {MAX_PAYLOAD}",
                0x2000000
            ))
        );
        assert_eq!(decoder.state, ChunkState::Failed);
        assert!(decoder.buf.is_empty());

        let mut trickled = 0;
        for bytes in [&b"a"[..], &b"bc"[..], &b"def"[..]] {
            trickled += bytes.len();
            assert_eq!(
                decoder.push(bytes).unwrap_err(),
                HttpError::BadChunkedBody("decoder previously failed".into())
            );
            assert!(decoder.buf.len() <= trickled);
            assert!(decoder.buf.len() <= MAX_PAYLOAD);
        }
    }

    #[test]
    fn chunked_decoder_allows_total_body_over_per_chunk_cap() {
        const CHUNK_SIZE: usize = 8 * 1024 * 1024;

        let mut decoder = ChunkedDecoder::new();
        let mut body = Vec::new();
        for byte in *b"abc" {
            let mut chunk = format!("{CHUNK_SIZE:x}\r\n").into_bytes();
            let data_start = chunk.len();
            chunk.resize(data_start + CHUNK_SIZE, byte);
            chunk.extend_from_slice(b"\r\n");
            body.extend(decoder.push(&chunk).unwrap());
        }
        assert_eq!(decoder.push(b"0\r\n\r\n").unwrap(), Vec::<u8>::new());

        assert_eq!(body.len(), CHUNK_SIZE * 3);
        assert!(body.len() > MAX_PAYLOAD);
        assert_eq!(body[0], b'a');
        assert_eq!(body[CHUNK_SIZE - 1], b'a');
        assert_eq!(body[CHUNK_SIZE], b'b');
        assert_eq!(body[CHUNK_SIZE * 2], b'c');
        assert_eq!(body[CHUNK_SIZE * 3 - 1], b'c');
    }

    #[test]
    fn missing_terminator_is_an_error() {
        assert_eq!(
            parse_response(b"HTTP/1.1 200 OK\r\n").unwrap_err(),
            HttpError::MissingTerminator
        );
    }

    #[test]
    fn parse_head_with_reason_preserves_custom_reason_and_empty_reason() {
        let (status, reason, headers) =
            parse_head_with_reason(b"HTTP/1.1 201 Created Custom\r\nX-Test: ok").unwrap();
        assert_eq!(status, 201);
        assert_eq!(reason, "Created Custom");
        assert_eq!(headers, vec![("x-test".to_string(), "ok".to_string())]);

        let (status2, reason2, _) = parse_head_with_reason(b"HTTP/1.1 204").unwrap();
        assert_eq!(status2, 204);
        assert_eq!(reason2, "");
    }

    #[test]
    fn build_request_head_raw_u64_omits_default_accept_and_encodes_u64_length() {
        let len = (u32::MAX as u64) + 99;
        let raw = build_request_head_raw_u64(
            "PUT",
            "/upload",
            "journal.local",
            &[("X-Custom".to_string(), "1".to_string())],
            len,
        );
        let text = String::from_utf8(raw).unwrap();
        assert!(text.contains(&format!("content-length: {len}\r\n")));
        assert!(!text.to_ascii_lowercase().contains("accept:"));
        assert!(text.contains("X-Custom: 1\r\n"));
    }

    #[test]
    fn chunked_decoder_streams_large_chunks_incrementally_and_collects_trailers() {
        let mut decoder = ChunkedDecoder::new_streaming();
        let big_size = 128 * 1024;
        let header = format!("{big_size:x}\r\n");
        assert!(decoder.push(header.as_bytes()).unwrap().is_empty());

        // Feed in 16 KiB slices — each slice must emit immediately without buffering the whole 128 KiB.
        let mut emitted = 0usize;
        for _ in 0..8 {
            let out = decoder.push(&[b'z'; 16 * 1024]).unwrap();
            assert_eq!(out.len(), 16 * 1024);
            emitted += out.len();
        }
        assert_eq!(emitted, big_size);
        assert!(
            decoder
                .push(b"\r\n0\r\nX-Checksum: sha256=abc\r\nX-Done: yes\r\n\r\n")
                .unwrap()
                .is_empty()
        );
        assert_eq!(decoder.state, ChunkState::Done);
        assert_eq!(
            decoder.take_trailers(),
            vec![
                ("x-checksum".to_string(), "sha256=abc".to_string()),
                ("x-done".to_string(), "yes".to_string()),
            ]
        );
        assert!(decoder.take_trailers().is_empty());
    }

    #[test]
    fn chunked_decoder_rejects_oversized_trailer_block_fail_closed() {
        let mut decoder = ChunkedDecoder::new();
        assert!(decoder.push(b"0\r\n").unwrap().is_empty());
        let huge = format!("X-Pad: {}\r\n", "a".repeat(MAX_TRAILER_BLOCK_BYTES));
        let err = decoder.push(huge.as_bytes()).unwrap_err();
        assert!(matches!(err, HttpError::BadChunkedBody(_)));
        assert_eq!(decoder.state, ChunkState::Failed);
    }
}
