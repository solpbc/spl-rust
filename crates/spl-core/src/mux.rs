// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 sol pbc

//! Dialer-side request/response over the mux — the pure half of the spl client.
//!
//! A single PL request is: open a dialer stream, send the HTTP request bytes as
//! `OPEN|DATA` (chunked at [`RECOMMENDED_CHUNK`](crate::frame::RECOMMENDED_CHUNK)
//! for large bodies), half-close with a `CLOSE` frame, then read the peer's
//! frames for that stream until it `CLOSE`s — answering any control `PING` on
//! stream 0 with a `PONG`. This module is the pure state machine: it turns a
//! request into frame bytes ([`WindowedUpload`]) and re-assembles response
//! frames into an [`HttpResponse`] ([`ResponseAssembler`]). Sockets and carrier
//! I/O live in `spl-transport`; everything here is host-testable by feeding
//! encoded frames straight back in.
//!
//! Flow control runs independently in both stream directions. [`WindowedUpload`]
//! tracks credit granted by the journal for request DATA and stops sending at
//! zero. [`RecvWindow`] tracks credit available to response DATA, rejects an
//! overrun, and returns consumed bytes with outbound `WINDOW` frames. The
//! one-shot response path consumes at decode; the persistent carrier consumes
//! body-attributed wire bytes only when its local consumer drains them.

use std::collections::{HashMap, VecDeque};

use crate::frame::{
    FLAG_CLOSE, FLAG_DATA, FLAG_OPEN, FLAG_PING, FLAG_PONG, FLAG_RESET, FLAG_WINDOW, Frame,
    FrameDecoder, FrameError, FrameViolation, MAX_PAYLOAD, RECOMMENDED_CHUNK, RESET_CANCEL,
    RESET_FLOW_CONTROL_ERROR, RESET_INTERNAL_ERROR, RESET_PROTOCOL_ERROR,
    RESET_STREAM_LIMIT_EXCEEDED, RESET_UNSPECIFIED, flags_valid,
};
use crate::http::{self, ChunkedDecoder, HttpError, HttpResponse};
use thiserror::Error;

/// Initial per-direction, per-stream DATA credit, shared by outbound
/// [`WindowedUpload`] and inbound [`RecvWindow`]. Byte-identical to
/// the SPL framing contract.
pub const INITIAL_WINDOW: usize = 1 << 20;
/// Maximum request-body bytes retained by one [`WindowedUpload`].
pub const UPLOAD_BODY_STAGE_CAPACITY: usize = 256 * 1024;
const RECEIVE_GRANT_THRESHOLD: u64 = (INITIAL_WINDOW / 2) as u64;
/// Robustness cap for assembled response bytes. Only the pinned journal can send
/// these bytes, but a bad peer must not grow memory without bound.
pub const MAX_ASSEMBLED_BYTES: usize = 4 * 1024 * 1024;

/// Errors produced by mux state machines and response assembly.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum MuxError {
    /// Frame encoding or decoding failed.
    #[error("frame error: {0}")]
    Frame(#[from] FrameError),
    /// The peer reset the stream before a response completed.
    #[error("peer reset the stream")]
    StreamReset,
    /// A response was requested before the peer closed the stream.
    #[error("response not complete (stream not closed)")]
    Incomplete,
    /// HTTP response parsing failed.
    #[error("http parse error: {0}")]
    Http(#[from] HttpError),
    /// Buffered response bytes exceeded the robustness cap.
    #[error("assembled response exceeded cap")]
    CapExceeded,
    /// The peer sent more DATA than its receive credit allowed.
    #[error("peer sent DATA beyond the receive window")]
    FlowControl,
    /// The peer sent a frame invalid for its stream or role.
    #[error("peer framing protocol violation: {0:?}")]
    Protocol(FrameViolation),
}

/// Receive-side credit for one mux stream.
///
/// DATA payload bytes are debited on decode. Bytes are consumed either
/// immediately (one-shot and carrier metadata) or when the carrier consumer
/// drains a costed body event. At half the initial window, all consumed bytes
/// are granted back together.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecvWindow {
    credit: u64,
    unacked: u64,
}

impl RecvWindow {
    /// Construct a receive window with the protocol's initial credit.
    pub fn new() -> Self {
        Self {
            credit: INITIAL_WINDOW as u64,
            unacked: 0,
        }
    }

    /// Debit inbound DATA payload bytes without mutating state on overrun.
    ///
    /// # Errors
    ///
    /// Returns [`MuxError::FlowControl`] when `wire_len` exceeds the remaining
    /// receive credit.
    pub fn debit(&mut self, wire_len: usize) -> Result<(), MuxError> {
        let wire_len = wire_len as u64;
        if wire_len > self.credit {
            return Err(MuxError::FlowControl);
        }
        self.credit -= wire_len;
        Ok(())
    }

    /// Mark previously-debited wire bytes consumed and return a WINDOW grant
    /// once at least half the initial window has accumulated.
    ///
    /// # Panics
    ///
    /// Panics if the caller consumes more bytes than were previously debited;
    /// that indicates a local accounting bug rather than peer input.
    #[expect(
        clippy::expect_used,
        reason = "the expectations enforce receive-window accounting invariants"
    )]
    pub fn consume(&mut self, bytes: u64) -> Option<u32> {
        let outstanding = (INITIAL_WINDOW as u64)
            .checked_sub(self.credit)
            .and_then(|value| value.checked_sub(self.unacked))
            .expect("receive-window accounting invariant");
        assert!(
            bytes <= outstanding,
            "cannot consume more bytes than were debited"
        );
        self.unacked += bytes;
        if self.unacked < RECEIVE_GRANT_THRESHOLD {
            return None;
        }

        let grant = u32::try_from(self.unacked).expect("receive grant fits in the initial window");
        self.credit += self.unacked;
        self.unacked = 0;
        Some(grant)
    }
}

impl Default for RecvWindow {
    fn default() -> Self {
        Self::new()
    }
}

/// Errors returned when request-body bytes cannot enter an upload stage.
#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum UploadBodyError {
    /// The supplied bytes would exceed the declared request-body length.
    #[error("request body exceeds its declared length")]
    DeclaredLengthExceeded,
    /// The supplied bytes exceed the currently available bounded stage space.
    #[error("request body exceeds the available upload stage capacity")]
    StageCapacityExceeded,
}

/// Send-side flow control for one dialer stream.
///
/// Emits a nonempty HTTP request head and incrementally fed body as
/// `OPEN|DATA…` frames followed by a half-closing `CLOSE`, never letting the
/// in-flight (un-granted) DATA payload exceed the peer's advertised window.
/// The transport pumps [`poll_send`](Self::poll_send) to drain everything the
/// window currently permits, then reads inbound frames and feeds any
/// [`grant`](Self::grant)s back before pumping again.
pub struct WindowedUpload {
    stream_id: u32,
    head: Vec<u8>,
    head_offset: usize,
    body: VecDeque<u8>,
    declared_body_len: u64,
    fed_body_len: u64,
    emitted_body_len: u64,
    /// Bytes of DATA payload we may still send before waiting for a grant.
    send_credit: usize,
    opened: bool,
    closed: bool,
}

impl WindowedUpload {
    /// Begin uploading a nonempty HTTP request head and a body of the declared
    /// `u64` length on `stream_id`.
    pub fn new_u64(stream_id: u32, request_head: &[u8], declared_body_len: u64) -> Self {
        let cap = usize::try_from(declared_body_len.min(UPLOAD_BODY_STAGE_CAPACITY as u64))
            .unwrap_or(UPLOAD_BODY_STAGE_CAPACITY);
        Self {
            stream_id,
            head: request_head.to_vec(),
            head_offset: 0,
            body: VecDeque::with_capacity(cap),
            declared_body_len,
            fed_body_len: 0,
            emitted_body_len: 0,
            send_credit: INITIAL_WINDOW,
            opened: false,
            closed: false,
        }
    }

    /// Begin uploading a nonempty HTTP request head and a body of the declared
    /// length on `stream_id`.
    pub fn new(stream_id: u32, request_head: &[u8], declared_body_len: usize) -> Self {
        Self::new_u64(stream_id, request_head, declared_body_len as u64)
    }

    /// Return the number of body bytes that can be fed without exceeding either
    /// the fixed stage bound or the declared body length.
    pub fn body_capacity(&self) -> usize {
        let stage_capacity = UPLOAD_BODY_STAGE_CAPACITY - self.body.len();
        let declared_remaining = self.declared_body_len - self.fed_body_len;
        stage_capacity.min(usize::try_from(declared_remaining).unwrap_or(usize::MAX))
    }

    /// Feed body bytes into the bounded upload stage.
    ///
    /// # Errors
    ///
    /// Returns [`UploadBodyError::DeclaredLengthExceeded`] when `bytes` would
    /// exceed the declared body length, or
    /// [`UploadBodyError::StageCapacityExceeded`] when they do not fit in the
    /// currently available stage space. Either error leaves the upload
    /// unchanged.
    pub fn feed_body(&mut self, bytes: &[u8]) -> Result<(), UploadBodyError> {
        let declared_remaining = self.declared_body_len - self.fed_body_len;
        if (bytes.len() as u64) > declared_remaining {
            return Err(UploadBodyError::DeclaredLengthExceeded);
        }
        if bytes.len() > UPLOAD_BODY_STAGE_CAPACITY - self.body.len() {
            return Err(UploadBodyError::StageCapacityExceeded);
        }
        self.body.extend(bytes);
        self.fed_body_len += bytes.len() as u64;
        Ok(())
    }

    /// Return the cumulative number of request-body bytes emitted in DATA frames.
    pub fn emitted_body_len(&self) -> usize {
        usize::try_from(self.emitted_body_len).unwrap_or(usize::MAX)
    }

    /// Return the cumulative number of request-body bytes emitted in DATA frames as `u64`.
    pub fn emitted_body_len_u64(&self) -> u64 {
        self.emitted_body_len
    }

    /// Credit an inbound `WINDOW` grant without allowing remaining credit to
    /// exceed the spl protocol cap of 2^31 - 1 bytes.
    ///
    /// # Errors
    ///
    /// Returns a [`FrameViolation`] when adding the grant would overflow or
    /// exceed the protocol credit cap.
    pub fn grant(&mut self, credit: u32) -> Result<(), FrameViolation> {
        let violation = || FrameViolation {
            stream_id: self.stream_id,
            flags: FLAG_WINDOW,
            length: 4,
        };
        let Some(next) = self.send_credit.checked_add(credit as usize) else {
            return Err(violation());
        };
        if next > i32::MAX as usize {
            return Err(violation());
        }
        self.send_credit = next;
        Ok(())
    }

    /// The next frame to write, or `None` when there is nothing to send right now
    /// — either because the window is exhausted (call again after a [`grant`](Self::grant))
    /// or the upload is [`done`](Self::is_done). The transport loops this until
    /// it returns `None`, then reads.
    ///
    /// # Errors
    ///
    /// Returns [`FrameError`] if an emitted frame cannot be encoded.
    pub fn poll_send(&mut self) -> Result<Option<Vec<u8>>, FrameError> {
        let head_remaining = self.head.len() - self.head_offset;
        let available = if head_remaining > 0 {
            head_remaining
        } else {
            self.body.len()
        };
        if available > 0 {
            if self.send_credit == 0 {
                return Ok(None); // blocked: wait for a WINDOW grant
            }
            let n = available
                .min(RECOMMENDED_CHUNK)
                .min(MAX_PAYLOAD)
                .min(self.send_credit);
            let chunk = if head_remaining > 0 {
                let chunk = self.head[self.head_offset..self.head_offset + n].to_vec();
                self.head_offset += n;
                chunk
            } else {
                let chunk = self.body.drain(..n).collect();
                self.emitted_body_len += n as u64;
                chunk
            };
            let flags = if self.opened {
                FLAG_DATA
            } else {
                FLAG_OPEN | FLAG_DATA
            };
            self.opened = true;
            self.send_credit -= n;
            return Ok(Some(Frame::new(self.stream_id, flags, chunk).encode()?));
        }

        // The declared body has been fully supplied and sent — emit the
        // half-closing CLOSE exactly once.
        if !self.closed
            && self.fed_body_len == self.declared_body_len
            && self.emitted_body_len == self.declared_body_len
        {
            self.closed = true;
            return Ok(Some(
                Frame::new(self.stream_id, FLAG_CLOSE, Vec::new()).encode()?,
            ));
        }
        Ok(None)
    }

    /// Whether the peer has returned less credit than the DATA sent.
    pub fn has_uncredited_data(&self) -> bool {
        self.send_credit < INITIAL_WINDOW
    }

    /// True once the half-closing `CLOSE` has been emitted (nothing left to send).
    pub fn is_done(&self) -> bool {
        self.closed
    }

    /// True when bytes remain but the window is exhausted — the transport must
    /// read an inbound `WINDOW` grant before [`poll_send`](Self::poll_send) will
    /// produce anything. (Distinguishes "blocked" from "done" for callers/tests.)
    pub fn is_blocked(&self) -> bool {
        !self.closed
            && self.send_credit == 0
            && (self.head_offset < self.head.len() || !self.body.is_empty())
    }
}

/// What a [`ResponseAssembler::feed`] pass surfaced for the transport: control
/// `PONG`s and encoded originated frames to write, inbound `WINDOW` grants to
/// credit the matching [`WindowedUpload`], and an optional terminal error to
/// surface after originated frames are written.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct FeedOutput {
    /// Encoded `PONG` frames that must be written back to keep the mux alive.
    pub pongs: Vec<Vec<u8>>,
    /// Credit (bytes) granted by inbound `WINDOW` frames for this stream.
    pub window_grants: Vec<u32>,
    /// Encoded originated frames for the transport to write, currently `WINDOW`
    /// grants and `RESET(FLOW_CONTROL_ERROR)`.
    pub emit_frames: Vec<Vec<u8>>,
    /// Terminal stream failure to surface only after `emit_frames` are written.
    pub terminal_error: Option<MuxError>,
}

/// Parsed HTTP response metadata emitted before streamed body bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpHead {
    /// Numeric HTTP response status.
    pub status: u16,
    /// Response headers with normalized names.
    pub headers: Vec<(String, String)>,
}

/// Full wire reset reason carried by a peer `FLAG_RESET` frame, distinguishing
/// stream-limit refusals (`0x03`), internal errors (`0x04`), and cancellation
/// (`0x05`) without altering [`ResetReason`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerResetReason {
    /// Peer framing violated the mux protocol (`0x01`).
    ProtocolError,
    /// Peer DATA exceeded receive credit (`0x02`).
    FlowControlError,
    /// Peer rejected the stream due to its concurrent stream limit (`0x03`).
    StreamLimitExceeded,
    /// Peer encountered an internal failure (`0x04`).
    InternalError,
    /// Peer cancelled the stream (`0x05`).
    Cancel,
    /// Unrecognized or omitted reset reason byte.
    Unspecified(u8),
}

impl PeerResetReason {
    /// Decode a wire `FLAG_RESET` payload into its specific peer reset reason.
    #[must_use]
    pub fn from_payload(payload: &[u8]) -> Self {
        match payload.first().copied() {
            Some(RESET_PROTOCOL_ERROR) => Self::ProtocolError,
            Some(RESET_FLOW_CONTROL_ERROR) => Self::FlowControlError,
            Some(RESET_STREAM_LIMIT_EXCEEDED) => Self::StreamLimitExceeded,
            Some(RESET_INTERNAL_ERROR) => Self::InternalError,
            Some(RESET_CANCEL) => Self::Cancel,
            Some(other) => Self::Unspecified(other),
            None => Self::Unspecified(RESET_UNSPECIFIED),
        }
    }

    /// Stable machine-readable token for diagnostics and FFI boundaries.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ProtocolError => "protocol_error",
            Self::FlowControlError => "flow_control_error",
            Self::StreamLimitExceeded => "stream_limit_exceeded",
            Self::InternalError => "internal_error",
            Self::Cancel => "cancel",
            Self::Unspecified(_) => "unspecified",
        }
    }
}

/// Output produced by [`CarrierDemux::feed_with_meta`], pairing [`DemuxOutput`]
/// with metadata captured before closed/reset streams are removed.
#[derive(Debug, Default)]
pub struct DemuxOutputWithMeta {
    /// Standard carrier demux output.
    pub output: DemuxOutput,
    /// HTTP status reason phrases paired in order with `StreamItem::Head` events.
    pub head_reasons: Vec<(u32, String)>,
    /// Chunked HTTP trailers collected before stream close.
    pub trailers: Vec<(u32, Vec<(String, String)>)>,
    /// Full wire peer reset reasons captured on inbound `FLAG_RESET` frames.
    pub peer_resets: Vec<(u32, PeerResetReason)>,
}

/// Reason carried by a terminal stream reset event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResetReason {
    /// Peer framing violated the mux protocol.
    ProtocolError,
    /// Peer DATA exceeded receive credit.
    FlowControlError,
    /// No recognized reset reason was supplied.
    Unspecified,
}

impl ResetReason {
    fn from_payload(payload: &[u8]) -> Self {
        match payload.first().copied() {
            Some(RESET_PROTOCOL_ERROR) => Self::ProtocolError,
            Some(RESET_FLOW_CONTROL_ERROR) => Self::FlowControlError,
            _ => Self::Unspecified,
        }
    }
}

/// How a carrier stream terminated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamEnd {
    /// The peer sent a normal CLOSE.
    Close,
    /// The peer or local state machine reset the stream.
    Reset(ResetReason),
    /// The carrier ended before a terminal frame arrived.
    Eof,
}

/// One decoded event from a persistent carrier stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StreamItem {
    /// Parsed HTTP response head.
    Head(HttpHead),
    /// Decoded response body bytes.
    Body(Vec<u8>),
    /// Terminal stream event.
    End(StreamEnd),
}

/// One carrier delivery event plus the inbound DATA wire bytes attributed to it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamEvent {
    /// Decoded item delivered to the local consumer.
    pub item: StreamItem,
    /// DATA payload bytes to consume when this event's Body is drained. Head and
    /// End events always carry zero.
    pub wire_cost: u64,
}

impl StreamEvent {
    fn uncosted(item: StreamItem) -> Self {
        Self { item, wire_cost: 0 }
    }
}

/// Output produced by one persistent-carrier demux pass.
#[derive(Debug, Default)]
pub struct DemuxOutput {
    /// Encoded PONG frames that must be written back for inbound stream-0 PINGs.
    pub pongs: Vec<Vec<u8>>,
    /// Nonces from inbound stream-0 PONGs.
    pub inbound_pongs: Vec<[u8; 8]>,
    /// Per-stream costed response events, tagged by mux stream id.
    pub stream_events: Vec<(u32, StreamEvent)>,
    /// Per-stream upload credit grants, tagged by mux stream id.
    pub window_grants: Vec<(u32, u32)>,
    /// Encoded originated frames for the transport to write, currently `WINDOW`
    /// grants and `RESET(FLOW_CONTROL_ERROR/PROTOCOL_ERROR)`.
    pub emit_frames: Vec<Vec<u8>>,
    /// Header-only records for attributable peer framing violations.
    pub violations: Vec<FrameViolation>,
}

/// Re-assembles response frames for one dialer stream into the HTTP body.
pub struct ResponseAssembler {
    stream_id: u32,
    cap: usize,
    decoder: FrameDecoder,
    body: Vec<u8>,
    recv_window: RecvWindow,
    closed: bool,
    reset: bool,
    flow_control_failed: bool,
}

impl ResponseAssembler {
    /// Construct a one-shot response assembler for `stream_id` with the default 4 MiB cap.
    pub fn new(stream_id: u32) -> Self {
        Self::with_cap(stream_id, MAX_ASSEMBLED_BYTES)
    }

    /// Construct a one-shot response assembler for `stream_id` with a custom body cap.
    pub fn with_cap(stream_id: u32, cap: usize) -> Self {
        Self {
            stream_id,
            cap,
            decoder: FrameDecoder::new(),
            body: Vec::new(),
            recv_window: RecvWindow::new(),
            closed: false,
            reset: false,
            flow_control_failed: false,
        }
    }

    /// Feed bytes read off the transport. Returns the control `PONG`s to write
    /// back and any `WINDOW` grants for this stream (so the transport can credit
    /// its in-flight upload). DATA accrues into the body; CLOSE/RESET end it.
    ///
    /// # Errors
    ///
    /// Returns [`MuxError`] for malformed frames, response-cap overflow,
    /// receive-window overrun, or failure to encode an originated control frame.
    pub fn feed(&mut self, data: &[u8]) -> Result<FeedOutput, MuxError> {
        if self.flow_control_failed {
            return Err(MuxError::FlowControl);
        }
        self.decoder.feed(data);
        let mut out = FeedOutput::default();
        for frame in self.decoder.drain()? {
            if let Some(pong) = frame.control_pong() {
                out.pongs.push(pong.encode()?);
                continue;
            }
            if frame.stream_id != self.stream_id {
                continue; // not our stream (other muxed streams / stray control)
            }
            if let Some(credit) = frame.window_credit() {
                out.window_grants.push(credit);
                continue;
            }
            if frame.flags & FLAG_RESET != 0 {
                self.reset = true;
                self.closed = true;
                out.emit_frames.clear();
                continue;
            }
            if frame.flags & FLAG_DATA != 0 {
                let assembled_len = self
                    .body
                    .len()
                    .checked_add(frame.payload.len())
                    .ok_or(MuxError::CapExceeded)?;
                if assembled_len > self.cap {
                    return Err(MuxError::CapExceeded);
                }
                if self.recv_window.debit(frame.payload.len()).is_err() {
                    self.closed = true;
                    self.flow_control_failed = true;
                    out.emit_frames
                        .push(Frame::reset(self.stream_id, RESET_FLOW_CONTROL_ERROR).encode()?);
                    out.terminal_error = Some(MuxError::FlowControl);
                    break;
                }
                self.body.extend_from_slice(&frame.payload);
                if let Some(grant) = self.recv_window.consume(frame.payload.len() as u64) {
                    out.emit_frames
                        .push(Frame::window(self.stream_id, grant).encode()?);
                }
            }
            if frame.flags & FLAG_CLOSE != 0 {
                self.closed = true;
                out.emit_frames.clear();
            }
        }
        Ok(out)
    }

    /// Whether the peer has closed or reset this stream.
    pub fn is_closed(&self) -> bool {
        self.closed
    }

    /// Whether stream termination was caused by a peer reset.
    pub fn was_reset(&self) -> bool {
        self.reset
    }

    /// Parse the assembled body into an [`HttpResponse`]. Errors if the stream
    /// was reset or has not closed yet.
    ///
    /// # Errors
    ///
    /// Returns [`MuxError::StreamReset`], [`MuxError::FlowControl`], or
    /// [`MuxError::Incomplete`] for invalid terminal state, and forwards HTTP
    /// parsing errors for a completed response.
    pub fn into_response(self) -> Result<HttpResponse, MuxError> {
        if self.reset {
            return Err(MuxError::StreamReset);
        }
        if self.flow_control_failed {
            return Err(MuxError::FlowControl);
        }
        if !self.closed {
            return Err(MuxError::Incomplete);
        }
        Ok(http::parse_response(&self.body)?)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InterimMode {
    Disabled,
    Enabled { awaiting_post_interim: bool },
}

/// Decoder-free HTTP response stream assembler.
///
/// This owns the response-head, body, and chunked-transfer state for one mux
/// stream. Transport-level frame decoding and stream-id routing live outside it.
pub struct HttpStreamAssembler {
    head_buf: Vec<u8>,
    head_emitted: bool,
    interim_mode: InterimMode,
    interim_buf: Vec<u8>,
    interim_wire_pending: u64,
    head_reasons: Vec<String>,
    chunked: bool,
    chunked_decoder: ChunkedDecoder,
    /// Chunked body wire bytes waiting for the decoder to emit a Body item.
    pending_body_wire: u64,
    closed: bool,
}

/// Events and immediately-consumed wire cost produced by body assembly.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct AssemblerOutput {
    /// Newly decoded response events.
    pub events: Vec<StreamEvent>,
    /// Wire bytes consumed as response metadata rather than body delivery.
    pub auto_consumed: u64,
}

impl HttpStreamAssembler {
    /// Construct an empty response stream assembler.
    pub fn new() -> Self {
        Self::with_interim_mode(false)
    }

    /// Construct a streaming-session response assembler that parses a final
    /// `HTTP/1.x` head following an interim `1xx` response while still failing
    /// closed on non-HTTP stray bytes after `1xx`/`204`/`304`.
    pub fn new_streaming_session() -> Self {
        Self::with_interim_mode(true)
    }

    fn with_interim_mode(allow_interim_then_final: bool) -> Self {
        Self {
            head_buf: Vec::new(),
            head_emitted: false,
            interim_mode: if allow_interim_then_final {
                InterimMode::Enabled {
                    awaiting_post_interim: false,
                }
            } else {
                InterimMode::Disabled
            },
            interim_buf: Vec::new(),
            interim_wire_pending: 0,
            head_reasons: Vec::new(),
            chunked: false,
            chunked_decoder: if allow_interim_then_final {
                ChunkedDecoder::new_streaming()
            } else {
                ChunkedDecoder::new()
            },
            pending_body_wire: 0,
            closed: false,
        }
    }

    /// Drain HTTP status reason phrases captured from emitted heads in order.
    pub fn take_head_reasons(&mut self) -> Vec<String> {
        std::mem::take(&mut self.head_reasons)
    }

    /// Take any parsed chunked trailers captured after the terminal chunk.
    pub fn take_trailers(&mut self) -> Vec<(String, String)> {
        self.chunked_decoder.take_trailers()
    }

    /// If a streaming-session assembler buffered partial non-empty bytes after
    /// an interim `1xx` head before `CLOSE` arrived without completing a final
    /// HTTP head, drain them as a stray body event so callers fail closed.
    pub fn take_unterminated_interim(&mut self) -> Option<StreamEvent> {
        let InterimMode::Enabled {
            awaiting_post_interim,
        } = &mut self.interim_mode
        else {
            return None;
        };
        if !*awaiting_post_interim || self.interim_buf.is_empty() {
            return None;
        }
        *awaiting_post_interim = false;
        let stray = std::mem::take(&mut self.interim_buf);
        let wire_cost = std::mem::take(&mut self.interim_wire_pending);
        Some(StreamEvent {
            item: StreamItem::Body(stray),
            wire_cost,
        })
    }

    /// Feed one DATA payload into the HTTP response state machine.
    ///
    /// # Errors
    ///
    /// Returns [`MuxError`] if the response head or chunked body is malformed,
    /// or if buffered response metadata exceeds the robustness cap.
    #[expect(
        clippy::map_unwrap_or,
        reason = "the explicit header projection keeps chunked detection readable"
    )]
    pub fn feed_data(&mut self, payload: &[u8]) -> Result<AssemblerOutput, MuxError> {
        let mut out = AssemblerOutput::default();
        if !self.head_emitted {
            let previous_head_len = self.head_buf.len();
            self.head_buf.extend_from_slice(payload);
            let Some(split) = http::find_subsequence(&self.head_buf, b"\r\n\r\n") else {
                if self.head_buf.len() > MAX_ASSEMBLED_BYTES {
                    return Err(MuxError::CapExceeded);
                }
                out.auto_consumed = payload.len() as u64;
                return Ok(out);
            };
            let (status, reason, headers) = http::parse_head_with_reason(&self.head_buf[..split])?;
            self.chunked = http::status_permits_body(status)
                && headers
                    .iter()
                    .find(|(k, _)| k == "transfer-encoding")
                    .map(|(_, v)| v.eq_ignore_ascii_case("chunked"))
                    .unwrap_or(false);
            self.head_emitted = true;
            self.head_reasons.push(reason);
            out.events
                .push(StreamEvent::uncosted(StreamItem::Head(HttpHead {
                    status,
                    headers,
                })));

            let body_start = split + 4;
            out.auto_consumed = body_start
                .saturating_sub(previous_head_len)
                .min(payload.len()) as u64;
            let tail = self.head_buf[body_start..].to_vec();
            self.head_buf.clear();
            if let InterimMode::Enabled {
                awaiting_post_interim,
            } = &mut self.interim_mode
                && (100..=199).contains(&status)
            {
                *awaiting_post_interim = true;
                if !tail.is_empty() {
                    self.feed_post_interim(&tail, &mut out)?;
                }
            } else if !tail.is_empty() {
                self.feed_body(&tail, &mut out)?;
            }
            return Ok(out);
        }

        if matches!(
            self.interim_mode,
            InterimMode::Enabled {
                awaiting_post_interim: true
            }
        ) {
            self.feed_post_interim(payload, &mut out)?;
            return Ok(out);
        }

        self.feed_body(payload, &mut out)?;
        Ok(out)
    }

    fn feed_post_interim(
        &mut self,
        payload: &[u8],
        out: &mut AssemblerOutput,
    ) -> Result<(), MuxError> {
        if payload.is_empty() {
            return Ok(());
        }
        self.interim_buf.extend_from_slice(payload);
        self.interim_wire_pending += payload.len() as u64;
        loop {
            if self.interim_buf.is_empty() {
                return Ok(());
            }
            let prefix_len = self.interim_buf.len().min(7);
            if self.interim_buf[..prefix_len] != b"HTTP/1."[..prefix_len] {
                if let InterimMode::Enabled {
                    awaiting_post_interim,
                } = &mut self.interim_mode
                {
                    *awaiting_post_interim = false;
                }
                let stray = std::mem::take(&mut self.interim_buf);
                let wire_cost = std::mem::take(&mut self.interim_wire_pending);
                out.events.push(StreamEvent {
                    item: StreamItem::Body(stray),
                    wire_cost,
                });
                return Ok(());
            }
            let Some(split) = http::find_subsequence(&self.interim_buf, b"\r\n\r\n") else {
                if self.interim_buf.len() > crate::bridge::MAX_REQUEST_HEAD_BYTES {
                    return Err(MuxError::CapExceeded);
                }
                return Ok(());
            };
            let (status, reason, headers) =
                http::parse_head_with_reason(&self.interim_buf[..split])?;
            let head_len = split + 4;
            out.auto_consumed += head_len as u64;
            self.interim_wire_pending = self.interim_wire_pending.saturating_sub(head_len as u64);
            self.head_reasons.push(reason);
            out.events
                .push(StreamEvent::uncosted(StreamItem::Head(HttpHead {
                    status,
                    headers,
                })));
            let remaining = self.interim_buf[head_len..].to_vec();
            self.interim_buf.clear();
            if (100..=199).contains(&status) {
                self.interim_buf = remaining;
                continue;
            }
            if let InterimMode::Enabled {
                awaiting_post_interim,
            } = &mut self.interim_mode
            {
                *awaiting_post_interim = false;
            }
            self.interim_wire_pending = 0;
            self.chunked = http::status_permits_body(status)
                && out
                    .events
                    .last()
                    .and_then(|event| match &event.item {
                        StreamItem::Head(head) => head
                            .headers
                            .iter()
                            .find(|(k, _)| k == "transfer-encoding")
                            .map(|(_, v)| v.eq_ignore_ascii_case("chunked")),
                        _ => None,
                    })
                    .unwrap_or(false);
            if !remaining.is_empty() {
                self.feed_body(&remaining, out)?;
            }
            return Ok(());
        }
    }

    /// Mark the stream normally closed and return its terminal event.
    pub fn close(&mut self) -> StreamItem {
        self.closed = true;
        self.pending_body_wire = 0;
        StreamItem::End(StreamEnd::Close)
    }

    /// Mark the stream reset and return its terminal event.
    pub fn reset(&mut self, reason: ResetReason) -> StreamItem {
        self.closed = true;
        self.pending_body_wire = 0;
        StreamItem::End(StreamEnd::Reset(reason))
    }

    /// Mark carrier EOF and return its terminal event.
    pub fn finish_eof(&mut self) -> StreamItem {
        self.closed = true;
        self.pending_body_wire = 0;
        StreamItem::End(StreamEnd::Eof)
    }

    /// Whether a terminal event has been produced.
    pub fn is_closed(&self) -> bool {
        self.closed
    }

    /// Whether the HTTP response head has been emitted.
    pub fn head_emitted(&self) -> bool {
        self.head_emitted
    }

    fn feed_body(&mut self, payload: &[u8], out: &mut AssemblerOutput) -> Result<(), MuxError> {
        if payload.is_empty() {
            return Ok(());
        }
        self.pending_body_wire += payload.len() as u64;
        let body = if self.chunked {
            self.chunked_decoder.push(payload)?
        } else {
            payload.to_vec()
        };
        if !body.is_empty() {
            let wire_cost = std::mem::take(&mut self.pending_body_wire);
            out.events.push(StreamEvent {
                item: StreamItem::Body(body),
                wire_cost,
            });
        } else if self.chunked && self.chunked_decoder.is_complete() && self.pending_body_wire > 0 {
            out.auto_consumed += std::mem::take(&mut self.pending_body_wire);
        }
        Ok(())
    }
}

impl Default for HttpStreamAssembler {
    fn default() -> Self {
        Self::new()
    }
}

/// Central demux state for a persistent carrier with multiple active streams.
#[derive(Default)]
pub struct CarrierDemux {
    decoder: FrameDecoder,
    streams: HashMap<u32, CarrierStream>,
    fatal_violation: Option<FrameViolation>,
    streaming_session: bool,
}

struct CarrierStream {
    assembler: HttpStreamAssembler,
    recv_window: RecvWindow,
}

impl CarrierDemux {
    /// Construct an empty persistent-carrier demultiplexer.
    pub fn new() -> Self {
        Self::default()
    }

    /// Construct a persistent-carrier demultiplexer whose streams support
    /// interim `1xx` heads followed by a final `HTTP/1.x` head.
    pub fn new_streaming_session() -> Self {
        Self {
            streaming_session: true,
            ..Self::default()
        }
    }

    /// Register a newly allocated logical stream.
    pub fn open_stream(&mut self, stream_id: u32) {
        let assembler = if self.streaming_session {
            HttpStreamAssembler::new_streaming_session()
        } else {
            HttpStreamAssembler::new()
        };
        self.streams.insert(
            stream_id,
            CarrierStream {
                assembler,
                recv_window: RecvWindow::new(),
            },
        );
    }

    /// Forget a logical stream and its receive-window state.
    pub fn remove_stream(&mut self, stream_id: u32) {
        self.streams.remove(&stream_id);
    }

    /// Consume wire bytes attached to a drained carrier Body event. Unknown
    /// streams are expected after CLOSE/RESET and produce no late WINDOW.
    ///
    /// # Errors
    ///
    /// Returns [`MuxError`] if the resulting WINDOW frame cannot be encoded.
    pub fn consume(&mut self, stream_id: u32, bytes: u64) -> Result<Option<Vec<u8>>, MuxError> {
        let Some(state) = self.streams.get_mut(&stream_id) else {
            return Ok(None);
        };
        let Some(grant) = state.recv_window.consume(bytes) else {
            return Ok(None);
        };
        Ok(Some(Frame::window(stream_id, grant).encode()?))
    }

    /// Decode and route carrier bytes across all registered streams.
    ///
    /// # Errors
    ///
    /// Returns [`MuxError`] for a fatal connection-level violation, malformed
    /// frame, or failure to encode an originated control frame.
    ///
    /// # Panics
    ///
    /// Panics only if an internally-known stream disappears between the
    /// preceding membership check and its same-pass state transition.
    pub fn feed(&mut self, data: &[u8]) -> Result<DemuxOutput, MuxError> {
        self.feed_with_meta(data).map(|with_meta| with_meta.output)
    }

    /// Decode and route carrier bytes across all registered streams, also
    /// returning status reason phrases, chunked trailers, and full peer reset
    /// reasons captured before closed or reset streams are removed.
    ///
    /// # Errors
    ///
    /// Returns [`MuxError`] for a fatal connection-level violation, malformed
    /// frame, or failure to encode an originated control frame.
    ///
    /// # Panics
    ///
    /// Panics only if an internally-known stream disappears between the
    /// preceding membership check and its same-pass state transition.
    pub fn feed_with_meta(&mut self, data: &[u8]) -> Result<DemuxOutputWithMeta, MuxError> {
        self.feed_observing_streams(data, |_, _| {})
    }

    /// Like [`Self::feed_with_meta`], reporting each known stream's frames
    /// even when a partial HTTP message produces no event.
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`Self::feed_with_meta`].
    ///
    /// # Panics
    ///
    /// The same invariants apply as in [`Self::feed_with_meta`].
    #[expect(
        clippy::expect_used,
        reason = "each expectation follows an explicit same-pass stream membership check"
    )]
    #[expect(
        clippy::too_many_lines,
        reason = "keeping the frame dispatch state transitions together makes ordering auditable"
    )]
    #[expect(
        clippy::unnested_or_patterns,
        reason = "separate error arms document the two locally recoverable assembly failures"
    )]
    pub fn feed_observing_streams(
        &mut self,
        data: &[u8],
        mut on_frame: impl FnMut(u32, u8),
    ) -> Result<DemuxOutputWithMeta, MuxError> {
        if let Some(violation) = self.fatal_violation {
            return Err(MuxError::Protocol(violation));
        }
        self.decoder.feed(data);
        let mut meta = DemuxOutputWithMeta::default();
        let out = &mut meta.output;
        for frame in self.decoder.drain()? {
            let stream_id = frame.stream_id;
            if stream_id == 0 {
                if let Some(pong) = frame.control_pong() {
                    out.pongs.push(pong.encode()?);
                    continue;
                }
                if let Some(nonce) = frame.control_pong_nonce() {
                    out.inbound_pongs.push(nonce);
                    continue;
                }
                let violation = frame_violation(&frame);
                self.fatal_violation = Some(violation);
                // Tunnel teardown supersedes this call's accumulated output,
                // including earlier attributable RESETs and violation records.
                // The coordinator logs only this fatal violation before EOF fanout.
                return Err(MuxError::Protocol(violation));
            }

            if !flags_valid(frame.flags) {
                self.reject_attributable(&frame, out)?;
                continue;
            }
            if frame.flags & FLAG_OPEN != 0 {
                self.reject_attributable(&frame, out)?;
                continue;
            }
            if matches!(frame.flags, FLAG_PING | FLAG_PONG) {
                self.reject_attributable(&frame, out)?;
                continue;
            }

            if !self.streams.contains_key(&stream_id) {
                if frame.flags & FLAG_DATA != 0 || frame.flags == FLAG_WINDOW {
                    self.reject_attributable(&frame, out)?;
                }
                continue;
            }

            on_frame(stream_id, frame.flags);
            if frame.flags == FLAG_RESET {
                let reason = ResetReason::from_payload(&frame.payload);
                meta.peer_resets
                    .push((stream_id, PeerResetReason::from_payload(&frame.payload)));
                let item = self
                    .streams
                    .get_mut(&stream_id)
                    .expect("known stream exists")
                    .assembler
                    .reset(reason);
                remove_emitted_windows(&mut out.emit_frames, stream_id);
                out.stream_events
                    .push((stream_id, StreamEvent::uncosted(item)));
                self.streams.remove(&stream_id);
                continue;
            }
            if frame.flags == FLAG_CLOSE {
                let stream = self
                    .streams
                    .get_mut(&stream_id)
                    .expect("known stream exists");
                if let Some(stray) = stream.assembler.take_unterminated_interim() {
                    out.stream_events.push((stream_id, stray));
                }
                let trailers = stream.assembler.take_trailers();
                if !trailers.is_empty() {
                    meta.trailers.push((stream_id, trailers));
                }
                let item = stream.assembler.close();
                remove_emitted_windows(&mut out.emit_frames, stream_id);
                out.stream_events
                    .push((stream_id, StreamEvent::uncosted(item)));
                self.streams.remove(&stream_id);
                continue;
            }
            if frame.flags == FLAG_DATA || frame.flags == (FLAG_DATA | FLAG_CLOSE) {
                let debit = self
                    .streams
                    .get_mut(&stream_id)
                    .expect("known stream exists")
                    .recv_window
                    .debit(frame.payload.len());
                if debit.is_err() {
                    remove_emitted_windows(&mut out.emit_frames, stream_id);
                    out.emit_frames
                        .push(Frame::reset(stream_id, RESET_FLOW_CONTROL_ERROR).encode()?);
                    out.stream_events.push((
                        stream_id,
                        StreamEvent::uncosted(StreamItem::End(StreamEnd::Reset(
                            ResetReason::FlowControlError,
                        ))),
                    ));
                    self.streams.remove(&stream_id);
                    continue;
                }

                let assembled = match self
                    .streams
                    .get_mut(&stream_id)
                    .expect("known stream exists after successful debit")
                    .assembler
                    .feed_data(&frame.payload)
                {
                    Ok(assembled) => assembled,
                    Err(MuxError::Http(_)) | Err(MuxError::CapExceeded) => {
                        remove_emitted_windows(&mut out.emit_frames, stream_id);
                        out.stream_events.push((
                            stream_id,
                            StreamEvent::uncosted(StreamItem::End(StreamEnd::Reset(
                                ResetReason::Unspecified,
                            ))),
                        ));
                        self.streams.remove(&stream_id);
                        continue;
                    }
                    Err(error) => return Err(error),
                };
                let stream = self
                    .streams
                    .get_mut(&stream_id)
                    .expect("known stream exists after successful assembly");
                for reason in stream.assembler.take_head_reasons() {
                    meta.head_reasons.push((stream_id, reason));
                }
                let trailers = stream.assembler.take_trailers();
                if !trailers.is_empty() {
                    meta.trailers.push((stream_id, trailers));
                }
                if let Some(grant) = stream.recv_window.consume(assembled.auto_consumed) {
                    out.emit_frames
                        .push(Frame::window(stream_id, grant).encode()?);
                }
                out.stream_events
                    .extend(assembled.events.into_iter().map(|event| (stream_id, event)));
                if frame.flags == (FLAG_DATA | FLAG_CLOSE) {
                    let stream = self
                        .streams
                        .get_mut(&stream_id)
                        .expect("known stream exists after successful DATA");
                    if let Some(stray) = stream.assembler.take_unterminated_interim() {
                        out.stream_events.push((stream_id, stray));
                    }
                    let trailers = stream.assembler.take_trailers();
                    if !trailers.is_empty() {
                        meta.trailers.push((stream_id, trailers));
                    }
                    let item = stream.assembler.close();
                    remove_emitted_windows(&mut out.emit_frames, stream_id);
                    out.stream_events
                        .push((stream_id, StreamEvent::uncosted(item)));
                    self.streams.remove(&stream_id);
                }
                continue;
            }
            debug_assert_eq!(frame.flags, FLAG_WINDOW);
            let Some(credit) = frame.window_credit() else {
                self.reject_attributable(&frame, out)?;
                continue;
            };
            out.window_grants.push((stream_id, credit));
        }
        Ok(meta)
    }

    fn reject_attributable(
        &mut self,
        frame: &Frame,
        out: &mut DemuxOutput,
    ) -> Result<(), MuxError> {
        let stream_id = frame.stream_id;
        let known = self.streams.contains_key(&stream_id);
        if known {
            remove_emitted_windows(&mut out.emit_frames, stream_id);
        }
        out.emit_frames
            .push(Frame::reset(stream_id, RESET_PROTOCOL_ERROR).encode()?);
        if known {
            out.stream_events.push((
                stream_id,
                StreamEvent::uncosted(StreamItem::End(StreamEnd::Reset(
                    ResetReason::ProtocolError,
                ))),
            ));
            self.streams.remove(&stream_id);
        }
        out.violations.push(frame_violation(frame));
        Ok(())
    }
}

fn frame_violation(frame: &Frame) -> FrameViolation {
    FrameViolation {
        stream_id: frame.stream_id,
        flags: frame.flags,
        length: frame.payload.len(),
    }
}

fn remove_emitted_windows(frames: &mut Vec<Vec<u8>>, stream_id: u32) {
    frames.retain(|frame| {
        frame.len() < 5
            || u32::from_be_bytes([frame[0], frame[1], frame[2], frame[3]]) != stream_id
            || frame[4] & crate::frame::FLAG_WINDOW == 0
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frame::{
        FLAG_CLOSE, FLAG_DATA, FLAG_OPEN, FLAG_PING, FLAG_PONG, FLAG_RESET, FLAG_WINDOW, Frame,
    };

    /// Drain everything a [`WindowedUpload`] will emit under its current credit,
    /// returning the decoded frames.
    fn drain_permitted(up: &mut WindowedUpload) -> Vec<Frame> {
        let mut dec = FrameDecoder::new();
        while let Some(bytes) = up.poll_send().unwrap() {
            dec.feed(&bytes);
        }
        dec.drain().unwrap()
    }

    fn pump_source(
        up: &mut WindowedUpload,
        body: &[u8],
        body_offset: &mut usize,
        decoder: &mut FrameDecoder,
    ) {
        loop {
            let capacity = up.body_capacity();
            if capacity > 0 && *body_offset < body.len() {
                let end = (*body_offset + capacity).min(body.len());
                up.feed_body(&body[*body_offset..end]).unwrap();
                *body_offset = end;
            }
            let Some(bytes) = up.poll_send().unwrap() else {
                break;
            };
            decoder.feed(&bytes);
        }
    }

    fn encode_frames(frames: &[Frame]) -> Vec<u8> {
        let mut wire = Vec::new();
        for frame in frames {
            wire.extend(frame.encode().unwrap());
        }
        wire
    }

    fn text_event_head() -> StreamItem {
        StreamItem::Head(HttpHead {
            status: 200,
            headers: vec![("content-type".to_string(), "text/event-stream".to_string())],
        })
    }

    fn plain_head() -> StreamItem {
        StreamItem::Head(HttpHead {
            status: 200,
            headers: vec![("content-type".to_string(), "text/plain".to_string())],
        })
    }

    fn event(item: StreamItem, wire_cost: u64) -> StreamEvent {
        StreamEvent { item, wire_cost }
    }

    fn stream_event(stream_id: u32, item: StreamItem, wire_cost: u64) -> (u32, StreamEvent) {
        (stream_id, event(item, wire_cost))
    }

    fn decode_single(bytes: &[u8]) -> Frame {
        let mut decoder = FrameDecoder::new();
        decoder.feed(bytes);
        let frame = decoder.next_frame().unwrap().unwrap();
        assert!(decoder.next_frame().unwrap().is_none());
        frame
    }

    #[test]
    fn recv_window_grants_all_consumed_bytes_at_half_window() {
        let mut window = RecvWindow::new();
        window.debit(524_461).unwrap();
        assert_eq!(window.consume(524_259), None);
        assert_eq!(window.consume(202), Some(524_461));

        window.debit(INITIAL_WINDOW).unwrap();
    }

    #[test]
    fn recv_window_rejects_over_credit_without_mutation() {
        let mut window = RecvWindow::new();
        assert_eq!(window.debit(INITIAL_WINDOW + 1), Err(MuxError::FlowControl));
        window.debit(INITIAL_WINDOW).unwrap();
        assert_eq!(
            window.consume(INITIAL_WINDOW as u64),
            Some(INITIAL_WINDOW as u32)
        );
    }

    #[test]
    fn declared_zero_uses_head_then_exactly_one_close() {
        // Protocol: `.proto-ref/framing.md`, "stream lifecycle" — OPEN starts
        // the stream and CLOSE half-closes it exactly once.
        let head = http::build_request_head("GET", "/healthz", &[], 0);
        let mut up = WindowedUpload::new(1, &head, 0);
        let frames = drain_permitted(&mut up);
        assert!(up.is_done());
        assert_eq!(frames[0].flags, FLAG_OPEN | FLAG_DATA);
        assert_eq!(frames.last().unwrap().flags, FLAG_CLOSE);
        let reassembled: Vec<u8> = frames.iter().flat_map(|f| f.payload.clone()).collect();
        assert_eq!(reassembled, head);
        assert_eq!(
            frames
                .iter()
                .filter(|frame| frame.flags == FLAG_CLOSE)
                .count(),
            1
        );
        assert!(up.poll_send().unwrap().is_none());
        assert!(up.poll_send().unwrap().is_none());
    }

    #[test]
    fn body_within_initial_window_sends_without_blocking() {
        // 2 chunks + change, all well under the 1 MiB initial window.
        let body = vec![0xABu8; RECOMMENDED_CHUNK * 2 + 17];
        let head = http::build_request_head("POST", "/app/observer/ingest", &[], body.len());
        let mut up = WindowedUpload::new(5, &head, body.len());
        up.feed_body(&body).unwrap();
        let frames = drain_permitted(&mut up);
        assert!(up.is_done(), "small body completes in one credit pass");
        assert!(frames[0].flags & FLAG_OPEN != 0);
        assert!(frames.iter().filter(|f| f.flags & FLAG_DATA != 0).count() >= 3);
        let reassembled: Vec<u8> = frames.iter().flat_map(|f| f.payload.clone()).collect();
        assert_eq!(
            reassembled,
            http::build_request("POST", "/app/observer/ingest", &[], &body)
        );
        assert_eq!(up.emitted_body_len(), body.len());
    }

    #[test]
    fn body_over_window_blocks_until_granted_then_completes() {
        // Protocol: `.proto-ref/framing.md`, "flow control and backpressure"
        // and "fragmentation" — head and body share credit, zero credit blocks
        // DATA, and frames stay within the recommended chunk size.
        // 2.5 MiB body — far past the 1 MiB initial window, so the upload must
        // pause and resume on WINDOW grants.
        let body = vec![0x5Au8; INITIAL_WINDOW * 2 + INITIAL_WINDOW / 2];
        let head = http::build_request_head("POST", "/app/observer/ingest", &[], body.len());
        let mut up = WindowedUpload::new(3, &head, body.len());

        let mut all = FrameDecoder::new();
        let mut body_offset = 0;
        // First pass drains exactly the initial window, then blocks (body remains).
        pump_source(&mut up, &body, &mut body_offset, &mut all);
        assert!(
            up.is_blocked(),
            "exhausting the window must block, not finish"
        );
        assert!(!up.is_done());
        assert_eq!(up.emitted_body_len(), INITIAL_WINDOW - head.len());

        // Grant credit in 512 KiB slices (the journal's replenishment grain)
        // until the whole body — plus the half-closing CLOSE — is out.
        let mut guard = 0;
        while !up.is_done() {
            up.grant((INITIAL_WINDOW / 2) as u32).unwrap();
            pump_source(&mut up, &body, &mut body_offset, &mut all);
            guard += 1;
            assert!(guard < 100, "should converge well before this");
        }

        let frames = all.drain().unwrap();
        assert_eq!(frames.last().unwrap().flags, FLAG_CLOSE);
        // Every byte of the request made it out, in order, exactly once.
        let reassembled: Vec<u8> = frames.iter().flat_map(|f| f.payload.clone()).collect();
        assert_eq!(
            reassembled,
            http::build_request("POST", "/app/observer/ingest", &[], &body)
        );
        // No single DATA frame exceeded the recommended chunk.
        assert!(
            frames
                .iter()
                .filter(|f| f.flags & FLAG_DATA != 0)
                .all(|f| f.payload.len() <= RECOMMENDED_CHUNK)
        );
    }

    #[test]
    fn windowed_upload_respects_split_grants_and_chunk_bound() {
        // Protocol: `.proto-ref/framing.md`, "flow control and backpressure"
        // and "fragmentation" — DATA never exceeds current credit or the
        // recommended chunk.
        let head = b"request head";
        let remaining_after_initial = RECOMMENDED_CHUNK + 8;
        let body_len = INITIAL_WINDOW - head.len() + remaining_after_initial;
        let body = vec![b'x'; body_len];
        let mut upload = WindowedUpload::new(15, head, body.len());
        let mut decoder = FrameDecoder::new();
        let mut body_offset = 0;
        pump_source(&mut upload, &body, &mut body_offset, &mut decoder);
        let initial_frames = decoder.drain().unwrap();
        assert_eq!(
            initial_frames
                .iter()
                .map(|frame| frame.payload.len())
                .sum::<usize>(),
            INITIAL_WINDOW
        );
        assert!(
            initial_frames
                .iter()
                .all(|frame| frame.payload.len() <= RECOMMENDED_CHUNK)
        );
        assert!(upload.is_blocked());
        assert!(!upload.is_done());

        upload.grant(7).unwrap();
        let seven = decode_single(&upload.poll_send().unwrap().unwrap());
        assert_eq!(seven.payload.len(), 7);
        assert!(upload.poll_send().unwrap().is_none());
        assert!(upload.is_blocked());

        upload.grant((RECOMMENDED_CHUNK + 1) as u32).unwrap();
        let chunk = decode_single(&upload.poll_send().unwrap().unwrap());
        let final_byte = decode_single(&upload.poll_send().unwrap().unwrap());
        let close = decode_single(&upload.poll_send().unwrap().unwrap());
        assert_eq!(chunk.payload.len(), RECOMMENDED_CHUNK);
        assert_eq!(final_byte.payload.len(), 1);
        assert_eq!(close.flags, FLAG_CLOSE);
        assert!(upload.is_done());
        assert!(upload.poll_send().unwrap().is_none());
    }

    #[test]
    fn windowed_upload_accepts_max_remaining_credit_and_rejects_one_over() {
        let mut upload = WindowedUpload::new(7, b"request", 0);
        upload
            .grant((i32::MAX as usize - INITIAL_WINDOW) as u32)
            .unwrap();
        assert_eq!(upload.send_credit, i32::MAX as usize);

        assert_eq!(
            upload.grant(1),
            Err(FrameViolation {
                stream_id: 7,
                flags: FLAG_WINDOW,
                length: 4,
            })
        );
        assert_eq!(upload.send_credit, i32::MAX as usize);
    }

    #[test]
    fn windowed_upload_credit_cap_excludes_consumed_credit() {
        let head = vec![b'x'; RECOMMENDED_CHUNK];
        let mut upload = WindowedUpload::new(9, &head, 0);
        let first = decode_single(&upload.poll_send().unwrap().unwrap());
        assert_eq!(first.payload.len(), RECOMMENDED_CHUNK);
        let remaining = INITIAL_WINDOW - RECOMMENDED_CHUNK;
        let grant = i32::MAX as usize - remaining;

        upload.grant(grant as u32).unwrap();
        assert_eq!(upload.send_credit, i32::MAX as usize);
    }

    #[test]
    fn windowed_upload_waits_for_exact_body_and_rejects_overfeed() {
        // Protocol: `.proto-ref/framing.md`, "stream lifecycle" — CLOSE means
        // the sender will write no more bytes, so it follows the exact body.
        let head = b"request head";
        let mut upload = WindowedUpload::new(11, head, 5);
        upload.feed_body(b"ab").unwrap();

        let partial = drain_permitted(&mut upload);
        assert_eq!(
            partial
                .iter()
                .flat_map(|frame| frame.payload.clone())
                .collect::<Vec<_>>(),
            [head.as_slice(), b"ab"].concat()
        );
        assert!(!upload.is_done());
        assert!(!upload.is_blocked(), "the source, not credit, is exhausted");
        assert_eq!(upload.emitted_body_len(), 2);
        assert!(upload.poll_send().unwrap().is_none());

        assert_eq!(
            upload.feed_body(b"cdef"),
            Err(UploadBodyError::DeclaredLengthExceeded)
        );
        assert_eq!(upload.body_capacity(), 3);
        upload.feed_body(b"cde").unwrap();
        assert_eq!(
            upload.feed_body(b"f"),
            Err(UploadBodyError::DeclaredLengthExceeded)
        );

        let finished = drain_permitted(&mut upload);
        assert_eq!(finished.len(), 2);
        assert_eq!(finished[0].payload, b"cde");
        assert_eq!(finished[1].flags, FLAG_CLOSE);
        assert_eq!(upload.emitted_body_len(), 5);
        assert!(upload.is_done());
        assert!(upload.poll_send().unwrap().is_none());
        assert!(upload.poll_send().unwrap().is_none());
    }

    #[test]
    fn windowed_upload_stage_is_fixed_and_overflow_is_non_mutating() {
        let declared = UPLOAD_BODY_STAGE_CAPACITY + 1;
        let mut upload = WindowedUpload::new(13, b"request head", declared);
        let over_capacity = vec![b'x'; declared];
        assert_eq!(
            upload.feed_body(&over_capacity),
            Err(UploadBodyError::StageCapacityExceeded)
        );
        assert_eq!(upload.body_capacity(), UPLOAD_BODY_STAGE_CAPACITY);
        assert!(upload.body.is_empty());

        upload
            .feed_body(&over_capacity[..UPLOAD_BODY_STAGE_CAPACITY])
            .unwrap();
        assert_eq!(upload.body_capacity(), 0);
        assert_eq!(upload.body.len(), UPLOAD_BODY_STAGE_CAPACITY);
        assert!(upload.body.len() < declared);
    }

    #[test]
    fn reset_reason_parses_known_unknown_empty_and_overlong_payloads() {
        assert_eq!(
            ResetReason::from_payload(&[RESET_PROTOCOL_ERROR]),
            ResetReason::ProtocolError
        );
        assert_eq!(
            ResetReason::from_payload(&[RESET_FLOW_CONTROL_ERROR]),
            ResetReason::FlowControlError
        );
        assert_eq!(ResetReason::from_payload(&[]), ResetReason::Unspecified);
        assert_eq!(ResetReason::from_payload(&[0x03]), ResetReason::Unspecified);
        assert_eq!(ResetReason::from_payload(&[0xff]), ResetReason::Unspecified);
        assert_eq!(
            ResetReason::from_payload(&[RESET_FLOW_CONTROL_ERROR, 0xaa]),
            ResetReason::FlowControlError
        );
    }

    #[test]
    fn response_data_close_round_trips() {
        let resp_bytes = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi";
        let server_frame = Frame::new(1, FLAG_DATA | FLAG_CLOSE, resp_bytes.to_vec());
        let mut asm = ResponseAssembler::new(1);
        let out = asm.feed(&server_frame.encode().unwrap()).unwrap();
        assert!(out.pongs.is_empty());
        assert!(out.window_grants.is_empty());
        assert!(asm.is_closed());
        let response = asm.into_response().unwrap();
        assert_eq!(response.status, 200);
        assert_eq!(response.body, b"hi");
    }

    #[test]
    fn response_assembler_cap_remains_exactly_four_mib() {
        let mut asm = ResponseAssembler::new(1);

        for _ in 0..(4 * 1024 * 1024 / RECOMMENDED_CHUNK) {
            let frame = Frame::new(1, FLAG_DATA, vec![b'x'; RECOMMENDED_CHUNK]);
            asm.feed(&frame.encode().unwrap()).unwrap();
        }

        assert_eq!(
            asm.feed(&Frame::new(1, FLAG_DATA, vec![b'x']).encode().unwrap())
                .unwrap_err(),
            MuxError::CapExceeded
        );
    }

    #[test]
    fn response_assembler_honors_custom_cap_before_append() {
        let mut asm = ResponseAssembler::with_cap(1, 3);
        let frame_abc = Frame::new(1, FLAG_DATA, b"abc".to_vec());
        asm.feed(&frame_abc.encode().unwrap()).unwrap();

        let frame_d = Frame::new(1, FLAG_DATA, b"d".to_vec());
        assert_eq!(
            asm.feed(&frame_d.encode().unwrap()).unwrap_err(),
            MuxError::CapExceeded
        );
    }

    #[test]
    fn response_assembler_grants_exact_wire_bytes_at_half_window() {
        let mut asm = ResponseAssembler::new(1);
        let first = Frame::new(1, FLAG_DATA, vec![b'x'; 524_247]);
        let out = asm.feed(&first.encode().unwrap()).unwrap();
        assert!(out.emit_frames.is_empty());

        let second = Frame::new(1, FLAG_DATA, vec![b'x'; 514]);
        let out = asm.feed(&second.encode().unwrap()).unwrap();
        assert_eq!(out.emit_frames.len(), 1);
        let window = decode_single(&out.emit_frames[0]);
        assert_eq!(window.window_credit(), Some(524_761));
    }

    #[test]
    fn response_assembler_subthreshold_response_emits_no_window() {
        let mut asm = ResponseAssembler::new(1);
        let frame = Frame::new(1, FLAG_DATA | FLAG_CLOSE, vec![b'x'; 333_337]);
        let out = asm.feed(&frame.encode().unwrap()).unwrap();
        assert!(out.emit_frames.is_empty());
        assert!(out.terminal_error.is_none());
    }

    #[test]
    fn response_assembler_close_suppresses_terminal_window() {
        let mut asm = ResponseAssembler::new(1);
        let frame = Frame::new(
            1,
            FLAG_DATA | FLAG_CLOSE,
            vec![b'x'; RECEIVE_GRANT_THRESHOLD as usize + 113],
        );
        let out = asm.feed(&frame.encode().unwrap()).unwrap();

        assert!(out.emit_frames.is_empty());
        assert!(asm.is_closed());
    }

    #[test]
    fn response_assembler_over_credit_emits_one_flow_control_reset() {
        let mut asm = ResponseAssembler::new(1);
        let frame = Frame::new(1, FLAG_DATA, vec![b'x'; INITIAL_WINDOW + 19]);
        let out = asm.feed(&frame.encode().unwrap()).unwrap();

        assert_eq!(out.terminal_error, Some(MuxError::FlowControl));
        assert_eq!(out.emit_frames.len(), 1);
        let reset = decode_single(&out.emit_frames[0]);
        assert_eq!(reset.flags, FLAG_RESET);
        assert_eq!(reset.payload, vec![RESET_FLOW_CONTROL_ERROR]);
        assert_eq!(
            asm.feed(&Frame::new(1, FLAG_DATA, b"late".to_vec()).encode().unwrap())
                .unwrap_err(),
            MuxError::FlowControl
        );
    }

    #[test]
    fn http_stream_assembler_emits_head_body_and_split_head() {
        let mut asm = HttpStreamAssembler::new();

        let first = b"HTTP/1.1 200 OK\r\nContent-Type";
        let out = asm.feed_data(first).unwrap();
        assert!(out.events.is_empty());
        assert_eq!(out.auto_consumed, first.len() as u64);
        assert!(!asm.head_emitted());

        let second = b": text/event-stream\r\n\r\ndata: b\n\n";
        let out = asm.feed_data(second).unwrap();
        assert_eq!(
            out.events,
            vec![
                event(text_event_head(), 0),
                event(StreamItem::Body(b"data: b\n\n".to_vec()), 9),
            ]
        );
        assert_eq!(out.auto_consumed, (second.len() - 9) as u64);
        assert!(asm.head_emitted());

        let out = asm.feed_data(b"data: c\n\n").unwrap();
        assert_eq!(
            out.events,
            vec![event(StreamItem::Body(b"data: c\n\n".to_vec()), 9)]
        );
        assert_eq!(out.auto_consumed, 0);
        assert!(!asm.is_closed());
    }

    #[test]
    fn http_stream_assembler_dechunks_incrementally() {
        let mut asm = HttpStreamAssembler::new();

        let out = asm
            .feed_data(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
            .unwrap();
        assert!(matches!(
            out.events.as_slice(),
            [StreamEvent {
                item: StreamItem::Head(_),
                wire_cost: 0
            }]
        ));

        let out = asm.feed_data(b"4\r\nWiki\r\n").unwrap();
        assert_eq!(
            out.events,
            vec![event(StreamItem::Body(b"Wiki".to_vec()), 9)]
        );

        let out = asm.feed_data(b"5").unwrap();
        assert!(out.events.is_empty());

        let final_wire = b"\r\npedia\r\n0\r\n\r\n";
        let out = asm.feed_data(final_wire).unwrap();
        assert_eq!(
            out.events,
            vec![event(
                StreamItem::Body(b"pedia".to_vec()),
                (1 + final_wire.len()) as u64,
            )]
        );
    }

    #[test]
    fn http_stream_assembler_end_methods_mark_closed() {
        let mut close = HttpStreamAssembler::new();
        assert_eq!(close.close(), StreamItem::End(StreamEnd::Close));
        assert!(close.is_closed());

        let mut reset = HttpStreamAssembler::new();
        assert_eq!(
            reset.reset(ResetReason::ProtocolError),
            StreamItem::End(StreamEnd::Reset(ResetReason::ProtocolError))
        );
        assert!(reset.is_closed());

        let mut eof = HttpStreamAssembler::new();
        assert_eq!(eof.finish_eof(), StreamItem::End(StreamEnd::Eof));
        assert!(eof.is_closed());
    }

    #[test]
    fn carrier_demux_routes_interleaved_streams() {
        let mut demux = CarrierDemux::new();
        demux.open_stream(1);
        demux.open_stream(3);
        let wire = encode_frames(&[
            Frame::new(
                1,
                FLAG_DATA,
                b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\none".to_vec(),
            ),
            Frame::new(
                3,
                FLAG_DATA,
                b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nthree".to_vec(),
            ),
            Frame::new(1, FLAG_CLOSE, Vec::new()),
            Frame::new(3, FLAG_CLOSE, Vec::new()),
        ]);

        let out = demux.feed(&wire).unwrap();

        assert!(out.pongs.is_empty());
        assert!(out.inbound_pongs.is_empty());
        assert!(out.window_grants.is_empty());
        assert_eq!(
            out.stream_events,
            vec![
                stream_event(1, plain_head(), 0),
                stream_event(1, StreamItem::Body(b"one".to_vec()), 3),
                stream_event(3, plain_head(), 0),
                stream_event(3, StreamItem::Body(b"three".to_vec()), 5),
                stream_event(1, StreamItem::End(StreamEnd::Close), 0),
                stream_event(3, StreamItem::End(StreamEnd::Close), 0),
            ]
        );
    }

    #[test]
    fn carrier_demux_surfaces_inbound_reset_reason() {
        let mut demux = CarrierDemux::new();
        demux.open_stream(1);
        demux.open_stream(3);
        demux.open_stream(5);
        let wire = encode_frames(&[
            Frame::new(1, FLAG_RESET, vec![RESET_PROTOCOL_ERROR]),
            Frame::new(3, FLAG_RESET, vec![RESET_FLOW_CONTROL_ERROR, 0xaa]),
            Frame::new(5, FLAG_RESET, Vec::new()),
        ]);

        let out = demux.feed(&wire).unwrap();

        assert_eq!(
            out.stream_events,
            vec![
                stream_event(
                    1,
                    StreamItem::End(StreamEnd::Reset(ResetReason::ProtocolError)),
                    0,
                ),
                stream_event(
                    3,
                    StreamItem::End(StreamEnd::Reset(ResetReason::FlowControlError)),
                    0,
                ),
                stream_event(
                    5,
                    StreamItem::End(StreamEnd::Reset(ResetReason::Unspecified)),
                    0,
                ),
            ]
        );
        assert!(out.emit_frames.is_empty());
        assert!(out.violations.is_empty());
    }

    #[test]
    fn carrier_demux_rejects_invalid_flag_combinations_without_delivering_payload() {
        let response = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nforbidden";
        for flags in [FLAG_DATA | FLAG_RESET, FLAG_DATA | FLAG_WINDOW] {
            let mut demux = CarrierDemux::new();
            demux.open_stream(1);
            demux.open_stream(3);
            let wire = encode_frames(&[
                Frame::new(1, flags, response.to_vec()),
                Frame::new(
                    3,
                    FLAG_DATA | FLAG_CLOSE,
                    b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nok".to_vec(),
                ),
            ]);

            let out = demux.feed(&wire).unwrap();

            assert_eq!(out.emit_frames.len(), 1);
            let reset = decode_single(&out.emit_frames[0]);
            assert_eq!(reset.stream_id, 1);
            assert_eq!(reset.flags, FLAG_RESET);
            assert_eq!(reset.payload, vec![RESET_PROTOCOL_ERROR]);
            assert_eq!(
                out.stream_events,
                vec![
                    stream_event(
                        1,
                        StreamItem::End(StreamEnd::Reset(ResetReason::ProtocolError)),
                        0,
                    ),
                    stream_event(3, plain_head(), 0),
                    stream_event(3, StreamItem::Body(b"ok".to_vec()), 2),
                    stream_event(3, StreamItem::End(StreamEnd::Close), 0),
                ]
            );
            assert_eq!(
                out.violations,
                vec![FrameViolation {
                    stream_id: 1,
                    flags,
                    length: response.len(),
                }]
            );
        }

        let mut demux = CarrierDemux::new();
        let invalid = Frame::new(9, FLAG_DATA | FLAG_WINDOW, vec![0; 4]);
        let out = demux.feed(&invalid.encode().unwrap()).unwrap();
        assert_eq!(out.emit_frames.len(), 1);
        assert_eq!(decode_single(&out.emit_frames[0]).stream_id, 9);
        assert_eq!(out.violations.len(), 1);
        assert!(out.stream_events.is_empty());

        let zero = Frame::new(11, 0, Vec::new());
        let out = demux.feed(&zero.encode().unwrap()).unwrap();
        assert_eq!(out.emit_frames.len(), 1);
        assert_eq!(decode_single(&out.emit_frames[0]).stream_id, 11);
        assert_eq!(out.violations, vec![frame_violation(&zero)]);
    }

    #[test]
    fn carrier_demux_rejects_window_close_as_protocol_error() {
        let mut demux = CarrierDemux::new();
        demux.open_stream(1);
        let frame = Frame::new(1, FLAG_WINDOW | FLAG_CLOSE, 17u32.to_be_bytes().to_vec());

        let out = demux.feed(&frame.encode().unwrap()).unwrap();

        assert!(out.window_grants.is_empty());
        assert_eq!(out.emit_frames.len(), 1);
        assert_eq!(
            decode_single(&out.emit_frames[0]).payload,
            vec![RESET_PROTOCOL_ERROR]
        );
        assert_eq!(
            out.stream_events,
            vec![stream_event(
                1,
                StreamItem::End(StreamEnd::Reset(ResetReason::ProtocolError)),
                0,
            )]
        );
        assert_eq!(out.violations, vec![frame_violation(&frame)]);
    }

    #[test]
    fn carrier_demux_rejects_inbound_open_for_dialer_role() {
        let mut demux = CarrierDemux::new();
        demux.open_stream(1);
        let known = Frame::new(1, FLAG_OPEN | FLAG_DATA, b"not delivered".to_vec());
        let unknown = Frame::new(8, FLAG_OPEN, Vec::new());
        let wire = encode_frames(&[known.clone(), unknown.clone()]);

        let out = demux.feed(&wire).unwrap();

        assert_eq!(out.emit_frames.len(), 2);
        assert_eq!(
            out.violations,
            vec![frame_violation(&known), frame_violation(&unknown)]
        );
        assert_eq!(
            out.stream_events,
            vec![stream_event(
                1,
                StreamItem::End(StreamEnd::Reset(ResetReason::ProtocolError)),
                0,
            )]
        );
    }

    #[test]
    fn carrier_demux_rejects_ping_pong_on_nonzero_streams() {
        let mut demux = CarrierDemux::new();
        demux.open_stream(1);
        let ping = Frame::new(1, FLAG_PING, vec![0; 8]);
        let pong = Frame::new(9, FLAG_PONG, vec![1; 8]);
        let wire = encode_frames(&[ping.clone(), pong.clone()]);

        let out = demux.feed(&wire).unwrap();

        assert!(out.pongs.is_empty());
        assert!(out.inbound_pongs.is_empty());
        assert_eq!(out.emit_frames.len(), 2);
        assert_eq!(
            out.violations,
            vec![frame_violation(&ping), frame_violation(&pong)]
        );
        assert_eq!(
            out.stream_events,
            vec![stream_event(
                1,
                StreamItem::End(StreamEnd::Reset(ResetReason::ProtocolError)),
                0,
            )]
        );
    }

    #[test]
    fn carrier_demux_rejects_malformed_window_payload() {
        let mut demux = CarrierDemux::new();
        demux.open_stream(1);
        let frame = Frame::new(1, FLAG_WINDOW, vec![0, 0, 1]);

        let out = demux.feed(&frame.encode().unwrap()).unwrap();

        assert!(out.window_grants.is_empty());
        assert_eq!(out.emit_frames.len(), 1);
        assert_eq!(out.violations, vec![frame_violation(&frame)]);
        assert_eq!(
            out.stream_events,
            vec![stream_event(
                1,
                StreamItem::End(StreamEnd::Reset(ResetReason::ProtocolError)),
                0,
            )]
        );
    }

    #[test]
    fn carrier_demux_stream_zero_misuse_is_tunnel_fatal() {
        let cases = [
            Frame::new(0, FLAG_DATA, b"x".to_vec()),
            Frame::new(0, FLAG_WINDOW, 1u32.to_be_bytes().to_vec()),
            Frame::new(0, FLAG_OPEN, Vec::new()),
            Frame::new(0, FLAG_CLOSE, Vec::new()),
            Frame::new(0, FLAG_RESET, vec![RESET_PROTOCOL_ERROR]),
            Frame::new(0, 0, Vec::new()),
            Frame::new(0, FLAG_PING, vec![0; 7]),
            Frame::new(0, FLAG_PING | FLAG_PONG, vec![0; 8]),
        ];

        for frame in cases {
            let mut demux = CarrierDemux::new();
            assert_eq!(
                demux.feed(&frame.encode().unwrap()).unwrap_err(),
                MuxError::Protocol(frame_violation(&frame))
            );
        }
    }

    #[test]
    fn carrier_demux_tunnel_fatal_is_latched() {
        let mut demux = CarrierDemux::new();
        let fatal = Frame::new(0, FLAG_DATA, b"fatal".to_vec());
        let expected = MuxError::Protocol(frame_violation(&fatal));
        assert_eq!(demux.feed(&fatal.encode().unwrap()).unwrap_err(), expected);

        let ping = Frame::control_ping([1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(
            demux.feed(&ping.encode().unwrap()).unwrap_err(),
            MuxError::Protocol(frame_violation(&fatal))
        );
    }

    #[test]
    fn carrier_demux_reserved_flag_remains_frame_fatal() {
        let wire = [0, 0, 0, 1, crate::frame::FLAG_RESERVED_MASK, 0, 0, 0];
        let mut demux = CarrierDemux::new();
        assert_eq!(
            demux.feed(&wire).unwrap_err(),
            MuxError::Frame(FrameError::ReservedFlag(crate::frame::FLAG_RESERVED_MASK))
        );
    }

    #[test]
    fn carrier_demux_control_and_window_outputs_are_tagged() {
        let mut demux = CarrierDemux::new();
        demux.open_stream(1);
        demux.open_stream(3);
        let ping_nonce = [9, 8, 7, 6, 5, 4, 3, 2];
        let pong_nonce = [1, 3, 5, 7, 9, 11, 13, 15];
        let wire = encode_frames(&[
            Frame::control_ping(ping_nonce),
            Frame::new(0, FLAG_PONG, pong_nonce.to_vec()),
            Frame::new(1, FLAG_WINDOW, vec![0x00, 0x08, 0x00, 0x00]),
            Frame::new(3, FLAG_WINDOW, vec![0x00, 0x10, 0x00, 0x00]),
            Frame::new(5, FLAG_WINDOW, vec![0x00, 0x20, 0x00, 0x00]),
        ]);

        let out = demux.feed(&wire).unwrap();

        assert_eq!(out.pongs.len(), 1);
        let mut dec = FrameDecoder::new();
        dec.feed(&out.pongs[0]);
        let pong = dec.next_frame().unwrap().unwrap();
        assert_eq!(pong.flags, FLAG_PONG);
        assert_eq!(pong.stream_id, 0);
        assert_eq!(pong.payload, ping_nonce.to_vec());
        assert_eq!(out.inbound_pongs, vec![pong_nonce]);
        assert_eq!(out.window_grants, vec![(1, 512 * 1024), (3, 1024 * 1024)]);
        assert!(out.stream_events.is_empty());
        assert_eq!(out.emit_frames.len(), 1);
        let reset = decode_single(&out.emit_frames[0]);
        assert_eq!(reset.stream_id, 5);
        assert_eq!(reset.flags, FLAG_RESET);
        assert_eq!(reset.payload, vec![RESET_PROTOCOL_ERROR]);
        assert_eq!(
            out.violations,
            vec![FrameViolation {
                stream_id: 5,
                flags: FLAG_WINDOW,
                length: 4,
            }]
        );
    }

    #[test]
    fn carrier_demux_discriminates_unknown_or_closed_stream_frames() {
        let mut demux = CarrierDemux::new();
        demux.open_stream(1);
        let wire = encode_frames(&[
            Frame::new(9, FLAG_DATA, b"ignored".to_vec()),
            Frame::new(11, FLAG_WINDOW, 17u32.to_be_bytes().to_vec()),
            Frame::new(13, FLAG_CLOSE, Vec::new()),
            Frame::new(15, FLAG_RESET, vec![RESET_PROTOCOL_ERROR]),
            Frame::new(
                1,
                FLAG_DATA | FLAG_CLOSE,
                b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nok".to_vec(),
            ),
        ]);

        let out = demux.feed(&wire).unwrap();
        assert_eq!(
            out.stream_events,
            vec![
                stream_event(1, plain_head(), 0),
                stream_event(1, StreamItem::Body(b"ok".to_vec()), 2),
                stream_event(1, StreamItem::End(StreamEnd::Close), 0),
            ]
        );
        assert_eq!(out.emit_frames.len(), 2);
        assert_eq!(decode_single(&out.emit_frames[0]).stream_id, 9);
        assert_eq!(decode_single(&out.emit_frames[1]).stream_id, 11);
        assert_eq!(
            out.violations,
            vec![
                FrameViolation {
                    stream_id: 9,
                    flags: FLAG_DATA,
                    length: 7,
                },
                FrameViolation {
                    stream_id: 11,
                    flags: FLAG_WINDOW,
                    length: 4,
                },
            ]
        );

        let out = demux
            .feed(&Frame::new(1, FLAG_DATA, b"late".to_vec()).encode().unwrap())
            .unwrap();
        assert!(out.stream_events.is_empty());
        assert_eq!(out.emit_frames.len(), 1);
        let reset = decode_single(&out.emit_frames[0]);
        assert_eq!(reset.stream_id, 1);
        assert_eq!(reset.payload, vec![RESET_PROTOCOL_ERROR]);
        assert_eq!(out.violations.len(), 1);
    }

    #[test]
    fn carrier_demux_data_close_orders_body_before_end() {
        let mut demux = CarrierDemux::new();
        demux.open_stream(1);
        let frame = Frame::new(
            1,
            FLAG_DATA | FLAG_CLOSE,
            b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nbody".to_vec(),
        );

        let out = demux.feed(&frame.encode().unwrap()).unwrap();

        assert_eq!(
            out.stream_events,
            vec![
                stream_event(1, plain_head(), 0),
                stream_event(1, StreamItem::Body(b"body".to_vec()), 4),
                stream_event(1, StreamItem::End(StreamEnd::Close), 0),
            ]
        );
    }

    #[test]
    fn carrier_demux_isolates_http_parse_error_to_one_stream() {
        let mut demux = CarrierDemux::new();
        demux.open_stream(1);
        demux.open_stream(3);
        let wire = encode_frames(&[
            Frame::new(1, FLAG_DATA, b"GARBAGE NOT HTTP\r\n\r\n".to_vec()),
            Frame::new(
                3,
                FLAG_DATA | FLAG_CLOSE,
                b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nok".to_vec(),
            ),
        ]);

        let out = demux.feed(&wire).unwrap();

        assert_eq!(
            out.stream_events,
            vec![
                stream_event(
                    1,
                    StreamItem::End(StreamEnd::Reset(ResetReason::Unspecified)),
                    0,
                ),
                stream_event(3, plain_head(), 0),
                stream_event(3, StreamItem::Body(b"ok".to_vec()), 2),
                stream_event(3, StreamItem::End(StreamEnd::Close), 0),
            ]
        );

        let out = demux
            .feed(
                &Frame::new(1, FLAG_DATA | FLAG_CLOSE, b"late".to_vec())
                    .encode()
                    .unwrap(),
            )
            .unwrap();
        assert!(out.stream_events.is_empty());
        assert_eq!(out.emit_frames.len(), 1);
        assert_eq!(
            decode_single(&out.emit_frames[0]).payload,
            vec![RESET_PROTOCOL_ERROR]
        );
        assert_eq!(out.violations.len(), 1);
    }

    #[test]
    fn carrier_demux_isolates_head_cap_to_one_stream() {
        let mut demux = CarrierDemux::new();
        demux.open_stream(1);
        demux.open_stream(3);
        for _ in 0..(MAX_ASSEMBLED_BYTES / RECOMMENDED_CHUNK) {
            let head = Frame::new(1, FLAG_DATA, vec![b'x'; RECOMMENDED_CHUNK]);
            demux.feed(&head.encode().unwrap()).unwrap();
        }
        let overflow = Frame::new(1, FLAG_DATA, b"x".to_vec());
        let out = demux.feed(&overflow.encode().unwrap()).unwrap();

        assert_eq!(
            out.stream_events,
            vec![stream_event(
                1,
                StreamItem::End(StreamEnd::Reset(ResetReason::Unspecified)),
                0,
            )]
        );
        assert!(!demux.streams.contains_key(&1));
        assert!(demux.streams.contains_key(&3));
    }

    #[test]
    fn carrier_demux_over_credit_resets_only_offending_stream() {
        let mut demux = CarrierDemux::new();
        demux.open_stream(1);
        demux.open_stream(3);
        let wire = encode_frames(&[
            Frame::new(1, FLAG_DATA, vec![b'x'; INITIAL_WINDOW + 37]),
            Frame::new(
                3,
                FLAG_DATA | FLAG_CLOSE,
                b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nok".to_vec(),
            ),
        ]);

        let out = demux.feed(&wire).unwrap();

        assert_eq!(out.emit_frames.len(), 1);
        let reset = decode_single(&out.emit_frames[0]);
        assert_eq!(reset.stream_id, 1);
        assert_eq!(reset.flags, FLAG_RESET);
        assert_eq!(reset.payload, vec![RESET_FLOW_CONTROL_ERROR]);
        assert_eq!(
            out.stream_events,
            vec![
                stream_event(
                    1,
                    StreamItem::End(StreamEnd::Reset(ResetReason::FlowControlError)),
                    0,
                ),
                stream_event(3, plain_head(), 0),
                stream_event(3, StreamItem::Body(b"ok".to_vec()), 2),
                stream_event(3, StreamItem::End(StreamEnd::Close), 0),
            ]
        );
        assert!(!demux.streams.contains_key(&1));
        assert!(!demux.streams.contains_key(&3));
    }

    #[test]
    fn carrier_consume_after_close_emits_no_late_window() {
        let mut demux = CarrierDemux::new();
        demux.open_stream(1);
        let response = Frame::new(
            1,
            FLAG_DATA | FLAG_CLOSE,
            b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nbody".to_vec(),
        );
        let out = demux.feed(&response.encode().unwrap()).unwrap();
        let body_cost = out
            .stream_events
            .iter()
            .find_map(|(_, event)| match &event.item {
                StreamItem::Body(_) => Some(event.wire_cost),
                _ => None,
            })
            .unwrap();

        assert_eq!(demux.consume(1, body_cost).unwrap(), None);
    }

    #[test]
    fn carrier_close_suppresses_decode_time_window() {
        let mut demux = CarrierDemux::new();
        demux.open_stream(1);
        let mut response = b"HTTP/1.1 200 OK\r\nX-Padding: ".to_vec();
        response.extend(vec![b'x'; RECEIVE_GRANT_THRESHOLD as usize]);
        response.extend_from_slice(b"\r\n\r\n");
        let frame = Frame::new(1, FLAG_DATA | FLAG_CLOSE, response);

        let out = demux.feed(&frame.encode().unwrap()).unwrap();

        assert!(out.emit_frames.is_empty());
        assert!(
            out.stream_events
                .iter()
                .any(|(_, event)| event.item == StreamItem::End(StreamEnd::Close))
        );
    }

    #[test]
    fn answers_control_ping_with_pong() {
        let mut asm = ResponseAssembler::new(3);
        let ping = Frame::new(0, FLAG_PING, vec![9, 8, 7, 6, 5, 4, 3, 2]);
        let out = asm.feed(&ping.encode().unwrap()).unwrap();
        assert_eq!(out.pongs.len(), 1);
        let mut dec = FrameDecoder::new();
        dec.feed(&out.pongs[0]);
        let pong = dec.next_frame().unwrap().unwrap();
        assert_eq!(pong.flags, FLAG_PONG);
        assert_eq!(pong.payload, vec![9, 8, 7, 6, 5, 4, 3, 2]);
    }

    #[test]
    fn surfaces_window_grant_for_our_stream_only() {
        let mut asm = ResponseAssembler::new(3);
        let ours = Frame::new(3, FLAG_WINDOW, vec![0x00, 0x08, 0x00, 0x00]); // 512 KiB
        let other = Frame::new(9, FLAG_WINDOW, vec![0x00, 0x10, 0x00, 0x00]); // not our stream
        let mut wire = ours.encode().unwrap();
        wire.extend(other.encode().unwrap());
        let out = asm.feed(&wire).unwrap();
        assert_eq!(out.window_grants, vec![512 * 1024]);
        assert!(!asm.is_closed(), "a WINDOW frame must not close the stream");
    }

    #[test]
    fn reset_frame_surfaces_as_error() {
        let mut asm = ResponseAssembler::new(1);
        asm.feed(&Frame::new(1, FLAG_RESET, vec![0x01]).encode().unwrap())
            .unwrap();
        assert!(asm.was_reset());
        assert_eq!(asm.into_response().unwrap_err(), MuxError::StreamReset);
    }

    #[test]
    fn unclosed_stream_is_incomplete() {
        let mut asm = ResponseAssembler::new(1);
        asm.feed(
            &Frame::new(1, FLAG_DATA, b"partial".to_vec())
                .encode()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(asm.into_response().unwrap_err(), MuxError::Incomplete);
    }

    #[test]
    fn response_assembler_with_cap_enforces_exact_limit() {
        let mut asm = ResponseAssembler::with_cap(1, 3);
        let frame1 = Frame::new(1, FLAG_DATA, b"abc".to_vec()).encode().unwrap();
        assert!(asm.feed(&frame1).is_ok());

        let frame2 = Frame::new(1, FLAG_DATA, b"d".to_vec()).encode().unwrap();
        assert_eq!(asm.feed(&frame2).unwrap_err(), MuxError::CapExceeded);
    }

    #[test]
    fn response_assembler_default_cap_is_max_assembled_bytes() {
        let asm = ResponseAssembler::new(1);
        assert_eq!(asm.cap, MAX_ASSEMBLED_BYTES);
        assert_eq!(MAX_ASSEMBLED_BYTES, 4 * 1024 * 1024);
    }

    #[test]
    fn http_stream_assembler_does_not_dechunk_bodyless_statuses() {
        for status in [103u16, 204, 304] {
            for stray in [&b"0\r\n\r\n"[..], &b"5\r\n"[..], &b"not-hex"[..]] {
                let mut asm = HttpStreamAssembler::new();
                let head =
                    format!("HTTP/1.1 {status} Status\r\nTransfer-Encoding: chunked\r\n\r\n");
                let head_out = asm.feed_data(head.as_bytes()).unwrap();
                assert!(matches!(
                    head_out.events.as_slice(),
                    [StreamEvent {
                        item: StreamItem::Head(HttpHead { status: s, .. }),
                        wire_cost: 0,
                    }] if *s == status
                ));

                let body_out = asm.feed_data(stray).unwrap();
                assert_eq!(
                    body_out.events,
                    vec![StreamEvent {
                        item: StreamItem::Body(stray.to_vec()),
                        wire_cost: stray.len() as u64,
                    }],
                    "status={status} stray={stray:?}"
                );
            }
        }

        let mut ok_asm = HttpStreamAssembler::new();
        ok_asm
            .feed_data(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
            .unwrap();
        let ok_out = ok_asm.feed_data(b"5\r\nhello\r\n0\r\n\r\n").unwrap();
        assert_eq!(
            ok_out.events,
            vec![StreamEvent {
                item: StreamItem::Body(b"hello".to_vec()),
                wire_cost: 15,
            }]
        );
    }

    #[test]
    fn peer_reset_reason_distinguishes_stream_limit_without_changing_legacy_reset_reason() {
        assert_eq!(ResetReason::from_payload(&[0x03]), ResetReason::Unspecified);
        assert_eq!(
            PeerResetReason::from_payload(&[0x03]),
            PeerResetReason::StreamLimitExceeded
        );
        assert_eq!(
            PeerResetReason::from_payload(&[RESET_CANCEL]),
            PeerResetReason::Cancel
        );
        assert_eq!(
            PeerResetReason::from_payload(&[RESET_FLOW_CONTROL_ERROR]),
            PeerResetReason::FlowControlError
        );
        assert_eq!(
            PeerResetReason::from_payload(&[RESET_PROTOCOL_ERROR]),
            PeerResetReason::ProtocolError
        );
        assert_eq!(
            PeerResetReason::from_payload(&[RESET_INTERNAL_ERROR]),
            PeerResetReason::InternalError
        );
        assert_eq!(
            PeerResetReason::from_payload(&[0x7f]),
            PeerResetReason::Unspecified(0x7f)
        );
    }

    #[test]
    fn windowed_upload_u64_tracks_emitted_len_and_completes() {
        let mut up = WindowedUpload::new_u64(1, b"PUT /x HTTP/1.1\r\nContent-Length: 5\r\n\r\n", 5);
        assert_eq!(up.emitted_body_len_u64(), 0);
        up.feed_body(b"hello").unwrap();
        let mut frames = Vec::new();
        while let Some(frame) = up.poll_send().unwrap() {
            frames.push(frame);
        }
        assert!(!frames.is_empty());
        assert_eq!(up.emitted_body_len_u64(), 5);
        assert!(up.is_done());
    }

    #[test]
    fn streaming_session_demux_handles_interim_103_then_200_with_trailers_in_single_frame() {
        let mut demux = CarrierDemux::new_streaming_session();
        demux.open_stream(1);
        let wire_resp = concat!(
            "HTTP/1.1 103 Early Hints\r\nLink: </a.css>; rel=preload\r\n\r\n",
            "HTTP/1.1 200 Custom OK\r\nTransfer-Encoding: chunked\r\nDate: Mon, 14 Dec 2026 00:00:00 GMT\r\nAge: 5\r\n\r\n",
            "5\r\nhello\r\n0\r\nX-Digest: abc\r\n\r\n"
        );
        let frame = Frame::new(1, FLAG_DATA | FLAG_CLOSE, wire_resp.as_bytes().to_vec());
        let out = demux.feed_with_meta(&frame.encode().unwrap()).unwrap();
        assert_eq!(out.head_reasons.len(), 2);
        assert_eq!(out.head_reasons[0], (1, "Early Hints".to_string()));
        assert_eq!(out.head_reasons[1], (1, "Custom OK".to_string()));
        assert_eq!(
            out.trailers,
            vec![(1, vec![("x-digest".to_string(), "abc".to_string())])]
        );
        let statuses: Vec<u16> = out
            .output
            .stream_events
            .iter()
            .filter_map(|(_, ev)| match &ev.item {
                StreamItem::Head(h) => Some(h.status),
                _ => None,
            })
            .collect();
        assert_eq!(statuses, vec![103, 200]);
        let bodies: Vec<Vec<u8>> = out
            .output
            .stream_events
            .iter()
            .filter_map(|(_, ev)| match &ev.item {
                StreamItem::Body(b) => Some(b.clone()),
                _ => None,
            })
            .collect();
        assert_eq!(bodies, vec![b"hello".to_vec()]);
        assert!(
            out.output
                .stream_events
                .iter()
                .any(|(_, ev)| ev.item == StreamItem::End(StreamEnd::Close))
        );
    }

    #[test]
    fn streaming_session_demux_surfaces_stray_bytes_and_unterminated_prefix_after_103() {
        // Non-HTTP stray bytes after 103 must emit as Body so callers fail closed.
        let mut demux = CarrierDemux::new_streaming_session();
        demux.open_stream(1);
        let frame = Frame::new(
            1,
            FLAG_DATA | FLAG_CLOSE,
            b"HTTP/1.1 103 Early Hints\r\n\r\n5\r\n".to_vec(),
        );
        let out = demux.feed_with_meta(&frame.encode().unwrap()).unwrap();
        assert!(
            out.output
                .stream_events
                .iter()
                .any(|(_, ev)| ev.item == StreamItem::Body(b"5\r\n".to_vec()))
        );

        // Partial "HTT" prefix followed by CLOSE must also emit as stray Body so callers fail closed.
        let mut demux2 = CarrierDemux::new_streaming_session();
        demux2.open_stream(3);
        let f1 = Frame::new(
            3,
            FLAG_DATA,
            b"HTTP/1.1 103 Early Hints\r\n\r\nHTT".to_vec(),
        );
        let o1 = demux2.feed_with_meta(&f1.encode().unwrap()).unwrap();
        assert!(
            o1.output
                .stream_events
                .iter()
                .all(|(_, ev)| !matches!(ev.item, StreamItem::Body(_)))
        );
        let f2 = Frame::new(3, FLAG_CLOSE, Vec::new());
        let o2 = demux2.feed_with_meta(&f2.encode().unwrap()).unwrap();
        assert!(
            o2.output
                .stream_events
                .iter()
                .any(|(_, ev)| ev.item == StreamItem::Body(b"HTT".to_vec()))
        );
    }

    #[test]
    fn streaming_session_demux_captures_peer_reset_reason_0x03() {
        let mut demux = CarrierDemux::new_streaming_session();
        demux.open_stream(1);
        let frame = Frame::new(1, FLAG_RESET, vec![0x03]);
        let out = demux.feed_with_meta(&frame.encode().unwrap()).unwrap();
        assert_eq!(
            out.peer_resets,
            vec![(1, PeerResetReason::StreamLimitExceeded)]
        );
    }
}
