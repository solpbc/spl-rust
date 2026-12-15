// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 sol pbc

//! SPL/2 Pairing transcript. Two serialized requests over one inner TLS
//! session. No handoff to a general listener or detached driver.

use super::{
    AsyncRead, AsyncWrite, AsyncWriteExt, AwaitCommit, Duration, Handle, HomeError, Instant, Lease,
    Parents, Persistence, TlsStream, Transcript, bounded,
};
use crate::{MuxAcceptor, MuxEvent, MuxLimits, MuxOutput};
use spl_core::frame::{FLAG_CLOSE, Frame};
use spl_core::{frame::RECOMMENDED_CHUNK, mux::INITIAL_WINDOW};
use std::collections::VecDeque;
use tokio::io::AsyncReadExt;

struct Channel<S> {
    tls: TlsStream<S>,
    state: State,
}

struct State {
    mux: MuxAcceptor,
    // An answered stream may be reused, or closed after receiving its reply.
    answered: Option<u32>,
    current: Option<u32>,
    eof: bool,
    early: bool,
    input: Vec<u8>,
    closing: Vec<u32>,
    output: VecDeque<Vec<u8>>,
    // A partial frame and queued controls precede all unsent stream frames.
    priority_len: usize,
    offset: usize,
    queued: usize,
}

impl State {
    fn enqueue(&mut self, frame: &Frame) -> Result<(), HomeError> {
        let encoded = frame.encode().map_err(|_| HomeError::Closed)?;
        self.queued += encoded.len();
        if self.queued > INITIAL_WINDOW {
            return Err(HomeError::Closed);
        }
        if frame.stream_id == 0 {
            self.output.insert(self.priority_len, encoded);
            self.priority_len += 1;
        } else {
            self.output.push_back(encoded);
        }
        Ok(())
    }

    fn queue(&mut self, output: &MuxOutput) -> Result<(), HomeError> {
        for frame in &output.frames {
            self.enqueue(frame)?;
        }
        Ok(())
    }

    // The peer can still RESET or grant credit until CLOSE actually leaves.
    fn close(&mut self, id: u32) -> Result<(), HomeError> {
        self.closing.push(id);
        self.enqueue(&Frame::new(id, FLAG_CLOSE, Vec::new()))
    }

    fn retire(&mut self) -> Result<(), HomeError> {
        if self.output.is_empty() && !self.mux.next_piece().1 {
            for id in self.closing.drain(..) {
                self.mux.close_write(id)?;
            }
        }
        Ok(())
    }

    fn receive(&mut self, bytes: &[u8], accepting: bool) -> Result<(), HomeError> {
        if bytes.is_empty() {
            return Err(HomeError::PeerGone);
        }
        if !self.mux.next_piece().1 {
            self.early = !accepting;
        }
        let mut output = self.mux.feed(bytes)?;
        if !output.refusals.is_empty() {
            return Err(HomeError::Closed);
        }
        for event in output.events.drain(..) {
            match event {
                MuxEvent::Opened { stream_id } if !self.early && self.current.is_none() => {
                    self.current = Some(stream_id);
                }
                MuxEvent::Data { bytes, .. } if bytes.is_empty() => {}
                MuxEvent::Data { stream_id, bytes } if !self.early => {
                    if self.current.is_none() && self.answered == Some(stream_id) {
                        self.answered = None;
                        self.current = Some(stream_id);
                    }
                    if self.current != Some(stream_id)
                        || self.input.len() + bytes.len() > INITIAL_WINDOW / 2
                    {
                        return Err(HomeError::Closed);
                    }
                    self.input.extend_from_slice(&bytes);
                    let grant = self.mux.consume(stream_id, bytes.len())?;
                    self.queue(&grant)?;
                }
                MuxEvent::ReadClosed { stream_id } if self.current == Some(stream_id) => {
                    self.eof = true;
                }
                MuxEvent::ReadClosed { stream_id } if self.answered == Some(stream_id) => {
                    self.answered = None;
                    self.close(stream_id)?;
                }
                MuxEvent::ReadClosed { stream_id } if self.closing.contains(&stream_id) => {}
                _ => return Err(HomeError::Closed),
            }
        }
        self.queue(&output)
    }

    fn reply(&mut self, bytes: &[u8], last: bool) -> Result<(), HomeError> {
        let id = self.current.ok_or(HomeError::Closed)?;
        if bytes.is_empty() || bytes.len() > INITIAL_WINDOW / 2 {
            return Err(HomeError::Closed);
        }
        let mut chunks = bytes.chunks(RECOMMENDED_CHUNK).peekable();
        while let Some(part) = chunks.next() {
            let mut data = self
                .mux
                .try_send_data(id, part.to_vec())?
                .ok_or(HomeError::Closed)?;
            if chunks.peek().is_none() && (last || self.eof) {
                // Send CLOSE with the last DATA. A reader can respond immediately.
                data.frames.last_mut().ok_or(HomeError::Closed)?.flags |= FLAG_CLOSE;
                self.closing.push(id);
                self.current = None;
            }
            self.queue(&data)?;
        }
        self.input.clear();
        Ok(())
    }
}

// Poll once even if the write used the last cooperative budget unit.
// Never wait here: a pending flush must race incoming bytes read-first.
async fn try_flush(writer: &mut (impl AsyncWrite + Unpin)) -> Result<bool, HomeError> {
    use std::{future::poll_fn, pin::Pin, task::Poll};
    tokio::task::unconstrained(poll_fn(|cx| {
        Poll::Ready(match Pin::new(&mut *writer).poll_flush(cx) {
            Poll::Ready(Ok(())) => Ok(true),
            Poll::Ready(Err(_)) => Err(HomeError::PeerGone),
            Poll::Pending => Ok(false),
        })
    }))
    .await
}

impl<S: AsyncRead + AsyncWrite + Unpin> Channel<S> {
    async fn flush(&mut self) -> Result<(), HomeError> {
        self.drive(Some(()), |_| Err(HomeError::Closed)).await?;
        if let Some(id) = self.state.current.take() {
            if self.state.eof {
                // Peer half-closed during the response. Queue the matching
                // CLOSE for the receive loop, where COMMIT is already legal.
                self.state.close(id)?;
            } else {
                self.state.answered = Some(id);
            }
        }
        self.state.eof = false;
        Ok(())
    }

    // Drain before every write and before returning a decoded request.
    // An early header stays early even if only its first byte was read.
    async fn drive<T>(
        &mut self,
        mut result: Option<T>,
        mut decode: impl FnMut(&[u8]) -> Result<Option<T>, HomeError>,
    ) -> Result<T, HomeError> {
        let sending = result.is_some();
        let state = &mut self.state;
        let (mut reader, mut writer) = tokio::io::split(&mut self.tls);
        let mut scratch = vec![0; 8192];
        let mut dirty = false;

        loop {
            let (size, partial) = state.mux.next_piece();
            let limit = size.min(scratch.len());
            let done = result.is_some() && (sending || !partial);
            // Avoid treating an exhausted cooperative budget as an empty
            // receive queue. Yield explicitly after each bounded piece.
            tokio::select! {
                biased;
                read = tokio::task::unconstrained(reader.read(&mut scratch[..limit])) => {
                    let count = read.map_err(|_| HomeError::PeerGone)?;
                    let previous = state.input.len();
                    state.receive(&scratch[..count], result.is_none())?;
                    if !dirty { state.retire()?; }
                    if state.input.len() != previous {
                        result = decode(&state.input)?;
                    }
                    if state.eof && result.is_none() {
                        return Err(HomeError::Closed);
                    }
                }
                written = async {
                    if let Some(first) = state.output.front() {
                        return writer.write(&first[state.offset..]).await.map(Some);
                    }
                    writer.flush().await.map(|()| None)
                }, if done || dirty || !state.output.is_empty() => {
                    match written.map_err(|_| HomeError::PeerGone)? {
                        Some(0) => return Err(HomeError::PeerGone),
                        Some(n) => {
                            dirty = true;
                            state.offset += n;
                            state.queued -= n;
                            if state.output.front().is_some_and(|f| f.len() == state.offset) {
                                state.output.pop_front();
                                state.priority_len = state.priority_len.saturating_sub(1);
                                state.offset = 0;
                            } else {
                                state.priority_len = state.priority_len.max(1);
                            }
                            if state.output.is_empty() {
                                // The peer may have read the whole reply inside
                                // write(). Try its flush before reading again.
                                // A stalled flush still gives early input priority.
                                if sending && try_flush(&mut writer).await? {
                                    state.retire()?;
                                    return result.ok_or(HomeError::Closed);
                                }
                                continue;
                            }
                        }
                        None => {
                            dirty = false;
                            state.retire()?;
                            if done {
                                return result.ok_or(HomeError::Closed);
                            }
                        }
                    }
                }
            }
            tokio::task::yield_now().await;
        }
    }
}

/// Pairing-only TLS after the authenticated home frame.
pub struct PairExchange<S> {
    lease: Lease,
    transcript: Transcript,
    channel: Channel<S>,
}

/// One issuance request decoded by the journal.
pub struct Issuance<S>(PairExchange<S>);

/// Awaiting COMMIT on the original restricted exchange.
pub struct CommitExchange<S> {
    lease: Lease,
    verifier: AwaitCommit,
    channel: Channel<S>,
}

/// One verified COMMIT awaiting durable publication.
pub struct VerifiedCommit<S> {
    lease: Lease,
    parents: Parents,
    channel: Channel<S>,
}

/// Sole response capability after successful publication.
pub struct Acknowledgement<S>(Channel<S>);

impl<S: AsyncRead + AsyncWrite + Unpin> PairExchange<S> {
    pub(super) async fn start(
        mut lease: Lease,
        transcript: Transcript,
        mut tls: TlsStream<S>,
        wire: &[u8],
    ) -> Result<Self, HomeError> {
        // The mux does not exist until PAIR_HOME has been flushed.
        bounded(&mut lease.cancel, lease.inner.deadline, async {
            let (mut reader, mut writer) = tokio::io::split(&mut tls);
            tokio::select! {
                biased;
                _ = tokio::task::unconstrained(reader.read_u8()) => Err(HomeError::Closed),
                result = async {
                    writer.write_all(wire).await?;
                    writer.flush().await
                } => result.map_err(|_| HomeError::PeerGone),
            }
        })
        .await?;
        let channel = Channel {
            tls,
            state: State {
                mux: MuxAcceptor::new(MuxLimits {
                    max_concurrent_streams: 2,
                    ..MuxLimits::default()
                })?,
                answered: None,
                current: None,
                eof: false,
                early: false,
                input: Vec::new(),
                closing: Vec::new(),
                offset: 0,
                priority_len: 0,
                queued: 0,
                output: VecDeque::new(),
            },
        };
        Ok(Self {
            lease,
            transcript,
            channel,
        })
    }

    /// The journal decoder must require one complete POST to
    /// `/app/network/pair` with no query or surplus bytes. Return `None`
    /// only for incomplete input.
    ///
    /// # Errors
    /// Reject any other request or surplus bytes. Drop on any failure.
    pub async fn request<T>(
        mut self,
        decode: impl FnMut(&[u8]) -> Result<Option<T>, HomeError>,
    ) -> Result<(T, Issuance<S>), HomeError> {
        let request = bounded(
            &mut self.lease.cancel,
            self.lease.inner.deadline,
            self.channel.drive(None, decode),
        )
        .await?;
        Ok((request, Issuance(self)))
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> Issuance<S> {
    /// Supply the verified CSR and leaf after permanent legacy exclusion.
    ///
    /// # Errors
    /// Drop on failed derivation, early input, expiry or response failure.
    pub async fn issued(
        self,
        jid: Handle,
        csr: &[u8],
        leaf: &[u8],
        response: &[u8],
    ) -> Result<CommitExchange<S>, HomeError> {
        let PairExchange {
            mut lease,
            transcript,
            mut channel,
        } = self.0;
        let verifier = lease
            .inner
            .active(|_| {
                transcript.issued(jid, csr, leaf, |label, context| {
                    channel
                        .tls
                        .get_ref()
                        .1
                        .export_keying_material([0; 32], label, Some(context))
                        .ok()
                })
            })
            .ok_or(HomeError::Closed)?;
        channel.state.reply(response, false)?;
        bounded(&mut lease.cancel, lease.inner.deadline, channel.flush()).await?;
        Ok(CommitExchange {
            lease,
            verifier,
            channel,
        })
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> CommitExchange<S> {
    /// The journal decoder must require one complete POST to
    /// `/app/network/pair/commit` with no query or surplus bytes. Return
    /// only its exact binary body for verification against this issuance.
    ///
    /// # Errors
    /// Reject other requests, surplus bytes, invalid proofs and expired claims.
    pub async fn request(
        mut self,
        decode: impl FnMut(&[u8]) -> Result<Option<[u8; 33]>, HomeError>,
    ) -> Result<VerifiedCommit<S>, HomeError> {
        let body = bounded(
            &mut self.lease.cancel,
            self.lease.inner.deadline,
            self.channel.drive(None, decode),
        )
        .await?;
        let parents = self.verifier.verify(&body).ok_or(HomeError::Closed)?;
        Ok(VerifiedCommit {
            lease: self.lease,
            parents,
            channel: self.channel,
        })
    }
}

impl<S> VerifiedCommit<S> {
    /// Call once under the journal admission lock. Release it before sending.
    /// The window stays locked during the synchronous storage callback.
    /// Never reenter the window, reacquire admission or do network I/O there.
    ///
    /// # Errors
    /// An expired claim or definite failure returns `NoWrite`. On `Uncertain`
    /// reconcile before admission. An interrupted write is indeterminate.
    pub fn persist(
        self,
        persist: impl FnOnce(Parents) -> Persistence,
    ) -> Result<Acknowledgement<S>, Persistence> {
        let result = self.lease.persist(|| persist(self.parents));
        if result != Persistence::Stored {
            return Err(result);
        }
        Ok(Acknowledgement(self.channel))
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> Acknowledgement<S> {
    /// Send the journal's 204, then close this leg.
    ///
    /// # Errors
    /// A lost acknowledgement never rolls back a successful commit.
    pub async fn send(mut self, response: &[u8]) -> Result<(), HomeError> {
        super::super::checked(None, Instant::now() + Duration::from_secs(5), async {
            self.0.state.reply(response, true)?;
            self.0.flush().await?;
            self.0.tls.shutdown().await.map_err(|_| HomeError::PeerGone)
        })
        .await
    }
}
