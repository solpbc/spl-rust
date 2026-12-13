// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 sol pbc

//! SPL/2 Device and home proof. The journal serializes the decision, then
//! releases its lock before allowing this carrier to do any network I/O.

use std::io::{self, ErrorKind};
use std::pin::Pin;

use spl_core::proof::{Auth, Lookup, ProofKind, Refusal, Verified};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::oneshot;
use tokio::time::{Instant, timeout_at};
use tokio_rustls::server::TlsStream;

mod movement;
mod window;
pub use movement::{JournalSigner, MoveExchange};
pub use window::{
    Acknowledgement, Claimed, CommitExchange, Issuance, PairExchange, Persistence, Registration,
    VerifiedCommit, Window,
};

use crate::{HomeConnection, HomeError, MuxLimits, SelectedTls};

type Handle = [u8; 16];
type Cancel = oneshot::Receiver<()>;
type Driver = Pin<Box<dyn Future<Output = ()> + Send>>;

/// Unauthenticated pairing request. No access to ordinary streams.
pub struct PairLeg<S> {
    window: Handle,
    tag: [u8; 32],
    binding: [u8; 32],
    tls: TlsStream<S>,
}

impl<S> PairLeg<S> {
    /// Unverified rendezvous handle.
    pub fn window(&self) -> Handle {
        self.window
    }
}

/// One AUTH with no access to the carrier before verification.
pub struct AuthLeg<S> {
    auth: Auth,
    binding: [u8; 32],
    tls: TlsStream<S>,
}

/// Verified move connection, reserved exclusively for the move transcript.
pub struct MoveLeg<S> {
    predecessor: Handle,
    binding: [u8; 32],
    tls: TlsStream<S>,
    cancel: Cancel,
}

impl<S> MoveLeg<S> {
    /// Verified predecessor for the identity proof.
    pub fn predecessor(&self) -> Handle {
        self.predecessor
    }
}

pub(crate) async fn first_frame<S: AsyncRead + AsyncWrite + Unpin>(
    mut tls: TlsStream<S>,
    binding: [u8; 32],
) -> io::Result<SelectedTls<S>> {
    match tls.read_u8().await? {
        1 => {
            let mut frame = [0; 51];
            frame[0] = 1;
            // Reject an invalid prefix immediately without waiting for a body.
            frame[1] = tls.read_u8().await?;
            if frame[1] != 2 {
                return Err(ErrorKind::InvalidData.into());
            }
            frame[2] = tls.read_u8().await?;
            if frame[2] > 1 {
                return Err(ErrorKind::InvalidData.into());
            }
            tls.read_exact(&mut frame[3..]).await?;
            let auth = Auth::decode(&frame, binding).ok_or(ErrorKind::InvalidData)?;
            Ok(SelectedTls::Auth(AuthLeg { auth, binding, tls }))
        }
        0x11 => {
            let (window, tag) = pair_fields(&mut tls).await?;
            Ok(SelectedTls::Pair(PairLeg {
                window,
                tag,
                binding,
                tls,
            }))
        }
        _ => Err(ErrorKind::InvalidData.into()),
    }
}

async fn pair_fields(io: &mut (impl AsyncRead + Unpin)) -> io::Result<(Handle, [u8; 32])> {
    let mut window = [0; 16];
    let mut tag = [0; 32];
    io.read_exact(&mut window).await?;
    io.read_exact(&mut tag).await?;
    Ok((window, tag))
}

/// Final result after a successful verdict flush.
pub enum Admission<S> {
    /// End of this leg, including authenticated revocation.
    Closed,
    /// Verified and authorized traffic. The caller must run and join the driver.
    Traffic {
        /// Verified generation.
        id: Handle,
        /// Ordinary stream acceptor.
        connection: HomeConnection,
        /// Unstarted, cancellation-aware mux driver.
        driver: Driver,
    },
    /// No mux. Send the journal identity proof next.
    Move(Box<MoveLeg<S>>),
}

enum Decision {
    Refused(Refusal),
    Revoked([u8; 34]),
    Approved {
        id: Handle,
        kind: ProofKind,
        cancel: Cancel,
        verdict: [u8; 34],
    },
}

/// An irrevocable decision for this carrier only. Dropping it closes the leg.
pub struct Reply<S> {
    tls: TlsStream<S>,
    binding: [u8; 32],
    decision: Decision,
    limits: MuxLimits,
}

impl<S> AuthLeg<S> {
    /// Untrusted hints for the serialized journal lookup.
    pub fn lookup(&self) -> (Handle, ProofKind) {
        self.auth.lookup()
    }

    /// Borrow the parsed request for screening inside the journal store.
    /// Only a fresh decision under the lock can release a verdict.
    pub fn request(&self) -> &Auth {
        &self.auth
    }

    /// Under the journal admission lock, verify against the current eligible row.
    /// Only a live verified request can invoke the callback. It must durably
    /// enforce any promotion and register this leg before returning success.
    /// Sending or dropping the corresponding sender cancels the leg. Fence
    /// queued work separately and join the driver when revoking a generation.
    ///
    /// # Errors
    /// Rejects invalid mux limits before approval.
    pub fn decide(
        self,
        row: Lookup<'_>,
        limits: MuxLimits,
        authorize: impl FnOnce(Handle, ProofKind) -> Result<Cancel, Refusal>,
    ) -> Result<Reply<S>, HomeError> {
        limits.validate()?;
        let decision = match self.auth.verify(row) {
            Ok(Verified::Revoked(frame)) => Decision::Revoked(frame),
            Err(reason) => Decision::Refused(reason),
            Ok(Verified::Live(proof)) => {
                let (id, kind) = proof.request();
                match authorize(id, kind) {
                    Ok(cancel) => Decision::Approved {
                        id,
                        kind,
                        cancel,
                        verdict: proof.authorized(),
                    },
                    Err(reason) => Decision::Refused(reason),
                }
            }
        };
        Ok(Reply {
            tls: self.tls,
            binding: self.binding,
            decision,
            limits,
        })
    }
}

fn refusal(
    reason: Refusal,
    fill: impl FnOnce(&mut [u8]) -> Result<(), getrandom::Error>,
) -> Result<[u8; 34], HomeError> {
    let mut random = [0; 32];
    fill(&mut random).map_err(|_| HomeError::Tls)?;
    Ok(reason.encode(random))
}

// Register the waiter, then check synchronously. A oneshot can spuriously
// report Pending, e.g. with an exhausted cooperative budget.
pub(crate) fn cancelled(cancel: &mut Cancel, cx: &mut std::task::Context<'_>) -> bool {
    Pin::new(&mut *cancel).poll(cx).is_ready()
        || !matches!(cancel.try_recv(), Err(oneshot::error::TryRecvError::Empty))
}

async fn bounded<T>(
    cancel: &mut Cancel,
    deadline: Instant,
    operation: impl Future<Output = Result<T, HomeError>>,
) -> Result<T, HomeError> {
    checked(Some(cancel), deadline, operation).await
}

pub(crate) async fn checked<T>(
    mut cancel: Option<&mut Cancel>,
    deadline: Instant,
    operation: impl Future<Output = Result<T, HomeError>>,
) -> Result<T, HomeError> {
    let mut operation = std::pin::pin!(operation);
    // Tokio checks expiry after polling the inner future.
    timeout_at(
        deadline,
        std::future::poll_fn(|cx| {
            if Instant::now() >= deadline
                || cancel.as_deref_mut().is_some_and(|rx| cancelled(rx, cx))
            {
                return std::task::Poll::Ready(Err(HomeError::Closed));
            }
            let result = operation.as_mut().poll(cx);
            if result.is_ready()
                && (Instant::now() >= deadline
                    || cancel.as_deref_mut().is_some_and(|rx| {
                        !matches!(rx.try_recv(), Err(oneshot::error::TryRecvError::Empty))
                    }))
            {
                return std::task::Poll::Ready(Err(HomeError::Closed));
            }
            result
        }),
    )
    .await
    .map_err(|_| HomeError::Closed)?
}

async fn send<W: AsyncWrite + Unpin>(io: &mut W, verdict: &[u8; 34]) -> Result<(), HomeError> {
    io.write_all(verdict)
        .await
        .map_err(|_| HomeError::PeerGone)?;
    io.flush().await.map_err(|_| HomeError::PeerGone)
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send + 'static> Reply<S> {
    /// Flush one verdict outside the lock. Never retry an uncertain outcome
    /// on this leg. Refusal, cancellation or failure consumes the connection.
    ///
    /// # Errors
    /// Fails closed on entropy failure, timeout, cancellation or carrier error.
    pub async fn finish(mut self, deadline: Instant) -> Result<Admission<S>, HomeError> {
        let (id, kind, mut cancel, verdict) = match self.decision {
            Decision::Approved {
                id,
                kind,
                cancel,
                verdict,
            } => (id, kind, cancel, verdict),
            Decision::Revoked(frame) => {
                checked(None, deadline, send(&mut self.tls, &frame)).await?;
                return Ok(Admission::Closed);
            }
            Decision::Refused(reason) => {
                let frame = refusal(reason, getrandom::getrandom)?;
                checked(None, deadline, send(&mut self.tls, &frame)).await?;
                return Ok(Admission::Closed);
            }
        };
        bounded(&mut cancel, deadline, send(&mut self.tls, &verdict)).await?;
        match kind {
            ProofKind::Traffic => {
                let (connection, driver) = HomeConnection::from_tls(self.tls, self.limits)?;
                let driver = Box::pin(connection.cancellable(driver, cancel));
                Ok(Admission::Traffic {
                    id,
                    connection,
                    driver,
                })
            }
            ProofKind::Move => Ok(Admission::Move(Box::new(MoveLeg {
                predecessor: id,
                binding: self.binding,
                tls: self.tls,
                cancel,
            }))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn pair_fields_stop_at_the_end_of_the_tag() -> io::Result<()> {
        let bytes = [&[17; 16][..], &[42; 32], b"next"].concat();
        let mut input = bytes.as_slice();
        assert_eq!(pair_fields(&mut input).await?, ([17; 16], [42; 32]));
        assert_eq!(input, b"next");
        Ok(())
    }

    #[test]
    fn entropy_failure_never_returns_a_verdict() {
        for reason in [Refusal::Unknown, Refusal::Unavailable] {
            assert!(refusal(reason, |_| Err(getrandom::Error::UNSUPPORTED)).is_err());
        }
    }
}
