// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 sol pbc

//! SPL/2 Pairing links and window. The owner polls expiry and controls minting.
//! Neither a bridge nor a claim owns a strong reference to the pairing secret.

use super::{
    AsyncRead, AsyncWrite, AsyncWriteExt, Cancel, Handle, HomeError, Instant, JournalSigner,
    PairLeg, TlsStream, bounded, oneshot,
};
use spl_core::{
    generation::Parents,
    pairing::{AwaitCommit, Hello, Secret, Transcript, Version},
};
use std::{
    sync::{Arc, Mutex},
    time::Duration,
};

struct Open {
    secret: Arc<Secret>,
    occupied: Option<oneshot::Sender<()>>,
}

struct Inner {
    window: Handle,
    version: Version,
    deadline: Instant,
    state: Mutex<Option<Open>>,
}

impl Inner {
    fn active<T>(&self, f: impl FnOnce(&mut Open) -> Option<T>) -> Option<T> {
        let mut state = self.state.lock().ok()?;
        if Instant::now() >= self.deadline {
            state.take();
            return None;
        }
        f(state.as_mut()?)
    }

    fn verify(&self, version: Version, binding: [u8; 32], frame: &[u8]) -> Option<Hello> {
        if self.version != version {
            return None;
        }
        self.active(|open| Hello::verify(version, self.window, &open.secret, binding, frame))
    }

    fn reserve(self: &Arc<Self>) -> Option<Lease> {
        self.active(|open| {
            if open.occupied.is_some() {
                return None;
            }
            let (tx, cancel) = oneshot::channel();
            open.occupied = Some(tx);
            Some(Lease {
                inner: self.clone(),
                cancel,
                committing: false,
            })
        })
    }
}

/// Single owner of an ephemeral SPL/2 pairing window. Drop closes all attempts.
pub struct Window(Arc<Inner>);

impl Window {
    /// Supply a freshly minted independent W and secret after collision checks.
    /// Poll expiry alongside the journal's listener and registration loop.
    pub fn open(version: Version, window: Handle, secret: Secret) -> Self {
        Self(Arc::new(Inner {
            window,
            version,
            deadline: Instant::now() + Duration::from_mins(5),
            state: Mutex::new(Some(Open {
                secret: Arc::new(secret),
                occupied: None,
            })),
        }))
    }

    /// Original deadline, never renewed.
    pub fn deadline(&self) -> Instant {
        self.0.deadline
    }

    /// Erase window ownership and cancel outstanding registration or claim.
    pub fn close(&self) {
        self.0
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
    }

    /// Drive this future while the window is live. No hidden timer task.
    pub async fn expire(&self) {
        tokio::time::sleep_until(self.deadline()).await;
        self.close();
    }

    /// Attempt admission on a trusted direct carrier. Drop failures silently.
    pub fn direct<S>(&self, leg: PairLeg<S>) -> Option<Claimed<S>> {
        let hello = leg.verify(&self.0, Version::Direct)?;
        Some(Claimed {
            lease: self.0.reserve()?,
            hello,
            tls: leg.tls,
        })
    }

    /// Reserve the relay registration and keep it through bridge acceptance.
    pub fn register(&self) -> Option<Registration> {
        if self.0.version != Version::Relay {
            return None;
        }
        Some(Registration(self.0.reserve()?))
    }
}

impl Drop for Window {
    fn drop(&mut self) {
        self.close();
    }
}

impl<S> PairLeg<S> {
    fn verify(&self, window: &Inner, version: Version) -> Option<Hello> {
        let mut wire = [0x11; 49];
        wire[1..17].copy_from_slice(&self.window);
        wire[17..].copy_from_slice(&self.tag);
        window.verify(version, self.binding, &wire)
    }
}

struct Lease {
    inner: Arc<Inner>,
    cancel: Cancel,
    committing: bool,
}

impl Lease {
    // The active check and the storage decision are one critical section.
    // On unwind, Drop takes even a poisoned lock and erases the window.
    fn persist(mut self, write: impl FnOnce() -> Persistence) -> Persistence {
        self.committing = true;
        let result = self
            .inner
            .active(|_| Some(write()))
            .unwrap_or(Persistence::NoWrite);
        self.committing = result != Persistence::NoWrite;
        result
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        if self.committing {
            self.inner
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take();
        } else {
            self.inner.active(|open| open.occupied.take());
        }
    }
}

/// Exclusive rendezvous lease. Drop on failed registration or bridge loss.
pub struct Registration(Lease);
impl Registration {
    /// Send only W to the relay. Re-register only through a new lease.
    pub fn rendezvous(&self) -> Option<(Handle, Instant)> {
        let inner = &self.0.inner;
        inner.active(|_| Some((inner.window, inner.deadline)))
    }

    /// Apply only to the bridge accepted under this registration.
    pub fn claim<S>(self, leg: PairLeg<S>) -> Option<Claimed<S>> {
        let hello = leg.verify(&self.0.inner, Version::Relay)?;
        Some(Claimed {
            lease: self.0,
            hello,
            tls: leg.tls,
        })
    }
}

/// Sole owner of a verified HELLO and its transport.
pub struct Claimed<S> {
    lease: Lease,
    hello: Hello,
    tls: TlsStream<S>,
}

mod restricted;
pub use restricted::{Acknowledgement, CommitExchange, Issuance, PairExchange, VerifiedCommit};

/// Storage disposition after a verified COMMIT.
#[derive(PartialEq, Eq)]
pub enum Persistence {
    /// The provisional generation was made durable.
    Stored,
    /// Conclusively absent. A new ceremony may use the remaining window.
    NoWrite,
    /// Close without success. Reconcile before any admission.
    Uncertain,
}

impl<S: AsyncRead + AsyncWrite + Unpin> Claimed<S> {
    /// Respond only after verifying HELLO and acquiring the exclusive claim.
    /// The journal checks that the supplied CA and relay material are current.
    ///
    /// # Errors
    /// Abandon the attempt on expiry, signing, framing or carrier failure.
    pub async fn begin(
        mut self,
        signer: &JournalSigner,
        id: Handle,
        ca: &[u8],
        bundle: &[u8],
    ) -> Result<PairExchange<S>, HomeError> {
        let deadline = self.lease.inner.deadline;
        let (wire, transcript) = bounded(&mut self.lease.cancel, deadline, async {
            let message = self.hello.identity_input().ok_or(HomeError::Closed)?;
            let signature = signer.sign(&message)?;
            self.hello
                .respond(id, ca, &signature, bundle)
                .ok_or(HomeError::Closed)
        })
        .await?;
        PairExchange::start(self.lease, transcript, self.tls, &wire).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use spl_core::pairing::Pending;

    #[tokio::test(start_paused = true)]
    async fn parked_hello_cannot_keep_the_secret_alive() -> Result<(), &'static str> {
        for mode in 0..3 {
            let window = Window::open(Version::Direct, [1; 16], Secret::new([2; 32]));
            let (_, wire) = Pending::begin(
                Version::Direct,
                [1; 16],
                Arc::new(Secret::new([2; 32])),
                [3; 32],
            )
            .ok_or("hello")?;
            let witness = window
                .0
                .active(|open| Some(Arc::downgrade(&open.secret)))
                .ok_or("window")?;
            let parked = window
                .0
                .verify(Version::Direct, [3; 32], &wire)
                .ok_or("proof")?;
            let (_, transcript) = window
                .0
                .verify(Version::Direct, [3; 32], &wire)
                .ok_or("second proof")?
                .respond([9; 16], b"ca", b"signature", &[])
                .ok_or("transcript")?;
            let claim = window.0.reserve().ok_or("claim")?;
            assert!(witness.upgrade().is_some());
            match mode {
                0 => window.close(),
                1 => drop(window),
                _ => window.expire().await,
            }
            assert!(witness.upgrade().is_none());
            assert!(claim.inner.reserve().is_none());
            drop(parked);
            drop(transcript);
        }
        Ok(())
    }

    #[test]
    fn interrupted_callback_releases_the_secret_even_if_the_lock_is_poisoned()
    -> Result<(), &'static str> {
        let window = Window::open(Version::Relay, [1; 16], Secret::new([2; 32]));
        let witness = window
            .0
            .active(|open| Some(Arc::downgrade(&open.secret)))
            .ok_or("open")?;
        let lease = window.0.reserve().ok_or("claim")?;
        let mut held = false;
        let interrupted = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            lease.persist(|| {
                held = matches!(
                    window.0.state.try_lock(),
                    Err(std::sync::TryLockError::WouldBlock)
                );
                std::panic::resume_unwind(Box::new(()))
            })
        }));
        assert!(interrupted.is_err() && held);
        assert!(witness.upgrade().is_none());
        assert!(window.register().is_none());
        Ok(())
    }
}
