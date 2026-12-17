// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 sol pbc

//! Native custody for SPL/2. One owner for the primary and every bridge.
//! No retained credential, discovery, legacy transport or token refresh.
use crate::{
    DialOptions, SelectedPath, TransportError,
    client::{DialFailureWithMeta, DialMeta, DialedCarrier},
    keyed::{
        Carriers, DEFAULT_CANDIDATE_CAP, DialRoute, Failure, Generation, RelayDevice, RouteBudget,
    },
};
use spl_core::pairlink::v2::is_valid_direct_route;
use std::{
    io,
    net::Ipv4Addr,
    sync::{
        Arc, Mutex as StdMutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::{sync::Mutex, time::Instant};
use zeroize::Zeroizing;

/// Reopen one approved or confirmed pairing. All methods are synchronous,
/// thread-safe, non-reentrant and bound to the same native revision. Keep
/// an owned native reference until the last operation completes. Before
/// replacing a slot, shut down its session. Never log proof material.
///
/// [`Self::current`] is called inline on async runtime threads during connect
/// and dial transitions (not on steady-state stream opens) and **must** remain
/// fast, non-blocking, and in-memory only (zero disk I/O, file locks, Keychain,
/// Keystore, or DPAPI calls). [`Self::proof`], [`Self::admitted`], and
/// [`Self::revoked`] are executed on Tokio's blocking pool so they may perform
/// durable storage I/O.
pub trait NativeSlot: Send + Sync + 'static {
    /// Fast, non-blocking, in-memory liveness and cancellation check. Not
    /// called on steady-state stream opens; retire an active session by calling
    /// [`super::SplSession::shutdown`].
    fn current(&self) -> bool;
    /// Borrow no native memory beyond the call. Return a fresh copy only
    /// after verifying the exact record again. Executed on a blocking worker.
    fn proof(&self) -> Option<NativeProof>;
    /// After verified traffic ok, confirm Approved once and adopt the new
    /// revision under the same guard. For Confirmed only recheck it. Executed
    /// on a blocking worker.
    fn admitted(&self) -> bool;
    /// After verified revocation, durably remove or fence the same record.
    /// Never apply this verdict to a successor. Executed on a blocking worker.
    fn revoked(&self);
}

/// Single-use copy for one bounded connection attempt.
pub struct NativeProof {
    /// Handle of the approved generation.
    pub id: [u8; 16],
    /// Device-bound parent.
    pub device: Zeroizing<[u8; 32]>,
    /// Route from that same guarded record.
    pub route: NativeRoute,
}

/// Never substitute an arbitrary URL, endpoint or bearer.
pub enum NativeRoute {
    /// Original validated 07 candidate order and port.
    Direct(Vec<Ipv4Addr>, u16),
    /// Original 08 access, revalidated before every dial.
    Relay {
        /// Canonical HTTPS origin.
        origin: String,
        /// Journal ID derived from the paired CA.
        jid: String,
        /// Origin-bound session capability.
        bundle: Zeroizing<Vec<u8>>,
    },
}

impl NativeRoute {
    /// Borrow this route as a [`DialRoute`].
    pub fn as_dial_route(&self) -> DialRoute<'_> {
        match self {
            Self::Direct(addresses, port) => DialRoute::Direct(addresses, *port),
            Self::Relay {
                origin,
                jid,
                bundle,
            } => DialRoute::Relay(RelayDevice {
                origin,
                jid,
                bundle,
            }),
        }
    }
}

pub(super) struct Owner {
    id: [u8; 16],
    slot: Arc<dyn NativeSlot>,
    legs: Carriers,
    stopped: Arc<AtomicBool>,
    // Shutdown interrupts the transport first, then joins dialing and any
    // in-flight blocking storage callback (even if select!/abort dropped dial).
    dialing: Mutex<()>,
    in_flight: Arc<Mutex<()>>,
    initial_proof: StdMutex<Option<NativeProof>>,
}

pub(super) fn unavailable() -> TransportError {
    TransportError::Io(io::Error::other("pairing unavailable"))
}

async fn run_blocking<T: Send + 'static>(
    in_flight: &Arc<Mutex<()>>,
    work: impl FnOnce() -> T + Send + 'static,
) -> Option<T> {
    let permit = in_flight.clone().lock_owned().await;
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        work()
    })
    .await
    .ok()
}

async fn run_blocking_if_active<T: Send + 'static>(
    stopped: &Arc<AtomicBool>,
    in_flight: &Arc<Mutex<()>>,
    work: impl FnOnce() -> T + Send + 'static,
) -> Option<T> {
    let permit = in_flight.clone().lock_owned().await;
    let stopped = stopped.clone();
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        if stopped.load(Ordering::Acquire) {
            return None;
        }
        Some(work())
    })
    .await
    .ok()
    .flatten()
}

impl Owner {
    pub(super) fn new(id: [u8; 16], slot: Arc<dyn NativeSlot>, options: DialOptions) -> Self {
        Self::build(id, slot, options, None)
    }

    pub(super) fn with_initial_proof(
        proof: NativeProof,
        slot: Arc<dyn NativeSlot>,
        options: DialOptions,
    ) -> Self {
        let id = proof.id;
        Self::build(id, slot, options, Some(proof))
    }

    fn build(
        id: [u8; 16],
        slot: Arc<dyn NativeSlot>,
        options: DialOptions,
        initial_proof: Option<NativeProof>,
    ) -> Self {
        Self {
            id,
            slot,
            legs: Carriers::native(id, options),
            stopped: Arc::new(AtomicBool::new(false)),
            dialing: Mutex::new(()),
            in_flight: Arc::new(Mutex::new(())),
            initial_proof: StdMutex::new(initial_proof),
        }
    }

    pub(super) fn retire(&self) {
        self.stopped.store(true, Ordering::Release);
        drop(
            self.initial_proof
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take(),
        );
        self.legs.retire();
    }

    pub(super) async fn shutdown(&self) {
        self.retire();
        drop(self.dialing.lock().await);
        drop(self.in_flight.lock().await);
    }

    pub(super) fn check(&self) -> Result<(), TransportError> {
        if self.stopped.load(Ordering::Acquire) || !self.slot.current() {
            self.retire();
            return Err(unavailable());
        }
        Ok(())
    }

    pub(super) fn headers(
        &self,
        headers: &[(String, String)],
    ) -> Result<Vec<(String, String)>, TransportError> {
        if self.stopped.load(Ordering::Acquire) {
            return Err(unavailable());
        }
        Ok(headers
            .iter()
            .filter(|(name, _)| {
                !name.trim().eq_ignore_ascii_case("authorization")
                    && !name.trim().eq_ignore_ascii_case("proxy-authorization")
            })
            .cloned()
            .collect())
    }

    async fn load_proof(&self) -> Option<NativeProof> {
        let buffered = self
            .initial_proof
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        if let Some(proof) = buffered {
            return Some(proof);
        }
        let slot = self.slot.clone();
        run_blocking_if_active(&self.stopped, &self.in_flight, move || slot.proof())
            .await
            .flatten()
    }

    async fn open(&self) -> Option<(DialedCarrier, SelectedPath)> {
        let _serial = self.dialing.lock().await;
        self.check().ok()?;
        let Some(proof) = self.load_proof().await.filter(|proof| proof.id == self.id) else {
            self.retire();
            return None;
        };
        if let NativeRoute::Direct(addresses, port) = &proof.route
            && !is_valid_direct_route(addresses, *port)
        {
            self.retire();
            return None;
        }
        let deadline = Instant::now() + Duration::from_secs(20);
        let budget = RouteBudget::capped(deadline, DEFAULT_CANDIDATE_CAP);
        let generation = Generation {
            id: proof.id,
            device: &proof.device,
        };
        let confirmed = AtomicBool::new(false);
        let result = self
            .legs
            .dial_route(
                proof.route.as_dial_route(),
                generation,
                budget,
                || self.check().is_ok(),
                |_| {
                    confirmed.store(true, Ordering::Release);
                    let active = self.check().is_ok();
                    let stopped = self.stopped.clone();
                    let slot = self.slot.clone();
                    let in_flight = self.in_flight.clone();
                    async move {
                        if !active {
                            return false;
                        }
                        run_blocking_if_active(&stopped, &in_flight, move || slot.admitted())
                            .await
                            .unwrap_or(false)
                            && !stopped.load(Ordering::Acquire)
                    }
                },
            )
            .await;
        match result {
            Ok(pair) => Some(pair),
            Err(Failure::Revoked(id)) if id == self.id => {
                self.retire();
                let slot = self.slot.clone();
                let _ = run_blocking(&self.in_flight, move || slot.revoked()).await;
                None
            }
            Err(_) => {
                if confirmed.load(Ordering::Acquire) {
                    self.retire();
                }
                None
            }
        }
    }

    pub(super) async fn dial(&self) -> Result<(DialedCarrier, DialMeta), DialFailureWithMeta> {
        if let Some((carrier, route)) = self.open().await
            && self.check().is_ok()
        {
            return Ok((
                carrier,
                DialMeta {
                    route,
                    endpoint: None,
                    attempts: Vec::new(),
                },
            ));
        }
        Err(DialFailureWithMeta {
            error: unavailable(),
            relay_close: None,
            relay_status: None,
            attempts: Vec::new(),
        })
    }
}

impl Drop for super::SplSession {
    fn drop(&mut self) {
        if let super::Source::Keyed(owner) = &self.opener.source {
            owner.retire();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    struct DummySlot {
        calls: AtomicUsize,
        stale: AtomicBool,
        proof_calls: AtomicUsize,
        route: StdMutex<NativeRoute>,
    }

    impl NativeSlot for DummySlot {
        fn current(&self) -> bool {
            self.calls.fetch_add(1, Ordering::AcqRel);
            !self.stale.load(Ordering::Acquire)
        }
        fn proof(&self) -> Option<NativeProof> {
            self.proof_calls.fetch_add(1, Ordering::AcqRel);
            let route = match &*self.route.lock().unwrap() {
                NativeRoute::Direct(ips, port) => NativeRoute::Direct(ips.clone(), *port),
                NativeRoute::Relay {
                    origin,
                    jid,
                    bundle,
                } => NativeRoute::Relay {
                    origin: origin.clone(),
                    jid: jid.clone(),
                    bundle: bundle.clone(),
                },
            };
            Some(NativeProof {
                id: [7; 16],
                device: Zeroizing::new([9; 32]),
                route,
            })
        }
        fn admitted(&self) -> bool {
            false
        }
        fn revoked(&self) {}
    }

    #[test]
    fn headers_skip_slot_current_and_reject_after_retire_without_carrier_shutdown() {
        let slot = Arc::new(DummySlot {
            calls: AtomicUsize::new(0),
            stale: AtomicBool::new(false),
            proof_calls: AtomicUsize::new(0),
            route: StdMutex::new(NativeRoute::Direct(vec![Ipv4Addr::LOCALHOST], 7657)),
        });
        let owner = Owner::new([7; 16], slot.clone(), DialOptions::default());
        slot.stale.store(true, Ordering::Release);
        let kept = owner
            .headers(&[
                ("Authorization".into(), "secret".into()),
                ("Proxy-Authorization".into(), "secret".into()),
                ("X-Ok".into(), "1".into()),
            ])
            .unwrap();
        assert_eq!(kept, vec![("X-Ok".into(), "1".into())]);
        assert_eq!(slot.calls.load(Ordering::Acquire), 0);

        owner.retire();
        let err = owner.headers(&[]).unwrap_err();
        assert!(err.to_string().contains("pairing unavailable"), "{err}");
        assert_eq!(slot.calls.load(Ordering::Acquire), 0);
    }

    #[tokio::test]
    async fn owner_retires_on_invalid_direct_route_without_reloading_proof() {
        for (ips, port) in [
            (vec![Ipv4Addr::new(10, 0, 0, 1)], 0),
            (vec![Ipv4Addr::new(224, 0, 0, 1)], 7657),
            (vec![], 7657),
        ] {
            let slot = Arc::new(DummySlot {
                calls: AtomicUsize::new(0),
                stale: AtomicBool::new(false),
                proof_calls: AtomicUsize::new(0),
                route: StdMutex::new(NativeRoute::Direct(ips, port)),
            });
            let owner = Owner::new([7; 16], slot.clone(), DialOptions::default());
            assert!(owner.open().await.is_none());
            assert!(owner.stopped.load(Ordering::Acquire));
            assert_eq!(slot.proof_calls.load(Ordering::Acquire), 1);
            let err = owner.headers(&[]).unwrap_err();
            assert!(err.to_string().contains("pairing unavailable"), "{err}");
            assert!(owner.open().await.is_none());
            assert_eq!(slot.proof_calls.load(Ordering::Acquire), 1);
        }
    }
}
