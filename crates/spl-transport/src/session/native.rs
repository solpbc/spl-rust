// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 sol pbc

//! Native custody for SPL/2. One owner for the primary and every bridge.
//! No retained credential, discovery, legacy transport or token refresh.
use crate::{
    DialOptions, SelectedPath, TransportError,
    client::{DialFailureWithMeta, DialMeta, DialedCarrier},
    keyed::{CarrierRoute, Carriers, Failure, Generation, RelayDevice},
};
use std::{
    io,
    net::{Ipv4Addr, SocketAddrV4},
    sync::{
        Arc,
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
pub trait NativeSlot: Send + Sync + 'static {
    /// Verify revision and identity even for a reused connection.
    fn current(&self) -> bool;
    /// Borrow no native memory beyond the call. Return a fresh copy only
    /// after verifying the exact record again.
    fn proof(&self) -> Option<NativeProof>;
    /// After verified traffic ok, confirm Approved once and adopt the new
    /// revision under the same guard. For Confirmed only recheck it.
    fn admitted(&self) -> bool;
    /// After verified revocation, durably remove or fence the same record.
    /// Never apply this verdict to a successor.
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

pub(super) struct Owner {
    id: [u8; 16],
    slot: Arc<dyn NativeSlot>,
    legs: Carriers,
    stopped: AtomicBool,
    // Shutdown interrupts the transport first, then joins disposal to
    // any verified verdict already being delivered to native custody.
    dialing: Mutex<()>,
}

pub(super) fn unavailable() -> TransportError {
    TransportError::Io(io::Error::other("pairing unavailable"))
}

impl Owner {
    pub(super) fn new(id: [u8; 16], slot: Arc<dyn NativeSlot>, options: DialOptions) -> Self {
        Self {
            id,
            slot,
            legs: Carriers::native(id, options),
            stopped: AtomicBool::new(false),
            dialing: Mutex::new(()),
        }
    }

    pub(super) fn retire(&self) {
        self.stopped.store(true, Ordering::Release);
        self.legs.retire();
    }

    pub(super) async fn shutdown(&self) {
        self.retire();
        drop(self.dialing.lock().await);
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
        self.check()?;
        Ok(headers
            .iter()
            .filter(|(name, _)| {
                !name.trim().eq_ignore_ascii_case("authorization")
                    && !name.trim().eq_ignore_ascii_case("proxy-authorization")
            })
            .cloned()
            .collect())
    }

    async fn attempt(
        &self,
        proof: &NativeProof,
        route: CarrierRoute<'_>,
        deadline: Instant,
    ) -> Result<DialedCarrier, Failure> {
        self.check().map_err(|_| Failure::Unavailable)?;
        let mut confirmed = false;
        let result = self
            .legs
            .request_after_admission(
                route,
                Generation {
                    id: proof.id,
                    device: &proof.device,
                },
                deadline,
                |_| {
                    confirmed = true;
                    let accepted =
                        self.check().is_ok() && self.slot.admitted() && self.check().is_ok();
                    std::future::ready(accepted)
                },
            )
            .await;
        match result {
            Err(Failure::Revoked(id)) if id == self.id => {
                self.retire();
                self.slot.revoked();
            }
            Err(_) if confirmed => self.retire(),
            _ => {}
        }
        result
    }

    async fn open(&self) -> Option<(DialedCarrier, SelectedPath)> {
        let _serial = self.dialing.lock().await;
        self.check().ok()?;
        let Some(proof) = self.slot.proof().filter(|proof| proof.id == self.id) else {
            self.retire();
            return None;
        };
        let deadline = Instant::now() + Duration::from_secs(20);
        match &proof.route {
            NativeRoute::Direct(addresses, port) => {
                if !(1..=4).contains(&addresses.len())
                    || *port == 0
                    || addresses
                        .iter()
                        .any(|ip| !(1..224).contains(&ip.octets()[0]))
                {
                    self.retire();
                    return None;
                }
                for (index, address) in addresses.iter().enumerate() {
                    let now = Instant::now();
                    let left = u32::try_from(addresses.len() - index).ok()?;
                    let until = now
                        + (deadline.saturating_duration_since(now) / left)
                            .min(Duration::from_secs(5));
                    let route = CarrierRoute::Direct(SocketAddrV4::new(*address, *port));
                    if let Ok(carrier) = self.attempt(&proof, route, until).await {
                        return Some((carrier, SelectedPath::Direct));
                    }
                    if self.stopped.load(Ordering::Acquire) {
                        break;
                    }
                }
                None
            }
            NativeRoute::Relay {
                origin,
                jid,
                bundle,
            } => {
                let route = CarrierRoute::Relay(RelayDevice {
                    origin,
                    jid,
                    bundle,
                });
                let carrier = self.attempt(&proof, route, deadline).await.ok()?;
                Some((carrier, SelectedPath::Relay))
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
