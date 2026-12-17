// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 sol pbc

//! Shared SPL/2 desktop pairing record schema and lifecycle transitions.
//!
//! File storage, locking, OS secret protection, and consumer-specific wrapper
//! flags remain in the consuming desktop crates. No phone-move parent key is
//! stored in these types.

use super::{DialRoute, RelayDevice, Unconfirmed};
use serde::{Deserialize, Serialize};
use spl_core::{
    ca,
    pairlink::v2::{Access, Route, is_valid_direct_route},
    relay_window::jid_from_spki,
};
use std::{fmt, net::Ipv4Addr};
use zeroize::{Zeroize, Zeroizing};

/// SHA-256 digest or 32-byte key.
pub type Digest = [u8; 32];

/// Public identity tuple for one paired device generation.
#[derive(Debug, Serialize, Deserialize, PartialEq, Eq, Clone)]
#[serde(deny_unknown_fields)]
pub struct Identity {
    /// Canonical journal ID derived locally from the paired CA.
    pub jid: String,
    /// Generation handle assigned by the journal.
    pub handle: [u8; 16],
    /// SHA-256 digest of the issued leaf certificate DER.
    pub cid: Digest,
}

/// Hosted relay origin and origin-bound access bundle for a paired desktop.
///
/// The `bundle` bytes are redacted in [`fmt::Debug`] and zeroized on drop.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Hosted {
    /// Canonical HTTPS relay origin.
    pub origin: String,
    /// Encoded relay bundle wire bytes.
    pub bundle: Vec<u8>,
}

impl fmt::Debug for Hosted {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Hosted")
            .field("origin", &self.origin)
            .field("bundle", &"<redacted>")
            .finish()
    }
}

impl Drop for Hosted {
    fn drop(&mut self) {
        self.bundle.zeroize();
    }
}

/// Persisted desktop device-bound SPL/2 pairing record (no move parent).
///
/// Secret fields (`private_key` and `device`) are redacted in [`fmt::Debug`]
/// and zeroized on drop.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Direct {
    /// Public identity tuple.
    pub identity: Identity,
    /// Verified journal CA certificate DER.
    pub ca: Vec<u8>,
    /// Issued device leaf certificate DER.
    pub leaf: Vec<u8>,
    /// Device-only PKCS#8 DER private key.
    pub private_key: Vec<u8>,
    /// Device-only traffic parent key.
    pub device: Digest,
    /// Ordered direct IPv4 candidates (empty when `hosted` is `Some`).
    pub addresses: Vec<Ipv4Addr>,
    /// Direct listening port (`0` when `hosted` is `Some`).
    pub port: u16,
    /// Hosted relay route metadata, omitted from JSON for direct pairings.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hosted: Option<Hosted>,
    /// `true` only for verified same-account local-IPC enrollments targeting `127.0.0.1`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub local: bool,
}

impl fmt::Debug for Direct {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Direct")
            .field("identity", &self.identity)
            .field("ca_len", &self.ca.len())
            .field("leaf_len", &self.leaf.len())
            .field("private_key", &"<redacted>")
            .field("device", &"<redacted>")
            .field("addresses", &self.addresses)
            .field("port", &self.port)
            .field("hosted", &self.hosted)
            .field("local", &self.local)
            .finish()
    }
}

impl Drop for Direct {
    fn drop(&mut self) {
        self.device.zeroize();
        self.private_key.zeroize();
    }
}

impl Direct {
    /// Build and validate a desktop pairing record from an unconfirmed
    /// enrollment result. Drops the move parent without serializing it.
    ///
    /// Rejects an unexpected relay bundle on a direct route, rejects `local`
    /// unless the route is exclusively `[127.0.0.1]`, and rejects any record
    /// failing [`Self::valid`]. `private_key` is wiped on every error path.
    pub fn from_unconfirmed(
        record: Unconfirmed,
        route: &Route,
        mut private_key: Zeroizing<Vec<u8>>,
        local: bool,
        now: u64,
    ) -> Option<Self> {
        let (addresses, port, hosted) = match route {
            Route::Direct { addresses, port } => {
                if record.relay.is_some() {
                    return None;
                }
                if local && addresses != &[Ipv4Addr::LOCALHOST] {
                    return None;
                }
                (addresses.clone(), *port, None)
            }
            Route::Relay(origin) => {
                if local {
                    return None;
                }
                let mut wire = record.relay_bundle_wire(origin, now)?;
                (
                    Vec::new(),
                    0,
                    Some(Hosted {
                        origin: origin.clone(),
                        bundle: std::mem::take(&mut *wire),
                    }),
                )
            }
        };
        let direct = Self {
            identity: Identity {
                jid: record.jid,
                handle: record.id,
                cid: ca::sha256(&record.leaf),
            },
            ca: record.ca,
            leaf: record.leaf,
            private_key: std::mem::take(&mut *private_key),
            device: record.parents.dev,
            addresses,
            port,
            hosted,
            local,
        };
        direct.valid().then_some(direct)
    }

    /// Validate structural, cryptographic-binding, and route invariants.
    ///
    /// Hosted relay bundles are validated at timestamp `0` so expiry blocks
    /// dialing rather than local inspection or abandonment.
    pub fn valid(&self) -> bool {
        (!self.local || (self.hosted.is_none() && self.addresses == [Ipv4Addr::LOCALHOST]))
            && !self.private_key.is_empty()
            && !self.leaf.is_empty()
            && ca::sha256(&self.leaf) == self.identity.cid
            && ca::extract_spki_der(&self.ca)
                .ok()
                .and_then(|key| jid_from_spki(&key).ok())
                .is_some_and(|jid| jid == self.identity.jid)
            && match &self.hosted {
                None => is_valid_direct_route(&self.addresses, self.port),
                Some(route) => {
                    self.addresses.is_empty()
                        && self.port == 0
                        && Access::decode(
                            &route.bundle,
                            &Route::Relay(route.origin.clone()),
                            &self.identity.jid,
                            0,
                        )
                        .is_some()
                }
            }
    }

    /// Borrow the route for dialing or one-shot requests.
    pub fn dial_route(&self) -> DialRoute<'_> {
        match &self.hosted {
            Some(route) => DialRoute::Relay(RelayDevice {
                origin: &route.origin,
                jid: &self.identity.jid,
                bundle: &route.bundle,
            }),
            None => DialRoute::Direct(&self.addresses, self.port),
        }
    }
}

/// Lifecycle state of an occupied desktop SPL/2 pairing slot.
#[derive(Debug, Serialize, Deserialize, Clone, Copy, PartialEq, Eq)]
pub enum State {
    /// Staged before local mark comparison.
    Unconfirmed,
    /// Locally approved; awaiting first verified traffic admission.
    Approved,
    /// Verified on at least one live traffic connection.
    Confirmed,
}

/// Lifecycle transition input for an occupied desktop SPL/2 pairing slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    /// Owner confirmed the journal mark matches.
    Approve,
    /// Owner reported the journal mark did not match.
    Mismatch,
    /// Unconfirmed or approved setup was cancelled/abandoned.
    Abandon,
    /// First traffic proof was accepted by the journal.
    TrafficOk,
    /// Authenticated revocation verdict arrived for this generation.
    Revoked,
}

/// Outcome of applying an [`Action`] to an occupied [`State`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transition {
    /// Keep the record and advance to the new state.
    Next(State),
    /// Clear the slot back to vacant.
    Vacant,
}

impl State {
    /// Apply `action` to `self`, returning `None` for illegal transitions.
    pub const fn apply(self, action: Action) -> Option<Transition> {
        match (self, action) {
            (Self::Unconfirmed, Action::Approve) => Some(Transition::Next(Self::Approved)),
            (Self::Approved, Action::TrafficOk) => Some(Transition::Next(Self::Confirmed)),
            (Self::Unconfirmed, Action::Mismatch)
            | (Self::Approved | Self::Confirmed, Action::Revoked)
            | (Self::Unconfirmed | Self::Approved, Action::Abandon) => Some(Transition::Vacant),
            _ => None,
        }
    }
}
