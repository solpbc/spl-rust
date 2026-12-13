// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 sol pbc

//! SPL/2 Device and home proof (proto/spl2.md). The carrier supplies its
//! own inner TLS binding. Storage and authorization stay with the caller.

use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::Sha256;

type Key = [u8; 32];
type Handle = [u8; 16];
type Tag = Hmac<Sha256>;

/// Credential and permitted use of the connection.
#[derive(Clone, Copy, Eq, PartialEq)]
#[repr(u8)]
pub enum ProofKind {
    /// Ordinary traffic.
    Traffic = 0,
    /// Move only, without a mux.
    Move = 1,
}

impl ProofKind {
    fn labels(self) -> [&'static [u8]; 3] {
        match self {
            Self::Traffic => [
                b"solstone/spl/d2h/v2",
                b"solstone/spl/h2d/v2",
                b"solstone/spl/revoked/traffic/v2",
            ],
            Self::Move => [
                b"solstone/spl/move/d2h/v2",
                b"solstone/spl/move/h2d/v2",
                b"solstone/spl/revoked/move/v2",
            ],
        }
    }
}

// All fields are fixed-width or internal labels. Never truncate the u16 size.
pub(crate) fn expand(parent: &Key, label: &[u8]) -> Option<Key> {
    let mut out = [0; 32];
    let len = u16::try_from(label.len()).ok()?.to_be_bytes();
    Hkdf::<Sha256>::from_prk(parent)
        .ok()?
        .expand_multi_info(&[&len, label], &mut out)
        .ok()?;
    Some(out)
}

pub(crate) fn mac(key: &Key, fields: &[&[u8]]) -> Option<Tag> {
    let mut tag = Tag::new_from_slice(key).ok()?;
    for field in fields {
        tag.update(&u16::try_from(field.len()).ok()?.to_be_bytes());
        tag.update(field);
    }
    Some(tag)
}

struct Exchange {
    cb: Key,
    id: Handle,
    kind: ProofKind,
}

impl Exchange {
    fn device(&self, key: &Key) -> Option<Tag> {
        mac(
            key,
            &[
                b"solstone/spl/device/v2",
                &self.cb,
                &self.id,
                &[self.kind as u8],
            ],
        )
    }

    fn home(&self, key: &Key, status: u8, device: &Key) -> Option<Tag> {
        mac(
            key,
            &[
                b"solstone/spl/home/v2",
                &self.cb,
                &self.id,
                &[self.kind as u8],
                &[status],
                device,
            ],
        )
    }
}

/// The only secret fields retained after retirement.
pub struct Tombstone {
    /// Traffic device key.
    pub d: Key,
    /// Move device key.
    pub md: Key,
    /// Traffic revocation key.
    pub rt: Key,
    /// Move revocation key.
    pub rm: Key,
}

impl Tombstone {
    /// Derive before erasing both parents. A derivation failure must abort retirement.
    pub fn derive(dev: &Key, mig: &Key) -> Option<Self> {
        let [d, _, rt] = ProofKind::Traffic.labels();
        let [md, _, rm] = ProofKind::Move.labels();
        Some(Self {
            d: expand(dev, d)?,
            md: expand(mig, md)?,
            rt: expand(dev, rt)?,
            rm: expand(mig, rm)?,
        })
    }
}

/// Lookup under the journal's admission lock. Apply expiry and eligibility
/// first, including the prohibition on moves from unproven rows.
#[derive(Clone, Copy)]
pub enum Lookup<'a> {
    /// Eligible for verification, still subject to authorization and promotion.
    Live {
        /// Stored generation handle.
        id: Handle,
        /// Traffic parent.
        dev: &'a Key,
        /// Move parent.
        mig: &'a Key,
    },
    /// Unexpired tombstone.
    Retired(Handle, &'a Tombstone),
    /// Missing or ineligible.
    Unknown,
    /// Storage failure.
    Unavailable,
}

/// An unauthenticated reply. Neither status invalidates a credential.
#[derive(PartialEq, Eq)]
#[repr(u8)]
pub enum Refusal {
    /// Missing, ineligible or invalid proof.
    Unknown = 2,
    /// Storage unavailable.
    Unavailable = 3,
}

impl Refusal {
    /// Supply 32 fresh random bytes from a cryptographic RNG for every reply.
    pub fn encode(self, random: Key) -> [u8; 34] {
        verdict(self as u8, random)
    }
}

fn verdict(status: u8, tag: Key) -> [u8; 34] {
    let mut frame = [0; 34];
    frame[0] = 2;
    frame[1] = status;
    frame[2..].copy_from_slice(&tag);
    frame
}

/// A structurally valid AUTH. Its handle and kind are untrusted lookup hints.
pub struct Auth {
    exchange: Exchange,
    tag: Key,
}

impl Auth {
    /// Parse exactly one AUTH. Close the leg on failure.
    pub fn decode(frame: &[u8], cb: Key) -> Option<Self> {
        let [1, 2, kind, body @ ..] = frame else {
            return None;
        };
        let kind = match kind {
            0 => ProofKind::Traffic,
            1 => ProofKind::Move,
            _ => return None,
        };
        let (id, tag) = body.split_at_checked(16)?;
        Some(Self {
            exchange: Exchange {
                cb,
                id: id.try_into().ok()?,
                kind,
            },
            tag: tag.try_into().ok()?,
        })
    }

    /// Handle and requested use, before verification.
    pub fn lookup(&self) -> (Handle, ProofKind) {
        (self.exchange.id, self.exchange.kind)
    }

    /// Check only the device tag before allowing expensive journal work.
    /// This grants no access. Verify again against the current row for any verdict.
    ///
    /// # Errors
    /// Returns the same refusal as verification for an invalid or unavailable row.
    pub fn screen(&self, row: Lookup<'_>) -> Result<(), Refusal> {
        let (id, kind) = self.lookup();
        let device = match row {
            Lookup::Live {
                id: stored,
                dev,
                mig,
            } if stored == id => {
                let parent = match kind {
                    ProofKind::Traffic => dev,
                    ProofKind::Move => mig,
                };
                expand(parent, kind.labels()[0]).ok_or(Refusal::Unavailable)?
            }
            Lookup::Retired(stored, keys) if stored == id => match kind {
                ProofKind::Traffic => keys.d,
                ProofKind::Move => keys.md,
            },
            Lookup::Unavailable => return Err(Refusal::Unavailable),
            _ => return Err(Refusal::Unknown),
        };
        self.exchange
            .device(&device)
            .ok_or(Refusal::Unavailable)?
            .verify_slice(&self.tag)
            .map_err(|_| Refusal::Unknown)
    }

    /// Verify the requested kind before constructing either authenticated reply.
    ///
    /// # Errors
    /// Use the returned refusal with fresh randomness and end this connection.
    pub fn verify(self, row: Lookup<'_>) -> Result<Verified, Refusal> {
        self.screen(row)?;
        let (id, kind) = self.lookup();
        let (home, status) = match row {
            Lookup::Live { dev, mig, .. } => {
                let parent = match kind {
                    ProofKind::Traffic => dev,
                    ProofKind::Move => mig,
                };
                (
                    expand(parent, kind.labels()[1]).ok_or(Refusal::Unavailable)?,
                    0,
                )
            }
            Lookup::Retired(_, keys) => (
                match kind {
                    ProofKind::Traffic => keys.rt,
                    ProofKind::Move => keys.rm,
                },
                1,
            ),
            Lookup::Unavailable => return Err(Refusal::Unavailable),
            Lookup::Unknown => return Err(Refusal::Unknown),
        };
        let tag = self
            .exchange
            .home(&home, status, &self.tag)
            .ok_or(Refusal::Unavailable)?;
        let reply = verdict(status, tag.finalize().into_bytes().into());
        Ok(if status == 0 {
            Verified::Live(LiveProof { id, kind, reply })
        } else {
            Verified::Revoked(reply)
        })
    }
}

/// A verified device proof. Never admit on the revoked branch.
pub enum Verified {
    /// Requires a serialized authorization decision.
    Live(LiveProof),
    /// Send this exact reply and close.
    Revoked([u8; 34]),
}

/// One verified request for a live generation, prior to authorization.
pub struct LiveProof {
    id: Handle,
    kind: ProofKind,
    reply: [u8; 34],
}

impl LiveProof {
    /// The generation and permitted use to check under the admission lock.
    pub fn request(&self) -> (Handle, ProofKind) {
        (self.id, self.kind)
    }

    /// Consume only after authorization and durable enforcement succeed.
    pub fn authorized(self) -> [u8; 34] {
        self.reply
    }
}

/// Device-side pending request. Consume once, on its original TLS leg.
pub struct Pending {
    exchange: Exchange,
    device: Key,
    ok: Key,
    revoked: Key,
}

/// Apply authenticated results to this generation only, never its replacement.
#[derive(Eq, PartialEq)]
pub enum Outcome {
    /// May open the mux.
    Traffic(Handle),
    /// Wait for `MOVE_IDENT`. No mux.
    MoveOnly(Handle),
    /// Discard only this generation.
    Revoked(Handle),
    /// Close, retain credentials and try the next permitted route.
    Retry,
}

impl Pending {
    /// Generate AUTH using only the selected parent. Close on derivation failure.
    pub fn begin(kind: ProofKind, id: Handle, cb: Key, parent: &Key) -> Option<(Self, [u8; 51])> {
        let exchange = Exchange { cb, id, kind };
        let [d, h, r] = kind.labels();
        let device: Key = exchange
            .device(&expand(parent, d)?)?
            .finalize()
            .into_bytes()
            .into();
        let mut auth = [0; 51];
        auth[..3].copy_from_slice(&[1, 2, kind as u8]);
        auth[3..19].copy_from_slice(&id);
        auth[19..].copy_from_slice(&device);
        Some((
            Self {
                exchange,
                device,
                ok: expand(parent, h)?,
                revoked: expand(parent, r)?,
            },
            auth,
        ))
    }

    /// Check exactly one complete VERDICT against this pending request.
    pub fn finish(self, frame: &[u8]) -> Outcome {
        let [2, status, tag @ ..] = frame else {
            return Outcome::Retry;
        };
        let key = match status {
            0 => &self.ok,
            1 => &self.revoked,
            _ => return Outcome::Retry,
        };
        if self
            .exchange
            .home(key, *status, &self.device)
            .is_none_or(|mac| mac.verify_slice(tag).is_err())
        {
            return Outcome::Retry;
        }
        let id = self.exchange.id;
        match (*status, self.exchange.kind) {
            (0, ProofKind::Traffic) => Outcome::Traffic(id),
            (0, ProofKind::Move) => Outcome::MoveOnly(id),
            _ => Outcome::Revoked(id),
        }
    }
}
