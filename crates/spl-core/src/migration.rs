// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 sol pbc

//! SPL/2 Legacy migration. Identity inputs are from the admitted legacy
//! connection. Both exporters belong to that same inner TLS session.

use hkdf::Hkdf;
use sha2::Sha256;
use subtle::ConstantTimeEq;

use crate::{
    ca::sha256,
    generation::{Parents, expand, fields},
};

type Id = [u8; 16];
type Digest = [u8; 32];

/// One attempt on an eligible carrier. Never recover local identities from
/// a peer's response.
pub struct Migration {
    jid: Id,
    cid: Digest,
    device: Digest,
}

impl Migration {
    /// Supply the authenticated jid, own leaf fingerprint and a fresh nonce.
    pub fn start(jid: Id, cid: Digest, device: Digest) -> (Self, [u8; 33]) {
        let mut wire = [0x21; 33];
        wire[1..].copy_from_slice(&device);
        (Self { jid, cid, device }, wire)
    }

    /// Bind one exact request to the home and admitted peer leaf fingerprint.
    pub fn receive(jid: Id, cid: Digest, wire: &[u8]) -> Option<Self> {
        let (0x21, nonce) = wire.split_first()? else {
            return None;
        };
        Some(Self {
            jid,
            cid,
            device: nonce.try_into().ok()?,
        })
    }

    /// Use a collision-checked handle and a fresh home nonce. Persist the
    /// pending generation under the admission lock before sending any reply.
    pub fn issue(
        self,
        id: Id,
        home: Digest,
        export: impl FnOnce(&[u8], &Digest) -> Option<Digest>,
    ) -> Option<([u8; 129], Parents)> {
        let parents = self.derive(&id, &home, export)?;
        let mut wire = [0x22; 129];
        wire[1..17].copy_from_slice(&self.jid);
        wire[17..33].copy_from_slice(&id);
        wire[33..65].copy_from_slice(&self.cid);
        wire[65..97].copy_from_slice(&home);
        wire[97..].copy_from_slice(&self.device);
        Some((wire, parents))
    }

    /// Verify all echoes before deriving. Stage before attempting traffic.
    pub fn accept(
        self,
        wire: &[u8],
        export: impl FnOnce(&[u8], &Digest) -> Option<Digest>,
    ) -> Option<(Id, Parents)> {
        if wire.len() != 129
            || wire[0] != 0x22
            || wire[1..17] != self.jid
            || wire[33..65] != self.cid
            || !bool::from(wire[97..].ct_eq(&self.device))
        {
            return None;
        }
        let id = wire[17..33].try_into().ok()?;
        let home = wire[65..97].try_into().ok()?;
        Some((id, self.derive(&id, &home, export)?))
    }

    fn derive(
        &self,
        id: &Id,
        home: &Digest,
        export: impl FnOnce(&[u8], &Digest) -> Option<Digest>,
    ) -> Option<Parents> {
        let context = sha256(&fields(&[&self.jid, id, &self.cid, home, &self.device])?);
        let salt = export(b"EXPERIMENTAL-solstone-spl-migrate-v2", &context)?;
        let mut nonces = [0; 64];
        nonces[..32].copy_from_slice(home);
        nonces[32..].copy_from_slice(&self.device);
        let root = Hkdf::<Sha256>::new(Some(&salt), &nonces);
        let base = expand(
            &root,
            &[b"solstone/spl/migrate/v2", &self.jid, id, &self.cid],
        )?;
        Parents::derive(&base, &self.jid, id, &self.cid)
    }
}
