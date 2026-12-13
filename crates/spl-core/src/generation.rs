// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 sol pbc

//! SPL/2 Conventions and generation derivation. No credential storage.

use hkdf::Hkdf;
use sha2::Sha256;

pub(crate) fn fields(parts: &[&[u8]]) -> Option<Vec<u8>> {
    let mut result = Vec::new();
    for bytes in parts {
        result.extend(u16::try_from(bytes.len()).ok()?.to_be_bytes());
        result.extend_from_slice(bytes);
    }
    Some(result)
}

pub(crate) fn expand(root: &Hkdf<Sha256>, parts: &[&[u8]]) -> Option<[u8; 32]> {
    let mut out = [0; 32];
    root.expand(&fields(parts)?, &mut out).ok()?;
    Some(out)
}

/// Separate parents. The consumer controls storage and backup eligibility.
pub struct Parents {
    /// Device-bound credential.
    pub dev: [u8; 32],
    /// Move credential. Never synchronize between devices.
    pub mig: [u8; 32],
}

impl Parents {
    pub(crate) fn derive(
        base: &[u8; 32],
        jid: &[u8; 16],
        id: &[u8; 16],
        cid: &[u8; 32],
    ) -> Option<Self> {
        let root = Hkdf::<Sha256>::from_prk(base).ok()?;
        Some(Self {
            dev: expand(&root, &[b"solstone/spl/kdev/v2", jid, id, cid])?,
            mig: expand(&root, &[b"solstone/spl/kmig/v2", jid, id, cid])?,
        })
    }
}
