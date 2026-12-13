// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 sol pbc

//! SPL/2 Phone move and revocation. DER values are opaque here. The consumer
//! verifies the CSR and the issued leaf before using either as a credential.

use hkdf::Hkdf;
use sha2::Sha256;

use crate::{
    ca::sha256,
    generation::{Parents, expand, fields},
};

type Handle = [u8; 16];
type Nonce = [u8; 32];

/// Exact bytes for one SHA-256 ECDSA signature by the journal CA.
pub fn identity_input(binding: &[u8; 32], predecessor: &Handle) -> Option<Vec<u8>> {
    fields(&[b"solstone/spl/move/ident/v2", binding, predecessor])
}

fn encode(prefix: &[&[u8]], der: &[u8]) -> Option<Vec<u8>> {
    if der.is_empty() {
        return None;
    }
    let mut wire = prefix.concat();
    wire.extend(fields(&[der])?);
    Some(wire)
}

fn body(wire: &[u8], kind: u8, offset: usize) -> Option<&[u8]> {
    let (prefix, tail) = wire.split_at_checked(offset)?;
    let (size, value) = tail.split_at_checked(2)?;
    let len = u16::from_be_bytes(size.try_into().ok()?);
    (prefix[0] == kind && len > 0 && value.len() == usize::from(len)).then_some(value)
}

/// One exact MOVE request, including the original DER bytes for replay.
#[derive(Clone)]
pub struct MoveRequest {
    operation: Handle,
    nonce: Nonce,
    csr: Vec<u8>,
}

impl MoveRequest {
    /// Parse exactly one complete frame, retaining the original CSR.
    pub fn decode(wire: &[u8]) -> Option<Self> {
        let csr = body(wire, 0x31, 49)?;
        Some(Self {
            operation: wire[1..17].try_into().ok()?,
            nonce: wire[17..49].try_into().ok()?,
            csr: csr.to_vec(),
        })
    }

    /// Encode one operation. Supply the same operation, nonce and exact CSR on retries.
    pub fn encode(operation: &Handle, nonce: &Nonce, csr: &[u8]) -> Option<Vec<u8>> {
        encode(&[&[0x31], operation, nonce], csr)
    }

    /// Stable operation identifier, scoped to the authenticated predecessor.
    pub fn operation(&self) -> Handle {
        self.operation
    }

    /// Signed CSR in its original encoding. Still requires validation.
    pub fn csr(&self) -> &[u8] {
        &self.csr
    }

    /// Exact replay material. Store only in protected storage.
    pub fn wire(&self) -> Option<Vec<u8>> {
        Self::encode(&self.operation, &self.nonce, &self.csr)
    }
}

/// One structurally valid MOVED. This alone cannot authorize a successor.
pub struct Moved {
    operation: Handle,
    successor: Handle,
    nonce: Nonce,
    leaf: Vec<u8>,
}

impl Moved {
    /// Parse exactly one complete frame.
    pub fn decode(wire: &[u8]) -> Option<Self> {
        let leaf = body(wire, 0x32, 65)?;
        Some(Self {
            operation: wire[1..17].try_into().ok()?,
            successor: wire[17..33].try_into().ok()?,
            nonce: wire[33..65].try_into().ok()?,
            leaf: leaf.to_vec(),
        })
    }

    /// Construct the response for a verified CSR and a newly issued leaf.
    pub fn issue(
        request: &MoveRequest,
        successor: Handle,
        nonce: Nonce,
        leaf: &[u8],
    ) -> Option<Self> {
        if leaf.is_empty() || leaf.len() > u16::MAX as usize {
            return None;
        }
        Some(Self {
            operation: request.operation,
            successor,
            nonce,
            leaf: leaf.to_vec(),
        })
    }

    /// New generation handle.
    pub fn successor(&self) -> Handle {
        self.successor
    }

    /// Original leaf DER, for signature, issuer and CSR key checks.
    pub fn leaf(&self) -> &[u8] {
        &self.leaf
    }

    /// Complete response, including a secret nonce. Protect when retaining for retry.
    pub fn wire(&self) -> Option<Vec<u8>> {
        encode(
            &[&[0x32], &self.operation, &self.successor, &self.nonce],
            &self.leaf,
        )
    }

    /// Derive only after checking the issued leaf against the CA and original CSR.
    pub fn parents(
        &self,
        request: &MoveRequest,
        old_mig: &[u8; 32],
        jid: &Handle,
    ) -> Option<Parents> {
        if self.operation != request.operation {
            return None;
        }
        let mut salt = [0; 64];
        salt[..32].copy_from_slice(&request.nonce);
        salt[32..].copy_from_slice(&self.nonce);
        let root = Hkdf::<Sha256>::new(Some(&salt), old_mig);
        let base = expand(
            &root,
            &[b"solstone/spl/rekey/v2", &self.operation, &self.successor],
        )?;
        Parents::derive(&base, jid, &self.successor, &sha256(&self.leaf))
    }
}

/// Protected record for an issued, pending move. Expiry, supersession and
/// revocation are enforced by the journal before releasing the response.
pub struct Receipt {
    predecessor: Handle,
    original: MoveRequest,
    response: Moved,
}

impl Receipt {
    /// Bind the response to the original authenticated operation.
    pub fn new(predecessor: Handle, original: MoveRequest, response: Moved) -> Option<Self> {
        if response.operation != original.operation || predecessor == response.successor {
            return None;
        }
        Some(Self {
            predecessor,
            original,
            response,
        })
    }

    /// Exact request and response for the protected pending store only.
    /// Both contain secret nonces. Purge together when no longer pending.
    pub fn protected_wires(&self, predecessor: Handle) -> Option<(Vec<u8>, Vec<u8>)> {
        if predecessor != self.predecessor {
            return None;
        }
        Some((self.original.wire()?, self.response.wire()?))
    }

    /// Return the original response only for an identical, still-authorized request.
    pub fn response_for(&self, predecessor: Handle, request: &MoveRequest) -> Option<&Moved> {
        (self.predecessor == predecessor
            && self.original.operation == request.operation
            && self.original.nonce == request.nonce
            && self.original.csr == request.csr)
            .then_some(&self.response)
    }
}
