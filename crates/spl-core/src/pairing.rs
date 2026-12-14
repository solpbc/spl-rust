// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 sol pbc

//! SPL/2 pairing transcript. Certificate, bundle and mark validation are
//! caller responsibilities. No routing or credential persistence here.

use crate::{
    ca::sha256,
    generation::{Parents, expand, fields},
    proof,
};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::sync::Arc;
use zeroize::Zeroizing;

type Key = [u8; 32];
type Id = [u8; 16];

/// Link version fixed when the home opened the window.
#[repr(u8)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Version {
    /// Direct link.
    Direct = 7,
    /// Relay link.
    Relay = 8,
}

/// Volatile five-minute secret shared only with this window's live attempt.
pub struct Secret(Key);

impl Drop for Secret {
    fn drop(&mut self) {
        // Weak references may keep the backing allocation around.
        zeroize::Zeroize::zeroize(&mut self.0);
    }
}

impl Secret {
    /// Supply independent cryptographic randomness, unrelated to the window ID.
    pub fn new(bytes: Key) -> Self {
        Self(bytes)
    }
}

enum Source {
    Device(Arc<Secret>),
    // A parked leg must never extend the window secret's lifetime.
    Window(std::sync::Weak<Secret>),
}

struct Attempt {
    version: Version,
    window: Id,
    secret: Source,
    cb: Key,
    home_key: Zeroizing<Key>,
    tag: Key,
}

fn device(version: Version, secret: &Secret, cb: &Key) -> Option<(Hmac<Sha256>, Zeroizing<Key>)> {
    let root = Hkdf::<Sha256>::new(Some(b"solstone/spl/pair/v2"), &secret.0);
    let device = Zeroizing::new(expand(&root, &[b"device"])?);
    let home = Zeroizing::new(expand(&root, &[b"home"])?);
    Some((
        proof::mac(
            &device,
            &[b"solstone/spl/pair/device/v2", &[version as u8], cb],
        )?,
        home,
    ))
}

impl Attempt {
    fn signed(&self) -> Option<Vec<u8>> {
        fields(&[b"solstone/spl/pair/ident/v2", &self.cb, &self.window])
    }

    fn tag_home(&self, hash: &Key) -> Option<Hmac<Sha256>> {
        proof::mac(
            &self.home_key,
            &[b"solstone/spl/pair/home/v2", &self.cb, &self.tag, hash],
        )
    }

    fn transcript(self, id: Id, hash: Key) -> Transcript {
        Transcript {
            secret: self.secret,
            id,
            tag: self.tag,
            hash,
            cb: self.cb,
        }
    }
}

/// Home-side proof of the pairing secret on this channel. The journal
/// must claim the volatile window before signing or performing issuance.
pub struct Hello(Attempt);

impl Hello {
    /// Verify the exact HELLO before claiming a window. Close silently on failure.
    pub fn verify(
        version: Version,
        window: Id,
        secret: &Arc<Secret>,
        cb: Key,
        wire: &[u8],
    ) -> Option<Self> {
        let [0x11, body @ ..] = wire else {
            return None;
        };
        let (received, tag) = body.split_at_checked(16)?;
        if received != window {
            return None;
        }
        let (mac, home_key) = device(version, secret, &cb)?;
        mac.verify_slice(tag).ok()?;
        Some(Self(Attempt {
            version,
            window,
            secret: Source::Window(Arc::downgrade(secret)),
            cb,
            home_key,
            tag: tag.try_into().ok()?,
        }))
    }

    /// Sign these exact bytes once with the journal's P-256 SHA-256 signer.
    pub fn identity_input(&self) -> Option<Vec<u8>> {
        self.0.signed()
    }

    /// Encode the home response. The caller supplies validated DER and relay data.
    pub fn respond(
        self,
        id: Id,
        ca: &[u8],
        signature: &[u8],
        bundle: &[u8],
    ) -> Option<(Vec<u8>, Transcript)> {
        if ca.is_empty()
            || signature.is_empty()
            || (bundle.is_empty() && self.0.version == Version::Relay)
        {
            return None;
        }
        let mut body = id.to_vec();
        body.extend(fields(&[ca, signature, bundle])?);
        let mut frame = vec![0x12];
        frame.extend(fields(&[&body])?);
        let hash = sha256(&body);
        frame.extend(self.0.tag_home(&hash)?.finalize().into_bytes());
        Some((frame, self.0.transcript(id, hash)))
    }
}

/// Device-side HELLO waiting for a single home response.
pub struct Pending(Attempt);

impl Pending {
    /// Begin on a new inner connection after the trusted local policy and TLS checks.
    pub fn begin(
        version: Version,
        window: Id,
        secret: Arc<Secret>,
        cb: Key,
    ) -> Option<(Self, [u8; 49])> {
        let (mac, home_key) = device(version, &secret, &cb)?;
        let tag: Key = mac.finalize().into_bytes().into();
        let mut hello = [0x11; 49];
        hello[1..17].copy_from_slice(&window);
        hello[17..].copy_from_slice(&tag);
        Some((
            Self(Attempt {
                version,
                window,
                secret: Source::Device(secret),
                cb,
                home_key,
                tag,
            }),
            hello,
        ))
    }

    /// Check the outer frame and full tag before decoding any body field.
    /// A valid MAC alone does not establish the journal's identity.
    pub fn verify_home(self, wire: &[u8]) -> Option<Home<'_>> {
        let mut outer = wire.strip_prefix(&[0x12])?;
        let body = take(&mut outer)?;
        let hash = sha256(body);
        self.0.tag_home(&hash)?.verify_slice(outer).ok()?;
        let (id, mut rest) = body.split_at_checked(16)?;
        let ca = take(&mut rest)?;
        let signature = take(&mut rest)?;
        let bundle = take(&mut rest)?;
        if !rest.is_empty()
            || ca.is_empty()
            || signature.is_empty()
            || (self.0.version == Version::Relay && bundle.is_empty())
        {
            return None;
        }
        Some(Home {
            ca,
            signature,
            bundle,
            identity_input: self.0.signed()?,
            transcript: self.0.transcript(id.try_into().ok()?, hash),
        })
    }
}

fn take<'a>(input: &mut &'a [u8]) -> Option<&'a [u8]> {
    let (length, tail) = input.split_at_checked(2)?;
    let (field, rest) =
        tail.split_at_checked(u16::from_be_bytes(length.try_into().ok()?) as usize)?;
    *input = rest;
    Some(field)
}

/// Authenticated envelope. Check all inner fields before continuing.
pub struct Home<'a> {
    /// Verify the original CA certificate and derive jid locally.
    pub ca: &'a [u8],
    /// Verify the strict DER signature using the CA key.
    pub signature: &'a [u8],
    /// Validate the entire bundle and origin if present.
    pub bundle: &'a [u8],
    /// The message for one SHA-256 signature verification.
    pub identity_input: Vec<u8>,
    /// Continue on this leg only after validation.
    pub transcript: Transcript,
}

/// Body and device proof tied to one inner TLS handshake.
pub struct Transcript {
    secret: Source,
    id: Id,
    tag: Key,
    hash: Key,
    cb: Key,
}

/// Unconfirmed credentials. Must not be used for traffic before local approval.
pub struct Staged {
    /// Store both parents securely on the device before sending COMMIT.
    pub parents: Parents,
    /// Entire binary request body for the bound commit POST.
    pub commit: [u8; 33],
}

/// Home-side uncommitted material. Never persist this as an authorized device.
pub struct AwaitCommit {
    parents: Parents,
    mac: Hmac<Sha256>,
}

impl AwaitCommit {
    /// Authenticate the entire commit request before persisting a provisional row.
    pub fn verify(self, wire: &[u8]) -> Option<Parents> {
        self.mac.verify_slice(wire.strip_prefix(&[0x13])?).ok()?;
        Some(self.parents)
    }
}

impl Transcript {
    /// Home-issued generation handle.
    pub fn id(&self) -> Id {
        self.id
    }

    fn derive(
        self,
        jid: Id,
        csr: &[u8],
        leaf: &[u8],
        export: impl FnOnce(&[u8], &Key) -> Option<Key>,
    ) -> Option<AwaitCommit> {
        if csr.is_empty() || leaf.is_empty() {
            return None;
        }
        let context = sha256(&fields(&[&self.tag, &self.hash, csr])?);
        let ekdf = export(b"EXPERIMENTAL-solstone-spl-kdf-v2", &context)?;
        let secret = match self.secret {
            Source::Device(key) => key,
            Source::Window(weak) => weak.upgrade()?,
        };
        let (prk, _) = Hkdf::<Sha256>::extract(Some(&ekdf), &secret.0);
        let parents = Parents::derive(&prk.into(), &jid, &self.id, &sha256(leaf))?;
        let device = proof::expand(&parents.dev, b"solstone/spl/d2h/v2")?;
        let mac = proof::mac(&device, &[b"solstone/spl/commit/v2", &self.cb])?;
        Some(AwaitCommit { parents, mac })
    }

    /// The home must have verified the CSR and excluded the issued cid from
    /// legacy. Export on the original TLS owner using the supplied context.
    pub fn issued(
        self,
        jid: Id,
        csr: &[u8],
        leaf: &[u8],
        export: impl FnOnce(&[u8], &Key) -> Option<Key>,
    ) -> Option<AwaitCommit> {
        self.derive(jid, csr, leaf, export)
    }

    /// The device must first verify the journal identity, bundle and issued
    /// leaf. Export only on the original TLS owner. Stage before sending.
    pub fn stage(
        self,
        jid: Id,
        csr: &[u8],
        leaf: &[u8],
        export: impl FnOnce(&[u8], &Key) -> Option<Key>,
    ) -> Option<Staged> {
        let AwaitCommit { parents, mac } = self.derive(jid, csr, leaf, export)?;
        let mut commit = [0x13; 33];
        commit[1..].copy_from_slice(&mac.finalize().into_bytes());
        Some(Staged { parents, commit })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_correct_tag_cannot_authorize_an_empty_relay_bundle() -> Result<(), &'static str> {
        let (pending, _) = Pending::begin(
            Version::Relay,
            [2; 16],
            Arc::new(Secret::new([1; 32])),
            [3; 32],
        )
        .ok_or("hello")?;
        let mut body = vec![4; 16];
        body.extend(fields(&[b"ca", b"sig", b""]).ok_or("body")?);
        let mut frame = vec![0x12];
        frame.extend(fields(&[&body]).ok_or("outer")?);
        frame.extend(
            pending
                .0
                .tag_home(&sha256(&body))
                .ok_or("tag")?
                .finalize()
                .into_bytes(),
        );
        assert!(pending.verify_home(&frame).is_none());
        Ok(())
    }
}
