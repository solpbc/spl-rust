// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 sol pbc

//! Journal signing identity, independent of the inner transport key.
use rustls::pki_types::{CertificateDer, SubjectPublicKeyInfoDer};
use spl_core::{
    ca,
    relay_window::{canonical_spki, jid_bytes_from_spki, jid_from_spki},
};
use webpki::{EndEntityCert, RawPublicKeyEntity, aws_lc_rs::ECDSA_P256_SHA256 as ALG};

pub(super) struct Journal {
    pub(super) jid: [u8; 16],
    pub(super) text: String,
    subject: Vec<u8>,
    key: SubjectPublicKeyInfoDer<'static>,
}

impl Journal {
    pub(super) fn from_ca(der: &[u8]) -> Option<Self> {
        let original = ca::extract_spki_der(der).ok()?;
        let key = canonical_spki(&original).ok()?;
        let cert = CertificateDer::from(der);
        let parsed = EndEntityCert::try_from(&cert).ok()?;
        if parsed.subject() != parsed.issuer()
            || parsed.subject_public_key_info().as_ref() != original
        {
            return None;
        }
        let journal = Self {
            jid: jid_bytes_from_spki(&key).ok()?,
            text: jid_from_spki(&key).ok()?,
            subject: parsed.subject().to_vec(),
            key: key.into(),
        };
        journal.check_signature(der)?;
        Some(journal)
    }
    pub(super) fn verify(&self, input: &[u8], signature: &[u8]) -> Option<()> {
        RawPublicKeyEntity::try_from(&self.key)
            .ok()?
            .verify_signature(ALG, input, signature)
            .ok()
    }
    fn check_signature(&self, der: &[u8]) -> Option<()> {
        use webpki::aws_lc_rs::{ECDSA_P256_SHA384, ECDSA_P256_SHA512};
        let declared = ca::signature_algorithm(der).ok()?;
        let alg = [ALG, ECDSA_P256_SHA384, ECDSA_P256_SHA512]
            .into_iter()
            .find(|a| a.signature_alg_id().as_ref() == declared)?;
        let (tbs, sig) = ca::extract_tbs_and_signature(der).ok()?;
        RawPublicKeyEntity::try_from(&self.key)
            .ok()?
            .verify_signature(alg, &tbs, &sig)
            .ok()
    }
    pub(super) fn check_leaf(&self, spki: &[u8], der: &[u8]) -> Option<()> {
        let cert = CertificateDer::from(der);
        let leaf = EndEntityCert::try_from(&cert).ok()?;
        if leaf.issuer() != self.subject || leaf.subject_public_key_info().as_ref() != spki {
            return None;
        }
        self.check_signature(der)
    }
}

fn within_pairing_bounds(ca_der: &[u8], leaf: &[u8], device_spki: &[u8]) -> bool {
    [ca_der, leaf, device_spki]
        .iter()
        .all(|field| u16::try_from(field.len()).is_ok())
}

/// Recompute the local comparison mark from a reopened pairing on a blocking worker.
/// The caller supplies the original device key's SPKI and holds responsibility
/// for binding the display and its answer to the same storage revision.
/// This checks public identity only. It cannot approve a pairing or admit traffic.
pub fn staged_mark(
    ca_der: &[u8],
    leaf: &[u8],
    device_spki: &[u8],
    expected_jid: &str,
    leaf_digest: &[u8; 32],
) -> Option<spl_core::mark::Mark> {
    if !within_pairing_bounds(ca_der, leaf, device_spki) || ca::sha256(leaf) != *leaf_digest {
        return None;
    }
    let journal = Journal::from_ca(ca_der)?;
    if journal.text != expected_jid
        || canonical_spki(device_spki).ok()?.as_slice() == journal.key.as_ref()
    {
        return None;
    }
    journal.check_leaf(device_spki, leaf)?;
    spl_core::mark::mark_from_jid(&journal.text).ok()
}

#[test]
fn pairing_sizes_are_checked_before_hashing_or_der_parsing() {
    let over = vec![0; 65536];
    let max = &over[..65535];
    assert!(within_pairing_bounds(max, max, max));
    assert!(!within_pairing_bounds(&over, max, max));
    assert!(!within_pairing_bounds(max, &over, max));
    assert!(!within_pairing_bounds(max, max, &over));
}
