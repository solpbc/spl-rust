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
