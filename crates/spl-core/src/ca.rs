// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 sol pbc

//! CA-fingerprint pinning logic.
//!
//! Fingerprint matching locates a candidate trust anchor; it does not validate
//! a certificate chain. The consuming TLS verifier must also validate the peer
//! leaf's certificate signature against that anchor and verify possession of
//! the leaf's private key during the handshake.

use sha2::{Digest, Sha256};
use thiserror::Error;

const OID_EC_PUBLIC_KEY: &[u8] = &[0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
const OID_PRIME256V1: &[u8] = &[0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];

/// Errors produced while extracting fields from certificate DER.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum CaError {
    /// The input is not the expected bounded DER structure.
    #[error("malformed certificate DER")]
    MalformedDer,
}

#[derive(Clone, Copy)]
struct DerElement {
    full_start: usize,
    content_start: usize,
    full_end: usize,
}

impl DerElement {
    fn full<'a>(&self, input: &'a [u8]) -> &'a [u8] {
        &input[self.full_start..self.full_end]
    }

    fn content<'a>(&self, input: &'a [u8]) -> &'a [u8] {
        &input[self.content_start..self.full_end]
    }
}

fn expect_element(input: &[u8], tag: u8) -> Result<DerElement, CaError> {
    let mut pos = 0;
    let elem = read_element(input, &mut pos, tag)?;
    if pos == input.len() {
        Ok(elem)
    } else {
        Err(CaError::MalformedDer)
    }
}

fn skip_any(input: &[u8], pos: &mut usize) -> Result<(), CaError> {
    read_element_any(input, pos).map(|_| ())
}

fn read_element(input: &[u8], pos: &mut usize, tag: u8) -> Result<DerElement, CaError> {
    let elem = read_element_any(input, pos)?;
    if input[elem.full_start] == tag {
        Ok(elem)
    } else {
        Err(CaError::MalformedDer)
    }
}

fn read_element_any(input: &[u8], pos: &mut usize) -> Result<DerElement, CaError> {
    let full_start = *pos;
    let tag = *input.get(*pos).ok_or(CaError::MalformedDer)?;
    *pos += 1;
    if tag & 0x1f == 0x1f {
        return Err(CaError::MalformedDer);
    }

    let first_len = *input.get(*pos).ok_or(CaError::MalformedDer)?;
    *pos += 1;
    let len = if first_len & 0x80 == 0 {
        first_len as usize
    } else {
        let count = (first_len & 0x7f) as usize;
        if count == 0 || count > 4 {
            return Err(CaError::MalformedDer);
        }
        let mut len = 0usize;
        for _ in 0..count {
            len = (len << 8) | (*input.get(*pos).ok_or(CaError::MalformedDer)? as usize);
            *pos += 1;
        }
        len
    };

    let content_start = *pos;
    let full_end = content_start
        .checked_add(len)
        .ok_or(CaError::MalformedDer)?;
    if full_end > input.len() {
        return Err(CaError::MalformedDer);
    }
    *pos = full_end;
    Ok(DerElement {
        full_start,
        content_start,
        full_end,
    })
}

/// SHA-256 of `bytes` as lowercase hex.
#[expect(
    clippy::format_push_string,
    reason = "the fixed two-digit digest format is clearest at the append site"
)]
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

/// Raw SHA-256 digest of `bytes`.
pub fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

/// Encode `der` bytes as standard 64-character-wrapped PEM with `label`.
pub fn encode_pem(label: &str, der: &[u8]) -> String {
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    let encoded = STANDARD.encode(der);
    let mut pem = String::with_capacity(label.len() * 2 + encoded.len() + encoded.len() / 64 + 34);
    pem.push_str("-----BEGIN ");
    pem.push_str(label);
    pem.push_str("-----\n");
    let mut rest = encoded.as_str();
    while let Some((head, tail)) = rest.split_at_checked(64) {
        pem.push_str(head);
        pem.push('\n');
        rest = tail;
    }
    if !rest.is_empty() {
        pem.push_str(rest);
        pem.push('\n');
    }
    pem.push_str("-----END ");
    pem.push_str(label);
    pem.push_str("-----\n");
    pem
}

/// Extract the complete `SubjectPublicKeyInfo` DER element from an X.509
/// certificate DER blob.
///
/// # Errors
///
/// Returns [`CaError::MalformedDer`] when the certificate structure is
/// truncated, malformed, or missing the expected fields.
pub fn extract_spki_der(cert_der: &[u8]) -> Result<Vec<u8>, CaError> {
    let cert = expect_element(cert_der, 0x30)?;
    let mut cert_pos = cert.content_start;
    let tbs = read_element(cert_der, &mut cert_pos, 0x30)?;
    let mut tbs_pos = tbs.content_start;
    if cert_der.get(tbs_pos) == Some(&0xa0) {
        skip_any(cert_der, &mut tbs_pos)?;
    }
    read_element(cert_der, &mut tbs_pos, 0x02)?; // serialNumber
    read_element(cert_der, &mut tbs_pos, 0x30)?; // signature
    read_element(cert_der, &mut tbs_pos, 0x30)?; // issuer
    read_element(cert_der, &mut tbs_pos, 0x30)?; // validity
    read_element(cert_der, &mut tbs_pos, 0x30)?; // subject
    let spki = read_element(cert_der, &mut tbs_pos, 0x30)?;
    Ok(spki.full(cert_der).to_vec())
}

/// Read the exact SPKI field of a staged PKCS#10 request for comparison
/// with the issued leaf. Does not establish possession or verify the CSR.
///
/// # Errors
/// Refuses truncated or malformed enclosing sequences or missing fields.
pub fn csr_spki(csr: &[u8]) -> Result<&[u8], CaError> {
    let mut pos = expect_element(csr, 0x30)?.content_start;
    let info = read_element(csr, &mut pos, 0x30)?.content(csr);
    let mut field = 0;
    read_element(info, &mut field, 0x02)?;
    read_element(info, &mut field, 0x30)?;
    Ok(read_element(info, &mut field, 0x30)?.full(info))
}

/// True if `spki_der` names EC P-256 in its `AlgorithmIdentifier`.
///
/// This checks only the algorithm and curve OIDs. It does not read the public-key
/// BIT STRING or validate its point, so it is not sufficient for journal identity
/// derivation.
#[expect(
    clippy::similar_names,
    reason = "alg_id, alg_oid, and curve_oid mirror the nested DER fields"
)]
pub fn is_ec_p256_spki(spki_der: &[u8]) -> bool {
    let Ok(spki) = expect_element(spki_der, 0x30) else {
        return false;
    };
    let mut spki_pos = spki.content_start;
    let Ok(alg_id) = read_element(spki_der, &mut spki_pos, 0x30) else {
        return false;
    };
    let mut alg_pos = alg_id.content_start;
    let Ok(alg_oid) = read_element(spki_der, &mut alg_pos, 0x06) else {
        return false;
    };
    let Ok(curve_oid) = read_element(spki_der, &mut alg_pos, 0x06) else {
        return false;
    };
    alg_pos == alg_id.full_end
        && alg_oid.full(spki_der) == OID_EC_PUBLIC_KEY
        && curve_oid.full(spki_der) == OID_PRIME256V1
}

/// Return the DER content of the outer signature algorithm identifier.
///
/// # Errors
/// Returns [`CaError::MalformedDer`] if either sequence is missing.
pub fn signature_algorithm(cert_der: &[u8]) -> Result<&[u8], CaError> {
    let mut pos = expect_element(cert_der, 0x30)?.content_start;
    read_element(cert_der, &mut pos, 0x30)?;
    Ok(read_element(cert_der, &mut pos, 0x30)?.content(cert_der))
}

/// Extract the full TBS certificate DER element and certificate signature bytes
/// from an X.509 certificate DER blob.
///
/// # Errors
///
/// Returns [`CaError::MalformedDer`] when the certificate structure or the
/// signature bit string is malformed.
pub fn extract_tbs_and_signature(cert_der: &[u8]) -> Result<(Vec<u8>, Vec<u8>), CaError> {
    let cert = expect_element(cert_der, 0x30)?;
    let mut pos = cert.content_start;
    let tbs = read_element(cert_der, &mut pos, 0x30)?;
    read_element(cert_der, &mut pos, 0x30)?; // signatureAlgorithm
    let signature = read_element(cert_der, &mut pos, 0x03)?;
    let signature_content = signature.content(cert_der);
    if signature_content.first() != Some(&0) {
        return Err(CaError::MalformedDer);
    }
    if pos != cert.full_end {
        return Err(CaError::MalformedDer);
    }
    Ok((tbs.full(cert_der).to_vec(), signature_content[1..].to_vec()))
}

/// True if `SHA-256(cert_der)` starts with `prefix`. A non-empty prefix longer
/// than the digest can never match (fail-closed).
pub fn cert_matches_prefix(cert_der: &[u8], prefix: &[u8]) -> bool {
    if prefix.is_empty() || prefix.len() > 32 {
        return false;
    }
    sha256(cert_der)[..prefix.len()] == *prefix
}

/// True if any cert in the presented chain matches the pinned `prefix`.
pub fn chain_matches_prefix(chain: &[Vec<u8>], prefix: &[u8]) -> bool {
    chain.iter().any(|cert| cert_matches_prefix(cert, prefix))
}

/// True if `SHA-256(SPKI DER)` starts with `prefix`. Fails closed on malformed
/// certificates, empty prefixes, and overlong prefixes.
pub fn spki_matches_prefix(cert_der: &[u8], prefix: &[u8]) -> bool {
    if prefix.is_empty() || prefix.len() > 32 {
        return false;
    }
    let Ok(spki) = extract_spki_der(cert_der) else {
        return false;
    };
    sha256(&spki)[..prefix.len()] == *prefix
}

/// True if any cert in the presented chain has an SPKI matching `prefix`.
pub fn chain_spki_matches_prefix(chain: &[Vec<u8>], prefix: &[u8]) -> bool {
    chain.iter().any(|cert| spki_matches_prefix(cert, prefix))
}

#[cfg(test)]
mod tests {
    use super::*;

    // Public-only synthetic test vectors. The corresponding private keys were
    // discarded after offline generation.
    const TEST_CERT_A_DER: &[u8] = &[
        0x30, 0x82, 0x01, 0x98, 0x30, 0x82, 0x01, 0x3f, 0xa0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x14,
        0x69, 0x46, 0xc4, 0x28, 0xdd, 0x61, 0xdf, 0xd9, 0xe6, 0xda, 0xbe, 0x6b, 0xd9, 0xd3, 0x1d,
        0xe6, 0xd3, 0x9c, 0x00, 0xd3, 0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04,
        0x03, 0x02, 0x30, 0x22, 0x31, 0x20, 0x30, 0x1e, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x17,
        0x73, 0x70, 0x6c, 0x2e, 0x6c, 0x6f, 0x63, 0x61, 0x6c, 0x20, 0x74, 0x65, 0x73, 0x74, 0x20,
        0x76, 0x65, 0x63, 0x74, 0x6f, 0x72, 0x20, 0x41, 0x30, 0x1e, 0x17, 0x0d, 0x32, 0x36, 0x30,
        0x37, 0x32, 0x30, 0x30, 0x31, 0x34, 0x32, 0x32, 0x35, 0x5a, 0x17, 0x0d, 0x33, 0x36, 0x30,
        0x37, 0x31, 0x37, 0x30, 0x31, 0x34, 0x32, 0x32, 0x35, 0x5a, 0x30, 0x22, 0x31, 0x20, 0x30,
        0x1e, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x17, 0x73, 0x70, 0x6c, 0x2e, 0x6c, 0x6f, 0x63,
        0x61, 0x6c, 0x20, 0x74, 0x65, 0x73, 0x74, 0x20, 0x76, 0x65, 0x63, 0x74, 0x6f, 0x72, 0x20,
        0x41, 0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06,
        0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04, 0xc5, 0xe5,
        0xc7, 0xa5, 0x65, 0x33, 0xaf, 0xab, 0x20, 0x02, 0xc0, 0x86, 0xf7, 0x7c, 0x77, 0x94, 0x73,
        0xab, 0x9c, 0x75, 0xc4, 0xd9, 0x41, 0xa8, 0x08, 0x62, 0xbf, 0xa1, 0xd7, 0xe7, 0x89, 0xf9,
        0x80, 0x77, 0x1e, 0x34, 0x16, 0xee, 0xdf, 0x4f, 0x7b, 0x80, 0x58, 0xdd, 0x95, 0x2b, 0x11,
        0xff, 0x91, 0x87, 0x86, 0x72, 0x66, 0x1c, 0xd0, 0x4a, 0x37, 0x5d, 0x8a, 0x24, 0x8b, 0xb8,
        0xfc, 0x1c, 0xa3, 0x53, 0x30, 0x51, 0x30, 0x1d, 0x06, 0x03, 0x55, 0x1d, 0x0e, 0x04, 0x16,
        0x04, 0x14, 0x36, 0xac, 0x13, 0xef, 0x6b, 0xa5, 0x36, 0x90, 0xf5, 0x85, 0x22, 0x0c, 0x4d,
        0xae, 0x6f, 0xba, 0x6f, 0x4d, 0x4f, 0x26, 0x30, 0x1f, 0x06, 0x03, 0x55, 0x1d, 0x23, 0x04,
        0x18, 0x30, 0x16, 0x80, 0x14, 0x36, 0xac, 0x13, 0xef, 0x6b, 0xa5, 0x36, 0x90, 0xf5, 0x85,
        0x22, 0x0c, 0x4d, 0xae, 0x6f, 0xba, 0x6f, 0x4d, 0x4f, 0x26, 0x30, 0x0f, 0x06, 0x03, 0x55,
        0x1d, 0x13, 0x01, 0x01, 0xff, 0x04, 0x05, 0x30, 0x03, 0x01, 0x01, 0xff, 0x30, 0x0a, 0x06,
        0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02, 0x03, 0x47, 0x00, 0x30, 0x44, 0x02,
        0x20, 0x0f, 0x65, 0xf6, 0x5e, 0xe4, 0x3e, 0x3f, 0xcd, 0xfa, 0xac, 0x81, 0x09, 0x4f, 0x75,
        0xe8, 0x27, 0x1c, 0x72, 0x06, 0xfb, 0x04, 0x2e, 0x0c, 0xfe, 0x71, 0x16, 0x3a, 0x22, 0xbc,
        0xb7, 0x41, 0x7c, 0x02, 0x20, 0x10, 0x8e, 0x8e, 0xb6, 0xdb, 0x6d, 0x81, 0xb0, 0x1e, 0x48,
        0xa9, 0x6d, 0xe6, 0x61, 0x42, 0xf6, 0xd6, 0x2a, 0xdb, 0xe6, 0x1e, 0x61, 0xd5, 0x71, 0x57,
        0x2a, 0x65, 0x85, 0x11, 0x09, 0x51, 0xe1,
    ];
    const TEST_SPKI_A_DER: &[u8] = &[
        0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08,
        0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04, 0xc5, 0xe5, 0xc7,
        0xa5, 0x65, 0x33, 0xaf, 0xab, 0x20, 0x02, 0xc0, 0x86, 0xf7, 0x7c, 0x77, 0x94, 0x73, 0xab,
        0x9c, 0x75, 0xc4, 0xd9, 0x41, 0xa8, 0x08, 0x62, 0xbf, 0xa1, 0xd7, 0xe7, 0x89, 0xf9, 0x80,
        0x77, 0x1e, 0x34, 0x16, 0xee, 0xdf, 0x4f, 0x7b, 0x80, 0x58, 0xdd, 0x95, 0x2b, 0x11, 0xff,
        0x91, 0x87, 0x86, 0x72, 0x66, 0x1c, 0xd0, 0x4a, 0x37, 0x5d, 0x8a, 0x24, 0x8b, 0xb8, 0xfc,
        0x1c,
    ];
    const TEST_CERT_B_DER: &[u8] = &[
        0x30, 0x82, 0x01, 0x99, 0x30, 0x82, 0x01, 0x3f, 0xa0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x14,
        0x21, 0x26, 0x17, 0xf6, 0x26, 0x4e, 0xeb, 0x8c, 0xcc, 0x74, 0x93, 0x3f, 0xa2, 0x76, 0x76,
        0xcf, 0x8b, 0x86, 0xdf, 0x21, 0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04,
        0x03, 0x02, 0x30, 0x22, 0x31, 0x20, 0x30, 0x1e, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x17,
        0x73, 0x70, 0x6c, 0x2e, 0x6c, 0x6f, 0x63, 0x61, 0x6c, 0x20, 0x74, 0x65, 0x73, 0x74, 0x20,
        0x76, 0x65, 0x63, 0x74, 0x6f, 0x72, 0x20, 0x42, 0x30, 0x1e, 0x17, 0x0d, 0x32, 0x36, 0x30,
        0x37, 0x32, 0x30, 0x30, 0x31, 0x34, 0x32, 0x32, 0x35, 0x5a, 0x17, 0x0d, 0x33, 0x36, 0x30,
        0x37, 0x31, 0x37, 0x30, 0x31, 0x34, 0x32, 0x32, 0x35, 0x5a, 0x30, 0x22, 0x31, 0x20, 0x30,
        0x1e, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x17, 0x73, 0x70, 0x6c, 0x2e, 0x6c, 0x6f, 0x63,
        0x61, 0x6c, 0x20, 0x74, 0x65, 0x73, 0x74, 0x20, 0x76, 0x65, 0x63, 0x74, 0x6f, 0x72, 0x20,
        0x42, 0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06,
        0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04, 0x6f, 0x93,
        0x28, 0xce, 0xb3, 0x83, 0x9f, 0x24, 0xaf, 0x36, 0x8c, 0x11, 0xb3, 0x35, 0x87, 0x69, 0x16,
        0x33, 0xe4, 0x4c, 0x51, 0x12, 0xac, 0x8f, 0x6e, 0xd4, 0x07, 0xeb, 0xe5, 0x17, 0xed, 0x0f,
        0x38, 0xfc, 0x3c, 0xf1, 0x3f, 0x1f, 0x12, 0x03, 0x74, 0x04, 0xe8, 0x9b, 0xec, 0x73, 0xbf,
        0x0a, 0x22, 0x2a, 0x74, 0x32, 0xa8, 0x50, 0x2f, 0x69, 0x09, 0x29, 0x1c, 0x21, 0x72, 0xb8,
        0xfe, 0x2c, 0xa3, 0x53, 0x30, 0x51, 0x30, 0x1d, 0x06, 0x03, 0x55, 0x1d, 0x0e, 0x04, 0x16,
        0x04, 0x14, 0x16, 0xc0, 0x7f, 0x09, 0x3b, 0x76, 0xa7, 0xf2, 0x24, 0xda, 0xfd, 0x00, 0xfc,
        0xb9, 0x12, 0xe2, 0xbc, 0x15, 0x44, 0x80, 0x30, 0x1f, 0x06, 0x03, 0x55, 0x1d, 0x23, 0x04,
        0x18, 0x30, 0x16, 0x80, 0x14, 0x16, 0xc0, 0x7f, 0x09, 0x3b, 0x76, 0xa7, 0xf2, 0x24, 0xda,
        0xfd, 0x00, 0xfc, 0xb9, 0x12, 0xe2, 0xbc, 0x15, 0x44, 0x80, 0x30, 0x0f, 0x06, 0x03, 0x55,
        0x1d, 0x13, 0x01, 0x01, 0xff, 0x04, 0x05, 0x30, 0x03, 0x01, 0x01, 0xff, 0x30, 0x0a, 0x06,
        0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02, 0x03, 0x48, 0x00, 0x30, 0x45, 0x02,
        0x20, 0x5d, 0x74, 0xf5, 0xc5, 0xa5, 0x17, 0x2c, 0x07, 0x20, 0x6b, 0x8b, 0xdf, 0x42, 0x1d,
        0xe3, 0xe3, 0x82, 0x3b, 0xab, 0xba, 0xaa, 0x6d, 0x11, 0xb7, 0xe7, 0x08, 0xd1, 0xd0, 0x06,
        0x61, 0x47, 0xdf, 0x02, 0x21, 0x00, 0xfe, 0x96, 0xac, 0xc1, 0xb8, 0xe8, 0x12, 0x59, 0xee,
        0x26, 0x1e, 0xb2, 0x2d, 0x41, 0xea, 0xdd, 0x6f, 0xbc, 0x3d, 0x37, 0x72, 0xf6, 0x43, 0xa3,
        0xcb, 0x01, 0xa3, 0x96, 0x91, 0x30, 0x81, 0x07,
    ];
    const TEST_SPKI_B_DER: &[u8] = &[
        0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08,
        0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04, 0x6f, 0x93, 0x28,
        0xce, 0xb3, 0x83, 0x9f, 0x24, 0xaf, 0x36, 0x8c, 0x11, 0xb3, 0x35, 0x87, 0x69, 0x16, 0x33,
        0xe4, 0x4c, 0x51, 0x12, 0xac, 0x8f, 0x6e, 0xd4, 0x07, 0xeb, 0xe5, 0x17, 0xed, 0x0f, 0x38,
        0xfc, 0x3c, 0xf1, 0x3f, 0x1f, 0x12, 0x03, 0x74, 0x04, 0xe8, 0x9b, 0xec, 0x73, 0xbf, 0x0a,
        0x22, 0x2a, 0x74, 0x32, 0xa8, 0x50, 0x2f, 0x69, 0x09, 0x29, 0x1c, 0x21, 0x72, 0xb8, 0xfe,
        0x2c,
    ];

    const TRUNCATED_CERT_DER: &[u8] = &[0x30, 0x03, 0x30, 0x01];
    const CERT_WITH_TRAILING_DATA: &[u8] =
        &[0x30, 0x07, 0x30, 0x00, 0x30, 0x00, 0x03, 0x01, 0x00, 0x00];
    const CERT_WITH_BAD_SIGNATURE_BIT_STRING: &[u8] =
        &[0x30, 0x07, 0x30, 0x00, 0x30, 0x00, 0x03, 0x01, 0x01];

    #[test]
    fn sha256_hex_is_known_vector() {
        // SHA-256("") well-known digest.
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn cert_matches_its_own_prefix() {
        let cert = b"fake-cert-der-bytes";
        let full = sha256(cert);
        assert!(cert_matches_prefix(cert, &full[..16]));
        assert!(cert_matches_prefix(cert, &full)); // full digest matches too
    }

    #[test]
    fn wrong_prefix_does_not_match() {
        let cert = b"fake-cert-der-bytes";
        assert!(!cert_matches_prefix(cert, &[0x00; 16]));
    }

    #[test]
    fn empty_or_overlong_prefix_fails_closed() {
        let cert = b"x";
        assert!(!cert_matches_prefix(cert, &[]));
        assert!(!cert_matches_prefix(cert, &[0u8; 33]));
    }

    #[test]
    fn chain_match_finds_ca_among_leaves() {
        let leaf = b"leaf".to_vec();
        let ca = b"ca-cert".to_vec();
        let prefix = sha256(&ca)[..16].to_vec();
        let chain = vec![leaf, ca];
        assert!(chain_matches_prefix(&chain, &prefix));
    }

    #[test]
    fn extracts_spki_from_real_certificate() {
        for (cert, expected_spki) in [
            (TEST_CERT_A_DER, TEST_SPKI_A_DER),
            (TEST_CERT_B_DER, TEST_SPKI_B_DER),
        ] {
            assert_eq!(extract_spki_der(cert).unwrap(), expected_spki);
        }
    }

    #[test]
    fn recognizes_ec_p256_spki() {
        assert!(is_ec_p256_spki(TEST_SPKI_A_DER));
        assert!(is_ec_p256_spki(TEST_SPKI_B_DER));
    }

    #[test]
    fn ec_p256_spki_gate_fails_closed_on_junk() {
        assert!(!is_ec_p256_spki(b"not der"));
        assert!(!is_ec_p256_spki(&[0x30, 0x59]));
    }

    #[test]
    fn spki_matches_its_own_prefix() {
        for (cert, spki) in [
            (TEST_CERT_A_DER, TEST_SPKI_A_DER),
            (TEST_CERT_B_DER, TEST_SPKI_B_DER),
        ] {
            let prefix = sha256(spki)[..16].to_vec();
            assert!(spki_matches_prefix(cert, &prefix));
            assert!(chain_spki_matches_prefix(&[cert.to_vec()], &prefix));
        }
    }

    #[test]
    fn spki_wrong_prefix_does_not_match() {
        assert!(!spki_matches_prefix(TEST_CERT_A_DER, &[0x00; 16]));
    }

    #[test]
    fn spki_empty_or_overlong_prefix_fails_closed() {
        assert!(!spki_matches_prefix(TEST_CERT_A_DER, &[]));
        assert!(!spki_matches_prefix(TEST_CERT_A_DER, &[0u8; 33]));
    }

    #[test]
    fn direct_and_spki_pins_do_not_cross_match() {
        for (cert, spki) in [
            (TEST_CERT_A_DER, TEST_SPKI_A_DER),
            (TEST_CERT_B_DER, TEST_SPKI_B_DER),
        ] {
            let cert_der_prefix = sha256(cert)[..16].to_vec();
            let spki_prefix = sha256(spki)[..16].to_vec();
            assert!(!cert_matches_prefix(cert, &spki_prefix));
            assert!(!spki_matches_prefix(cert, &cert_der_prefix));
        }
    }

    #[test]
    fn extracts_tbs_and_signature_from_real_certificate() {
        for cert in [TEST_CERT_A_DER, TEST_CERT_B_DER] {
            let (tbs, signature) = extract_tbs_and_signature(cert).unwrap();
            assert_eq!(tbs.first(), Some(&0x30));
            assert!(!signature.is_empty());
        }
    }

    #[test]
    fn distinct_static_vectors_do_not_cross_match() {
        let cert_a_prefix = sha256(TEST_CERT_A_DER);
        let cert_b_prefix = sha256(TEST_CERT_B_DER);
        assert!(!cert_matches_prefix(TEST_CERT_A_DER, &cert_b_prefix[..16]));
        assert!(!cert_matches_prefix(TEST_CERT_B_DER, &cert_a_prefix[..16]));

        let spki_a_prefix = sha256(TEST_SPKI_A_DER);
        let spki_b_prefix = sha256(TEST_SPKI_B_DER);
        assert!(!spki_matches_prefix(TEST_CERT_A_DER, &spki_b_prefix[..16]));
        assert!(!spki_matches_prefix(TEST_CERT_B_DER, &spki_a_prefix[..16]));
    }

    #[test]
    fn tbs_and_signature_extraction_fails_closed_on_malformed_der() {
        for cert in [
            TRUNCATED_CERT_DER,
            CERT_WITH_TRAILING_DATA,
            CERT_WITH_BAD_SIGNATURE_BIT_STRING,
        ] {
            assert_eq!(extract_tbs_and_signature(cert), Err(CaError::MalformedDer));
        }
    }

    #[test]
    fn encode_pem_wraps_at_64_chars_without_blank_lines() {
        use base64::{Engine as _, engine::general_purpose::STANDARD};
        assert_eq!(
            encode_pem("CERTIFICATE", b""),
            "-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----\n"
        );
        assert_eq!(
            encode_pem("CERTIFICATE", b"abc"),
            "-----BEGIN CERTIFICATE-----\nYWJj\n-----END CERTIFICATE-----\n"
        );
        // 48 raw bytes == exactly 64 base64 characters (no trailing blank line).
        let exact = [0x5au8; 48];
        let exact_b64 = STANDARD.encode(exact);
        assert_eq!(exact_b64.len(), 64);
        assert_eq!(
            encode_pem("CERTIFICATE", &exact),
            format!("-----BEGIN CERTIFICATE-----\n{exact_b64}\n-----END CERTIFICATE-----\n")
        );
        // 49 raw bytes == 68 base64 characters (64 + 4).
        let over = [0x5au8; 49];
        let over_b64 = STANDARD.encode(over);
        assert_eq!(over_b64.len(), 68);
        assert_eq!(
            encode_pem("CERTIFICATE REQUEST", &over),
            format!(
                "-----BEGIN CERTIFICATE REQUEST-----\n{}\n{}\n-----END CERTIFICATE REQUEST-----\n",
                &over_b64[..64],
                &over_b64[64..]
            )
        );
    }
}
