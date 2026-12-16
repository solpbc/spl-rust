// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 sol pbc

use super::{MoveFailure, NativeMove, Successor};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use spl_transport::{DialOptions, credential::generate_p256_csr};
use zeroize::Zeroizing;

/// Persist with a fresh, random operation id and nonce before any MOVE.
/// These values belong only in device-bound storage.
pub struct MoveKey {
    /// PKCS#8 PEM.
    pub private_key: Zeroizing<String>,
    /// Original signed request in DER, reused unchanged on retries.
    pub csr: Vec<u8>,
    /// P-256 subject public key in DER.
    pub spki: Vec<u8>,
}

/// Generate once per new operation. Never regenerate for an interrupted attempt.
pub fn prepare_move() -> Option<MoveKey> {
    let key = generate_p256_csr("iOS").ok()?;
    let csr = STANDARD
        .decode(
            key.csr_pem
                .lines()
                .filter(|line| !line.starts_with('-'))
                .collect::<String>(),
        )
        .ok()?;
    Some(MoveKey {
        private_key: key.key_pem,
        csr,
        spki: key.public_key_spki_der,
    })
}

/// Resume under an exclusive native reservation on the calling thread.
/// Persist the exact response and both parents before any fresh traffic proof.
///
/// # Errors
/// Retain the staged material on failure. No failure authorizes unpairing.
pub fn resume_move(
    attempt: &NativeMove<'_>,
    current: impl FnMut() -> bool,
) -> Result<Successor, MoveFailure> {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let options = DialOptions {
            resolver: crate::current_host_resolver(),
            ..DialOptions::default()
        };
        crate::runtime().block_on(attempt.exchange(&options, current))
    }))
    .unwrap_or(Err(MoveFailure::Uncertain))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn move_keys_are_fresh_and_match_the_signed_request() -> Result<(), ()> {
        let one = prepare_move().ok_or(())?;
        let two = prepare_move().ok_or(())?;
        assert_ne!(one.spki, two.spki);
        let key = rcgen::KeyPair::from_pem(&one.private_key).map_err(|_| ())?;
        assert_eq!(key.public_key_der(), one.spki);
        assert_eq!(
            spl_core::ca::csr_spki(&one.csr).ok(),
            Some(one.spki.as_slice())
        );
        let der = rustls::pki_types::CertificateSigningRequestDer::from(one.csr);
        rcgen::CertificateSigningRequestParams::from_der(&der).map_err(|_| ())?;
        Ok(())
    }
}
