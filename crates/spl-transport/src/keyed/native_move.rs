// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 sol pbc

//! Restored phone only (proto/spl2.md, Phone move and revocation).
//! No carrier, registry handle, device retirement or traffic admission here.

use super::{Failure, Operation, RelayDevice, Restored, Successor, identity::Journal, move_device};
use crate::{DialOptions, session::NativeRoute, socket_util::connect_tcp};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use rustls::{
    crypto::aws_lc_rs::sign::any_ecdsa_type,
    pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer, SubjectPublicKeyInfoDer},
};
use spl_core::{ca, pairlink::v2::canonical_origin};
use std::time::Duration;
use tokio::time::{Instant, timeout_at};
use webpki::{RawPublicKeyEntity, aws_lc_rs::ECDSA_P256_SHA256 as ALG};
use zeroize::Zeroizing;

/// Borrow one reserved, reloaded native operation. The caller checks device
/// eligibility and the replay window. It retains the predecessor and any
/// staged successor on every error, including predecessor retirement.
pub struct NativeMove<'a> {
    /// Journal id from the original pairing.
    pub jid: &'a str,
    /// Restored handle, parent and paired CA.
    pub predecessor: Restored<'a>,
    /// The only permitted route from the same portable record.
    pub route: &'a NativeRoute,
    /// Original signed operation from device-only storage.
    pub operation: Operation<'a>,
    /// Device-only PKCS#8 PEM staged with that operation.
    pub private_key: &'a [u8],
}

// The outer DER envelope of a PKCS#10 request has the same three fields
// as a certificate. Verify the original signed bytes without re-encoding.
fn signed_request(op: &Operation<'_>) -> Option<()> {
    let (info, signature) = ca::extract_tbs_and_signature(op.csr).ok()?;
    if ca::signature_algorithm(op.csr).ok()? != ALG.signature_alg_id().as_ref() {
        return None;
    }
    let spki = SubjectPublicKeyInfoDer::from(op.spki);
    RawPublicKeyEntity::try_from(&spki)
        .ok()?
        .verify_signature(ALG, &info, &signature)
        .ok()
}

fn signing_key_matches(pem: &[u8], spki: &[u8]) -> Option<bool> {
    let body = std::str::from_utf8(pem)
        .ok()?
        .trim()
        .strip_prefix("-----BEGIN PRIVATE KEY-----")?
        .strip_suffix("-----END PRIVATE KEY-----")?;
    // Keep both temporary encodings in fixed allocations, including on error.
    let mut encoded = Zeroizing::new(Vec::with_capacity(body.len()));
    for line in body.lines() {
        encoded.extend_from_slice(line.as_bytes());
    }
    let mut bytes = Zeroizing::new(vec![0; encoded.len()]);
    let n = STANDARD.decode_slice(&encoded, &mut bytes).ok()?;
    let der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(&bytes[..n]));
    let key = any_ecdsa_type(&der).ok()?;
    Some(key.public_key()?.as_ref() == spki)
}

impl NativeMove<'_> {
    fn valid(&self) -> bool {
        let op = &self.operation;
        if self.private_key.len() > 4096
            || self.predecessor.ca_der.len() > 65535
            || op.csr.len() > 65535
            || op.spki.len() > 65535
            || !ca::is_ec_p256_spki(op.spki)
            || ca::csr_spki(op.csr).ok() != Some(op.spki)
            || Journal::from_ca(self.predecessor.ca_der).is_none_or(|ca| ca.text != self.jid)
        {
            return false;
        }
        signed_request(op).is_some() && signing_key_matches(self.private_key, op.spki) == Some(true)
    }

    /// Check the reservation immediately before each fresh connection.
    /// Let a verified reply reach storage even if cancellation raced it.
    ///
    /// # Errors
    /// No error permits discarding a staged generation. Uncertain means at
    /// least one leg could have written MOVE without a verified response.
    pub async fn exchange(
        &self,
        options: &DialOptions,
        mut current: impl FnMut() -> bool,
    ) -> Result<Successor, Failure> {
        let off = Failure::Unavailable;
        let end = Instant::now() + Duration::from_secs(20);
        if !self.valid() {
            return Err(off);
        }
        match self.route {
            NativeRoute::Relay {
                origin,
                jid,
                bundle,
            } => {
                if jid != self.jid
                    || bundle.len() > 65535
                    || origin.len() > 65535
                    || !canonical_origin(origin)
                    || !current()
                    || Instant::now() >= end
                {
                    return Err(off);
                }
                let relay = RelayDevice {
                    origin,
                    jid,
                    bundle,
                };
                let stream = timeout_at(end, relay.connect_with_options(options.clone()))
                    .await
                    .map_err(|_| off)??;
                move_device(stream, self.predecessor, self.operation, end).await
            }
            NativeRoute::Direct(ips, port) => {
                if !(1..=4).contains(&ips.len())
                    || *port == 0
                    || ips.iter().any(|ip| !(1..224).contains(&ip.octets()[0]))
                {
                    return Err(off);
                }
                let mut last = off;
                for (i, ip) in ips.iter().enumerate() {
                    if !current() {
                        break;
                    }
                    let now = Instant::now();
                    let left = u32::try_from(ips.len() - i).map_err(|_| last)?;
                    let budget =
                        (end.saturating_duration_since(now) / left).min(Duration::from_secs(5));
                    if budget.is_zero() {
                        break;
                    }
                    let Ok(stream) = connect_tcp(&ip.to_string(), *port, budget, options).await
                    else {
                        continue;
                    };
                    match move_device(stream, self.predecessor, self.operation, now + budget).await
                    {
                        Err(Failure::Unavailable) => {}
                        Err(Failure::Uncertain) => last = Failure::Uncertain,
                        result => return result,
                    }
                }
                Err(last)
            }
        }
    }
}
