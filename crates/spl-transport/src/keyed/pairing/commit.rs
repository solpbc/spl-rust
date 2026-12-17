// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 sol pbc

//! One issuance and one COMMIT. Keep all ordinary streams inaccessible.
use super::{
    Access, AsyncRead, AsyncWrite, AtomicBool, Failure, Instant, PairingLeg, SystemTime,
    UNIX_EPOCH, bounded,
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use spl_core::{
    ca,
    generation::Parents,
    pairlink::v2::RelayBundle,
    relay_window::{canonical_spki, jid_bytes_from_spki},
};
use std::sync::atomic::Ordering;
use zeroize::Zeroizing;

mod wire;

/// Local material and display hints for the single certificate request.
pub struct Enrollment<'a> {
    /// Signed PKCS#10 request, exact DER.
    pub csr: &'a [u8],
    /// SPKI of the same new P-256 key.
    pub spki: &'a [u8],
    /// Device name supplied by this client.
    pub device_label: &'a str,
    /// Optional platform hint.
    pub platform: Option<&'a str>,
    /// Optional client name.
    pub client_label: Option<&'a str>,
}

/// Store with the local key before COMMIT. Never print or use for automatic traffic.
pub struct Unconfirmed {
    /// Locally derived identity for mark approval.
    pub jid: String,
    /// Generation handle. Bind approval to this handle and journal together.
    pub id: [u8; 16],
    /// Locally verified journal CA DER.
    pub ca: Vec<u8>,
    /// Issued device certificate DER. Its SHA-256 is the cid.
    pub leaf: Vec<u8>,
    /// Save each secret under its own storage policy.
    pub parents: Parents,
    /// Optional routing credential for use after confirmation.
    pub relay: Option<Access>,
}

impl Unconfirmed {
    /// Encode this record's relay capability for `origin` at Unix timestamp
    /// `now`, verifying that the bundle matches `origin` and the CA's journal ID.
    pub fn relay_bundle_wire(&self, origin: &str, now: u64) -> Option<Zeroizing<Vec<u8>>> {
        let access = self.relay.as_ref()?;
        let spki = ca::extract_spki_der(&self.ca).ok()?;
        let jid = jid_bytes_from_spki(&spki).ok()?;
        let bundle = RelayBundle::new(
            origin,
            jid,
            access.bearer(origin, now)?,
            access.expires(),
            now,
        )?;
        Some(Zeroizing::new(bundle.wire(origin, jid, now)?.to_vec()))
    }
}

#[derive(Serialize)]
struct Post<'a> {
    csr: String,
    device_label: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    platform: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    client_label: Option<&'a str>,
}

impl Enrollment<'_> {
    fn request(&self) -> Option<Vec<u8>> {
        if self.csr.len() > u16::MAX as usize
            || ca::csr_spki(self.csr).ok()? != self.spki
            || canonical_spki(self.spki).is_err()
        {
            return None;
        }
        let csr = ca::encode_pem("CERTIFICATE REQUEST", self.csr);
        serde_json::to_vec(&Post {
            csr,
            device_label: self.device_label,
            platform: self.platform,
            client_label: self.client_label,
        })
        .ok()
    }
}

#[derive(Deserialize)]
struct Issued {
    client_cert: String,
    cid: String,
}

fn certificate(body: &[u8]) -> Option<Vec<u8>> {
    if body.iter().find(|c| !c.is_ascii_whitespace()) != Some(&b'{') {
        return None;
    }
    let issued: Issued = serde_json::from_slice(body).ok()?;
    let mut lines = issued.client_cert.trim_ascii().lines();
    if lines.next()? != "-----BEGIN CERTIFICATE-----"
        || lines.next_back()? != "-----END CERTIFICATE-----"
    {
        return None;
    }
    let leaf = STANDARD.decode(lines.collect::<String>()).ok()?;
    (issued.cid == format!("sha256:{}", ca::sha256_hex(&leaf))).then_some(leaf)
}

fn fresh(expiry: Option<u64>, deadline: Instant, now: &impl Fn() -> SystemTime) -> bool {
    Instant::now() < deadline
        && expiry.is_none_or(|exp| {
            now()
                .duration_since(UNIX_EPOCH)
                .is_ok_and(|now| now.as_secs() < exp)
        })
}

impl<S: AsyncRead + AsyncWrite + Unpin> PairingLeg<S> {
    /// Issue once, await durable staging, then attempt COMMIT on this leg.
    /// The callback must return true only after storing the complete unconfirmed
    /// generation with its local key. Reconcile storage after cancellation or a
    /// crash as if COMMIT may have been sent. Never repeat issuance for it.
    /// Even a 204 leaves it unconfirmed. Obtain local approval and require
    /// a verified traffic ok on a fresh connection before confirming it.
    ///
    /// # Errors
    /// Unavailable means COMMIT was not attempted. Uncertain means keep the
    /// staged generation and follow the same approval path as on a 204.
    pub async fn enroll<F: Future<Output = bool>>(
        self,
        device: Enrollment<'_>,
        persist: impl FnOnce(Unconfirmed) -> F,
        deadline: Instant,
    ) -> Result<(), Failure> {
        self.enroll_at(device, persist, deadline, SystemTime::now)
            .await
    }

    async fn enroll_at<F: Future<Output = bool>>(
        self,
        device: Enrollment<'_>,
        persist: impl FnOnce(Unconfirmed) -> F,
        deadline: Instant,
        now: impl Fn() -> SystemTime,
    ) -> Result<(), Failure> {
        let attempted = AtomicBool::new(false);
        let exchange = async {
            let off = Failure::Unavailable;
            let expiry = self.relay_expiry();
            let Self { mut stream, home } = self;
            let request = wire::issuance(&device.request().ok_or(off)?).ok_or(off)?;
            if !fresh(expiry, deadline, &now) {
                return Err(off);
            }
            let body = wire::exchange(&mut stream, request).await.ok_or(off)?;
            let leaf = certificate(&body).ok_or(off)?;
            home.journal.check_leaf(device.spki, &leaf).ok_or(off)?;
            let id = home.transcript.id();
            let staged = home
                .transcript
                .stage(home.journal.jid, device.csr, &leaf, |label, context| {
                    stream
                        .get_ref()
                        .1
                        .export_keying_material([0; 32], label, Some(context))
                        .ok()
                })
                .ok_or(off)?;
            let commit = wire::commit(&staged.commit).ok_or(off)?;
            let record = Unconfirmed {
                jid: home.journal.text,
                id,
                ca: home.ca,
                leaf,
                parents: staged.parents,
                relay: home.relay,
            };
            if !fresh(expiry, deadline, &now)
                || !persist(record).await
                || !fresh(expiry, deadline, &now)
            {
                return Err(off);
            }
            attempted.store(true, Ordering::Release);
            wire::exchange(&mut stream, commit)
                .await
                .ok_or(Failure::Uncertain)?;
            Ok(())
        };
        bounded(exchange, deadline, &attempted).await
    }
}

#[cfg(test)]
mod tests;
