// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 sol pbc

//! One restricted ceremony. No AUTH, ordinary requests or long-lived handle.
use base64::{Engine as _, engine::general_purpose::STANDARD};
use spl_core::{
    ca,
    pairlink::v2::{self, RelayBundle, Route},
    relay_window::jid_bytes_from_spki,
};
use spl_transport::{
    DialOptions,
    credential::generate_p256_csr,
    keyed::{
        Enrollment, Failure, PairingLeg, Unconfirmed, pair_direct_home,
        pair_relay_home_with_options,
    },
};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    time::Instant,
};

/// Selects the platform hint and the native credential storage contract.
#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Platform {
    /// iPhone or iPad only.
    Ios,
    /// Device-only Keychain.
    Mac,
    /// Device-only Keystore.
    Android,
}

impl Platform {
    fn hint(self) -> &'static str {
        match self {
            Self::Ios => "ios",
            Self::Mac => "macos",
            Self::Android => "android",
        }
    }
}

/// Borrowed only during synchronous native staging. Never log these fields.
/// The caller must wipe transient copies and bind them to one fresh revision.
pub struct Stage<'a> {
    /// Journal ID derived locally from the CA.
    pub jid: &'a str,
    /// New generation handle.
    pub handle: &'a [u8; 16],
    /// Device certificate digest.
    pub cid: [u8; 32],
    /// Original CA DER.
    pub ca: &'a [u8],
    /// Verified device certificate DER.
    pub leaf: &'a [u8],
    /// Original device SPKI DER.
    pub spki: &'a [u8],
    /// Device-only PKCS#8 PEM.
    pub private_key: &'a [u8],
    /// Device-only traffic parent.
    pub device_key: &'a [u8; 32],
    /// Separate encrypted non-syncing portable item on iPhone and iPad only.
    pub move_key: Option<&'a [u8; 32]>,
    /// Original validated route, including direct candidate order.
    pub route: &'a Route,
    /// Only for the exact origin selected by 08.
    pub bundle: Option<&'a [u8]>,
}

/// Reopen the exact staged revision on every outcome, including a failed
/// write. No outcome authorizes reissuance, confirmation or application data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Commit {
    /// No COMMIT was attempted. The native write may have happened.
    NotAttempted,
    /// Keep the unconfirmed pairing and proceed to local comparison.
    Uncertain,
    /// The reply arrived. Still require local comparison and fresh admission.
    Acknowledged,
}

fn bundle(record: &Unconfirmed, origin: &str) -> Option<(RelayBundle, [u8; 16], u64)> {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs();
    let access = record.relay.as_ref()?;
    let jid = jid_bytes_from_spki(&ca::extract_spki_der(&record.ca).ok()?).ok()?;
    let bundle = RelayBundle::new(
        origin,
        jid,
        access.bearer(origin, now)?,
        access.expires(),
        now,
    )?;
    Some((bundle, jid, now))
}

async fn issue<S: AsyncRead + AsyncWrite + Unpin>(
    leg: PairingLeg<S>,
    route: &Route,
    label: &str,
    platform: Platform,
    deadline: Instant,
    save: impl FnOnce(Stage<'_>) -> bool,
) -> Result<(), Failure> {
    let off = Failure::Unavailable;
    let key = generate_p256_csr(label).map_err(|_| off)?;
    let csr = STANDARD
        .decode(
            key.csr_pem
                .lines()
                .filter(|line| !line.starts_with('-'))
                .collect::<String>(),
        )
        .map_err(|_| off)?;
    let spki = key.public_key_spki_der.as_slice();
    let device = Enrollment {
        csr: &csr,
        spki,
        device_label: label,
        platform: Some(platform.hint()),
        client_label: None,
    };
    let stage = |record: Unconfirmed| async move {
        let relay;
        let bytes = match route {
            Route::Direct { .. } => None,
            Route::Relay(origin) => {
                let Some((access, jid, now)) = bundle(&record, origin) else {
                    return false;
                };
                relay = access;
                let Some(bytes) = relay.wire(origin, jid, now) else {
                    return false;
                };
                Some(bytes)
            }
        };
        save(Stage {
            jid: &record.jid,
            handle: &record.id,
            cid: ca::sha256(&record.leaf),
            ca: &record.ca,
            leaf: &record.leaf,
            spki,
            private_key: key.key_pem.as_bytes(),
            device_key: &record.parents.dev,
            move_key: (platform == Platform::Ios).then_some(&record.parents.mig),
            route,
            bundle: bytes,
        })
    };
    leg.enroll(device, stage, deadline).await
}

/// Run on the calling native background thread with exclusive setup rights.
/// The callback must check the same vacant revision and cancellation before
/// writing. Return true only after durable staging. Network deadlines never
/// detach the callback. A late write cannot trigger COMMIT.
pub fn enroll(
    input: &[u8],
    label: &str,
    platform: Platform,
    save: impl FnOnce(Stage<'_>) -> bool,
) -> Commit {
    enroll_with_budget(input, label, platform, save, Duration::from_secs(20))
}

fn enroll_with_budget(
    input: &[u8],
    label: &str,
    platform: Platform,
    save: impl FnOnce(Stage<'_>) -> bool,
    budget: Duration,
) -> Commit {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if input.len() > 1024
            || label.len() > 256
            || label.trim().is_empty()
            || label.chars().any(char::is_control)
        {
            return Commit::NotAttempted;
        }
        let Some(link) = std::str::from_utf8(input).ok().and_then(v2::parse) else {
            return Commit::NotAttempted;
        };
        let options = DialOptions {
            resolver: crate::current_host_resolver(),
            ..DialOptions::default()
        };
        let result = crate::runtime().block_on(async {
            let until = Instant::now() + budget;
            let route = link.route();
            match route {
                Route::Direct { .. } => {
                    let leg = pair_direct_home(&link, until, &options).await?;
                    issue(leg, route, label, platform, until, save).await
                }
                Route::Relay(_) => {
                    let leg = pair_relay_home_with_options(&link, until, &options).await?;
                    issue(leg, route, label, platform, until, save).await
                }
            }
        });
        match result {
            Ok(()) => Commit::Acknowledged,
            Err(Failure::Unavailable) => Commit::NotAttempted,
            Err(_) => Commit::Uncertain,
        }
    }))
    .unwrap_or(Commit::Uncertain)
}

#[cfg(test)]
mod tests;
