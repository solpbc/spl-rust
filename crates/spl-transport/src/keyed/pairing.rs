// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 sol pbc

//! SPL/2 pairing through COMMIT. No unrestricted access to inner TLS.
use super::{
    AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, AtomicBool, DEFAULT_CANDIDATE_CAP, Failure,
    Instant, bounded, candidate_deadline, identity::Journal, inner, pair_relay_home_with_options,
};
use crate::{
    DialOptions,
    credential::{GeneratedCsr, generate_p256_csr},
};
use spl_core::{
    mark::{Mark, MarkError, mark_from_jid},
    pairing::{Pending, Transcript},
    pairlink::v2::{Access, Invitation, Route},
};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio_rustls::client::TlsStream;

mod commit;
pub use commit::{Enrollment, Unconfirmed};

struct Verified {
    journal: Journal,
    ca: Vec<u8>,
    transcript: Transcript,
    relay: Option<Access>,
}

/// One authenticated home on its original restricted pairing leg.
/// Dropping it ends the attempt. No device has been issued yet.
pub struct PairingLeg<S> {
    stream: TlsStream<S>,
    home: Verified,
}
impl<S> PairingLeg<S> {
    /// Canonical local journal identity for the approval flow.
    pub fn jid(&self) -> &str {
        &self.home.journal.text
    }
    /// The unmodified self-signed certificate.
    pub fn ca(&self) -> &[u8] {
        &self.home.ca
    }
    /// Handle assigned by this home for the prospective generation.
    pub fn id(&self) -> [u8; 16] {
        self.home.transcript.id()
    }
    /// Only the staging callback receives the capability, before COMMIT.
    pub fn relay_expiry(&self) -> Option<u64> {
        self.home.relay.as_ref().map(Access::expires)
    }
    /// Derive the full local mark on a blocking worker.
    ///
    /// # Errors
    /// Returns the mark derivation failure without accepting the journal.
    pub fn mark(&self) -> Result<Mark, MarkError> {
        mark_from_jid(self.jid())
    }
}

fn verify(pending: Pending, wire: &[u8], route: &Route, now: u64) -> Option<Verified> {
    let home = pending.verify_home(wire)?;
    let journal = Journal::from_ca(home.ca)?;
    journal.verify(&home.identity_input, home.signature)?;
    let relay = if home.bundle.is_empty() && matches!(route, Route::Direct { .. }) {
        None
    } else {
        Some(Access::decode(home.bundle, route, &journal.text, now)?)
    };
    Some(Verified {
        journal,
        ca: home.ca.to_vec(),
        transcript: home.transcript,
        relay,
    })
}

async fn read_home(tls: &mut (impl AsyncRead + Unpin)) -> Option<Vec<u8>> {
    if tls.read_u8().await.ok()? != 0x12 {
        return None;
    }
    let length = tls.read_u16().await.ok()?;
    let mut wire = vec![0; 35 + usize::from(length)];
    wire[0] = 0x12;
    wire[1..3].copy_from_slice(&length.to_be_bytes());
    tls.read_exact(&mut wire[3..]).await.ok()?;
    Some(wire)
}

/// Send only HELLO on one new inner connection. The caller must serialize
/// attempts, using a new stream for each candidate and never retrying legacy.
///
/// # Errors
/// Closes on failure to verify the transport, transcript, journal or bundle.
pub async fn pair_home<S: AsyncRead + AsyncWrite + Unpin>(
    stream: S,
    invitation: &Invitation,
    deadline: Instant,
) -> Result<PairingLeg<S>, Failure> {
    let attempt = async {
        let off = Failure::Unavailable;
        let (mut tls, cb) = inner(stream, deadline).await?;
        let (pending, hello) = invitation.begin(cb).ok_or(off)?;
        tls.write_all(&hello).await.map_err(|_| off)?;
        tls.flush().await.map_err(|_| off)?;
        let wire = read_home(&mut tls).await.ok_or(off)?;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| off)?
            .as_secs();
        let home = verify(pending, &wire, invitation.route(), now).ok_or(off)?;
        Ok(PairingLeg { stream: tls, home })
    };
    bounded(attempt, deadline, &AtomicBool::new(false)).await
}

/// Try the validated 07 candidates in order. Reserve a share of the
/// remaining budget for each and stop at the first verified home.
///
/// # Errors
/// Refuses a relay invitation or exhaustion of the direct candidates.
pub async fn pair_direct_home(
    link: &Invitation,
    deadline: Instant,
    options: &crate::DialOptions,
) -> Result<PairingLeg<tokio::net::TcpStream>, Failure> {
    let Route::Direct { addresses, port } = link.route() else {
        return Err(Failure::Unavailable);
    };
    for (index, ip) in addresses.iter().enumerate() {
        let now = Instant::now();
        let Some(until) = candidate_deadline(
            now,
            deadline,
            addresses.len() - index,
            Some(DEFAULT_CANDIDATE_CAP),
        ) else {
            break;
        };
        let share = until.saturating_duration_since(now);
        let attempt = async {
            let socket = crate::socket_util::connect_tcp(&ip.to_string(), *port, share, options)
                .await
                .map_err(|_| Failure::Unavailable)?;
            pair_home(socket, link, until).await
        };
        if let Ok(Ok(leg)) = tokio::time::timeout_at(until, attempt).await {
            return Ok(leg);
        }
    }
    Err(Failure::Unavailable)
}

/// Caller-supplied display metadata for [`enroll_leg`] and [`enroll_invitation`].
#[derive(Clone, Copy)]
pub struct DeviceInfo<'a> {
    /// Device name supplied by this client.
    pub device_label: &'a str,
    /// Optional platform hint (for example `"ios"`, `"macos"`, `"android"`, `"linux"`, `"windows"`).
    pub platform: Option<&'a str>,
    /// Optional client label.
    pub client_label: Option<&'a str>,
}

/// Generate a fresh P-256 keypair and CSR, run [`PairingLeg::enroll`], encode
/// any required relay bundle for `route`, and pass the staged record to the
/// synchronous `persist` callback before `COMMIT`.
///
/// For `Route::Relay(origin)`, if the system clock is unavailable or
/// [`Unconfirmed::relay_bundle_wire`] returns `None`, staging aborts (returning
/// `false` to `COMMIT`) without invoking `persist`. For `Route::Direct`, the
/// bundle slice is `None` and `record.relay` is left intact so callers enforce
/// their own direct-route relay policy.
///
/// # Errors
///
/// Returns [`Failure::Unavailable`] before `COMMIT` (or if CSR generation fails)
/// and [`Failure::Uncertain`] after `COMMIT` has been attempted without a reply.
pub async fn enroll_leg<S: AsyncRead + AsyncWrite + Unpin>(
    leg: PairingLeg<S>,
    route: &Route,
    info: DeviceInfo<'_>,
    deadline: Instant,
    persist: impl FnOnce(Unconfirmed, &GeneratedCsr, Option<&[u8]>) -> bool,
) -> Result<(), Failure> {
    let key = generate_p256_csr(info.device_label).map_err(|_| Failure::Unavailable)?;
    let device = Enrollment {
        csr: &key.csr_der,
        spki: &key.public_key_spki_der,
        device_label: info.device_label,
        platform: info.platform,
        client_label: info.client_label,
    };
    let stage = |record: Unconfirmed| {
        let bundle = match route {
            Route::Direct { .. } => Some(None),
            Route::Relay(origin) => SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .ok()
                .and_then(|elapsed| record.relay_bundle_wire(origin, elapsed.as_secs()))
                .map(Some),
        };
        let ok =
            bundle.is_some_and(|wire| persist(record, &key, wire.as_deref().map(Vec::as_slice)));
        std::future::ready(ok)
    };
    leg.enroll(device, stage, deadline).await
}

/// Dial the validated SPL/2 invitation route (direct candidate order or relay)
/// and run [`enroll_leg`] within `deadline`.
///
/// # Errors
///
/// Returns [`Failure::Unavailable`] when dialing, verification, or pre-commit
/// staging fails, and [`Failure::Uncertain`] if `COMMIT` was attempted without
/// a reply.
pub async fn enroll_invitation(
    link: &Invitation,
    info: DeviceInfo<'_>,
    deadline: Instant,
    options: &DialOptions,
    persist: impl FnOnce(Unconfirmed, &GeneratedCsr, Option<&[u8]>) -> bool,
) -> Result<(), Failure> {
    let route = link.route();
    match route {
        Route::Direct { .. } => {
            let leg = pair_direct_home(link, deadline, options).await?;
            enroll_leg(leg, route, info, deadline, persist).await
        }
        Route::Relay(_) => {
            let leg = pair_relay_home_with_options(link, deadline, options).await?;
            enroll_leg(leg, route, info, deadline, persist).await
        }
    }
}

#[cfg(test)]
mod tests;
