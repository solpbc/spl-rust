// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 sol pbc

//! SPL/2 relay legs (proto/spl2.md, 08 and `PAIR_HOME`). Only the
//! outer WebSocket changes. Admission still belongs to the inner leg.
use super::{
    AsyncRead, AsyncWrite, AtomicBool, Failure, Generation, HttpResponse, Instant, PairingLeg,
    Request, bounded, pair_home, request_after_admission,
};
use crate::{DialOptions, relay, relay_pairing::hex_lower};
use spl_core::{
    pairlink::v2::{Access, Invitation, Route},
    relay::{dial_url, pair_dial_url},
};
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::Zeroizing;

fn pair_target(link: &Invitation) -> Option<(String, Zeroizing<String>)> {
    let Route::Relay(origin) = link.route() else {
        return None;
    };
    Some((
        pair_dial_url(origin).ok()?,
        Zeroizing::new(hex_lower(&link.window())),
    ))
}

/// Open one 08 leg through the relay selected by the invitation.
///
/// # Errors
/// Refuses direct invitations and any unsuccessful outer or inner handshake.
pub async fn pair_relay_home(
    link: &Invitation,
    deadline: Instant,
) -> Result<PairingLeg<impl AsyncRead + AsyncWrite + Unpin + use<>>, Failure> {
    pair_relay_home_with_options(link, deadline, &DialOptions::default()).await
}

/// Open one 08 leg with the native resolver and socket policy.
///
/// # Errors
/// Refuses a failed resolution or handshake without changing the target.
pub async fn pair_relay_home_with_options(
    link: &Invitation,
    deadline: Instant,
    options: &DialOptions,
) -> Result<PairingLeg<impl AsyncRead + AsyncWrite + Unpin + use<>>, Failure> {
    let connect = async {
        let (url, window) = pair_target(link).ok_or(Failure::Unavailable)?;
        let ws =
            relay::dial_pair_relay_ws_with_options(&url, &window, relay::outer_config(), options)
                .await
                .map_err(|_| Failure::Unavailable)?;
        Ok(Box::new(relay::WsByteDuplex::new(ws).0))
    };
    let stream = bounded(Box::pin(connect), deadline, &AtomicBool::new(false)).await?;
    let handshake = Instant::now() + std::time::Duration::from_secs(5);
    pair_home(stream, link, deadline.min(handshake)).await
}

/// The original route and device capability from one saved pairing.
#[derive(Clone, Copy)]
pub struct RelayDevice<'a> {
    /// Canonical HTTPS origin selected by the invitation.
    pub origin: &'a str,
    /// Journal id established from the paired CA.
    pub jid: &'a str,
    /// Encoded relay bundle from the verified home.
    pub bundle: &'a [u8],
}

impl RelayDevice<'_> {
    fn target(&self, now: u64) -> Option<(String, Access)> {
        let route = Route::Relay(self.origin.into());
        let access = Access::decode(self.bundle, &route, self.jid, now)?;
        Some((dial_url(self.origin, self.jid).ok()?, access))
    }

    pub(super) fn connect(
        &self,
    ) -> impl Future<Output = Result<Box<relay::WsByteDuplex>, Failure>> + use<> {
        self.connect_with_options(DialOptions::default())
    }

    pub(super) fn connect_with_options(
        &self,
        options: DialOptions,
    ) -> impl Future<Output = Result<Box<relay::WsByteDuplex>, Failure>> + use<> {
        let now = || {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|t| t.as_secs())
                .map_err(|_| Failure::Unavailable)
        };
        let target = now().ok().and_then(|time| self.target(time));
        let origin = self.origin.to_owned();
        async move {
            let off = Failure::Unavailable;
            let (url, access) = target.ok_or(off)?;
            let token = access.bearer(&origin, now()?).ok_or(off)?;
            let ws =
                relay::dial_relay_ws_with_options(&url, token, relay::outer_config(), &options)
                    .await
                    .map_err(|_| off)?;
            Ok(Box::new(relay::WsByteDuplex::new(ws).0))
        }
    }

    /// Validate the saved route, then use a fresh traffic leg under one deadline.
    /// The confirmation callback has the same contract as [`super::request_after_admission`].
    ///
    /// # Errors
    /// Outer failures return [`Failure::Unavailable`]. Only the inner exchange
    /// can report a verified revocation or uncertain delivery.
    pub async fn request_after_admission<F: Future<Output = bool>>(
        &self,
        generation: Generation<'_>,
        request: Request<'_>,
        deadline: Instant,
        confirm: impl FnOnce([u8; 16]) -> F,
    ) -> Result<HttpResponse, Failure> {
        let connect = self.connect();
        let stream = bounded(Box::pin(connect), deadline, &AtomicBool::new(false)).await?;
        request_after_admission(stream, generation, request, deadline, confirm).await
    }
}

#[cfg(test)]
mod tests;
