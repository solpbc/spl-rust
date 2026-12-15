// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 sol pbc

//! Low-level relay device-token refresh helpers consumed by `TransportClient`.
//!
//! The refresh-once/redial-once policy lives in the client relay dial path.

use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::socket_util::DialOptions;
use crate::{TransportError, relay_http};

#[derive(Debug, PartialEq, Eq)]
/// Result of a best-effort relay device-token refresh.
pub enum RefreshOutcome {
    /// A replacement token and its Unix expiry were returned.
    Refreshed {
        /// Replacement relay device token.
        device_token: String,
        /// Replacement token expiry as Unix seconds.
        expires_at: i64,
    },
    /// The device must repeat relay enrollment before dialing again. A stored
    /// home attestation is bound to a pairing window of at most five minutes; once
    /// that window has elapsed, enrollment requires a new pairing ceremony.
    ReconnectNeeded,
    /// A transient control-plane failure left the current token unchanged.
    TransientError,
}

#[derive(Serialize)]
struct RefreshRequest<'a> {
    protocol_version: u8,
    device_token: &'a str,
}

#[derive(Deserialize)]
struct RefreshResponse {
    device_token: String,
    #[serde(default, deserialize_with = "negotiated_version")]
    protocol_version: Option<u8>,
    expires_at: Option<String>,
}

/// Attempt one relay device-token refresh without exposing control-plane errors.
pub async fn refresh_device_token(relay_origin: &str, current_token: &str) -> RefreshOutcome {
    #[expect(
        clippy::large_futures,
        reason = "the copied transport future keeps its established stack layout; this site goes red if a later refactor shrinks it"
    )]
    let refresh =
        refresh_device_token_inner(relay_origin, current_token, false, &DialOptions::default())
            .await;
    match refresh {
        Ok(outcome) => outcome,
        Err(_) => RefreshOutcome::TransientError,
    }
}

/// Attempt one relay device-token refresh with explicit strict-HTTPS pre-dial
/// validation and dial options.
///
/// # Errors
///
/// Returns [`TransportError::PairLink`] when `strict_https` rejects
/// `relay_origin` before dialing; transport and parse failures after origin
/// validation map to [`RefreshOutcome::TransientError`].
pub async fn refresh_device_token_with_options(
    relay_origin: &str,
    current_token: &str,
    strict_https: bool,
    options: &DialOptions,
) -> Result<RefreshOutcome, TransportError> {
    let effective_origin = if strict_https {
        spl_core::pairlink::canonicalize_strict_https_origin(relay_origin)
            .map_err(|e| TransportError::PairLink(format!("relay origin: {e}")))?
    } else {
        relay_origin.to_string()
    };
    #[expect(
        clippy::large_futures,
        reason = "the copied transport future keeps its established stack layout; this site goes red if a later refactor shrinks it"
    )]
    let refresh =
        refresh_device_token_inner(&effective_origin, current_token, strict_https, options).await;
    match refresh {
        Ok(outcome) => Ok(outcome),
        Err(_) => Ok(RefreshOutcome::TransientError),
    }
}

async fn refresh_device_token_inner(
    relay_origin: &str,
    current_token: &str,
    strict_https: bool,
    options: &DialOptions,
) -> Result<RefreshOutcome, TransportError> {
    let (instance, current_is_v2) =
        spl_core::relay_access::renewal_identity(current_token, crate::relay_pairing::unix_now())
            .ok_or_else(|| TransportError::Pairing("relay refresh input malformed".into()))?;
    let body = Zeroizing::new(serde_json::to_vec(&RefreshRequest {
        protocol_version: 2,
        device_token: current_token,
    })?);
    #[expect(
        clippy::large_futures,
        reason = "the copied transport future keeps its established stack layout; this site goes red if a later refactor shrinks it"
    )]
    let mut response = relay_http::relay_https_post_json_with_options(
        relay_origin,
        "/token/refresh",
        &body,
        strict_https,
        options,
    )
    .await?;
    if response.is_success() {
        let parsed_res = serde_json::from_slice::<RefreshResponse>(&response.body);
        response.body.zeroize();
        let mut parsed = parsed_res
            .map_err(|_| TransportError::Pairing("relay refresh response malformed".into()))?;
        let claims = match parsed.protocol_version {
            Some(2) => parsed.expires_at.as_deref().and_then(|expiry| {
                spl_core::relay_access::negotiated_claims(
                    2,
                    &parsed.device_token,
                    expiry,
                    &instance,
                    crate::relay_pairing::unix_now(),
                )
            }),
            None if !current_is_v2 => spl_core::relay_access::legacy_claims(
                &parsed.device_token,
                &instance,
                crate::relay_pairing::unix_now(),
            ),
            _ => None,
        };
        let Some(claims) = claims else {
            parsed.device_token.zeroize();
            return Err(TransportError::Pairing(
                "relay refresh response malformed".into(),
            ));
        };
        return Ok(RefreshOutcome::Refreshed {
            device_token: parsed.device_token,
            expires_at: claims.exp,
        });
    }

    let outcome = match response.status {
        401 if expired_reason(&response.body) => RefreshOutcome::ReconnectNeeded,
        403 | 404 => RefreshOutcome::ReconnectNeeded,
        _ => RefreshOutcome::TransientError,
    };
    response.body.zeroize();
    Ok(outcome)
}

fn expired_reason(body: &[u8]) -> bool {
    serde_json::from_slice::<serde_json::Value>(body)
        .ok()
        .and_then(|value| {
            value
                .get("reason")
                .and_then(|reason| reason.as_str())
                .map(|reason| reason == "expired")
        })
        .unwrap_or(false)
}

fn negotiated_version<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<u8>, D::Error> {
    u8::deserialize(deserializer).map(Some)
}
