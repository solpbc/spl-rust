// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 sol pbc

//! SPL/2 display helpers for native shims. Select the required protocol
//! using local policy before parsing. Refusal never permits legacy retry.

use crate::abi::catch_abi;
use crate::envelope::{AbiError, err_json, ok_json};
use spl_core::pairlink::v2::{self, Route};
use zeroize::Zeroizing;

fn refused() -> Zeroizing<Vec<u8>> {
    err_json(AbiError::simple(
        "invalid_input",
        "invalid pairing material",
    ))
}

/// Classify an exact UTF-8 invitation without returning any link material.
/// The 1024-byte limit includes the paste envelope and any separators.
/// Wipe the caller's buffer after use. Enrollment must validate the actual
/// invitation again and take its route exclusively from that invitation.
pub fn invitation(input: &[u8]) -> Zeroizing<Vec<u8>> {
    catch_abi(|| {
        if input.len() > 1024 {
            return refused();
        }
        let Some(link) = std::str::from_utf8(input).ok().and_then(v2::parse) else {
            return refused();
        };
        ok_json(match link.route() {
            Route::Direct { .. } => "direct",
            Route::Relay(_) => "relay",
        })
    })
}

/// Render a staged mark off the UI thread. Pass the original public key
/// independently of the device certificate. Recheck the native record's
/// revision before presentation and when consuming the answer.
pub fn comparison(
    ca_der: &[u8],
    leaf: &[u8],
    device_spki: &[u8],
    jid: &str,
    leaf_digest: &[u8; 32],
) -> Zeroizing<Vec<u8>> {
    catch_abi(|| {
        spl_transport::keyed::staged_mark(ca_der, leaf, device_spki, jid, leaf_digest)
            .map_or_else(refused, |mark| ok_json(mark.to_render_spec()))
    })
}

mod enrollment;
pub use enrollment::{Commit, Platform, Stage, enroll};
