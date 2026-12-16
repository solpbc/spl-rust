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
pub use spl_transport::keyed::{
    Failure as MoveFailure, NativeMove, Operation, Restored, Successor,
};
mod movement;
pub use enrollment::{Commit, Platform, Stage, enroll};
pub use movement::{MoveKey, prepare_move, resume_move};

pub use spl_transport::session::{NativeProof, NativeRoute, NativeSlot};

/// Open on a native background thread. Publish an opaque session only
/// after verified admission, native confirmation and a live mux verdict.
/// Use the existing stream, bridge and destruction operations on the handle.
pub fn connect(id: [u8; 16], slot: std::sync::Arc<dyn NativeSlot>) -> Option<u64> {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        crate::runtime().block_on(async {
            let options = spl_transport::DialOptions {
                resolver: crate::current_host_resolver(),
                ..Default::default()
            };
            let session = std::sync::Arc::new(spl_transport::session::SplSession::new_keyed(
                id, slot, options,
            ));
            if session.connect(None).await.is_err() {
                session.shutdown().await;
                return None;
            }
            Some(crate::registry::registries().insert_session(session))
        })
    }))
    .ok()
    .flatten()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{abi, registry::registries};
    use std::sync::Arc;

    struct Missing;
    impl NativeSlot for Missing {
        fn current(&self) -> bool {
            false
        }
        fn proof(&self) -> Option<NativeProof> {
            None
        }
        fn admitted(&self) -> bool {
            false
        }
        fn revoked(&self) {}
    }
    #[test]
    fn fixed_routes_refuse_legacy_controls_at_the_registry() {
        assert!(connect([1; 16], Arc::new(Missing)).is_none());
        let id =
            registries().insert_session(Arc::new(spl_transport::session::SplSession::new_keyed(
                [1; 16],
                Arc::new(Missing),
                spl_transport::DialOptions::default(),
            )));
        for result in [
            abi::session_update_endpoints(id, br#"{"endpoints":[]}"#),
            abi::session_update_relay(id, b"{}"),
            abi::session_request_upgrade(id, b"{}"),
        ] {
            assert_eq!(
                result.as_slice(),
                err_json(AbiError::simple("invalid_input", "fixed route")).as_slice()
            );
        }
        drop(abi::session_destroy(id));
        assert!(registries().get_session(id).is_none());
    }
}
