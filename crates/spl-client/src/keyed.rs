// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 sol pbc

//! SPL/2 display helpers for native shims. Select the required protocol
//! using local policy before parsing. Refusal never permits legacy retry.

use crate::abi::catch_abi;
use crate::envelope::{AbiError, err_json, ok_json};
use spl_core::{
    ca,
    pairlink::v2::{self, Access, Route, canonical_origin, is_valid_direct_route},
    relay_window::jid_from_spki,
};
use std::net::Ipv4Addr;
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

fn read_be_u16_field(buf: &[u8]) -> Option<(&[u8], &[u8])> {
    let (count, rest) = buf.split_at_checked(2)?;
    let len = usize::from(u16::from_be_bytes(count.try_into().ok()?));
    rest.split_at_checked(len)
}

/// Render a staged mark from the packed native-shim layout:
/// `jid[36] || cid[32] || be_u16 ca_len || ca || be_u16 leaf_len || leaf || be_u16 spki_len || spki`.
///
/// Rejects malformed or trailing bytes with the standard `invalid_input`
/// envelope.
pub fn comparison_packed(input: &[u8]) -> Zeroizing<Vec<u8>> {
    catch_abi(|| {
        let parsed = (|| {
            let (jid, rest) = input.split_at_checked(36)?;
            let (digest, rest) = rest.split_at_checked(32)?;
            let (ca_der, rest) = read_be_u16_field(rest)?;
            let (leaf, rest) = read_be_u16_field(rest)?;
            let (spki, trailing) = read_be_u16_field(rest)?;
            if !trailing.is_empty() {
                return None;
            }
            Some((
                ca_der,
                leaf,
                spki,
                std::str::from_utf8(jid).ok()?,
                <[u8; 32]>::try_from(digest).ok()?,
            ))
        })();
        match parsed {
            Some((ca_der, leaf, spki, jid, digest)) => comparison(ca_der, leaf, spki, jid, &digest),
            None => refused(),
        }
    })
}

/// Check routing eligibility of a stored relay bundle against the paired CA,
/// journal ID, canonical HTTPS origin, and Unix timestamp `now`.
///
/// Authentication still belongs to the relay and the journal; returns a plain
/// boolean with no token or parsing detail.
pub fn check_relay_route(ca_der: &[u8], jid: &str, origin: &str, bundle: &[u8], now: u64) -> bool {
    if !(1..=65535).contains(&ca_der.len())
        || jid.len() != 36
        || !(1..=255).contains(&origin.len())
        || !(1..=65535).contains(&bundle.len())
        || !canonical_origin(origin)
    {
        return false;
    }
    std::panic::catch_unwind(|| {
        let spki = ca::extract_spki_der(ca_der).ok()?;
        let home = jid_from_spki(&spki).ok()?;
        if home != jid {
            return None;
        }
        Access::decode(bundle, &Route::Relay(origin.to_owned()), &home, now)?;
        Some(())
    })
    .is_ok_and(|res| res.is_some())
}

/// Decode a packed in-process native route (iOS/macOS shim layout, starting at
/// `be_u16 port`):
/// - nonzero `port`: UTF-8 comma-separated IPv4 list (`<= 63` bytes), validated
///   with [`is_valid_direct_route`];
/// - zero `port`: `jid[36] || be_u16 origin_len || origin || bundle` with UTF-8
///   `jid`, canonical HTTPS `origin`, and non-empty `bundle`.
pub fn decode_route_packed(input: &[u8]) -> Option<NativeRoute> {
    let (port, tail) = input.split_at_checked(2)?;
    let port = u16::from_be_bytes(port.try_into().ok()?);
    if port != 0 {
        let list = std::str::from_utf8(tail).ok()?;
        if list.len() > 63 {
            return None;
        }
        let ips = list
            .split(',')
            .map(str::parse::<Ipv4Addr>)
            .collect::<Result<Vec<_>, _>>()
            .ok()?;
        if !is_valid_direct_route(&ips, port) {
            return None;
        }
        Some(NativeRoute::Direct(ips, port))
    } else {
        let (jid, tail) = tail.split_at_checked(36)?;
        let (origin, bundle) = read_be_u16_field(tail)?;
        let origin = std::str::from_utf8(origin).ok()?;
        if !canonical_origin(origin) || bundle.is_empty() {
            return None;
        }
        Some(NativeRoute::Relay {
            jid: std::str::from_utf8(jid).ok()?.to_owned(),
            origin: origin.to_owned(),
            bundle: Zeroizing::new(bundle.to_vec()),
        })
    }
}

/// Decode a packed in-process native proof (`id[16] || device[32] || route`),
/// where `route` follows [`decode_route_packed`].
pub fn decode_proof_packed(input: &[u8]) -> Option<NativeProof> {
    let (id, tail) = input.split_at_checked(16)?;
    let (key, tail) = tail.split_at_checked(32)?;
    let route = decode_route_packed(tail)?;
    let mut device = Zeroizing::new([0u8; 32]);
    device.copy_from_slice(key);
    Some(NativeProof {
        id: id.try_into().ok()?,
        device,
        route,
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

/// Open on a native background thread, loading the generation handle and proof
/// once via [`NativeSlot::proof`] on Tokio's blocking pool (avoiding a separate
/// pre-connect `proof()` read). Publish an opaque session only after verified
/// admission, native confirmation and a live mux verdict.
pub fn connect_slot(slot: std::sync::Arc<dyn NativeSlot>) -> Option<u64> {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if !slot.current() {
            return None;
        }
        crate::runtime().block_on(async {
            let loader = slot.clone();
            let proof = tokio::task::spawn_blocking(move || loader.proof())
                .await
                .ok()??;
            let options = spl_transport::DialOptions {
                resolver: crate::current_host_resolver(),
                ..Default::default()
            };
            let session = std::sync::Arc::new(
                spl_transport::session::SplSession::new_keyed_with_proof(proof, slot, options),
            );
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

    #[test]
    fn session_wait_events_abi_unblocks_on_destroy_and_rejects_unknown_id() {
        let unknown: serde_json::Value =
            serde_json::from_slice(&abi::session_wait_events(999_999_991, 4, 10))
                .unwrap_or(serde_json::Value::Null);
        assert_eq!(unknown["ok"], false);
        assert_eq!(unknown["error"]["code"], "not_found");

        let id =
            registries().insert_session(Arc::new(spl_transport::session::SplSession::new_keyed(
                [2; 16],
                Arc::new(Missing),
                spl_transport::DialOptions::default(),
            )));
        let started = std::time::Instant::now();
        let killer = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(25));
            drop(abi::session_destroy(id));
        });
        let raw = abi::session_wait_events(id, 4, u64::MAX);
        let _ = killer.join();
        assert!(started.elapsed() < std::time::Duration::from_secs(2));
        let parsed: serde_json::Value =
            serde_json::from_slice(&raw).unwrap_or(serde_json::Value::Null);
        assert_eq!(parsed["ok"], true);
        assert_eq!(parsed["value"]["events"], serde_json::json!([]));
        assert_eq!(parsed["value"]["closed"], true);
    }

    #[test]
    fn packed_ffi_decoders_and_check_relay_route_use_big_endian_literals() {
        // Direct route: big-endian port 0x1de9 = 7657, CSV "10.0.0.1,192.168.1.2".
        let direct_bytes = b"\x1d\xe910.0.0.1,192.168.1.2";
        let decoded_direct = decode_route_packed(direct_bytes);
        assert!(matches!(
            decoded_direct,
            Some(NativeRoute::Direct(ref ips, 7657))
                if ips.as_slice() == [Ipv4Addr::new(10, 0, 0, 1), Ipv4Addr::new(192, 168, 1, 2)]
        ));
        // 63-byte valid CSV ("111.111.111.111," * 3 + "111.111.111.111" == 63).
        let mut max_csv = vec![0x1d, 0xe9];
        max_csv
            .extend_from_slice(b"111.111.111.111,111.111.111.111,111.111.111.111,111.111.111.111");
        assert_eq!(max_csv.len() - 2, 63);
        assert!(decode_route_packed(&max_csv).is_some());
        max_csv.push(b'1');
        assert_eq!(max_csv.len() - 2, 64);
        assert!(decode_route_packed(&max_csv).is_none());
        // Disallowed IPv4s (0.x and 224.x).
        assert!(decode_route_packed(b"\x1d\xe90.0.0.1").is_none());
        assert!(decode_route_packed(b"\x1d\xe9224.0.0.1").is_none());

        // Relay route: port 0x0000, jid[36], be_u16 origin_len = 0x0015 (21), "https://relay.example", bundle [0xaa, 0xbb].
        let jid = b"f30ed159-ef46-8e9c-913f-e49f0fe7d201";
        let mut relay_bytes = Vec::new();
        relay_bytes.extend_from_slice(&[0x00, 0x00]);
        relay_bytes.extend_from_slice(jid);
        relay_bytes.extend_from_slice(&[0x00, 0x15]);
        relay_bytes.extend_from_slice(b"https://relay.example");
        relay_bytes.extend_from_slice(&[0xaa, 0xbb]);
        let decoded_relay = decode_route_packed(&relay_bytes);
        assert!(matches!(
            decoded_relay,
            Some(NativeRoute::Relay {
                ref origin,
                jid: ref got_jid,
                ref bundle,
            }) if origin == "https://relay.example"
                && got_jid.as_bytes() == jid
                && bundle.as_slice() == [0xaa, 0xbb]
        ));
        // Empty bundle and non-canonical origin rejected.
        assert!(decode_route_packed(&relay_bytes[..relay_bytes.len() - 2]).is_none());
        let mut bad_origin = Vec::new();
        bad_origin.extend_from_slice(&[0x00, 0x00]);
        bad_origin.extend_from_slice(jid);
        bad_origin.extend_from_slice(&[0x00, 0x16]);
        bad_origin.extend_from_slice(b"https://relay.example/");
        bad_origin.push(0xaa);
        assert!(decode_route_packed(&bad_origin).is_none());
        assert!(decode_route_packed(&[0x00]).is_none());

        // decode_proof_packed: id[16] || device[32] || route.
        let mut proof_bytes = vec![0x10; 16];
        proof_bytes.extend_from_slice(&[0x20; 32]);
        proof_bytes.extend_from_slice(direct_bytes);
        let proof = decode_proof_packed(&proof_bytes);
        assert!(proof.is_some());
        if let Some(p) = proof {
            assert_eq!(p.id, [0x10; 16]);
            assert_eq!(p.device.as_slice(), &[0x20; 32]);
            assert!(matches!(p.route, NativeRoute::Direct(_, 7657)));
        }
        assert!(decode_proof_packed(&proof_bytes[..47]).is_none());
    }

    #[test]
    fn comparison_packed_and_check_relay_route_validate_inputs() -> Result<(), ()> {
        use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD as B64};

        let ca_key = rcgen::KeyPair::generate().map_err(|_| ())?;
        let ca_cert = rcgen::CertificateParams::default()
            .self_signed(&ca_key)
            .map_err(|_| ())?;
        let home_jid = jid_from_spki(&ca_key.public_key_der()).map_err(|_| ())?;
        let dev_key = rcgen::KeyPair::generate().map_err(|_| ())?;
        let leaf_cert = rcgen::CertificateParams::default()
            .signed_by(&dev_key, &ca_cert, &ca_key)
            .map_err(|_| ())?;
        let spki = dev_key.public_key_der();
        let cid = ca::sha256(leaf_cert.der());
        let mut packed = Vec::new();
        packed.extend_from_slice(home_jid.as_bytes());
        packed.extend_from_slice(&cid);
        for field in [
            ca_cert.der().as_ref(),
            leaf_cert.der().as_ref(),
            spki.as_slice(),
        ] {
            let len = u16::try_from(field.len()).map_err(|_| ())?;
            packed.extend_from_slice(&len.to_be_bytes());
            packed.extend_from_slice(field);
        }
        let expected = comparison(ca_cert.der(), leaf_cert.der(), &spki, &home_jid, &cid);
        assert_ne!(expected.as_slice(), refused().as_slice());
        let expected_json: serde_json::Value = serde_json::from_slice(&expected).map_err(|_| ())?;
        assert_eq!(expected_json["ok"], true);
        assert_eq!(comparison_packed(&packed).as_slice(), expected.as_slice());
        packed.push(0x00);
        assert_eq!(comparison_packed(&packed).as_slice(), refused().as_slice());
        assert_eq!(comparison_packed(b"short").as_slice(), refused().as_slice());

        // check_relay_route.
        let origin = "https://relay.example";
        let header = serde_json::json!({"typ":"JWT","alg":"EdDSA","kid":"018bcfe5-6800-7000-8000-000000000002"});
        let claims = serde_json::json!({"iss":"relay.example","sub":format!("instance:{home_jid}"),"aud":"spl-relay","scope":"session.dial","ver":2,"instance_id":home_jid,"iat":20,"exp":5_000_000_000u64,"jti":"018bcfe5-6800-7000-8000-000000000001"});
        let token = format!(
            "{}.{}.{}",
            B64.encode(header.to_string()),
            B64.encode(claims.to_string()),
            B64.encode([0; 64])
        );
        let mut wire = vec![2u8];
        for part in [origin, &token] {
            let len = u16::try_from(part.len()).map_err(|_| ())?;
            wire.extend_from_slice(&len.to_be_bytes());
            wire.extend_from_slice(part.as_bytes());
        }
        wire.extend_from_slice(&5_000_000_000u64.to_be_bytes());
        assert!(check_relay_route(
            ca_cert.der(),
            &home_jid,
            origin,
            &wire,
            100
        ));
        assert!(!check_relay_route(&[], &home_jid, origin, &wire, 100));
        assert!(!check_relay_route(
            ca_cert.der(),
            "f30ed159-ef46-8e9c-913f-e49f0fe7d201",
            origin,
            &wire,
            100
        ));
        assert!(!check_relay_route(
            ca_cert.der(),
            &home_jid,
            "https://relay.example/",
            &wire,
            100
        ));
        assert!(!check_relay_route(
            ca_cert.der(),
            &home_jid,
            origin,
            &wire,
            5_000_000_000
        ));
        assert!(!check_relay_route(
            ca_cert.der(),
            &home_jid,
            origin,
            &[],
            100
        ));
        Ok(())
    }
}
