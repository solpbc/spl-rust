// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 sol pbc

//! SPL/2-only invitations. Select this codec from trusted local policy
//! before interpreting the input. A refusal never selects a legacy dial.
use super::{ADDR_TYPE_IPV4, DEFAULT_RELAY_ORIGIN, is_allowed_direct_ipv4};
use crate::{
    crockford,
    pairing::{Pending, Secret, Version},
};
use std::{net::Ipv4Addr, sync::Arc};
use zeroize::Zeroizing;

mod bundle;
pub use bundle::{Access, RelayBundle};

const ENVELOPE: &str = "https://go.solstone.app/p#";

/// Only the network destination, in journal order for sequential direct attempts.
#[derive(PartialEq, Eq)]
pub enum Route {
    /// IPv4 candidates sharing one nonzero port.
    Direct {
        /// One to four ordered addresses.
        addresses: Vec<Ipv4Addr>,
        /// Listening port.
        port: u16,
    },
    /// Canonical HTTPS origin including the scheme.
    Relay(String),
}

/// A volatile invitation. Never persist it or log the pasted input.
pub struct Invitation {
    route: Route,
    window: [u8; 16],
    secret: Arc<Secret>,
}

impl Invitation {
    /// All candidates have passed admission.
    pub fn route(&self) -> &Route {
        &self.route
    }
    /// Rendezvous identifier, the only window material sent to the relay.
    pub fn window(&self) -> [u8; 16] {
        self.window
    }
    /// Use a fresh inner TLS binding for each sequential attempt.
    /// Never begin a second attempt after trying COMMIT.
    pub fn begin(&self, binding: [u8; 32]) -> Option<(Pending, [u8; 49])> {
        let version = match self.route {
            Route::Direct { .. } => Version::Direct,
            Route::Relay(_) => Version::Relay,
        };
        Pending::begin(version, self.window, self.secret.clone(), binding)
    }
}

/// Secret-bearing fragment for display only.
pub struct Fragment(Zeroizing<String>);
impl Fragment {
    /// The part after the hash. Do not log the link or its fragment.
    pub fn expose(&self) -> &str {
        &self.0
    }
}

/// Test exact HTTPS origin syntax. Reject any spelling a URL client
/// would normalize. The 08 selector length applies only to invitations.
pub fn canonical_origin(origin: &str) -> bool {
    if !origin.is_ascii() || !origin.starts_with("https://") {
        return false;
    }
    let Ok(url) = url::Url::parse(origin) else {
        return false;
    };
    if url.port() == Some(0) || url.origin().ascii_serialization() != origin {
        return false;
    }
    match url.host() {
        Some(url::Host::Domain(host)) => {
            host.len() <= 253
                && host.split('.').all(|label| {
                    (1..=63).contains(&label.len())
                        && !label.starts_with('-')
                        && !label.ends_with('-')
                        && label
                            .bytes()
                            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
                })
        }
        Some(url::Host::Ipv4(_) | url::Host::Ipv6(_)) => true,
        None => false,
    }
}

/// Encode a journal invitation using the same independent random W and
/// psec supplied to the volatile pairing window. Refuse invalid routes.
pub fn encode(route: &Route, window: [u8; 16], secret: &[u8; 32]) -> Option<Fragment> {
    let mut wire = Zeroizing::new(Vec::with_capacity(305));
    match route {
        Route::Direct { addresses, port } => {
            if !is_valid_direct_route(addresses, *port) {
                return None;
            }
            wire.extend([7, ADDR_TYPE_IPV4, u8::try_from(addresses.len()).ok()?]);
            wire.extend(port.to_be_bytes());
            for ip in addresses {
                wire.extend(ip.octets());
            }
            wire.extend(window);
            wire.extend(secret);
        }
        Route::Relay(origin) => {
            if !canonical_origin(origin) {
                return None;
            }
            let selector = if origin == DEFAULT_RELAY_ORIGIN {
                ""
            } else {
                origin
            };
            wire.push(8);
            wire.extend(window);
            wire.extend(secret);
            wire.push(u8::try_from(selector.len()).ok()?);
            wire.extend(selector.as_bytes());
        }
    }
    Some(Fragment(Zeroizing::new(crockford::encode(&wire))))
}

/// Decode the established paste envelope or a bare fragment, with no
/// scheme inference or recovery from a malformed invitation.
pub fn parse(input: &str) -> Option<Invitation> {
    let fragment = input.strip_prefix(ENVELOPE).unwrap_or(input);
    if !fragment.is_ascii() {
        return None;
    }
    let symbols = fragment.bytes().filter(|c| *c != b'-').count();
    if symbols > 488 {
        return None;
    }
    let wire = Zeroizing::new(crockford::decode(fragment).ok()?);
    if symbols != (wire.len() * 8).div_ceil(5) {
        return None;
    }
    let (route, start) = match wire.as_slice() {
        [7, ADDR_TYPE_IPV4, count @ 1..=4, hi, lo, tail @ ..] => {
            let port = u16::from_be_bytes([*hi, *lo]);
            let size = 4 * usize::from(*count);
            if port == 0 || tail.len() != size + 48 {
                return None;
            }
            let mut addresses = Vec::with_capacity(usize::from(*count));
            for &ip in tail[..size].as_chunks::<4>().0 {
                if !is_allowed_direct_ipv4(&ip) {
                    return None;
                }
                addresses.push(Ipv4Addr::from(ip));
            }
            (Route::Direct { addresses, port }, 5 + size)
        }
        [8, ..] if wire.len() >= 50 && wire.len() == 50 + usize::from(wire[49]) => {
            let origin = if wire[49] == 0 {
                DEFAULT_RELAY_ORIGIN
            } else {
                std::str::from_utf8(&wire[50..]).ok()?
            };
            if !canonical_origin(origin) {
                return None;
            }
            (Route::Relay(origin.to_owned()), 1)
        }
        _ => return None,
    };
    Some(Invitation {
        route,
        window: wire[start..start + 16].try_into().ok()?,
        secret: Arc::new(Secret::new(wire[start + 16..start + 48].try_into().ok()?)),
    })
}

/// Return whether a direct SPL/2 route has 1 to 4 eligible unicast IPv4
/// candidates and a nonzero port.
pub fn is_valid_direct_route(addresses: &[Ipv4Addr], port: u16) -> bool {
    port != 0
        && (1..=4).contains(&addresses.len())
        && addresses
            .iter()
            .all(|ip| is_allowed_direct_ipv4(&ip.octets()))
}

/// Return whether `jid` is formatted as a canonical 36-byte lowercase
/// hyphenated UUID (`xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`).
pub fn is_canonical_jid(jid: &str) -> bool {
    jid.len() == 36
        && jid.bytes().enumerate().all(|(index, byte)| match index {
            8 | 13 | 18 | 23 => byte == b'-',
            _ => byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase(),
        })
}

/// Failure while validating a same-account local invitation reply.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LocalInvitationError {
    /// Malformed JSON, non-canonical journal ID, invalid invitation, or
    /// non-loopback route.
    BadInvitation,
    /// The reply named a different canonical journal ID than expected.
    DifferentJournal,
}

struct SecretString(Zeroizing<String>);

impl<'de> serde::Deserialize<'de> for SecretString {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;
        impl serde::de::Visitor<'_> for Visitor {
            type Value = SecretString;
            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a string")
            }
            fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<Self::Value, E> {
                Ok(SecretString(Zeroizing::new(value.to_owned())))
            }
            fn visit_string<E: serde::de::Error>(self, value: String) -> Result<Self::Value, E> {
                Ok(SecretString(Zeroizing::new(value)))
            }
        }
        deserializer.deserialize_string(Visitor)
    }
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct LocalInvitationReply {
    jid: String,
    fragment: SecretString,
}

/// Validate a same-account local invitation reply (`{"jid","fragment"}`) and
/// ensure its parsed SPL/2 invitation targets `127.0.0.1` exclusively.
///
/// The transient `fragment` string is zeroized on drop across all return paths.
///
/// # Errors
///
/// Returns [`LocalInvitationError::BadInvitation`] on invalid `expected_jid`,
/// malformed JSON or unknown fields, a non-canonical reply `jid`, an invalid
/// invitation, or any route other than a single `127.0.0.1` candidate.
/// Returns [`LocalInvitationError::DifferentJournal`] when a canonical reply
/// `jid` does not match `expected_jid`.
pub fn parse_local_invitation_reply(
    bytes: &[u8],
    expected_jid: &str,
) -> Result<Invitation, LocalInvitationError> {
    if !is_canonical_jid(expected_jid) {
        return Err(LocalInvitationError::BadInvitation);
    }
    let reply: LocalInvitationReply =
        serde_json::from_slice(bytes).map_err(|_| LocalInvitationError::BadInvitation)?;
    if !is_canonical_jid(&reply.jid) {
        return Err(LocalInvitationError::BadInvitation);
    }
    if reply.jid != expected_jid {
        return Err(LocalInvitationError::DifferentJournal);
    }
    let link = parse(&reply.fragment.0).ok_or(LocalInvitationError::BadInvitation)?;
    match link.route() {
        Route::Direct { addresses, .. } if addresses == &[Ipv4Addr::LOCALHOST] => Ok(link),
        _ => Err(LocalInvitationError::BadInvitation),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const JID: &str = "f30ed159-ef46-8e9c-913f-e49f0fe7d201";
    const OTHER_JID: &str = "01984d90-3210-7143-b97e-201a446a1661";

    fn encode_reply(jid: &str, route: &Route) -> Vec<u8> {
        let link = encode(route, [3; 16], &[4; 32]).unwrap();
        serde_json::to_vec(&serde_json::json!({
            "jid": jid,
            "fragment": link.expose(),
        }))
        .unwrap()
    }

    #[test]
    fn valid_direct_route_enforces_count_port_and_address_bounds() {
        let ok = [Ipv4Addr::new(10, 0, 0, 1), Ipv4Addr::LOCALHOST];
        assert!(is_valid_direct_route(&ok, 7657));
        assert!(is_valid_direct_route(&[Ipv4Addr::new(10, 0, 0, 1); 4], 1));
        assert!(!is_valid_direct_route(&[], 7657));
        assert!(!is_valid_direct_route(
            &[Ipv4Addr::new(10, 0, 0, 1); 5],
            7657
        ));
        assert!(!is_valid_direct_route(&[Ipv4Addr::new(10, 0, 0, 1)], 0));
        assert!(!is_valid_direct_route(&[Ipv4Addr::new(0, 0, 0, 1)], 7657));
        assert!(!is_valid_direct_route(&[Ipv4Addr::new(224, 0, 0, 1)], 7657));
    }

    #[test]
    fn canonical_jid_requires_lowercase_hyphenated_uuid() {
        assert!(is_canonical_jid(JID));
        assert!(!is_canonical_jid(&JID.to_ascii_uppercase()));
        assert!(!is_canonical_jid(""));
        assert!(!is_canonical_jid("f30ed159ef468e9c913fe49f0fe7d201"));
        assert!(!is_canonical_jid("f30ed159-ef46-8e9c-913f-e49f0fe7d20z"));
    }

    #[test]
    fn parse_local_invitation_reply_enforces_identity_and_exact_localhost() {
        let localhost = Route::Direct {
            addresses: vec![Ipv4Addr::LOCALHOST],
            port: 21000,
        };
        let body = encode_reply(JID, &localhost);
        let parsed = parse_local_invitation_reply(&body, JID).unwrap();
        assert!(parsed.route() == &localhost);

        assert_eq!(
            parse_local_invitation_reply(&body, OTHER_JID).err(),
            Some(LocalInvitationError::DifferentJournal)
        );
        // Invalid/uppercase expected_jid fails closed even when equal to reply.jid.
        let upper = JID.to_ascii_uppercase();
        let upper_body = encode_reply(&upper, &localhost);
        assert_eq!(
            parse_local_invitation_reply(&upper_body, &upper).err(),
            Some(LocalInvitationError::BadInvitation)
        );
        assert_eq!(
            parse_local_invitation_reply(&upper_body, JID).err(),
            Some(LocalInvitationError::BadInvitation)
        );
        assert_eq!(
            parse_local_invitation_reply(b"{}", JID).err(),
            Some(LocalInvitationError::BadInvitation)
        );
        let link = encode(&localhost, [3; 16], &[4; 32]).unwrap();
        let extra = serde_json::to_vec(&serde_json::json!({
            "jid": JID,
            "fragment": link.expose(),
            "extra": true,
        }))
        .unwrap();
        assert_eq!(
            parse_local_invitation_reply(&extra, JID).err(),
            Some(LocalInvitationError::BadInvitation)
        );
        for malformed in ["", "invalid", "01984d90-3210-7143-b97e-201a446a166z"] {
            let bad = serde_json::to_vec(&serde_json::json!({
                "jid": malformed,
                "fragment": "",
            }))
            .unwrap();
            assert_eq!(
                parse_local_invitation_reply(&bad, JID).err(),
                Some(LocalInvitationError::BadInvitation)
            );
        }
        for bad_route in [
            Route::Direct {
                addresses: vec![Ipv4Addr::new(127, 0, 0, 2)],
                port: 21000,
            },
            Route::Direct {
                addresses: vec![Ipv4Addr::LOCALHOST, Ipv4Addr::new(192, 168, 1, 8)],
                port: 21000,
            },
            Route::Relay(DEFAULT_RELAY_ORIGIN.to_owned()),
        ] {
            let reply = encode_reply(JID, &bad_route);
            assert_eq!(
                parse_local_invitation_reply(&reply, JID).err(),
                Some(LocalInvitationError::BadInvitation)
            );
        }
    }
}
