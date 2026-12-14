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
pub use bundle::Access;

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
            if *port == 0 || !(1..=4).contains(&addresses.len()) {
                return None;
            }
            wire.extend([7, ADDR_TYPE_IPV4, u8::try_from(addresses.len()).ok()?]);
            wire.extend(port.to_be_bytes());
            for ip in addresses {
                if !is_allowed_direct_ipv4(&ip.octets()) {
                    return None;
                }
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
            for bytes in tail[..size].chunks_exact(4) {
                let ip = bytes.try_into().ok()?;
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
