// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 sol pbc

//! Routing eligibility only. The relay verifies its own JWT signature.
use super::{Route, canonical_origin};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::Deserialize;
use zeroize::Zeroizing;

/// A validated relay bundle. Do not use the bearer at any other origin.
pub struct Access {
    origin: String,
    bearer: Zeroizing<String>,
    expires: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Header {
    alg: String,
    typ: String,
    kid: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Claims {
    ver: u8,
    scope: String,
    iss: String,
    sub: String,
    instance_id: String,
    aud: String,
    iat: u64,
    exp: u64,
    jti: String,
}

fn uuid7(text: &str) -> bool {
    let bytes = text.as_bytes();
    bytes.len() == 36
        && bytes[14] == b'7'
        && matches!(bytes[19], b'8' | b'9' | b'a' | b'b' | b'A' | b'B')
        && bytes.iter().enumerate().all(|(i, c)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                *c == b'-'
            } else {
                c.is_ascii_hexdigit()
            }
        })
}

fn field<'a>(bytes: &mut &'a [u8]) -> Option<&'a str> {
    let (size, rest) = bytes.split_at_checked(2)?;
    let (text, tail) = rest.split_at_checked(u16::from_be_bytes(size.try_into().ok()?) as usize)?;
    *bytes = tail;
    std::str::from_utf8(text).ok()
}

fn object<T: serde::de::DeserializeOwned>(raw: &str) -> Option<T> {
    let bytes = URL_SAFE_NO_PAD.decode(raw).ok()?;
    if bytes.iter().find(|c| !c.is_ascii_whitespace()) != Some(&b'{') {
        return None;
    }
    serde_json::from_slice(&bytes).ok()
}

impl Access {
    /// Validate a supplied, nonempty bundle against the invitation and
    /// locally computed journal id. Only direct pairings may omit it.
    pub fn decode(wire: &[u8], route: &Route, jid: &str, now: u64) -> Option<Self> {
        let mut rest = wire.strip_prefix(&[2])?;
        let origin = field(&mut rest)?;
        if !canonical_origin(origin) || matches!(route,Route::Relay(expected) if expected!=origin) {
            return None;
        }
        let url = url::Url::parse(origin).ok()?;
        let token = field(&mut rest)?;
        let expires = u64::from_be_bytes(rest.try_into().ok()?);
        let mut parts = token.split('.');
        let header: Header = object(parts.next()?)?;
        let claims: Claims = object(parts.next()?)?;
        let signature = parts.next()?;
        if signature.len() != 86 || parts.next().is_some() {
            return None;
        }
        if URL_SAFE_NO_PAD.decode(signature).ok()?.len() != 64 {
            return None;
        }
        if header.alg != "EdDSA"
            || header.typ != "JWT"
            || !uuid7(&header.kid)
            || claims.ver != 2
            || claims.scope != "session.dial"
            || claims.aud != "spl-relay"
            || claims.iss != url.host_str()?
            || claims.instance_id != jid
            || claims.sub != format!("instance:{jid}")
            || claims.exp != expires
            || expires <= claims.iat
            || expires <= now
            || !uuid7(&claims.jti)
        {
            return None;
        }
        Some(Self {
            origin: origin.to_owned(),
            bearer: Zeroizing::new(token.to_owned()),
            expires,
        })
    }
    /// The canonical origin authenticated inside `PAIR_HOME`.
    pub fn origin(&self) -> &str {
        &self.origin
    }
    /// Expiration in Unix seconds, also bound by the token.
    pub fn expires(&self) -> u64 {
        self.expires
    }
    /// Return only for this exact origin and while still fresh.
    pub fn bearer(&self, origin: &str, now: u64) -> Option<&str> {
        (origin == self.origin && self.expires > now).then_some(self.bearer.as_str())
    }
}
