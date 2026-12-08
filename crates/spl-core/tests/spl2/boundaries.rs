// SPDX-License-Identifier: AGPL-3.0-only
//! Draft SPL/2 proof-to-mux boundary. A fragmented reader still delivers one
//! exact pre-mux frame. Extra bytes stay buffered until the verdict admits.
use super::*;
use std::io::{Cursor, Read};

struct Fragmented<T>(T);
impl<T: Read> Read for Fragmented<T> {
    fn read(&mut self, bytes: &mut [u8]) -> std::io::Result<usize> {
        let size = bytes.len().min(3);
        self.0.read(&mut bytes[..size])
    }
}

#[test]
fn admission_controls_buffered_application_bytes() {
    let corpus: J = serde_json::from_str(include_str!("vectors.json")).unwrap();
    let fixture = &corpus["fixture"];
    let (_, keys) = pair(fixture, 7, &[]);
    let id = b(fixture, "handle");
    let cb = b(fixture, "auth_cb");
    let auth = proof_auth(&keys, &id, &cb, 0);
    let ok = verdict(&keys, &id, &cb, &auth, 0);
    let revoked = verdict(&keys, &id, &cb, &auth, 1);
    let ping = [0, 0, 0, 0, 0x20, 0, 0, 8, 1, 2, 3, 4, 5, 6, 7, 8];
    for (frame, admitted) in [(ok, true), (revoked, false)] {
        let mut wire = Fragmented(Cursor::new([frame.as_slice(), &ping].concat()));
        let mut proof = [0; 34];
        wire.read_exact(&mut proof).unwrap();
        let may_open_mux = action(&keys, &id, &cb, &auth, &proof) == "admit";
        assert_eq!(may_open_mux, admitted);
        assert_eq!(wire.0.position(), 34);
        if may_open_mux {
            let mut application = [0; 16];
            wire.read_exact(&mut application).unwrap();
            assert_eq!(application, ping);
        }
    }
}
