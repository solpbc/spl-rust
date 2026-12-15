// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 sol pbc

//! Two small half-closed streams. Each direction fits its initial credit.
use spl_core::{
    frame::{
        FLAG_CLOSE, FLAG_DATA, FLAG_OPEN, FLAG_RESET, FLAG_WINDOW, Frame, HEADER_LEN,
        RECOMMENDED_CHUNK, RESET_FLOW_CONTROL_ERROR, RESET_PROTOCOL_ERROR, flags_valid,
    },
    http,
    mux::INITIAL_WINDOW,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

const LIMIT: usize = INITIAL_WINDOW / 2;
pub(super) struct Post {
    id: u32,
    bytes: Vec<u8>,
    credit: usize,
}

fn post(id: u32, path: &str, mime: &str, body: &[u8]) -> Option<Post> {
    let message = http::build_request("POST", path, &[("content-type".into(), mime.into())], body);
    if message.len() > LIMIT {
        return None;
    }
    let mut bytes = Vec::new();
    let mut parts = message.chunks(RECOMMENDED_CHUNK).peekable();
    let mut flags = FLAG_OPEN | FLAG_DATA;
    while let Some(chunk) = parts.next() {
        if parts.peek().is_none() {
            flags |= FLAG_CLOSE;
        }
        bytes.extend(Frame::new(id, flags, chunk.to_vec()).encode().ok()?);
        flags = FLAG_DATA;
    }
    Some(Post {
        id,
        bytes,
        credit: INITIAL_WINDOW - message.len(),
    })
}
pub(super) fn issuance(body: &[u8]) -> Option<Post> {
    post(1, "/app/network/pair", "application/json", body)
}
pub(super) fn commit(body: &[u8; 33]) -> Option<Post> {
    post(
        3,
        "/app/network/pair/commit",
        "application/octet-stream",
        body,
    )
}

async fn read(io: &mut (impl AsyncRead + Unpin)) -> Option<Frame> {
    let mut header = [0; HEADER_LEN];
    io.read_exact(&mut header).await.ok()?;
    let id = u32::from_be_bytes(header[..4].try_into().ok()?);
    let n = u32::from_be_bytes([0, header[5], header[6], header[7]]) as usize;
    if n > LIMIT {
        return None;
    }
    let mut payload = vec![0; n];
    io.read_exact(&mut payload).await.ok()?;
    Some(Frame::new(id, header[4], payload))
}

async fn send(io: &mut (impl AsyncWrite + Unpin), frame: Frame) -> Option<()> {
    io.write_all(&frame.encode().ok()?).await.ok()?;
    io.flush().await.ok()
}

fn text(value: &str) -> bool {
    value.bytes().all(|b| b == b'\t' || !b.is_ascii_control())
}
fn token(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_\x60|~".contains(&b)
}

// General HTTP parsing tolerates trailing bytes and discards bodies on 204.
// Here a single exact response must occupy the whole stream.
fn response(id: u32, bytes: &[u8]) -> Option<Vec<u8>> {
    let end = bytes.windows(4).position(|s| s == b"\r\n\r\n")?;
    let mut lines = std::str::from_utf8(&bytes[..end]).ok()?.split("\r\n");
    let mut status = lines.next()?.splitn(3, ' ');
    if status.next()? != "HTTP/1.1" {
        return None;
    }
    let code = status.next()?;
    if !text(status.next()?) {
        return None;
    }
    let body = &bytes[end + 4..];
    if (id == 1 && code != "200") || (id == 3 && (code != "204" || !body.is_empty())) {
        return None;
    }
    let mut length = None;
    for line in lines {
        let (name, value) = line.split_once(':')?;
        if name.is_empty()
            || !name.bytes().all(token)
            || !text(value)
            || name.eq_ignore_ascii_case("transfer-encoding")
        {
            return None;
        }
        if name.eq_ignore_ascii_case("content-length") {
            let n = value.trim_ascii();
            if length.is_some() || !n.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            length = Some(n.parse::<usize>().ok()?);
        }
    }
    if length.is_some_and(|n| n != body.len()) {
        return None;
    }
    Some(body.to_vec())
}

pub(super) async fn exchange(
    io: &mut (impl AsyncRead + AsyncWrite + Unpin),
    post: Post,
) -> Option<Vec<u8>> {
    io.write_all(&post.bytes).await.ok()?;
    io.flush().await.ok()?;
    let mut response_bytes = Vec::new();
    let mut credit = post.credit;
    loop {
        let frame = read(io).await?;
        let id = frame.stream_id;
        if let Some(pong) = frame.control_pong() {
            send(io, pong).await?;
            continue;
        }
        if frame.control_pong_nonce().is_some() {
            continue;
        }
        if id == 0 {
            return None;
        }
        if id != post.id && matches!(frame.flags, FLAG_CLOSE | FLAG_RESET) {
            continue;
        }
        if id != post.id
            || !flags_valid(frame.flags)
            || frame.flags & FLAG_OPEN != 0
            || (frame.flags == FLAG_WINDOW && frame.payload.len() != 4)
            || frame.flags & (FLAG_CLOSE | FLAG_DATA | FLAG_RESET | FLAG_WINDOW) == 0
        {
            send(io, Frame::reset(id, RESET_PROTOCOL_ERROR)).await?;
            return None;
        }
        if frame.flags == FLAG_RESET {
            return None;
        }
        if frame.flags == FLAG_WINDOW {
            credit = credit.checked_add(frame.window_credit()? as usize)?;
            if credit > i32::MAX as usize {
                send(io, Frame::reset(id, RESET_FLOW_CONTROL_ERROR)).await?;
                return None;
            }
            continue;
        }
        if response_bytes.len() + frame.payload.len() > LIMIT {
            return None;
        }
        response_bytes.extend(frame.payload);
        if frame.flags & FLAG_CLOSE != 0 {
            return response(id, &response_bytes);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::duplex;

    #[tokio::test]
    async fn fragmented_reply_with_credit_and_control_traffic() {
        let (mut client, mut home) = duplex(17);
        let task =
            tokio::spawn(async move { exchange(&mut client, issuance(b"{}").unwrap()).await });
        let request = read(&mut home).await.unwrap();
        assert_eq!(request.stream_id, 1);
        assert_eq!(request.flags, FLAG_OPEN | FLAG_DATA | FLAG_CLOSE);
        send(&mut home, Frame::window(1, 3)).await.unwrap();
        send(&mut home, Frame::control_ping([1; 8])).await.unwrap();
        assert_eq!(
            read(&mut home).await.unwrap().control_pong_nonce(),
            Some([1; 8])
        );
        send(
            &mut home,
            Frame::new(
                1,
                FLAG_DATA,
                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r".to_vec(),
            ),
        )
        .await
        .unwrap();
        send(
            &mut home,
            Frame::new(1, FLAG_DATA | FLAG_CLOSE, b"\n\r\n{}".to_vec()),
        )
        .await
        .unwrap();
        assert_eq!(task.await.unwrap().unwrap(), b"{}");
    }

    #[test]
    fn reject_ambiguous_or_incomplete_responses() {
        for bad in [
            "OK\nbad",
            "OK\rbad",
            "OK\r\nX-Example: a\nb",
            "OK\r\nX-Example: \0",
            "OK\r\nX(1): yes",
        ] {
            for (id, code, body) in [(1, 200, "{}"), (3, 204, "")] {
                let raw = format!("HTTP/1.1 {code} {bad}\r\n\r\n{body}");
                assert!(response(id, raw.as_bytes()).is_none());
            }
        }
        assert!(response(3, b"HTTP/1.1 200 OK\r\n\r\n").is_none());
        for raw in [
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\n{}",
            "HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\n{}",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{}",
            "HTTP/1.1 200 OK\r\n\r\n{}",
        ] {
            assert!(response(3, raw.as_bytes()).is_none());
            if raw.contains("Length") || raw.contains("Transfer") {
                assert!(response(1, raw.as_bytes()).is_none());
            }
        }
    }
}
