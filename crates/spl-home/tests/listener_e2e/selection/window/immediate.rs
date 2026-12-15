// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 sol pbc

use super::*;
use std::cell::{Cell, RefCell};

// Poll the real TLS peer after delivery, before returning from the underlying
// write. No scheduler timing is required for the peer to get the first turn.
#[derive(Default)]
struct Turn {
    peer: RefCell<Option<Peer>>,
    exchange: RefCell<Option<(Frame, Vec<u8>)>>,
    stall: Cell<bool>,
    flushed: Cell<bool>,
}

struct Transport<'a>(DuplexStream, &'a Turn);

impl AsyncRead for Transport<'_> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}
impl AsyncWrite for Transport<'_> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.0).poll_write(cx, buf);
        if matches!(result, Poll::Ready(Ok(n)) if n > 0)
            && let Some((expected, response)) = self.1.exchange.take()
        {
            let mut peer = self.1.peer.take().unwrap();
            assert!(
                std::pin::pin!(async {
                    expect_frames(&mut peer, &[expected]).await;
                    transmit(&mut peer, &response).await;
                })
                .poll(cx)
                .is_ready()
            );
            self.1.peer.replace(Some(peer));
            // Model a successful last write consuming the final budget unit.
            for _ in 0..1024 {
                if std::pin::pin!(tokio::task::consume_budget())
                    .poll(cx)
                    .is_pending()
                {
                    break;
                }
            }
            assert!(!tokio::task::coop::has_budget_remaining());
        }
        result
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.1.flushed.set(true);
        if self.1.stall.replace(false) {
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        Pin::new(&mut self.0).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

#[tokio::test(start_paused = true)]
async fn reply_delivery_precedes_the_next_read_only_when_flushed() {
    for (half, stall) in [(false, true), (true, true), (false, false), (true, false)] {
        let turn = Turn::default();
        let window = open(Version::Relay);
        let (leg, peer, pending) = hello_over(Version::Relay, W, 0, |s| Transport(s, &turn)).await;
        let claim = window.register().unwrap().claim(leg).unwrap();
        let (issue, staged, peer) = Box::pin(issue(claim, peer, pending, half)).await;
        let (id, flags) = if half { (3, FLAG_OPEN) } else { (1, 0) };
        turn.peer.replace(Some(peer));
        turn.exchange.replace(Some((
            data(1, if half { FLAG_CLOSE } else { 0 }, b"issued"),
            wire(data(id, flags, &staged.commit)),
        )));
        turn.stall.set(stall);
        turn.flushed.set(false);
        let mut issuance = std::pin::pin!(issue.issued([6; 16], b"csr", b"leaf", b"issued"));
        let issued = std::future::poll_fn(|cx| {
            let result = issuance.as_mut().poll(cx);
            assert!(turn.exchange.borrow().is_some() || turn.flushed.get());
            result
        })
        .await;
        assert!(turn.exchange.borrow().is_none());
        if stall {
            assert!(issued.is_err());
        } else {
            assert!(issued.unwrap().request(body).await.is_ok());
        }
    }
}

#[tokio::test(start_paused = true)]
async fn a_control_write_cannot_skip_the_surplus_check() {
    let turn = Turn::default();
    let window = open(Version::Relay);
    let (leg, peer, pending) = hello_over(Version::Relay, W, 0, |s| Transport(s, &turn)).await;
    let claim = window.register().unwrap().claim(leg).unwrap();
    let (issue, staged, mut peer) = Box::pin(issue(claim, peer, pending, false)).await;
    let exchange = issue
        .issued([6; 16], b"csr", b"leaf", b"issued")
        .await
        .unwrap();
    expect_frames(&mut peer, &[data(1, 0, b"issued")]).await;
    let mut request = wire(data(1, 0, &staged.commit));
    request.extend(wire(Frame::control_ping([7; 8])));
    transmit(&mut peer, &request).await;
    turn.peer.replace(Some(peer));
    turn.exchange.replace(Some((
        Frame::new(0, FLAG_PONG, vec![7; 8]),
        wire(data(1, 0, b"extra")),
    )));
    assert!(exchange.request(body).await.is_err());
    assert!(turn.exchange.borrow().is_none());
    assert!(window.register().is_some());
}
