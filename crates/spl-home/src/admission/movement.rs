// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 sol pbc

//! SPL/2 Phone move and revocation. No mux, retries or storage on this leg.

use rustls::{
    SignatureScheme, crypto::aws_lc_rs::default_provider, pki_types::PrivateKeyDer, sign::Signer,
};
use spl_core::movement::{MoveRequest, Receipt, identity_input};

use super::{
    AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, Handle, HomeError, Instant, MoveLeg,
    bounded,
};

/// The journal supplies its existing identity key separately from the boot TLS key.
pub struct JournalSigner(Box<dyn Signer>);

impl JournalSigner {
    /// Load only a P-256 SHA-256 signer from the configured journal CA.
    ///
    /// # Errors
    /// Refuses unsupported or malformed keys.
    pub fn new(key: PrivateKeyDer<'static>) -> Result<Self, HomeError> {
        let key = default_provider()
            .key_provider
            .load_private_key(key)
            .map_err(|_| HomeError::TlsConfig)?;
        let signer = key
            .choose_scheme(&[SignatureScheme::ECDSA_NISTP256_SHA256])
            .ok_or(HomeError::TlsConfig)?;
        Ok(Self(signer))
    }

    pub(super) fn sign(&self, input: &[u8]) -> Result<Vec<u8>, HomeError> {
        self.0.sign(input).map_err(|_| HomeError::Tls)
    }

    fn identity(&self, binding: &[u8; 32], predecessor: &Handle) -> Result<Vec<u8>, HomeError> {
        let input = identity_input(binding, predecessor).ok_or(HomeError::Tls)?;
        let signature = self.sign(&input)?;
        let size = u16::try_from(signature.len()).map_err(|_| HomeError::Tls)?;
        Ok([&[0x33][..], &size.to_be_bytes(), &signature].concat())
    }
}

async fn read_request(io: &mut (impl AsyncRead + Unpin)) -> Result<MoveRequest, HomeError> {
    if io.read_u8().await.map_err(|_| HomeError::PeerGone)? != 0x31 {
        return Err(HomeError::Closed);
    }
    let mut wire = vec![0x31; 51];
    io.read_exact(&mut wire[1..])
        .await
        .map_err(|_| HomeError::PeerGone)?;
    let len = u16::from_be_bytes([wire[49], wire[50]]);
    if len == 0 {
        return Err(HomeError::Closed);
    }
    wire.resize(51 + usize::from(len), 0);
    io.read_exact(&mut wire[51..])
        .await
        .map_err(|_| HomeError::PeerGone)?;
    MoveRequest::decode(&wire).ok_or(HomeError::Closed)
}

async fn flush(io: &mut (impl AsyncWrite + Unpin), wire: &[u8]) -> Result<(), HomeError> {
    io.write_all(wire).await.map_err(|_| HomeError::PeerGone)?;
    io.flush().await.map_err(|_| HomeError::PeerGone)
}

/// A single received request on the authenticated predecessor leg.
pub struct MoveExchange<S> {
    leg: MoveLeg<S>,
    request: MoveRequest,
    deadline: Instant,
}

impl<S: AsyncRead + AsyncWrite + Unpin> MoveLeg<S> {
    /// Sign the original connection binding and predecessor. Flush the identity
    /// before reading MOVE. The same deadline applies through the MOVED reply.
    ///
    /// # Errors
    /// Closes on signing, cancellation, framing, deadline or I/O failure.
    pub async fn receive(
        mut self,
        signer: &JournalSigner,
        deadline: Instant,
    ) -> Result<MoveExchange<S>, HomeError> {
        let identity = bounded(&mut self.cancel, deadline, async {
            signer.identity(&self.binding, &self.predecessor)
        })
        .await?;
        bounded(&mut self.cancel, deadline, flush(&mut self.tls, &identity)).await?;
        let request = bounded(&mut self.cancel, deadline, read_request(&mut self.tls)).await?;
        Ok(MoveExchange {
            leg: self,
            request,
            deadline,
        })
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> MoveExchange<S> {
    /// Recheck predecessor authority and expiry under the journal lock before
    /// validating the CSR, issuing a successor or authorizing a replay.
    pub fn request(&self) -> (Handle, &MoveRequest) {
        (self.leg.predecessor, &self.request)
    }

    /// Send only after durable persistence and current authorization. The
    /// receipt must belong to this predecessor and byte-identical operation.
    ///
    /// # Errors
    /// Close without retry on mismatch, cancellation, expiry or I/O failure.
    pub async fn respond(mut self, receipt: &Receipt) -> Result<(), HomeError> {
        let frame = receipt
            .response_for(self.leg.predecessor, &self.request)
            .and_then(spl_core::movement::Moved::wire)
            .ok_or(HomeError::Closed)?;
        bounded(
            &mut self.leg.cancel,
            self.deadline,
            flush(&mut self.leg.tls, &frame),
        )
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn no_handoff_on_cancellation_inside_sign_or_final_read() {
        for signal in [true, false] {
            let (tx, mut cancel) = tokio::sync::oneshot::channel();
            let result = bounded(
                &mut cancel,
                Instant::now() + std::time::Duration::from_secs(5),
                async move {
                    if signal {
                        let _ = tx.send(());
                    } else {
                        drop(tx);
                    }
                    Ok([1; 32])
                },
            )
            .await;
            assert_eq!(result, Err(HomeError::Closed));
        }
    }

    #[tokio::test]
    async fn cancelled_signer_is_never_polled_when_cooperative_budget_is_spent()
    -> Result<(), tokio::task::JoinError> {
        tokio::spawn(async {
            let (tx, mut cancel) = tokio::sync::oneshot::channel();
            assert!(tx.send(()).is_ok());
            while tokio::task::coop::has_budget_remaining() {
                tokio::task::consume_budget().await;
            }
            let mut invoked = false;
            let result = bounded(
                &mut cancel,
                Instant::now() + std::time::Duration::from_secs(5),
                async {
                    invoked = true;
                    Ok(())
                },
            )
            .await;
            assert!(!invoked);
            assert_eq!(result, Err(HomeError::Closed));
        })
        .await
    }
}
