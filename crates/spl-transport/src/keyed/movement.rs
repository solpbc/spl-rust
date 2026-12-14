// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 sol pbc

//! One phone move attempt. The boot TLS certificate is never a journal identity.
use super::{
    AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, AtomicBool, CertificateDer, Failure,
    Instant, Ordering, ProofKind, authenticate, bounded, ca, failure,
};
use spl_core::{
    generation::Parents,
    movement::{MoveRequest, Moved, identity_input},
    relay_window::jid_bytes_from_spki,
};
use tokio_rustls::client::TlsStream;
use webpki::{EndEntityCert, aws_lc_rs::ECDSA_P256_SHA256 as ALG};

/// Use only after establishing that the device-bound traffic key is absent.
pub struct Restored<'a> {
    /// Predecessor handle.
    pub id: [u8; 16],
    /// Migratable parent paired with this handle.
    pub migration: &'a [u8; 32],
    /// Journal CA retained from pairing, never supplied by this connection.
    pub ca_der: &'a [u8],
}

/// An operation already persisted alongside the new private key.
/// Retry only with the original signed CSR and nonce.
pub struct Operation<'a> {
    /// Random operation identifier.
    pub id: [u8; 16],
    /// Original secret nonce.
    pub nonce: &'a [u8; 32],
    /// Original signed DER request.
    pub csr: &'a [u8],
    /// SPKI from the staged P-256 device key.
    pub spki: &'a [u8],
}

/// Verified pending successor. Protect the complete response and both parents.
/// Keep the predecessor until a verified successor traffic admission.
pub struct Successor {
    /// Exact MOVED, including secret home nonce.
    pub response: Moved,
    /// Parents for the new generation.
    pub parents: Parents,
    /// SHA-256 of the issued leaf.
    pub cid: [u8; 32],
}

struct Identified<S>(TlsStream<S>);

impl<S: AsyncRead + AsyncWrite + Unpin> Identified<S> {
    async fn verify(
        mut tls: TlsStream<S>,
        binding: &[u8; 32],
        id: &[u8; 16],
        issuer: &EndEntityCert<'_>,
    ) -> Option<Self> {
        if tls.read_u8().await.ok()? != 0x33 {
            return None;
        }
        let len = usize::from(tls.read_u16().await.ok()?);
        let mut signature = [0; 72];
        let sig = signature.get_mut(..len)?;
        tls.read_exact(sig).await.ok()?;
        issuer
            .verify_signature(ALG, &identity_input(binding, id)?, sig)
            .ok()?;
        Some(Self(tls))
    }

    async fn send(
        mut self,
        op: &Operation<'_>,
        wrote: &AtomicBool,
        deadline: Instant,
    ) -> Option<(MoveRequest, Moved)> {
        let wire = MoveRequest::encode(&op.id, op.nonce, op.csr)?;
        let request = MoveRequest::decode(&wire)?;
        if Instant::now() >= deadline {
            return None;
        }
        wrote.store(true, Ordering::Release);
        self.0.write_all(&wire).await.ok()?;
        self.0.flush().await.ok()?;
        let mut response = vec![0; 67];
        self.0.read_exact(&mut response).await.ok()?;
        if response[0] != 0x32 {
            return None;
        }
        let size = u16::from_be_bytes([response[65], response[66]]);
        response.resize(67 + usize::from(size), 0);
        self.0.read_exact(&mut response[67..]).await.ok()?;
        Some((request, Moved::decode(&response)?))
    }
}

fn verified(issuer: &EndEntityCert<'_>, spki: &[u8], der: &[u8]) -> Option<()> {
    let cert = CertificateDer::from(der);
    let leaf = EndEntityCert::try_from(&cert).ok()?;
    if leaf.issuer() != issuer.subject()
        || leaf.subject_public_key_info().as_ref() != spki
        || ca::signature_algorithm(der).ok()? != ALG.signature_alg_id().as_ref()
    {
        return None;
    }
    let (tbs, sig) = ca::extract_tbs_and_signature(der).ok()?;
    issuer.verify_signature(ALG, &tbs, &sig).ok()
}

/// Authenticate the original journal, then send one staged MOVE over a fresh
/// stream. No HTTP, automatic retry or local storage. Cancellation can lose
/// the response after issuance. Retain the staged operation for exact replay.
///
/// # Errors
/// Returns [`Failure::Uncertain`] after a possible write, including on an
/// invalid response. Only a verified revocation names a retired predecessor.
pub async fn move_device<S: AsyncRead + AsyncWrite + Unpin>(
    stream: S,
    old: Restored<'_>,
    op: Operation<'_>,
    deadline: Instant,
) -> Result<Successor, Failure> {
    let wrote = AtomicBool::new(false);
    let exchange = async {
        let off = Failure::Unavailable;
        let cert = CertificateDer::from(old.ca_der);
        let issuer = EndEntityCert::try_from(&cert).map_err(|_| off)?;
        let jid =
            jid_bytes_from_spki(issuer.subject_public_key_info().as_ref()).map_err(|_| off)?;
        if !ca::is_ec_p256_spki(op.spki) || ca::csr_spki(op.csr).ok() != Some(op.spki) {
            return Err(off);
        }
        let (tls, binding) =
            authenticate(stream, ProofKind::Move, old.id, old.migration, deadline).await?;
        let leg = Identified::verify(tls, &binding, &old.id, &issuer)
            .await
            .ok_or(off)?;
        let (request, response) = leg
            .send(&op, &wrote, deadline)
            .await
            .ok_or_else(|| failure(&wrote))?;
        if response.successor() == old.id {
            return Err(Failure::Uncertain);
        }
        verified(&issuer, op.spki, response.leaf()).ok_or(Failure::Uncertain)?;
        let parents = response
            .parents(&request, old.migration, &jid)
            .ok_or(Failure::Uncertain)?;
        Ok(Successor {
            cid: ca::sha256(response.leaf()),
            response,
            parents,
        })
    };
    bounded(exchange, deadline, &wrote).await
}
