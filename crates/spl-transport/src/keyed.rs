// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 sol pbc

//! SPL/2 traffic and phone move over one new inner connection (proto/spl2.md, Transport
//! and Device and home proof). A transport certificate cannot authorize HTTP.
use crate::connection::{RefusalNaming, run_request_over_stream_with_options};
use rustls::{
    ClientConfig, DigitallySignedStruct, Error, ProtocolVersion, SignatureScheme,
    client::{
        Resumption,
        danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    },
    crypto::{
        aws_lc_rs::{default_provider, kx_group},
        verify_tls13_signature,
    },
    pki_types::{CertificateDer, ServerName, UnixTime},
};
use spl_core::{
    ca,
    http::HttpResponse,
    proof::{Outcome, Pending, ProofKind},
};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    time::{Instant, timeout_at},
};
use tokio_rustls::TlsConnector;

const ALPN: &[u8] = b"solstone-spl/2";

#[derive(Debug)]
struct TransportLeaf;

fn valid_leaf(der: &CertificateDer<'_>) -> bool {
    use webpki::aws_lc_rs::{ECDSA_P384_SHA256, ECDSA_P384_SHA384, ECDSA_P384_SHA512};
    let Ok(leaf) = webpki::EndEntityCert::try_from(der) else {
        return false;
    };
    let Ok((tbs, sig)) = ca::extract_tbs_and_signature(der) else {
        return false;
    };
    let Ok(alg) = ca::signature_algorithm(der) else {
        return false;
    };
    leaf.issuer() == leaf.subject()
        && [ECDSA_P384_SHA256, ECDSA_P384_SHA384, ECDSA_P384_SHA512]
            .into_iter()
            .any(|a| {
                a.signature_alg_id().as_ref() == alg && leaf.verify_signature(a, &tbs, &sig).is_ok()
            })
}

impl ServerCertVerifier for TransportLeaf {
    fn verify_server_cert(
        &self,
        end: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        if intermediates.is_empty() && valid_leaf(end) {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(Error::InvalidCertificate(
                rustls::CertificateError::BadEncoding,
            ))
        }
    }
    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Err(Error::General("TLS 1.3 required".into()))
    }
    fn verify_tls13_signature(
        &self,
        msg: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls13_signature(
            msg,
            cert,
            dss,
            &default_provider().signature_verification_algorithms,
        )
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ECDSA_NISTP384_SHA384]
    }
}

fn connector() -> Result<TlsConnector, Failure> {
    let mut provider = default_provider();
    provider.kx_groups = vec![kx_group::X25519MLKEM768, kx_group::SECP384R1];
    let mut cfg = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|_| Failure::Unavailable)?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(TransportLeaf))
        .with_no_client_auth();
    cfg.alpn_protocols = vec![ALPN.to_vec()];
    cfg.resumption = Resumption::disabled();
    cfg.enable_early_data = false;
    Ok(TlsConnector::from(Arc::new(cfg)))
}

/// A single approved traffic generation. Never log the handle or parent.
pub struct Generation<'a> {
    /// The selected handle.
    pub id: [u8; 16],
    /// Device-bound traffic parent for this handle.
    pub device: &'a [u8; 32],
}

/// Failure of one leg. Never negotiate a legacy retry.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Failure {
    /// Keep local state. No traffic request, MOVE or COMMIT started.
    /// Pairing issuance and staging may already have happened.
    Unavailable,
    /// Verified for this handle only. Compare with the current generation before retirement.
    Revoked([u8; 16]),
    /// The request may have reached the journal.
    Uncertain,
}

/// A framed HTTP request that may only be sent after traffic admission.
pub struct Request<'a> {
    /// HTTP method.
    pub method: &'a str,
    /// Request target.
    pub path: &'a str,
    /// Request headers.
    pub headers: &'a [(String, String)],
    /// Request body.
    pub body: &'a [u8],
}

mod carriers;
pub use carriers::{CarrierRoute, Carriers};
mod hosted;
mod identity;
pub use hosted::{RelayDevice, pair_relay_home, pair_relay_home_with_options};
pub use identity::staged_mark;
mod pairing;
pub use pairing::{Enrollment, PairingLeg, Unconfirmed, pair_direct_home, pair_home};
mod native_move;
pub use native_move::NativeMove;
mod movement;
pub use movement::{Operation, Restored, Successor, move_device};

async fn inner<S: AsyncRead + AsyncWrite + Unpin>(
    stream: S,
    deadline: Instant,
) -> Result<(tokio_rustls::client::TlsStream<S>, [u8; 32]), Failure> {
    let failed = || Failure::Unavailable;
    let tls = connector()?
        .connect(crate::tls::pinned_server_name(), stream)
        .await
        .map_err(|_| failed())?;
    let (_, session) = tls.get_ref();
    if session.protocol_version() != Some(ProtocolVersion::TLSv1_3)
        || session.alpn_protocol() != Some(ALPN)
        || Instant::now() >= deadline
    {
        return Err(failed());
    }
    let binding = session
        .export_keying_material([0; 32], b"EXPORTER-Channel-Binding", Some(&[]))
        .map_err(|_| failed())?;
    Ok((tls, binding))
}

async fn authenticate<S: AsyncRead + AsyncWrite + Unpin>(
    stream: S,
    kind: ProofKind,
    id: [u8; 16],
    parent: &[u8; 32],
    deadline: Instant,
) -> Result<(tokio_rustls::client::TlsStream<S>, [u8; 32]), Failure> {
    let failed = || Failure::Unavailable;
    let (mut tls, binding) = inner(stream, deadline).await?;
    let (pending, auth) = Pending::begin(kind, id, binding, parent).ok_or_else(failed)?;
    tls.write_all(&auth).await.map_err(|_| failed())?;
    tls.flush().await.map_err(|_| failed())?;
    let mut verdict = [0; 34];
    tls.read_exact(&mut verdict).await.map_err(|_| failed())?;
    match pending.finish(&verdict) {
        Outcome::Traffic(found) if kind == ProofKind::Traffic && found == id => {}
        Outcome::MoveOnly(found) if kind == ProofKind::Move && found == id => {}
        Outcome::Revoked(found) if found == id => return Err(Failure::Revoked(id)),
        _ => return Err(failed()),
    }

    if Instant::now() >= deadline {
        return Err(failed());
    }
    Ok((tls, binding))
}

fn failure(wrote: &AtomicBool) -> Failure {
    if wrote.load(Ordering::Acquire) {
        Failure::Uncertain
    } else {
        Failure::Unavailable
    }
}

/// Use a fresh direct or relayed stream. The deadline covers TLS through response.
/// Dropping the future closes the leg. The caller must not infer non-delivery from cancellation.
///
/// # Errors
/// Returns [`Failure`] without replay on any failed phase.
pub async fn request<S: AsyncRead + AsyncWrite + Unpin>(
    stream: S,
    generation: Generation<'_>,
    req: Request<'_>,
    deadline: Instant,
) -> Result<HttpResponse, Failure> {
    request_after_admission(stream, generation, req, deadline, |_| {
        std::future::ready(true)
    })
    .await
}

/// For a locally approved generation awaiting its first traffic proof.
/// After a verified traffic ok, confirm that exact generation durably
/// before allowing any mux or HTTP bytes. Return false on a stale handle,
/// uncertain storage or refusal. The original deadline still applies.
///
/// # Errors
/// A failed confirmation closes the leg with [`Failure::Unavailable`].
/// After callback invocation, reopen local state on cancellation or
/// uncertainty. Once application writes start, cancellation cannot prove
/// non-delivery. Losing an HTTP response never undoes confirmation.
pub async fn request_after_admission<S, F>(
    stream: S,
    generation: Generation<'_>,
    req: Request<'_>,
    deadline: Instant,
    confirm: impl FnOnce([u8; 16]) -> F,
) -> Result<HttpResponse, Failure>
where
    S: AsyncRead + AsyncWrite + Unpin,
    F: Future<Output = bool>,
{
    let wrote = AtomicBool::new(false);
    let exchange = async {
        let tls = admit_traffic(stream, generation, deadline, confirm).await?;
        run_request_over_stream_with_options(
            tls,
            req.method,
            req.path,
            req.headers,
            req.body,
            spl_core::mux::MAX_ASSEMBLED_BYTES,
            None,
            &wrote,
            RefusalNaming::Never,
        )
        .await
        .map_err(|_| failure(&wrote))
    };
    bounded(exchange, deadline, &wrote).await
}

// Both ordinary requests and persistent carriers pass this same gate.
async fn admit_traffic<S, F>(
    stream: S,
    generation: Generation<'_>,
    deadline: Instant,
    confirm: impl FnOnce([u8; 16]) -> F,
) -> Result<tokio_rustls::client::TlsStream<S>, Failure>
where
    S: AsyncRead + AsyncWrite + Unpin,
    F: Future<Output = bool>,
{
    let (tls, _) = authenticate(
        stream,
        ProofKind::Traffic,
        generation.id,
        generation.device,
        deadline,
    )
    .await?;
    if !confirm(generation.id).await || Instant::now() >= deadline {
        return Err(Failure::Unavailable);
    }
    Ok(tls)
}

async fn bounded<T>(
    exchange: impl Future<Output = Result<T, Failure>>,
    deadline: Instant,
    wrote: &AtomicBool,
) -> Result<T, Failure> {
    let failed = || failure(wrote);
    let mut exchange = std::pin::pin!(exchange);
    timeout_at(
        deadline,
        std::future::poll_fn(|cx| {
            if Instant::now() >= deadline {
                return std::task::Poll::Ready(Err(failed()));
            }
            let result = exchange.as_mut().poll(cx);
            if Instant::now() >= deadline {
                return std::task::Poll::Ready(Err(failed()));
            }
            result
        }),
    )
    .await
    .map_err(|_| failed())?
}

#[cfg(test)]
mod tests;
