// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 sol pbc

//! SPL/2 Legacy migration. Only the selected, admitted mTLS session owns
//! the migration exporter. The journal controls opt-in and authorization.

use super::{
    Arc, AsyncRead, AsyncWrite, CarrierClose, CarrierTally, DriverCommand, DriverStream, HashMap,
    HomeConnection, HomeError, HomeStream, Instant, MuxLimits, Ordering, Pin, STREAM_LIVE,
    StreamStatus, mpsc,
};
use rustls::{NamedGroup, ProtocolVersion, ServerConnection};
use spl_core::{ca::sha256, generation::Parents, migration::Migration};
use tokio::sync::oneshot;
use tokio_rustls::server::TlsStream;

type Handle = [u8; 16];
type Digest = [u8; 32];
type Material = ([u8; 129], Parents);

/// A completed legacy handshake awaiting journal authorization.
pub struct LegacyLeg<S> {
    tls: TlsStream<S>,
    limits: MuxLimits,
}

/// Journal authorization for one linked peer, only when migration is enabled.
#[derive(Clone, Copy)]
pub struct MigrationIdentity {
    /// Journal identity of this listener.
    pub jid: Handle,
    /// Fingerprint accepted by the journal verifier and live ledger.
    pub cid: Digest,
}

fn eligible(
    version: Option<ProtocolVersion>,
    group: Option<NamedGroup>,
    leaf: Option<&[u8]>,
    cid: &Digest,
) -> bool {
    version == Some(ProtocolVersion::TLSv1_3)
        && matches!(
            group,
            Some(NamedGroup::X25519MLKEM768 | NamedGroup::secp384r1)
        )
        && leaf.is_some_and(|der| sha256(der) == *cid)
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send + 'static> LegacyLeg<S> {
    /// Admit only after rechecking legacy eligibility. Register the stop
    /// handle under the admission lock before starting the driver.
    ///
    /// # Errors
    /// Reject invalid mux limits and opt-in without a matching mTLS peer.
    pub fn admit(self, enable: Option<MigrationIdentity>) -> Result<LegacyAdmission, HomeError> {
        if let Some(identity) = enable {
            let tls = self.tls.get_ref().1;
            if !eligible(
                tls.protocol_version(),
                tls.negotiated_key_exchange_group()
                    .map(rustls::crypto::SupportedKxGroup::name),
                tls.peer_certificates()
                    .and_then(|chain| chain.first())
                    .map(AsRef::as_ref),
                &identity.cid,
            ) {
                return Err(HomeError::Closed);
            }
        }
        let (connection, driver) = HomeConnection::from_tls(self.tls, self.limits)?;
        let (stop, cancel) = oneshot::channel();
        let driver = Box::pin(connection.cancellable(driver, cancel));
        let migration = enable.map(|identity| MigrationSource {
            identity,
            commands: connection.commands.clone(),
            carrier: connection.carrier.clone(),
        });
        let stop = LegacyStop {
            carrier: connection.carrier.clone(),
            _cancel: stop,
        };
        Ok(LegacyAdmission {
            connection,
            driver,
            stop,
            migration,
        })
    }
}

impl<S> LegacyLeg<S> {
    pub(crate) fn new(tls: TlsStream<S>, limits: MuxLimits) -> Self {
        Self { tls, limits }
    }
}

/// Selected legacy traffic with an explicit driver and shutdown authority.
pub struct LegacyAdmission {
    /// Legacy mux with the selected limits.
    pub connection: HomeConnection,
    /// Poll only after registration. Join before completing revocation.
    pub driver: Pin<Box<dyn Future<Output = ()> + Send>>,
    /// Drop to cancel this carrier, even during a blocked write.
    pub stop: LegacyStop,
    /// Absent by default, including on pairing carriers.
    pub migration: Option<MigrationSource>,
}

/// Owned by the journal's live carrier registry.
pub struct LegacyStop {
    carrier: Arc<CarrierTally>,
    _cancel: oneshot::Sender<()>,
}

impl Drop for LegacyStop {
    fn drop(&mut self) {
        self.carrier.stopping.store(true, Ordering::Release);
    }
}

/// Only bind this to a stream accepted by its own driver.
#[derive(Clone)]
pub struct MigrationSource {
    identity: MigrationIdentity,
    commands: mpsc::UnboundedSender<DriverCommand>,
    carrier: Arc<CarrierTally>,
}

impl MigrationSource {
    /// Produce the journal handler's request context for this stream.
    pub fn bind(&self, stream: &HomeStream) -> Option<MigrationStream> {
        if !self.commands.same_channel(&stream.commands) {
            return None;
        }
        let bound = MigrationStream {
            source: self.clone(),
            id: stream.id,
            state: stream.state.clone(),
        };
        bound.live().then_some(bound)
    }
}

/// One stream's exporter authority. Never copy into another request context.
#[derive(Clone)]
pub struct MigrationStream {
    source: MigrationSource,
    id: u32,
    state: Arc<StreamStatus>,
}

impl MigrationStream {
    fn live(&self) -> bool {
        self.state.writable.load(Ordering::Acquire)
            && self.state.state.load(Ordering::Acquire) == STREAM_LIVE
            && !self.source.carrier.stopping.load(Ordering::Acquire)
            && self.source.carrier.close.load(Ordering::Acquire) == CarrierClose::Open.code()
            && !self.source.commands.is_closed()
    }

    /// Supply an exact request, fresh collision-checked handle and random
    /// home nonce. Do not hold the journal admission lock across this await.
    ///
    /// # Errors
    /// Refuse malformed, expired, cancelled or undeliverable requests.
    pub async fn prepare(
        &self,
        wire: &[u8],
        id: Handle,
        nonce: Digest,
        deadline: Instant,
    ) -> Result<PendingMigration, HomeError> {
        let identity = self.source.identity;
        let request =
            Migration::receive(identity.jid, identity.cid, wire).ok_or(HomeError::Closed)?;
        if !self.live() || Instant::now() >= deadline {
            return Err(HomeError::Closed);
        }
        let (reply, receive) = oneshot::channel();
        let command = Command {
            stream: self.clone(),
            deadline,
            request,
            id,
            nonce,
            reply,
        };
        self.source
            .commands
            .send(DriverCommand::Migrate(Box::new(command)))
            .map_err(|_| HomeError::Closed)?;
        let material = crate::admission::checked(None, deadline, async {
            receive.await.map_err(|_| HomeError::Closed)
        })
        .await?;
        if !self.live() {
            return Err(HomeError::Closed);
        }
        Ok(PendingMigration {
            stream: self.clone(),
            deadline,
            material,
            id,
        })
    }
}

pub(super) struct Command {
    stream: MigrationStream,
    deadline: Instant,
    request: Migration,
    id: Handle,
    nonce: Digest,
    reply: oneshot::Sender<Material>,
}

impl Command {
    pub(super) fn run(self, streams: &HashMap<u32, DriverStream>, tls: &ServerConnection) -> bool {
        if self.reply.is_closed()
            || Instant::now() >= self.deadline
            || !self.stream.live()
            || !streams
                .get(&self.stream.id)
                .is_some_and(|s| Arc::ptr_eq(&s.state, &self.stream.state))
        {
            return true;
        }
        export(
            self.request,
            self.id,
            self.nonce,
            self.reply,
            |label, ctx| tls.export_keying_material([0; 32], label, Some(ctx)).ok(),
        )
    }
}

// False is fatal to the carrier. Never reuse the connection after an
// exporter failure, even when the requester has already gone away.
fn export(
    request: Migration,
    id: Handle,
    nonce: Digest,
    reply: oneshot::Sender<Material>,
    exporter: impl FnOnce(&[u8], &Digest) -> Option<Digest>,
) -> bool {
    let Some(material) = request.issue(id, nonce, exporter) else {
        return false;
    };
    let _ = reply.send(material);
    true
}

/// Derived but unpublished migration. Drop without changing the journal.
pub struct PendingMigration {
    stream: MigrationStream,
    deadline: Instant,
    id: Handle,
    material: Material,
}

impl PendingMigration {
    /// Under the journal admission lock, recheck authorization, collision
    /// and eligibility. Return true only for durable pending replacement.
    /// If the response is lost after success, leave the pending row intact.
    pub fn publish(
        self,
        persist: impl FnOnce(MigrationIdentity, Handle, Parents) -> bool,
    ) -> Option<[u8; 129]> {
        let (response, parents) = self.material;
        if self.stream.live()
            && Instant::now() < self.deadline
            && persist(self.stream.source.identity, self.id, parents)
            && self.stream.live()
            && Instant::now() < self.deadline
        {
            Some(response)
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_or_ineligible_negotiation_cannot_migrate() {
        let leaf = b"leaf";
        let cid = sha256(leaf);
        let version = Some(ProtocolVersion::TLSv1_3);
        let group = Some(NamedGroup::secp384r1);
        assert!(eligible(version, group, Some(leaf), &cid));
        for (v, g) in [
            (None, group),
            (Some(ProtocolVersion::TLSv1_2), group),
            (version, None),
            (version, Some(NamedGroup::X25519)),
        ] {
            assert!(!eligible(v, g, Some(leaf), &cid));
        }
        assert!(!eligible(version, group, None, &cid));
    }

    #[test]
    fn unavailable_exporter_terminates_without_a_reply() -> Result<(), HomeError> {
        let (send, mut receive) = oneshot::channel();
        let migration =
            Migration::receive([1; 16], [2; 32], &[0x21; 33]).ok_or(HomeError::Closed)?;
        assert!(!export(migration, [3; 16], [4; 32], send, |_, _| None));
        assert!(matches!(
            receive.try_recv(),
            Err(oneshot::error::TryRecvError::Closed)
        ));
        Ok(())
    }
}
