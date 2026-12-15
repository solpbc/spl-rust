// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 sol pbc

//! Thread-safe opaque `u64` handle registries for pairing operations,
//! persistent sessions, and streaming HTTP exchanges.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use spl_transport::session::{
    SessionStreamReader, SessionStreamWriter, SplSession, StreamCancelHandle,
};
use tokio::sync::{Mutex as AsyncMutex, watch};

pub(crate) struct ManagedStream {
    pub(crate) session_id: u64,
    pub(crate) writer: AsyncMutex<SessionStreamWriter>,
    pub(crate) reader: AsyncMutex<SessionStreamReader>,
    pub(crate) cancel: StreamCancelHandle,
}

pub(crate) struct Registries {
    next_id: AtomicU64,
    pair_ops: Mutex<HashMap<u64, watch::Sender<bool>>>,
    sessions: Mutex<HashMap<u64, Arc<SplSession>>>,
    streams: Mutex<HashMap<u64, Arc<ManagedStream>>>,
}

impl Registries {
    fn new() -> Self {
        Self {
            next_id: AtomicU64::new(1),
            pair_ops: Mutex::new(HashMap::new()),
            sessions: Mutex::new(HashMap::new()),
            streams: Mutex::new(HashMap::new()),
        }
    }

    pub(crate) fn register_pair_op(
        &self,
        requested_id: Option<u64>,
    ) -> Result<(u64, watch::Receiver<bool>), &'static str> {
        let mut guard = self
            .pair_ops
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let id = if let Some(explicit) = requested_id.filter(|id| *id != 0) {
            if guard.contains_key(&explicit) {
                return Err("pair op_id is already active");
            }
            explicit
        } else {
            loop {
                let candidate = self.next_id.fetch_add(1, Ordering::Relaxed);
                if candidate != 0 && !guard.contains_key(&candidate) {
                    break candidate;
                }
            }
        };
        let (tx, rx) = watch::channel(false);
        guard.insert(id, tx);
        Ok((id, rx))
    }

    pub(crate) fn cancel_pair_op(&self, id: u64) -> bool {
        let tx = self
            .pair_ops
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&id);
        if let Some(tx) = tx {
            let _ = tx.send_replace(true);
            true
        } else {
            false
        }
    }

    pub(crate) fn finish_pair_op(&self, id: u64) {
        self.pair_ops
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&id);
    }

    pub(crate) fn insert_session(&self, session: Arc<SplSession>) -> u64 {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        self.sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(id, session);
        id
    }

    pub(crate) fn get_session(&self, id: u64) -> Option<Arc<SplSession>> {
        self.sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&id)
            .cloned()
    }

    pub(crate) fn remove_session(&self, id: u64) -> Option<Arc<SplSession>> {
        self.sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&id)
    }

    pub(crate) fn insert_stream(&self, stream: ManagedStream) -> u64 {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        self.streams
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(id, Arc::new(stream));
        id
    }

    pub(crate) fn get_stream(&self, id: u64) -> Option<Arc<ManagedStream>> {
        self.streams
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&id)
            .cloned()
    }

    pub(crate) fn remove_stream(&self, id: u64) -> Option<Arc<ManagedStream>> {
        self.streams
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&id)
    }

    pub(crate) fn cancel_streams_for_session(&self, session_id: u64) {
        let matching: Vec<Arc<ManagedStream>> = {
            let mut guard = self
                .streams
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let ids: Vec<u64> = guard
                .iter()
                .filter_map(|(&id, s)| (s.session_id == session_id).then_some(id))
                .collect();
            ids.into_iter().filter_map(|id| guard.remove(&id)).collect()
        };
        for stream in matching {
            stream.cancel.cancel();
        }
    }
}

static REGISTRIES: OnceLock<Registries> = OnceLock::new();

pub(crate) fn registries() -> &'static Registries {
    REGISTRIES.get_or_init(Registries::new)
}

#[cfg(test)]
#[expect(
    clippy::expect_used,
    reason = "unit tests assert registry registration invariants directly"
)]
mod tests {
    use super::*;

    #[test]
    fn pair_cancel_before_wait_never_loses_wakeup_and_rejects_duplicate_op_id() {
        let reg = Registries::new();
        let (id, mut rx) = reg.register_pair_op(Some(77)).expect("register op 77");
        assert_eq!(id, 77);
        assert!(
            reg.register_pair_op(Some(77)).is_err(),
            "duplicate active op_id must be rejected"
        );
        // Cancel BEFORE any async select/wait is polled.
        assert!(reg.cancel_pair_op(77));
        assert!(!reg.cancel_pair_op(77));
        assert!(
            *rx.borrow_and_update(),
            "pre-wait cancel must be observed immediately without lost wakeup"
        );

        // Auto-assigned op_id must skip an explicit active op_id matching next_id.
        let (_explicit, _rx_explicit) = reg.register_pair_op(Some(1)).expect("register op 1");
        let (auto_id, _rx_auto) = reg.register_pair_op(None).expect("register auto op");
        assert_ne!(auto_id, 1);
    }
}
