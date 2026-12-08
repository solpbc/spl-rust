// SPDX-License-Identifier: AGPL-3.0-only
//! Home conformance to SPL/2, “Restoring a journal”. The protected state is
//! local. Clients receive the same revoked verdict for both tombstone reasons.
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Removal {
    Replaced,
    Revoked,
}

#[derive(Debug, PartialEq, Eq)]
enum Disposition {
    Active,
    Revoked,
    ListForOwner,
}

type Handle = [u8; 16];

fn restore(
    handle: Handle,
    parents: &BTreeMap<Handle, Handle>,
    current: Option<&BTreeMap<Handle, Removal>>,
) -> Disposition {
    let Some(current) = current else {
        return Disposition::ListForOwner;
    };
    if current.contains_key(&handle) {
        return Disposition::Revoked;
    }
    let mut cursor = handle;
    let mut visited = BTreeSet::from([handle]);
    while let Some(&ancestor) = parents.get(&cursor) {
        if !visited.insert(ancestor) || current.get(&ancestor) == Some(&Removal::Revoked) {
            return Disposition::Revoked;
        }
        cursor = ancestor;
    }
    Disposition::Active
}

#[test]
fn later_revocations_win_without_retiring_healthy_successors() {
    let grandparent = [1; 16];
    let parent = [2; 16];
    let successor = [3; 16];
    let parents = BTreeMap::from([(successor, parent), (parent, grandparent)]);
    let mut current = BTreeMap::from([
        (grandparent, Removal::Replaced),
        (parent, Removal::Replaced),
    ]);
    assert_eq!(
        restore(parent, &parents, Some(&current)),
        Disposition::Revoked
    );
    assert_eq!(
        restore(successor, &parents, Some(&current)),
        Disposition::Active
    );
    current.insert(grandparent, Removal::Revoked);
    assert_eq!(
        restore(grandparent, &parents, Some(&current)),
        Disposition::Revoked
    );
    assert_eq!(
        restore(successor, &parents, Some(&current)),
        Disposition::Revoked
    );
    assert_eq!(
        restore([4; 16], &parents, Some(&current)),
        Disposition::Active
    );
    assert_eq!(
        restore(successor, &parents, None),
        Disposition::ListForOwner
    );
}

/// Abstract the home transaction at its durable commit boundary. A discarded
/// transaction simulates loss before commit, while a lost response leaves the
/// committed generation available on a fresh connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Generation {
    PredecessorWithPendingSuccessor,
    Successor,
    Revoked,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct MoveState {
    active: Generation,
    notices: usize,
}

impl MoveState {
    fn promote(&mut self) -> bool {
        if self.active == Generation::PredecessorWithPendingSuccessor {
            self.active = Generation::Successor;
            self.notices += 1;
        }
        self.active == Generation::Successor
    }
}

#[test]
fn replacement_is_atomic_across_loss_and_parallel_proofs() {
    let old = MoveState {
        active: Generation::PredecessorWithPendingSuccessor,
        notices: 0,
    };
    let mut interrupted = old.clone();
    assert!(interrupted.promote());
    assert_eq!(old.active, Generation::PredecessorWithPendingSuccessor);
    assert_eq!(old.notices, 0);

    let durable = std::sync::Mutex::new(old.clone());
    std::thread::scope(|scope| {
        let first = scope.spawn(|| durable.lock().unwrap().promote());
        let retry = scope.spawn(|| durable.lock().unwrap().promote());
        assert!(first.join().unwrap() && retry.join().unwrap());
    });
    let final_state = durable.into_inner().unwrap();
    assert_eq!(final_state, interrupted);
    assert_eq!(final_state.notices, 1);
    assert_eq!(final_state.active, Generation::Successor);
    for mut state in [old, final_state] {
        state.active = Generation::Revoked;
        assert!(!state.promote());
        assert_eq!(state.active, Generation::Revoked);
    }
}
