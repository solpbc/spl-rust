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
