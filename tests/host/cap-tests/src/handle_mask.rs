// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// The mask a Domain's handle words carry, across fork, exec, spawn and exit. Every test holds with CAP_HANDLE_MASK on and off.

use super::*;
use crate::cap::{CapHandle, Warrant};
use crate::cap_store::{fork_copy, forget_handle_mask, inherit_handle_mask, open_handle, seal_handle, ForkAt};

const MASKED: bool = azos_limits::CAP_HANDLE_MASK;

fn port(t: &Task, res: u32) -> CapHandle {
    root(t, CapPerms::RW_DELEGATE, res)
}

fn fork(parent: &Task, child: &Task, h: CapHandle, res: u32) {
    inherit_handle_mask(parent.tid, child.tid);
    assert_eq!(fork_copy(parent.tid, h, child.tid, res, ForkAt::SameHandle, || {}), Ok(h));
}

/// An expired, a revoked and a closed handle give a fork child nothing; the live one beside them still copies.
#[test]
fn dead_handle_gives_no_source() {
    let _g = wguard();
    let (owner, parent, child) = (wtask(44), wtask(45), wtask(46));
    let live = port(&parent, 5);
    let timed = root_with(&parent, CapPerms::RW_DELEGATE, 6, Warrant { expiry_ns: 1000, ..Warrant::ROOT });
    let lent_root = port(&owner, 7);
    let lent = dup(&owner, &parent, lent_root).unwrap();
    let source = |h| cap_store::fork_source(parent.tid, h).map(|(_, r)| r);
    assert_eq!((source(live), source(timed), source(lent)), (Some(5), Some(6), Some(7)));
    NOW.store(1000, Ordering::SeqCst);
    cap_store::revoke(owner.tid, ch(lent_root));
    assert_eq!((source(live), source(timed), source(lent)), (Some(5), None, None));
    assert_eq!(source(azos_abi::cap::CAP_NULL), None, "a grandchild inherits the dead descriptor");
    assert!(cap_store::grant_like(parent.tid, live, child.tid, 5).is_some());
}

fn use_word(t: &Task, word: u64) -> Result<u32, CapError> {
    let h = open_handle(t.tid, word).ok_or(CapError::Stale)?;
    cap_store::get(t.tid, ch(h), CapPerms::READ)
}

/// The words ring 3 kept in the memory a fork copied name the child's copies, and a grandchild's.
/// **Canary** `handle-mask-not-inherited-canary`: the child draws its own mask.
#[test]
fn fork_keeps_words() {
    let _g = wguard();
    let (parent, child, grandchild) = (wtask(44), wtask(45), wtask(46));
    let h = port(&parent, 5);
    let word = seal_handle(parent.tid, h);
    assert_eq!(word != h.to_wire(), MASKED);
    fork(&parent, &child, h, 5);
    fork(&child, &grandchild, h, 5);
    for t in [&parent, &child, &grandchild] {
        assert_eq!(use_word(t, word), Ok(5));
        assert_eq!(seal_handle(t.tid, h), word);
    }
}

/// A Domain that is not a fork gets a mask of its own: a word of another opens nothing it holds, though both hold the same handle.
#[test]
fn spawn_draws_its_own() {
    let _g = wguard();
    let (a, b) = (wtask(44), wtask(45));
    let (ha, hb) = (port(&a, 5), port(&b, 6));
    assert_eq!(ha, hb);
    let (wa, wb) = (seal_handle(a.tid, ha), seal_handle(b.tid, hb));
    assert_eq!((use_word(&a, wa), use_word(&b, wb)), (Ok(5), Ok(6)));
    assert_eq!(wa != wb, MASKED);
    assert_eq!(use_word(&b, wa), if MASKED { Err(CapError::Stale) } else { Ok(6) });
}

/// An exec keeps the table and draws a new mask: the words of the old image, which a fork relative still holds, open
/// nothing in it. The relative keeps its own.
/// **Canary** `handle-mask-kept-canary`: the old mask stays.
#[test]
fn exec_draws_again() {
    let _g = wguard();
    let (parent, child) = (wtask(44), wtask(45));
    let h = port(&parent, 5);
    let word = seal_handle(parent.tid, h);
    fork(&parent, &child, h, 5);
    forget_handle_mask(child.tid);
    let fresh = seal_handle(child.tid, h);
    assert_eq!(use_word(&child, fresh), Ok(5), "the table is the same");
    assert_eq!(fresh != word, MASKED);
    assert_eq!(use_word(&child, word), if MASKED { Err(CapError::Stale) } else { Ok(5) });
    assert_eq!(use_word(&parent, word), Ok(5));
}

/// A Domain's end forgets its mask, whatever key its slot is taken under later.
/// **Canary** `handle-mask-kept-canary`.
#[test]
fn exit_forgets_the_mask() {
    let _g = wguard();
    let t = wtask(44);
    let mask = |t: &Task| {
        let h = port(t, 5);
        seal_handle(t.tid, h) ^ h.to_wire()
    };
    let old = mask(&t);
    assert_eq!(mask(&t), old, "one mask while the Domain lives");
    cap_store::reset(t.tid);
    assert_eq!(mask(&t) != old, MASKED);
}

/// The child of a parent that never held a handle is masked too.
#[test]
fn empty_parent_masks_child() {
    let _g = wguard();
    let (parent, child) = (wtask(44), wtask(45));
    inherit_handle_mask(parent.tid, child.tid);
    let h = port(&child, 5);
    assert_eq!(seal_handle(child.tid, h) != h.to_wire(), MASKED);
}
