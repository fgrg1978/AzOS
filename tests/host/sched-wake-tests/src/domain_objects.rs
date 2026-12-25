// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use crate::domain::{self, count_objects_alone, count_objects_with, objects_of};
use crate::domain_tests::serial;

/// **A chain of forks counts in one share of memory objects**, also once the first has ended; an exec of another program starts one
/// of its own, and a spawned child or a reused slot has its own from the start.
/// Mutants `fork-share-not-copied`, `reused-slot-keeps-share`.
#[test]
fn forks_count_in_one_share() {
    let _s = serial();
    let first = domain::create().unwrap();
    let share = objects_of(first);
    let copy = domain::create_child(first).unwrap();
    assert_ne!(objects_of(copy), share, "a spawned child");
    count_objects_with(copy, first);
    let second = domain::create_child(copy).unwrap();
    count_objects_with(second, copy);
    assert_eq!([first, copy, second].map(objects_of), [share; 3]);
    domain::leave(first);
    assert_eq!([copy, second].map(objects_of), [share; 2], "the copies got a share each as the first ended");
    count_objects_alone(copy);
    let own = objects_of(copy);
    assert!(own != share && objects_of(second) == share);
    domain::leave(second);
    let fresh: Vec<u32> = (0..4).map(|_| domain::create().unwrap()).collect();
    let shares: std::collections::BTreeSet<u64> = fresh.iter().map(|&k| objects_of(k)).chain([share, own]).collect();
    assert_eq!(shares.len(), fresh.len() + 2, "a reused slot kept the share of a Domain before");
    for k in fresh.into_iter().chain([copy]) {
        domain::leave(k);
    }
}

/// **A key never answers with the share of the Domain that took its slot.** It ends between the look at the slot and the read, and
/// another starts there.
/// Mutant `share-of-the-next-domain`.
#[test]
fn share_never_the_next_ones() {
    let _s = serial();
    let old = domain::create().unwrap();
    let mut next = domain::NONE;
    let share = domain::objects_of_in(old, || {
        domain::leave(old);
        next = domain::create().unwrap();
    });
    assert_eq!(domain::index(next), domain::index(old), "precondition: the slot is taken again");
    assert_ne!(share, objects_of(next));
    domain::leave(next);
}

/// **The first of the program execs, and its copies keep their share without it.** The new program is not in it, so they cannot use
/// up its own.
/// Mutant `exec-keeps-the-share`.
#[test]
fn exec_of_the_first_leaves() {
    let _s = serial();
    let first = domain::create().unwrap();
    let copy = domain::create_child(first).unwrap();
    count_objects_with(copy, first);
    let share = objects_of(copy);
    count_objects_alone(first);
    assert_eq!(objects_of(copy), share);
    assert_ne!(objects_of(first), share, "the new program counts with the copies of the old one");
    domain::leave(copy);
    domain::leave(first);
}
