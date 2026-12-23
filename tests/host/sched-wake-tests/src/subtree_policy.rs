// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A subtree policy binds a Domain and every Domain beneath it. Nesting stops at `WALK_MAX`, so the walk reaches every ancestor.
//! The domain table is one process-wide static. Every test takes `domain_tests`'s lock and frees what it made.

use crate::domain::{self, Create, Key, Limits, Refusal, NONE, WALK_MAX};
use crate::domain_tests::serial;
use azos_decision::{Rule, Verdict};

fn free(k: Key) {
    while domain::live(k) != 0 {
        domain::leave(k);
    }
}

const NO_PORTS: Limits = Limits { create_ports: false, ..Limits::NONE };
const NO_ENDPOINTS: Limits = Limits { create_endpoints: false, ..Limits::NONE };
const fn ceiling(pages: u32) -> Limits {
    Limits { memobj_max_pages: pages, ..Limits::NONE }
}

/// A chain `root`, then `n` Domains each created by the previous one.
fn chain(root: Key, n: usize) -> Vec<Key> {
    let mut v = vec![root];
    for _ in 0..n {
        v.push(domain::create_child(*v.last().unwrap()).expect("a free domain"));
    }
    v
}

fn free_all(v: &[Key]) {
    for &k in v.iter().rev() {
        free(k);
    }
}

fn refused(k: Key, what: Create) -> Option<(Key, u8)> {
    domain::refusal(k, what).map(|r| (r.policy, r.depth))
}

#[test]
fn limits_narrow_and_have_an_identity() {
    let both = NO_PORTS.narrow(NO_ENDPOINTS);
    assert!(!both.create_ports && !both.create_endpoints);
    assert_eq!(Limits::NONE.narrow(NO_PORTS), NO_PORTS, "NONE is the identity");
    assert_eq!(ceiling(0).narrow(ceiling(8)), ceiling(8), "0 is no ceiling");
    assert_eq!(ceiling(64).narrow(ceiling(8)), ceiling(8), "the smaller ceiling holds");
    assert_eq!(ceiling(8).narrow(ceiling(64)), ceiling(8));
    let _s = serial();
    // The Domain words round-trip: a fresh Domain's zero words are NONE.
    let k = domain::create().unwrap();
    assert_eq!(domain::refusal(k, Create::Port), None);
    domain::set_policy(k, NO_PORTS.narrow(ceiling(7)), Limits::NONE);
    assert_eq!(refused(k, Create::Port), Some((k, 0)));
    assert_eq!(refused(k, Create::MemObj(8)), Some((k, 0)));
    assert_eq!(refused(k, Create::MemObj(7)), None, "the ceiling itself is allowed");
    assert_eq!(refused(k, Create::Endpoint), None);
    free(k);
}

#[test]
fn a_subtree_limit_is_inherited_three_levels_down() {
    let _s = serial();
    let root = domain::create().unwrap();
    domain::set_policy(root, Limits::NONE, NO_PORTS.narrow(ceiling(64)));
    let v = chain(root, 3);
    for (level, &k) in v.iter().enumerate() {
        assert_eq!(refused(k, Create::Port), Some((root, level as u8)), "level {level}: the row of the root, {level} up");
        assert_eq!(refused(k, Create::MemObj(65)), Some((root, level as u8)), "level {level}");
        assert_eq!(refused(k, Create::MemObj(64)), None, "the ceiling itself");
        assert_eq!(refused(k, Create::Endpoint), None, "what the row does not forbid");
    }
    assert_eq!(domain::info(v[3]).unwrap().depth, 3);
    assert_eq!(domain::info(v[3]).unwrap().parent, v[2]);
    free_all(&v);
}

#[test]
fn a_self_row_binds_the_domain_and_not_its_children() {
    let _s = serial();
    let root = domain::create().unwrap();
    domain::set_policy(root, NO_PORTS, Limits::NONE);
    let kid = domain::create_child(root).unwrap();
    assert_eq!(refused(root, Create::Port), Some((root, 0)));
    assert_eq!(refused(kid, Create::Port), None);
    free_all(&[root, kid]);
}

#[test]
fn a_descendant_cannot_exceed_its_ancestors_limit() {
    let _s = serial();
    let root = domain::create().unwrap();
    domain::set_policy(root, Limits::NONE, ceiling(64).narrow(NO_ENDPOINTS));
    let v = chain(root, 2);
    let leaf = v[2];
    // Granted everything by its own row: the ancestor still holds.
    domain::set_policy(leaf, Limits::NONE, Limits::NONE);
    assert_eq!(refused(leaf, Create::Endpoint), Some((root, 2)));
    assert_eq!(refused(leaf, Create::MemObj(100)), Some((root, 2)));
    // A stricter row of its own narrows further; the nearest refusal is named.
    domain::set_policy(leaf, ceiling(16), Limits::NONE);
    assert_eq!(refused(leaf, Create::MemObj(20)), Some((leaf, 0)));
    assert_eq!(refused(leaf, Create::MemObj(16)), None);
    assert_eq!(refused(leaf, Create::Endpoint), Some((root, 2)), "the ancestor's still stands");
    // The limit of one branch is not its sibling's.
    let side = domain::create_child(domain::create().unwrap()).unwrap();
    assert_eq!(refused(side, Create::Endpoint), None);
    free_all(&v);
    free(domain::info(side).unwrap().parent);
    free(side);
}

#[test]
fn a_refusal_leaves_a_subtree_policy_record() {
    let _s = serial();
    let root = domain::create().unwrap();
    domain::set_policy(root, Limits::NONE, ceiling(64));
    let v = chain(root, 2);
    let before = azos_decision::total();
    assert_eq!(domain::check_create(v[2], Create::MemObj(64)), Ok(()));
    assert_eq!(
        domain::check_create(v[2], Create::MemObj(65)),
        Err(Refusal { policy: root, depth: 2, action: Create::MemObj(65).action() })
    );
    let mut got = Vec::new();
    azos_decision::for_each(|r| {
        if r.seq > before && r.rule == Rule::SubtreePolicy as u8 {
            got.push((r.verdict, r.subject, r.n));
        }
    });
    assert_eq!(
        got,
        vec![(Verdict::Refuse as u8, v[2], [u64::from(root), 2, 3 | 65 << 8])],
        "one record for the refusal, none for the grant: the actor, whose limit, how far up, what"
    );
    assert_eq!(Create::Endpoint.action(), 1);
    assert_eq!(Create::Port.action(), 2);
    free_all(&v);
}

#[test]
fn a_key_that_names_no_domain_is_not_limited() {
    let _s = serial();
    assert_eq!(domain::check_create(NONE, Create::Port), Ok(()), "the kernel's own objects");
    let k = domain::create().unwrap();
    domain::set_policy(k, NO_PORTS, NO_PORTS);
    free(k);
    assert_eq!(domain::check_create(k, Create::Port), Ok(()), "an ended domain");
}

#[test]
fn nesting_stops_at_walk_max() {
    assert_eq!(WALK_MAX, 8);
    let _s = serial();
    let root = domain::create().unwrap();
    domain::set_policy(root, Limits::NONE, NO_PORTS);
    let v = chain(root, WALK_MAX);
    for (level, &k) in v.iter().enumerate() {
        assert_eq!(usize::from(domain::info(k).unwrap().depth), level);
        assert_eq!(refused(k, Create::Port), Some((root, level as u8)), "level {level}");
    }
    let base = domain::count();
    assert_eq!(domain::create_child(v[WALK_MAX]), None, "a Domain past the bound is refused");
    assert_eq!(domain::count(), base, "and takes no slot");
    free_all(&v);
}

#[test]
fn any_ancestor_narrow_binds_deepest() {
    let _s = serial();
    for up in 0..WALK_MAX {
        let v = chain(domain::create().unwrap(), WALK_MAX);
        let deepest = v[WALK_MAX];
        assert_eq!(refused(deepest, Create::MemObj(17)), None);
        domain::set_policy(v[up], Limits::NONE, ceiling(16));
        assert_eq!(refused(deepest, Create::MemObj(17)), Some((v[up], (WALK_MAX - up) as u8)), "ancestor {up}");
        free_all(&v);
    }
}

/// An exec replaces a parent's rows. The children its old image left alive stay under the old subtree row, one of the new image is
/// under the new row alone. Mutant `exec-frees-children`.
#[test]
fn exec_keeps_children_bound() {
    let _s = serial();
    let a = domain::create().unwrap();
    domain::set_policy(a, Limits::NONE, NO_PORTS);
    let v = chain(a, 2);
    domain::set_policy(a, Limits::NONE, ceiling(64));
    assert_eq!(refused(a, Create::Port), None, "its own image's rows are the new ones");
    assert_eq!(refused(v[1], Create::Port), Some((v[1], 0)));
    assert_eq!(refused(v[2], Create::Port), Some((v[1], 1)), "and what is beneath the child");
    assert_eq!(refused(v[1], Create::MemObj(65)), Some((a, 1)), "the new row binds them too");
    let young = domain::create_child(a).unwrap();
    assert_eq!(refused(young, Create::Port), None);
    domain::set_policy(a, Limits::NONE, Limits::NONE);
    assert_eq!(refused(young, Create::MemObj(65)), Some((young, 0)));
    assert_eq!(refused(v[1], Create::Port), Some((v[1], 0)), "a second exec loosens nothing");
    free(young);
    free_all(&v);
}

#[test]
fn a_reparented_subtree_moves_up() {
    let _s = serial();
    let root = domain::create().unwrap();
    let v = chain(root, WALK_MAX);
    free(v[2]);
    for (level, &k) in v.iter().enumerate().skip(3) {
        assert_eq!(usize::from(domain::info(k).unwrap().depth), level - 1, "level {level}");
    }
    assert_eq!(domain::info(v[3]).unwrap().parent, v[1]);
    let deeper = domain::create_child(v[WALK_MAX]).expect("the freed level is free again");
    assert_eq!(usize::from(domain::info(deeper).unwrap().depth), WALK_MAX);
    assert_eq!(domain::create_child(deeper), None);
    free(deeper);
    free_all(&v);
}

#[test]
fn a_limit_outlives_the_domain_that_carried_it() {
    let _s = serial();
    let base = domain::count();
    let a = domain::create().unwrap();
    domain::set_policy(a, Limits::NONE, NO_ENDPOINTS);
    let b = domain::create_child(a).unwrap();
    domain::set_policy(b, Limits::NONE, ceiling(32));
    let c = domain::create_child(b).unwrap();
    assert_eq!(refused(c, Create::Endpoint), Some((a, 2)));
    assert_eq!(refused(c, Create::MemObj(33)), Some((b, 1)));

    // The middle Domain ends: its child is re-attached to the root and takes
    // the ceiling along.
    free(b);
    assert_eq!(domain::info(c).unwrap().parent, a);
    assert_eq!(refused(c, Create::Endpoint), Some((a, 1)));
    assert_eq!(refused(c, Create::MemObj(33)), Some((c, 0)), "carried by the orphan now");

    // The root ends too: nothing is left to walk, and both limits still hold.
    free(a);
    assert_eq!(domain::info(c).unwrap().parent, NONE);
    assert_eq!(refused(c, Create::Endpoint), Some((c, 0)));
    assert_eq!(refused(c, Create::MemObj(33)), Some((c, 0)));
    // And so does the next generation made beneath it.
    let d = domain::create_child(c).unwrap();
    assert_eq!(refused(d, Create::MemObj(33)), Some((c, 1)));
    assert_eq!(refused(d, Create::Endpoint), Some((c, 1)));
    free_all(&[c, d]);
    assert_eq!(domain::count(), base);
}

#[test]
fn child_counts_follow_domains_that_come_and_go() {
    let _s = serial();
    let a = domain::create().unwrap();
    let b = domain::create_child(a).unwrap();
    let c = domain::create_child(a).unwrap();
    let d = domain::create_child(b).unwrap();
    free(b); // d is a's now
    assert_eq!(domain::info(d).unwrap().parent, a);
    // `a` has c and d; ending it must still find both (the scan runs while a
    // child count says there are some).
    domain::set_policy(a, Limits::NONE, NO_PORTS);
    free(a);
    for k in [c, d] {
        assert_eq!(domain::info(k).unwrap().parent, NONE);
        assert_eq!(refused(k, Create::Port), Some((k, 0)));
    }
    free_all(&[c, d]);
}

#[test]
fn a_reused_slot_carries_nothing_over() {
    let _s = serial();
    let a = domain::create().unwrap();
    domain::set_policy(a, NO_PORTS, NO_PORTS);
    let kid = domain::create_child(a).unwrap();
    free(kid);
    free(a);
    assert_eq!(domain::create_child(a), None, "a creator that is gone makes nothing");
    let r = domain::create().unwrap();
    assert_eq!(domain::index(r), domain::index(a), "the slot is reused");
    assert_eq!(domain::info(r).unwrap().parent, NONE);
    assert_eq!(domain::refusal(r, Create::Port), None);
    free(r);
}

/// The limits a walk finds are never fewer than those in force at some moment of it: another CPU ends an ancestor, takes its slot
/// again or replaces its rows before any step. Mutants `walk-reads-as-it-climbs`, `walk-stops-at-the-ended`.
#[test]
fn walk_misses_no_limit() {
    let _s = serial();
    /// What it does to the parent, given a Domain of nobody's line; the Domains it made.
    type Meanwhile = fn(Key, Key) -> Vec<Key>;
    let changes: [(&str, Meanwhile); 3] = [
        ("the parent execs", |a, _| {
            domain::set_policy(a, Limits::NONE, Limits::NONE);
            vec![a]
        }),
        ("the parent ends", |a, _| {
            free(a);
            vec![]
        }),
        ("the parent ends and its slot, the first free one, is taken", |a, other| {
            free(a);
            vec![domain::create_child(other).unwrap()]
        }),
    ];
    for (what, change) in changes {
        for at in 0..64 {
            let other = domain::create().unwrap();
            let root = domain::create().unwrap();
            domain::set_policy(root, Limits::NONE, NO_ENDPOINTS);
            let parent = domain::create_child(root).unwrap();
            domain::set_policy(parent, Limits::NONE, NO_PORTS);
            let kid = domain::create_child(parent).unwrap();
            let (mut step, mut left) = (0, vec![parent]);
            for asked in [Create::Port, Create::Endpoint] {
                let r = domain::refusal_in(kid, asked, || {
                    if step == at {
                        left = change(parent, other);
                    }
                    step += 1;
                });
                assert!(r.is_some(), "{what} before step {at}: {asked:?} passed");
            }
            assert_eq!(domain::refusal_in(kid, Create::MemObj(1), || {}), None);
            free_all(&left);
            free_all(&[other, root, kid]);
            if step <= at {
                break;
            }
            assert!(at < 63, "the walk has more steps than the test tries");
        }
    }
}
