// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// `foreign_fork.rs`, the real file, over the real table, row seeder and minters: at every depth a fork's child holds what its
// parent held, with the same limits. The first fork of a row records the row's template, and the later ones are served by it.

use super::harness::serial;
use crate::foreign_fork::child_setup;
use crate::row_seed;
use azos_abi::cap::{ty, CapPerms, CapType, CAP_NULL};
use azos_caps::cap::{caveat, CapExt, Caveat, Caveats, Warrant, MAX_CAPS_PER_TASK};
use azos_caps::cap_store;
use std::sync::atomic::{AtomicU32, Ordering};

/// The first of the pool slots a family takes, one per task.
const SLOT: usize = 20;

static NEXT_TID: AtomicU32 = AtomicU32::new(0x7A40_0001);

#[derive(Debug, PartialEq)]
struct Held {
    kind: CapType,
    perms: CapPerms,
    resource: u32,
    ext: CapExt,
    warrant: Warrant,
}

/// What `tid` holds, as a use resolves it, in an order that does not depend on the slots.
fn held(tid: u32) -> Vec<Held> {
    let mut all = vec![(CAP_NULL, CapPerms::NONE, 0u32); MAX_CAPS_PER_TASK];
    let mut held = cap_store::with_table(tid, |t| {
        let n = t.scan(0, &mut all, |_| true).0;
        let one = |h| {
            let (kind, perms, resource) = t.peek_raw(h).expect("held");
            Held { kind, perms, resource, ext: t.ext_of(h).expect("held"), warrant: t.warrant_of(h).expect("held") }
        };
        all[..n].iter().map(|&(h, _, _)| one(h)).collect::<Vec<_>>()
    })
    .expect("a live table");
    held.sort_by_key(|h| format!("{h:?}"));
    held
}

/// A process and those forked from it; their tables are wiped when the test ends.
struct Family {
    tids: Vec<u32>,
}

impl Family {
    /// A process of the row `name`, seeded as a spawn seeds it, and the process.
    fn of(name: &[u8], weak: bool) -> (Self, u32) {
        super::subtree_policy::topology();
        let topo = azos_topology::get().expect("the test topology");
        let row = topo.tasks().iter().position(|t| t.name.as_bytes() == name).expect("the row");
        let mut family = Self { tids: Vec::new() };
        let tid = family.born();
        azos_sched::seed_row::record_row(tid, row);
        let seeded = row_seed::seed(topo, tid, row, weak, None, |_, _| {});
        assert!(matches!(seeded.whole(), Ok((_, 0))), "every grant is minted: {seeded:?}");
        (family, tid)
    }

    fn born(&mut self) -> u32 {
        let tid = NEXT_TID.fetch_add(1, Ordering::SeqCst);
        ipc_task_pool::shim_bind(tid, SLOT + self.tids.len());
        cap_store::reset(tid);
        self.tids.push(tid);
        tid
    }

    fn fork(&mut self, parent: u32) -> u32 {
        let child = self.born();
        child_setup(parent, child).expect("the fork");
        child
    }

    /// Two children of `parent`, then a child of the second and one of that: each holds what `parent` does.
    fn forks_alike(&mut self, parent: u32) -> Vec<u32> {
        let had = held(parent);
        let first = self.fork(parent);
        assert_eq!(held(first), had, "the first child");
        let second = self.fork(parent);
        assert_eq!(held(second), had, "a sibling of the first");
        let third = self.fork(second);
        assert_eq!(held(third), had, "a child's child");
        let fourth = self.fork(third);
        assert_eq!(held(fourth), had, "a third generation");
        vec![first, second, third, fourth]
    }
}

impl Drop for Family {
    fn drop(&mut self) {
        for &tid in &self.tids {
            cap_store::reset(tid);
            ipc_task_pool::shim_kill(tid);
        }
    }
}

/// Mutants `fork-row-limits-dropped`, `fork-caveats-unseen`, `fork-grant-unbadged`, `fork-drops-the-names-import`.
#[test]
fn fork_keeps_row_limits() {
    let _g = serial();
    let (mut family, parent) = Family::of(b"FKROW.ELF", false);
    let had = held(parent);
    let limits = |kind: CapType| had.iter().filter(|h| h.kind == kind).collect::<Vec<_>>();
    let has = |h: &Held, caveat: u8| h.warrant.caveats.as_slice().iter().any(|c| c.kind == caveat);
    let [net] = limits(ty::NET)[..] else { panic!("one network grant: {had:?}") };
    assert!(has(net, caveat::OP_MASK), "precondition: the grant has a mask");
    assert!(has(net, caveat::NET), "precondition: and a scope");
    let endpoints = limits(ty::ENDPOINT);
    assert!(endpoints.iter().any(|h| has(h, caveat::OP_MASK)), "precondition: a masked interface");
    assert!(endpoints.iter().filter(|h| h.ext.badge != 0).count() >= 2, "precondition: rows a server tells apart");
    let [tree] = limits(ty::FILE)[..] else { panic!("one directory: {had:?}") };
    assert_eq!(tree.perms, CapPerms::READ);
    family.forks_alike(parent);
}

/// A descriptor with a deadline and a mask. Mutant `fork-copy-sheds-warrant`.
#[test]
fn fork_keeps_descriptor_limits() {
    let _g = serial();
    azos_caps::cap::set_clock(|| 1);
    let (mut family, parent) = Family::of(b"PLAIN.ELF", false);
    let mask = Caveats::NONE.with(Caveat::new(caveat::OP_MASK, 1 << azos_abi::invoke::CLASS_READ)).expect("room");
    let lent = Warrant { expiry_ns: 1 << 40, caveats: mask, ..Warrant::ROOT };
    cap_store::with_table(parent, |t| t.grant_warranted(ty::CONSOLE, CapPerms::READ, 0, CapExt::NONE, lent)).flatten().expect("a slot");
    assert!(held(parent).iter().any(|h| h.warrant.expiry_ns != 0), "precondition: it is live");
    family.forks_alike(parent);
    azos_caps::cap::set_clock(|| u64::MAX);
}

/// A table made weak for another row than its own (the autorun loader's case). Mutant `fork-of-weak-strong`.
#[test]
fn weak_parent_forks_weak() {
    let _g = serial();
    let (mut family, parent) = Family::of(b"FKWEAK.ELF", true);
    assert!(held(parent).iter().all(|h| h.warrant.is_weak()), "precondition");
    for child in family.forks_alike(parent) {
        assert_eq!(cap_store::with_table(child, |t| t.is_weak()), Some(true), "what it is given later is weak too");
    }
}
