// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A task ends and the next program has its slot, between the lookup of its TID and a read or a write that is meant for it.

use super::cap_seed_bridge_tests::fresh_tid;
use crate::endpoint::label;
use azos_abi::ipc_msg::{LABEL_AGENT, LABEL_KNOWN, LABEL_REMOTE, LABEL_SERVICE, LABEL_USER};
use azos_sched::{idx_for_tid, seed_row, shim_bind, shim_clear_stale, shim_kill, shim_stale_for, shim_stale_once};
use azos_topology::PrincipalKind;

/// A task that ended, and the program that has its slot. The next lookup of the first still names the slot.
fn replaced() -> (u32, u32) {
    let (old, next) = (fresh_tid(), fresh_tid());
    let slot = idx_for_tid(old).expect("bound");
    shim_kill(old);
    shim_bind(next, slot);
    shim_stale_once(old, slot);
    (old, next)
}

/// Canary (mutant `principal-written-unheld`): the next program is the agent the old one was to be.
#[test]
fn principal_misses_next_task() {
    host_needs!(label::ENABLED, "CONFIG_IPC_LABELS=y");
    let _g = crate::harness::serial();
    label::__reset_for_tests();
    let (old, next) = replaced();
    assert!(label::set_principal(next, PrincipalKind::Service as u8));
    assert!(!label::set_principal(old, PrincipalKind::Agent as u8), "said of a task that is gone");
    assert_eq!(label::principal_of(next), LABEL_SERVICE);
    shim_clear_stale();
    label::__reset_for_tests();
}

/// Canary (mutant `apart-written-unheld`): the next program keeps its requests apart, which its row does not say.
#[test]
fn apart_misses_next_task() {
    host_needs!(label::ENABLED, "CONFIG_IPC_LABELS=y");
    let _g = crate::harness::serial();
    label::__reset_for_tests();
    let (old, next) = replaced();
    label::set_apart(old, true);
    assert!(!label::apart(next));
    shim_clear_stale();
}

/// Canary (mutant `answer-label-written-unheld`): an answer's label is held by a program that never asked.
#[test]
fn answer_label_misses_next_task() {
    host_needs!(label::ENABLED, "CONFIG_IPC_LABELS=y");
    let _g = crate::harness::serial();
    label::__reset_for_tests();
    let (old, next) = replaced();
    let slot = idx_for_tid(next).expect("bound");
    // The task may be replaced at any of the lookups of one read.
    for lookups in 1..=6 {
        shim_stale_for(old, slot, lookups);
        label::absorb(old, LABEL_REMOTE);
        assert_eq!(label::effective(next), 0, "replaced after {lookups} lookups");
        shim_clear_stale();
    }

    // To the one that asked it goes, and a second one adds to the first.
    label::absorb(next, LABEL_REMOTE);
    label::absorb(next, LABEL_REMOTE | LABEL_AGENT);
    assert_eq!(label::effective(next), LABEL_REMOTE | LABEL_AGENT);
    label::__reset_for_tests();
}

/// What a ring of the old task received or held at its close is none of the next program's.
/// Canary (mutants `ring-label-written-unheld`, `ring-kept-label-written-unheld`): it holds the label.
#[test]
fn ring_label_misses_next_task() {
    host_needs!(label::ENABLED, "CONFIG_IPC_LABELS=y");
    let _g = crate::harness::serial();
    label::__reset_for_tests();
    for tell in [label::receive, label::keep] {
        let (old, next) = replaced();
        tell(old, LABEL_REMOTE);
        assert_eq!(label::effective(next), 0);
        shim_clear_stale();
        tell(next, LABEL_REMOTE);
        assert_eq!(label::effective(next), LABEL_REMOTE);
    }
    label::__reset_for_tests();
}

/// The owner's accept swaps its scope and then looks at its rings; a receive writes the ring's word and then the scope. Each finds
/// the other only when both write the scope, which no single-threaded test shows: the source is read.
/// Canary (mutant `ring-label-looked-at-first`): a receive whose label the scope has writes nothing.
#[test]
fn received_label_is_always_written() {
    let src = include_str!("../../../../crates/core/ipc/src/endpoint/label.rs");
    let body = src.split("pub fn receive(").nth(1).and_then(|s| s.split("\n}\n").next()).expect("a body");
    assert!(body.contains(".fetch_or("), "{body}");
    assert!(!body.contains("add_new(") && !body.contains(".load("), "{body}");
}

/// Who reads marks the threads and then stores the bytes; who sends loads the bytes and then its label. Neither order shows in a test
/// of one thread: the sources are read.
/// Canary (mutants `marks-after-bytes-tell`, `marks-after-bytes-ring`, `label-before-bytes-thread`, `label-before-bytes-ring`,
/// `label-before-bytes-send`): a fence is missing.
#[test]
fn marks_and_bytes_are_ordered() {
    let label = include_str!("../../../../crates/core/ipc/src/endpoint/label.rs");
    let left = include_str!("../../../../crates/core/ipc/src/io_ring/left.rs");
    let handlers = include_str!("../../../../crates/core/syscall/src/handlers.rs");
    let body = |src: &'static str, f: &str| src.split(f).nth(1).and_then(|s| s.split("\n}\n").next()).expect("a body");
    for (src, f) in [(label, "\nfn tell("), (left, "pub(super) fn arrived(")] {
        let b = body(src, f);
        assert!(b.ends_with("fence(Ordering::Release);"), "{b}");
    }
    for (src, f, asks) in [
        (label, "\nfn held(", "SCOPE[i].load("),
        (left, "pub(super) fn entry_label(", "label::of_thread("),
        (handlers, "\nfn labelled(", "label::outgoing("),
    ] {
        let b = body(src, f);
        let at = b.find("Ordering::Acquire);\n").expect("a fence");
        assert!(b[..at].contains("fence(") && at < b.find(asks).expect("the label"), "{b}");
    }
    assert!(body(label, "\nfn held(").contains("if lead != 0 {\n"));
}

/// **What is asked of a task that is gone is never the next program's**: it is held as an agent, what it says has every label, and
/// it keeps nothing apart. The ring of its process is told of no label by it.
///
/// Canary (mutants `label-read-unconfirmed`, `gone-task-unlabelled`, `gone-thread-marks-ring`).
#[test]
fn labels_read_miss_next_task() {
    host_needs!(label::ENABLED, "CONFIG_IPC_LABELS=y");
    let _g = crate::harness::serial();
    label::__reset_for_tests();
    let (old, next) = replaced();
    let slot = idx_for_tid(next).expect("bound");
    assert!(label::set_principal(next, PrincipalKind::User as u8));
    label::set_apart(next, true);
    let ask = |what: fn(u32) -> u32| {
        shim_stale_once(old, slot);
        what(old)
    };
    assert_eq!(ask(label::principal_of), LABEL_AGENT, "the next program's user answers for it");
    assert_eq!(ask(|t| label::outgoing(t, 0)), LABEL_KNOWN);
    assert_eq!(ask(|t| u32::from(label::apart(t))), 0);
    assert_eq!(ask(label::of_thread), 0);
    shim_clear_stale();
    assert_eq!((label::principal_of(old), label::outgoing(old, 0)), (LABEL_AGENT, LABEL_KNOWN), "nor once no lookup finds it");
    assert_eq!((label::principal_of(next), label::outgoing(next, 0), label::apart(next)), (LABEL_USER, LABEL_USER, true));
    assert_eq!((label::principal_of(0), label::outgoing(0, LABEL_REMOTE)), (0, LABEL_REMOTE), "the kernel is no task that went");
    label::__reset_for_tests();
}

/// A task that ends has its slot until it is over, and its labels are forgotten before. Until they are, what it says has its own and no
/// other: who serves a call of its may keep what it is told.
/// Canary (mutants `ending-task-unlabelled`, `ended-task-unmarked`): what it had read leaves unmarked. (`ending-task-has-all-early`): the
/// call has every label.
#[test]
fn ending_task_stays_labelled() {
    use azos_sched::scheduler::shim_set_exiting;
    host_needs!(label::ENABLED, "CONFIG_IPC_LABELS=y");
    let _g = crate::harness::serial();
    label::__reset_for_tests();
    let tid = fresh_tid();
    label::absorb(tid, LABEL_REMOTE);
    assert_eq!((label::principal_of(tid), label::outgoing(tid, 0)), (0, LABEL_REMOTE));
    shim_set_exiting(idx_for_tid(tid));
    let marked = (label::principal_of(tid), label::outgoing(tid, 0), label::of_thread(tid));
    crate::endpoint::endpoint_release_all(tid);
    let ended = (label::principal_of(tid), label::outgoing(tid, 0), label::of_thread(tid));
    shim_set_exiting(None);
    assert_eq!(marked, (0, LABEL_REMOTE, LABEL_REMOTE), "it is asked for what it still has");
    assert_eq!(ended, (LABEL_AGENT, LABEL_KNOWN, 0));
    label::__reset_for_tests();
}

/// Canary (mutant `seed-row-written-unheld`): the next program has no row, and with it none of its row's limits.
#[test]
fn seed_row_misses_next_task() {
    let _g = crate::harness::serial();
    let (old, next) = replaced();
    seed_row::record_row(next, 4);
    seed_row::record_row(old, 2);
    assert_eq!(seed_row::row_of(next), Some(4));
    shim_clear_stale();
    assert_eq!(seed_row::row_of(old), None);
}
