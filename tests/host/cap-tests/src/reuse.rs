// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// A kernel task acts for a process by its TID. The process ends and another program takes its slot between the lookup of the TID
// and the read of its Domain.

use super::*;
use crate::cap_store::CapXfer;
use azos_sched::shim_after_lookup;

/// A task with one port, whose slot goes to a program with a port of its own at the same handle once it is next looked up.
/// The task, its handle and the TID of the next one.
fn replaced() -> (Task, Cap<Port>, u32) {
    let a = fresh_task();
    let old: Cap<Port> = cap_store::grant(a.tid, CapPerms::RW_DELEGATE, 1).unwrap();
    let heir = NEXT_ID.fetch_add(1, Ordering::SeqCst);
    let (tid, slot) = (a.tid, a.slot);
    shim_after_lookup(tid, move || {
        cap_store::reset(tid);
        shim_kill(tid);
        shim_bind(heir, slot);
        let cap: Cap<Port> = cap_store::grant(heir, CapPerms::RW, 9).unwrap();
        assert_eq!(cap.raw(), old.raw(), "the next program's first handle is the old one");
    });
    (a, old, heir)
}

/// Canary (mutant `table-opened-unconfirmed`): the table of the next program is opened and its port answers.
#[test]
fn reused_slot_opens_no_table() {
    let _g = guard();
    let (a, old, heir) = replaced();
    assert_eq!(cap_store::with_table(a.tid, |t| t.get(old, CapPerms::READ)), None);
    assert_eq!(cap_store::read_table(heir, |t| t.occupied()), Some(1), "the window ran");
}

/// Canary (mutant `table-read-unconfirmed`): as above, on the path without a lock.
#[test]
fn reused_slot_reads_no_table() {
    let _g = guard();
    let (a, old, heir) = replaced();
    assert_eq!(cap_store::read_table(a.tid, |t| t.get(old, CapPerms::READ)), None);
    assert_eq!(cap_store::read_table(heir, |t| t.occupied()), Some(1), "the window ran");
}

/// Canary (mutant `table-opened-unconfirmed`): the next program gets a capability nobody sent it.
#[test]
fn reused_slot_receives_nothing() {
    let _g = guard();
    let sender = fresh_task();
    let sent: Cap<Port> = cap_store::grant(sender.tid, CapPerms::RW_DELEGATE, 5).unwrap();
    let (a, _, heir) = replaced();
    let mut got = [azos_abi::cap::CAP_NULL; 1];
    assert!(cap_store::move_caps(sender.tid, a.tid, &[CapXfer::new(sent.raw(), false)], false, &mut got).is_err());
    assert_eq!(cap_store::occupied(heir), 1, "only its own");
    assert_eq!(cap_store::get(sender.tid, sent, CapPerms::READ), Ok(5), "the sender keeps what went nowhere");
}

/// Canary (mutant `key-of-tid-unconfirmed`): what is made for the old task is billed to the next program.
#[test]
fn reused_slot_is_not_billed() {
    let _g = guard();
    let (a, _, heir) = replaced();
    assert_eq!(cap_store::domain_key_of(a.tid), azos_sched::domain::NONE);
    assert_ne!(cap_store::domain_key_of(heir), azos_sched::domain::NONE, "the window ran");
}
