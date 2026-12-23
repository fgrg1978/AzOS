// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What an exec by a thread leaves in the leader's slot (`scheduler::exec::carry`): the thread's filter, whole, and nothing of the
//! leader's wider one. The slot table's own `carry_filter` runs in `sched-policy-tests` (`exec_carries_the_threads_filter`); this is the store under it.

use crate::filter::{FilterVerdict, SlotFilter, SyscallFilter};

fn filter(audit: bool, numbers: &[u16], ifaces: &[u16], ops: &[u16]) -> SyscallFilter {
    let mut f = SyscallFilter::disabled();
    f.enabled = true;
    f.audit = audit;
    numbers.iter().for_each(|&n| f.allow(n));
    ifaces.iter().for_each(|&k| f.allow_iface(k));
    ops.iter().for_each(|&o| f.allow_op(o));
    f
}

/// The two steps of `carry`: the thread's slot is read, then the leader's is written.
fn carry(thread: &SlotFilter, leader: &SlotFilter) {
    leader.store(&thread.snapshot());
}

/// A leader that holds a wider filter than the thread that execs ends with the thread's, in every word: the numbers, the
/// interfaces, the ops and the audit mode. A number, interface or op only the leader had is refused afterwards.
///
/// Mutants `filter-store-bits-merged`, `filter-store-ifaces-merged`, `filter-store-ops-merged`.
#[test]
fn thread_exec_narrows_the_leader() {
    let wide = filter(true, &[1, 2, 3, 40, 600, 700], &[3, 31], &[0xf700, 0x2101]);
    let narrow = filter(false, &[2, 600], &[3], &[0x2101]);
    let (thread, leader) = (SlotFilter::disabled(), SlotFilter::disabled());
    thread.store(&narrow);
    leader.store(&wide);
    assert_eq!(leader.snapshot(), wide, "the leader starts wide");

    carry(&thread, &leader);
    assert_eq!(leader.snapshot(), narrow, "the leader holds the thread's filter, whole");
    for n in [1, 3, 40, 700] {
        assert_eq!(leader.verdict_for(n), FilterVerdict::Deny, "syscall {n} was only the leader's");
    }
    for n in [2, 600] {
        assert_eq!(leader.verdict_for(n), FilterVerdict::Allow, "syscall {n} is the thread's");
    }
    assert_eq!(leader.iface_verdict(31), FilterVerdict::Deny, "an interface only the leader had");
    assert_eq!(leader.iface_verdict(3), FilterVerdict::Allow);
}

/// A thread with no filter makes the image unfiltered, as a thread that was never confined: the leader's does not outlive it.
#[test]
fn unfiltered_thread_exec_clears_filter() {
    let (thread, leader) = (SlotFilter::disabled(), SlotFilter::disabled());
    leader.store(&filter(true, &[1, 2], &[3], &[0x2101]));
    carry(&thread, &leader);
    assert_eq!(leader.snapshot(), SyscallFilter::disabled());
    assert_eq!(leader.verdict_for(1234), FilterVerdict::Allow);
}
