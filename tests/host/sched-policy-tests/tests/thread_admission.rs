// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

extern crate self as azos_mm;

#[path = "../../../../crates/core/sched/src/group.rs"]
#[expect(dead_code, reason = "This harness drives group admission and membership")]
mod group;
#[path = "../../../../crates/core/sched/src/group_table.rs"]
mod group_table;

mod task {
    pub const MAX_TASKS: usize = 2;
}

mod scheduler {
    pub fn idx_for_tid(tid: u32) -> Option<usize> {
        (1..=2).contains(&tid).then(|| (tid - 1) as usize)
    }

    pub fn tid_for_idx(idx: usize) -> Option<u32> {
        (idx < super::task::MAX_TASKS).then(|| idx as u32 + 1)
    }

    pub fn current_slot() -> Option<usize> { Some(0) }
    pub fn current_task_tid() -> u32 { 1 }
    pub fn wq_wake_by_tid(tid: u32) { panic!("no exec waiter: {tid}"); }
}

fn task_yield() { std::thread::yield_now(); }

pub mod pager {
    // The address-space lock is outside this harness.
    pub unsafe trait MmLock {}
}

pub mod memobj {
    pub fn memobj_paged_unpins_due() {}
}

#[test]
fn group_refusal_keeps_count() {
    const LEADER: u32 = 1;
    const LEADER_SLOT: usize = 0;
    group::slot_reset(LEADER_SLOT);
    group::slot_reset(1);
    let live = || group::live_members(LEADER);
    let no_slot = || {
        assert!(group::admit_child(LEADER, LEADER_SLOT, || {
            assert!(live() > 1, "the group must reserve a place before taking a slot");
            None::<usize>
        }).is_none());
    };

    no_slot();
    assert_eq!(live(), 1);
    assert!(!group::any_groups(), "a refused first child leaves the leader alone");

    let slot = group::admit_child(LEADER, LEADER_SLOT, || Some(1)).expect("the next child has room");
    assert!(group::join(slot, LEADER));
    if group::GROUP_THREADS_MAX > 2 {
        no_slot();
        assert_eq!(live(), 2, "a refusal must keep the existing member's count");
    }

    // Fill the remaining places with admissions whose children have yet to join.
    for _ in 2..group::GROUP_THREADS_MAX {
        assert_eq!(group::admit_child(LEADER, LEADER_SLOT, || Some(())), Some(()));
    }
    for _ in 0..2 {
        assert!(group::admit_child::<()>(LEADER, LEADER_SLOT, || panic!("a full group must refuse before taking a slot")).is_none());
        assert_eq!(live(), group::GROUP_THREADS_MAX);
    }

    for _ in 2..group::GROUP_THREADS_MAX {
        group::unadmit(LEADER, LEADER_SLOT);
    }
    assert_eq!(group::member_gone(LEADER, 2), 1);
    assert!(!group::any_groups());
}
