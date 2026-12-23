// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// A real-time ring owner's SQ poller; the scene helpers are those of `ioring_ops_guards`.

/// **An SQ poller is never a task of the real-time band: a real-time owner's start is refused with `NoMemory` and recorded under `SITE_SQPOLL_RT_OWNER`, and creates no task. A fair owner's poller is created at the owner's base priority, never at an effective one a lend raised.**
///
/// **Mutations.** Delete the real-time check in `spawn` (canary `sqpoll-rt-owner-banded-canary`): the refusal row goes red. Read `task_priority` instead of the base priority (same canary): the priority row goes red. Drop the record: the record row goes red.
#[test]
fn sqpoll_never_in_the_band() {
    if !azos_limits::IORING_SQPOLL { return; }
    use azos_ipc::io_ring::{io_ring_permit_sqpoll, IO_ERR_SQPOLL_NO_TASK, OP_SQPOLL_START};
    struct Realtime(u32);
    impl Drop for Realtime {
        fn drop(&mut self) {
            azos_sched::shim_set_realtime(self.0, false);
        }
    }
    let _g = serial();
    crate::ioring_sqpoll::install();
    let start = |tid: u32| {
        let (s, pt) = ring3_as(tid);
        let _f = file_scene();
        assert!(io_ring_permit_sqpoll(s.tid, 20));
        let (cap, _va, ring) = create(pt);
        let _ = (azos_sched::shim_take_spawned(), crate::topo_sched::take_refusals());
        (s, cap, ring)
    };

    let (s, cap, ring) = start(0x7c1e_0001);
    {
        let _rt = Realtime(s.tid);
        azos_sched::shim_set_realtime(s.tid, true);
        let (_, c) = unsafe { submit(cap, ring, sqe(OP_SQPOLL_START, 0, 0, 0)) };
        assert_eq!(done(c), (IO_ERR_SQPOLL_NO_TASK, CQE_F_REFUSED), "a real-time owner got a poller");
    }
    assert!(azos_sched::shim_take_spawned().is_empty(), "a task was created for a real-time owner");
    assert_eq!(crate::topo_sched::take_refusals(), vec![(crate::topo_sched::SITE_SQPOLL_RT_OWNER, s.tid)]);
    assert_eq!(sys_ioring_destroy_typed(cap), 0);
    drop(s);

    let (s, cap, ring) = start(0x7c1e_0002);
    let (_, c) = unsafe { submit(cap, ring, sqe(OP_SQPOLL_START, 0, 0, 0)) };
    assert_eq!(done(c).1 & CQE_F_REFUSED, 0, "a fair owner got no poller");
    assert_eq!(azos_sched::shim_take_spawned(), vec!["ioring-sqpoll".to_string()]);
    let base = azos_sched::shim_base_priority(s.tid);
    assert_ne!(base, azos_sched::task_priority(s.tid).unwrap(), "the shim's effective and base priorities must differ");
    assert_eq!(azos_sched::shim_last_spawn_priority(), base, "the poller took the owner's lent priority");
    assert!(base >= azos_sched::RT_PRIORITY_THRESHOLD);
    assert!(crate::topo_sched::take_refusals().is_empty());
    assert_eq!(sys_ioring_destroy_typed(cap), 0);
}

/// **The poller is where its owner is now**: at the base priority the owner has at each pass, and gone,
/// recorded, once the owner is real-time.
///
/// **Canary** `sqpoll-owner-unfollowed-canary`: both rows.
#[test]
fn poller_follows_its_owner() {
    use crate::ioring_sqpoll::follow;
    let _g = serial();
    let (owner, poller) = (0x7c1e_0003u32, 0x7c1e_0004u32);
    azos_sched::set_current_task_tid(poller);
    let _ = crate::topo_sched::take_refusals();
    for prio in [17, 25] {
        azos_sched::rt::set_base_priority(owner as usize, prio);
        assert!(follow(owner));
        assert_eq!(azos_sched::shim_base_priority(poller), prio);
    }
    assert!(crate::topo_sched::take_refusals().is_empty());
    azos_sched::shim_set_realtime(owner, true);
    let kept = follow(owner);
    azos_sched::shim_set_realtime(owner, false);
    azos_sched::set_current_task_tid(0);
    assert!(!kept, "a real-time owner kept its poller");
    assert_eq!(crate::topo_sched::take_refusals(), vec![(crate::topo_sched::SITE_SQPOLL_RT_OWNER, owner)]);
}
