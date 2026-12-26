// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// A real-time ring owner's SQ poller; the scene helpers are those of `ioring_ops_guards`.

/// **An SQ poller is never a task of the real-time band: a real-time owner's start is refused with `NoMemory` and recorded under `SITE_SQPOLL_RT_OWNER`, and creates no task. A fair owner's poller is created at the owner's base priority, never at an effective one a lend raised.**
///
/// **Mutations.** Delete the real-time check in `spawn` (canary `sqpoll-rt-owner-banded-canary`): the refusal row goes red. Read `task_priority` instead of the base priority (same canary): the priority row goes red. Drop the record: the record row goes red.
#[test]
fn sqpoll_never_in_the_band() {
    host_needs!(azos_limits::IORING_SQPOLL, "CONFIG_IORING_SQPOLL=y");
    use azos_ipc::io_ring::{IO_ERR_SQPOLL_NO_TASK, OP_SQPOLL_START};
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
        crate::ioring_sqpoll::apply_permit(s.tid, 20);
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

/// One millisecond of the clock: the pollers' idle time here, and what each yield takes.
const MS: u64 = azos_time::TIMER_FREQ / 1000;
/// The passes of the poller under test.
static PASSES: AtomicU32 = AtomicU32::new(0);

fn slice() -> u64 {
    azos_abi::time::ns_to_ticks_ceil(azos_sync::waitstat::SLICE_NS, azos_time::TIMER_FREQ)
}

/// Runs the poller of a new ring over `entries`, from time 0, until `on_sleep` answers true, which destroys the ring. Returns the ends of
/// its sleeps. `on_sleep` gets the sleep's number, from 1, its end, and the ring; only it and the yields move the clock.
fn poller_sleeps(tid: u32, entries: &[SqEntry], mut on_sleep: impl FnMut(u32, u64, *mut IoRing) -> bool + Send + 'static) -> Vec<u64> {
    use azos_ipc::io_ring::{IoRingOps, OP_SQPOLL_START};
    use azos_sched::WaitReason;
    crate::ioring_sqpoll::install();
    let (s, pt) = ring3_as(tid);
    crate::ioring_sqpoll::apply_permit(s.tid, 1);
    let (cap, _va, ring) = create(pt);
    // SAFETY: `ring` is this test's live ring page, with no other user.
    let (_, c) = unsafe { submit(cap, ring, sqe(OP_SQPOLL_START, 0, 0, 0)) };
    assert_eq!(done(c).1 & CQE_F_REFUSED, 0, "no poller");
    let (body, arg) = azos_sched::shim_last_spawn_body().unwrap();
    // Every pass asks this once. No worker runs, so a handed-off entry stays so.
    PASSES.store(0, Ordering::SeqCst);
    let ops: &'static IoRingOps = Box::leak(Box::new(IoRingOps {
        may_block: || {
            assert!(PASSES.fetch_add(1, Ordering::SeqCst) < 32, "the poller spins");
            true
        },
        handoff_kick: Some(|| {}),
        ..crate::ioring_ops::KERNEL_IORING_OPS_TABLE
    }));
    azos_ipc::io_ring::io_ring_register_ops(ops);
    // SAFETY: as above.
    unsafe {
        let tail = (*ring).sq_tail.load(Ordering::Acquire);
        for (i, e) in entries.iter().enumerate() {
            (*ring).sq_entries[(tail as usize + i) % RING_SQ_SIZE] = *e;
        }
        (*ring).sq_tail.store(tail.wrapping_add(entries.len() as u32), Ordering::Release);
    }
    azos_drv_irqchip::clint::set_time(0);
    azos_sched::shim_arm_yield();
    azos_sched::shim_set_yield_hook(|| azos_drv_irqchip::clint::set_time(azos_time::now() + MS));
    let _ = (azos_sched::shim_take_blocks(), azos_sched::shim_take_exit_codes());
    let (mut sleeps, page) = (0, ring as usize);
    azos_sched::shim_set_block_hook(Some(Box::new(move |why| {
        sleeps += 1;
        let WaitReason::Timer(until) = why else { panic!("the poller waits for {why:?}") };
        if on_sleep(sleeps, until, page as *mut IoRing) {
            assert_eq!(sys_ioring_destroy_typed(cap), 0);
        }
    })));
    let ended = std::panic::catch_unwind(|| body(arg));
    azos_sched::shim_set_block_hook(None);
    azos_sched::shim_disarm_yield();
    azos_drv_irqchip::clint::set_time(0);
    azos_ipc::io_ring::io_ring_register_ops(&KERNEL_IORING_OPS);
    assert!(ended.is_err(), "the shim's exit is a panic");
    assert_eq!(azos_sched::shim_take_exit_codes(), vec![0], "the poller did not end with its ring");
    let until = |w| if let WaitReason::Timer(t) = w { t } else { unreachable!() };
    azos_sched::shim_take_blocks().into_iter().map(until).collect()
}

/// **A poller whose next entry waits for the worker does not spin.** Past its idle time it looks once more, for an entry
/// that came that moment, then passes once a wait slice until the entry is gone, here with its ring.
///
/// **Canary** `sqpoll-spins-behind-held-canary`.
#[test]
fn poller_sleeps_behind_held_entry() {
    host_needs!(azos_limits::IORING_SQPOLL && azos_limits::IORING_ASYNC && azos_limits::IORING_WORKER, "CONFIG_IORING_SQPOLL=y+CONFIG_IORING_ASYNC=y+CONFIG_IORING_WORKER=y");
    let _g = serial();
    let sleeps = poller_sleeps(0x7c1e_0005, &[sqe(OP_FILE_READ, 1, 0, 16)], |n, _, _| n == 3);
    assert_eq!(sleeps, vec![MS + slice(); 3]);
    // The idle time, the look that finds the entry, and one more; then one after each sleep but the last.
    assert_eq!(PASSES.load(Ordering::SeqCst), 5);
}

/// A timer half a slice after the poller's first sleep, linked to the entry behind it: `(its time in ticks, the entries)`.
fn linked_timer() -> (u64, [SqEntry; 2]) {
    let due = azos_abi::time::ticks_to_ns(MS + slice() / 2, azos_time::TIMER_FREQ);
    let timer = SqEntry { flags: azos_ipc::io_ring::SQE_F_LINK, ..sqe(OP_TIMER, u64::from(due as u32), (due >> 32) as u32, 0) };
    let ticks = azos_abi::time::ns_to_ticks_ceil(due, azos_time::TIMER_FREQ);
    assert!(ticks > MS && ticks < MS + slice(), "the premise: the timer comes first");
    (ticks, [timer, sqe(OP_NOP, 0, 0, 0)])
}

/// **A timer with entries linked behind it ends the poller's sleep**, and the entries run with it.
///
/// **Canary** `sqpoll-linked-timer-late-canary`.
#[test]
fn poller_wakes_for_linked_timer() {
    host_needs!(azos_limits::IORING_SQPOLL, "CONFIG_IORING_SQPOLL=y");
    let _g = serial();
    let (due, entries) = linked_timer();
    static DONE: AtomicU32 = AtomicU32::new(0);
    let sleeps = poller_sleeps(0x7c1e_0006, &entries, |n, until, ring| {
        // SAFETY: the ring lives until this hook destroys it.
        let tail = unsafe { (*ring).cq_tail.load(Ordering::Acquire) };
        if n == 1 {
            DONE.store(tail, Ordering::SeqCst);
            azos_drv_irqchip::clint::set_time(until);
            return false;
        }
        DONE.store(tail.wrapping_sub(DONE.load(Ordering::SeqCst)), Ordering::SeqCst);
        true
    });
    assert_eq!(sleeps, vec![due, u64::MAX], "asleep past the timer, or awake with nothing left");
    assert_eq!(DONE.load(Ordering::SeqCst), 2, "the timer and the entry behind it");
}

/// **A timer that is due and finds the CQ full does not keep the poller awake**: it passes once a slice until there is room.
///
/// **Canary** `sqpoll-due-timer-spins-canary`.
#[test]
fn due_timer_never_spins_poller() {
    host_needs!(azos_limits::IORING_SQPOLL, "CONFIG_IORING_SQPOLL=y");
    let _g = serial();
    let (due, entries) = linked_timer();
    let sleeps = poller_sleeps(0x7c1e_0007, &entries, |n, until, ring| {
        if n == 1 {
            // SAFETY: the ring lives until this hook destroys it.
            unsafe { (*ring).cq_head.store((*ring).cq_tail.load(Ordering::Acquire).wrapping_sub(RING_CQ_SIZE as u32), Ordering::Release) };
            azos_drv_irqchip::clint::set_time(until);
        }
        n == 2
    });
    assert_eq!(sleeps, vec![due, due + slice()]);
}
