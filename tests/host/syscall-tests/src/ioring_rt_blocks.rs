// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// A real-time ring owner's block entries; the scene is that of `queued_blocks`.

/// **A real-time ring owner's block entries complete refused with `RtProxy` at the submit, one `rt-block-io` record each, whatever the worker or the layer would have done: nothing is queued, nothing reaches the device. A real-time thread running an entry of its non-real-time process is refused too, recorded under its own TID. The same entries of a fair owner are queued.**
///
/// **Mutations.** Delete the call to `block_gate` in `dispatch_block`, or answer `Ok` for a real-time owner (canary `ioring-block-rt-allowed-canary`): the owner row goes red. Ask only the owner, not the running thread: the thread row goes red. Drop the record: the record counts go red.
#[test]
fn rt_block_entries_refused() {
    use super::queued_blocks::{device, done as end_scene, scene, OWNER_DOMAIN};
    use super::super::block_guards::part;
    use azos_drv_block::blkdev::raw_queued;
    use azos_ipc::io_ring::{OP_BLOCK_READ, OP_BLOCK_WRITE};
    host_needs!(azos_limits::IORING_ASYNC, "CONFIG_IORING_ASYNC=y");
    struct Realtime(Vec<u32>);
    impl Drop for Realtime {
        fn drop(&mut self) {
            for &t in &self.0 {
                azos_sched::shim_set_realtime(t, false);
            }
            azos_sched::set_current_proc_tid(0);
        }
    }
    let records = |tid: u32| {
        let mut n = 0;
        azos_decision::for_each(|r| n += usize::from(r.rule == azos_decision::Rule::RtBlockIo as u8 && r.subject == tid));
        n
    };
    let _g = serial();
    scene();
    let (s, pt) = ring3();
    azos_sched::shim_bind_domain(s.tid, OWNER_DOMAIN);
    let (cap, _va, ring) = create(pt);
    grant_dev(s.tid, azos_devif::key::BLOCK, part(0), CapPerms::RW);
    let entry = |op, off, len, sector: u16, ud| SqEntry { opcode: op, flags: 0, param0: part(0), param1: off, param2: len, addr: sector, reg: 0, param3: 0, user_data: ud };
    let refused = Status::RtProxy.to_syscall_ret() as i32;
    let thread = 0x0B5E_0002;
    let _rt = Realtime(vec![s.tid, thread]);
    let run = |entries: &[SqEntry]| unsafe {
        let tail = (*ring).sq_tail.load(Ordering::Acquire);
        for (i, e) in entries.iter().enumerate() {
            (*ring).sq_entries[(tail as usize + i) % RING_SQ_SIZE] = *e;
        }
        (*ring).sq_tail.store(tail.wrapping_add(entries.len() as u32), Ordering::Release);
        let cq = (*ring).cq_tail.load(Ordering::Acquire);
        assert!(sys_ioring_submit_typed(cap, 0, 0) >= 0);
        let end = (*ring).cq_tail.load(Ordering::Acquire);
        let got: Vec<_> = (cq..end)
            .map(|i| ((*ring).cq_entries[i as usize % RING_CQ_SIZE].result, (*ring).cq_entries[i as usize % RING_CQ_SIZE].flags))
            .collect();
        (*ring).cq_head.store(end, Ordering::Release);
        got
    };
    let pair = [entry(OP_BLOCK_WRITE, 0, 512, 9, 1), entry(OP_BLOCK_READ, 512, 1024, 20, 2)];

    azos_sched::shim_set_realtime(s.tid, true);
    let before = records(s.tid);
    assert_eq!(run(&pair), vec![(refused, CQE_F_REFUSED); 2], "a real-time owner's entries");
    assert_eq!(records(s.tid) - before, 2, "one record per refused entry");
    assert!(device().is_empty(), "an entry reached the device");
    assert!(raw_queued().is_empty(), "an entry was queued");
    azos_ipc::io_ring::io_ring_worker_pass();
    assert!(device().is_empty(), "the worker ran a refused entry");

    azos_sched::shim_set_realtime(s.tid, false);
    azos_sched::shim_set_realtime(thread, true);
    ipc_task_pool::shim_bind(thread, SLOT + 1);
    azos_sched::group::shim_set_member(SLOT + 1, s.tid);
    azos_sched::set_current_proc_tid(s.tid);
    azos_sched::set_current_task_tid(thread);
    let before = records(thread);
    assert_eq!(run(&pair[..1]), vec![(refused, CQE_F_REFUSED)], "a real-time thread of the owner's process");
    assert_eq!(records(thread) - before, 1);
    assert!(raw_queued().is_empty());
    azos_sched::shim_set_realtime(thread, false);
    azos_sched::set_current_proc_tid(0);
    azos_sched::set_current_task_tid(s.tid);
    azos_sched::group::shim_set_member(SLOT + 1, 0);
    ipc_task_pool::shim_kill(thread);

    assert_eq!(run(&pair), vec![], "the same entries of a fair owner complete at the worker");
    assert_eq!(raw_queued().len(), 2);
    assert_eq!(sys_ioring_destroy_typed(cap), 0);
    end_scene();
}

#[test]
fn poller_checks_realtime_siblings() {
    polled_rt_sibling(false);
}

#[test]
fn departed_writer_still_refused() {
    polled_rt_sibling(true);
}

fn polled_rt_sibling(depart: bool) {
    use super::super::block_guards::part;
    use azos_ipc::io_ring::OP_BLOCK_READ;
    host_needs!(azos_limits::IORING_SQPOLL, "CONFIG_IORING_SQPOLL=y");
    let _g = serial();
    let (_s, _p, _f, owner, ring, r) = polled_ring();
    azos_sched::scheduler::shim_set_task_filter(owner, Some(SyscallFilter::disabled()));
    grant_dev(owner, azos_devif::key::BLOCK, part(0), CapPerms::READ);
    let sibling = NEXT_TID.fetch_add(1, Ordering::SeqCst);
    azos_sched::group::shim_join_group(sibling, owner);
    azos_sched::shim_set_realtime(sibling, true);
    let entry = sqe(OP_BLOCK_READ, u64::from(part(0)), 0, 512);
    azos_sched::set_current_task_tid(sibling);
    let c = unsafe {
        let tail = (*ring).sq_tail.load(Ordering::Acquire);
        (*ring).sq_entries[tail as usize % RING_SQ_SIZE] = entry;
        (*ring).sq_tail.store(tail.wrapping_add(1), Ordering::Release);
        if depart {
            azos_ipc::io_ring::realtime_left(owner, sibling, 2);
            azos_sched::shim_set_realtime(sibling, false);
            azos_sched::group::shim_join_group(sibling, 0);
        }
        poll_published(POLLER_TID, ring, r)
    };
    azos_sched::set_current_task_tid(owner);
    azos_sched::shim_set_realtime(sibling, false);
    azos_sched::group::shim_join_group(sibling, 0);
    assert_eq!(done(c), (Status::RtProxy.to_syscall_ret() as i32, CQE_F_REFUSED));
    let mut recorded = false;
    azos_decision::for_each(|r| recorded |= r.rule == azos_decision::Rule::RtBlockIo as u8 && r.subject == sibling);
    assert!(recorded);
}
