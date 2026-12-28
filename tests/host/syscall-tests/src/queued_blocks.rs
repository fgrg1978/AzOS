// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use super::*;
use azos_drv_api::block::BlockError;
use azos_drv_block::blkdev::{raw_queued, raw_start_by, set_blk_probe, set_can_sleep, set_hint_late, set_raw_layer, take_room_sleeps};
use super::super::block_guards::{part, publish_two};
use azos_drv_block::{partition, registry};
use azos_ipc::io_ring::{BlockStart, SharedWindow, OP_BLOCK_READ, OP_BLOCK_WRITE};

/// `(write, absolute sector, count, bytes of a write)`.
static DEVICE: Mutex<Vec<(bool, u64, u32, Vec<u8>)>> = Mutex::new(Vec::new());

pub(super) static FAILS: Mutex<Option<BlockError>> = Mutex::new(None);

static OBSERVED: Mutex<Vec<(u64, u32)>> = Mutex::new(Vec::new());

fn probe(write: bool, sector: u64, count: u32, buf: &mut [u8]) -> Result<(), BlockError> {
    DEVICE.lock().unwrap_or_else(|e| e.into_inner()).push((write, sector, count, if write { buf.to_vec() } else { Vec::new() }));
    if let Some(why) = *FAILS.lock().unwrap_or_else(|e| e.into_inner()) {
        return Err(why);
    }
    if !write {
        for (i, b) in buf.iter_mut().enumerate() {
            *b = (sector as u8).wrapping_add((i / 512) as u8);
        }
    }
    Ok(())
}

fn observer(sector: u64, count: u32) {
    OBSERVED.lock().unwrap_or_else(|e| e.into_inner()).push((sector, count));
}

pub(super) fn device() -> Vec<(bool, u64, u32, Vec<u8>)> {
    DEVICE.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

/// The partitions of [`publish_two`]. Commands are 8 sectors.
pub(super) fn scene() {
    publish_two();
    DEVICE.lock().unwrap_or_else(|e| e.into_inner()).clear();
    OBSERVED.lock().unwrap_or_else(|e| e.into_inner()).clear();
    *FAILS.lock().unwrap_or_else(|e| e.into_inner()) = None;
    set_blk_probe(Some(probe));
    set_raw_layer(Some(8), false);
    set_can_sleep(false);
    set_hint_late(false);
    take_room_sleeps();
    azos_drv_block::write_observer::set(observer);
    azos_sched::shim_bind_domain(OWNER, OWNER_DOMAIN);
}


pub(super) fn drain_layer() {
    while (KERNEL_IORING_OPS.block_service)(false) {}
}

pub(super) fn done() {
    drain_layer();
    set_blk_probe(None);
    set_raw_layer(None, false);
    azos_drv_block::write_observer::clear();
    partition::reset_for_tests();
    registry::reset_for_tests();
    azos_sched::shim_unbind_domains();
}

pub(super) const OWNER: u32 = 0x7c20_0001;
/// The Domain a scene's ring owner is in.
pub(super) const OWNER_DOMAIN: u32 = 0x7c21_0007;
/// The answer for a token that names no request.
const GONE: i32 = Status::Invalid.to_syscall_ret() as i32;

pub(super) fn start(write: bool, sector: u64, buf: &[u8]) -> BlockStart {
    start_by(OWNER, write, sector, buf, 0)
}

/// [`start`] for `owner`, in a pass with the deadline `asked`.
pub(super) fn start_by(owner: u32, write: bool, sector: u64, buf: &[u8], asked: u64) -> BlockStart {
    // SAFETY: `block_start` only reads the window, and only during the call.
    let win = unsafe { SharedWindow::new(buf.as_ptr().cast_mut(), buf.len()) };
    (KERNEL_IORING_OPS.block_start)(owner, part(0), write, sector, win, asked)
}

pub(super) fn poll(token: u32, out: &mut [u8]) -> Option<i32> {
    (KERNEL_IORING_OPS.block_poll)(token, out.into())
}

pub(super) fn token(s: BlockStart) -> u32 {
    match s {
        BlockStart::Queued(t) => t,
        other => panic!("not queued: {other:?}"),
    }
}

/// The layer is lent the table's copy, so a later change to the caller's window does not reach the device.
#[test]
fn a_queued_write_is_run_by_the_worker_from_a_copy_taken_at_the_submit() {
    host_needs!(azos_limits::IORING_ASYNC, "CONFIG_IORING_ASYNC=y");
    let _g = serial();
    scene();
    let mut window = vec![0xC3u8; 1024];
    let t = token(start(true, 7, &window));
    window.fill(0xEE);
    assert!(device().is_empty(), "the submit reached the device");
    assert_eq!(raw_queued().len(), 1);
    assert_eq!((raw_queued()[0].1, raw_queued()[0].2, raw_queued()[0].3), (true, 2048 + 7, 2));
    assert_eq!(poll(t, &mut window[..1024]), None, "answered before the device ran");
    assert!(OBSERVED.lock().unwrap().is_empty());

    assert!(!(KERNEL_IORING_OPS.block_service)(false), "nothing else was queued");
    let d = device();
    assert_eq!(d.len(), 1);
    assert_eq!((d[0].0, d[0].1, d[0].2), (true, 2055, 2));
    assert_eq!(d[0].3, vec![0xC3u8; 1024], "the device did not get the bytes of the submit");
    assert_eq!(*OBSERVED.lock().unwrap(), vec![(2055, 2)]);
    assert_eq!(poll(t, &mut window[..1024]), Some(1024));
    assert_eq!(window, vec![0xEE; 1024], "a write answer touched the window");

    assert_eq!(poll(t, &mut window[..1024]), Some(GONE));
    done();
}


#[test]
fn a_queued_read_reaches_its_window_only_when_polled() {
    host_needs!(azos_limits::IORING_ASYNC, "CONFIG_IORING_ASYNC=y");
    let _g = serial();
    scene();
    let mut window = vec![0x11u8; 1024];
    let t = token(start(false, 3, &window));
    drain_layer();
    assert_eq!(window, vec![0x11; 1024], "the device wrote the caller's window");
    assert_eq!(poll(t, &mut window[..1024]), Some(1024));
    assert!(window[..512].iter().all(|&b| b == (2051u64 as u8)));
    assert!(window[512..].iter().all(|&b| b == (2052u64 as u8)));
    done();
}

/// `ring-block-deadline-dropped-canary` (a gate row): both requests are queued with none.
#[test]
fn a_queued_request_carries_the_deadline_of_its_pass() {
    host_needs!(azos_limits::IORING_ASYNC && azos_limits::IPC_DEADLINE_CHAIN, "CONFIG_IORING_ASYNC=y+CONFIG_IPC_DEADLINE_CHAIN=y");
    const DUE: u64 = 77_000_000;
    let _g = serial();
    scene();
    azos_ipc::fastcall::shim_unhold_all();
    azos_ipc::fastcall::shim_hold(OWNER as usize, OWNER, DUE);
    let mut buf = vec![0u8; 512];
    let tokens = [false, true].map(|write| token(start(write, 0, &buf)));
    let queued = raw_start_by();
    drain_layer();
    for t in tokens {
        assert_eq!(poll(t, &mut buf), Some(512));
    }
    azos_ipc::fastcall::shim_unhold_all();
    done();
    assert_eq!(queued, [DUE, DUE]);
}

/// A failed write still tells the observer. The run may have landed in part.
/// `blk-status-collapse-canary` (a gate row): every failure is `Io`.
#[test]
fn a_failed_request_answers_its_status_and_a_write_still_notifies_the_cache() {
    host_needs!(azos_limits::IORING_ASYNC, "CONFIG_IORING_ASYNC=y");
    let _g = serial();
    scene();
    for (why, status) in [
        (BlockError::Io, Status::Io),
        (BlockError::Medium, Status::Medium),
        (BlockError::Deadline, Status::Deadline),
        (BlockError::NoDevice, Status::NoDevice),
    ] {
        *FAILS.lock().unwrap() = Some(why);
        OBSERVED.lock().unwrap().clear();
        let want = Some(status.to_syscall_ret() as i32);
        let mut buf = vec![0x11u8; 512];
        let t = token(start(true, 0, &buf));
        drain_layer();
        assert_eq!(poll(t, &mut buf), want, "write: {why:?}");
        assert_eq!(*OBSERVED.lock().unwrap(), vec![(2048, 1)]);
        let t = token(start(false, 0, &buf));
        drain_layer();
        assert_eq!(poll(t, &mut buf), want, "read: {why:?}");
        assert_eq!(buf, vec![0x11u8; 512], "a failed read changed the window");
    }
    done();
}

/// `block-scope-canary`: `scope` drops the end check, and the first refusal reads `Queued`.
#[test]
fn a_run_outside_the_partition_is_refused_and_an_unqueueable_one_falls_back() {
    host_needs!(azos_limits::IORING_ASYNC, "CONFIG_IORING_ASYNC=y");
    let _g = serial();
    scene();
    let before = crate::block_host::BLOCK_SCOPE_REFUSALS.load(Ordering::SeqCst);
    let buf = vec![0u8; 512];
    let perm = BlockStart::Refused(azos_ipc::io_ring::IO_ERR_PERM);
    assert_eq!(start(true, 4096, &buf), perm, "a write one past the end");
    assert_eq!(start(false, 4095, &vec![0u8; 1024]), perm, "a read crossing the end");
    assert_eq!(start(false, u64::MAX, &buf), perm, "a read past the end");
    assert_eq!(crate::block_host::BLOCK_SCOPE_REFUSALS.load(Ordering::SeqCst), before + 3);
    assert!(raw_queued().is_empty());
    assert_eq!(start(true, 0, &vec![0u8; 100]), BlockStart::Refused(Status::Invalid.to_syscall_ret() as i32), "not whole sectors");

    let nine = vec![0u8; 9 * 512];
    assert_eq!(start(true, 0, &nine), BlockStart::Unqueueable, "longer than one command");
    set_raw_layer(Some(8), true);
    assert_eq!(start(true, 0, &buf), BlockStart::Full, "a queue with no slot");
    set_raw_layer(None, false);
    assert_eq!(start(true, 0, &buf), BlockStart::Unqueueable, "a disk not behind the request layer");
    set_raw_layer(Some(8), false);

    let mut tokens = Vec::new();
    for i in 0..128u64 {
        match start(false, i, &buf) {
            BlockStart::Queued(t) => tokens.push(t),
            other => panic!("request {i}: {other:?}"),
        }
    }
    drain_layer();
    for t in tokens {
        let mut b = vec![0u8; 512];
        assert!(poll(t, &mut b[..512]).is_some());
    }
    done();
}


/// A service with nothing to wait for sleeps for a slot when an entry waits for one, and only then; whether to
/// look again is what the sleep answers.
fn sleeps_only_when_held() {
    for can in [true, false] {
        set_can_sleep(can);
        assert_eq!((KERNEL_IORING_OPS.block_service)(true), can);
        assert_eq!(take_room_sleeps(), 1);
        assert!(!(KERNEL_IORING_OPS.block_service)(false));
        assert_eq!(take_room_sleeps(), 0, "slept with no entry waiting");
    }
}

#[test]
fn held_entry_sleeps_without_requests() {
    host_needs!(azos_limits::IORING_ASYNC, "CONFIG_IORING_ASYNC=y");
    let _g = serial();
    scene();
    sleeps_only_when_held();
    done();
}

/// The requests are over and only their rings have not looked yet: the slots are still other submitters'.
#[test]
fn held_entry_sleeps_past_answers() {
    host_needs!(azos_limits::IORING_ASYNC, "CONFIG_IORING_ASYNC=y");
    let _g = serial();
    scene();
    let mut buf = vec![0u8; 512];
    let t = token(start(false, 0, &buf));
    assert!((KERNEL_IORING_OPS.block_service)(true), "a request ended and an entry waits: look again");
    assert_eq!(take_room_sleeps(), 0, "slept with a request to wait for");
    sleeps_only_when_held();
    assert!(poll(t, &mut buf).is_some());
    done();
}

#[test]
fn full_table_keeps_request_waiting() {
    host_needs!(azos_limits::IORING_ASYNC, "CONFIG_IORING_ASYNC=y");
    let _g = serial();
    scene();
    let buf = vec![0u8; 512];
    let slots = azos_limits::MAX_IO_RINGS * (azos_limits::IORING_MAX_PARKED + 1);
    let slots = slots.min(azos_limits::NR_CPUS * azos_limits::BLK_QUEUE_DEPTH as usize);
    let mut tokens = Vec::new();
    for _ in 0..slots {
        tokens.push(token(start(false, 0, &buf)));
    }
    assert_eq!(start(false, 0, &buf), BlockStart::Full);
    drain_layer();
    let mut b = vec![0u8; 512];
    assert!(poll(tokens[0], &mut b[..512]).is_some());
    tokens.push(token(start(false, 0, &buf)));
    assert!((KERNEL_IORING_OPS.block_service)(true), "a request ended and an entry waits: look again");
    drain_layer();
    for t in &tokens[1..] {
        assert!(poll(*t, &mut b[..512]).is_some());
    }
    done();
}


#[test]
fn an_orphaned_request_is_run_and_freed_by_the_worker() {
    host_needs!(azos_limits::IORING_ASYNC, "CONFIG_IORING_ASYNC=y");
    let _g = serial();
    scene();
    let buf = vec![0x5Au8; 512];
    let t = token(start(true, 1, &buf));
    (KERNEL_IORING_OPS.block_orphan)(t);
    assert!(device().is_empty());
    drain_layer();
    assert_eq!(device().len(), 1, "an accepted write was dropped with its ring");
    assert_eq!(poll(t, &mut [0u8; 512]), Some(GONE), "the slot was left held");

    assert!(!(KERNEL_IORING_OPS.block_service)(false));
    done();
}

/// Bounce bytes billed and not yet given back.
static BILLED: Mutex<u64> = Mutex::new(0);
/// The request whose ring goes away while the device runs it.
static ORPHAN_IN_WAIT: AtomicU32 = AtomicU32::new(0);

fn orphaning_probe(write: bool, sector: u64, count: u32, buf: &mut [u8]) -> Result<(), BlockError> {
    (KERNEL_IORING_OPS.block_orphan)(ORPHAN_IN_WAIT.load(Ordering::SeqCst));
    probe(write, sector, count, buf)
}

pub(super) fn bill(_key: u32, class: u8, bytes: u64) -> bool {
    if class == azos_caps::cap_store::KMEM_BOUNCE {
        *BILLED.lock().unwrap_or_else(|e| e.into_inner()) += bytes;
    }
    true
}

pub(super) fn unbill(_key: u32, class: u8, bytes: u64) {
    if class == azos_caps::cap_store::KMEM_BOUNCE {
        let mut b = BILLED.lock().unwrap_or_else(|e| e.into_inner());
        *b = b.saturating_sub(bytes);
    }
}

pub(super) fn billed() -> u64 {
    *BILLED.lock().unwrap_or_else(|e| e.into_inner())
}

/// The hooks are process-wide: dropped, they charge nothing.
pub(super) struct Ledger;
impl Drop for Ledger {
    fn drop(&mut self) {
        azos_caps::cap_store::set_kmem_hooks(|_, _, _| true, |_, _, _| {});
        azos_caps::cap_store::set_kmem_atomic_hook(|_, _, _| true);
        *BILLED.lock().unwrap_or_else(|e| e.into_inner()) = 0;
        ipc_task_pool::shim_kill(OWNER);
    }
}

#[test]
fn orphaned_read_returns_bounce_bill() {
    host_needs!(azos_limits::IORING_ASYNC, "CONFIG_IORING_ASYNC=y");
    let _g = serial();
    scene();
    // A live owner, so the buffer is billed to its Domain's key, not to none.
    ipc_task_pool::shim_bind(OWNER, 59);
    let _l = Ledger;
    *BILLED.lock().unwrap_or_else(|e| e.into_inner()) = 0;
    azos_caps::cap_store::set_kmem_hooks(bill, unbill);
    azos_caps::cap_store::set_kmem_atomic_hook(bill);
    let buf = vec![0u8; 512];
    let t = token(start(false, 1, &buf));
    assert_eq!(billed(), 512, "the queued read's bounce buffer was not billed");
    ORPHAN_IN_WAIT.store(t, Ordering::SeqCst);
    set_blk_probe(Some(orphaning_probe));
    drain_layer();
    assert_eq!(device().len(), 1, "the read did not run");
    assert_eq!(billed(), 0, "the read orphaned while it ran left its bounce buffer billed");
    assert_eq!(poll(t, &mut [0u8; 512]), Some(GONE), "the slot was left held");
    done();
}

/// An entry that has to wait is told so before a buffer is made for it: here every charge would be refused.
#[test]
fn full_queue_makes_no_buffer() {
    host_needs!(azos_limits::IORING_ASYNC, "CONFIG_IORING_ASYNC=y");
    let _g = serial();
    scene();
    ipc_task_pool::shim_bind(OWNER, 59);
    let _l = Ledger;
    let buf = vec![0u8; 512];
    let no_memory = BlockStart::Refused(Status::NoMemory.to_syscall_ret() as i32);

    azos_caps::cap_store::set_kmem_atomic_hook(|_, _, _| false);
    assert_eq!(start(false, 0, &buf), no_memory, "the premise: a buffer is refused");
    set_raw_layer(Some(8), true);
    assert_eq!(start(false, 0, &buf), BlockStart::Full, "a full disk queue");
    azos_caps::cap_store::set_kmem_atomic_hook(|_, _, _| true);
    set_hint_late(true);
    assert_eq!(start(false, 0, &buf), BlockStart::Full, "the last slot went between the look and the submit");
    set_hint_late(false);

    set_raw_layer(Some(8), false);
    let mut tokens = Vec::new();
    while let BlockStart::Queued(t) = start(false, 0, &buf) {
        tokens.push(t);
    }
    azos_caps::cap_store::set_kmem_atomic_hook(|_, _, _| false);
    assert_eq!(start(false, 0, &buf), BlockStart::Full, "a full table");
    drain_layer();
    for t in tokens {
        assert!(poll(t, &mut [0u8; 512]).is_some());
    }
    done();
}

static DIRTY: Mutex<Option<(u64, u32)>> = Mutex::new(None);

static READS: Mutex<Vec<(u64, u32)>> = Mutex::new(Vec::new());

fn dirty_probe(sector: u64, count: u32) -> bool {
    match *DIRTY.lock().unwrap_or_else(|e| e.into_inner()) {
        Some((d, n)) => sector < d + n as u64 && d < sector + count as u64,
        None => false,
    }
}

/// `fat32_before_medium_read` writes the range back and empties the dirty set.
fn read_observer(sector: u64, count: u32) {
    READS.lock().unwrap_or_else(|e| e.into_inner()).push((sector, count));
    if dirty_probe(sector, count) {
        *DIRTY.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }
}

fn dirty_scene(range: Option<(u64, u32)>) {
    READS.lock().unwrap_or_else(|e| e.into_inner()).clear();
    *DIRTY.lock().unwrap_or_else(|e| e.into_inner()) = range;
    azos_drv_block::write_observer::set_read(read_observer, dirty_probe);
}

/// `block_start` answers `Dirty` and queues nothing. The read observer would write the sectors out and wait.
#[test]
fn a_read_of_a_dirty_cached_range_is_not_started_by_the_submit() {
    host_needs!(azos_limits::IORING_ASYNC, "CONFIG_IORING_ASYNC=y");
    let _g = serial();
    scene();
    // Partition 0 starts at 2048, so sector 3 is absolute 2051.
    dirty_scene(Some((2051, 1)));
    let buf = vec![0u8; 1024];
    assert_eq!(start(false, 2, &buf), BlockStart::Dirty, "sectors 2050..2052 hold 2051");
    assert!(raw_queued().is_empty(), "a dirty read took a request slot");
    assert!(READS.lock().unwrap().is_empty(), "the submit called the write-back observer");
    assert!(device().is_empty());

    let t = token(start(true, 3, &buf[..512]));

    let t2 = token(start(false, 100, &buf));
    assert!(READS.lock().unwrap().is_empty(), "the submit called the write-back observer for a clean range");
    drain_layer();
    let mut w = vec![0u8; 1024];
    assert!(poll(t, &mut w[..512]).is_some());
    assert!(poll(t2, &mut w[..1024]).is_some());
    *DIRTY.lock().unwrap() = None;
    let t3 = token(start(false, 2, &buf));
    drain_layer();
    assert!(poll(t3, &mut w[..1024]).is_some());
    assert!(READS.lock().unwrap().is_empty());
    done();
}


#[test]
fn a_dirty_cached_read_entry_is_written_back_and_run_by_the_worker() {
    host_needs!(azos_limits::IORING_ASYNC, "CONFIG_IORING_ASYNC=y");
    let _g = serial();
    scene();
    dirty_scene(Some((2057, 1)));
    let (s, pt) = ring3();
    azos_sched::shim_bind_domain(s.tid, OWNER_DOMAIN);
    let (cap, _va, ring) = create(pt);
    grant_dev(s.tid, azos_devif::key::BLOCK, part(0), CapPerms::RW);
    let entry = |op, off, len, sector: u16, ud| SqEntry { opcode: op, flags: 0, param0: part(0), param1: off, param2: len, addr: sector, reg: 0, param3: 0, user_data: ud };
    unsafe {
        let tail = (*ring).sq_tail.load(Ordering::Acquire);
        (*ring).sq_entries[tail as usize % RING_SQ_SIZE] = entry(OP_BLOCK_READ, 0, 1024, 8, 1);
        (*ring).sq_tail.store(tail.wrapping_add(1), Ordering::Release);
        let cq = (*ring).cq_tail.load(Ordering::Acquire);
        assert_eq!(sys_ioring_submit_typed(cap, 0, 0), 0, "the submit completed a dirty read");
        assert!(READS.lock().unwrap().is_empty(), "the submit wrote the cache back");
        assert!(device().is_empty(), "the submit reached the device");
        assert!(raw_queued().is_empty());
        assert_eq!((*ring).cq_tail.load(Ordering::Acquire), cq);

        azos_ipc::io_ring::io_ring_worker_pass();
        assert_eq!(*READS.lock().unwrap(), vec![(2056, 2)], "the worker did not write the cache back");
        assert_eq!((*ring).cq_tail.load(Ordering::Acquire), cq.wrapping_add(1));
        let c = (*ring).cq_entries[cq as usize % RING_CQ_SIZE];
        assert_eq!((c.user_data, c.result, c.flags), (1, 1024, 0));
        assert_eq!(device().iter().map(|d| (d.0, d.1, d.2)).collect::<Vec<_>>(), vec![(false, 2056, 2)]);
        (*ring).cq_head.store((*ring).cq_tail.load(Ordering::Acquire), Ordering::Release);


        let tail = (*ring).sq_tail.load(Ordering::Acquire);
        (*ring).sq_entries[tail as usize % RING_SQ_SIZE] = entry(OP_BLOCK_READ, 0, 1024, 8, 2);
        (*ring).sq_tail.store(tail.wrapping_add(1), Ordering::Release);
        assert_eq!(sys_ioring_submit_typed(cap, 0, 0), 0);
        assert_eq!(raw_queued().len(), 1);
        azos_ipc::io_ring::io_ring_worker_pass();
    }
    assert_eq!(READS.lock().unwrap().len(), 1, "a clean read called the observer");
    assert_eq!(sys_ioring_destroy_typed(cap), 0);
    done();
}


#[test]
fn block_entries_complete_through_the_cq_on_the_kernel_table() {
    host_needs!(azos_limits::IORING_ASYNC, "CONFIG_IORING_ASYNC=y");
    let _g = serial();
    scene();
    let (s, pt) = ring3();
    azos_sched::shim_bind_domain(s.tid, OWNER_DOMAIN);
    let (cap, _va, ring) = create(pt);
    grant_dev(s.tid, azos_devif::key::BLOCK, part(0), CapPerms::RW);
    let entry = |op, off, len, sector: u16, ud| SqEntry { opcode: op, flags: 0, param0: part(0), param1: off, param2: len, addr: sector, reg: 0, param3: 0, user_data: ud };
    unsafe {
        (&mut (*ring).data_buf)[..512].fill(0x77);
        let tail = (*ring).sq_tail.load(Ordering::Acquire);
        (*ring).sq_entries[tail as usize % RING_SQ_SIZE] = entry(OP_BLOCK_WRITE, 0, 512, 9, 1);
        (*ring).sq_entries[(tail as usize + 1) % RING_SQ_SIZE] = entry(OP_BLOCK_READ, 512, 1024, 20, 2);
        (*ring).sq_tail.store(tail.wrapping_add(2), Ordering::Release);
        let cq = (*ring).cq_tail.load(Ordering::Acquire);
        assert_eq!(sys_ioring_submit_typed(cap, 0, 0), 0, "the submit completed a block entry");
        assert!(device().is_empty(), "the submit reached the device");
        assert_eq!(raw_queued().len(), 2);
        assert_eq!((*ring).cq_tail.load(Ordering::Acquire), cq);

        azos_ipc::io_ring::io_ring_worker_pass();
        assert_eq!((*ring).cq_tail.load(Ordering::Acquire), cq.wrapping_add(2));
        let a = (*ring).cq_entries[cq as usize % RING_CQ_SIZE];
        let b = (*ring).cq_entries[(cq as usize + 1) % RING_CQ_SIZE];
        let mut got = [(a.user_data, a.result, a.flags), (b.user_data, b.result, b.flags)];
        got.sort();
        assert_eq!(got, [(1, 512, CQE_F_QUEUED), (2, 1024, 0)]);
        assert!((&(*ring).data_buf)[512..1024].iter().all(|&x| x == (2068u64 as u8)));
        assert!((&(*ring).data_buf)[1024..1536].iter().all(|&x| x == (2069u64 as u8)));
        assert_eq!(device().iter().map(|d| (d.0, d.1, d.2)).collect::<Vec<_>>(), vec![(true, 2057, 1), (false, 2068, 2)]);
        (*ring).cq_head.store((*ring).cq_tail.load(Ordering::Acquire), Ordering::Release);


        let tail = (*ring).sq_tail.load(Ordering::Acquire);
        (*ring).sq_entries[tail as usize % RING_SQ_SIZE] = entry(OP_BLOCK_WRITE, 0, 512, 9, 3);
        (*ring).sq_tail.store(tail.wrapping_add(1), Ordering::Release);
        assert_eq!(sys_ioring_submit_typed(cap, 0, 0), 0);
    }
    assert_eq!(raw_queued().len(), 1);
    assert_eq!(sys_ioring_destroy_typed(cap), 0);
    drain_layer();
    assert!(raw_queued().is_empty(), "the ring's request was left in the layer");
    assert_eq!(device().len(), 3, "an accepted write was lost with its ring");
    done();
}
