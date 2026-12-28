// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// The ring checks, `SyscallFilter`, the owner's caps, `khost` and `motor_host::wheel_speed` are the real ones. The ring page is a real Sv39 mapping.
// The sensor, PWM and GPIO are the shims. Ring-level rules live in `io_ring.rs`'s own suite.

use super::harness::{serial, table_handle, unheld, UserHandle};
use crate::ioring_ops::KERNEL_IORING_OPS;
use crate::ipc_handlers::{sys_ioring_create_typed, sys_ioring_destroy_typed, sys_ioring_submit_typed};
use azos_abi::cap::{CapPerms, ty};
use azos_abi::error::Status;
use azos_abi::syscall_nr as nr;
use azos_arch_api::PagePerms;
use azos_robot_sensors as board;
use azos_drv_gpio::gpio::{set_gpio_probe, GpioOp};
use azos_drv_actuator::pwm::{set_pwm_probe, PwmOp};
use azos_caps::cap::CapTarget;
use azos_ipc::io_ring::{
    CqEntry, IoRing, SqEntry, CQE_F_DURABLE, CQE_F_QUEUED, CQE_F_REFUSED, OP_BUF_REGISTER, OP_BUF_UNREGISTER, OP_FSYNC, OP_NET_RECV,
    OP_NET_ACCEPT, OP_NET_CONNECT, OP_NET_SEND, OP_FILE_READ, OP_FILE_WRITE, SQE_F_FIXED,
    OP_NOP, OP_TIMER,
    RING_CQ_SIZE, RING_SQ_SIZE,
};
use azos_sched::filter::SyscallFilter;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU32, Ordering};
use std::sync::Mutex;

const SLOT: usize = 60;
static NEXT_TID: AtomicU32 = AtomicU32::new(0x7c10_0001);

const SCRATCH: usize = 0x0074_0000;

const CH: [u32; 2] = [4, 5];
const PINS: [(u32, u32); 2] = [(20, 21), (22, 23)];
/// A PWM channel no motor claims.
const FREE_CH: u32 = 2;

static ESTOP: AtomicBool = AtomicBool::new(false);

/// The kernel's halt query: a latched e-stop or containment.
fn test_halt() -> bool {
    ESTOP.load(Ordering::SeqCst) || azos_caps::cap::degraded_active()
}

fn test_gate(_id: u32, speed_pct: u32) -> u32 {
    if test_halt() { 0 } else { speed_pct }
}

static PWM_CALLS: Mutex<Vec<(PwmOp, u32, u32)>> = Mutex::new(Vec::new());

fn pwm_probe(op: PwmOp, ch: u32, arg: u32) -> i32 {
    PWM_CALLS.lock().unwrap_or_else(|e| e.into_inner()).push((op, ch, arg));
    if op == PwmOp::SetDutyPct { arg as i32 } else { 0 }
}

fn pwm_calls() -> Vec<(PwmOp, u32, u32)> {
    PWM_CALLS.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

fn clear_pwm_calls() {
    PWM_CALLS.lock().unwrap_or_else(|e| e.into_inner()).clear();
}

fn gpio_probe(_op: GpioOp, _pin: u32, _val: u32) -> i32 {
    0
}

struct Scene {
    tid: u32,
}

impl Drop for Scene {
    fn drop(&mut self) {
        azos_ipc::io_ring::io_ring_release_all(self.tid);
        azos_caps::cap::degraded_set(false);
        ESTOP.store(false, Ordering::SeqCst);
        set_pwm_probe(None);
        set_gpio_probe(None);
        azos_sched::scheduler::set_current_syscall_filter(SyscallFilter::disabled());
        azos_caps::cap_store::reset(self.tid);
    }
}

fn ring3() -> (Scene, usize) {
    ring3_as(NEXT_TID.fetch_add(1, Ordering::SeqCst))
}

/// The Domain every scene's ring owner is in, as every task of the kernel is: an owner in none gets no bounce page.
const RING_OWNER_DOMAIN: u32 = 0x7c22_0003;

fn ring3_as(tid: u32) -> (Scene, usize) {
    ipc_task_pool::shim_bind(tid, SLOT);
    azos_sched::shim_bind_domain(tid, RING_OWNER_DOMAIN);
    azos_caps::cap_store::reset(tid);
    let pt = azos_mm::pmm::alloc_page().expect("arena exhausted").as_usize();
    azos_sched::set_current_user_pt(pt);
    azos_sched::set_current_task_tid(tid);
    azos_sched::shim_set_brk(0x10_0000);
    let scratch = azos_mm::pmm::alloc_page().expect("arena exhausted").as_usize();
    azos_mm::vmm::map(pt, SCRATCH, scratch, PagePerms::USER_RW).expect("map");
    azos_sched::scheduler::set_current_syscall_filter(SyscallFilter::disabled());
    azos_ipc::io_ring::io_ring_register_ops(&KERNEL_IORING_OPS);
    (Scene { tid }, pt)
}

fn grant<T: CapTarget>(tid: u32, perms: CapPerms, resource: u32) -> u64 {
    azos_caps::cap_store::grant::<T>(tid, perms, resource)
        .expect("cap table full")
        .raw()
        .user_word(tid)
}

fn grant_dev(tid: u32, key: u16, badge: u32, perms: CapPerms) {
    azos_ipc::endpoint::kernel_endpoint_cap(tid, perms, key, badge).expect("cap table full");
}

fn profile(allowed: &[u64], audit: bool) -> SyscallFilter {
    let mut f = SyscallFilter::disabled();
    f.enabled = true;
    f.audit = audit;
    for &n in allowed {
        f.allow(n as u16);
    }
    f
}

fn create(pt: usize) -> (u64, usize, *mut IoRing) {
    let cap = sys_ioring_create_typed(SCRATCH as u64, 0, 0);
    assert!(cap > 0, "create returned {cap}");
    let mut out = [0u8; 8];
    assert!(azos_sched::UserSlice::<u8>::new(SCRATCH as u64, out.len()).read_into(&mut out).is_ok());
    let va = u64::from_le_bytes(out) as usize;
    let phys = azos_mm::vmm::translate_user(pt, va, true)
        .expect("the ring page is not mapped user-writable at the address the create returned");
    (cap as u64, va, phys as *mut IoRing)
}

/// `first`: a handle word, or the scalar the opcode takes there.
fn sqe(opcode: u16, first: u64, param1: u32, param2: u32) -> SqEntry {
    let (param0, param3) = SqEntry::handle_halves(first);
    SqEntry { opcode, flags: 0, param0, param1, param2, addr: 0, reg: 0, param3, user_data: 0x5eed }
}

/// Under `IORING_ASYNC` a submitter that may block gets the worker's turn here. An RT submitter is answered by the submit alone.
unsafe fn submit(cap: u64, ring: *mut IoRing, e: SqEntry) -> (i64, CqEntry) {
    let tail = (*ring).sq_tail.load(Ordering::Acquire);
    (*ring).sq_entries[tail as usize % RING_SQ_SIZE] = e;
    (*ring).sq_tail.store(tail.wrapping_add(1), Ordering::Release);
    let cq = (*ring).cq_tail.load(Ordering::Acquire);
    let mut n = sys_ioring_submit_typed(cap, 0, 0);
    if azos_limits::IORING_ASYNC && n >= 0
        && azos_sched::scheduler::current_task_base_priority() >= azos_sched::RT_PRIORITY_THRESHOLD
    {
        azos_ipc::io_ring::io_ring_worker_pass();
        n = (*ring).cq_tail.load(Ordering::Acquire).wrapping_sub(cq) as i64;
    }
    let c = (*ring).cq_entries[cq as usize % RING_CQ_SIZE];
    (*ring).cq_head.store((*ring).cq_tail.load(Ordering::Acquire), Ordering::Release);
    (n, c)
}

fn done(c: CqEntry) -> (i32, u32) {
    (c.result, c.flags)
}

fn restrict(cap: u64, w: [u64; 4]) -> i64 {
    use azos_abi::invoke::{INVOKE_REGS, QUEUE_RING_RESTRICT};
    crate::invoke::sys_invoke(cap, INVOKE_REGS | QUEUE_RING_RESTRICT as u64, w[0], w[1], w[2], w[3], &mut crate::dispatch::SyscallOut::new())
}

/// **`QUEUE_RING_RESTRICT` narrows the ring it is asked on:** the opcodes to
/// the mask, the capabilities to the handles of the list it copies, by index.
/// Asked wrong it changes nothing. It takes authority away, so it is served
/// while contained. Canary `ring-restrict-op-honoured-canary`: it answers 0
/// and restricts nothing.
#[test]
fn restrict_op_narrows_ring() {
    use azos_abi::io_ring::SQE_F_SLOT;
    use azos_caps::cap::targets::Socket;
    let _g = serial();
    let (s, pt) = ring3();
    let (cap, _va, ring) = create(pt);
    let ro = grant::<Socket>(s.tid, CapPerms::READ, 1);
    let list = |words: &[u64]| assert!(azos_sched::UserSlice::<u64>::new(SCRATCH as u64, words.len()).write_from(words).is_ok());
    let slots = azos_abi::invoke::RING_RESTRICT_F_SLOTS;
    let (all, at) = (u64::MAX, SCRATCH as u64);

    list(&[ro, 0]);
    let too_many = azos_ipc::io_ring::RING_MAX_SLOTS as u64 + 1;
    for (w, want) in [
        ([0, 2, 0, 0], Status::Invalid),
        ([0, 0, at, 1], Status::Invalid),
        ([0, slots, at, too_many], Status::Invalid),
        ([0, slots, at, all], Status::Invalid),
        ([0, slots, 0x10, 1], Status::Fault),
        ([0, slots, at, 2], Status::CapStale),
    ] {
        assert_eq!(restrict(cap, w), want.to_syscall_ret(), "{w:x?}");
    }
    let run = |e| unsafe { done(submit(cap, ring, e).1) };
    assert_eq!(run(sqe(OP_NOP, 0, 0, 0)), (0, 0), "a refused call restricted the ring");

    azos_caps::cap::degraded_set(true);
    assert_eq!(restrict(cap, [all & !(1 << OP_NOP), slots, at, 1]), 0);
    azos_caps::cap::degraded_set(false);
    list(&[0, 0]);
    let refused = |e: Status| (e.to_syscall_ret() as i32, CQE_F_REFUSED);
    assert_eq!(run(sqe(OP_NOP, 0, 0, 0)), refused(Status::Refused));
    let send = |low: u32, high: u32, flags| SqEntry { flags, param3: high, ..sqe(OP_NET_SEND, low.into(), 0, 4) };
    assert_eq!(run(send(ro as u32, (ro >> 32) as u32, 0)), refused(Status::Refused), "the handle itself");
    assert_eq!(run(send(0, 0, SQE_F_SLOT)), refused(Status::CapPerms), "the listed handle, which only reads");
    assert_eq!(restrict(cap, [all, slots, at, 0]), Status::Refused.to_syscall_ret(), "one list for life");
    azos_caps::cap_store::with_table(s.tid, |t| t.delete_raw(table_handle(s.tid, ro)));
    assert_eq!(run(send(0, 0, SQE_F_SLOT)), refused(Status::CapStale), "a list keeps nothing alive");
}

fn wheels() {
    crate::motor_host::set_provider_check(served);
    azos_robot::motor::set_motor_halt(test_halt);
    azos_robot::motor::set_motor_gate(test_gate);
    azos_robot::motor::set_motor_cap(|| 100);
    set_gpio_probe(Some(gpio_probe));
    set_pwm_probe(Some(pwm_probe));
    for id in 0..2 {
        assert_eq!(azos_robot::motor_init(id as u32, CH[id], PINS[id].0, PINS[id].1), 0);
    }
    clear_pwm_calls();
}

#[test]
fn the_ring_page_is_mapped_at_the_returned_address_and_unmapped_on_destroy() {
    let _g = serial();
    let (_s, pt) = ring3();
    let (cap, va, ring) = create(pt);
    let (lo, hi) = azos_sched::user_mmap_area();
    assert!(va >= lo && va < hi, "{va:#x} is outside the mmap area [{lo:#x}, {hi:#x})");
    assert_eq!(va % 4096, 0);
    let space = azos_sched::shim_space(pt);
    assert!(azos_mm::pager::has_phys(space, va, va + 4096), "the ring page is not a record of the space");

    let (n, _) = unsafe { submit(cap, ring, sqe(OP_NOP, 0, 0, 0)) };
    assert_eq!(n, 1);
    let mut cq_tail = [0u8; 4];
    assert!(azos_sched::UserSlice::<u8>::new((va + azos_abi::io_ring::CQ_TAIL) as u64, cq_tail.len()).read_into(&mut cq_tail).is_ok());
    assert_eq!(u32::from_le_bytes(cq_tail), 1, "the user mapping is not the kernel's page");

    assert_eq!(sys_ioring_destroy_typed(cap), 0);
    assert_eq!(azos_mm::vmm::translate_user(pt, va, false), None, "the PTE outlived the ring");
    assert!(!azos_mm::pager::has_phys(space, va, va + 4096), "the record outlived the ring");
    assert_eq!(sys_ioring_destroy_typed(cap), Status::CapStale.to_syscall_ret(), "the capability was revoked");

    space.returned(|r| while r.release_one() {});
    let (cap2, va2, _) = create(pt);
    assert_eq!(va2, va, "the destroy did not give the window address back");
    assert_eq!(sys_ioring_destroy_typed(cap2), 0);
}

/// `phys-unmap-any-canary`: the destroy releases whatever record starts at the address, and the new image's anonymous page goes with it.
#[test]
fn a_ring_destroyed_after_an_exec_leaves_the_new_images_mapping() {
    let _g = serial();
    let (_s, pt) = ring3();
    let (cap, va, _ring) = create(pt);
    // A new space, with an anonymous page at the ring's old address.
    let pt2 = azos_mm::pmm::alloc_page().expect("arena exhausted").as_usize();
    azos_sched::set_current_user_pt(pt2);
    let space2 = azos_sched::shim_space(pt2);
    azos_mm::pager::reserve(space2, va, va + 4096, true).expect("reserved");
    azos_mm::pager::resolve_fault(space2, va).expect("committed");
    assert!(azos_mm::vmm::translate_user(pt2, va, true).is_some());

    assert_eq!(sys_ioring_destroy_typed(cap), 0);
    assert!(azos_mm::pager::contains(space2, va), "the destroy released the new image's mapping");
    assert!(azos_mm::vmm::translate_user(pt2, va, true).is_some(), "the new image's page was unmapped");
}


#[test]
fn the_kernel_writes_the_layout_version_at_setup() {
    let _g = serial();
    let (_s, pt) = ring3();
    let (cap, va, ring) = create(pt);
    let mut word = [0u8; 8];
    assert!(azos_sched::UserSlice::<u8>::new((va + azos_abi::io_ring::HEADER) as u64, word.len()).read_into(&mut word).is_ok());
    let h = azos_abi::version::Header::from_word(u64::from_le_bytes(word));
    assert_eq!(h, azos_abi::io_ring::IO_RING_VERSION);
    assert_eq!(
        (h.major, h.minor, h.size as usize),
        (azos_abi::io_ring::IO_RING_MAJOR, azos_abi::io_ring::IO_RING_MINOR, azos_abi::io_ring::RING_LAYOUT_SIZE),
        "the header at the page's start"
    );

    assert_eq!(unsafe { (*ring).header.load(Ordering::Acquire) }, h.to_word());
    assert_eq!(unsafe { (*ring).deadline.load(Ordering::Acquire) }, 0, "no pass deadline until ring 3 writes one");
    let mut geo = [0u8; 48];
    assert!(azos_sched::UserSlice::<u8>::new((va + azos_abi::io_ring::GEOMETRY) as u64, geo.len()).read_into(&mut geo).is_ok());
    let want = azos_abi::io_ring::Geometry::of_constants(azos_arch::PAGE_SIZE as u32);
    let words: Vec<u32> = geo.chunks(4).map(|w| u32::from_le_bytes(w.try_into().unwrap())).collect();
    assert_eq!(words[..4], [want.sq_head_off, want.sq_tail_off, want.sq_off, want.sq_entries], "the SQ's geometry");
    assert_eq!(words[4..8], [want.cq_head_off, want.cq_tail_off, want.cq_off, want.cq_entries], "the CQ's geometry");
    assert_eq!(words[8..], [want.data_off, want.data_len, want.map_len, want.cq_handles_off], "the data buffer, the mapping and the handles");
    assert!(want.fits());
    assert_eq!(sys_ioring_destroy_typed(cap), 0);
}

/// `ring-tail-ignored-canary`: the enter runs the entry whatever the tail holds.
#[test]
fn a_ring_page_with_its_reserved_tail_set_is_refused_whole() {
    let _g = serial();
    let (_s, pt) = ring3();
    let (cap, _va, ring) = create(pt);
    let invalid = Status::Invalid.to_syscall_ret();
    // SAFETY: `ring` is this test's live ring page, no other user.
    unsafe {
        (*ring).sq_entries[0] = sqe(OP_NOP, 0, 0, 0);
        (*ring).sq_tail.store(1, Ordering::Release);
        assert_eq!((*ring).tail.batch_seq.load(Ordering::Relaxed), 0, "the kernel leaves the tail clear");
        let set: [(&str, fn(&azos_abi::io_ring::RingTail)); 3] = [
            ("batch_seq", |t| t.batch_seq.store(1, Ordering::Relaxed)),
            ("principal_tag", |t| t.principal_tag.store(1, Ordering::Relaxed)),
            ("replay", |t| t.replay.store(1, Ordering::Relaxed)),
        ];
        for (what, f) in set {
            f(&(*ring).tail);
            assert_eq!(sys_ioring_submit_typed(cap, 0, 0), invalid, "{what}");
            assert_eq!((*ring).sq_head.load(Ordering::Acquire), 0, "{what}: the refused enter consumed the SQ");
            assert_eq!((*ring).cq_tail.load(Ordering::Acquire), 0, "{what}: a completion was written");
            (*ring).tail.batch_seq.store(0, Ordering::Relaxed);
            (*ring).tail.principal_tag.store(0, Ordering::Relaxed);
            (*ring).tail.replay.store(0, Ordering::Relaxed);
        }
    }
    assert_eq!(sys_ioring_submit_typed(cap, 0, 0), 1, "the control: a clear tail runs the entry");
    assert_eq!(sys_ioring_destroy_typed(cap), 0);
}

/// `ring-args-ignored-canary`: the setup makes a ring and the enter runs the entry.
#[test]
fn ring_calls_refuse_unread_registers() {
    let _g = serial();
    let (_s, pt) = ring3();
    let invalid = Status::Invalid.to_syscall_ret();
    let live = || (0..azos_ipc::io_ring::MAX_IO_RINGS as u32).filter(|&i| azos_ipc::io_ring::io_ring_owner(i).is_some()).count();
    let before = live();
    for (a1, a2) in [(1, 0), (0, 1), (0, 48), (1, 64), (0, 1 << 32), (0, 2 * azos_limits::IORING_SQ_MAX as u64)] {
        assert_eq!(sys_ioring_create_typed(SCRATCH as u64, a1, a2), invalid, "setup a1={a1} a2={a2}");
    }
    assert_eq!(live(), before, "a refused setup allocated a ring");
    let (cap, _va, ring) = create(pt);
    // SAFETY: `ring` is this test's live ring page, no other user.
    unsafe {
        (*ring).sq_entries[0] = sqe(OP_NOP, 0, 0, 0);
        (*ring).sq_tail.store(1, Ordering::Release);
    }
    for (a1, a2) in [(1, 0), (0, 1), (u64::MAX, u64::MAX)] {
        assert_eq!(sys_ioring_submit_typed(cap, a1, a2), invalid, "enter a1={a1} a2={a2}");
    }
    assert_eq!(unsafe { (*ring).sq_head.load(Ordering::Acquire) }, 0, "a refused enter consumed the SQ");
    assert_eq!(sys_ioring_submit_typed(cap, 0, 0), 1);
    assert_eq!(sys_ioring_destroy_typed(cap), 0);

    let dispatch = include_str!("../../../../crates/core/syscall/src/dispatch.rs");
    assert!(dispatch.contains("sys_ioring_create_typed(a0, a1, a2)") && dispatch.contains("sys_ioring_submit_typed(a0, a1, a2)"));
    let libsys = include_str!("../../../../crates/core/libsys/src/ring.rs");
    assert!(libsys.contains("syscall3(SYS_RING_SETUP, va.as_mut_ptr() as u64, 0, entries as u64)"));
    assert!(libsys.contains("syscall3(SYS_RING_ENTER, ring.cap.raw() as u64, 0, 0)"));
    assert!(!libsys.contains("syscall1(SYS_RING_"), "a ring trap leaves a1/a2 as the caller had them");
}


/// **A sized ring is mapped whole, writable and never executable, and unmapped whole**: every page
/// of its geometry, in the order the kernel has them.
///
/// **Canary.** Map one page in `sys_ioring_create_typed` whatever the size: the second is missing.
#[test]
fn sized_ring_maps_every_page() {
    const N: u64 = 256;
    host_needs!(N <= azos_limits::IORING_SQ_MAX as u64, "CONFIG_IORING_SQ_MAX=256");
    let _g = serial();
    let (_s, pt) = ring3();
    let cap = sys_ioring_create_typed(SCRATCH as u64, 0, N);
    assert!(cap > 0, "create returned {cap}");
    let mut out = [0u8; 8];
    assert!(azos_sched::UserSlice::<u8>::new(SCRATCH as u64, out.len()).read_into(&mut out).is_ok());
    let va = u64::from_le_bytes(out) as usize;
    let at = |k: usize| azos_mm::vmm::translate_user(pt, va + k * azos_arch::PAGE_SIZE, true);
    let first = at(0).expect("the first page");
    // SAFETY: this test's live ring page.
    let geo = unsafe { (*(first as *const IoRing)).geometry };
    assert_eq!((geo.sq_entries, geo.cq_entries), (N as u32, 2 * N as u32));
    let pages = geo.map_len as usize / azos_arch::PAGE_SIZE;
    assert!(pages > 1);
    for k in 0..pages {
        assert_eq!(at(k), Some(first + k * azos_arch::PAGE_SIZE), "page {k}");
    }
    assert_eq!(sys_ioring_destroy_typed(cap as u64), 0);
    assert!((0..pages).all(|k| at(k).is_none()), "a page of the ring stayed mapped");
}

#[test]
fn a_submit_against_a_full_cq_answers_ebusy() {
    let _g = serial();
    let (_s, pt) = ring3();
    let (cap, _va, ring) = create(pt);
    unsafe {
        for i in 0..RING_SQ_SIZE {
            (*ring).sq_entries[i] = sqe(OP_NOP, 0, 0, 0);
        }
        (*ring).sq_tail.store(RING_SQ_SIZE as u32, Ordering::Release);
        assert_eq!(sys_ioring_submit_typed(cap, 0, 0), RING_SQ_SIZE as i64);
        (*ring).sq_tail.store(RING_SQ_SIZE as u32 + 1, Ordering::Release);
        assert_eq!(sys_ioring_submit_typed(cap, 0, 0), Status::Busy.to_syscall_ret());
        assert_eq!((*ring).sq_head.load(Ordering::Acquire), RING_SQ_SIZE as u32);
    }
}


#[test]
fn a_profile_without_the_motor_interface_refuses_the_motor_entries_and_moves_nothing() {
    let _g = serial();
    let (s, pt) = ring3();
    // A wheel initialised again stales the capabilities granted for it.
    wheels();
    let l = grant_ep(s.tid, azos_devif::key::MOTOR, 0, CapPerms::RW, 0);
    let r = grant_ep(s.tid, azos_devif::key::MOTOR, 1, CapPerms::RW, 0);
    let (cap, _va, ring) = create(pt);
    azos_sched::scheduler::set_current_syscall_filter(profile(&[nr::SYS_RING_ENTER, nr::SYS_IPC_CALL], false));
    unsafe {
        queue_call(ring, l, 0, &[motor_speed_hdr(), 30], 1);
        queue_call(ring, r, 64, &[motor_speed_hdr(), 30], 2);
    }
    let c = unsafe { submit_queued(cap, ring) };
    let eperm = (Status::Refused.to_syscall_ret() as i32, CQE_F_REFUSED);
    assert_eq!(c.iter().map(|c| done(*c)).collect::<Vec<_>>(), vec![eperm, eperm]);
    assert!(pwm_calls().is_empty(), "a denied motor entry wrote {:?}", pwm_calls());
}

/// Every op of the expander a GPIO entry reaches, `(pin, level)`.
static EXPANDER_WRITES: Mutex<Vec<(u32, u32)>> = Mutex::new(Vec::new());
/// Every op an entry made on the board controller's stand-in.
static BOARD_OPS: Mutex<Vec<(GpioOp, u32, u32)>> = Mutex::new(Vec::new());

struct RingExpander;

impl azos_drv_gpio::chips::GpioChip for RingExpander {
    fn pins(&self) -> u32 {
        16
    }
    fn read(&self, _pin: u32) -> Result<u32, azos_drv_gpio::chips::Fault> {
        Ok(1)
    }
    fn write(&self, pin: u32, level: u32) -> Result<(), azos_drv_gpio::chips::Fault> {
        EXPANDER_WRITES.lock().unwrap_or_else(|e| e.into_inner()).push((pin, level));
        Ok(())
    }
    fn set_dir(&self, _pin: u32, _dir: azos_drv_gpio::gpio::GpioDir) -> Result<(), azos_drv_gpio::chips::Fault> {
        Ok(())
    }
    fn may_sleep(&self) -> bool {
        RING_EXPANDER_SLEEPS.load(Ordering::SeqCst)
    }
}

static RING_EXPANDER: RingExpander = RingExpander;
/// The expander is behind a bus that sleeps, an I2C one on a DesignWare controller.
static RING_EXPANDER_SLEEPS: AtomicBool = AtomicBool::new(false);

fn board_probe(op: GpioOp, pin: u32, arg: u32) -> i32 {
    BOARD_OPS.lock().unwrap_or_else(|e| e.into_inner()).push((op, pin, arg));
    0
}


#[test]
fn a_gpio_entry_on_controller_1_drives_the_expanders_pin_and_not_the_boards() {
    let _g = serial();
    let (s, pt) = ring3();
    EXPANDER_WRITES.lock().unwrap().clear();
    BOARD_OPS.lock().unwrap().clear();
    set_gpio_probe(Some(board_probe));
    let dev = super::harness::GPIO_EXPANDER_DEV;
    assert_eq!(azos_drv_gpio::chips::register(dev, &RING_EXPANDER), Ok(1));
    let (cap, _va, ring) = create(pt);
    let pin3 = grant_ep(s.tid, azos_devif::key::GPIO, azos_devif::gpio::badge(1, 3), CapPerms::RW, 0);
    let past = grant_ep(s.tid, azos_devif::key::GPIO, azos_devif::gpio::badge(1, 16), CapPerms::RW, 0);
    let write = |ep: azos_abi::cap::HandleWord| unsafe {
        queue_call(ring, ep, 0, &[gpio_hdr(azos_devif::GpioIdl::OP_WRITE), 1], 1);
        let c = submit_queued(cap, ring);
        assert_eq!(done(c[0]), (0, 0), "the ring refused a held GPIO entry");
        window(ring, 0)[1] as u32
    };
    use azos_devif::outcome::{BAD_ARGUMENT, NO_RESOURCE, OK};
    assert_eq!(write(pin3), OK);
    assert_eq!(write(past), BAD_ARGUMENT);
    let _ = azos_drv_gpio::chips::unregister(dev, &mut || false);
    assert_eq!(write(pin3), NO_RESOURCE);
    assert_eq!(*EXPANDER_WRITES.lock().unwrap(), vec![(3, 1)]);
    assert_eq!(*BOARD_OPS.lock().unwrap(), vec![], "the board's controller saw a controller-1 entry");
}

fn gpio_hdr(op: u16) -> u64 {
    use azos_devif::GpioIdl as G;
    azos_idl::header(G::ID, G::LEVEL, op)
}



static RING_GATE_SEEN: Mutex<Vec<(u32, u32, u32, bool)>> = Mutex::new(Vec::new());
static RING_GATE_REFUSES: AtomicBool = AtomicBool::new(false);

fn ring_gate(e: &crate::motor_host::MotorEffect, op: &mut dyn FnMut() -> bool) -> bool {
    RING_GATE_SEEN.lock().unwrap_or_else(|x| x.into_inner()).push((e.wheel, e.tid, e.pct, e.toward_safe));
    if RING_GATE_REFUSES.load(Ordering::SeqCst) && !e.toward_safe {
        return false;
    }
    op();
    true
}

fn ring_gate_seen() -> Vec<(u32, u32, u32, bool)> {
    core::mem::take(&mut *RING_GATE_SEEN.lock().unwrap_or_else(|x| x.into_inner()))
}


fn no_gate(_e: &crate::motor_host::MotorEffect, op: &mut dyn FnMut() -> bool) -> bool {
    op();
    true
}


fn served(_e: &crate::motor_host::MotorEffect) -> bool {
    true
}


fn unserved(_e: &crate::motor_host::MotorEffect) -> bool {
    false
}

struct RingGate;

impl Drop for RingGate {
    fn drop(&mut self) {
        crate::motor_host::set_provider_check(served);
        crate::motor_host::set_effect_gate(no_gate);
        RING_GATE_REFUSES.store(false, Ordering::SeqCst);
    }
}


#[test]
fn a_motor_entry_on_an_image_without_wheels_answers_unsupported() {
    let _g = serial();
    let (s, pt) = ring3();
    // A wheel initialised again stales the capabilities granted for it.
    wheels();
    let l = grant_ep(s.tid, azos_devif::key::MOTOR, 0, CapPerms::RW, 0);
    let (cap, _va, ring) = create(pt);
    let _gate = RingGate;
    ring_gate_seen();
    crate::motor_host::set_effect_gate(ring_gate);
    crate::motor_host::set_provider_check(unserved);

    unsafe { queue_call(ring, l, 0, &[motor_speed_hdr(), 30], 1) };
    let c = unsafe { submit_queued(cap, ring) };
    assert_eq!(done(c[0]), (0, 0));
    assert_eq!(unsafe { window(ring, 0) }[1], azos_devif::outcome::UNSUPPORTED as u64, "a motor entry with no wheel");
    assert!(ring_gate_seen().is_empty(), "an unserved entry was put to the effect gate");
    assert!(pwm_calls().is_empty(), "an unserved entry wrote {:?}", pwm_calls());
}

/// Kconfig `MOTOR_COMMANDER_EXIT_STOP`: a wheel left turning names the owner, so the owner's death stops it.
#[test]
fn a_motor_entry_goes_through_the_effect_gate_and_names_its_owner_as_commander() {
    let _g = serial();
    let (s, pt) = ring3();
    // A wheel initialised again stales the capabilities granted for it.
    wheels();
    let eps = [
        grant_ep(s.tid, azos_devif::key::MOTOR, 0, CapPerms::RW, 0),
        grant_ep(s.tid, azos_devif::key::MOTOR, 1, CapPerms::RW, 0),
    ];
    let (cap, _va, ring) = create(pt);
    let _gate = RingGate;
    ring_gate_seen();
    crate::motor_host::set_effect_gate(ring_gate);
    let both = |l: u64, r: u64| unsafe {
        queue_call(ring, eps[0], 0, &[motor_speed_hdr(), l], 1);
        queue_call(ring, eps[1], 64, &[motor_speed_hdr(), r], 2);
        let c = submit_queued(cap, ring);
        assert_eq!(c.iter().map(|c| done(*c)).collect::<Vec<_>>(), vec![(0, 0), (0, 0)]);
        (window(ring, 0)[1] as u32, window(ring, 64)[1] as u32)
    };
    use azos_devif::outcome::{OK, REFUSED};

    assert_eq!(both(30, 40), (OK, OK));
    assert_eq!(ring_gate_seen(), vec![(0, s.tid, 30, false), (1, s.tid, 40, false)],
               "the entry's commands did not reach the effect gate as the owner's");
    assert_eq!(pwm_calls(), vec![(PwmOp::SetDutyPct, CH[0], 30), (PwmOp::SetDutyPct, CH[1], 40)]);
    for id in 0..2 {
        assert_eq!(crate::motor_commander::commander(id), commander_of(s.tid),
                   "wheel {id} left turning names no commander: the owner's exit would not stop it");
    }

    RING_GATE_REFUSES.store(true, Ordering::SeqCst);
    clear_pwm_calls();
    assert_eq!(both(60, 60), (REFUSED, REFUSED), "a refused motion entry was not answered REFUSED");
    assert!(pwm_calls().is_empty(), "a motion entry the gate refused wrote {:?}", pwm_calls());
    assert_eq!(ring_gate_seen().len(), 2);

    assert_eq!(both(0, 0), (OK, OK), "a stop entry was refused");
    assert_eq!(ring_gate_seen(), vec![(0, s.tid, 0, true), (1, s.tid, 0, true)]);
    assert_eq!(pwm_calls(), vec![(PwmOp::SetDutyPct, CH[0], 0), (PwmOp::SetDutyPct, CH[1], 0)]);
    for id in 0..2 {
        assert_eq!(crate::motor_commander::commander(id), 0, "a stopped wheel {id} still names a commander");
    }
}

/// One open file. Like the kernel's table, it answers the live reference and no other, and never asks who runs.
struct RingDisk;

/// The live reference: 3 (`file_scene`), then another once the file closed and its number opened again.
static FILE_LIVE: AtomicI32 = AtomicI32::new(3);

fn file_live(file: i32) -> bool {
    file == FILE_LIVE.load(Ordering::SeqCst)
}

fn stale() -> i64 {
    Status::CapStale.to_syscall_ret()
}

impl crate::file_ops::FileOps for RingDisk {
    fn open_at(&self, _root: &[u8], _path: &[u8], _flags: azos_abi::fs::OpenFlags) -> i64 { -1 }
    fn close(&self, _fd: i32) -> i64 { -1 }
    fn read(&self, fd: i32, _: azos_abi::fs::Place, dst: &mut [u8]) -> i64 {
        if !file_live(fd) { return stale(); }
        WINDOW_SEEN.lock().unwrap_or_else(|e| e.into_inner()).push((dst.as_ptr() as usize, dst.len()));
        for b in dst.iter_mut() { *b = b'R'; }
        dst.len() as i64
    }
    fn write(&self, fd: i32, _: azos_abi::fs::Place, src: &[u8]) -> i64 {
        if !file_live(fd) { return stale(); }
        WINDOW_SEEN.lock().unwrap_or_else(|e| e.into_inner()).push((src.as_ptr() as usize, src.len()));
        FILE_WRITES.lock().unwrap_or_else(|e| e.into_inner()).push(src.to_vec());
        src.len() as i64
    }
    fn fsync_request(&self, fd: i32) -> Result<u64, i64> {
        if !file_live(fd) { return Err(stale()); }
        Ok(FLUSH_ASKED.fetch_add(1, Ordering::SeqCst) as u64 + 1)
    }
    fn fsync_done(&self, ticket: u64) -> Option<i64> {
        (FLUSH_DONE.load(Ordering::SeqCst) as u64 >= ticket).then_some(0)
    }
    fn dup(&self, _fd: i32) -> i64 { -1 }
    fn mkdir(&self, _: &[u8], _path: &[u8]) -> i64 { -1 }
    fn unlink(&self, _: &[u8], _path: &[u8]) -> i64 { -1 }
    fn release_all(&self, _tid: u32) -> usize { 0 }
    fn read_whole(&self, _path: &[u8], _dst: &mut [u8]) -> usize { 0 }
}

static RING_DISK: RingDisk = RingDisk;

static FLUSH_ASKED: AtomicU32 = AtomicU32::new(0);
static FLUSH_DONE: AtomicU32 = AtomicU32::new(0);
static FILE_WRITES: Mutex<Vec<Vec<u8>>> = Mutex::new(Vec::new());
/// `(address, length)` of every buffer `read`/`write` was handed.
static WINDOW_SEEN: Mutex<Vec<(usize, usize)>> = Mutex::new(Vec::new());


static TYPED_SEEN: Mutex<Vec<(u8, u32)>> = Mutex::new(Vec::new());
fn typed_recorder(kind: u8, reason: u32) {
    TYPED_SEEN.lock().unwrap_or_else(|e| e.into_inner()).push((kind, reason));
}
fn typed_seen() -> Vec<(u8, u32)> {
    TYPED_SEEN.lock().unwrap_or_else(|e| e.into_inner()).clone()
}


struct FileScene;
impl Drop for FileScene {
    fn drop(&mut self) {
        crate::file_ops::__file_ops_clear_for_tests();
        FILE_LIVE.store(3, Ordering::SeqCst);
        TYPED_SEEN.lock().unwrap_or_else(|e| e.into_inner()).clear();
        FILE_WRITES.lock().unwrap_or_else(|e| e.into_inner()).clear();
        WINDOW_SEEN.lock().unwrap_or_else(|e| e.into_inner()).clear();
    }
}

fn file_scene() -> FileScene {
    crate::file_ops::set_file_ops(&RING_DISK);
    TYPED_SEEN.lock().unwrap_or_else(|e| e.into_inner()).clear();
    FILE_WRITES.lock().unwrap_or_else(|e| e.into_inner()).clear();
    crate::handlers::set_cap_deny_typed_recorder(typed_recorder);
    FileScene
}

/// A refusal is recorded as the typed call records it (`SAFETY_CAP_DENIED_TYPED`, File, `MissingPerms`). Containment answers `Again` and records nothing.
#[test]
fn a_file_entry_resolves_the_owners_handle_and_records_a_refusal() {
    use azos_caps::cap::targets::File;
    use azos_caps::cap::CapError;
    let _g = serial();
    let (s, pt) = ring3();
    let _f = file_scene();
    let (cap, _va, ring) = create(pt);
    let rd = grant::<File>(s.tid, CapPerms::READ, 3);
    let rw = grant::<File>(s.tid, CapPerms::RW, 3);

    let (n, c) = unsafe { submit(cap, ring, sqe(OP_FILE_READ, rd, 0, 16)) };
    assert_eq!((n, done(c)), (1, (16, 0)));
    assert!(unsafe { (&(*ring).data_buf)[..16].iter().all(|&b| b == b'R') }, "the read did not land in the window");

    let (_, c) = unsafe { submit(cap, ring, sqe(OP_FILE_WRITE, rd, 0, 8)) };
    assert_eq!(done(c), (Status::CapPerms.to_syscall_ret() as i32, CQE_F_REFUSED));
    assert_eq!(typed_seen(), vec![(ty::FILE.denial_code(), CapError::MissingPerms.code())]);
    assert!(FILE_WRITES.lock().unwrap().is_empty(), "a refused write reached the file");

    let (_, c) = unsafe { submit(cap, ring, sqe(OP_FILE_WRITE, rw, 0, 8)) };
    assert_eq!(done(c), (8, CQE_F_QUEUED), "a write completes queued (K1)");

    let wide = sqe(OP_FILE_READ, rd ^ 1 << 45, 0, 16);
    // SAFETY: `ring` is this task's own live ring page.
    let (_, c) = unsafe { submit(cap, ring, wide) };
    assert_eq!(done(c), (Status::CapStale.to_syscall_ret() as i32, CQE_F_REFUSED), "a wide word was cut to a live handle");
    azos_caps::cap::degraded_set(true);
    let (_, c) = unsafe { submit(cap, ring, sqe(OP_FILE_WRITE, rw, 0, 8)) };
    assert_eq!(done(c), (Status::Contained.to_syscall_ret() as i32, CQE_F_REFUSED), "a contained write ran");
    let (_, c) = unsafe { submit(cap, ring, sqe(OP_FILE_READ, rd, 0, 4)) };
    assert_eq!(done(c), (4, 0), "containment stopped a read");
    azos_caps::cap::degraded_set(false);
    let recorded = [CapError::MissingPerms, CapError::Stale].map(|e| (ty::FILE.denial_code(), e.code()));
    assert_eq!(typed_seen(), recorded, "containment was recorded as a denial");
    assert_eq!(FILE_WRITES.lock().unwrap().len(), 1);
}

/// **A guessed word is recorded, once, under the type it claims**, in a ring entry and in a call.
///
/// **Canary (mutant `guessed-word-unrecorded`).** It is refused with nothing written.
#[test]
fn guessed_word_is_recorded() {
    use azos_caps::cap::CapError;
    let _g = serial();
    let (s, pt) = ring3();
    let _f = file_scene();
    let (cap, _va, ring) = create(pt);
    let guess = unheld(s.tid, ty::FILE) ^ 1 << 45;
    let stale = Status::CapStale.to_syscall_ret();
    let (_, c) = unsafe { submit(cap, ring, sqe(OP_FSYNC, guess, 0, 0)) };
    assert_eq!(done(c).0, stale as i32);
    assert_eq!(typed_seen(), vec![(ty::FILE.denial_code(), CapError::Stale.code())]);
    assert_eq!(crate::domain_cap::resolve_alert(s.tid, unheld(s.tid, ty::DOMAIN) ^ 1 << 45), Err(stale));
    assert_eq!(typed_seen().last(), Some(&(ty::DOMAIN.denial_code(), CapError::Stale.code())));
    let before = typed_seen().len();
    assert!(crate::caps::peek_handle(s.tid, guess).is_none());
    assert_eq!(typed_seen().len(), before, "a look records nothing");
}

/// `ioring-sync-fsync-canary`: the fsync completes in the submit, `n == 1`.
#[test]
fn an_fsync_entry_resolves_the_owners_handle_and_completes_after_the_flush() {
    use azos_caps::cap::targets::File;
    use azos_caps::cap::CapError;
    let _g = serial();
    let (s, pt) = ring3();
    let _f = file_scene();
    let (cap, _va, ring) = create(pt);
    let rd = grant::<File>(s.tid, CapPerms::READ, 3);

    let (n, c) = unsafe { submit(cap, ring, sqe(OP_FSYNC, unheld(s.tid, ty::FILE), 0, 0)) };
    assert_eq!((n, done(c)), (1, (Status::CapStale.to_syscall_ret() as i32, CQE_F_REFUSED)));
    assert_eq!(typed_seen(), vec![(ty::FILE.denial_code(), CapError::Stale.code())]);

    let asked = FLUSH_ASKED.load(Ordering::SeqCst);
    let (n, _) = unsafe { submit(cap, ring, sqe(OP_FSYNC, rd, 0, 0)) };
    assert_eq!(n, 0, "the fsync completed in the submit, before its flush");
    assert_eq!(FLUSH_ASKED.load(Ordering::SeqCst), asked + 1, "the fsync asked for no flush");
    let cq = unsafe { (*ring).cq_tail.load(Ordering::Acquire) };
    FLUSH_DONE.store(asked + 1, Ordering::SeqCst);
    azos_ipc::io_ring::io_ring_flush_posted();
    let c = unsafe { (*ring).cq_entries[cq as usize % RING_CQ_SIZE] };
    assert_eq!(unsafe { (*ring).cq_tail.load(Ordering::Acquire) }, cq.wrapping_add(1), "the flush posted nothing");
    assert_eq!((c.user_data, done(c)), (0x5eed, (0, CQE_F_DURABLE)));
}


#[test]
fn an_rt_file_entry_is_handed_to_the_worker_on_the_kernel_table() {
    use azos_caps::cap::targets::File;
    let _g = serial();
    let (s, pt) = ring3();
    let _f = file_scene();
    let (cap, _va, ring) = create(pt);
    let rw = grant::<File>(s.tid, CapPerms::RW, 3);
    azos_sched::scheduler::shim_set_base_priority(azos_sched::RT_PRIORITY_THRESHOLD - 1);
    let (n, _) = unsafe { submit(cap, ring, sqe(OP_FILE_WRITE, rw, 0, 8)) };
    let wrote_in_submit = FILE_WRITES.lock().unwrap().len();
    let cq = unsafe { (*ring).cq_tail.load(Ordering::Acquire) };
    let ran = azos_ipc::io_ring::io_ring_worker_pass();
    azos_sched::scheduler::shim_set_base_priority(20);
    assert_eq!((n, wrote_in_submit), (0, 0), "the RT submit ran its file entry");
    assert_eq!(ran, 1, "the worker had nothing to run");
    let c = unsafe { (*ring).cq_entries[cq as usize % RING_CQ_SIZE] };
    assert_eq!(done(c), (8, CQE_F_QUEUED));
    assert_eq!(FILE_WRITES.lock().unwrap().len(), 1, "the worker did not write the owner's file");

    let (n, c) = unsafe { submit(cap, ring, sqe(OP_FILE_WRITE, rw, 0, 8)) };
    assert_eq!((n, done(c)), (1, (8, CQE_F_QUEUED)));
}


#[test]
fn a_net_send_entry_resolves_the_owners_socket_cap_and_never_waits() {
    use azos_caps::cap::targets::Socket;
    use azos_caps::cap::CapError;
    let _g = serial();
    let (s, pt) = ring3();
    let _f = file_scene();
    let (cap, _va, ring) = create(pt);
    let mine = azos_net::socket_create_owned(azos_abi::net::SocketKind::UDP4, s.tid);
    let theirs = azos_net::socket_create_owned(azos_abi::net::SocketKind::UDP4, s.tid + 1000);
    assert!(mine >= 0 && theirs >= 0);
    let ro = grant::<Socket>(s.tid, CapPerms::READ, mine as u32);
    let wo = grant::<Socket>(s.tid, CapPerms::WRITE, mine as u32);
    let closed = grant::<Socket>(s.tid, CapPerms::WRITE, theirs as u32);

    let (_, c) = unsafe { submit(cap, ring, sqe(OP_NET_SEND, ro, 0, 4)) };
    assert_eq!(done(c), (Status::CapPerms.to_syscall_ret() as i32, CQE_F_REFUSED));
    assert_eq!(typed_seen(), vec![(ty::SOCKET.denial_code(), CapError::MissingPerms.code())]);
    let (_, c) = unsafe { submit(cap, ring, sqe(OP_NET_SEND, 0xDEAD_0000, 0, 4)) };
    assert_eq!(done(c), (Status::CapStale.to_syscall_ret() as i32, CQE_F_REFUSED));
    azos_net::socket_close(theirs);
    let (_, c) = unsafe { submit(cap, ring, sqe(OP_NET_SEND, closed, 0, 4)) };
    assert_eq!(done(c), (Status::CapStale.to_syscall_ret() as i32, CQE_F_REFUSED), "a closed socket answered as an open one");
    let (n, c) = unsafe { submit(cap, ring, sqe(OP_NET_SEND, wo, 0, 4)) };
    assert_eq!((n, done(c)), (1, (-1, 0)), "the owner's socket was not reached, or the answer was flagged");
    azos_net::socket_close(mine);
}


/// The send names its own address, so the datagram comes back through loopback: what reached the wire is what the socket receives.
#[test]
fn net_send_never_cuts_datagrams() {
    use azos_caps::cap::targets::Socket;
    const UDP_HDR: usize = 8;
    let _g = serial();
    let (s, pt) = ring3();
    let _f = file_scene();
    let (cap, _va, ring) = create(pt);
    let me = [10, 0, 2, 15];
    azos_net::shim_fwd::arm(azos_net::shim_fwd::Fwd { ip: me, mask: [255, 255, 255, 0], ..Default::default() });
    let mine = azos_net::socket_create_owned(azos_abi::net::SocketKind::UDP4, s.tid);
    assert!(mine >= 0);
    assert_eq!(azos_net::socket_bind(mine, &azos_net::SockAddr::v4([0; 4], 7773)), 0);
    assert_eq!(azos_net::socket::socket_connect(mine, &azos_net::SockAddr::v4(me, 7773), 0), 0);
    let wo = grant::<Socket>(s.tid, CapPerms::WRITE, mine as u32);
    let data = unsafe { &mut (*ring).data_buf };
    for (i, b) in data.iter_mut().enumerate() {
        *b = i as u8;
    }
    let mut got = vec![0u8; data.len()];
    let empty = -(Status::Again as i32);

    let (n, c) = unsafe { submit(cap, ring, sqe(OP_NET_SEND, wo, 0, 1600)) };
    assert_eq!((n, done(c)), (1, (-(Status::MessageTooLong as i32), 0)), "a datagram the link cannot carry was not refused by its name");
    assert_eq!(azos_net::socket_recv(mine, &mut got), empty, "a cut datagram reached the wire");

    let fits = azos_net::ip::ETH_MTU - azos_net::ip::IP_HDR_MIN - UDP_HDR;
    let (n, c) = unsafe { submit(cap, ring, sqe(OP_NET_SEND, wo, 0, fits as u32)) };
    assert_eq!((n, done(c)), (1, (fits as i32, CQE_F_QUEUED)), "a datagram that fits was not sent whole");
    assert_eq!(azos_net::socket_recv(mine, &mut got), fits as i32, "the datagram was cut on the way");
    assert_eq!(got[..fits], unsafe { &(*ring).data_buf }[..fits], "the datagram's bytes changed on the way");
    azos_net::socket_close(mine);
}


#[test]
fn a_net_accept_entry_resolves_the_owners_listener_and_parks_until_a_connection() {
    use azos_caps::cap::targets::Socket;
    let _g = serial();
    let (s, pt) = ring3();
    let _f = file_scene();
    let (cap, _va, ring) = create(pt);
    azos_net::shim_arm_net_poll(true);
    let kind = azos_abi::net::SocketKind::TCP4;
    let mine = azos_net::socket_create_owned(kind, s.tid);
    let theirs = azos_net::socket_create_owned(kind, s.tid + 1000);
    assert!(mine >= 0 && theirs >= 0);
    assert_eq!(azos_net::socket_bind(mine, &azos_net::SockAddr::v4([0; 4], 7520)), 0);
    assert_eq!(azos_net::socket_listen_bound(mine), 0);
    let ro = grant::<Socket>(s.tid, CapPerms::READ, mine as u32);
    let wo = grant::<Socket>(s.tid, CapPerms::WRITE, mine as u32);
    let closed = grant::<Socket>(s.tid, CapPerms::READ, theirs as u32);

    let (_, c) = unsafe { submit(cap, ring, sqe(OP_NET_ACCEPT, wo, 0, 0)) };
    assert_eq!(done(c), (Status::CapPerms.to_syscall_ret() as i32, CQE_F_REFUSED));
    azos_net::socket_close(theirs);
    let (_, c) = unsafe { submit(cap, ring, sqe(OP_NET_ACCEPT, closed, 0, 0)) };
    assert_eq!(done(c), (Status::CapStale.to_syscall_ret() as i32, CQE_F_REFUSED), "a closed listener answered as an open one");
    azos_caps::cap::degraded_set(true);
    let (_, c) = unsafe { submit(cap, ring, sqe(OP_NET_ACCEPT, ro, 0, 0)) };
    assert_eq!(done(c), (Status::Contained.to_syscall_ret() as i32, CQE_F_REFUSED), "containment let a new connection in");
    azos_caps::cap::degraded_set(false);
    let (n, _) = unsafe { submit(cap, ring, sqe(OP_NET_ACCEPT, ro, 0, 0)) };
    assert_eq!(n, 0, "no connection waiting: the accept parks");
    azos_net::shim_arm_net_poll(false);
    azos_net::socket_close(mine);
}


#[test]
fn a_net_connect_entry_reads_its_request_once_and_never_waits() {
    use azos_abi::net::{ConnectReq, SockAddr, CONNECT_REQ_LEN};
    use azos_caps::cap::targets::Socket;
    let _g = serial();
    let (s, pt) = ring3();
    let _f = file_scene();
    let (cap, _va, ring) = create(pt);
    let mine = azos_net::socket_create_owned(azos_abi::net::SocketKind::UDP4, s.tid);
    assert!(mine >= 0);
    let wo = grant::<Socket>(s.tid, CapPerms::WRITE, mine as u32);
    let len = CONNECT_REQ_LEN as u32;
    let put = |r: &ConnectReq| unsafe { (&mut (*ring).data_buf)[..CONNECT_REQ_LEN].copy_from_slice(&r.to_bytes()) };

    put(&ConnectReq::new(SockAddr::v4([10, 0, 0, 9], 9000), u64::MAX));
    let (_, c) = unsafe { submit(cap, ring, sqe(OP_NET_CONNECT, wo, 0, len)) };
    assert_eq!(done(c), (0, 0), "a datagram socket fixes its peer at once");
    put(&ConnectReq::new(SockAddr::v4([10, 0, 0, 9], 9000), 0));
    let (_, c) = unsafe { submit(cap, ring, sqe(OP_NET_CONNECT, wo, 0, len)) };
    assert_eq!(done(c), (Status::Deadline.to_syscall_ret() as i32, CQE_F_REFUSED));
    let (_, c) = unsafe { submit(cap, ring, sqe(OP_NET_CONNECT, wo, 0, 16)) };
    assert_eq!(done(c), (Status::Invalid.to_syscall_ret() as i32, CQE_F_REFUSED), "a sockaddr_in's length");
    azos_net::socket_close(mine);
}


/// Each look at a parked accept or connect resolves the owner's handle again.
///
/// Mutants `ring-accept-revoke-unseen`, `ring-connect-revoke-unseen`.
#[test]
fn parked_socket_entries_ask_again() {
    use azos_caps::cap::targets::Socket;
    let _g = serial();
    let (s, _pt) = ring3();
    let _f = file_scene();
    azos_net::shim_arm_net_poll(true);
    let mine = azos_net::socket_create_owned(azos_abi::net::SocketKind::TCP4, s.tid);
    assert!(mine >= 0);
    assert_eq!(azos_net::socket_bind(mine, &azos_net::SockAddr::v4([0; 4], 7521)), 0);
    assert_eq!(azos_net::socket_listen_bound(mine), 0);
    let ro = grant::<Socket>(s.tid, CapPerms::READ, mine as u32) as u64;
    let wo = grant::<Socket>(s.tid, CapPerms::WRITE, mine as u32) as u64;
    let accept = || (KERNEL_IORING_OPS.net_accept)(s.tid, ro);
    let connect = || (KERNEL_IORING_OPS.net_connect_poll)(s.tid, wo, u64::MAX, 1);
    assert_eq!(accept(), None, "nothing waits: parked");
    assert!(!matches!(connect(), Some(Err(_))), "the handle is good");
    azos_caps::cap_store::with_table(s.tid, |t| t.delete_where(|kind, _| kind == ty::SOCKET));
    let stale = Status::CapStale.to_syscall_ret() as i32;
    assert_eq!(accept(), Some(Err(stale)));
    assert_eq!(connect(), Some(Err(stale)));
    azos_net::shim_arm_net_poll(false);
    azos_net::socket_close(mine);
}


#[test]
fn a_net_recv_entry_resolves_the_owners_socket_cap_and_never_waits() {
    use azos_caps::cap::targets::Socket;
    use azos_caps::cap::CapError;
    let _g = serial();
    let (s, pt) = ring3();
    let _f = file_scene();
    let (cap, _va, ring) = create(pt);
    let mine = azos_net::socket_create_owned(azos_abi::net::SocketKind::UDP4, s.tid);
    let theirs = azos_net::socket_create_owned(azos_abi::net::SocketKind::UDP4, s.tid + 1000);
    assert!(mine >= 0 && theirs >= 0);
    let ro = grant::<Socket>(s.tid, CapPerms::READ, mine as u32);
    let wo = grant::<Socket>(s.tid, CapPerms::WRITE, mine as u32);
    let closed = grant::<Socket>(s.tid, CapPerms::READ, theirs as u32);

    let (_, c) = unsafe { submit(cap, ring, sqe(OP_NET_RECV, wo, 0, 4)) };
    assert_eq!(done(c), (Status::CapPerms.to_syscall_ret() as i32, CQE_F_REFUSED));
    assert_eq!(typed_seen(), vec![(ty::SOCKET.denial_code(), CapError::MissingPerms.code())]);
    let (_, c) = unsafe { submit(cap, ring, sqe(OP_NET_RECV, 0xDEAD_0000, 0, 4)) };
    assert_eq!(done(c), (Status::CapStale.to_syscall_ret() as i32, CQE_F_REFUSED));
    azos_net::socket_close(theirs);
    let (_, c) = unsafe { submit(cap, ring, sqe(OP_NET_RECV, closed, 0, 4)) };
    assert_eq!(done(c), (Status::CapStale.to_syscall_ret() as i32, CQE_F_REFUSED), "a closed socket answered as an open one");
    azos_net::shim_arm_net_poll(true);
    let (n, c) = unsafe { submit(cap, ring, sqe(OP_NET_RECV, ro, 0, 4)) };
    assert_eq!((n, done(c)), (1, (-1, 0)), "an unbound datagram socket cannot receive; the answer is not a refusal");
    let local = azos_net::socket::SockAddr { family: 2, port: 7771, addr: [0; 4] };
    assert_eq!(azos_net::socket::socket_bind(mine, &local), 0);
    // No net-poll task, so the entry drains the NIC itself, once per look.
    azos_net::shim_arm_net_poll(true);
    let (n, c) = unsafe { submit(cap, ring, sqe(OP_NET_RECV, ro, 0, 4)) };
    assert_eq!((n, done(c)), (1, (-(azos_abi::error::Status::Again as i32), 0)), "nothing queued answers Again at once");
    assert_eq!(azos_net::shim_net_polls(), Some(1), "the receive did not poll the NIC as the typed call does");
    azos_net::shim_arm_net_poll(false);

    let (_, c) = unsafe { submit(cap, ring, sqe(OP_NET_RECV, ro, 0, 0)) };
    assert_eq!(done(c), (Status::Invalid.to_syscall_ret() as i32, CQE_F_REFUSED), "a receive of no bytes is a bad parameter");
    azos_net::socket_close(mine);
}

#[test]
fn capless_refusal_precedes_lookup() {
    use azos_caps::cap::targets::Socket;
    let _g = serial();
    let (s, pt) = ring3();
    let _f = file_scene();
    crate::file_ops::__file_ops_clear_for_tests();
    let (cap, _va, ring) = create(pt);
    let mine = azos_net::socket_create_owned(azos_abi::net::SocketKind::UDP4, s.tid);
    assert!(mine >= 0);
    let wo = grant::<Socket>(s.tid, CapPerms::WRITE, mine as u32);

    for h in [0xDEAD_0000, wo] {
        let (_, c) = unsafe { submit(cap, ring, sqe(OP_NET_RECV, h, 0, 0)) };
        assert_eq!(done(c), (Status::Invalid.to_syscall_ret() as i32, CQE_F_REFUSED), "handle {h:#x}");
    }
    for (op, len) in [(OP_FILE_READ, 16), (OP_FSYNC, 0)] {
        let (_, c) = unsafe { submit(cap, ring, sqe(op, 0xDEAD_0000, 0, len)) };
        assert_eq!(done(c), (Status::Unsupported.to_syscall_ret() as i32, CQE_F_REFUSED), "opcode {op}");
    }
    assert_eq!(typed_seen(), vec![], "a refusal before the lookup recorded a denial");
    azos_net::socket_close(mine);
}

fn shm_refs(tid: u32, shm: u64) -> (u32, u32) {
    use azos_caps::cap::{targets::Shm, Cap};
    let cap: Cap<Shm> = Cap::from_raw(table_handle(tid, shm));
    let r = azos_caps::cap_store::with_table(tid, |t| t.get_op(cap, CapPerms::READ, 0)).unwrap().expect("live shm");
    let (_, refs, _) = azos_ipc::memobj::memobj_info(azos_caps::cap::objref::SHM.idx(r)).expect("live object");
    (r, refs)
}

fn buf_entry(opcode: u16, shm: u64, offset: u32, len: u32, slot: u16) -> SqEntry {
    SqEntry { reg: slot, ..sqe(opcode, shm, offset, len) }
}


#[test]
fn a_registered_buffer_pins_a_range_of_an_object_the_owner_maps() {
    host_needs!(azos_limits::IORING_REGBUFS, "CONFIG_IORING_REGBUFS=y");
    use azos_caps::cap::targets::{File, Shm};
    use azos_caps::cap::CapError;
    let _g = serial();
    let (s, pt) = ring3();
    let _f = file_scene();
    let (cap, _va, ring) = create(pt);
    let rd = grant::<File>(s.tid, CapPerms::READ, 3);
    let shm = crate::ipc_handlers::sys_shm_create_typed(1, 1, 0);
    assert!(shm > 0, "shm create returned {shm}");
    let shm = shm as u64;
    let (r, base_refs) = shm_refs(s.tid, shm);
    let einval = (Status::Invalid.to_syscall_ret() as i32, CQE_F_REFUSED);


    let (_, c) = unsafe { submit(cap, ring, buf_entry(OP_BUF_REGISTER, shm, 64, 256, 1)) };
    assert_eq!(done(c), einval, "an object the owner does not map was registered");
    assert_eq!(shm_refs(s.tid, shm).1, base_refs);

    let map = crate::ipc_handlers::sys_shm_map_typed(shm, 0);
    assert!(map > 0, "map returned {map}");
    let map = map as usize;
    let refs_mapped = shm_refs(s.tid, shm).1;


    let weak = grant::<Shm>(s.tid, CapPerms::READ, r);
    let (_, c) = unsafe { submit(cap, ring, buf_entry(OP_BUF_REGISTER, weak, 64, 256, 1)) };
    assert_eq!(done(c), (Status::CapPerms.to_syscall_ret() as i32, CQE_F_REFUSED));
    assert_eq!(typed_seen(), vec![(ty::SHM.denial_code(), CapError::MissingPerms.code())]);

    for (off, len, slot) in [(4000u32, 200u32, 1u16), (0, 0, 1), (u32::MAX, u32::MAX, 1), (0, 64, 4000)] {
        let (_, c) = unsafe { submit(cap, ring, buf_entry(OP_BUF_REGISTER, shm, off, len, slot)) };
        assert_eq!(done(c), einval, "range {off}+{len} slot {slot}");
    }
    assert_eq!(shm_refs(s.tid, shm).1, refs_mapped, "a refused registration kept its pin");


    let (n, c) = unsafe { submit(cap, ring, buf_entry(OP_BUF_REGISTER, shm, 64, 256, 1)) };
    assert_eq!((n, done(c)), (1, (0, 0)));
    assert_eq!(shm_refs(s.tid, shm).1, refs_mapped + 2, "a reference of the kernel and one of the owner, which goes on paying");

    // Buffer offset 8 is object offset 72.
    let fixed_read = SqEntry { flags: SQE_F_FIXED, reg: 1, ..sqe(OP_FILE_READ, rd, 8, 16) };
    let (_, c) = unsafe { submit(cap, ring, fixed_read) };
    assert_eq!(done(c), (16, 0));
    let phys = azos_mm::vmm::translate_user(pt, map + 72, false).expect("the owner's mapping") as *const u8;
    assert!(unsafe { core::slice::from_raw_parts(phys, 16) }.iter().all(|&b| b == b'R'), "the read missed the pinned range");
    assert!(unsafe { core::slice::from_raw_parts(phys.sub(8), 8) }.iter().all(|&b| b == 0), "the read started early");
    assert!(unsafe { (&(*ring).data_buf)[..16].iter().all(|&b| b == 0) }, "a fixed read wrote the data buffer");

    let past = SqEntry { flags: SQE_F_FIXED, reg: 1, ..sqe(OP_FILE_READ, rd, 249, 8) };
    let (_, c) = unsafe { submit(cap, ring, past) };
    assert_eq!(done(c), einval);


    let (_, c) = unsafe { submit(cap, ring, buf_entry(OP_BUF_UNREGISTER, 0, 0, 0, 1)) };
    assert_eq!(done(c), (0, 0));
    assert_eq!(shm_refs(s.tid, shm).1, refs_mapped);
    let (_, c) = unsafe { submit(cap, ring, buf_entry(OP_BUF_UNREGISTER, 0, 0, 0, 1)) };
    assert_eq!(done(c), einval);


    let (_, c) = unsafe { submit(cap, ring, buf_entry(OP_BUF_REGISTER, shm, 0, 128, 0)) };
    assert_eq!(done(c), (0, 0));
    assert_eq!(shm_refs(s.tid, shm).1, refs_mapped + 2);
    assert_eq!(sys_ioring_destroy_typed(cap), 0);
    assert_eq!(shm_refs(s.tid, shm).1, refs_mapped, "destroying the ring left the pin");
    azos_ipc::memobj::memobj_release_all(s.tid);
}


#[test]
fn a_pin_is_refused_once_the_owner_no_longer_maps_the_object() {
    host_needs!(azos_limits::IORING_REGBUFS, "CONFIG_IORING_REGBUFS=y");
    let _g = serial();
    let (s, pt) = ring3();
    let (cap, _va, ring) = create(pt);
    let shm = crate::ipc_handlers::sys_shm_create_typed(1, 1, 0);
    let shm = u64::try_from(shm).expect("a region");
    assert!(crate::ipc_handlers::sys_shm_map_typed(shm, 0) > 0);
    let (_, c) = unsafe { submit(cap, ring, buf_entry(OP_BUF_REGISTER, shm, 0, 64, 0)) };
    assert_eq!(done(c), (0, 0));
    let (r, _) = shm_refs(s.tid, shm);
    assert_eq!(crate::ipc_handlers::sys_shm_release_typed(u64::from(shm)), 0);
    let busy = (Status::Busy.to_syscall_ret() as i32, CQE_F_REFUSED);
    for op in [OP_NET_RECV, OP_NET_SEND, OP_FILE_READ, OP_FILE_WRITE] {
        let e = SqEntry { flags: SQE_F_FIXED, reg: 0, ..sqe(op, 0xDEAD_0000, 0, 4) };
        let (_, c) = unsafe { submit(cap, ring, e) };
        assert_eq!(done(c), busy, "opcode {op}");
    }
    let (_, c) = unsafe { submit(cap, ring, buf_entry(OP_BUF_UNREGISTER, 0, 0, 0, 0)) };
    assert_eq!(done(c), (0, 0));
    assert!(azos_ipc::memobj::memobj_info(azos_caps::cap::objref::SHM.idx(r)).is_none(), "the pin kept the released object alive");
    assert_eq!(sys_ioring_destroy_typed(cap), 0);
    azos_ipc::memobj::memobj_release_all(s.tid);
}

/// A read-only map can share frames lazily. Once pinned, the kernel may write them, so a clone copies.
#[test]
fn a_shared_object_is_not_pinned_and_a_pin_keeps_a_clone_from_sharing() {
    host_needs!(azos_limits::IORING_REGBUFS, "CONFIG_IORING_REGBUFS=y");
    use azos_ipc::memobj::{memobj_clone, MemPerms};
    let _g = serial();
    let (s, pt) = ring3();
    let (cap, _va, ring) = create(pt);
    let busy = (Status::Busy.to_syscall_ret() as i32, CQE_F_REFUSED);
    for registered_first in [false, true] {
        let shm = crate::ipc_handlers::sys_shm_create_typed(1, 1, 0);
        let shm = u64::try_from(shm).expect("a region");
        assert!(crate::ipc_handlers::sys_shm_map_typed(shm, 0) > 0);
        let (r, _) = shm_refs(s.tid, shm);
        if registered_first {
            let (_, c) = unsafe { submit(cap, ring, buf_entry(OP_BUF_REGISTER, shm, 0, 64, 0)) };
            assert_eq!(done(c), (0, 0));
        }
        // Read-only, so a lazy share is not written under.
        assert_eq!(crate::ipc_handlers::sys_shm_map_typed(u64::from(shm), azos_abi::syscall_nr::SHM_MAP_OP_PROTECT), 0);
        let clone = memobj_clone(s.tid, r, s.tid, MemPerms::ReadWrite).expect("clone");
        let shared = azos_ipc::memobj::memobj_describe_ref(r).unwrap().cow_shared != 0;
        assert_eq!(shared, !registered_first, "a clone shares only frames the kernel cannot write");
        if registered_first {
            let (_, c) = unsafe { submit(cap, ring, buf_entry(OP_BUF_UNREGISTER, 0, 0, 0, 0)) };
            assert_eq!(done(c), (0, 0));
        } else {
            let (_, c) = unsafe { submit(cap, ring, buf_entry(OP_BUF_REGISTER, shm, 0, 64, 0)) };
            assert_eq!(done(c), busy, "a shared object was pinned");
        }
        let _ = clone;
    }
    assert_eq!(sys_ioring_destroy_typed(cap), 0);
    azos_ipc::memobj::memobj_release_all(s.tid);
}


#[test]
fn a_timer_entry_on_the_kernel_clock() {
    let _g = serial();
    let (_s, pt) = ring3();
    let (cap, _va, ring) = create(pt);
    let (_, c) = unsafe { submit(cap, ring, sqe(OP_TIMER, 0, 0, 0)) };
    assert_eq!(done(c), (1, 0), "deadline 0 has passed");
    let far = u64::MAX / 2;
    let (n, _) = unsafe { submit(cap, ring, sqe(OP_TIMER, u64::from(far as u32), (far >> 32) as u32, 0)) };
    assert_eq!(n, 0, "a far deadline completed");
    // 100 ns is one tick at 10 MHz: at tick 0 it is ahead, at tick 1 reached.
    let (n, _) = unsafe { submit(cap, ring, sqe(OP_TIMER, 100, 0, 0)) };
    assert_eq!(n, 0);
    azos_drv_irqchip::clint::set_time(1);
    let cq = unsafe { (*ring).cq_tail.load(Ordering::Acquire) };
    assert_eq!(sys_ioring_submit_typed(cap, 0, 0), 1, "an empty submit did not reap the passed timer");
    assert_eq!(done(unsafe { (*ring).cq_entries[cq as usize % RING_CQ_SIZE] }), (0, 0));
    azos_drv_irqchip::clint::set_time(0);
}

/// No cap table and no filter entry.
const POLLER_TID: u32 = 0x7c1f_0001;
fn test_spawn(_r: u32, _owner: u32) -> Option<u32> { Some(POLLER_TID) }
fn test_wake(_t: u32) {}
static TEST_SQPOLL: azos_ipc::io_ring::SqpollHooks =
    azos_ipc::io_ring::SqpollHooks { spawn: test_spawn, wake: test_wake };

fn clock() -> u64 { 1000 }
fn summary_hook(_kind: u8, _count: u32) {}


struct PollerScene;
impl Drop for PollerScene {
    fn drop(&mut self) {
        crate::handlers::__cap_deny_limiter_clear_for_tests();
        azos_sched::scheduler::shim_set_task_filter(POLLER_TID, None);
        azos_sched::set_current_task_tid(0);
    }
}


fn polled_ring() -> (Scene, PollerScene, FileScene, u32, *mut IoRing, u32) {
    use azos_caps::cap::{targets::IoRing as RingT, Cap, CapHandle};
    let (s, pt) = ring3();
    let f = file_scene();
    azos_ipc::io_ring::io_ring_register_sqpoll(&TEST_SQPOLL);
    assert!(azos_ipc::io_ring::io_ring_permit_sqpoll(s.tid, 20));
    let (cap, _va, ring) = create(pt);
    let (n, c) = unsafe { submit(cap, ring, sqe(azos_ipc::io_ring::OP_SQPOLL_START, 0, 0, 0)) };
    assert_eq!((n, done(c)), (1, (0, 0)), "the poller did not start");
    let rc: Cap<RingT> = Cap::from_raw(table_handle(s.tid, cap as u64));
    let r = azos_caps::cap_store::with_table(s.tid, |t| t.get_uncontained(rc, CapPerms::WRITE))
        .unwrap()
        .unwrap();
    let tid = s.tid;
    (s, PollerScene, f, tid, ring, r)
}


unsafe fn poll_one(ring: *mut IoRing, r: u32, e: SqEntry) -> CqEntry {
    poll_one_as(POLLER_TID, ring, r, e)
}

/// The pass run as the task `poller`.
unsafe fn poll_one_as(poller: u32, ring: *mut IoRing, r: u32, e: SqEntry) -> CqEntry {
    let tail = (*ring).sq_tail.load(Ordering::Acquire);
    (*ring).sq_entries[tail as usize % RING_SQ_SIZE] = e;
    (*ring).sq_tail.store(tail.wrapping_add(1), Ordering::Release);
    poll_published(poller, ring, r)
}

unsafe fn poll_published(poller: u32, ring: *mut IoRing, r: u32) -> CqEntry {
    let cq = (*ring).cq_tail.load(Ordering::Acquire);
    let owner = azos_sched::current_task_tid();
    azos_sched::set_current_task_tid(poller);
    let p = azos_ipc::io_ring::io_ring_sqpoll_pass(r);
    // Under `IORING_ASYNC` the poller hands a file entry to the worker, which runs it with the owner's authority.
    if azos_limits::IORING_ASYNC {
        azos_ipc::io_ring::io_ring_worker_pass();
    }
    azos_sched::set_current_task_tid(owner);
    assert!(matches!(p, azos_ipc::io_ring::SqpollPass::Done { ran, .. } if azos_limits::IORING_ASYNC || ran == 1), "{p:?}");
    let c = (*ring).cq_entries[cq as usize % RING_CQ_SIZE];
    (*ring).cq_head.store((*ring).cq_tail.load(Ordering::Acquire), Ordering::Release);
    c
}

/// The poller is a kernel task, unfiltered. The owner's profile is what refuses the read.
#[test]
fn a_poller_pass_asks_the_owners_profile_not_the_pollers() {
    host_needs!(azos_limits::IORING_SQPOLL, "CONFIG_IORING_SQPOLL=y");
    use azos_caps::cap::targets::File;
    let _g = serial();
    let (_s, _p, _f, owner, ring, r) = polled_ring();
    let rd = grant::<File>(owner, CapPerms::READ, 3);
    azos_sched::scheduler::shim_set_task_filter(owner, Some(SyscallFilter::disabled()));
    let c = unsafe { poll_one(ring, r, sqe(OP_FILE_READ, rd, 0, 16)) };
    assert_eq!(done(c), (16, 0), "the owner's granted read was refused");

    azos_sched::scheduler::shim_set_task_filter(owner, Some(profile(&[nr::SYS_RING_ENTER], false)));
    let c = unsafe { poll_one(ring, r, sqe(OP_FILE_READ, rd, 0, 16)) };
    assert_eq!(done(c), (Status::Refused.to_syscall_ret() as i32, CQE_F_REFUSED), "ran past the owner's profile");

    azos_sched::scheduler::shim_set_task_filter(owner, None);
    let c = unsafe { poll_one(ring, r, sqe(OP_FILE_READ, rd, 0, 16)) };
    assert_eq!(done(c), (Status::Refused.to_syscall_ret() as i32, CQE_F_REFUSED), "a dead owner's entry ran");
}

/// The refusal is charged to the owner's bound of four. The poller's own bound stays untouched.
#[test]
fn a_poller_refusal_is_recorded_against_the_owner_as_the_syscall_would_be() {
    host_needs!(azos_limits::IORING_SQPOLL, "CONFIG_IORING_SQPOLL=y");
    use azos_caps::cap::CapError;
    let _g = serial();
    let (_s, _p, _f, owner, ring, r) = polled_ring();
    azos_sched::scheduler::shim_set_task_filter(owner, Some(SyscallFilter::disabled()));
    crate::handlers::set_cap_deny_limiter(clock, 1_000_000, summary_hook);


    assert_eq!(crate::handlers::sys_file_read_at(0, 0, 0, 0), Status::CapStale.to_syscall_ret());

    let c = unsafe { poll_call(ring, r, 0x77, &[sensor_read_hdr()]) };
    assert_eq!(done(c), (Status::CapPerms.to_syscall_ret() as i32, CQE_F_REFUSED));
    assert_eq!(
        typed_seen(),
        vec![
            (ty::FILE.denial_code(), CapError::Stale.code()),
            (ty::ENDPOINT.denial_code(), CapError::Stale.code()),
        ]
    );
    // The owner's bound of four is spent.
    for _ in 0..2 {
        let _ = crate::handlers::sys_file_read_at(0, 0, 0, 0);
    }
    assert_eq!(typed_seen().len(), 4);

    let c = unsafe { poll_call(ring, r, 0x77, &[sensor_read_hdr()]) };
    assert_eq!(done(c).1, CQE_F_REFUSED);
    assert_eq!(typed_seen().len(), 4, "the poller's refusal was charged to the poller, not the owner");
}


#[test]
fn a_poller_motor_entry_under_a_latched_estop_holds_both_wheels_at_duty_zero() {
    host_needs!(azos_limits::IORING_SQPOLL, "CONFIG_IORING_SQPOLL=y");
    let _g = serial();
    let (_s, _p, _f, owner, ring, r) = polled_ring();
    azos_sched::scheduler::shim_set_task_filter(owner, Some(SyscallFilter::disabled()));
    // A wheel initialised again stales the capabilities granted for it.
    wheels();
    let eps = [
        grant_ep(owner, azos_devif::key::MOTOR, 0, CapPerms::RW, 0),
        grant_ep(owner, azos_devif::key::MOTOR, 1, CapPerms::RW, 0),
    ];
    let _gate = RingGate;
    ring_gate_seen();
    crate::motor_host::set_effect_gate(ring_gate);
    ESTOP.store(true, Ordering::SeqCst);
    for ep in eps {
        let c = unsafe { poll_call(ring, r, ep, &[motor_speed_hdr(), 50]) };
        assert_eq!(done(c), (0, 0));
        assert_eq!(unsafe { window(ring, 0) }[1], azos_devif::outcome::REFUSED as u64);
    }
    let duties: Vec<u32> = pwm_calls().iter().filter(|c| c.0 == PwmOp::SetDutyPct).map(|c| c.2).collect();
    assert_eq!(duties, vec![0, 0], "a wheel moved under a latched e-stop");
    ESTOP.store(false, Ordering::SeqCst);
    let c = unsafe { poll_call(ring, r, eps[0], &[motor_speed_hdr(), 50]) };
    assert_eq!(done(c), (0, 0));
    assert_eq!(ring_gate_seen(), vec![(0, owner, 50, false)], "the poller's entry was not the owner's command");
    assert_eq!(crate::motor_commander::commander(0), commander_of(owner), "the poller's command named another commander");
}

/// `tid`, or nobody when `MOTOR_COMMANDER_EXIT_STOP` is off.
fn commander_of(tid: u32) -> u32 {
    if azos_limits::MOTOR_COMMANDER_EXIT_STOP { tid } else { 0 }
}


unsafe fn poll_call(ring: *mut IoRing, r: u32, ep: azos_abi::cap::HandleWord, words: &[u64]) -> CqEntry {
    put_window(ring, 0, words);
    poll_one(ring, r, sqe(azos_ipc::io_ring::OP_CALL, ep as u64, 0, words.len() as u32))
}

/// The poller runs as a kernel task for the ring's owner, and the owner's capability is all the authority there is: a
/// reference to a file that closed answers `CapStale` though its number is open again, and a live one is served whoever opened it.
/// **Canary.** Have `file_io` drop the reference's generation (`fd & 0xF`): the stale read lands.
#[test]
fn poller_refuses_a_closed_file() {
    host_needs!(azos_limits::IORING_SQPOLL, "CONFIG_IORING_SQPOLL=y");
    use azos_caps::cap::targets::File;
    const REOPENED: u32 = 3 | 1 << 4;
    let _g = serial();
    let (_s, _p, _f, owner, ring, r) = polled_ring();
    let old = grant::<File>(owner, CapPerms::RW, 3);
    let new = grant::<File>(owner, CapPerms::RW, REOPENED);
    azos_sched::scheduler::shim_set_task_filter(owner, Some(SyscallFilter::disabled()));
    FILE_LIVE.store(REOPENED as i32, Ordering::SeqCst);

    let pt = azos_sched::current_user_pt();
    azos_sched::set_current_user_pt(0);
    unsafe { (&mut (*ring).data_buf)[..16].fill(0) };
    let read = unsafe { poll_one(ring, r, sqe(OP_FILE_READ, old, 0, 16)) };
    let landed = unsafe { (&(*ring).data_buf)[..16].iter().any(|&b| b == b'R') };
    let write = unsafe { poll_one(ring, r, sqe(OP_FILE_WRITE, old, 0, 8)) };
    let wrote = FILE_WRITES.lock().unwrap_or_else(|e| e.into_inner()).len();
    let live = unsafe { poll_one(ring, r, sqe(OP_FILE_READ, new, 0, 16)) };
    azos_sched::set_current_user_pt(pt);
    assert_eq!(done(read), (stale() as i32, 0), "the poller read the file that took the number");
    assert!(!landed, "its bytes reached the owner's window");
    assert_eq!(done(write), (stale() as i32, 0), "the poller wrote the file that took the number");
    assert_eq!(wrote, 0, "a refused write reached the file");
    assert_eq!(done(live), (16, 0), "the live reference was refused");
}

/// `SYS_IORING_SUBMIT` is the ring's `WRITE` class. Destroy is `CTL`. `NODE_READ` is `READ`, `NODE_WRITE` is `WRITE`.
#[test]
fn an_op_mask_gates_the_ring_ops_and_its_entries() {
    use super::harness::{classes, op_masked};
    use azos_abi::invoke::{CLASS_CTL, CLASS_READ, CLASS_WRITE};
    use azos_caps::cap::targets::File;
    let _g = serial();
    let (s, pt) = ring3();
    let _f = file_scene();
    let (cap, _va, ring) = create(pt);
    let denied = Status::CapPerms.to_syscall_ret();


    let (wr_ring, rd_ring, ctl_ring) = (
        op_masked(s.tid, cap, classes(&[CLASS_WRITE])),
        op_masked(s.tid, cap, classes(&[CLASS_READ])),
        op_masked(s.tid, cap, classes(&[CLASS_CTL])),
    );
    assert_eq!(sys_ioring_submit_typed(wr_ring, 0, 0), 0, "the WRITE copy submits an empty queue");
    assert_eq!(sys_ioring_submit_typed(rd_ring, 0, 0), denied);
    assert_eq!(sys_ioring_submit_typed(ctl_ring, 0, 0), denied);


    let rw = grant::<File>(s.tid, CapPerms::RW, 3);
    let (rd_file, wr_file) = (
        op_masked(s.tid, rw, classes(&[CLASS_READ])),
        op_masked(s.tid, rw, classes(&[CLASS_WRITE])),
    );
    let (_, c) = unsafe { submit(cap, ring, sqe(OP_FILE_READ, rd_file as u64, 0, 16)) };
    assert_eq!(done(c), (16, 0), "a READ entry through the READ copy");
    let (_, c) = unsafe { submit(cap, ring, sqe(OP_FILE_READ, wr_file as u64, 0, 16)) };
    assert_eq!(done(c), (denied as i32, CQE_F_REFUSED), "a READ entry through the WRITE copy");
    let (_, c) = unsafe { submit(cap, ring, sqe(OP_FILE_WRITE, wr_file as u64, 0, 8)) };
    assert_eq!(done(c), (8, CQE_F_QUEUED), "a WRITE entry through the WRITE copy");
    let (_, c) = unsafe { submit(cap, ring, sqe(OP_FILE_WRITE, rd_file as u64, 0, 8)) };
    assert_eq!(done(c), (denied as i32, CQE_F_REFUSED), "a WRITE entry through the READ copy");


    assert_eq!(sys_ioring_destroy_typed(wr_ring), denied);
    assert_eq!(sys_ioring_destroy_typed(rd_ring), denied);
    assert_eq!(sys_ioring_destroy_typed(ctl_ring), 0);
}

// A request lends the layer a copy. The device touches it only when somebody waits.

mod queued_blocks {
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
}

/// With `IORING_ASYNC`, `file_inline` is false. The runtime canary `ioring-rt-inline` puts the inline run back.
#[test]
fn a_file_entry_runs_inline_only_without_ioring_async_or_under_the_canary() {
    use std::sync::atomic::Ordering::SeqCst;
    let _g = serial();
    crate::ioring_ops::RT_INLINE_CANARY.store(false, SeqCst);
    assert_eq!((KERNEL_IORING_OPS.file_inline)(), !azos_limits::IORING_ASYNC);
    crate::ioring_ops::RT_INLINE_CANARY.store(true, SeqCst);
    assert!((KERNEL_IORING_OPS.file_inline)(), "the canary did not put the inline run back");
    assert!((KERNEL_IORING_OPS.may_block)(), "the canary lets an RT task block");
    crate::ioring_ops::RT_INLINE_CANARY.store(false, SeqCst);
}

// The oracle is `khost::serve` on the same request.

/// `ops` of 0 is no mask.
fn grant_ep(tid: u32, key: u16, badge: u32, perms: CapPerms, ops: u64) -> azos_abi::cap::HandleWord {
    azos_ipc::endpoint::kernel_endpoint_cap_ops(tid, perms, key, badge, ops)
        .expect("cap table full")
        .raw()
        .user_word(tid) as usize
}


unsafe fn put_window(ring: *mut IoRing, off: usize, words: &[u64]) {
    for (i, w) in words.iter().enumerate() {
        (&mut (*ring).data_buf)[off + i * 8..off + i * 8 + 8].copy_from_slice(&w.to_ne_bytes());
    }
}

unsafe fn window(ring: *const IoRing, off: usize) -> [u64; azos_ipc::io_ring::CALL_WORDS] {
    let mut out = [0u64; azos_ipc::io_ring::CALL_WORDS];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u64::from_ne_bytes((&(*ring).data_buf)[off + i * 8..off + i * 8 + 8].try_into().unwrap());
    }
    out
}


unsafe fn queue_call(ring: *mut IoRing, ep: azos_abi::cap::HandleWord, off: u32, words: &[u64], tag: u64) {
    put_window(ring, off as usize, words);
    let tail = (*ring).sq_tail.load(Ordering::Acquire);
    (*ring).sq_entries[tail as usize % RING_SQ_SIZE] =
        SqEntry { user_data: tag, ..sqe(azos_ipc::io_ring::OP_CALL, ep as u64, off, words.len() as u32) };
    (*ring).sq_tail.store(tail.wrapping_add(1), Ordering::Release);
}


unsafe fn submit_queued(cap: u64, ring: *mut IoRing) -> Vec<CqEntry> {
    let cq = (*ring).cq_tail.load(Ordering::Acquire);
    assert!(sys_ioring_submit_typed(cap, 0, 0) >= 0);
    let end = (*ring).cq_tail.load(Ordering::Acquire);
    let out = (cq..end).map(|i| (*ring).cq_entries[i as usize % RING_CQ_SIZE]).collect();
    (*ring).cq_head.store(end, Ordering::Release);
    out
}

fn sensor_read_hdr() -> u64 {
    use azos_devif::SensorIdl as S;
    azos_idl::header(S::ID, S::LEVEL, S::OP_READ)
}

fn motor_speed_hdr() -> u64 {
    use azos_devif::MotorIdl as M;
    azos_idl::header(M::ID, M::LEVEL, M::OP_SPEED)
}


fn served_reply(tid: u32, ep: azos_abi::cap::HandleWord, key: u16, words: &[u64]) -> [u64; azos_ipc::io_ring::CALL_WORDS] {
    let who = crate::khost::admit_word(key, tid, ep as u64, words[0]).ok().expect("the capability resolves");
    let mut req = azos_abi::ipc_msg::MsgDesc { version: azos_abi::ipc_msg::MSG_VERSION, n_words: words.len() as u8, ..Default::default() };
    req.words[..words.len()].copy_from_slice(words);
    let mut rep = azos_abi::ipc_msg::MsgDesc::default();
    crate::khost::serve(key, &who, &req, &mut rep);
    let mut out = [0u64; azos_ipc::io_ring::CALL_WORDS];
    out[..rep.n_words as usize].copy_from_slice(&rep.words[..rep.n_words as usize]);
    out
}


#[test]
fn an_idl_entry_without_the_capability_is_refused_and_reads_nothing() {
    let _g = serial();
    let (s, pt) = ring3();
    azos_robot::shim_set_encoder(21, -4);
    azos_robot::shim_set_encoder_acq(7);
    let (cap, _va, ring) = create(pt);
    let enc = board::ENCODER;
    let reads = azos_robot::shim_encoder_reads();

    unsafe { queue_call(ring, unheld(s.tid, ty::ENDPOINT) as usize, 0, &[sensor_read_hdr()], 1) };
    let c = unsafe { submit_queued(cap, ring) };
    assert_eq!(done(c[0]), (Status::CapPerms.to_syscall_ret() as i32, CQE_F_REFUSED), "an unheld handle");

    let masked = grant_ep(s.tid, azos_devif::key::SENSOR, enc, CapPerms::READ, 1 << azos_devif::SensorIdl::OP_BIND_VDSO);
    unsafe { queue_call(ring, masked, 64, &[sensor_read_hdr()], 2) };
    let c = unsafe { submit_queued(cap, ring) };
    assert_eq!(done(c[0]), (Status::CapPerms.to_syscall_ret() as i32, CQE_F_REFUSED), "a mask without `read`");
    assert_eq!(unsafe { window(ring, 64) }[0], sensor_read_hdr(), "a refused entry wrote its window");

    let write_only = grant_ep(s.tid, azos_devif::key::SENSOR, enc, CapPerms::WRITE, 0);
    unsafe { queue_call(ring, write_only, 128, &[sensor_read_hdr()], 3) };
    let c = unsafe { submit_queued(cap, ring) };
    assert_eq!(done(c[0]), (0, 0), "the op's class is the interface's answer, not a ring refusal");
    assert_eq!(unsafe { window(ring, 128) }[1], azos_devif::outcome::DENIED as u64);
    assert_eq!(azos_robot::shim_encoder_reads(), reads, "an entry without READ read the encoders");

    let held = grant_ep(s.tid, azos_devif::key::SENSOR, enc, CapPerms::READ, 0);
    unsafe { queue_call(ring, held, 192, &[sensor_read_hdr()], 4) };
    let c = unsafe { submit_queued(cap, ring) };
    assert_eq!(done(c[0]), (0, 0));
    let rep = unsafe { window(ring, 192) };
    assert_eq!(rep[1], azos_devif::outcome::OK as u64);
    assert_eq!(rep[2], 16, "the encoder pair is 16 bytes");
    assert_eq!((rep[5] as i64, rep[6] as i64), (21, -4));
}

/// `SYS_IPC_CALL` is asked first, then the interface once the handle names it. Audit mode runs the entry.
#[test]
fn a_profile_without_the_sensor_interface_refuses_the_idl_entry() {
    let _g = serial();
    let (s, pt) = ring3();
    azos_robot::shim_set_encoder(5, 6);
    let ep = grant_ep(s.tid, azos_devif::key::SENSOR, board::ENCODER, CapPerms::READ, 0);
    let (cap, _va, ring) = create(pt);
    let run = |f: SyscallFilter| {
        azos_sched::scheduler::set_current_syscall_filter(f);
        unsafe {
            queue_call(ring, ep, 0, &[sensor_read_hdr()], 9);
            done(submit_queued(cap, ring)[0])
        }
    };
    let eperm = (Status::Refused.to_syscall_ret() as i32, CQE_F_REFUSED);
    let reads = azos_robot::shim_encoder_reads();
    assert_eq!(run(profile(&[nr::SYS_RING_ENTER], false)), eperm, "no SYS_IPC_CALL");
    assert_eq!(run(profile(&[nr::SYS_RING_ENTER, nr::SYS_IPC_CALL], false)), eperm, "no `sensor` interface");
    assert_eq!(azos_robot::shim_encoder_reads(), reads, "a denied entry read the encoders");
    assert_eq!(run(profile(&[nr::SYS_RING_ENTER, nr::SYS_IPC_CALL], true)), (0, 0), "audit mode");
    let mut listed = profile(&[nr::SYS_RING_ENTER, nr::SYS_IPC_CALL], false);
    listed.allow_iface(azos_devif::key::SENSOR);
    assert_eq!(run(listed), (0, 0), "a listed interface");
}


#[test]
fn the_idl_sensor_read_answers_what_the_call_answers() {
    let _g = serial();
    let (s, pt) = ring3();
    azos_robot::shim_set_encoder(1234, 5678);
    azos_robot::shim_set_encoder_acq(7);
    let enc = board::ENCODER;
    let ep = grant_ep(s.tid, azos_devif::key::SENSOR, enc, CapPerms::READ, 0);
    let (cap, _va, ring) = create(pt);
    unsafe { queue_call(ring, ep, 256, &[sensor_read_hdr()], 1) };
    let c = unsafe { submit_queued(cap, ring) };
    assert_eq!(done(c[0]), (0, 0));
    let rep = unsafe { window(ring, 256) };
    let mut oracle = served_reply(s.tid, ep, azos_devif::key::SENSOR, &[sensor_read_hdr()]);

    oracle[4] = rep[4];
    assert_eq!(rep, oracle, "the IDL entry and the call disagree");
    assert_eq!((rep[5] as i64, rep[6] as i64), (1234, 5678));
}

/// Latched, both wheels write duty 0 and the entries answer `REFUSED`. The halt rule is the interface's answer.
#[test]
fn two_idl_motor_entries_command_what_the_call_commands() {
    let _g = serial();
    let (s, pt) = ring3();
    // A wheel initialised again stales the capabilities granted for it.
    wheels();
    let l = grant_ep(s.tid, azos_devif::key::MOTOR, 0, CapPerms::RW, 0);
    let r = grant_ep(s.tid, azos_devif::key::MOTOR, 1, CapPerms::RW, 0);
    let (cap, _va, ring) = create(pt);

    unsafe {
        queue_call(ring, l, 0, &[motor_speed_hdr(), 30], 1);
        queue_call(ring, r, 64, &[motor_speed_hdr(), 40], 2);
    }
    let c = unsafe { submit_queued(cap, ring) };
    assert_eq!(c.iter().map(|c| (c.user_data, c.result, c.flags)).collect::<Vec<_>>(), vec![(1, 0, 0), (2, 0, 0)]);
    let ok = vec![0, azos_devif::outcome::OK as u64];
    assert_eq!(unsafe { (window(ring, 0)[..2].to_vec(), window(ring, 64)[..2].to_vec()) }, (ok.clone(), ok));
    assert_eq!(pwm_calls(), vec![(PwmOp::SetDutyPct, CH[0], 30), (PwmOp::SetDutyPct, CH[1], 40)]);
    for id in 0..2 {
        assert_eq!(crate::motor_commander::commander(id), commander_of(s.tid), "wheel {id} names no commander");
    }

    ESTOP.store(true, Ordering::SeqCst);
    clear_pwm_calls();
    unsafe {
        queue_call(ring, l, 0, &[motor_speed_hdr(), 60], 1);
        queue_call(ring, r, 64, &[motor_speed_hdr(), 60], 2);
    }
    let c = unsafe { submit_queued(cap, ring) };
    assert_eq!(c.iter().map(|c| (c.result, c.flags)).collect::<Vec<_>>(), vec![(0, 0), (0, 0)]);
    let refused = vec![0, azos_devif::outcome::REFUSED as u64];
    assert_eq!(unsafe { (window(ring, 0)[..2].to_vec(), window(ring, 64)[..2].to_vec()) }, (refused.clone(), refused));
    assert_eq!(pwm_calls(), vec![(PwmOp::SetDutyPct, CH[0], 0), (PwmOp::SetDutyPct, CH[1], 0)]);
    for id in 0..2 {
        assert!(matches!(azos_robot::motor_state(id), Some((_, 0))), "wheel {id} recorded a speed under the latch");
    }
    assert_eq!(unsafe { window(ring, 0) }, served_reply(s.tid, l, azos_devif::key::MOTOR, &[motor_speed_hdr(), 60]));
}


#[test]
fn an_idl_entry_on_a_task_hosted_endpoint_is_refused() {
    let _g = serial();
    let (s, pt) = ring3();
    let ep = azos_ipc::endpoint::endpoint_create_cap(s.tid, CapPerms::RW).expect("an endpoint").raw().user_word(s.tid) as usize;
    let (cap, _va, ring) = create(pt);
    unsafe { queue_call(ring, ep, 0, &[motor_speed_hdr(), 1], 1) };
    let c = unsafe { submit_queued(cap, ring) };
    assert_eq!(done(c[0]), (Status::Unsupported.to_syscall_ret() as i32, CQE_F_REFUSED));
    assert_eq!(unsafe { window(ring, 0) }[..2], [motor_speed_hdr(), 1]);
}

/// The motor layer and the PWM driver clamp, so a clamp here would be full speed forward. A reverse arrives as a `u32`.
#[test]
fn an_actuator_argument_out_of_range_is_refused_not_clamped() {
    let _g = serial();
    let (s, pt) = ring3();
    // A wheel initialised again stales the capabilities granted for it.
    wheels();
    let l = grant_ep(s.tid, azos_devif::key::MOTOR, 0, CapPerms::RW, 0);
    let _r = grant_ep(s.tid, azos_devif::key::MOTOR, 1, CapPerms::RW, 0);
    let pwm = grant_ep(s.tid, azos_devif::key::PWM, FREE_CH, CapPerms::RW, 0);
    let pin = grant_ep(s.tid, azos_devif::key::GPIO, azos_devif::gpio::badge(0, 9), CapPerms::RW, 0);
    let (cap, _va, ring) = create(pt);
    let call = |ep: azos_abi::cap::HandleWord, words: &[u64]| unsafe {
        queue_call(ring, ep, 0, words, 1);
        let c = submit_queued(cap, ring);
        assert_eq!(done(c[0]), (0, 0), "the ring refused a held entry");
        window(ring, 0)[1] as u32
    };
    let bad = azos_devif::outcome::BAD_ARGUMENT;
    let motor = |op| {
        use azos_devif::MotorIdl as M;
        azos_idl::header(M::ID, M::LEVEL, op)
    };
    let pwm_op = |op| {
        use azos_devif::PwmIdl as P;
        azos_idl::header(P::ID, P::LEVEL, op)
    };
    use azos_devif::{MotorIdl, PwmIdl};
    assert_eq!(call(l, &[motor_speed_hdr(), 101]), bad, "speed 101");
    assert_eq!(call(l, &[motor_speed_hdr(), u32::MAX as u64]), bad, "speed -1 as u32");
    assert_eq!(call(l, &[motor_speed_hdr(), (-40i32) as u32 as u64]), bad, "speed -40 as u32");
    assert_eq!(call(l, &[motor(MotorIdl::OP_PID_TARGET), 101, 0]), bad, "PID target 101");
    assert_eq!(call(l, &[motor(MotorIdl::OP_PID_TARGET), 0, (-101i64) as u64]), bad, "PID target -101");
    assert_eq!(call(pwm, &[pwm_op(PwmIdl::OP_SET_DUTY_PCT), 101]), bad, "duty 101 %");
    assert_eq!(call(pwm, &[pwm_op(PwmIdl::OP_SET_DUTY), u32::MAX as u64]), bad, "duty past the period");
    assert_eq!(call(pwm, &[pwm_op(PwmIdl::OP_SET_DUTY), 600_000]), azos_devif::outcome::OK);
    assert_eq!(call(pwm, &[pwm_op(PwmIdl::OP_SET_PERIOD), 200_000]), bad, "a period shorter than the duty");
    assert_eq!(call(pwm, &[pwm_op(PwmIdl::OP_SET_DUTY), 0]), azos_devif::outcome::OK);
    clear_pwm_calls();
    BOARD_OPS.lock().unwrap().clear();
    set_gpio_probe(Some(board_probe));
    assert_eq!(call(pin, &[gpio_hdr(azos_devif::GpioIdl::OP_WRITE), 2]), bad, "GPIO level 2");
    assert_eq!(*BOARD_OPS.lock().unwrap(), vec![], "a refused GPIO level reached the driver");
    assert!(pwm_calls().is_empty(), "an out-of-range entry wrote {:?}", pwm_calls());
    assert!(matches!(azos_robot::motor_state(0), Some((_, 0))), "wheel 0 recorded a speed");


    assert_eq!(call(l, &[motor_speed_hdr(), 100]), azos_devif::outcome::OK);
    assert_eq!(pwm_calls(), vec![(PwmOp::SetDutyPct, CH[0], 100)]);
}

/// `Power::sync` does block I/O. `khost::ring_served` is what lets a device interface through.
#[test]
fn an_interface_that_may_wait_is_not_served_from_a_pass() {
    let _g = serial();
    let (s, pt) = ring3();
    let clock = grant_ep(s.tid, azos_devif::key::CLOCK, 0, CapPerms::RW, 0);
    let power = grant_ep(s.tid, azos_devif::key::POWER, 0, CapPerms::RW, 0);
    let (cap, _va, ring) = create(pt);
    let enosys = (Status::Unsupported.to_syscall_ret() as i32, CQE_F_REFUSED);
    let status = {
        use azos_devif::ClockIdl as C;
        azos_idl::header(C::ID, C::LEVEL, C::OP_STATUS)
    };
    unsafe { queue_call(ring, clock, 0, &[status], 1) };
    assert_eq!(done(unsafe { submit_queued(cap, ring) }[0]), enosys, "a clock entry was served from a pass");
    let sync = {
        use azos_devif::PowerIdl as P;
        azos_idl::header(P::ID, P::LEVEL, P::OP_SYNC)
    };
    let prio = azos_sched::scheduler::current_task_base_priority();
    azos_sched::scheduler::shim_set_base_priority(azos_sched::RT_PRIORITY_THRESHOLD - 1);
    unsafe { queue_call(ring, power, 64, &[sync], 2) };
    let c = unsafe { submit_queued(cap, ring) };
    azos_sched::scheduler::shim_set_base_priority(prio);
    assert_eq!(done(c[0]), enosys, "an RT submitter's sync was served from a pass");
    assert_eq!(unsafe { window(ring, 64) }[0], sync, "a refused entry wrote its window");
    use azos_devif::key;
    for k in [key::ADC, key::ENTROPY, key::CLOCK, key::POWER, key::NET, key::VOLUME, key::FRAME] {
        assert!(!crate::khost::ring_served(k, 0), "host key {k} is served from a pass");
    }
    // A value a task left, a bus read that waits when the bus does, register writes.
    assert!(crate::khost::ring_served(key::SENSOR, board::ENCODER));
    assert!(crate::khost::ring_served(key::SENSOR, board::BATTERY), "a stream is a copy of what a task published");
    assert_eq!(crate::khost::ring_served(key::SENSOR, azos_devif::sensor::instance::POWER), !azos_drv_bus::i2c::transfer_may_sleep());
    assert!(crate::khost::ring_served(key::MOTOR, 0) && crate::khost::ring_served(key::PWM, FREE_CH));
    assert_eq!(crate::khost::ring_served(key::I2C, 0), !azos_drv_bus::i2c::transfer_may_sleep());
}

/// A DesignWare or K1 controller waiting for a transaction sleeps. The typed call on the same endpoints is still answered.
#[test]
fn a_device_whose_bus_may_sleep_is_not_served_from_a_pass() {
    struct Bus;
    impl Drop for Bus {
        fn drop(&mut self) {
            azos_drv_bus::i2c::shim_set_transfer_may_sleep(false);
            RING_EXPANDER_SLEEPS.store(false, Ordering::SeqCst);
            let _ = azos_drv_gpio::chips::unregister(super::harness::GPIO_EXPANDER_DEV, &mut || false);
            set_gpio_probe(None);
        }
    }
    let _g = serial();
    let (s, pt) = ring3();
    let _bus = Bus;
    azos_drv_bus::i2c::shim_set_transfer_may_sleep(true);
    RING_EXPANDER_SLEEPS.store(true, Ordering::SeqCst);
    EXPANDER_WRITES.lock().unwrap().clear();
    set_gpio_probe(Some(board_probe));
    assert_eq!(azos_drv_gpio::chips::register(super::harness::GPIO_EXPANDER_DEV, &RING_EXPANDER), Ok(1));
    let i2c = grant_ep(s.tid, azos_devif::key::I2C, azos_devif::i2c::badge(1, 0x68), CapPerms::RW, 0);
    let power = grant_ep(s.tid, azos_devif::key::SENSOR, azos_devif::sensor::instance::POWER, CapPerms::READ, 0);
    let enc = grant_ep(s.tid, azos_devif::key::SENSOR, board::ENCODER, CapPerms::READ, 0);
    let x = grant_ep(s.tid, azos_devif::key::GPIO, azos_devif::gpio::badge(1, 3), CapPerms::RW, 0);
    let board = grant_ep(s.tid, azos_devif::key::GPIO, azos_devif::gpio::badge(0, 9), CapPerms::RW, 0);
    let (cap, _va, ring) = create(pt);
    let detect = {
        use azos_devif::I2cIdl as I;
        azos_idl::header(I::ID, I::LEVEL, I::OP_DETECT)
    };
    let gpio_write = gpio_hdr(azos_devif::GpioIdl::OP_WRITE);
    let run = |ep: azos_abi::cap::HandleWord, words: &[u64]| unsafe {
        queue_call(ring, ep, 0, words, 1);
        done(submit_queued(cap, ring)[0])
    };
    let enosys = (Status::Unsupported.to_syscall_ret() as i32, CQE_F_REFUSED);
    assert_eq!(run(i2c, &[detect]), enosys, "an I2C entry was served on a bus that sleeps");
    assert_eq!(run(power, &[sensor_read_hdr()]), enosys, "the power monitor was read in a pass on a bus that sleeps");
    assert_eq!(run(x, &[gpio_write, 1]), enosys, "a sleeping expander's pin was driven in a pass");
    assert_eq!(run(enc, &[sensor_read_hdr()]), (0, 0), "the encoders are not on the bus");
    assert_eq!(run(board, &[gpio_write, 1]), (0, 0), "the board's pins do not sleep");
    assert_eq!(*EXPANDER_WRITES.lock().unwrap(), vec![], "the refused expander entry reached its driver");

    assert_eq!(served_reply(s.tid, x, azos_devif::key::GPIO, &[gpio_write, 1])[0], 0);
}

/// The poller is unfiltered. The owner's row is what refuses the sensor entry.
#[test]
fn a_poller_pass_asks_the_owners_profile_for_the_interface() {
    host_needs!(azos_limits::IORING_SQPOLL, "CONFIG_IORING_SQPOLL=y");
    let _g = serial();
    let (_s, _p, _f, owner, ring, r) = polled_ring();
    let ep = grant_ep(owner, azos_devif::key::SENSOR, board::ENCODER, CapPerms::READ, 0);
    let row = profile(&[nr::SYS_RING_ENTER, nr::SYS_IPC_CALL], false);
    azos_sched::scheduler::shim_set_task_filter(owner, Some(row.clone()));
    let c = unsafe { poll_call(ring, r, ep, &[sensor_read_hdr()]) };
    assert_eq!(done(c), (Status::Refused.to_syscall_ret() as i32, CQE_F_REFUSED), "ran past the owner's row");
    let mut listed = row;
    listed.allow_iface(azos_devif::key::SENSOR);
    azos_sched::scheduler::shim_set_task_filter(owner, Some(listed));
    let c = unsafe { poll_call(ring, r, ep, &[sensor_read_hdr()]) };
    assert_eq!(done(c), (0, 0), "the owner's listed interface was refused");
}

/// `gpio-safety-guard-canary`: the set_dir is served `OK` and reaches the driver. The `safety-line` record names the owner.
#[test]
fn a_poller_set_dir_on_the_kill_switch_line_is_refused_and_recorded_for_the_owner() {
    host_needs!(azos_limits::IORING_SQPOLL, "CONFIG_IORING_SQPOLL=y");
    struct Pin(u32);
    impl Drop for Pin {
        fn drop(&mut self) {
            azos_config::CFG_ESTOP_GPIO_PIN.store(self.0, Ordering::SeqCst);
            set_gpio_probe(None);
        }
    }
    let _g = serial();
    let (_s, _p, _f, owner, ring, r) = polled_ring();
    azos_sched::scheduler::shim_set_task_filter(owner, Some(SyscallFilter::disabled()));
    let _pin = Pin(azos_config::CFG_ESTOP_GPIO_PIN.swap(4, Ordering::SeqCst));
    BOARD_OPS.lock().unwrap().clear();
    set_gpio_probe(Some(board_probe));
    let ep = grant_ep(owner, azos_devif::key::GPIO, azos_devif::gpio::badge(0, 4), CapPerms::RW, 0);
    let op = azos_devif::GpioIdl::OP_SET_DIR;
    let c = unsafe { poll_call(ring, r, ep, &[gpio_hdr(op), azos_devif::gpio::DIR_OUTPUT as u64]) };
    assert_eq!(done(c), (0, 0));
    assert_eq!(unsafe { window(ring, 0) }[1], azos_devif::outcome::REFUSED as u64, "the kill switch's line was set");
    assert_eq!(*BOARD_OPS.lock().unwrap(), vec![], "the driver saw an op on the kill switch's line");
    let mut subjects = Vec::new();
    azos_decision::for_each(|rec| {
        if rec.rule == azos_decision::Rule::SafetyLine as u8 && rec.n == [0, 4, op as u64] {
            subjects.push(rec.subject);
        }
    });
    assert!(subjects.contains(&owner), "no safety-line record names the owner: {subjects:?}");
    assert!(!subjects.contains(&POLLER_TID), "a safety-line record names the poller");
}

// A ring `OP_CALL` carries the deadline and label `SYS_IPC_CALL` would. Time stands at 0, so the time left is the deadline.

const MS: u64 = 1_000_000;
const CEILING: u64 = 50 * MS;

/// `(time left of the hosted call, the commander's outgoing label)` at each effect.
static CALL_SEEN: Mutex<Vec<(Option<u64>, u32)>> = Mutex::new(Vec::new());

fn call_gate(e: &crate::motor_host::MotorEffect, op: &mut dyn FnMut() -> bool) -> bool {
    let left = azos_sched::current_task_slot().and_then(|(slot, _)| crate::ipc_deadline::hosted_left(slot, 0));
    CALL_SEEN.lock().unwrap_or_else(|x| x.into_inner()).push((left, azos_ipc::endpoint::label::outgoing(e.tid, 0)));
    op();
    true
}

fn left_seen() -> Vec<Option<u64>> {
    core::mem::take(&mut *CALL_SEEN.lock().unwrap_or_else(|x| x.into_inner())).into_iter().map(|s| s.0).collect()
}

fn labels_seen() -> Vec<u32> {
    core::mem::take(&mut *CALL_SEEN.lock().unwrap_or_else(|x| x.into_inner())).into_iter().map(|s| s.1).collect()
}

struct CallScene;
impl Drop for CallScene {
    fn drop(&mut self) {
        azos_ipc::fastcall::shim_unhold_all();
        azos_ipc::endpoint::label::__reset_for_tests();
        azos_sched::shim_unbind_domains();
        CALL_SEEN.lock().unwrap_or_else(|x| x.into_inner()).clear();
    }
}

/// The gate is `call_gate` until both guards drop.
fn call_scene() -> (RingGate, CallScene) {
    CALL_SEEN.lock().unwrap_or_else(|x| x.into_inner()).clear();
    crate::motor_host::set_effect_gate(call_gate);
    (RingGate, CallScene)
}

/// A page without a deadline takes the ceiling of the warrant its owner works under, a later one is cut to it, an earlier one stays.
#[test]
fn ring_call_holds_owner_ceiling() {
    const OWNER: u32 = 41;
    let _g = serial();
    let (_s, pt) = ring3_as(OWNER);
    azos_sched::shim_bind_domain(OWNER, 7);
    wheels();
    let ep = grant_ep(OWNER, azos_devif::key::MOTOR, 0, CapPerms::RW, 0);
    let (cap, _va, ring) = create(pt);
    let _scene = call_scene();
    let call = |deadline: u64| unsafe {
        (*ring).deadline.store(deadline, Ordering::Release);
        queue_call(ring, ep, 0, &[motor_speed_hdr(), 30], 1);
        assert_eq!(done(submit_queued(cap, ring)[0]), (0, 0));
        left_seen()
    };

    assert_eq!(call(0), vec![None], "a call with no deadline and no warrant carried one");
    azos_ipc::fastcall::shim_hold(OWNER as usize, OWNER, CEILING);
    assert_eq!(call(0), vec![Some(CEILING)], "the owner's ceiling did not travel with the ring call");
    assert_eq!(call(CEILING + 30 * MS), vec![Some(CEILING)], "a deadline past the ceiling was not cut to it");
    assert_eq!(call(CEILING - 30 * MS), vec![Some(CEILING - 30 * MS)], "a deadline before the ceiling was not kept");
}

/// The poller runs the call for the owner: the owner's warrant binds it, the poller's own does not.
#[test]
fn polled_call_uses_owner_ceiling() {
    host_needs!(azos_limits::IORING_SQPOLL, "CONFIG_IORING_SQPOLL=y");
    const POLLER: u32 = 42;
    let _g = serial();
    let (_s, _p, _f, owner, ring, r) = polled_ring();
    azos_sched::scheduler::shim_set_task_filter(owner, Some(SyscallFilter::disabled()));
    azos_sched::shim_bind_domain(owner, 7);
    azos_sched::shim_bind_domain(POLLER, 8);
    wheels();
    let ep = grant_ep(owner, azos_devif::key::MOTOR, 0, CapPerms::RW, 0);
    let _scene = call_scene();
    let call = |deadline: u64| unsafe {
        (*ring).deadline.store(deadline, Ordering::Release);
        put_window(ring, 0, &[motor_speed_hdr(), 30]);
        assert_eq!(done(poll_one_as(POLLER, ring, r, sqe(azos_ipc::io_ring::OP_CALL, ep as u64, 0, 2))), (0, 0));
        left_seen()
    };

    azos_ipc::fastcall::shim_hold(POLLER as usize, POLLER, CEILING / 2);
    assert_eq!(call(0), vec![None], "the poller's warrant bound the owner's call");
    azos_ipc::fastcall::shim_hold(owner as usize, owner, CEILING);
    assert_eq!(call(0), vec![Some(CEILING)], "the owner's ceiling did not travel with the polled call");
    assert_eq!(call(CEILING + 30 * MS), vec![Some(CEILING)], "a deadline past the ceiling was not cut to it");
    assert_eq!(call(CEILING - 30 * MS), vec![Some(CEILING - 30 * MS)], "a deadline before the ceiling was not kept");
}

/// The task whose outgoing label `label_probe` records.
static LABEL_WATCHED: AtomicU32 = AtomicU32::new(0);

fn label_probe(_op: GpioOp, _pin: u32, _arg: u32) -> i32 {
    let l = azos_ipc::endpoint::label::outgoing(LABEL_WATCHED.load(Ordering::SeqCst), 0);
    CALL_SEEN.lock().unwrap_or_else(|x| x.into_inner()).push((None, l));
    0
}

/// `owner` in scope AGENT as a USER principal, holding a GPIO handle that may lower AGENT once.
fn declassify_warrant(owner: u32) -> azos_abi::cap::CapHandle {
    use azos_abi::ipc_msg::{LABEL_AGENT, LABEL_USER};
    use azos_ipc::endpoint::label;
    LABEL_WATCHED.store(owner, Ordering::SeqCst);
    set_gpio_probe(Some(label_probe));
    let src = grant_ep(owner, azos_devif::key::GPIO, 0, CapPerms::RW.union(CapPerms::DUP), 0);
    let w = azos_caps::cap_store::mint_badged_issued(
        owner,
        table_handle(owner, src as u64),
        azos_devif::gpio::badge(0, 5),
        CapPerms::READ,
        0,
        &azos_caps::cap::Caveats::NONE,
        azos_caps::cap::Stamp { declassify: LABEL_AGENT, ..azos_caps::cap::Stamp::NONE },
    )
    .expect("a declassify warrant");
    label::enter(owner, LABEL_AGENT);
    assert!(label::set_principal(owner, 2));
    assert_eq!(label::outgoing(owner, 0), LABEL_AGENT | LABEL_USER);
    w
}

/// The interface runs under the owner's label less what a declassify warrant on the handle lowers; the call spends the warrant.
#[test]
fn ring_call_spends_declassify_warrant() {
    use azos_abi::ipc_msg::{LABEL_AGENT, LABEL_USER};
    use azos_ipc::endpoint::label;
    const OWNER: u32 = 43;
    host_needs!(label::ENABLED && azos_caps::cap::SLOT_EXT, "CONFIG_IPC_LABELS=y+CONFIG_CAP_SLOT_EXT=y");
    let _g = serial();
    let (_s, pt) = ring3_as(OWNER);
    azos_sched::shim_bind_domain(OWNER, 7);
    let _scene = call_scene();
    let w = declassify_warrant(OWNER);
    let (cap, _va, ring) = create(pt);

    unsafe {
        queue_call(ring, w.user_word(OWNER) as usize, 0, &[gpio_hdr(azos_devif::GpioIdl::OP_READ)], 1);
        assert_eq!(done(submit_queued(cap, ring)[0]), (0, 0));
    }
    assert_eq!(labels_seen(), vec![LABEL_USER], "the read did not run under the label the warrant lowers");
    assert_eq!(label::outgoing(OWNER, 0), LABEL_AGENT | LABEL_USER, "the owner's scope did not come back");
    let left = azos_caps::cap_store::with_table(OWNER, |t| t.take_declassify(w, LABEL_AGENT));
    assert_eq!(left, Some(None), "the ring call did not spend the warrant");
}

/// From the poller the owner runs elsewhere: its scope is not swapped and its warrant is not spent.
#[test]
fn polled_call_keeps_owner_warrant() {
    host_needs!(azos_limits::IORING_SQPOLL, "CONFIG_IORING_SQPOLL=y");
    use azos_abi::ipc_msg::{LABEL_AGENT, LABEL_USER};
    use azos_ipc::endpoint::label;
    host_needs!(label::ENABLED && azos_caps::cap::SLOT_EXT, "CONFIG_IPC_LABELS=y+CONFIG_CAP_SLOT_EXT=y");
    let _g = serial();
    let (_s, _p, _f, owner, ring, r) = polled_ring();
    azos_sched::scheduler::shim_set_task_filter(owner, Some(SyscallFilter::disabled()));
    azos_sched::shim_bind_domain(owner, 7);
    let _scene = call_scene();
    let w = declassify_warrant(owner);

    unsafe {
        put_window(ring, 0, &[gpio_hdr(azos_devif::GpioIdl::OP_READ)]);
        assert_eq!(done(poll_one(ring, r, sqe(azos_ipc::io_ring::OP_CALL, w.user_word(owner), 0, 1))), (0, 0));
    }
    assert_eq!(labels_seen(), vec![LABEL_AGENT | LABEL_USER], "the poller swapped the owner's scope");
    assert_eq!(label::outgoing(owner, 0), LABEL_AGENT | LABEL_USER, "the owner's scope changed");
    let left = azos_caps::cap_store::with_table(owner, |t| t.take_declassify(w, LABEL_AGENT));
    assert_eq!(left, Some(Some(LABEL_AGENT)), "the poller spent the owner's warrant");
}

/// A spent warrant does not stop the effect it was spent for: the drive lands under
/// the lowered label and the warrant is spent once. The capability keeps its device's
/// generation, as `kernel_endpoint_cap` stamps it.
#[test]
fn declassified_drive_spends_once() {
    use azos_abi::ipc_msg::LABEL_AGENT;
    use azos_caps::cap::{caveat, ty, Caveat, Caveats, Warrant};
    use azos_ipc::endpoint::label;
    const OWNER: u32 = 44;
    host_needs!(label::ENABLED && azos_caps::cap::SLOT_EXT, "CONFIG_IPC_LABELS=y+CONFIG_CAP_SLOT_EXT=y");
    let _g = serial();
    let (_s, pt) = ring3_as(OWNER);
    azos_sched::shim_bind_domain(OWNER, 7);
    wheels();
    let _scene = call_scene();
    let wheel = azos_ipc::endpoint::kernel_endpoint_cap(OWNER, CapPerms::RW, azos_devif::key::MOTOR, 1).expect("grant").raw();
    let w = azos_caps::cap_store::with_table(OWNER, |t| {
        let (_, perms, res) = t.peek_raw(wheel).expect("live");
        let ext = t.ext_of(wheel).expect("live");
        let caveats = Caveats::NONE.with(Caveat::new(caveat::DECLASSIFY, LABEL_AGENT as u64)).expect("a known kind");
        t.grant_warranted(ty::ENDPOINT, perms, res, ext, Warrant { caveats, ..Warrant::ROOT }).expect("a slot")
    })
    .expect("a table");
    let (cap, _va, ring) = create(pt);
    label::enter(OWNER, LABEL_AGENT);
    let before = azos_decision::total();

    unsafe {
        queue_call(ring, w.user_word(OWNER) as usize, 0, &[motor_speed_hdr(), 30], 1);
        assert_eq!(done(submit_queued(cap, ring)[0]), (0, 0));
        assert_eq!(window(ring, 0)[1], azos_devif::outcome::OK as u64, "the drive was refused");
    }
    assert_eq!(pwm_calls(), vec![(PwmOp::SetDutyPct, CH[1], 30)], "the drive did not reach the wheel");
    assert_eq!(labels_seen(), vec![0], "the drive did not run under the lowered label");
    let left = azos_caps::cap_store::with_table(OWNER, |t| t.take_declassify(w, LABEL_AGENT));
    assert_eq!(left, Some(None), "the drive did not spend the warrant");
    let spends = (before + 1..=azos_decision::total())
        .filter_map(azos_decision::get)
        .filter(|r| r.rule == azos_decision::Rule::Declassify as u8 && r.n[2] == w.to_wire())
        .count();
    assert_eq!(spends, 1, "the warrant was not spent exactly once");
}

/// An image without a file service: a file entry is `Unsupported`, as is an fsync whose service went away.
#[test]
fn file_entry_without_service_unsupported() {
    use azos_caps::cap::targets::File;
    let _g = serial();
    let (s, pt) = ring3();
    let f = file_scene();
    let (cap, _va, ring) = create(pt);
    let rw = grant::<File>(s.tid, CapPerms::RW, 3);
    let enosys = (Status::Unsupported.to_syscall_ret() as i32, CQE_F_REFUSED);

    let (n, _) = unsafe { submit(cap, ring, sqe(OP_FSYNC, rw, 0, 0)) };
    assert_eq!(n, 0, "the fsync completed before its flush");
    let cq = unsafe { (*ring).cq_tail.load(Ordering::Acquire) };
    drop(f);
    azos_ipc::io_ring::io_ring_flush_posted();
    let c = unsafe { (*ring).cq_entries[cq as usize % RING_CQ_SIZE] };
    assert_eq!(unsafe { (*ring).cq_tail.load(Ordering::Acquire) }, cq.wrapping_add(1), "the flush posted nothing");
    assert_eq!(c.result, Status::Unsupported.to_syscall_ret() as i32, "an fsync whose service went away");

    for op in [OP_FILE_READ, OP_FILE_WRITE] {
        let (_, c) = unsafe { submit(cap, ring, sqe(op, rw, 0, 8)) };
        assert_eq!(done(c), enosys, "op {op} with no file service");
    }
    let (n, c) = unsafe { submit(cap, ring, sqe(OP_FSYNC, rw, 0, 0)) };
    assert_eq!((n, done(c)), (1, enosys), "an fsync with no file service");
}
