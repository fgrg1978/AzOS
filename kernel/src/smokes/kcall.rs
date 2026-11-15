// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The kernel as a caller of an endpoint a task serves (Phase 4 elasticity),
//! every ISA. Kernel tasks make the v2 calls through `azos_syscall::kcall`,
//! the transport the placement of a driver uses.
//!
//! * `kernel_endpoint_call_reaches_a_task_server`: a task serves the `Buzzer`
//!   interface on a named endpoint (the ring-3 driver's shape: v2 accept,
//!   generated dispatcher, v2 reply); a kernel task calls it with the
//!   generated client stub over `KernelEndpoint`, and through `BuzzerPlaced`
//!   with the endpoint arm and then the direct arm, and the three agree.
//! * `kernel_endpoint_call_is_refused_under_a_spinlock`: the same call made
//!   with a spinlock held, and from the closure of `cap_store::with_table`,
//!   is refused with `Busy` before anything is queued, and counted; the
//!   same call outside a lock is not refused for that reason.
//!   Canary `kcall-atomic-canary`: the guard is skipped, `not ok`.
//! * `a_power_read_under_a_spinlock_is_refused`: a power read made with a
//!   spinlock held is refused the same way (`Busy`, counted) before the
//!   call task is given anything. The same canary skips the guard: `not ok`.
//! * `kernel_named_call_reaches_a_task_server_without_a_capability`: the
//!   kernel's call by name (`kcall::call_named`, the call a ring-3 task's
//!   syscall makes on the kernel's authority) is served, and the calling
//!   task's table holds no capability on the endpoint afterwards.
//! * `kernel_named_act_call_is_refused_under_containment`: under containment
//!   a call by name that acts is refused before it reaches the server, and
//!   one that only reads (`Purpose::Observe`, the power read's) is served.
//!   Runtime canary `kcall-contain-skip`: the act call is made, `not ok`.
//! * `a_power_read_leaves_no_capability_with_the_reader`: the call to the
//!   ring-3 power monitor (`powermon::call_host`) leaves the calling task's
//!   table with no capability on `endpoint.powermon`, whether or not a host
//!   serves it. Runtime canary `powermon-mint`: the call mints one, `not ok`.
//! * `a_power_read_of_a_hung_host_is_bounded`: a host that takes the call and
//!   does not answer costs a power read the reply budget
//!   (`PROXY_REPLY_TIMEOUT_MS`), then `DeadlineExpired`, and while it waits
//!   the call task runs at the reader's priority (sampled when the host takes
//!   the call and halfway through the budget, while the read still waits),
//!   back to its own after.
//!   The host, less urgent than the reader, holds the call at the reader's
//!   priority and sees a deadline in it (the call carries one to the server).
//!   Runtime canaries `powermon-unbounded` (the read waits for the answer)
//!   and `call-no-lend` (the reader lends nothing): `not ok`.

use core::sync::atomic::{AtomicBool, AtomicI64, AtomicU32, Ordering};

use azos_abi::error::Status;
use azos_abi::ipc_msg::MsgDesc;
use azos_abi::syscall_nr::{SYS_IPC_ACCEPT, SYS_IPC_REPLY};
use azos_devif::{outcome, Buzzer, BuzzerCall, BuzzerClient, BuzzerDirect, BuzzerIdl, BuzzerPlaced, Out};
use azos_caps::cap::CapPerms;
use azos_syscall::kcall::{self, KernelEndpoint};
use azos_syscall::SyscallOut;

const PRIO: u32 = 12;
const NOT_YET: i64 = i64::MIN;
const SERVED_EP: &[u8] = b"kcall.buzzer";
const GUARD_EP: &[u8] = b"kcall.guard";

fn dispatch(num: u64, a: [u64; 6], out: &mut SyscallOut) -> i64 {
    let regs = azos_sched::UserRegs::default();
    azos_syscall::syscall_dispatch_out(num, a[0], a[1], a[2], a[3], a[4], a[5], 0, 0, &regs, out)
}

/// A buzzer that counts what it was asked and refuses an alert, so the
/// outcome code has something to carry.
#[derive(Default)]
struct Counting {
    tones: u32,
    alerts: u32,
}

impl Buzzer for Counting {
    fn tone(&mut self, _: u32, _: u32) -> Out<()> { self.tones += 1; Out::ok(()) }
    fn on(&mut self, _: u32) -> Out<()> { Out::ok(()) }
    fn off(&mut self) -> Out<()> { Out::ok(()) }
    fn beep(&mut self) -> Out<()> { Out::ok(()) }
    fn alert(&mut self) -> Out<()> { self.alerts += 1; Out::err(outcome::FAULT) }
    fn startup(&mut self) -> Out<()> { Out::ok(()) }
}

static SERVER_READY: AtomicBool = AtomicBool::new(false);
static SERVER_SERVED: AtomicU32 = AtomicU32::new(0);
/// Calls the server is to take before it ends (the client's three stubs).
const CALLS: u32 = 3;
static CLIENT: AtomicI64 = AtomicI64::new(NOT_YET);

fn server(_: usize) {
    let me = azos_sched::current_task_tid();
    if azos_ipc::endpoint::endpoint_named_cap(me, CapPerms::READ, SERVED_EP).is_none() {
        return;
    }
    SERVER_READY.store(true, Ordering::Release);
    let mut drv = Counting::default();
    let mut out = SyscallOut::new();
    while SERVER_SERVED.load(Ordering::Acquire) < CALLS {
        let mut req = MsgDesc { version: azos_abi::ipc_msg::MSG_VERSION, ..MsgDesc::default() };
        let h = dispatch(SYS_IPC_ACCEPT, [&mut req as *mut MsgDesc as u64, 0, 0, 0, 0, 0], &mut out);
        if h < 0 {
            continue;
        }
        let mut rep = MsgDesc::default();
        let _ = BuzzerIdl::dispatch(&mut drv, &req, &mut rep);
        let _ = dispatch(SYS_IPC_REPLY, [h as u64, &rep as *const MsgDesc as u64, 0, 0, 0, 0], &mut out);
        SERVER_SERVED.fetch_add(1, Ordering::AcqRel);
    }
}

fn client(_: usize) {
    let Some(h) = kcall::endpoint_handle(SERVED_EP) else {
        CLIENT.store(-1, Ordering::Release);
        return;
    };
    // The same handle again: the kernel mints one capability per task.
    if kcall::endpoint_handle(SERVED_EP) != Some(h) {
        CLIENT.store(-2, Ordering::Release);
        return;
    }
    let mut c = BuzzerClient::new(KernelEndpoint(h));
    let step = if c.tone(440, 50) != Ok(Out::ok(())) {
        -3
    } else if c.alert() != Ok(Out::err(outcome::FAULT)) {
        -4
    } else {
        // Through the placed value: the endpoint arm (the server counts it),
        // then the direct arm (its own driver, no message).
        let mut p: BuzzerPlaced<Counting, KernelEndpoint> = BuzzerPlaced::Endpoint(BuzzerClient::new(KernelEndpoint(h)));
        let via_ep = p.tone(1, 1);
        let mut p: BuzzerPlaced<Counting, KernelEndpoint> = BuzzerPlaced::Direct(BuzzerDirect(Counting::default()));
        let direct = p.tone(1, 1);
        if via_ep != Ok(Out::ok(())) {
            -5
        } else if direct != Ok(Out::ok(())) {
            -6
        } else {
            1
        }
    };
    CLIENT.store(step, Ordering::Release);
}

azos_ktest::ktest_late! {
    fn kernel_endpoint_call_reaches_a_task_server() {
        azos_sched::task_create_affinity("kcall-srv", server, 0, PRIO, -1);
        crate::ktest::wait("the server never claimed its endpoint", || SERVER_READY.load(Ordering::Acquire))?;
        azos_sched::task_create_affinity("kcall-cli", client, 0, PRIO, -1);
        crate::ktest::wait("the caller never returned", || CLIENT.load(Ordering::Acquire) != NOT_YET)?;
        match CLIENT.load(Ordering::Acquire) {
            1 => {}
            -1 => return Err("the kernel could not mint the caller a capability on the endpoint"),
            -2 => return Err("a second endpoint_handle minted another capability"),
            -3 => return Err("a tone through the generated client stub was not served"),
            -4 => return Err("the server's outcome code did not travel back in the reply"),
            -5 => return Err("the placed value's endpoint arm was not served"),
            _ => return Err("the placed value's direct arm was not served"),
        }
        // Three calls reached the server: tone, alert, and the placed tone.
        if SERVER_SERVED.load(Ordering::Acquire) != 3 {
            return Err("the server did not take exactly the three calls made through the endpoint");
        }
        Ok(())
    }
}

static GUARD_RC: [AtomicI64; 3] = [const { AtomicI64::new(NOT_YET) }; 3];
static GUARD_REFUSALS: AtomicU32 = AtomicU32::new(0);

fn guard_client(_: usize) {
    let me = azos_sched::current_task_tid();
    let Some(h) = kcall::endpoint_handle(GUARD_EP) else { return };
    let mut m = MsgDesc { version: azos_abi::ipc_msg::MSG_VERSION, n_words: 1, ..MsgDesc::default() };
    let before = kcall::atomic_refusals();
    // Outside any lock: nobody serves the endpoint, so the call fails for
    // that reason (-1), not for being made where it may not block.
    let free = kcall::call(h, &mut m).err();
    GUARD_RC[0].store(free.unwrap_or(0), Ordering::Release);
    // With a spinlock held.
    let lock = azos_sync::SpinLock::new(());
    let under_lock = {
        let _g = lock.lock();
        kcall::call(h, &mut m).err()
    };
    GUARD_RC[1].store(under_lock.unwrap_or(0), Ordering::Release);
    // From the closure of `cap_store::with_table`: the capability table's lock
    // is held for the closure.
    let under_table = azos_caps::cap_store::with_table(me, |_| kcall::call(h, &mut m).err()).flatten();
    GUARD_RC[2].store(under_table.unwrap_or(0), Ordering::Release);
    GUARD_REFUSALS.store(kcall::atomic_refusals().wrapping_sub(before), Ordering::Release);
}

azos_ktest::ktest_late! {
    fn kernel_endpoint_call_is_refused_under_a_spinlock() {
        azos_sched::task_create_affinity("kcall-guard", guard_client, 0, PRIO, -1);
        crate::ktest::wait("the caller never returned", || GUARD_RC[2].load(Ordering::Acquire) != NOT_YET)?;
        let busy = Status::Busy.to_syscall_ret();
        if GUARD_RC[0].load(Ordering::Acquire) == busy {
            return Err("a call made where it may block was refused as atomic");
        }
        if GUARD_RC[1].load(Ordering::Acquire) != busy {
            return Err("a call made with a spinlock held was not refused with -EBUSY");
        }
        if GUARD_RC[2].load(Ordering::Acquire) != busy {
            return Err("a call made inside cap_store::with_table's closure was not refused with -EBUSY");
        }
        if GUARD_REFUSALS.load(Ordering::Acquire) != 2 {
            return Err("the refusals under the locks were not both counted");
        }
        Ok(())
    }
}

/// Does task `tid` hold any capability on the endpoint called `name`?
fn holds_cap_on(tid: u32, name: &[u8]) -> bool {
    let Some(r) = azos_ipc::endpoint::endpoint_ref_by_name(name) else { return false };
    azos_caps::cap_store::read_table(tid, |t| t.lookup_where(azos_abi::cap::ty::ENDPOINT, |res, _, _| res == r))
        .flatten()
        .is_some()
}

const NAMED_EP: &[u8] = b"kcall.named";
static NAMED_READY: AtomicBool = AtomicBool::new(false);
static NAMED_SERVED: AtomicU32 = AtomicU32::new(0);
static NAMED_RC: AtomicI64 = AtomicI64::new(NOT_YET);

fn named_server(_: usize) {
    let me = azos_sched::current_task_tid();
    if azos_ipc::endpoint::endpoint_named_cap(me, CapPerms::READ, NAMED_EP).is_none() {
        return;
    }
    NAMED_READY.store(true, Ordering::Release);
    let mut drv = Counting::default();
    let mut out = SyscallOut::new();
    while NAMED_SERVED.load(Ordering::Acquire) < 1 {
        let mut req = MsgDesc { version: azos_abi::ipc_msg::MSG_VERSION, ..MsgDesc::default() };
        let h = dispatch(SYS_IPC_ACCEPT, [&mut req as *mut MsgDesc as u64, 0, 0, 0, 0, 0], &mut out);
        if h < 0 {
            continue;
        }
        let mut rep = MsgDesc::default();
        let _ = BuzzerIdl::dispatch(&mut drv, &req, &mut rep);
        let _ = dispatch(SYS_IPC_REPLY, [h as u64, &rep as *const MsgDesc as u64, 0, 0, 0, 0], &mut out);
        NAMED_SERVED.fetch_add(1, Ordering::AcqRel);
    }
}

fn named_client(_: usize) {
    let me = azos_sched::current_task_tid();
    let mut c = BuzzerClient::new(kcall::KernelNamed(NAMED_EP, kcall::Purpose::Act));
    let rc = if c.tone(440, 50) != Ok(Out::ok(())) {
        -1
    } else if holds_cap_on(me, NAMED_EP) {
        -2
    } else {
        1
    };
    NAMED_RC.store(rc, Ordering::Release);
}

azos_ktest::ktest_late! {
    fn kernel_named_call_reaches_a_task_server_without_a_capability() {
        azos_sched::task_create_affinity("kcall-nsrv", named_server, 0, PRIO, -1);
        crate::ktest::wait("the server never claimed its endpoint", || NAMED_READY.load(Ordering::Acquire))?;
        azos_sched::task_create_affinity("kcall-ncli", named_client, 0, PRIO, -1);
        crate::ktest::wait("the caller never returned", || NAMED_RC.load(Ordering::Acquire) != NOT_YET)?;
        match NAMED_RC.load(Ordering::Acquire) {
            1 => Ok(()),
            -1 => Err("a tone through the kernel's call by name was not served"),
            _ => Err("the kernel's call by name left a capability on the endpoint in the caller's table"),
        }
    }
}

#[cfg(feature = "board-io")]
static POWER_RC: AtomicI64 = AtomicI64::new(NOT_YET);

#[cfg(feature = "board-io")]
fn power_reader(_: usize) {
    let me = azos_sched::current_task_tid();
    let mut m = MsgDesc { version: azos_abi::ipc_msg::MSG_VERSION, n_words: 1, ..MsgDesc::default() };
    let _ = crate::powermon::call_host(&mut m);
    let name = azos_devif::powermon::ENDPOINT_NAME.as_bytes();
    POWER_RC.store(if holds_cap_on(me, name) { -1 } else { 1 }, Ordering::Release);
}

#[cfg(feature = "board-io")]
azos_ktest::ktest_late! {
    fn a_power_read_leaves_no_capability_with_the_reader() {
        azos_sched::task_create_affinity("kcall-power", power_reader, 0, PRIO, -1);
        crate::ktest::wait("the reader never returned", || POWER_RC.load(Ordering::Acquire) != NOT_YET)?;
        if POWER_RC.load(Ordering::Acquire) != 1 {
            return Err("a power read left a capability on endpoint.powermon in the reader's table");
        }
        Ok(())
    }
}

#[cfg(feature = "board-io")]
static HUNG_READY: AtomicBool = AtomicBool::new(false);
#[cfg(feature = "board-io")]
static HUNG_TOOK: AtomicBool = AtomicBool::new(false);
#[cfg(feature = "board-io")]
static HUNG_READ_DONE: AtomicBool = AtomicBool::new(false);
#[cfg(feature = "board-io")]
static HUNG_RC: AtomicI64 = AtomicI64::new(NOT_YET);
#[cfg(feature = "board-io")]
static HUNG_MS: AtomicU32 = AtomicU32::new(0);
/// The call task's priority when the host took the call, halfway through the
/// reader's budget (0: the read had ended by then, not sampled), and after the
/// read ended.
#[cfg(feature = "board-io")]
static HUNG_PRIO: [AtomicU32; 3] = [const { AtomicU32::new(0) }; 3];
/// The host's own priority while it holds the call, and the deadline the call
/// carried to it.
#[cfg(feature = "board-io")]
static HUNG_SERVER: [AtomicU32; 3] = [const { AtomicU32::new(0) }; 3];
/// When the read began (timebase ticks), and how long after it the host took
/// the call (ms).
#[cfg(feature = "board-io")]
static HUNG_T0: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
#[cfg(feature = "board-io")]
static HUNG_TAKE_MS: AtomicU32 = AtomicU32::new(0);
/// The read still waited when the host took the call.
#[cfg(feature = "board-io")]
static HUNG_TAKEN_WAITING: AtomicBool = AtomicBool::new(false);

/// Serves `endpoint.powermon` and answers nothing until the read has ended
/// (or 3 s, so a canary boot does not keep the call task stuck).
#[cfg(feature = "board-io")]
fn hung_host(_: usize) {
    let me = azos_sched::current_task_tid();
    let name = azos_devif::powermon::ENDPOINT_NAME.as_bytes();
    if azos_ipc::endpoint::endpoint_named_cap(me, CapPerms::READ, name).is_none() {
        return;
    }
    // A host that already serves the endpoint (a boot with INADRV.ELF) would
    // answer the read: the test needs to be the one serving it.
    let owner = azos_ipc::endpoint::endpoint_ref_by_name(name).map(azos_ipc::endpoint::endpoint_owner_ref);
    if owner != Some(Ok(me)) {
        return;
    }
    HUNG_READY.store(true, Ordering::Release);
    let mut out = SyscallOut::new();
    let h = loop {
        let mut req = MsgDesc { version: azos_abi::ipc_msg::MSG_VERSION, ..MsgDesc::default() };
        let h = dispatch(SYS_IPC_ACCEPT, [&mut req as *mut MsgDesc as u64, 0, 0, 0, 0, 0], &mut out);
        if h >= 0 {
            HUNG_SERVER[1].store(u32::from(req.deadline != 0), Ordering::Release);
            break h;
        }
    };
    HUNG_SERVER[0].store(azos_sched::task_priority(me).unwrap_or(u32::MAX), Ordering::Release);
    let prio = || azos_sched::task_priority(crate::powermon::call_task_tid()).unwrap_or(u32::MAX);
    let waiting = || !HUNG_READ_DONE.load(Ordering::Acquire);
    // The reader lent its priority before the call task took the call: it
    // holds from here for as long as the read waits, however late the call
    // came (the gate's hosts are loaded, and these boots run on wall-clock
    // time), and is judged only while it waits.
    HUNG_PRIO[0].store(prio(), Ordering::Release);
    HUNG_TAKEN_WAITING.store(waiting(), Ordering::Release);
    let t0 = HUNG_T0.load(Ordering::Acquire);
    let took = azos_drv_sys::timebase::now().saturating_sub(t0) * 1000 / azos_drv_sys::timebase::freq();
    HUNG_TAKE_MS.store(took.min(u64::from(u32::MAX)) as u32, Ordering::Release);
    HUNG_TOOK.store(true, Ordering::Release);
    let _ = crate::ktest::until_for(azos_limits::PROXY_REPLY_TIMEOUT_MS / 2, || !waiting());
    let mid = prio();
    if waiting() {
        HUNG_PRIO[1].store(mid, Ordering::Release);
    }
    let _ = crate::ktest::until_for(3_000, || !waiting());
    HUNG_PRIO[2].store(prio(), Ordering::Release);
    // The reader has left, its lent priority is back: the host is at its own.
    HUNG_SERVER[2].store(azos_sched::task_priority(me).unwrap_or(u32::MAX), Ordering::Release);
    let rep = MsgDesc { version: azos_abi::ipc_msg::MSG_VERSION, ..MsgDesc::default() };
    let _ = dispatch(SYS_IPC_REPLY, [h as u64, &rep as *const MsgDesc as u64, 0, 0, 0, 0], &mut out);
}

#[cfg(feature = "board-io")]
fn hung_reader(_: usize) {
    use azos_drv_sys::timebase::{freq, now};
    let mut m = MsgDesc { version: azos_abi::ipc_msg::MSG_VERSION, n_words: 1, ..MsgDesc::default() };
    let t0 = now();
    HUNG_T0.store(t0, Ordering::Release);
    let r = crate::powermon::endpoint_call(&mut m);
    HUNG_MS.store(((now() - t0) * 1000 / freq()) as u32, Ordering::Release);
    HUNG_RC.store(if r == Err(azos_devif::IdlError::DeadlineExpired) { 1 } else { -1 }, Ordering::Release);
    HUNG_READ_DONE.store(true, Ordering::Release);
}

#[cfg(feature = "board-io")]
azos_ktest::ktest_late! {
    fn a_power_read_of_a_hung_host_is_bounded() {
        let budget = azos_limits::PROXY_REPLY_TIMEOUT_MS;
        crate::powermon::start_call_task();
        // Less urgent than the reader, so the priority it runs at is the lent one.
        azos_sched::task_create_affinity("kcall-hung", hung_host, 0, azos_sched::DEFAULT_PRIORITY, -1);
        crate::ktest::wait("the test could not serve endpoint.powermon itself", || HUNG_READY.load(Ordering::Acquire))?;
        let timed_out = crate::powermon::timed_out();
        azos_sched::task_create_affinity("kcall-hread", hung_reader, 0, PRIO, -1);
        if !crate::ktest::until_for(budget * 10 + 1_000, || HUNG_READ_DONE.load(Ordering::Acquire)) {
            return Err("a power read waited on a host that does not answer past ten reply budgets");
        }
        if !HUNG_TOOK.load(Ordering::Acquire) {
            return Err("the read never reached the host");
        }
        if HUNG_RC.load(Ordering::Acquire) != 1 {
            return Err("a power read of a host that does not answer did not end in DeadlineExpired");
        }
        let ms = u64::from(HUNG_MS.load(Ordering::Acquire));
        if ms + 10 < budget {
            return Err("a power read gave up before the reply budget");
        }
        if crate::powermon::timed_out() == timed_out {
            return Err("the timed-out read was not counted");
        }
        // The host samples the call task's priority after the read ended.
        crate::ktest::wait("the hung host never answered", || HUNG_PRIO[2].load(Ordering::Acquire) != 0)?;
        let (take, mid) = (HUNG_PRIO[0].load(Ordering::Acquire), HUNG_PRIO[1].load(Ordering::Acquire));
        azos_drv_sys::kprintln!("# hung host: took the call {} ms into the read, the call task at {} then and {} halfway (0: the read had ended)",
            HUNG_TAKE_MS.load(Ordering::Acquire), take, mid);
        if !HUNG_TAKEN_WAITING.load(Ordering::Acquire) {
            return Err("the host took the call only after the read had ended: the lend cannot be judged");
        }
        if take != PRIO || (mid != 0 && mid != PRIO) {
            return Err("the call task did not run at the waiting reader's priority");
        }
        if HUNG_SERVER[1].load(Ordering::Acquire) != 1 {
            return Err("the call reached the host without a deadline, so nothing was lent to it");
        }
        azos_drv_sys::kprintln!("# hung host: the host held the call at priority {} (reader {}, its own {})",
            HUNG_SERVER[0].load(Ordering::Acquire), PRIO, azos_sched::DEFAULT_PRIORITY);
        if HUNG_SERVER[0].load(Ordering::Acquire) != PRIO {
            return Err("the host did not run at the waiting reader's priority");
        }
        if HUNG_PRIO[2].load(Ordering::Acquire) != azos_sched::DEFAULT_PRIORITY {
            return Err("the call task kept the reader's priority after the read ended");
        }
        if HUNG_SERVER[2].load(Ordering::Acquire) != azos_sched::DEFAULT_PRIORITY {
            return Err("the host kept the reader's priority after the read ended");
        }
        Ok(())
    }
}

// ── A lent priority reaches the host in its own class, and follows the lenders ─
//
// A client more urgent than the call task lends it its priority, and the wait
// graph carries it on to the host the call task waits on. Two scenes, each
// with a host that never answers until released: (1) an RT host (8) and one RT
// reader (5): the host runs at 5, the lent number read in RT, not in the call
// task's fair class (canary `pi-lent-keeps-class`); (2) a fair host (16) and
// two readers (5, then 10 once the host has the call): the host runs at 5, at
// 10 once the first reader is gone and the second still waits (canary
// `pi-lent-sticky`: it stays at 5), and at its own once both are. Canary
// `pi-donation-base-key` lends nothing.
#[cfg(feature = "board-io")]
static LEND_READY: AtomicBool = AtomicBool::new(false);
#[cfg(feature = "board-io")]
static LEND_TOOK: AtomicBool = AtomicBool::new(false);
#[cfg(feature = "board-io")]
static LEND_STOP: AtomicBool = AtomicBool::new(false);
#[cfg(feature = "board-io")]
static LEND_HOST_DONE: AtomicBool = AtomicBool::new(false);
/// The host's priority, sampled every millisecond while it holds the call.
#[cfg(feature = "board-io")]
static LEND_PRIO: AtomicU32 = AtomicU32::new(0);
#[cfg(feature = "board-io")]
static LEND_READER_DONE: [AtomicBool; 2] = [const { AtomicBool::new(false) }; 2];

#[cfg(feature = "board-io")]
fn lend_host(_: usize) {
    let me = azos_sched::current_task_tid();
    let name = azos_devif::powermon::ENDPOINT_NAME.as_bytes();
    if azos_ipc::endpoint::endpoint_named_cap(me, CapPerms::READ, name).is_none() {
        return;
    }
    let owner = azos_ipc::endpoint::endpoint_ref_by_name(name).map(azos_ipc::endpoint::endpoint_owner_ref);
    if owner != Some(Ok(me)) {
        return;
    }
    LEND_READY.store(true, Ordering::Release);
    let mut out = SyscallOut::new();
    let h = loop {
        let mut req = MsgDesc { version: azos_abi::ipc_msg::MSG_VERSION, ..MsgDesc::default() };
        let h = dispatch(SYS_IPC_ACCEPT, [&mut req as *mut MsgDesc as u64, 0, 0, 0, 0, 0], &mut out);
        if h >= 0 {
            break h;
        }
    };
    LEND_TOOK.store(true, Ordering::Release);
    while !LEND_STOP.load(Ordering::Acquire) {
        LEND_PRIO.store(azos_sched::task_priority(me).unwrap_or(u32::MAX), Ordering::Release);
        azos_syscall::sleep::sleep_ms(1);
    }
    let rep = MsgDesc { version: azos_abi::ipc_msg::MSG_VERSION, ..MsgDesc::default() };
    let _ = dispatch(SYS_IPC_REPLY, [h as u64, &rep as *const MsgDesc as u64, 0, 0, 0, 0], &mut out);
    LEND_HOST_DONE.store(true, Ordering::Release);
}

#[cfg(feature = "board-io")]
fn lend_reader(k: usize) {
    let mut m = MsgDesc { version: azos_abi::ipc_msg::MSG_VERSION, n_words: 1, ..MsgDesc::default() };
    let _ = crate::powermon::endpoint_call(&mut m);
    LEND_READER_DONE[k].store(true, Ordering::Release);
}

/// The host holds at `want` within a bound, and the reader `still` waits then.
#[cfg(feature = "board-io")]
fn lend_holds(want: u32, still: usize, why: &'static str) -> Result<(), &'static str> {
    if !crate::ktest::until_for(150, || LEND_PRIO.load(Ordering::Acquire) == want) {
        return Err(why);
    }
    if LEND_READER_DONE[still].load(Ordering::Acquire) {
        return Err("the reader left before the host's priority could be judged");
    }
    Ok(())
}

#[cfg(feature = "board-io")]
fn lend_scene(host_prio: u32, readers: &[(u32, u64)], judge: impl FnOnce() -> Result<(), &'static str>) -> Result<(), &'static str> {
    for f in [&LEND_READY, &LEND_TOOK, &LEND_STOP, &LEND_HOST_DONE, &LEND_READER_DONE[0], &LEND_READER_DONE[1]] {
        f.store(false, Ordering::Release);
    }
    LEND_PRIO.store(0, Ordering::Release);
    crate::powermon::start_call_task();
    azos_sched::task_create_affinity("kcall-lhost", lend_host, 0, host_prio, -1);
    crate::ktest::wait("the test could not serve endpoint.powermon itself", || LEND_READY.load(Ordering::Acquire))?;
    for (k, &(prio, after_ms)) in readers.iter().enumerate() {
        if k > 0 {
            crate::ktest::wait("the host never took the call", || LEND_TOOK.load(Ordering::Acquire))?;
            azos_syscall::sleep::sleep_ms(after_ms);
        }
        azos_sched::task_create_affinity("kcall-lread", lend_reader, k, prio, -1);
    }
    crate::ktest::wait("the host never took the call", || LEND_TOOK.load(Ordering::Acquire))?;
    let verdict = judge();
    LEND_STOP.store(true, Ordering::Release);
    let _ = crate::ktest::until(|| LEND_HOST_DONE.load(Ordering::Acquire));
    verdict
}

#[cfg(feature = "board-io")]
azos_ktest::ktest_late! {
    fn a_lent_priority_reaches_the_host_in_its_own_class() {
        // An RT host at 8, one RT reader at 5.
        lend_scene(8, &[(5, 0)], || {
            lend_holds(5, 0, "an RT reader at 5 did not lift the RT host at 8: the lent number was read in the call task's class")?;
            // The reader is gone: the host is at its own again.
            crate::ktest::wait("the reader never left", || LEND_READER_DONE[0].load(Ordering::Acquire))?;
            if !crate::ktest::until_for(150, || LEND_PRIO.load(Ordering::Acquire) == 8) {
                return Err("the host kept the reader's priority after the reader left");
            }
            Ok(())
        })
    }
}

#[cfg(feature = "board-io")]
azos_ktest::ktest_late! {
    fn a_lent_priority_follows_the_lenders_that_remain() {
        // A fair host at 16; readers at 5 and, 50 ms later, at 10.
        lend_scene(azos_sched::DEFAULT_PRIORITY, &[(5, 0), (10, 50)], || {
            lend_holds(5, 1, "two readers did not lend the host the more urgent of them")?;
            crate::ktest::wait("the first reader never left", || LEND_READER_DONE[0].load(Ordering::Acquire))?;
            lend_holds(10, 1, "the host stayed at the first reader's priority after it left")?;
            crate::ktest::wait("the second reader never left", || LEND_READER_DONE[1].load(Ordering::Acquire))?;
            if !crate::ktest::until_for(150, || LEND_PRIO.load(Ordering::Acquire) == azos_sched::DEFAULT_PRIORITY) {
                return Err("the host kept a lent priority after every reader left");
            }
            Ok(())
        })
    }
}

const CONTAIN_EP: &[u8] = b"kcall.contain";
static CONTAIN_READY: AtomicBool = AtomicBool::new(false);
static CONTAIN_SERVED: AtomicU32 = AtomicU32::new(0);
static CONTAIN_RC: AtomicI64 = AtomicI64::new(NOT_YET);

/// Serves `Buzzer` on [`CONTAIN_EP`] and counts what it took; one call is
/// expected (the observing one), a second is the act call's.
fn contain_server(_: usize) {
    let me = azos_sched::current_task_tid();
    if azos_ipc::endpoint::endpoint_named_cap(me, CapPerms::READ, CONTAIN_EP).is_none() {
        return;
    }
    CONTAIN_READY.store(true, Ordering::Release);
    let mut drv = Counting::default();
    let mut out = SyscallOut::new();
    loop {
        let mut req = MsgDesc { version: azos_abi::ipc_msg::MSG_VERSION, ..MsgDesc::default() };
        let h = dispatch(SYS_IPC_ACCEPT, [&mut req as *mut MsgDesc as u64, 0, 0, 0, 0, 0], &mut out);
        if h < 0 {
            continue;
        }
        let mut rep = MsgDesc::default();
        let _ = BuzzerIdl::dispatch(&mut drv, &req, &mut rep);
        let _ = dispatch(SYS_IPC_REPLY, [h as u64, &rep as *const MsgDesc as u64, 0, 0, 0, 0], &mut out);
        if CONTAIN_SERVED.fetch_add(1, Ordering::AcqRel) + 1 >= 2 {
            return;
        }
    }
}

fn contain_client(_: usize) {
    use kcall::{KernelNamed, Purpose};
    let was = azos_caps::cap::degrade_level();
    azos_caps::cap::degraded_set(true);
    let act = BuzzerClient::new(KernelNamed(CONTAIN_EP, Purpose::Act)).tone(1, 1);
    let served_after_act = CONTAIN_SERVED.load(Ordering::Acquire);
    let observe = BuzzerClient::new(KernelNamed(CONTAIN_EP, Purpose::Observe)).tone(1, 1);
    azos_caps::cap::degrade_level_set(was);
    let rc = if act.is_ok() || served_after_act != 0 {
        -1
    } else if observe != Ok(Out::ok(())) {
        -2
    } else {
        1
    };
    CONTAIN_RC.store(rc, Ordering::Release);
    // Let the server end: one more call, out of containment.
    let _ = BuzzerClient::new(KernelNamed(CONTAIN_EP, Purpose::Act)).tone(1, 1);
}

azos_ktest::ktest_late! {
    fn kernel_named_act_call_is_refused_under_containment() {
        azos_sched::task_create_affinity("kcall-csrv", contain_server, 0, PRIO, -1);
        crate::ktest::wait("the server never claimed its endpoint", || CONTAIN_READY.load(Ordering::Acquire))?;
        azos_sched::task_create_affinity("kcall-ccli", contain_client, 0, PRIO, -1);
        crate::ktest::wait("the caller never returned", || CONTAIN_RC.load(Ordering::Acquire) != NOT_YET)?;
        match CONTAIN_RC.load(Ordering::Acquire) {
            1 => Ok(()),
            -1 => Err("a call by name that acts was made under containment"),
            _ => Err("a call by name that only reads was refused under containment"),
        }
    }
}

#[cfg(feature = "board-io")]
static ATOMIC_READ_RC: AtomicI64 = AtomicI64::new(NOT_YET);

#[cfg(feature = "board-io")]
fn atomic_reader(_: usize) {
    let mut m = MsgDesc { version: azos_abi::ipc_msg::MSG_VERSION, n_words: 1, ..MsgDesc::default() };
    let before = kcall::atomic_refusals();
    let lock = azos_sync::SpinLock::new(());
    let r = {
        let _g = lock.lock();
        crate::powermon::endpoint_call(&mut m)
    };
    let busy = azos_devif::IdlError::Transport(Status::Busy.to_syscall_ret() as isize);
    let rc = if r != Err(busy) {
        -1
    } else if kcall::atomic_refusals().wrapping_sub(before) != 1 {
        -2
    } else {
        1
    };
    ATOMIC_READ_RC.store(rc, Ordering::Release);
}

#[cfg(feature = "board-io")]
azos_ktest::ktest_late! {
    fn a_power_read_under_a_spinlock_is_refused() {
        crate::powermon::start_call_task();
        azos_sched::task_create_affinity("kcall-aread", atomic_reader, 0, PRIO, -1);
        crate::ktest::wait("the reader never returned", || ATOMIC_READ_RC.load(Ordering::Acquire) != NOT_YET)?;
        match ATOMIC_READ_RC.load(Ordering::Acquire) {
            1 => Ok(()),
            -1 => Err("a power read made with a spinlock held was not refused with -EBUSY"),
            _ => Err("the refused power read was not counted as an atomic refusal"),
        }
    }
}
