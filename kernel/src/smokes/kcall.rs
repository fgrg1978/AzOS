// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The kernel as a caller of an endpoint a task serves. Kernel tasks use `azos_syscall::kcall`.
//!
//! Canary `kcall-atomic-canary`: the guard is skipped, `not ok`.
//! The same canary skips the guard on a power read made with a spinlock held: `not ok`.
//! Runtime canary `kcall-contain-skip`: the act call is made, `not ok`.
//! Runtime canary `powermon-mint`: the call mints one, `not ok`.
//! Runtime canaries `powermon-unbounded` (the read waits for the answer) and `call-no-lend` (the reader lends nothing): `not ok`.
//! A call whose lend edge the graph refuses answers `Busy` with nothing posted.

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

pub(super) fn dispatch(num: u64, a: [u64; 6], out: &mut SyscallOut) -> i64 {
    let regs = azos_sched::UserRegs::default();
    azos_syscall::syscall_dispatch_out(num, a[0], a[1], a[2], a[3], a[4], a[5], 0, 0, &regs, out)
}

/// Counts tones and alerts. `alert` fails, so the outcome code has something to carry.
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
    // One capability per task. A second mint of the same endpoint is a bug.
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
        // The endpoint arm is counted by the server. The direct arm is a local driver and sends no message.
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
    // Nobody serves the endpoint, so this fails for that reason (-1), not because the caller may not block.
    let free = kcall::call(h, &mut m).err();
    GUARD_RC[0].store(free.unwrap_or(0), Ordering::Release);
    let lock = azos_sync::SpinLock::new(());
    let under_lock = {
        let _g = lock.lock();
        kcall::call(h, &mut m).err()
    };
    GUARD_RC[1].store(under_lock.unwrap_or(0), Ordering::Release);
    // `cap_store::with_table` holds the capability table's lock across the closure.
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
/// Call-task priority when the host took the call, halfway through the budget, and after the read.
/// Halfway is 0 when the read had already ended and the sample was skipped.
#[cfg(feature = "board-io")]
static HUNG_PRIO: [AtomicU32; 3] = [const { AtomicU32::new(0) }; 3];
/// The host's own priority while it holds the call, and the deadline the call carried to it.
#[cfg(feature = "board-io")]
static HUNG_SERVER: [AtomicU32; 3] = [const { AtomicU32::new(0) }; 3];
/// When the read began, in timebase ticks, and how many ms later the host took the call.
#[cfg(feature = "board-io")]
static HUNG_T0: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
#[cfg(feature = "board-io")]
static HUNG_TAKE_MS: AtomicU32 = AtomicU32::new(0);
#[cfg(feature = "board-io")]
static HUNG_TAKEN_WAITING: AtomicBool = AtomicBool::new(false);

/// Answers nothing until the read has ended (or 3 s, so a canary boot does not keep the call task stuck).
#[cfg(feature = "board-io")]
fn hung_host(_: usize) {
    let me = azos_sched::current_task_tid();
    let name = azos_devif::powermon::ENDPOINT_NAME.as_bytes();
    if azos_ipc::endpoint::endpoint_named_cap(me, CapPerms::READ, name).is_none() {
        return;
    }
    // A host that already serves the endpoint would answer the read. This test has to be the one serving it.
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
    // The lend is already in force here and holds while the read waits, however late the accept was.
    HUNG_PRIO[0].store(prio(), Ordering::Release);
    HUNG_TAKEN_WAITING.store(waiting(), Ordering::Release);
    let t0 = HUNG_T0.load(Ordering::Acquire);
    let took = azos_time::now().saturating_sub(t0) * 1000 / azos_time::freq();
    HUNG_TAKE_MS.store(took.min(u64::from(u32::MAX)) as u32, Ordering::Release);
    HUNG_TOOK.store(true, Ordering::Release);
    let _ = crate::ktest::until_for(azos_limits::PROXY_REPLY_TIMEOUT_MS / 2, || !waiting());
    let mid = prio();
    if waiting() {
        HUNG_PRIO[1].store(mid, Ordering::Release);
    }
    let _ = crate::ktest::until_for(3_000, || !waiting());
    HUNG_PRIO[2].store(prio(), Ordering::Release);
    // The reader has left, so the lent priority is back and the host is at its own.
    HUNG_SERVER[2].store(azos_sched::task_priority(me).unwrap_or(u32::MAX), Ordering::Release);
    let rep = MsgDesc { version: azos_abi::ipc_msg::MSG_VERSION, ..MsgDesc::default() };
    let _ = dispatch(SYS_IPC_REPLY, [h as u64, &rep as *const MsgDesc as u64, 0, 0, 0, 0], &mut out);
}

#[cfg(feature = "board-io")]
fn hung_reader(_: usize) {
    use azos_time::{freq, now};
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
        azos_records::kprintln!("# hung host: took the call {} ms into the read, the call task at {} then and {} halfway (0: the read had ended)",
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
        azos_records::kprintln!("# hung host: the host held the call at priority {} (reader {}, its own {})",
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

// The wait graph carries a lent priority on to the host the call task waits on.
// RT host 8, reader 5: the host runs at 5, in RT, not in the call task's fair class.
// Fair host 16, readers 5 then 10: at 5, then at 10 once the first is gone and the second still waits.
// Canary `call-no-lend` lends nothing.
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

/// The host reaches `want` within the bound, and reader `still` has not left yet.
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
        lend_scene(8, &[(5, 0)], || {
            lend_holds(5, 0, "an RT reader at 5 did not lift the RT host at 8: the lent number was read in the call task's class")?;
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

/// One observing call is expected. A second means the act call was served.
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

static GONE: crate::call_task::CallTask<1, false, false> = crate::call_task::CallTask::new("kcall-gone", |_, _| Ok(()), |_, _| {});
static GONE_RC: AtomicI64 = AtomicI64::new(NOT_YET);

fn gone_reader(_: usize) {
    let mut m = MsgDesc { version: azos_abi::ipc_msg::MSG_VERSION, n_words: 1, ..MsgDesc::default() };
    let busy = GONE.call(None, &mut m, 50) == Err(azos_devif::call_slot::BUSY);
    GONE_RC.store(busy as i64, Ordering::Release);
}

azos_ktest::ktest_late! {
    fn a_refused_edge_is_busy() {
        GONE.forge_tid(u32::MAX);
        azos_sched::task_create_affinity("kcall-gonerd", gone_reader, 0, 5, -1);
        crate::ktest::wait("the reader never returned", || GONE_RC.load(Ordering::Acquire) != NOT_YET)?;
        if GONE_RC.load(Ordering::Acquire) != 1 {
            return Err("a call whose lend edge the graph refused did not answer Busy");
        }
        if GONE.has_posted() {
            return Err("a refused lend edge left the request posted");
        }
        Ok(())
    }
}
