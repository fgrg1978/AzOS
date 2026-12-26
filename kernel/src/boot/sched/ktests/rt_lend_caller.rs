// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

// A declared caller waits on a ring-3 server that never answers and runs on the caller's CPU, at its level, on its budget. The deadline of
// one call passes, and in the other the caller is told to stop: both times the call returns while the server still runs and long before
// the budget ends, so the caller is still declared. A call in which the host stopped the CPU says nothing and is made again.
// Canary `rt-lend-caller-queues`: the caller waits behind the server until its budget is spent.

use azos_abi::error::Status;
use azos_abi::ipc_msg::{MsgDesc, MSG_VERSION};
use azos_abi::syscall_nr::{SYS_IPC_ACCEPT, SYS_IPC_CALL, SYS_IPC_REPLY};
use azos_arch::Interrupts;
use azos_ktest::skip;
use azos_sched::rt;
use azos_sched::rt_core::Refusal;
use azos_sync::SpinLock;
use azos_syscall::SyscallOut;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};

use super::steady::{LentCall, Overtime};
use crate::smokes::ipc_endpoint::{client_cap, dispatch, serve, sleep_ms};

const EP: &[u8] = b"rt.lend.caller";
const FAIR_PRIO: u32 = 20;
const LEVEL: u32 = 4;
/// Four times [`LATE_US`] when the tick is slow: a server that keeps its caller waiting for the whole budget is late at every rate.
const BUDGET_US: u64 = if 4 * LATE_US > 100_000 { 4 * LATE_US } else { 100_000 };
const PERIOD_US: u64 = 10 * BUDGET_US;
/// The server runs for this long before its caller wakes.
const WAIT_MS: u64 = 10;
/// Without the caller the server ends on its own.
const HOG_MS: u64 = 5 * BUDGET_US / 1_000;
/// The server reads the counter every few microseconds: reads farther apart than this mean its CPU was stopped.
const STOPPED_US: u64 = 1_000;
/// The time the server may run on once its caller is due. The interrupt that wakes the caller may be the next tick.
const LATE_US: u64 = 3 * 1_000_000 / azos_limits::SCHED_HZ as u64;
const _: () = assert!(BUDGET_US >= WAIT_MS * 1_000 + 2 * LATE_US, "the canary's overrun would look like a wake in time");
/// Calls made for one way back before the test gives up on the host.
const TRIES: usize = 3;

/// How the caller comes back from a call.
const BY_DEADLINE: usize = 0;
const BY_STOP: usize = 1;

static SERVER_IDX: AtomicUsize = AtomicUsize::new(usize::MAX);
static SERVER_TID: AtomicU32 = AtomicU32::new(0);
static SERVER_GONE: AtomicBool = AtomicBool::new(false);
/// The server is on its way into its wait for a call, or in it.
static ACCEPTS: AtomicBool = AtomicBool::new(false);
static QUIT: AtomicBool = AtomicBool::new(false);
/// The number of the call under way, from 1. The three after it hold the last call of which they are true.
static CALL: AtomicUsize = AtomicUsize::new(0);
static SERVED: AtomicUsize = AtomicUsize::new(0);
/// The server's run in it came to its own end.
static ENDED: AtomicUsize = AtomicUsize::new(0);
static BACK: AtomicUsize = AtomicUsize::new(0);
static SAYS: SpinLock<Option<Result<bool, &'static str>>> = SpinLock::new(None);
/// When the caller is due, in ticks.
static DUE: AtomicU64 = AtomicU64::new(0);
static OVER: Overtime = Overtime::new();

fn us(us: u64) -> u64 {
    azos_time::TIMER_FREQ.saturating_mul(us) / 1_000_000
}

fn last_cpu() -> usize {
    azos_percpu::nr_cpu_ids() - 1
}

fn due_at(at: u64) {
    DUE.store(at, Ordering::Relaxed);
    OVER.due(at);
}

fn server(cpu: usize) {
    let ready = serve(EP);
    SERVER_TID.store(azos_sched::current_task_tid(), Ordering::Release);
    let me = azos_sched::classes::current().filter(|_| ready);
    SERVER_IDX.store(me.unwrap_or(usize::MAX - 1), Ordering::Release);
    while ready && !QUIT.load(Ordering::Acquire) {
        let mut out = SyscallOut::new();
        ACCEPTS.store(true, Ordering::Release);
        let call = dispatch(SYS_IPC_ACCEPT, [0; 6], &mut out);
        ACCEPTS.store(false, Ordering::Release);
        if call < 0 {
            sleep_ms(1);
            continue;
        }
        let this = CALL.load(Ordering::Acquire);
        SERVED.store(this, Ordering::Release);
        let end = azos_time::now() + us(HOG_MS * 1_000);
        let waited_on = || BACK.load(Ordering::Acquire) < this && !QUIT.load(Ordering::Acquire);
        while waited_on() && azos_time::now() < end {
            let irq = azos_arch::ARCH.disable_all();
            let now = azos_time::now();
            OVER.look(now, us(STOPPED_US), azos_time::timer_overdue(cpu, now) != 0);
            azos_arch::ARCH.restore(irq);
            core::hint::spin_loop();
        }
        if waited_on() {
            ENDED.store(this, Ordering::Release);
        }
        dispatch(SYS_IPC_REPLY, [call as u64, 0, 0, 0, 0, 0], &mut out);
    }
    SERVER_GONE.store(true, Ordering::Release);
}

/// More urgent than the caller, so the server does not keep it from the CPU. Tells `caller` to stop once the server has run for a while.
fn stopper(caller: usize) {
    let this = CALL.load(Ordering::Acquire);
    for _ in 0..HOG_MS {
        if SERVED.load(Ordering::Acquire) == this {
            sleep_ms(WAIT_MS);
            if BACK.load(Ordering::Acquire) < this {
                due_at(azos_time::now());
                azos_sched::scheduler::task_stop(caller as u32, true, azos_abi::ushell::StopReason::TEST);
            }
            return;
        }
        sleep_ms(1);
    }
}

fn call(way: usize, cap: u64) -> bool {
    let mut out = SyscallOut::new();
    if way == BY_STOP {
        let me = azos_sched::current_task_tid() as usize;
        azos_sched::task_create_affinity("lend-stop", stopper, me, LEVEL - 1, last_cpu() as i8);
        return dispatch(SYS_IPC_CALL, [cap, 0, 0, 0, 0, 0], &mut out) < 0;
    }
    let at = azos_time::now() + us(WAIT_MS * 1_000);
    let deadline = azos_abi::time::ticks_to_ns(at, azos_time::TIMER_FREQ);
    let mut m = MsgDesc { version: MSG_VERSION, n_words: 1, deadline, ..MsgDesc::default() };
    due_at(at);
    dispatch(SYS_IPC_CALL, [cap, &mut m as *mut MsgDesc as u64, 0, 0, 0, 0], &mut out) == Status::Deadline.to_syscall_ret()
}

/// One call and what it says ([`LentCall::says`]).
fn attempt(way: usize) -> Result<bool, &'static str> {
    let me = azos_sched::classes::current().unwrap_or(usize::MAX);
    let cap = client_cap(EP).ok_or("the caller could not reach the endpoint")?;
    match rt::declare_and_enter(me, LEVEL, BUDGET_US, PERIOD_US) {
        Ok(_) => {}
        // The host stopped the CPU until the budget was gone.
        Err(Refusal::Busy) => return Ok(false),
        Err(_) => return Err("the caller could not declare its budget"),
    }
    let this = CALL.load(Ordering::Acquire);
    // Not due before somebody says when.
    due_at(u64::MAX);
    let as_told = call(way, cap);
    let after = azos_time::now().saturating_sub(DUE.load(Ordering::Relaxed));
    let back = LentCall {
        served: SERVED.load(Ordering::Acquire) == this,
        ended: ENDED.load(Ordering::Acquire) == this,
        demoted: rt::task_declared(me).is_none(),
        as_told,
        wake: OVER.wake(after, us(LATE_US)),
    };
    back.says()
}

fn caller(way: usize) {
    let says = attempt(way);
    BACK.store(CALL.load(Ordering::Acquire), Ordering::Release);
    *SAYS.lock() = Some(says);
}

/// Calls until one says something.
fn comes_back(way: usize, cpu: usize) -> Result<(), &'static str> {
    for _ in 0..TRIES {
        crate::ktest::wait("the server never waited for a call", || {
            ACCEPTS.load(Ordering::Acquire) && azos_sched::scheduler::ktest_parked(SERVER_TID.load(Ordering::Acquire))
        })?;
        *SAYS.lock() = None;
        CALL.fetch_add(1, Ordering::AcqRel);
        azos_sched::task_create_affinity("lend-waits", caller, way, FAIR_PRIO, cpu as i8);
        crate::ktest::wait("the call never returned", || SAYS.lock().is_some())?;
        if SAYS.lock().take().unwrap_or(Ok(false))? {
            return Ok(());
        }
        // What the last caller spent counts until its period ends.
        sleep_ms(PERIOD_US / 1_000);
    }
    skip!("the host stopped the CPU in every call")
}

azos_ktest::ktest_late! {
    fn declared_caller_takes_the_cpu_from_its_server() {
        if !azos_limits::SCHED_CLASS_RT {
            return skip!("needs the real-time class");
        }
        let cpu = last_cpu();
        azos_sched::task_create_affinity("lend-hog", server, cpu, FAIR_PRIO, cpu as i8);
        crate::ktest::wait("the server never started", || SERVER_IDX.load(Ordering::Acquire) != usize::MAX)?;
        let server = SERVER_IDX.load(Ordering::Acquire);
        if server == usize::MAX - 1 {
            return Err("the server could not claim its endpoint");
        }
        azos_sched::scheduler::ktest_flag_ring3(Some(server));
        let found = comes_back(BY_DEADLINE, cpu).and_then(|()| comes_back(BY_STOP, cpu));
        azos_sched::scheduler::ktest_flag_ring3(None);
        QUIT.store(true, Ordering::Release);
        azos_sched::scheduler::task_stop(SERVER_TID.load(Ordering::Acquire), true, azos_abi::ushell::StopReason::TEST);
        let gone = crate::ktest::wait("the server never ended", || SERVER_GONE.load(Ordering::Acquire));
        found.and(gone)
    }
}
