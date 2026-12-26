// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

// A caller that declared a budget waits on a ring-3 server while a less urgent real-time task spins on its CPU. The server sleeps inside
// the first call and still answers before the spinner ends, on the caller's CPU at the caller's level. In the second call it never
// stops: the caller's budget ends, the caller is demoted, and the spinner runs.
// Canary `rt-lend-off`: the server never runs in the band. Canary `rt-lend-unpaid`: it keeps the band past the budget.

use azos_abi::syscall_nr::{SYS_IPC_ACCEPT, SYS_IPC_CALL, SYS_IPC_REPLY};
use azos_ktest::skip;
use azos_sched::rt;
use azos_syscall::SyscallOut;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};

use crate::smokes::ipc_endpoint::{client_cap, dispatch, serve, sleep_ms};

const EP: &[u8] = b"rt.lend";
const FAIR_PRIO: u32 = 20;
const LEVEL: u32 = 4;
const LOWER_LEVEL: u32 = 9;
const BUDGET_US: u64 = 60_000;
const PERIOD_US: u64 = 600_000;
/// Longer than every step takes with the lend, and the end of a run without it.
const SPIN_MS: u64 = 1_500;
/// Ten budgets.
const HOG_MS: u64 = 600;

const RAN: u32 = 1;
const REFUSED: u32 = 2;

static SERVER_IDX: AtomicUsize = AtomicUsize::new(usize::MAX);
static SERVER_TID: AtomicU32 = AtomicU32::new(0);
static CALLER_IDX: AtomicUsize = AtomicUsize::new(usize::MAX);
static CALLER: AtomicU32 = AtomicU32::new(0);
static SERVER_ENDED: AtomicBool = AtomicBool::new(false);
static SPINS: AtomicBool = AtomicBool::new(false);
static STOP: AtomicBool = AtomicBool::new(false);
static HOGS: AtomicBool = AtomicBool::new(false);
/// After its sleep the server ran beside the spinner, on the caller's CPU, at the caller's level, with the caller as its payer.
static LENT: AtomicBool = AtomicBool::new(false);
/// The spinner ran while the server had still not answered the second call.
static BOUNDED: AtomicBool = AtomicBool::new(false);

fn after(ms: u64) -> u64 {
    azos_time::now() + ms * (azos_time::TIMER_FREQ / 1000)
}

fn undeclared(idx: usize) -> bool {
    rt::task_declared(idx).is_none()
}

fn server(_: usize) {
    let me = azos_sched::classes::current();
    let tid = azos_sched::current_task_tid();
    let cpu = azos_percpu::nr_cpu_ids() - 1;
    let ready = serve(EP);
    SERVER_TID.store(tid, Ordering::Release);
    SERVER_IDX.store(if ready { me.unwrap_or(usize::MAX) } else { usize::MAX - 1 }, Ordering::Release);
    for hog in [false, true] {
        let mut out = SyscallOut::new();
        let call = dispatch(SYS_IPC_ACCEPT, [0; 6], &mut out);
        if !ready || call < 0 {
            break;
        }
        let caller = CALLER_IDX.load(Ordering::Acquire);
        if hog {
            HOGS.store(true, Ordering::Release);
            let end = after(HOG_MS);
            while !undeclared(caller) && azos_time::now() < end {
                core::hint::spin_loop();
            }
            HOGS.store(false, Ordering::Release);
        } else {
            sleep_ms(2);
            let level = azos_sched::task_priority(tid);
            let paid = me.and_then(rt::ktest_payer) == Some((cpu, caller));
            // percpu-hint: a lent server stays on its payer's CPU, which is what is asked
            let here = azos_sched::smp::current_cpu_id() == cpu;
            // The second call finds it awake, and an idle CPU could have pulled it by then.
            azos_sched::scheduler::ktest_set_pin(tid, cpu as i8);
            LENT.store(SPINS.load(Ordering::Acquire) && level == Some(LEVEL) && paid && here, Ordering::Release);
        }
        dispatch(SYS_IPC_REPLY, [call as u64, 0, 0, 0, 0, 0], &mut out);
    }
    SERVER_ENDED.store(true, Ordering::Release);
}

/// Real-time and undeclared, as a kernel thread may be. It ends on its own, or a CPU without the lend would be lost.
fn spinner(_: usize) {
    SPINS.store(true, Ordering::Release);
    let end = after(SPIN_MS);
    while !STOP.load(Ordering::Acquire) && azos_time::now() < end {
        if HOGS.load(Ordering::Acquire) && undeclared(CALLER_IDX.load(Ordering::Acquire)) {
            BOUNDED.store(true, Ordering::Release);
            break;
        }
        core::hint::spin_loop();
    }
    SPINS.store(false, Ordering::Release);
}

fn caller(cpu: usize) {
    let me = azos_sched::classes::current().unwrap_or(usize::MAX);
    CALLER_IDX.store(me, Ordering::Release);
    let cap = client_cap(EP);
    // A server that is awake on another CPU is lent nothing.
    while !azos_sched::scheduler::ktest_parked(SERVER_TID.load(Ordering::Acquire)) {
        sleep_ms(1);
    }
    let declared = rt::declare_and_enter(me, LEVEL, BUDGET_US, PERIOD_US).is_ok();
    let answer = match cap {
        Some(cap) if declared => {
            azos_sched::task_create_affinity("lend-spin", spinner, 0, LOWER_LEVEL, cpu as i8);
            let mut out = SyscallOut::new();
            for _ in 0..2 {
                dispatch(SYS_IPC_CALL, [cap, 0, 0, 0, 0, 0], &mut out);
            }
            RAN
        }
        _ => REFUSED,
    };
    STOP.store(true, Ordering::Release);
    CALLER.store(answer, Ordering::Release);
}

azos_ktest::ktest_late! {
    fn declared_caller_pays_for_its_server() {
        if !azos_limits::SCHED_CLASS_RT {
            return skip!("needs the real-time class");
        }
        let cpu = azos_percpu::nr_cpu_ids() - 1;
        azos_sched::task_create_affinity("lend-srv", server, 0, FAIR_PRIO, -1);
        crate::ktest::wait("the server never started", || SERVER_IDX.load(Ordering::Acquire) != usize::MAX)?;
        let server = SERVER_IDX.load(Ordering::Acquire);
        if server == usize::MAX - 1 {
            return Err("the server could not claim its endpoint");
        }
        azos_sched::scheduler::ktest_flag_ring3(Some(server));
        azos_sched::task_create_affinity("lend-caller", caller, cpu, FAIR_PRIO, cpu as i8);
        let ended = crate::ktest::wait("the calls were never answered", || CALLER.load(Ordering::Acquire) != 0);
        let gone = if CALLER.load(Ordering::Acquire) == RAN {
            crate::ktest::wait("the server never ended", || SERVER_ENDED.load(Ordering::Acquire))
        } else {
            Ok(())
        };
        azos_sched::scheduler::ktest_flag_ring3(None);
        ended.and(gone)?;
        if CALLER.load(Ordering::Acquire) == REFUSED {
            Err("the caller could not declare its budget or reach the endpoint")
        } else if !LENT.load(Ordering::Acquire) {
            Err("the server did not run at its caller's level and on its CPU after a sleep")
        } else if !BOUNDED.load(Ordering::Acquire) {
            Err("the server kept the band after its caller's budget was spent")
        } else {
            Ok(())
        }
    }
}
