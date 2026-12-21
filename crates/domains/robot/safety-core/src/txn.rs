// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `txn_try_rollback` is `#[inline]` across the crate (`lto = false`). Trap entries call it on the fault they decode as recoverable.

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};

pub use crate::txn_rule::MAX_TXN_RESTARTS;
use crate::txn_rule::{may_roll_back, Fault};

// The checkpoint belongs to the armed task, not the CPU. Other tasks run between ticks.
// riscv64 misaligned load/store, or aarch64's EL1 alignment fault (a data abort, decoded before the page-fault policy). Not an ecall or a page fault. x86_64 ring 0 never raises #AC.

static ARMED_TID: AtomicU32 = AtomicU32::new(0);
static TXN_SP: AtomicUsize = AtomicUsize::new(0);
static TXN_PC: AtomicUsize = AtomicUsize::new(0);
static TXN_ABORTS: AtomicU32 = AtomicU32::new(0);
/// Set in the trap, taken by the restarted `txn_arm`. The trap does not log: any CPU, and the logger locks are unknown.
static TXN_RESTART_PENDING: AtomicBool = AtomicBool::new(false);
static TXN_REPORTED: AtomicU32 = AtomicU32::new(0);
static TXN_RECORDED: AtomicU32 = AtomicU32::new(0);

/// Restarts since the last completed tick. Disarming on rollback does not stop a fault that re-arms at entry, so `MAX_TXN_RESTARTS` ends the loop.
static TXN_RESTART_STREAK: AtomicU32 = AtomicU32::new(0);

/// Arm `(sp, pc)` for this task. A pending restart is reported here, including the `SAFETY_TXN_ROLLBACK` record (task context, no lock held).
pub(crate) fn txn_arm(sp: usize, pc: usize) {
    if !azos_limits::CONTROL_TXN_TICKS {
        return;
    }
    if TXN_RESTART_PENDING.swap(false, Ordering::Acquire) {
        let aborts = TXN_ABORTS.load(Ordering::Relaxed);
        azos_records::kwarn!(
            "[TXN] control task restarted at its entry after a rolled-back fault ({} so far)", aborts);
        let admitted = azos_actuation::logger::log_safety_violation_admitted(
            azos_actuation::logger::SAFETY_TXN_ROLLBACK, 0, aborts);
        TXN_REPORTED.fetch_add(1, Ordering::Relaxed);
        if admitted {
            TXN_RECORDED.fetch_add(1, Ordering::Release);
        }
    }
    TXN_SP.store(sp, Ordering::Relaxed);
    TXN_PC.store(pc, Ordering::Relaxed);
    // Stored after the restart point, so a fault that sees the task armed also sees where.
    ARMED_TID.store(azos_sched::current_task_tid(), Ordering::Release);
}

/// `(rollbacks, restarts reported, records admitted)`. Admitted stays zero while the recorder is inactive.
pub fn txn_counts() -> (u32, u32, u32) {
    (TXN_ABORTS.load(Ordering::Acquire), TXN_REPORTED.load(Ordering::Acquire),
     TXN_RECORDED.load(Ordering::Acquire))
}

/// Whitelisted fault in the armed task: safe-stop, disarm, return the entry `(sp, pc)`. `None` leaves the caller's policy.
/// Destructors on the abandoned stack never run. The tick holds `TICK_STATE` and `PID_CONTROLLERS`, so this stays safe only while that body does no raw unaligned access and the whitelist stays misaligned load/store, not illegal-instr or page faults.
#[inline]
pub fn txn_try_rollback(recoverable: bool) -> Option<(usize, usize)> {
    if !azos_limits::CONTROL_TXN_TICKS || !recoverable {
        return None;
    }
    let fault = Fault {
        recoverable,
        armed_tid: ARMED_TID.load(Ordering::Acquire),
        current_tid: azos_sched::current_task_tid(),
        streak: TXN_RESTART_STREAK.load(Ordering::Relaxed),
    };
    if !may_roll_back(fault) {
        return None;
    }
    ARMED_TID.store(0, Ordering::Relaxed);
    TXN_RESTART_STREAK.fetch_add(1, Ordering::Relaxed);
    TXN_ABORTS.fetch_add(1, Ordering::Release);
    TXN_RESTART_PENDING.store(true, Ordering::Release);
    // Clears the command the task will read. A duty already in the PWM peripheral stays until rt_motor's next tick (≤1 ms).
    // A latch, not a publish: trap context on any CPU, and the one-slot log has one writer.
    azos_robot::motor_cmd_zero();
    // Entry SP, not the SP at the fault. The prologue has to run once per restart, or the stack grows a frame each time.
    Some((TXN_SP.load(Ordering::Relaxed), TXN_PC.load(Ordering::Relaxed)))
}

#[inline]
pub(crate) fn txn_note_tick_complete() {
    if !azos_limits::CONTROL_TXN_TICKS {
        return;
    }
    if TXN_RESTART_STREAK.load(Ordering::Relaxed) != 0 {
        TXN_RESTART_STREAK.store(0, Ordering::Relaxed);
    }
}

#[cfg(feature = "ktest")]
static INJECT: azos_sync::SpinLock<Option<fn()>> = azos_sync::SpinLock::new(None);
#[cfg(feature = "ktest")]
static INJECT_ARMED: AtomicBool = AtomicBool::new(false);

#[cfg(feature = "ktest")]
pub fn txn_inject_once(fault: fn()) {
    *INJECT.lock() = Some(fault);
    INJECT_ARMED.store(true, Ordering::Release);
}

/// ktest: run the injected fault. The lock is dropped first, so the fault is outside it.
#[cfg(feature = "ktest")]
pub(crate) fn txn_take_injected() {
    if INJECT_ARMED.swap(false, Ordering::Acquire) {
        let fault = INJECT.lock().take();
        if let Some(fault) = fault {
            fault();
        }
    }
}
