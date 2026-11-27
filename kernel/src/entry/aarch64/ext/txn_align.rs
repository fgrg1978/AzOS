// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! An unaligned exclusive faults with `SCTLR_EL1.A` clear, and one that crosses 16 bytes faults on FEAT_LSE2 too. The trap restarts the task. Active recorder: a `SAFETY_TXN_ROLLBACK` record.
//! Canary `txn-align-route-canary`: the old routing, so the fault is fatal and the run ends with no summary.

use azos_safety_core::txn::{txn_counts, txn_inject_once};

#[repr(C, align(16))]
struct Aligned {
    _bytes: [u8; 32],
}
static TARGET: Aligned = Aligned { _bytes: [0; 32] };

fn misaligned_exclusive() {
    let at = core::ptr::addr_of!(TARGET) as usize + 12;
    // SAFETY: `at` is inside `TARGET`, a static; an exclusive load off its natural alignment takes an Alignment fault before it reads, and the `clrex` only runs (dropping the monitor) if it ever did not.
    unsafe {
        core::arch::asm!("ldxr {v}, [{a}]", "clrex", a = in(reg) at, v = out(reg) _, options(nostack));
    }
}

azos_ktest::ktest_late! {
    fn txn_rolls_back_an_el1_alignment_fault() {
        if !azos_limits::CONTROL_TXN_TICKS {
            return Err("Kconfig CONTROL_TXN_TICKS is off in this build");
        }
        let (aborts, reported, recorded) = txn_counts();
        txn_inject_once(misaligned_exclusive);
        crate::ktest::wait("the control task's alignment fault was not rolled back", || {
            txn_counts().0 > aborts
        })?;
        let beat = azos_safety_core::watchdog::control_heartbeat();
        crate::ktest::wait("the control loop did not run on after the rollback", || {
            azos_safety_core::watchdog::control_heartbeat().wrapping_sub(beat) >= 3
        })?;
        crate::ktest::wait("the restarted control task never reported the rollback", || {
            txn_counts().1 > reported
        })?;
        if azos_actuation::logger::logger_active() && txn_counts().2 == recorded {
            return Err("the flight recorder did not admit the rollback's record");
        }
        Ok(())
    }
}
