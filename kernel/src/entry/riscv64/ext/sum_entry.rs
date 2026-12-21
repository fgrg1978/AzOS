// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use azos_arch::cpu::{read_sstatus, UserAccess, SSTATUS_SUM};
use azos_arch::trap::{TrapFrame, TRAP_BREAKPOINT};

const NONE: usize = usize::MAX;

static ARMED: AtomicBool = AtomicBool::new(false);
static SEEN: AtomicUsize = AtomicUsize::new(NONE);

/// The `ebreak` the test arms: records the live `sstatus.SUM` the handler runs with and steps over the 4-byte `ebreak`.
pub(crate) fn probe(frame: &mut TrapFrame) -> bool {
    if frame.scause as usize != TRAP_BREAKPOINT || !ARMED.swap(false, Ordering::AcqRel) {
        return false;
    }
    SEEN.store(read_sstatus() & SSTATUS_SUM, Ordering::Release);
    frame.sepc += 4;
    true
}

// A trap taken inside a `UserAccess` window runs its handler with `SUM`
// clear, and the return puts the window back. Canary `rv-sum-entry-canary`
// (trap_entry.S without the clear): this test alone goes not ok.
azos_ktest::ktest_late! {
    fn rv_trap_entry_clears_sum() {
        SEEN.store(NONE, Ordering::Release);
        ARMED.store(true, Ordering::Release);
        let after = {
            let _window = UserAccess::enable();
            // SAFETY: the breakpoint handler above steps over this 4-byte `ebreak`.
            unsafe { core::arch::asm!(".option push", ".option norvc", "ebreak", ".option pop", options(nostack)) };
            read_sstatus() & SSTATUS_SUM
        };
        ARMED.store(false, Ordering::Release);
        match SEEN.load(Ordering::Acquire) {
            NONE => Err("the breakpoint never reached the handler"),
            0 if after == 0 => Err("the return dropped the user-access window"),
            0 => Ok(()),
            _ => Err("a trap taken inside a user-access window ran its handler with SUM set"),
        }
    }
}
