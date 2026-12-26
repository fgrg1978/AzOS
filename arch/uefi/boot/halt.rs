// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// Part of both applications: aarch64 and riscv64 give the instruction the same name.

/// Stops this CPU.
fn halt() -> ! {
    loop {
        // SAFETY: waits for an interrupt and touches nothing.
        unsafe { core::arch::asm!("wfi", options(nomem, nostack)) };
    }
}
