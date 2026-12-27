// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Barrier asm: store 1 before `csrrci sstatus` / `msr DAIF`, store 2 after; `irq-nomem-canary` lets LLVM drop the first store or move both (`irq order` rows, llvm-objdump).

use azos_arch::ARCH;
use azos_arch_api::Interrupts;

#[inline(never)]
#[unsafe(no_mangle)]
pub extern "C" fn azos_irq_order_probe(p: *mut u64) {
    unsafe {
        p.write(1);
        let t = ARCH.disable_all();
        p.write(2);
        ARCH.restore(t);
    }
}

#[used]
static KEEP: extern "C" fn(*mut u64) = azos_irq_order_probe;
