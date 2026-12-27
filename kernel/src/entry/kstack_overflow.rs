// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The trap would store its frame in the guard and fault again, so it runs on a stack of its own.

use core::sync::atomic::AtomicUsize;

/// The panic path's own depth is what a task stack of `KERNEL_STACK_SIZE_KB` is sized to hold, never less than 16 KiB.
const OVF: usize = if azos_mm::kstack::SIZE > 16 << 10 { azos_mm::kstack::SIZE } else { 16 << 10 };

/// 0 until `setup` runs; a CPU id past the table or a 0 entry stops the CPU in the trap entry.
#[no_mangle]
pub static AZOS_KSTACK_OVF_TOP: [AtomicUsize; crate::MAX_HARTS] = [const { AtomicUsize::new(0) }; crate::MAX_HARTS];

/// A CPU left without a stack stops the boot: an overflow there would stop it unreported.
pub(crate) fn setup() {
    use azos_arch::{Cpu, ARCH};
    let pages = OVF.div_ceil(1 << azos_limits::PAGE_SHIFT);
    let next_top = || azos_mm::pmm::alloc_contiguous(pages).ok().map(|pa| azos_mm::addr::phys_to_virt(pa.as_usize()) + OVF);
    if let Err(cpu) = azos_arch_api::kstack_slots::provision(&azos_percpu::possible(), &AZOS_KSTACK_OVF_TOP, next_top) {
        azos_records::kerr!("[KSTACK] FATAL: no overflow stack for CPU {}: refusing to boot", cpu);
        ARCH.halt();
    }
}

/// The panic message is a literal: the reset path prints no message with arguments. The numbers go in the note the report prints after it.
#[no_mangle]
pub extern "C" fn azos_kstack_overflow(pc: usize, sp: usize, addr: usize) -> ! {
    use azos_arch::{Cpu, ARCH};
    let slot = azos_mm::kstack::slot_holding(sp + azos_mm::kstack::STRIDE / 2);
    super::say_stack_overflow(slot, pc, sp);
    azos_recovery::panicmsg::OVERFLOW.note(ARCH.hart_id(), pc, sp, slot, addr);
    panic!("kernel stack overflow");
}
