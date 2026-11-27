// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The trap would store its frame in the guard and fault again, so it runs on a stack of its own.

use core::sync::atomic::{AtomicUsize, Ordering};

/// The panic path's own depth is what a task stack of `KERNEL_STACK_SIZE_KB` is sized to hold, never less than 16 KiB.
const OVF: usize = if azos_mm::kstack::SIZE > 16 << 10 { azos_mm::kstack::SIZE } else { 16 << 10 };

/// 0: no stack yet, and the trap entry stops the CPU where it is.
#[no_mangle]
pub static AZOS_KSTACK_OVF_TOP: [AtomicUsize; crate::MAX_HARTS] = [const { AtomicUsize::new(0) }; crate::MAX_HARTS];

pub(crate) fn setup() {
    let pages = OVF.div_ceil(1 << azos_limits::PAGE_SHIFT);
    for cpu in azos_percpu::possible().iter() {
        if cpu >= crate::MAX_HARTS { continue; }
        match azos_mm::pmm::alloc_contiguous(pages) {
            Ok(pa) => AZOS_KSTACK_OVF_TOP[cpu].store(azos_mm::addr::phys_to_virt(pa.as_usize()) + OVF, Ordering::Release),
            Err(_) => azos_records::kwarn!("[KSTACK] no overflow stack for CPU {}: an overflow there stops it unreported", cpu),
        }
    }
}

#[no_mangle]
pub extern "C" fn azos_kstack_overflow(pc: usize, sp: usize, addr: usize) -> ! {
    panic!("kernel stack overflow: pc {:#x}, sp {:#x} below the stack of slot {}, fault at {:#x}",
           pc, sp, azos_mm::kstack::slot_holding(sp + azos_mm::kstack::STRIDE / 2), addr);
}
