// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Ring 3's vector state. The first vector instruction with `sstatus.VS` Off traps as an illegal instruction; the
//! task then gets its area and starts with every vector register and CSR zero, whatever the hart held before.

#![cfg(feature = "rvv")]

use azos_arch::cpu::{SSTATUS_VS_INITIAL, SSTATUS_VS_MASK};
use azos_arch::fp;
use azos_arch::trap::TrapFrame;
use azos_arch::{Interrupts, ARCH};

/// The running task's area, allocated on its first need and kept with the slot. `fresh` zeroes it.
pub(crate) fn attach_current(fresh: bool) -> bool {
    let Some((slot, tid)) = azos_sched::scheduler::current_task_slot() else { return false };
    if !fp::has_area(slot) {
        let (bytes, align) = fp::area_layout();
        let Ok(layout) = core::alloc::Layout::from_size_align(bytes, align) else { return false };
        if bytes == 0 {
            return false;
        }
        // SAFETY: `layout` has a non-zero size.
        let area = unsafe { alloc::alloc::alloc_zeroed(layout) };
        if area.is_null() {
            return false;
        }
        // SAFETY: a zeroed allocation of `area_layout`, never freed, for this task's own empty slot.
        unsafe { fp::install(slot, area) };
    }
    let irq = ARCH.disable_all();
    // SAFETY: interrupts off; the task running on this hart.
    let ok = unsafe { fp::claim(slot, tid, fresh) };
    ARCH.restore(irq);
    ok
}

/// The running task's vector half of a switch away (`back` false) and back, with the task still current. Interrupts off
/// from one to the other.
#[cfg(any(feature = "system-suspend", feature = "ktest"))]
pub(crate) fn park_current(back: bool) {
    let Some((slot, tid)) = azos_sched::scheduler::current_task_slot() else { return };
    const NOBODY: (usize, u32) = (usize::MAX, 0);
    let ((old, old_tid), (new, new_tid)) = if back { (NOBODY, (slot, tid)) } else { ((slot, tid), NOBODY) };
    // SAFETY: interrupts off; the slot is the running task's, which no other hart touches.
    unsafe { fp::rvv_ctx_switch(old, old_tid, new, new_tid) };
}

/// Cause 2 from U-mode. `true`: V is on with zeroed registers, retry the instruction.
pub(crate) fn first_use(frame: &mut TrapFrame) -> bool {
    if frame.sstatus as usize & SSTATUS_VS_MASK != 0 {
        return false;
    }
    let Some(insn) = faulting_insn(frame) else { return false };
    if !fp::vinsn::is_vector(insn) || !attach_current(true) {
        return false;
    }
    let irq = ARCH.disable_all();
    // SAFETY: interrupts off; `attach_current` claimed a fresh area for the running task, whose user VS is Off.
    let ok = unsafe { fp::user_first_use() };
    ARCH.restore(irq);
    if ok {
        frame.sstatus = (frame.sstatus as usize & !SSTATUS_VS_MASK | SSTATUS_VS_INITIAL) as _;
    }
    ok
}

/// `stval` holds the instruction where the hart reports it; 0 means it does not, so it is read at `sepc` through the
/// kernel's map, which also reaches an execute-only page.
fn faulting_insn(frame: &TrapFrame) -> Option<u32> {
    if frame.stval != 0 {
        return Some(frame.stval as u32);
    }
    let pt = azos_sched::current_user_pt();
    if pt == 0 {
        return None;
    }
    azos_mm::uaccess::fetch_insn_resident(pt, frame.sepc as usize)
}

// A region's pattern, in the task's heap area, survives a thousand switches; closing the region zeroes the file.
#[cfg(feature = "ktest")]
azos_ktest::ktest_late! {
    fn rv_vector_area_survives_switches() {
        if fp::area_layout().0 == 0 {
            return azos_ktest::skip!("no vector state save on this hart");
        }
        if !attach_current(true) {
            return Err("the running task got no vector area");
        }
        let mut buf = alloc::vec![0u8; 2 * fp::probe_len()];
        {
            let Some(on) = fp::VectorAccess::enable() else { return Err("no region with an area") };
            if !fp::probe_fill_pattern(&on, 0xC3, &mut buf) {
                return Err("the probe buffer is short");
            }
            for _ in 0..1000 {
                azos_sched::task_yield();
            }
            if !fp::probe_check_pattern(&on, 0xC3, &mut buf) {
                return Err("the region's registers changed across a thousand switches");
            }
        }
        if !fp::probe_regs_zero(&mut buf) {
            return Err("the closed region left its registers");
        }
        Ok(())
    }
}
