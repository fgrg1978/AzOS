// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Masked-window tracer hooks (`azos_arch_api::lat`), `lat-trace` only.
//!
//! Each hook reads `tp` and `time` itself. Masking here is raw `sstatus`,
//! never `Interrupts::disable_all`: that path is hooked.

use core::panic::Location;

/// ISA-neutral bookkeeping.
pub use azos_arch_api::lat;
use azos_arch_api::lat::Kind;

use crate::cpu::{read_sstatus, write_sstatus, SSTATUS_SIE, SSTATUS_SPIE};

/// Site value stored for a `Location`.
#[inline(always)]
pub fn site(loc: &'static Location<'static>) -> usize {
    loc as *const Location<'static> as usize
}

#[inline(always)]
fn now() -> u64 {
    crate::cpu::now_ticks()
}

#[inline(always)]
fn hart() -> usize {
    crate::cpu::hart_id()
}

/// Interrupts went from enabled to masked at `loc`.
#[inline(never)]
pub fn irq_off(loc: &'static Location<'static>) {
    lat::open(Kind::Irq, hart(), now(), site(loc));
}

/// About to unmask at `loc`. Called while still masked.
#[inline(never)]
pub fn irq_on(loc: &'static Location<'static>) {
    lat::close(Kind::Irq, hart(), now(), site(loc));
}

/// `restore(prev)` from a guard taken at `loc`: close if it re-enables.
#[inline]
pub fn irq_restore_at(prev: u64, loc: &'static Location<'static>) {
    if (prev as usize) & SSTATUS_SIE != 0 && read_sstatus() & SSTATUS_SIE == 0 {
        irq_on(loc);
    }
}

/// Trap entry. `SPIE` set means the trap opened a window (hardware cleared `SIE`).
#[inline(never)]
pub fn trap_enter(frame_sstatus: usize, loc: &'static Location<'static>) {
    if frame_sstatus & SSTATUS_SPIE != 0 {
        lat::open(Kind::Irq, hart(), now(), site(loc));
    }
}

/// Trap exit. If the target runs with interrupts on, the window ends here.
#[inline(never)]
pub fn trap_exit(frame_sstatus: usize, loc: &'static Location<'static>) {
    if frame_sstatus & SSTATUS_SPIE != 0 {
        lat::close(Kind::Irq, hart(), now(), site(loc));
    }
}

/// Interrupt return (`trap_resched`): always re-enables.
#[inline(never)]
pub fn irq_exit(loc: &'static Location<'static>) {
    lat::close(Kind::Irq, hart(), now(), site(loc));
}

/// Preemption went from enabled to disabled at `loc`.
#[inline(never)]
pub fn preempt_off(loc: &'static Location<'static>) {
    let s = read_sstatus();
    write_sstatus(s & !SSTATUS_SIE);
    lat::open(Kind::Preempt, hart(), now(), site(loc));
    write_sstatus((read_sstatus() & !SSTATUS_SIE) | (s & SSTATUS_SIE));
}

/// Preemption went from disabled to enabled; the guard was taken at `loc`.
#[inline(never)]
pub fn preempt_on(loc: &'static Location<'static>) {
    let s = read_sstatus();
    write_sstatus(s & !SSTATUS_SIE);
    lat::close(Kind::Preempt, hart(), now(), site(loc));
    write_sstatus((read_sstatus() & !SSTATUS_SIE) | (s & SSTATUS_SIE));
}
