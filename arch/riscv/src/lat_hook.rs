// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Masked-window tracer hooks. Masking is raw `sstatus`: `Interrupts::disable_all` is itself hooked.

use core::panic::Location;

pub use azos_arch_api::lat;
use azos_arch_api::lat::Kind;

use crate::cpu::{read_sstatus, sie_off, sie_restore, SSTATUS_SIE, SSTATUS_SPIE};

#[inline(always)]
pub fn site(loc: &'static Location<'static>) -> usize {
    loc as *const Location<'static> as usize
}

#[inline(always)]
fn now() -> u64 {
    crate::timer::now_ticks()
}

#[inline(always)]
fn hart() -> usize {
    crate::cpu::hart_id()
}

#[inline(never)]
pub fn irq_off(loc: &'static Location<'static>) {
    lat::open(Kind::Irq, hart(), now(), site(loc));
}

#[inline(never)]
pub fn irq_on(loc: &'static Location<'static>) {
    lat::close(Kind::Irq, hart(), now(), site(loc));
}

#[inline]
pub fn irq_restore_at(prev: u64, loc: &'static Location<'static>) {
    if (prev as usize) & SSTATUS_SIE != 0 && read_sstatus() & SSTATUS_SIE == 0 {
        irq_on(loc);
    }
}

/// `SPIE` set: the trap opened a window (hardware cleared `SIE`).
#[inline(never)]
pub fn trap_enter(frame_sstatus: usize, loc: &'static Location<'static>) {
    if frame_sstatus & SSTATUS_SPIE != 0 {
        lat::open(Kind::Irq, hart(), now(), site(loc));
    }
}

#[inline(never)]
pub fn trap_exit(frame_sstatus: usize, loc: &'static Location<'static>) {
    if frame_sstatus & SSTATUS_SPIE != 0 {
        lat::close(Kind::Irq, hart(), now(), site(loc));
    }
}

#[inline(never)]
pub fn irq_exit(loc: &'static Location<'static>) {
    lat::close(Kind::Irq, hart(), now(), site(loc));
}

#[inline(never)]
pub fn preempt_off(loc: &'static Location<'static>) {
    let s = sie_off();
    lat::open(Kind::Preempt, hart(), now(), site(loc));
    sie_restore(s);
}

#[inline(never)]
pub fn preempt_on(loc: &'static Location<'static>) {
    let s = sie_off();
    lat::close(Kind::Preempt, hart(), now(), site(loc));
    sie_restore(s);
}
