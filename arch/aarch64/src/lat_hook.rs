// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! aarch64 hooks of the masked-window tracer (`azos_arch_api::lat`).
//! Masking is raw `DAIF` (`I` set means masked). `SPSR_EL1` bit 7 is that `I`.

use core::panic::Location;

pub use azos_arch_api::lat;
use azos_arch_api::lat::Kind;

use crate::sysregs::{read_daif, write_daif, DAIF_I};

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

/// Still masked: the close is recorded before the unmask.
#[inline(never)]
pub fn irq_on(loc: &'static Location<'static>) {
    lat::close(Kind::Irq, hart(), now(), site(loc));
}

#[inline]
pub fn irq_restore_at(prev: u64, loc: &'static Location<'static>) {
    if prev & DAIF_I == 0 && read_daif() & DAIF_I != 0 {
        irq_on(loc);
    }
}

/// `spsr` is `SPSR_EL1`. `I` clear means the interrupted context had IRQs on.
#[inline(never)]
pub fn trap_enter(spsr: u64, loc: &'static Location<'static>) {
    if spsr & DAIF_I == 0 {
        lat::open(Kind::Irq, hart(), now(), site(loc));
    }
}

#[inline(never)]
pub fn trap_exit(spsr: u64, loc: &'static Location<'static>) {
    if spsr & DAIF_I == 0 {
        lat::close(Kind::Irq, hart(), now(), site(loc));
    }
}

/// An IRQ is taken only with IRQs unmasked, so this `eret` always re-enables.
#[inline(never)]
pub fn irq_exit(loc: &'static Location<'static>) {
    lat::close(Kind::Irq, hart(), now(), site(loc));
}

#[inline(never)]
pub fn preempt_off(loc: &'static Location<'static>) {
    let d = read_daif();
    write_daif(d | DAIF_I);
    lat::open(Kind::Preempt, hart(), now(), site(loc));
    write_daif(d);
}

/// `loc` is where the guard that ends this window was taken.
#[inline(never)]
pub fn preempt_on(loc: &'static Location<'static>) {
    let d = read_daif();
    write_daif(d | DAIF_I);
    lat::close(Kind::Preempt, hart(), now(), site(loc));
    write_daif(d);
}
