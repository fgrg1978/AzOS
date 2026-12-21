// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The decisions of the misfit move that need no kernel state: the run counter of a small CPU, the order of the tick, and the CPUs a misfit may go to.

/// High half names the tracked task (slot + 1), low half counts its ticks on the CPU.
#[inline]
const fn who(cur: usize) -> u64 {
    (cur as u64 + 1) << 32
}

/// The run word after one tick of `cur`, and whether `window` ticks have now been counted.
#[inline]
pub const fn advance(run: u64, cur: usize, window: u32) -> (u64, bool) {
    let w = who(cur);
    let ticks = if run & !0xffff_ffff == w { run as u32 + 1 } else { 1 };
    if ticks < window {
        (w | ticks as u64, false)
    } else {
        (w, true)
    }
}

/// Only the tracked task leaving the CPU of its own accord ends its run; another task's switch, a band task blocking, does not.
#[inline]
pub const fn after_switch(run: u64, cur: usize, voluntary: bool) -> u64 {
    if voluntary && run >> 32 == (cur as u64).wrapping_add(1) {
        0
    } else {
        run
    }
}

/// The count runs before the answer is known, so a tick that a better class takes is counted too.
#[inline]
pub fn tick_yields(better_class: bool, misfit: impl FnOnce() -> bool) -> bool {
    let misfit = misfit();
    better_class || misfit
}

/// Bit `n` of a mask is CPU `n`. The CPUs a misfit on `cpu` may go to, the source among them. None when `cpu` holds reservations or is isolated.
/// A band task ready on `cpu` (`rt` has its bit) does not veto the source.
#[inline]
pub fn eligible(cpu: usize, online: usize, isolated: u64, rt: u64, reserved_here: bool) -> Option<u64> {
    if reserved_here || isolated >> cpu & 1 != 0 {
        return None;
    }
    let mut mask: u64 = 1u64 << cpu;
    for c in 0..online {
        if (isolated | rt) >> c & 1 == 0 {
            mask |= 1u64 << c;
        }
    }
    Some(mask)
}
