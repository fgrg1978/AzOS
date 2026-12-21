// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Reads the host stack below the stack pointer after a call: paint a window, run the call, look for what it left.
//! Host frames, not a kernel image's; a register copy is not seen. Included by the stack tests with
//! `#[path = "common/stack_probe.rs"] mod stack_probe;`.

#![expect(dead_code, reason = "each stack test uses a subset of the probe")]

use std::hint::black_box;

pub const WINDOW: usize = 16 * 1024;
/// Leaves the ABI red zone and room for the probe functions' own frames.
pub const GAP: usize = 256;
pub const PAINT: u8 = 0xcc;

#[inline(always)]
pub fn sp() -> usize {
    let sp: usize;
    // SAFETY: reads the stack pointer register, nothing else.
    #[cfg(target_arch = "aarch64")]
    unsafe {
        core::arch::asm!("mov {}, sp", out(reg) sp, options(nomem, nostack))
    };
    #[cfg(target_arch = "x86_64")]
    unsafe {
        core::arch::asm!("mov {}, rsp", out(reg) sp, options(nomem, nostack))
    };
    #[cfg(target_arch = "riscv64")]
    unsafe {
        core::arch::asm!("mv {}, sp", out(reg) sp, options(nomem, nostack))
    };
    sp
}

#[inline(always)]
pub fn window_top(sp: usize) -> usize {
    sp - GAP
}

#[inline(never)]
pub fn paint() {
    let top = window_top(sp());
    for a in top - WINDOW..top {
        // SAFETY: below the stack pointer, inside the thread's stack mapping (far larger than WINDOW).
        unsafe { (a as *mut u8).write_volatile(PAINT) };
    }
}

/// Bytes between the caller's frame and the deepest byte a call changed.
#[inline(never)]
pub fn depth() -> usize {
    let top = window_top(sp());
    let mut lowest = top;
    for a in top - WINDOW..top {
        // SAFETY: as in `paint`.
        if unsafe { (a as *const u8).read_volatile() } != PAINT {
            lowest = a;
            break;
        }
    }
    top - lowest
}

/// Whether `len` equal bytes `b` in a row are in the window.
#[inline(never)]
pub fn has_run(b: u8, len: usize) -> bool {
    let top = window_top(sp());
    let mut run = 0;
    for a in top - WINDOW..top {
        // SAFETY: as in `paint`.
        run = if unsafe { (a as *const u8).read_volatile() } == b { run + 1 } else { 0 };
        if run == len {
            return true;
        }
    }
    false
}

/// How many aligned 4-byte words in the window are `b` repeated: a key split across spills still counts.
#[inline(never)]
pub fn words(b: u8) -> usize {
    let top = window_top(sp());
    let want = u32::from_ne_bytes([b; 4]);
    (top - WINDOW..top)
        .step_by(4)
        // SAFETY: as in `paint`; the window is 4-aligned (sp is 16-aligned, GAP and WINDOW are multiples of 4).
        .filter(|a| unsafe { (*a as *const u32).read_volatile() } == want)
        .count()
}

/// Runs `f` far enough below the caller that its frames sit inside the painted window, not in the top
/// `GAP` bytes the probe functions use themselves.
#[inline(never)]
pub fn below<R>(f: impl FnOnce() -> R) -> R {
    let pad = [0u8; 1024];
    black_box(&pad);
    f()
}
