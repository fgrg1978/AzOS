// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! riscv64 ring-3 F and D state while three other tasks use theirs: exact when only the timer interrupts the task, and
//! after a yield the task's own value or zero (a call may clobber `f0`-`f31`, never hand over another task's).
//!
//! Canary: the kernel feature `riscv-fp-clean-canary` (a switch takes the registers for unchanged and does not save them).

use crate::*;
use core::sync::atomic::{AtomicU64, Ordering as AO};

/// How long a round computes between writing the registers and reading them: longer than a tick, so some are switched out.
const SPIN_MS: u64 = 12;
const ROUNDS: u64 = 25;
const THREADS: usize = 3;
/// A rounding mode no program starts with.
const FRM: u64 = 1;

/// Register `k` holds `p + k`; the rounding mode is [`FRM`].
fn fill(p: u64) {
    // SAFETY: the floating-point file alone, which this image never uses; the hwcap word promised F and D.
    unsafe {
        core::arch::asm!(
            ".option arch, +d",
            "fsrmi 1",
            "fmv.d.x f0, {p}", "addi {t}, {p}, 1", "fmv.d.x f1, {t}", "addi {t}, {p}, 2", "fmv.d.x f2, {t}",
            "addi {t}, {p}, 3", "fmv.d.x f3, {t}", "addi {t}, {p}, 4", "fmv.d.x f4, {t}", "addi {t}, {p}, 5", "fmv.d.x f5, {t}",
            "addi {t}, {p}, 6", "fmv.d.x f6, {t}", "addi {t}, {p}, 7", "fmv.d.x f7, {t}", "addi {t}, {p}, 8", "fmv.d.x f8, {t}",
            "addi {t}, {p}, 9", "fmv.d.x f9, {t}", "addi {t}, {p}, 10", "fmv.d.x f10, {t}", "addi {t}, {p}, 11", "fmv.d.x f11, {t}",
            "addi {t}, {p}, 12", "fmv.d.x f12, {t}", "addi {t}, {p}, 13", "fmv.d.x f13, {t}", "addi {t}, {p}, 14", "fmv.d.x f14, {t}",
            "addi {t}, {p}, 15", "fmv.d.x f15, {t}", "addi {t}, {p}, 16", "fmv.d.x f16, {t}", "addi {t}, {p}, 17", "fmv.d.x f17, {t}",
            "addi {t}, {p}, 18", "fmv.d.x f18, {t}", "addi {t}, {p}, 19", "fmv.d.x f19, {t}", "addi {t}, {p}, 20", "fmv.d.x f20, {t}",
            "addi {t}, {p}, 21", "fmv.d.x f21, {t}", "addi {t}, {p}, 22", "fmv.d.x f22, {t}", "addi {t}, {p}, 23", "fmv.d.x f23, {t}",
            "addi {t}, {p}, 24", "fmv.d.x f24, {t}", "addi {t}, {p}, 25", "fmv.d.x f25, {t}", "addi {t}, {p}, 26", "fmv.d.x f26, {t}",
            "addi {t}, {p}, 27", "fmv.d.x f27, {t}", "addi {t}, {p}, 28", "fmv.d.x f28, {t}", "addi {t}, {p}, 29", "fmv.d.x f29, {t}",
            "addi {t}, {p}, 30", "fmv.d.x f30, {t}", "addi {t}, {p}, 31", "fmv.d.x f31, {t}",
            p = in(reg) p,
            t = out(reg) _,
            options(nomem, nostack),
        );
    }
}

/// `f0`-`f31` into `out`, and the rounding mode.
fn dump(out: &mut [u64; 32]) -> u64 {
    let frm: u64;
    // SAFETY: `out` holds 32 registers of 8 bytes; the hwcap word promised F and D.
    unsafe {
        core::arch::asm!(
            ".option arch, +d",
            "frrm {frm}",
            "fsd f0, 0({b})", "fsd f1, 8({b})", "fsd f2, 16({b})", "fsd f3, 24({b})",
            "fsd f4, 32({b})", "fsd f5, 40({b})", "fsd f6, 48({b})", "fsd f7, 56({b})",
            "fsd f8, 64({b})", "fsd f9, 72({b})", "fsd f10, 80({b})", "fsd f11, 88({b})",
            "fsd f12, 96({b})", "fsd f13, 104({b})", "fsd f14, 112({b})", "fsd f15, 120({b})",
            "fsd f16, 128({b})", "fsd f17, 136({b})", "fsd f18, 144({b})", "fsd f19, 152({b})",
            "fsd f20, 160({b})", "fsd f21, 168({b})", "fsd f22, 176({b})", "fsd f23, 184({b})",
            "fsd f24, 192({b})", "fsd f25, 200({b})", "fsd f26, 208({b})", "fsd f27, 216({b})",
            "fsd f28, 224({b})", "fsd f29, 232({b})", "fsd f30, 240({b})", "fsd f31, 248({b})",
            frm = out(reg) frm,
            b = in(reg) out.as_mut_ptr(),
            options(nostack),
        );
    }
    frm
}

/// Rounds that lost a register to the timer, and rounds whose yield brought back a value that is not the task's.
fn rounds(seed: u64) -> (u32, u32) {
    let (mut lost, mut foreign) = (0, 0);
    let mut got = [0u64; 32];
    for r in 0..ROUNDS {
        let p = seed ^ (r << 8);
        fill(p);
        let end = sys::vdso_uptime_ms() + SPIN_MS;
        while sys::vdso_uptime_ms() < end {
            core::hint::spin_loop();
        }
        let frm = dump(&mut got);
        lost += u32::from(frm != FRM || !got.iter().zip(p..).all(|(g, want)| *g == want));
        fill(p);
        sys::yield_now();
        let frm = dump(&mut got);
        foreign += u32::from(frm != FRM || !got.iter().zip(p..).all(|(g, want)| *g == want || *g == 0));
    }
    (lost, foreign)
}

static SEEN: [AtomicU64; THREADS] = [const { AtomicU64::new(u64::MAX) }; THREADS];

extern "C" fn worker(_z: u64, _stack: u64, k: u64) -> ! {
    let (lost, foreign) = rounds(0x5F00_0000_0000_0000 | ((k + 1) << 40));
    SEEN[k as usize].store(u64::from(lost) << 32 | u64::from(foreign), AO::Release);
    sys::thread_exit(0)
}

pub(crate) fn check_float_state() {
    if sys::vdso_hwcap() & sys::hwcap::HWCAP_RV_FD == 0 {
        outln(b"[ABITEST] fpr: no F and D in the hwcap word, float checks not run");
        return;
    }
    let mut made = 0;
    for k in 0..THREADS {
        SEEN[k].store(u64::MAX, AO::Release);
        T_CTID[k].store(u32::MAX, AO::Release);
        made += isize::from(t_start(worker, k, k as u64) > 0);
    }
    expect_eq(b"fpr: start three threads that use f0-f31", made, THREADS as isize);
    let (mut lost, mut foreign) = rounds(0x5F00_0000_0000_0000);
    let mut ended = 0;
    for k in 0..THREADS {
        let seen = if t_join(k) { SEEN[k].load(AO::Acquire) } else { u64::MAX };
        if seen != u64::MAX {
            ended += 1;
            lost += (seen >> 32) as u32;
            foreign += seen as u32;
        }
    }
    expect_eq(b"fpr: every thread ran its rounds", ended, THREADS as isize);
    expect_eq(b"fpr: f0-f31 and the rounding mode survive the timer", lost as isize, 0);
    expect_eq(b"fpr: after a yield a register is the task's own or zero", foreign as isize, 0);
}
