// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! S-mode timer: SBI `set_timer` or Sstc `stimecmp`, chosen once. Neither write is CLINT MMIO.

use core::sync::atomic::{AtomicU8, Ordering};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum TimerMode {
    /// SBI `set_timer`: an ecall per tick.
    Sbi,
    /// Sstc: `stimecmp` CSR, no trap.
    Sstc,
}

const MODE_UNSET: u8 = 0;
const MODE_SBI: u8 = 1;
const MODE_SSTC: u8 = 2;

/// Until [`timer_select`], every write goes through SBI.
static TIMER_MODE: AtomicU8 = AtomicU8::new(MODE_UNSET);

/// Choose once. Sstc only if the device tree claims it and S-mode can read `stimecmp`.
///
/// `menvcfg.STCE` and `mcounteren.TM` are M-mode. If either is clear, the
/// read is illegal and the board shuts down. The probe runs under a private
/// trap vector.
pub fn timer_select(dt_sstc: bool) -> TimerMode {
    let current = TIMER_MODE.load(Ordering::Acquire);
    if current != MODE_UNSET {
        return decode(current);
    }
    let want = if dt_sstc && smode_timer::stimecmp_readable() { MODE_SSTC } else { MODE_SBI };
    match TIMER_MODE.compare_exchange(MODE_UNSET, want, Ordering::AcqRel, Ordering::Acquire) {
        Ok(_) => decode(want),
        Err(already) => decode(already),
    }
}

pub fn stimecmp_probe() -> bool {
    smode_timer::stimecmp_readable()
}

#[inline(always)]
fn decode(mode: u8) -> TimerMode {
    if mode == MODE_SSTC { TimerMode::Sstc } else { TimerMode::Sbi }
}

mod smode_timer {
    use crate::firmware;

    #[inline(always)]
    pub fn set_timer_sbi(time: u64) {
        firmware::set_timer(time);
    }

    /// CSR 0x14D. The assembler name exists only with the Sstc feature, and
    /// these targets are built without it.
    #[inline(always)]
    pub fn set_timer_stimecmp(time: u64) {
        unsafe {
            core::arch::asm!("csrw 0x14d, {}", in(reg) time, options(nostack, preserves_flags));
        }
    }

    // Private `stvec`, SIE off. `sret` leaves SIE = SPIE, so label 2 writes the saved bit back.
    core::arch::global_asm!(
        ".pushsection .text.azos_stimecmp_probe, \"ax\"",
        ".globl azos_stimecmp_probe",
        ".p2align 2",
        "azos_stimecmp_probe:",
        "    csrrci t3, sstatus, 2",
        "    csrr   t1, stvec",
        "    la     t0, 1f",
        "    csrw   stvec, t0",
        "    li     a0, 1",
        "    csrr   t2, 0x14d",
        "2:",
        "    csrw   stvec, t1",
        "    andi   t3, t3, 2",
        "    csrs   sstatus, t3",
        "    ret",
        ".p2align 2",
        "1:",
        "    li     a0, 0",
        "    la     t0, 2b",
        "    csrw   sepc, t0",
        "    sret",
        ".popsection",
    );

    unsafe extern "C" {
        fn azos_stimecmp_probe() -> usize;
    }

    pub fn stimecmp_readable() -> bool {
        unsafe { azos_stimecmp_probe() != 0 }
    }
}

/// Next interrupt when this hart's `time` CSR reaches `time`. `_hart` is unused.
///
/// Only `timebase`'s recorded writers call this. Another write leaves the
/// comparator record wrong.
#[inline(always)]
pub fn set_timer(_hart: u32, time: u64) {
    if TIMER_MODE.load(Ordering::Relaxed) == MODE_SSTC {
        smode_timer::set_timer_stimecmp(time);
    } else {
        smode_timer::set_timer_sbi(time);
    }
}
