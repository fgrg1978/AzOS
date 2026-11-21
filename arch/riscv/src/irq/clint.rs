// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! How an S-mode hart programs its timer: SBI `set_timer` or the Sstc
//! `stimecmp` CSR, chosen once at boot. Neither write is CLINT MMIO.
//! Tick rate and the per-hart record live in `azos_time`.

use core::sync::atomic::{AtomicU8, Ordering};

/// SBI `set_timer` or Sstc `stimecmp`, chosen once by [`timer_select`].
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum TimerMode {
    /// SBI `set_timer`: an ecall into the firmware per tick.
    Sbi,
    /// Sstc: a direct write to the `stimecmp` CSR, no trap.
    Sstc,
}

const MODE_UNSET: u8 = 0;
const MODE_SBI: u8 = 1;
const MODE_SSTC: u8 = 2;

/// Selected once by [`timer_select`]. Until then every write goes through SBI,
/// which works on every S-mode platform.
static TIMER_MODE: AtomicU8 = AtomicU8::new(MODE_UNSET);

/// Choose once. `dt_sstc` is `DtbInfo::isa_sstc` (`false` when the build forces SBI).
///
/// Sstc only if the device tree claims it and S-mode can read `stimecmp`.
/// `menvcfg.STCE` and `mcounteren.TM` are M-mode only; with either clear the
/// access is illegal and an S-mode illegal instruction shuts the board down.
/// [`smode_timer::stimecmp_readable`] reads it once under a private trap
/// vector, on the boot hart only. The first call decides.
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

/// The `stimecmp` probe on this hart, outside selection.
/// `-cpu rv64,sstc=off` is the trap path.
pub fn stimecmp_probe() -> bool {
    smode_timer::stimecmp_readable()
}

#[inline(always)]
fn decode(mode: u8) -> TimerMode {
    if mode == MODE_SSTC { TimerMode::Sstc } else { TimerMode::Sbi }
}

mod smode_timer {
    use crate::firmware;

    /// Next interrupt via SBI `set_timer`.
    #[inline(always)]
    pub fn set_timer_sbi(time: u64) {
        firmware::set_timer(time);
    }

    /// Next interrupt via `stimecmp` (CSR 0x14D).
    ///
    /// Numeric: the name assembles only with the Sstc feature, which the kernel targets lack.
    #[inline(always)]
    pub fn set_timer_stimecmp(time: u64) {
        unsafe {
            core::arch::asm!("csrw 0x14d, {}", in(reg) time, options(nostack, preserves_flags));
        }
    }

    // 1 if `stimecmp` reads, 0 if it traps. Private `stvec`, SIE off, both
    // restored. `sret` leaves SIE = SPIE (the trap copied the cleared SIE),
    // so interrupts stay off until label 2 writes the saved bit back.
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

    /// Can S-mode read `stimecmp` on this hart? See `azos_stimecmp_probe`.
    pub fn stimecmp_readable() -> bool {
        unsafe { azos_stimecmp_probe() != 0 }
    }
}

/// Next timer interrupt at absolute `time`, on the calling hart (`_hart` is unused).
///
/// Only `timebase`'s recorded writers (`program`, `arm_if_earlier`): any other
/// write leaves the hart's comparator record wrong, and a blocked task then
/// skips a write it needed.
#[inline(always)]
pub fn set_timer(_hart: u32, time: u64) {
    if TIMER_MODE.load(Ordering::Relaxed) == MODE_SSTC {
        smode_timer::set_timer_stimecmp(time);
    } else {
        smode_timer::set_timer_sbi(time);
    }
}
