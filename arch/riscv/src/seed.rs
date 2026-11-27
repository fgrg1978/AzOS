// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Zkr `seed` (0x015). S-mode sees it only if `mseccfg.SSEED` is set. Otherwise the access is illegal and stops the board. The read is `csrrw` (`csrr` is illegal). Only ES16 (bits 15:0) is entropy.

use azos_arch_api::entropy::{self, CpuSeed, Draw, Source};
use core::sync::atomic::{AtomicBool, Ordering};

static SELECTED: AtomicBool = AtomicBool::new(false);

/// Once, on the boot hart. A trap or `DEAD` refutes `dt_zkr`.
pub fn select(dt_zkr: bool) -> bool {
    let ok = dt_zkr && !matches!(read(), Draw::Dead);
    SELECTED.store(ok, Ordering::Release);
    ok
}

pub fn available() -> bool {
    SELECTED.load(Ordering::Acquire)
}

pub fn fill(out: &mut [u8]) -> CpuSeed {
    if !available() {
        return CpuSeed::NONE;
    }
    let bytes = entropy::fill(out, entropy::RETRIES, read, core::hint::spin_loop);
    CpuSeed { bytes, source: Source::ZkrSeed }
}

/// Trap-safe `csrrw`. A trap is `DEAD`. KASLR calls this before [`select`].
pub(crate) fn read() -> Draw {
    #[cfg(target_arch = "riscv64")]
    {
        // SAFETY: the routine installs its own stvec with interrupts off and restores both. It touches no memory.
        let r = unsafe { azos_zkr_seed_read() };
        if r.ok == 0 { Draw::Dead } else { entropy::rv_seed_decode(r.value as u64) }
    }
    #[cfg(not(target_arch = "riscv64"))]
    {
        Draw::Dead
    }
}

#[repr(C)]
struct SeedRead {
    ok: usize,
    value: usize,
}

// a0 = 1 if read, 0 if trapped. The handler resumes at `2:` so the saved `stvec` is restored.
#[cfg(target_arch = "riscv64")]
core::arch::global_asm!(
    ".pushsection .text.azos_zkr_seed_read, \"ax\"",
    ".globl azos_zkr_seed_read",
    ".p2align 2",
    "azos_zkr_seed_read:",
    "    csrrci t3, sstatus, 2",
    "    csrr   t1, stvec",
    "    la     t0, 1f",
    "    csrw   stvec, t0",
    "    li     a0, 1",
    "    li     a1, 0",
    "    csrrw  a1, 0x015, zero",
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

#[cfg(target_arch = "riscv64")]
unsafe extern "C" {
    fn azos_zkr_seed_read() -> SeedRead;
}
