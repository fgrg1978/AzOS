// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! FEAT_RNG `RNDRRS` (`S3_3_C2_C4_1`). No data sets NZCV to `0b0100` (Z=1) and returns 0.

use azos_arch_api::entropy::{self, CpuSeed, Source};
use core::sync::atomic::{AtomicBool, Ordering};

static SELECTED: AtomicBool = AtomicBool::new(false);

pub fn select(gated: bool) -> bool {
    SELECTED.store(gated, Ordering::Release);
    gated
}

/// [`CpuSeed::NONE`] when [`select`] did not keep the extension.
pub fn fill(out: &mut [u8]) -> CpuSeed {
    if !SELECTED.load(Ordering::Acquire) {
        return CpuSeed::NONE;
    }
    let bytes = entropy::fill(out, entropy::RETRIES, rndrrs, core::hint::spin_loop);
    CpuSeed { bytes, source: Source::Rndrrs }
}

#[cfg(all(target_arch = "aarch64", target_os = "none"))]
fn rndrrs() -> entropy::Draw {
    let (v, ok): (u64, u64);
    // SAFETY: `select` saw FEAT_RNG, so RNDRRS is readable at EL1. Writes NZCV (no `preserves_flags`); not `pure`, so every call reads anew.
    unsafe {
        core::arch::asm!(
            "mrs {v}, S3_3_C2_C4_1",
            "cset {ok}, ne",
            v = out(reg) v, ok = out(reg) ok,
            options(nostack, nomem),
        );
    }
    if ok != 0 { entropy::Draw::Bytes { word: v, len: 8 } } else { entropy::Draw::Retry }
}

#[cfg(not(all(target_arch = "aarch64", target_os = "none")))]
fn rndrrs() -> entropy::Draw {
    entropy::Draw::Dead
}
