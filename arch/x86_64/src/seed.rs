// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! RDSEED is conditioned entropy (NIST SP 800-90B/C) and credited 1:1. RDRAND is DRBG output and credited 0. CF=0 is a retry.
//! The mnemonics stay in this `asm!`, so the rest of the crate is not compiled to assume them.

use azos_arch_api::entropy::{self, CpuSeed, Draw, Source};
use core::sync::atomic::{AtomicU8, Ordering};

const NONE: u8 = 0;
const RDSEED: u8 = 1;
const RDRAND: u8 = 2;

static SOURCE: AtomicU8 = AtomicU8::new(NONE);

pub fn select(rdseed: bool, rdrand: bool) -> bool {
    let s = if rdseed { RDSEED } else if rdrand { RDRAND } else { NONE };
    SOURCE.store(s, Ordering::Release);
    s != NONE
}

pub fn fill(out: &mut [u8]) -> CpuSeed {
    let (draw, source): (fn() -> Draw, Source) = match SOURCE.load(Ordering::Acquire) {
        RDSEED => (rdseed, Source::RdSeed),
        RDRAND => (rdrand, Source::RdRand),
        _ => return CpuSeed::NONE,
    };
    let bytes = entropy::fill(out, entropy::RETRIES, draw, core::hint::spin_loop);
    CpuSeed { bytes, source }
}

macro_rules! draw64 {
    ($insn:literal) => {{
        #[cfg(target_arch = "x86_64")]
        {
            let (v, ok): (u64, u8);
            // SAFETY: `select` saw the instruction in CPUID. Writes RFLAGS, so no `preserves_flags`. Not `pure`: each read is new.
            unsafe {
                core::arch::asm!(
                    concat!($insn, " {v}"),
                    "setc {ok}",
                    v = out(reg) v, ok = out(reg_byte) ok,
                    options(nostack, nomem),
                );
            }
            if ok != 0 { Draw::Bytes { word: v, len: 8 } } else { Draw::Retry }
        }
        #[cfg(not(target_arch = "x86_64"))]
        {
            Draw::Dead
        }
    }};
}

fn rdseed() -> Draw {
    draw64!("rdseed")
}

fn rdrand() -> Draw {
    draw64!("rdrand")
}
