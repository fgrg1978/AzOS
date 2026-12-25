// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What KASLR moves besides the image (Kconfig `KASLR_KSTACK`, `KASLR_MODULE`).

use azos_arch::mmu::kaslr;
use azos_crypto::placement::{word, Use};
use azos_mm::kstack;
use azos_records::kprintln;
use core::sync::atomic::{AtomicU64, Ordering};

/// The module pool's word until the pool is made. 0: none.
static MODULE_POOL: AtomicU64 = AtomicU64::new(0);

/// Once, before the first task stack: draws every word and drops the seed. The stacks' word, `None` without a seed.
pub(super) fn draw() -> Option<u64> {
    let seed = kaslr::BOOT_SEED.take()?;
    if azos_limits::KASLR_MODULE {
        MODULE_POOL.store(word(seed, Use::ModulePool), Ordering::Relaxed);
    }
    azos_limits::KASLR_KSTACK.then(|| word(seed, Use::TaskStacks))
}

/// The step is printed where the slide is (Kconfig `KASLR_PRINT_SLIDE`).
pub(super) fn report() {
    let bits = kstack::AREA_STEPS.ilog2();
    if !azos_limits::KASLR_KSTACK {
        return;
    }
    if kaslr::seed_sources() == 0 {
        kprintln!("[KASLR] task stacks at the window's start: no seed");
    } else if azos_limits::KASLR_PRINT_SLIDE {
        kprintln!("[KASLR] task stacks at step {} of {}, {} bits", kstack::area_step_taken(), kstack::AREA_STEPS, bits);
    } else {
        kprintln!("[KASLR] task stacks moved, {} bits", bits);
    }
}

#[cfg_attr(not(feature = "az-kernel"), expect(dead_code, reason = "only the ring-0 module pool asks"))]
pub(crate) fn module_pool() -> Option<u64> {
    Some(MODULE_POOL.swap(0, Ordering::Relaxed)).filter(|&w| w != 0)
}
