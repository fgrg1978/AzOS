// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

/// Bit `i`: the boot selected extension `i` and this hart runs it. An unselected extension is not probed.
pub fn word(exts: &[(bool, fn() -> bool)]) -> u64 {
    exts.iter().enumerate().fold(0, |w, (i, &(selected, runs))| w | ((selected && runs()) as u64) << i)
}

/// The boot hart's word is the selection: a hart that lacks one of its bits must stay offline.
/// The device tree lists what a hart claims. This runs it, because the boot probed only the boot hart.
#[cfg(target_arch = "riscv64")]
pub fn selected_on_this_hart() -> u64 {
    use crate::{cache, ext, irq::clint, seed, spin, tlb};
    let sstc = clint::timer_select(false) == clint::TimerMode::Sstc;
    word(&[
        (spin::zacas_on(), spin::probe::zacas_works),
        (spin::zawrs_on(), spin::probe::zawrs_works),
        (tlb::svinval_on(), tlb::svinval_probe),
        (cache::zicboz_available(), || cache::probe::cbo_zero_verified(cache::zicboz_block_size())),
        (cache::zicbom_available(), cache::probe::cbo_manage_runs),
        (sstc, clint::stimecmp_probe),
        (ext::ssqosid::available(), || ext::ssqosid::trap_probe().is_some()),
        (ext::senvcfg::available(), ext::senvcfg::trap_probe),
        (ext::hv::probe::available(), ext::hv::probe::trap_probe),
        (seed::available(), || !matches!(seed::read(), azos_arch_api::entropy::Draw::Dead)),
        (true, || crate::mmu::satp::probe_this_hart(false).is_some_and(|m| m >= crate::mmu::satp::active())),
    ])
}
