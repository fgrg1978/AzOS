// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use core::sync::atomic::{AtomicU32, Ordering};
use azos_arch::firmware::{fwft_get, FWFT_PTE_AD_HW_UPDATING};

/// CPUs whose firmware says the update is off.
static OFF: AtomicU32 = AtomicU32::new(0);

fn check(_: usize) {
    if fwft_get(FWFT_PTE_AD_HW_UPDATING) == Ok(0) {
        OFF.fetch_add(1, Ordering::Relaxed);
    }
}

// The kernel trusts the hardware A/D update only where every hart has it on: a hart without it faults forever on an aged page.
// It can fail only on a machine that lists `svade` and `svadu` (gate row `ktest svade+svadu (rv)`).
// Canary `canary=svadu-token-trust`: the boot reads `svadu` alone, and this is `not ok` there.
azos_ktest::ktest_late! {
    fn rv_hardware_ad_update_is_on_where_trusted() {
        if !azos_arch::mmu::svadu_on() {
            return azos_ktest::skip!("the A/D update is in software");
        }
        OFF.store(0, Ordering::Relaxed);
        for cpu in 0..azos_percpu::nr_cpu_ids() {
            crate::ktest::probe("ktest-svadu", check, cpu, azos_sched::DEFAULT_PRIORITY, cpu as i8)?;
        }
        if OFF.load(Ordering::Relaxed) != 0 {
            return Err("a CPU has the hardware A/D update off while the kernel trusts it");
        }
        Ok(())
    }
}
