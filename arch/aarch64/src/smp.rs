// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

#[cfg(target_arch = "aarch64")]
use crate::irq::gic;
#[cfg(target_arch = "aarch64")]
use crate::{cpu, firmware, timer};

#[cfg(target_arch = "aarch64")]
pub use firmware::CpuOnOutcome;

/// `context_id` is the logical CPU id. A spin-table CPU leaves through the pen, and `entry_pa` is unused there.
#[cfg(target_arch = "aarch64")]
pub fn start_core(target_mpidr_packed: u64, entry_pa: u64, context_id: u64) -> CpuOnOutcome {
    let hart = context_id as usize;
    if spin_table_parked(hart) {
        // Aff0..Aff2 stay where MPIDR_EL1 has them; Aff3 is packed at [39:32].
        let key = cpu::mpidr_affinity_key(target_mpidr_packed);
        return if spin_table_start(hart, key) { CpuOnOutcome::Success } else { CpuOnOutcome::InvalidParams };
    }
    firmware::cpu_on_checked(target_mpidr_packed, entry_pa, context_id)
}

/// Once, after this PE's MMU and `VBAR_EL1`, before IRQs. Match `GICR_TYPER` affinity. Past `max_frames` is unmapped.
#[cfg(target_arch = "aarch64")]
pub fn secondary_init(max_frames: usize) -> usize {
    // GICv2 and BCM2836 have no redistributor. 0 is not a frame.
    if crate::irq::gicv2::active() || crate::irq::bcm2836::active() {
        gic::init_cpu_interface();
        timer::init_percpu();
        return 0;
    }
    let me = cpu::read_mpidr();
    let rd_base = gic::find_redistributor(me.affinity_key(), max_frames)
        .expect("no GICR frame matches this PE's own MPIDR affinity");
    gic::init_redistributor_at(rd_base);
    gic::init_cpu_interface();
    timer::init_percpu();
    rd_base
}

// Spin-table: write the pen PA while the identity map still covers `cpu-release-addr`. The pen polls with the MMU off.

/// `_aarch64_spin_pen` reads this with the MMU off, so every write is cleaned to the point of coherency.
#[unsafe(no_mangle)]
pub static AZOS_SPIN_GO: [core::sync::atomic::AtomicU64; azos_percpu::NR_CPUS] =
    [const { core::sync::atomic::AtomicU64::new(0) }; azos_percpu::NR_CPUS];

pub const SPIN_GO_VALID: u64 = 1 << 63;

static SPIN_PARKED: [core::sync::atomic::AtomicBool; azos_percpu::NR_CPUS] =
    [const { core::sync::atomic::AtomicBool::new(false) }; azos_percpu::NR_CPUS];

pub const fn spin_go_word(key: u32) -> u64 {
    SPIN_GO_VALID | key as u64
}

/// # Safety
/// `release_pa` is that CPU's `cpu-release-addr`, identity-mapped writable; `pen_pa` is the pen's physical address.
#[cfg(target_arch = "aarch64")]
pub unsafe fn spin_table_release(hart: usize, release_pa: u64, pen_pa: u64) {
    let Some(parked) = SPIN_PARKED.get(hart) else { return };
    unsafe {
        core::ptr::write_volatile(release_pa as *mut u64, pen_pa);
        crate::cache::dcache_clean_and_invalidate(release_pa as usize, 8);
        core::arch::asm!("dsb sy", "sev", options(nostack, preserves_flags));
    }
    parked.store(true, core::sync::atomic::Ordering::Release);
}

pub fn spin_table_parked(hart: usize) -> bool {
    SPIN_PARKED.get(hart).is_some_and(|p| p.load(core::sync::atomic::Ordering::Acquire))
}

/// Publish `AZOS_SECONDARY_SP` first, as for PSCI `CPU_ON`.
#[cfg(target_arch = "aarch64")]
pub fn spin_table_start(hart: usize, key: u32) -> bool {
    let Some(slot) = AZOS_SPIN_GO.get(hart) else { return false };
    slot.store(spin_go_word(key), core::sync::atomic::Ordering::Release);
    unsafe {
        crate::cache::dcache_clean(slot as *const _ as usize, 8);
        core::arch::asm!("dsb sy", "sev", options(nostack, preserves_flags));
    }
    true
}
