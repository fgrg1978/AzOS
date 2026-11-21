// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! SMP bring-up: the primary starts a secondary, and the secondary finishes
//! its own per-PE init (redistributor, CPU interface, timer).

#[cfg(target_arch = "aarch64")]
use crate::irq::gic;
#[cfg(target_arch = "aarch64")]
use crate::{cpu, firmware, timer};

#[cfg(target_arch = "aarch64")]
pub use firmware::CpuOnOutcome;

/// Start the PE at MPIDR affinity `target_affinity` at `entry_pa`, with
/// `context_id` in x0. The kernel passes its logical CPU id, not a stack
/// pointer: the asm entry indexes its own stack table, and there is no
/// range check on an address handed in from this side.
///
/// A CPU parked in a spin table is released from the kernel pen instead
/// ([`spin_table_start`]). `context_id` is that pen slot, and `entry_pa` is
/// unused: the pen has one exit, `_aarch64_secondary_entry`.
#[cfg(target_arch = "aarch64")]
pub fn start_core(target_mpidr_packed: u64, entry_pa: u64, context_id: u64) -> CpuOnOutcome {
    let hart = context_id as usize;
    if spin_table_parked(hart) {
        // PSCI packing keeps Aff0..Aff2 where MPIDR_EL1 has them and Aff3
        // at [39:32]: the affinity key of the raw-MPIDR shape.
        let key = cpu::mpidr_affinity_key(target_mpidr_packed);
        return if spin_table_start(hart, key) { CpuOnOutcome::Success } else { CpuOnOutcome::InvalidParams };
    }
    firmware::cpu_on_checked(target_mpidr_packed, entry_pa, context_id)
}

/// This PE's per-PE bring-up. Once, after its MMU and `VBAR_EL1` are set
/// and before IRQs are unmasked.
///
/// Walks `GICR_TYPER` for this PE's affinity (frame index is not the core
/// index). `max_frames` is how many frames are MMIO-mapped; past that is
/// unmapped. Returns `RD_base` for `gic::enable_ppi_at` (0 under GICv2,
/// which has no such frame).
///
/// # Panics
/// Debug builds, if no frame matches this PE's MPIDR: SGI/PPI would stay
/// masked with the layout (`GICR_BASE`, contiguous frames) wrong.
#[cfg(target_arch = "aarch64")]
pub fn secondary_init(max_frames: usize) -> usize {
    // GICv2 and the BCM2836 pair have no redistributor: the CPU interface
    // and banked SGI/PPI registers are this PE's. 0 is not a frame.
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

// `enable-method = "spin-table"` (Pi 3): firmware parks each secondary on
// its `cpu-release-addr`. A non-zero word is the jump target, MMU off, no
// argument. The boot CPU writes the pen PA (`_aarch64_spin_pen`) while the
// bootstrap identity map still covers that word (RAM page 0, later the null
// guard). The pen polls [`AZOS_SPIN_GO`] with the MMU off; [`spin_table_start`]
// publishes the affinity and the CPU enters `_aarch64_secondary_entry` with
// its logical id in x0, as PSCI `CPU_ON` does.

/// Pen slot for a logical CPU: its MPIDR affinity key with [`SPIN_GO_VALID`]
/// set, 0 while it must wait. `_aarch64_spin_pen` reads it with the MMU off,
/// so every write is cleaned to the point of coherency.
#[unsafe(no_mangle)]
pub static AZOS_SPIN_GO: [core::sync::atomic::AtomicU64; azos_percpu::NR_CPUS] =
    [const { core::sync::atomic::AtomicU64::new(0) }; azos_percpu::NR_CPUS];

/// The bit of an [`AZOS_SPIN_GO`] slot that lets its CPU go.
pub const SPIN_GO_VALID: u64 = 1 << 63;

/// Logical CPUs released into the pen ([`spin_table_release`]).
static SPIN_PARKED: [core::sync::atomic::AtomicBool; azos_percpu::NR_CPUS] =
    [const { core::sync::atomic::AtomicBool::new(false) }; azos_percpu::NR_CPUS];

/// The [`AZOS_SPIN_GO`] word that starts the CPU with affinity key `key`.
pub const fn spin_go_word(key: u32) -> u64 {
    SPIN_GO_VALID | key as u64
}

/// Release logical CPU `hart` from the firmware spin table into the pen at
/// `pen_pa`: store `pen_pa` at `release_pa`, clean it to the point of
/// coherency, `sev`. Boot CPU, once per CPU, while the identity map covers
/// `release_pa`.
///
/// # Safety
/// `release_pa` is that CPU's `cpu-release-addr`, identity-mapped writable;
/// `pen_pa` is the pen's physical address.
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

/// Was logical CPU `hart` released into the pen?
pub fn spin_table_parked(hart: usize) -> bool {
    SPIN_PARKED.get(hart).is_some_and(|p| p.load(core::sync::atomic::Ordering::Acquire))
}

/// Let logical CPU `hart` (affinity key `key`) out of the pen: it enters
/// `_aarch64_secondary_entry` with `hart` in x0. Publish `AZOS_SECONDARY_SP`
/// first, as for PSCI `CPU_ON`.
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
