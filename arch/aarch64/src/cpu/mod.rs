// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Per-CPU identity: hart index in `TPIDR_EL1`, model in `MIDR_EL1`, topology in `MPIDR_EL1`.

/// ID-register feature bits.
pub mod features;

/// Pointer authentication, BTI landing pads, and GCS.
pub mod cfi;

pub mod errata;

mod mpidr_map;

use mpidr_map::MpidrMap;

/// Hart index `boot.S` stored in `TPIDR_EL1`. Affinity is a different number.
/// A nonzero Aff1 would miss every fixed per-hart table.
#[cfg(target_arch = "aarch64")]
#[inline]
pub fn hart_id() -> usize {
    let id: u64;
    unsafe {
        core::arch::asm!(
            "mrs {0}, TPIDR_EL1",
            out(reg) id,
            options(nomem, nostack, preserves_flags),
        );
    }
    id as usize
}

#[cfg(target_arch = "aarch64")]
#[inline]
pub fn wfi() {
    unsafe {
        core::arch::asm!(
            "wfi",
            options(nomem, nostack, preserves_flags),
        );
    }
}

#[cfg(target_arch = "aarch64")]
#[inline(always)]
pub fn now_ticks() -> u64 {
    crate::timer::now_ticks()
}

/// Firmware `CNTFRQ_EL0`, checked against `TIMER_FREQ` at boot.
#[cfg(target_arch = "aarch64")]
#[inline(always)]
pub fn timer_freq_hw() -> u64 {
    crate::sysregs::read_cntfrq_el0()
}

mod midr;
pub use midr::Midr;

#[cfg(target_arch = "aarch64")]
pub fn read_midr() -> Midr {
    let raw: u64;
    unsafe {
        core::arch::asm!(
            "mrs {0}, MIDR_EL1",
            out(reg) raw,
            options(nomem, nostack, preserves_flags),
        );
    }
    Midr {
        raw,
        implementer:  ((raw >> 24) & 0xFF) as u8,
        variant:      ((raw >> 20) & 0xF)  as u8,
        architecture: ((raw >> 16) & 0xF)  as u8,
        part_num:     ((raw >> 4)  & 0xFFF) as u16,
        revision:     ( raw        & 0xF)  as u8,
    }
}

/// May `TCR_EL1.HD` be set on this PE: FEAT_HAFDBS with the dirty state, and not an erratum core.
pub fn hd_usable_here() -> bool {
    features::read_id_regs().hafdbs_dirty() && !read_midr().dbm_update_erratum()
}

/// `REVIDR_EL1`, the last field of an erratum tuple.
#[cfg(target_arch = "aarch64")]
pub fn read_revidr() -> u64 {
    let raw: u64;
    unsafe {
        core::arch::asm!(
            "mrs {0}, REVIDR_EL1",
            out(reg) raw,
            options(nomem, nostack, preserves_flags),
        );
    }
    raw
}

#[cfg(not(target_arch = "aarch64"))]
pub fn read_midr() -> Midr {
    Midr { raw: 0, implementer: 0, variant: 0, architecture: 0,
           part_num: 0, revision: 0 }
}
#[cfg(not(target_arch = "aarch64"))]
pub fn read_revidr() -> u64 { 0 }

/// `[7:0]` Aff0, `[15:8]` Aff1, `[23:16]` Aff2, `[24]` MT, `[30]` U, `[39:32]` Aff3.
#[derive(Clone, Copy, Debug)]
pub struct Mpidr {
    pub raw: u64,
    /// Thread when `MT` (bit 24) is set, otherwise the PE.
    pub aff0: u8,
    pub aff1: u8,
    pub aff2: u8,
    pub aff3: u8,
    pub multi_thread: bool,
    pub uniprocessor: bool,
}

impl Mpidr {
    /// PSCI `CPU_ON` target: Aff0-2 in `[7:0]`/`[15:8]`/`[23:16]`, Aff3 in `[39:32]`.
    pub const fn pack_for_psci(aff0: u8, aff1: u8, aff2: u8, aff3: u8) -> u64 {
        (aff0 as u64)
            | ((aff1 as u64) << 8)
            | ((aff2 as u64) << 16)
            | ((aff3 as u64) << 32)
    }

    /// `ICC_SGI1R_EL1` for this PE. `RS` stays 0, so Aff0 >= 16 hits only the
    /// low nibble. `intid` is 0..=15.
    pub fn sgi_to_self_aff0(&self, intid: u8) -> u64 {
        let target_list: u64 = 1 << (self.aff0 & 0xF);
        target_list
            | ((self.aff1 as u64) << 16)
            | ((intid as u64 & 0xF) << 24)
            | ((self.aff2 as u64) << 32)
            | ((self.aff3 as u64) << 48)
    }

    pub const fn affinity_key(&self) -> u32 {
        affinity_key(self.aff0, self.aff1, self.aff2, self.aff3)
    }
}

/// Packed the same way as `typer_affinity_key`.
pub const fn affinity_key(aff0: u8, aff1: u8, aff2: u8, aff3: u8) -> u32 {
    (aff0 as u32) | ((aff1 as u32) << 8) | ((aff2 as u32) << 16) | ((aff3 as u32) << 24)
}

/// MT (bit 24) and U (bit 30) sit between Aff2 and Aff3, so each field is masked alone.
pub const fn mpidr_affinity_key(raw: u64) -> u32 {
    affinity_key(
        (raw & 0xFF) as u8,
        ((raw >> 8) & 0xFF) as u8,
        ((raw >> 16) & 0xFF) as u8,
        ((raw >> 32) & 0xFF) as u8,
    )
}

#[cfg(target_arch = "aarch64")]
pub fn read_mpidr() -> Mpidr {
    let raw: u64;
    unsafe {
        core::arch::asm!(
            "mrs {0}, MPIDR_EL1",
            out(reg) raw,
            options(nomem, nostack, preserves_flags),
        );
    }
    Mpidr {
        raw,
        aff0:        ( raw         & 0xFF) as u8,
        aff1:        ((raw >> 8)   & 0xFF) as u8,
        aff2:        ((raw >> 16)  & 0xFF) as u8,
        aff3:        ((raw >> 32)  & 0xFF) as u8,
        multi_thread: ((raw >> 24) & 1) != 0,
        uniprocessor: ((raw >> 30) & 1) != 0,
    }
}

#[cfg(not(target_arch = "aarch64"))]
pub fn read_mpidr() -> Mpidr {
    Mpidr {
        raw: 0, aff0: 0, aff1: 0, aff2: 0, aff3: 0,
        multi_thread: false, uniprocessor: false,
    }
}

/// `GICD_IROUTER` names a CPU by affinity; the index-to-MPIDR map is filled as each CPU comes up.
pub(crate) const CPUS: usize = azos_limits::NR_CPUS;

static CPU_MPIDR: MpidrMap<{ azos_percpu::MASK_WORDS }, CPUS> = MpidrMap::new();

pub fn note_cpu_mpidr(cpu: usize, raw: u64) {
    features::note_this_cpu_bbm(cpu);
    CPU_MPIDR.note(cpu, raw);
}

pub fn cpu_mpidr(cpu: usize) -> Option<u64> {
    CPU_MPIDR.get(cpu)
}
