// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Per-CPU identity: hart index in `TPIDR_EL1`, model in `MIDR_EL1`, topology in `MPIDR_EL1`.

/// ID-register feature bits.
pub mod features;

/// Pointer authentication, BTI landing pads, and GCS.
pub mod cfi;

use core::sync::atomic::{AtomicU64, Ordering};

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

#[derive(Clone, Copy, Debug)]
pub struct Midr {
    pub raw:         u64,
    pub implementer: u8,
    pub variant:     u8,
    pub architecture:u8,
    pub part_num:    u16,
    pub revision:    u8,
}

impl Midr {
    /// `MIDR_EL1.Implementer` codes, assigned by Arm.
    pub const IMPL_ARM:       u8 = 0x41; // 'A'
    pub const IMPL_BROADCOM:  u8 = 0x42;
    pub const IMPL_CAVIUM:    u8 = 0x43;
    pub const IMPL_DEC:       u8 = 0x44;
    pub const IMPL_FUJITSU:   u8 = 0x46;
    pub const IMPL_INFINEON:  u8 = 0x49;
    pub const IMPL_MOTOROLA:  u8 = 0x4D;
    pub const IMPL_NVIDIA:    u8 = 0x4E;
    pub const IMPL_APM:       u8 = 0x50;
    pub const IMPL_QUALCOMM:  u8 = 0x51;
    pub const IMPL_MARVELL:   u8 = 0x56;
    pub const IMPL_INTEL:     u8 = 0x69;
    pub const IMPL_AMPERE:    u8 = 0xC0;
    pub const IMPL_APPLE:     u8 = 0x61;

    /// Errata gates match these part numbers.
    pub const PART_CORTEX_A53:    u16 = 0xD03;
    pub const PART_CORTEX_A57:    u16 = 0xD07;
    pub const PART_CORTEX_A72:    u16 = 0xD08; // QEMU virt default
    pub const PART_CORTEX_A73:    u16 = 0xD09;
    pub const PART_CORTEX_A55:    u16 = 0xD05;
    pub const PART_CORTEX_A75:    u16 = 0xD0A;
    pub const PART_CORTEX_A76:    u16 = 0xD0B;
    pub const PART_CORTEX_A78:    u16 = 0xD41;
    pub const PART_NEOVERSE_N1:   u16 = 0xD0C;
    pub const PART_NEOVERSE_V1:   u16 = 0xD40;
    pub const PART_NEOVERSE_N2:   u16 = 0xD49;

    pub fn implementer_name(&self) -> &'static str {
        match self.implementer {
            Self::IMPL_ARM      => "ARM",
            Self::IMPL_BROADCOM => "Broadcom",
            Self::IMPL_CAVIUM   => "Cavium",
            Self::IMPL_FUJITSU  => "Fujitsu",
            Self::IMPL_NVIDIA   => "NVIDIA",
            Self::IMPL_APM      => "Applied Micro",
            Self::IMPL_QUALCOMM => "Qualcomm",
            Self::IMPL_MARVELL  => "Marvell",
            Self::IMPL_INTEL    => "Intel",
            Self::IMPL_AMPERE   => "Ampere",
            Self::IMPL_APPLE    => "Apple",
            _                   => "Unknown",
        }
    }

    /// Other implementers reuse the part field, so only `IMPL_ARM` resolves.
    pub fn part_name(&self) -> &'static str {
        if self.implementer != Self::IMPL_ARM {
            return "non-ARM impl";
        }
        match self.part_num {
            Self::PART_CORTEX_A53    => "Cortex-A53",
            Self::PART_CORTEX_A55    => "Cortex-A55",
            Self::PART_CORTEX_A57    => "Cortex-A57",
            Self::PART_CORTEX_A72    => "Cortex-A72",
            Self::PART_CORTEX_A73    => "Cortex-A73",
            Self::PART_CORTEX_A75    => "Cortex-A75",
            Self::PART_CORTEX_A76    => "Cortex-A76",
            Self::PART_CORTEX_A78    => "Cortex-A78",
            Self::PART_NEOVERSE_N1   => "Neoverse-N1",
            Self::PART_NEOVERSE_V1   => "Neoverse-V1",
            Self::PART_NEOVERSE_N2   => "Neoverse-N2",
            _                        => "Unknown ARM core",
        }
    }
}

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
pub(crate) const CPUS: usize = 64;

static CPU_MPIDR: [AtomicU64; CPUS] = [const { AtomicU64::new(0) }; CPUS];
static CPU_KNOWN: AtomicU64 = AtomicU64::new(0);

pub fn note_cpu_mpidr(cpu: usize, raw: u64) {
    features::note_this_cpu_bbm(cpu);
    if cpu < CPUS {
        CPU_MPIDR[cpu].store(raw, Ordering::Relaxed);
        CPU_KNOWN.fetch_or(1 << cpu, Ordering::Release);
    }
}

pub fn cpu_mpidr(cpu: usize) -> Option<u64> {
    if cpu < CPUS && CPU_KNOWN.load(Ordering::Acquire) & (1 << cpu) != 0 {
        Some(CPU_MPIDR[cpu].load(Ordering::Relaxed))
    } else {
        None
    }
}
