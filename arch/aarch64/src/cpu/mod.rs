// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Per-CPU identity + low-level idle on ARMv8-A: the hart id, `wfi`, the tick
//! counter, and the MIDR_EL1 (CPU model) and MPIDR_EL1 (topology) decoders.

/// ARMv8.5 feature detection from the architectural ID registers.
pub mod features;

/// Hardware control-flow integrity: the pointer-authentication key and `EnIA`.
pub mod cfi;

use core::sync::atomic::{AtomicU64, Ordering};

/// This PE's logical index: `TPIDR_EL1`, published by `boot.S`.
///
/// Not an `MPIDR_EL1` decode. Affinity is not the scheduler's index; Aff1
/// != 0 makes that decode >= 256 and misses every fixed-size per-hart
/// table. Topology is [`read_mpidr`].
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

/// Low-power idle: `WFI`.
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

/// The clock ([`crate::timer::now_ticks`]). Same name the facade uses on every ISA.
#[cfg(target_arch = "aarch64")]
#[inline(always)]
pub fn now_ticks() -> u64 {
    crate::timer::now_ticks()
}

/// `CNTFRQ_EL0`: the firmware's counter rate, for a boot cross-check of
/// `TIMER_FREQ`.
#[cfg(target_arch = "aarch64")]
#[inline(always)]
pub fn timer_freq_hw() -> u64 {
    crate::sysregs::read_cntfrq_el0()
}

// MIDR_EL1: implementer, part, revision. Errata match on these.

/// Decoded MIDR_EL1.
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
    /// JEP106 implementer codes (7-bit; bit 7 is the continuation flag).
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

    /// ARM part numbers. Errata gates match on these.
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

    /// ARM part name. Other implementers reuse the part field, so only
    /// `IMPL_ARM` resolves.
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

/// Read MIDR_EL1 and decode.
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

/// `REVIDR_EL1`: implementer revision, the last field of an erratum tuple.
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

// MPIDR_EL1, this PE in the topology:
// [7:0] Aff0 (thread if MT), [15:8] Aff1, [23:16] Aff2, [24] MT,
// [30] U (uniprocessor), [31] RES1, [39:32] Aff3.
// PSCI `CPU_ON` packs Aff0..3; `ICC_SGI1R_EL1.TargetList` is Aff0
// inside an Aff1/2/3 cluster.

/// Decoded MPIDR_EL1.
#[derive(Clone, Copy, Debug)]
pub struct Mpidr {
    pub raw: u64,
    /// Innermost affinity level — thread/SMT when `MT == 1`,
    /// PE otherwise.
    pub aff0: u8,
    pub aff1: u8,
    pub aff2: u8,
    pub aff3: u8,
    /// True when Aff0 selects a hardware thread (vs a PE) — set
    /// on big.LITTLE designs with SMT cores.
    pub multi_thread: bool,
    /// True when this is the only PE in the system.
    pub uniprocessor: bool,
}

impl Mpidr {
    /// Build a `target_cpu` argument for PSCI CPU_ON from the
    /// caller's chosen affinity values. Aff0-2 occupy bits
    /// [7:0]/[15:8]/[23:16] and Aff3 jumps to [39:32].
    pub const fn pack_for_psci(aff0: u8, aff1: u8, aff2: u8, aff3: u8) -> u64 {
        (aff0 as u64)
            | ((aff1 as u64) << 8)
            | ((aff2 as u64) << 16)
            | ((aff3 as u64) << 32)
    }

    /// `ICC_SGI1R_EL1` for an SGI to this PE's Aff1/2/3 cluster.
    /// `intid` is 0..=15.
    ///
    /// `[15:0]` TargetList (bit N = Aff0 N), `[23:16]` Aff1, `[27:24]`
    /// INTID, `[39:32]` Aff2, `[40]` IRM, `[55:48]` Aff3.
    ///
    /// No `RS` term: Aff0 >= 16 addresses the low nibble under `RS=0`.
    /// Prefer [`crate::gic::sgi1r_encode`] when Aff0 may be wider.
    pub fn sgi_to_self_aff0(&self, intid: u8) -> u64 {
        let target_list: u64 = 1 << (self.aff0 & 0xF);
        target_list
            | ((self.aff1 as u64) << 16)
            | ((intid as u64 & 0xF) << 24)
            | ((self.aff2 as u64) << 32)
            | ((self.aff3 as u64) << 48)
    }

    /// Affinity as [`affinity_key`]: the `u32` redistributor walks compare.
    pub const fn affinity_key(&self) -> u32 {
        affinity_key(self.aff0, self.aff1, self.aff2, self.aff3)
    }
}

/// `Aff3<<24 | Aff2<<16 | Aff1<<8 | Aff0`. Same shape as
/// [`crate::irq::gic::typer_affinity_key`], so the two compare with `==`.
/// A free function so a `#[path]` host test can take it alone.
pub const fn affinity_key(aff0: u8, aff1: u8, aff2: u8, aff3: u8) -> u32 {
    (aff0 as u32) | ((aff1 as u32) << 8) | ((aff2 as u32) << 16) | ((aff3 as u32) << 24)
}

/// [`affinity_key`] of a raw `MPIDR_EL1`. MT (bit 24) and U (bit 30) sit
/// between Aff2 and Aff3, so each field is masked on its own.
pub const fn mpidr_affinity_key(raw: u64) -> u32 {
    affinity_key(
        (raw & 0xFF) as u8,
        ((raw >> 8) & 0xFF) as u8,
        ((raw >> 16) & 0xFF) as u8,
        ((raw >> 32) & 0xFF) as u8,
    )
}

/// Read MPIDR_EL1 and decode.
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

// `GICD_IROUTER` names a CPU by affinity; callers name it by index.
// Each CPU publishes its MPIDR as it comes up.

/// CPUs tracked: `NR_CPUS`, at most 64.
pub(crate) const CPUS: usize = 64;

/// Raw `MPIDR_EL1` per CPU index, with [`CPU_KNOWN`]'s bit set once written.
static CPU_MPIDR: [AtomicU64; CPUS] = [const { AtomicU64::new(0) }; CPUS];
static CPU_KNOWN: AtomicU64 = AtomicU64::new(0);

/// Record CPU `cpu`'s MPIDR. Also notes this CPU's FEAT_BBM level.
pub fn note_cpu_mpidr(cpu: usize, raw: u64) {
    features::note_this_cpu_bbm(cpu);
    if cpu < CPUS {
        CPU_MPIDR[cpu].store(raw, Ordering::Relaxed);
        CPU_KNOWN.fetch_or(1 << cpu, Ordering::Release);
    }
}

/// The raw `MPIDR_EL1` of CPU `cpu`, `None` for one that has not come up.
pub fn cpu_mpidr(cpu: usize) -> Option<u64> {
    if cpu < CPUS && CPU_KNOWN.load(Ordering::Acquire) & (1 << cpu) != 0 {
        Some(CPU_MPIDR[cpu].load(Ordering::Relaxed))
    } else {
        None
    }
}
