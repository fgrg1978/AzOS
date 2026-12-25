// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `satp.MODE` (privileged spec, "Supervisor Address Translation and Protection Register"). MODE is WARL: a write naming an
//! unsupported mode has no effect at all, so writing a mode and reading it back is the probe. Sv57 implies Sv48, Sv48 implies Sv39.

use core::sync::atomic::{AtomicU8, Ordering};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum SatpMode {
    Sv39 = 8,
    Sv48 = 9,
    Sv57 = 10,
}

impl SatpMode {
    pub const fn bits(self) -> usize {
        self as usize
    }

    pub const fn levels(self) -> usize {
        self as usize - 5
    }

    pub const fn va_bits(self) -> u32 {
        12 + 9 * self.levels() as u32
    }

    pub const fn from_bits(mode: usize) -> Option<Self> {
        match mode {
            8 => Some(Self::Sv39),
            9 => Some(Self::Sv48),
            10 => Some(Self::Sv57),
            _ => None,
        }
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::Sv39 => "Sv39",
            Self::Sv48 => "Sv48",
            Self::Sv57 => "Sv57",
        }
    }

    const fn shallower(self) -> Option<Self> {
        match self {
            Self::Sv57 => Some(Self::Sv48),
            Self::Sv48 => Some(Self::Sv39),
            Self::Sv39 => None,
        }
    }
}

/// Kconfig `RV_SATP_MAX`; an unknown value is Sv39.
pub const CAP: SatpMode = match SatpMode::from_bits(azos_arch_api::isa::riscv64::SATP_MAX as usize) {
    Some(m) => m,
    None => SatpMode::Sv39,
};

/// The deepest mode the kernel's own tables are laid out for: boot.S and the kernel half are Sv39's.
pub const LAYOUT_MAX: SatpMode = SatpMode::Sv39;

/// The first of `cap` and the shallower modes that `takes` accepts.
pub fn deepest(cap: SatpMode, mut takes: impl FnMut(SatpMode) -> bool) -> Option<SatpMode> {
    let mut next = Some(cap);
    while let Some(mode) = next {
        if takes(mode) {
            return Some(mode);
        }
        next = mode.shallower();
    }
    None
}

/// The mode the kernel runs: the deepest every hart so far takes, within the cap and the layout.
pub fn select(supported: SatpMode, cap: SatpMode, layout: SatpMode) -> SatpMode {
    supported.min(cap).min(layout)
}

/// The mode of every `satp` word the kernel builds, and the table depth.
static ACTIVE: AtomicU8 = AtomicU8::new(SatpMode::Sv39 as u8);
/// The deepest mode every probed hart took (`u8::MAX`: none probed yet).
static SUPPORTED: AtomicU8 = AtomicU8::new(u8::MAX);

#[inline]
pub fn active() -> SatpMode {
    match SatpMode::from_bits(ACTIVE.load(Ordering::Relaxed) as usize) {
        Some(m) => m,
        None => SatpMode::Sv39,
    }
}

pub fn supported() -> Option<SatpMode> {
    SatpMode::from_bits(SUPPORTED.load(Ordering::Acquire) as usize)
}

/// A hart's probe result joins the others: the kernel can only rely on what every hart takes.
pub fn note_supported(mode: SatpMode) -> SatpMode {
    let joined = SUPPORTED.fetch_min(mode as u8, Ordering::AcqRel).min(mode as u8);
    SatpMode::from_bits(joined as usize).unwrap_or(SatpMode::Sv39)
}

/// Boot hart, once its first probe is in: what [`active`] answers from then on.
pub fn set_active(mode: SatpMode) {
    ACTIVE.store(mode as u8, Ordering::Relaxed);
}

#[cfg(all(target_arch = "riscv64", target_os = "none"))]
pub mod probe {
    use super::SatpMode;
    use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

    #[repr(C, align(4096))]
    struct Table([AtomicU64; 512]);

    /// A Sv48 root and a Sv57 root. Both halves of each lead, one level down, to the live Sv39 root.
    static SV48: Table = Table([const { AtomicU64::new(0) }; 512]);
    static SV57: Table = Table([const { AtomicU64::new(0) }; 512]);
    static ALIAS_LOCK: AtomicU32 = AtomicU32::new(0);

    const PPN_MASK: usize = (1 << 44) - 1;
    const SIE: usize = 1 << 1;

    fn pa(t: &Table) -> usize {
        super::super::kaslr::phys_of(t as *const Table as u64) as usize
    }

    fn point_both_halves(t: &Table, next_pa: usize) {
        let pte = super::super::kaslr::table_pte(next_pa as u64);
        t.0[0].store(pte, Ordering::Relaxed);
        t.0[511].store(pte, Ordering::Relaxed);
    }

    /// The deepest mode this hart takes, at most `cap`. `None` on a hart in Bare or in a mode other than Sv39.
    pub fn this_hart(cap: SatpMode) -> Option<SatpMode> {
        let old = crate::cpu::read_satp();
        if SatpMode::from_bits(old >> 60) != Some(SatpMode::Sv39) {
            return None;
        }
        while ALIAS_LOCK.swap(1, Ordering::Acquire) != 0 {
            core::hint::spin_loop();
        }
        point_both_halves(&SV48, (old & PPN_MASK) << 12);
        point_both_halves(&SV57, pa(&SV48));
        let found = super::deepest(cap, |mode| match mode {
            SatpMode::Sv39 => true,
            SatpMode::Sv48 => takes(old, mode, pa(&SV48)),
            SatpMode::Sv57 => takes(old, mode, pa(&SV57)),
        });
        ALIAS_LOCK.store(0, Ordering::Release);
        found
    }

    /// One write and read-back with interrupts masked, under [`this_hart`]'s lock with the alias tables filled. The
    /// first fence makes the tables visible to the walk, the second drops what the walk cached under the probe root.
    fn takes(old: usize, mode: SatpMode, root_pa: usize) -> bool {
        let probe = (mode.bits() << 60) | (old & (0xFFFF << 44)) | (root_pa >> 12);
        let back: usize;
        // SAFETY: the alias roots map every address as `old` does: a Sv48 VA's bits 38:30 index the Sv39 root as Sv39
        // does, in either half. Nothing in the window touches memory, and a mode the hart lacks leaves satp as it was.
        unsafe {
            core::arch::asm!(
                "csrrci {sie}, sstatus, {sie_bit}",
                "sfence.vma zero, zero",
                "csrw satp, {probe}",
                "csrr {back}, satp",
                "csrw satp, {old}",
                "sfence.vma zero, zero",
                "andi {sie}, {sie}, {sie_bit}",
                "csrs sstatus, {sie}",
                sie = out(reg) _,
                sie_bit = const SIE,
                probe = in(reg) probe,
                back = out(reg) back,
                old = in(reg) old,
                options(nostack),
            );
        }
        back >> 60 == mode.bits()
    }
}

/// This hart's probe, joined with the others'. `canary`: the probe is skipped and the hart answers Sv39.
#[cfg(all(target_arch = "riscv64", target_os = "none"))]
pub fn probe_this_hart(canary: bool) -> Option<SatpMode> {
    let mine = if canary { Some(SatpMode::Sv39) } else { probe::this_hart(CAP) };
    mine.map(note_supported)
}
