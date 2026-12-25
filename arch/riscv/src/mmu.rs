// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Sv39. VPN[2:0] are bits [38:30], [29:21], [20:12].

use bitflags::bitflags;

// `#[path]` so a host suite that includes this file still finds the modules.
#[path = "mmu/kaslr.rs"]
pub mod kaslr;
#[path = "mmu/satp.rs"]
pub mod satp;
pub use satp::SatpMode;
#[cfg(all(target_arch = "riscv64", target_os = "none"))]
#[path = "mmu/kaslr_boot.rs"]
pub mod kaslr_boot;

pub const PT_ENTRIES: usize = 512;

pub const PAGE_SIZE: usize = 4096;

pub const PAGE_SHIFT: usize = 12;

/// Top of Sv39's lower half.
pub const KSTACK_WINDOW_END: usize = 1 << 38;

bitflags! {
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct PteFlags: u64 {
        const VALID    = 1 << 0;
        const READ     = 1 << 1;
        const WRITE    = 1 << 2;
        const EXEC     = 1 << 3;
        const USER     = 1 << 4;
        const GLOBAL   = 1 << 5;
        const ACCESSED = 1 << 6;
        const DIRTY    = 1 << 7;
        const COW      = 1 << 8;
        /// Svpbmt bits 62:61. `01` NC, `10` IO, `00` the PMA.
        /// A non-zero field page-faults on a hart without the extension.
        const PBMT_NC  = 1 << 61;
        const PBMT_IO  = 1 << 62;

        // Kernel leaves preset A and D: Svade faults a leaf with A clear.
        const KERNEL_RO  = Self::VALID.bits() | Self::READ.bits() | Self::ACCESSED.bits();
        const KERNEL_RW  = Self::VALID.bits() | Self::READ.bits() | Self::WRITE.bits() | Self::ACCESSED.bits() | Self::DIRTY.bits();
        const KERNEL_RX  = Self::VALID.bits() | Self::READ.bits() | Self::EXEC.bits() | Self::ACCESSED.bits();
        const KERNEL_RWX = Self::VALID.bits() | Self::READ.bits() | Self::WRITE.bits() | Self::EXEC.bits() | Self::ACCESSED.bits() | Self::DIRTY.bits();
        const USER_RO    = Self::VALID.bits() | Self::READ.bits() | Self::USER.bits();
        const USER_RW    = Self::VALID.bits() | Self::READ.bits() | Self::WRITE.bits() | Self::USER.bits();
        const USER_RX    = Self::VALID.bits() | Self::READ.bits() | Self::EXEC.bits() | Self::USER.bits();
    }
}

/// Can a leaf have these permissions? With none of R, W and X the word is a pointer: the walk would take the page for a table
/// whose entries its owner writes. W without R is a reserved encoding, and a shadow-stack page where Zicfiss is on.
pub const fn is_leaf_shape(flags: PteFlags) -> bool {
    let rwx = flags.bits() & (PteFlags::READ.bits() | PteFlags::WRITE.bits() | PteFlags::EXEC.bits());
    rwx & PteFlags::READ.bits() != 0 || rwx == PteFlags::EXEC.bits()
}

const PPN_MASK: u64 = (1 << 44) - 1;

/// Svnapot N (bit 63): a 64 KiB leaf, PPN[3:0] = `0b1000`.
pub const PTE_N: u64 = 1 << 63;

static SVPBMT_ON: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// S-mode cannot set `menvcfg.PBMTE`. The firmware does, so the device tree is the probe.
pub fn svpbmt_select(policy_allows: bool, dt_present: bool) -> bool {
    let on = policy_allows && dt_present;
    SVPBMT_ON.store(on, core::sync::atomic::Ordering::Release);
    on
}

#[inline]
pub fn svpbmt_on() -> bool {
    SVPBMT_ON.load(core::sync::atomic::Ordering::Acquire)
}

/// `menvcfg.ADUE` is M-mode only: the device tree and the firmware say whether it is set.
static SVADU_ON: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
/// The update starts off on each hart, so each one asks for it ([`svadu_hart_init`]).
static SVADU_ASKED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Boot hart. `svadu` alone in the device tree means the update is on. With `svade` beside it, it is off until `ask`
/// (SBI FWFT `PTE_AD_HW_UPDATING`, 0 on success) turns it on (Linux binding `riscv/extensions.yaml`, `svade`).
pub fn svadu_select(policy_allows: bool, dt_svadu: bool, dt_svade: bool, ask: impl FnOnce() -> isize) -> bool {
    use core::sync::atomic::Ordering;
    let usable = policy_allows && dt_svadu;
    let on = usable && (!dt_svade || ask() == 0);
    SVADU_ASKED.store(on && dt_svade, Ordering::Release);
    SVADU_ON.store(on, Ordering::Release);
    on
}

/// Every other hart, before it runs a task: the firmware setting is per hart. One refusal moves every hart to the software
/// update, which a hart that does update in hardware also tolerates. `false` on that refusal.
pub fn svadu_hart_init(ask: impl FnOnce() -> isize) -> bool {
    use core::sync::atomic::Ordering;
    if !SVADU_ASKED.load(Ordering::Acquire) || ask() == 0 {
        return true;
    }
    SVADU_ON.store(false, Ordering::Release);
    false
}

#[inline]
pub fn svadu_on() -> bool {
    SVADU_ON.load(core::sync::atomic::Ordering::Acquire)
}

#[inline]
pub fn pbmt_bits(mem_nc: bool, mem_io: bool) -> u64 {
    if !svpbmt_on() { 0 }
    else if mem_io { PteFlags::PBMT_IO.bits() }
    else if mem_nc { PteFlags::PBMT_NC.bits() }
    else { 0 }
}

#[derive(Debug, Clone, Copy)]
#[repr(transparent)]
pub struct Pte(pub u64);

impl Pte {
    const PPN_SHIFT: u32 = 10;

    #[inline]
    pub fn new(phys_addr: usize, flags: PteFlags) -> Self {
        Self((((phys_addr as u64) >> 12) << Self::PPN_SHIFT) | flags.bits())
    }

    #[inline]
    pub const fn empty() -> Self {
        Self(0)
    }

    #[inline]
    pub fn is_valid(self) -> bool {
        self.0 & PteFlags::VALID.bits() != 0
    }

    #[inline]
    pub fn is_leaf(self) -> bool {
        self.0 & (PteFlags::READ.bits() | PteFlags::WRITE.bits() | PteFlags::EXEC.bits()) != 0
    }

    #[inline]
    pub fn phys_addr(self) -> usize {
        // Bits 63 and 62:61 are not PPN. N set: PPN[3:0] is the size marker, masked off so the word is the run base.
        let napot = (((self.0 as i64) >> 63) as u64) & 0xF;
        ((((self.0 >> Self::PPN_SHIFT) & PPN_MASK) & !napot) << 12) as usize
    }

    #[inline]
    pub fn flags(self) -> PteFlags {
        PteFlags::from_bits_truncate(self.0)
    }

    #[inline]
    pub fn bits(self) -> u64 {
        self.0
    }
}

#[inline]
pub const fn is_cow(word: u64) -> bool {
    const BOTH: u64 = PteFlags::VALID.bits() | PteFlags::COW.bits();
    word & BOTH == BOTH
}

#[inline]
pub fn vpn2(va: usize) -> usize {
    (va >> 30) & 0x1FF
}

#[inline]
pub fn vpn1(va: usize) -> usize {
    (va >> 21) & 0x1FF
}

#[inline]
pub fn vpn0(va: usize) -> usize {
    (va >> 12) & 0x1FF
}

/// VPN[`level`] for any depth: bits `12 + 9 * level` and up, nine of them.
#[inline]
pub const fn vpn(va: usize, level: usize) -> usize {
    (va >> (12 + 9 * level)) & 0x1FF
}

#[inline]
pub fn make_satp(root_pt_phys: usize, asid: u16) -> usize {
    let mode = satp::active().bits();
    let ppn = root_pt_phys >> 12;
    (mode << 60) | ((asid as usize) << 44) | ppn
}

#[inline]
pub const fn page_align_up(addr: usize) -> usize {
    (addr + PAGE_SIZE - 1) & !(PAGE_SIZE - 1)
}

#[inline]
pub const fn page_align_down(addr: usize) -> usize {
    addr & !(PAGE_SIZE - 1)
}

#[inline]
pub const fn is_page_aligned(addr: usize) -> bool {
    addr & (PAGE_SIZE - 1) == 0
}
