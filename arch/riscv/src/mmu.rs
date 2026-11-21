// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
/// Sv39: three levels. VPN[2:0] are bits [38:30], [29:21], [20:12].

use bitflags::bitflags;

// `#[path]` so a host suite that includes this file still finds the modules.
#[path = "mmu/kaslr.rs"]
pub mod kaslr;
#[cfg(all(target_arch = "riscv64", target_os = "none"))]
#[path = "mmu/kaslr_boot.rs"]
pub mod kaslr_boot;

/// Entries in one table.
pub const PT_ENTRIES: usize = 512;

/// 4 KiB.
pub const PAGE_SIZE: usize = 4096;

/// `log2` of [`PAGE_SIZE`].
pub const PAGE_SHIFT: usize = 12;

/// Top of Sv39's lower half. Kernel stacks sit in the shared kernel-only slots.
pub const KSTACK_WINDOW_END: usize = 1 << 38;

bitflags! {
    /// Sv39 Page Table Entry flags.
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
        /// Software COW, RSW bit 8.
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

/// PPN field, below Svpbmt and Svnapot.
const PPN_MASK: u64 = (1 << 44) - 1;

/// Svnapot N (bit 63): a 64 KiB leaf, PPN[3:0] = `0b1000`.
pub const PTE_N: u64 = 1 << 63;

/// Svpbmt on. The encoder emits bits 62:61 only then; otherwise the PMA decides.
static SVPBMT_ON: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// On when policy and cpu@0's `riscv,isa` allow it. S-mode cannot set
/// `menvcfg.PBMTE`; the firmware does.
pub fn svpbmt_select(policy_allows: bool, dt_present: bool) -> bool {
    let on = policy_allows && dt_present;
    SVPBMT_ON.store(on, core::sync::atomic::Ordering::Release);
    on
}

/// PBMT field in use.
#[inline]
pub fn svpbmt_on() -> bool {
    SVPBMT_ON.load(core::sync::atomic::Ordering::Acquire)
}

/// Svadu: the hart sets A and D. Off, Svade faults a clear A bit and
/// software sets it. `menvcfg.ADUE` is M-mode only, so the device-tree
/// token is the whole probe. A firmware that claims it and leaves it off
/// costs a fault per aged page; the software path still answers.
static SVADU_ON: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// On when policy and cpu@0's `riscv,isa` allow it (`RV_SVADU`).
pub fn svadu_select(policy_allows: bool, dt_present: bool) -> bool {
    let on = policy_allows && dt_present;
    SVADU_ON.store(on, core::sync::atomic::Ordering::Release);
    on
}

/// The hart sets Accessed itself.
#[inline]
pub fn svadu_on() -> bool {
    SVADU_ON.load(core::sync::atomic::Ordering::Acquire)
}

/// PBMT bits. `WB` is 0, `WC`/`NC` are NC, `Device` is IO. Zero while Svpbmt is off.
#[inline]
pub fn pbmt_bits(mem_nc: bool, mem_io: bool) -> u64 {
    if !svpbmt_on() { 0 }
    else if mem_io { PteFlags::PBMT_IO.bits() }
    else if mem_nc { PteFlags::PBMT_NC.bits() }
    else { 0 }
}

/// One Sv39 PTE.
#[derive(Debug, Clone, Copy)]
#[repr(transparent)]
pub struct Pte(pub u64);

impl Pte {
    /// PPN starts at bit 10.
    const PPN_SHIFT: u32 = 10;

    /// PTE for physical address `phys_addr`.
    #[inline]
    pub fn new(phys_addr: usize, flags: PteFlags) -> Self {
        Self((((phys_addr as u64) >> 12) << Self::PPN_SHIFT) | flags.bits())
    }

    /// Invalid PTE.
    #[inline]
    pub const fn empty() -> Self {
        Self(0)
    }

    /// `V` set.
    #[inline]
    pub fn is_valid(self) -> bool {
        self.0 & PteFlags::VALID.bits() != 0
    }

    /// Leaf: R, W, or X set.
    #[inline]
    pub fn is_leaf(self) -> bool {
        self.0 & (PteFlags::READ.bits() | PteFlags::WRITE.bits() | PteFlags::EXEC.bits()) != 0
    }

    /// Physical address. A NAPOT word names the run's base.
    #[inline]
    pub fn phys_addr(self) -> usize {
        // Bits 63 and 62:61 are not PPN. N set: PPN[3:0] is the size marker,
        // masked off here so the word is the run base. Branch-free.
        let napot = (((self.0 as i64) >> 63) as u64) & 0xF;
        ((((self.0 >> Self::PPN_SHIFT) & PPN_MASK) & !napot) << 12) as usize
    }

    /// Flag bits.
    #[inline]
    pub fn flags(self) -> PteFlags {
        PteFlags::from_bits_truncate(self.0)
    }

    /// Raw word.
    #[inline]
    pub fn bits(self) -> u64 {
        self.0
    }
}

/// Valid and the software COW bit set. Invalid is never COW.
#[inline]
pub const fn is_cow(word: u64) -> bool {
    const BOTH: u64 = PteFlags::VALID.bits() | PteFlags::COW.bits();
    word & BOTH == BOTH
}

/// VPN[2], bits [38:30].
#[inline]
pub fn vpn2(va: usize) -> usize {
    (va >> 30) & 0x1FF
}

/// VPN[1], bits [29:21].
#[inline]
pub fn vpn1(va: usize) -> usize {
    (va >> 21) & 0x1FF
}

/// VPN[0], bits [20:12].
#[inline]
pub fn vpn0(va: usize) -> usize {
    (va >> 12) & 0x1FF
}

/// Sv39 `satp`: mode 8, `asid`, root PPN of `root_pt_phys`.
#[inline]
pub fn make_satp(root_pt_phys: usize, asid: u16) -> usize {
    let mode: usize = 8; // Sv39 mode field
    let ppn = root_pt_phys >> 12;
    (mode << 60) | ((asid as usize) << 44) | ppn
}

/// Round up to a page.
#[inline]
pub const fn page_align_up(addr: usize) -> usize {
    (addr + PAGE_SIZE - 1) & !(PAGE_SIZE - 1)
}

/// Round down to a page.
#[inline]
pub const fn page_align_down(addr: usize) -> usize {
    addr & !(PAGE_SIZE - 1)
}

/// Page-aligned.
#[inline]
pub const fn is_page_aligned(addr: usize) -> bool {
    addr & (PAGE_SIZE - 1) == 0
}
