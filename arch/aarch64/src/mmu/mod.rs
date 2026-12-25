// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Trait level 0 is ARM L3. Bits `[1:0]`: `0b11` is a table at L1/L2 and a page at L3. `0b01` is a block at L1/L2 and reserved at L3.
//! Arm ARM §D8.3 leaves `[58:55]` for software. `SW_COW` is bit 55, `SW_DIRTY` bit 56. Hardware dirty state: DBM and AP[2] of a leaf, with `TCR_EL1.HD` (`A64_HW_DIRTY`).

use azos_arch_api::{MemType, PagePerms, MmuError};

// Host tests compile this file. The trampoline and the MMU enable do not assemble there.
#[cfg(target_os = "none")]
pub mod boot;
#[cfg(target_os = "none")]
pub mod setup;

pub mod kaslr;
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
pub mod kaslr_boot;

pub mod ptwin;

pub mod pie;

pub mod mte;

pub const PAGE_SIZE: usize = azos_arch_api::PAGE_SIZE;

pub const PAGE_SHIFT: usize = azos_arch_api::PAGE_SHIFT;

/// Trait levels of the build's granule and input range: 3, or 4 for 4 KiB pages at 48 bits.
pub const LEVELS: usize = GRANULE.levels();

/// 64 KiB at 39 bits would walk two levels, so that build uses 48 bits and the upper half moves.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Granule {
    pub page_shift: usize,
    /// `64 - T0SZ`, same for TTBR0 and TTBR1.
    pub va_bits: usize,
}

pub const GRANULE_4K: Granule = Granule { page_shift: 12, va_bits: 39 };
pub const GRANULE_16K: Granule = Granule { page_shift: 14, va_bits: 39 };
pub const GRANULE_64K: Granule = Granule { page_shift: 16, va_bits: 48 };
/// Kconfig `A64_VA_48`. A fourth level at 4 KiB; three full ones at 16 KiB, which end one bit short.
pub const GRANULE_4K_WIDE: Granule = Granule { page_shift: 12, va_bits: 48 };
pub const GRANULE_16K_WIDE: Granule = Granule { page_shift: 14, va_bits: 47 };

impl Granule {
    /// Panics for a shift VMSAv8-64 does not have. 64 KiB is wide either way.
    #[inline(always)]
    pub const fn for_page_shift(shift: usize, wide: bool) -> Granule {
        match shift {
            12 if wide => GRANULE_4K_WIDE,
            12 => GRANULE_4K,
            14 if wide => GRANULE_16K_WIDE,
            14 => GRANULE_16K,
            16 => GRANULE_64K,
            _ => panic!("VMSAv8-64 granules are 4, 16 and 64 KiB"),
        }
    }
    #[inline(always)]
    pub const fn page_size(self) -> usize { 1 << self.page_shift }
    /// A table is one page of 8-byte descriptors.
    #[inline(always)]
    pub const fn index_bits(self) -> usize { self.page_shift - 3 }
    #[inline(always)]
    pub const fn entries(self) -> usize { 1 << self.index_bits() }
    /// VA bit where the trait-`level` index starts.
    #[inline(always)]
    pub const fn level_shift(self, level: usize) -> usize {
        self.page_shift + self.index_bits() * level
    }

    #[inline(always)]
    pub const fn level_size(self, level: usize) -> usize { 1 << self.level_shift(level) }

    #[inline(always)]
    pub const fn levels(self) -> usize { (self.va_bits - self.page_shift).div_ceil(self.index_bits()) }

    #[inline(always)]
    pub const fn root_entries(self) -> usize {
        1 << (self.va_bits - self.level_shift(self.levels() - 1))
    }
    /// First physical address past what the boot tables reach: three levels, under the first slot of a fourth.
    #[inline(always)]
    pub const fn boot_reach(self) -> u64 {
        let three = self.level_shift(3);
        1 << if self.va_bits < three { self.va_bits } else { three }
    }
    /// Root index is masked to the input range, so a TTBR1 address selects its low alias's slot.
    #[inline(always)]
    pub const fn vpn(self, va: usize, level: usize) -> usize {
        let mask = if self.root_entries() == self.entries() || level != self.levels() - 1 {
            self.entries() - 1
        } else {
            self.root_entries() - 1
        };
        (va >> self.level_shift(level)) & mask
    }

    #[inline(always)]
    pub const fn tsz(self) -> u64 { (64 - self.va_bits) as u64 }
    /// 4 KiB `0b00`, 64 KiB `0b01`, 16 KiB `0b10`.
    #[inline(always)]
    pub const fn tg0(self) -> u64 {
        match self.page_shift { 12 => 0b00, 16 => 0b01, _ => 0b10 }
    }
    /// Not TG0's encoding. 16 KiB `0b01`, 4 KiB `0b10`, 64 KiB `0b11`. `0b00` is reserved.
    #[inline(always)]
    pub const fn tg1(self) -> u64 {
        match self.page_shift { 14 => 0b01, 12 => 0b10, _ => 0b11 }
    }

    #[inline(always)]
    pub const fn kernel_va_offset(self) -> u64 { !((1u64 << self.va_bits) - 1) }
    /// Arm ARM D8.6: 16 pages at 4 KiB, 128 at 16 KiB, 32 at 64 KiB.
    #[inline(always)]
    pub const fn contig_pages(self) -> usize {
        match self.page_shift { 12 => 16, 14 => 128, _ => 32 }
    }

    #[inline(always)]
    pub const fn contig_size(self) -> usize { self.contig_pages() * self.page_size() }
    /// `TGran4` `[31:28]` and `TGran64` `[27:24]` are `0b1111` when absent. `TGran16` `[23:20]` is `0b0000` when absent.
    #[inline(always)]
    pub const fn supported_by(self, mmfr0: u64) -> bool {
        match self.page_shift {
            12 => (mmfr0 >> 28) & 0xF != 0xF,
            16 => (mmfr0 >> 24) & 0xF != 0xF,
            _ => (mmfr0 >> 20) & 0xF != 0,
        }
    }
}

pub const GRANULE: Granule = Granule::for_page_shift(PAGE_SHIFT, azos_arch_api::WIDE_VA);

pub const BOOT_WINDOW: u64 = 1 << 30;

/// PA 0 when DRAM starts at or above 1 GiB (QEMU virt devices sit below RAM). Otherwise the gigabyte after the DRAM window.
pub const fn boot_device_window(base_pa: u64) -> u64 {
    if base_pa >= BOOT_WINDOW { 0 } else { base_pa + BOOT_WINDOW }
}

/// `(level-2 index, address)` of the DRAM window's blocks that `is_ram(start, end)` denies. Never the first: it holds
/// the image, under a level-3 table.
pub fn boot_window_holes(g: Granule, base_pa: u64, is_ram: impl Fn(u64, u64) -> bool) -> impl Iterator<Item = (usize, u64)> {
    let block = g.level_size(1) as u64;
    let first = g.vpn(base_pa as usize, 1);
    (1..(BOOT_WINDOW / block) as usize)
        .map(move |i| (first + i, base_pa + i as u64 * block))
        .filter(move |&(_, pa)| !is_ram(pa, pa + block))
}
/// End of the alias window, or the level-2-aligned `ram_start` when that lies past it.
pub const fn boot_alias_extension_from(g: Granule, base_pa: u64, ram_start: u64) -> u64 {
    let from = base_pa + BOOT_WINDOW;
    let start = ram_start & !(g.level_size(1) as u64 - 1);
    if start > from { start } else { from }
}

/// At 16 and 64 KiB one root slot already holds the blocks after the window.
pub const fn boot_alias_extension_tables(g: Granule, base_pa: u64, ram_start: u64, end: u64) -> usize {
    let from = boot_alias_extension_from(g, base_pa, ram_start);
    let end = if end < g.boot_reach() { end } else { g.boot_reach() };
    if end <= from {
        return 0;
    }
    let span = g.level_size(2) as u64;
    let own = base_pa / span;
    let first = if from / span == own { own + 1 } else { from / span };
    let last = (end - 1) / span;
    if last < first { 0 } else { (last - first + 1) as usize }
}

/// A device neither boot gigabyte holds. 16 and 64 KiB root slots span 64 GiB and 4 TiB, so it may share the DRAM table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BootBlock {
    Covered,
    OutOfRange,
    /// `pa` shares the DRAM window's root slot.
    Shared { index: usize, block: u64 },
    /// Needs its own table. A 16 KiB granule has no level-2 block descriptor.
    Own { root: usize, index: usize, block: u64 },
}
pub const fn boot_device_block(g: Granule, base_pa: u64, pa: u64) -> BootBlock {
    let dev = boot_device_window(base_pa);
    if (pa >= base_pa && pa - base_pa < BOOT_WINDOW) || (pa >= dev && pa - dev < BOOT_WINDOW) {
        return BootBlock::Covered;
    }
    if pa >= g.boot_reach() {
        return BootBlock::OutOfRange;
    }
    let block = pa & !(g.level_size(1) as u64 - 1);
    let index = g.vpn(pa as usize, 1);
    let root = g.vpn(pa as usize, 2);
    if root == g.vpn(base_pa as usize, 2) {
        BootBlock::Shared { index, block }
    } else {
        BootBlock::Own { root, index, block }
    }
}
const _: () = assert!(GRANULE.page_size() == PAGE_SIZE);

pub const CONT_PAGES: usize = GRANULE.contig_pages();
/// A power of two and a divisor of one level-3 table, so a run never straddles two tables.
pub const CONT_SIZE: usize = GRANULE.contig_size();
const _: () = assert!(CONT_PAGES.is_power_of_two() && CONT_PAGES <= GRANULE.entries());

pub const ENTRIES_PER_TABLE: usize = GRANULE.entries();

pub const fn page_align_up(addr: usize) -> usize {
    (addr + PAGE_SIZE - 1) & !(PAGE_SIZE - 1)
}

pub const fn page_align_down(addr: usize) -> usize {
    addr & !(PAGE_SIZE - 1)
}

pub const fn is_page_aligned(addr: usize) -> bool {
    addr & (PAGE_SIZE - 1) == 0
}

const IDX_MASK: usize = GRANULE.entries() - 1;
const ROOT_MASK: usize = GRANULE.root_entries() - 1;
const IDX_BITS: usize = GRANULE.index_bits();

/// Plain constants, not `GRANULE.vpn`. Inlined into `mm`'s walks, this has to
/// fold to `(va >> (12 + 9 * level)) & 0x1FF` at 4 KiB even when `level` is a
/// loop variable.
#[inline]
pub const fn vpn(va: usize, level: usize) -> usize {
    let mask = if level == LEVELS - 1 { ROOT_MASK } else { IDX_MASK };
    (va >> (PAGE_SHIFT + IDX_BITS * level)) & mask
}
const _: () = assert!(vpn(0x7F_FFFF_F000, 2) == GRANULE.vpn(0x7F_FFFF_F000, 2));

#[path = "pte_fmt.rs"]
pub mod pte_fmt;
#[allow(unused_imports, reason = "the crate's public surface; a #[path] host include uses few of them")]
pub use pte_fmt::{empty, is_leaf, is_table, is_valid, make_table, phys_addr, AF};
use pte_fmt::{AP_EL0, AP_RO, CONT, DBM, OA_MASK, PXN, TYPE_TABLE_OR_PAGE, UXN, VALID};
const ATTRIDX_SHIFT: u32 = 2;
/// Idx 0 is Device-nGnRE (`0x04`), idx 1 Normal WB (`0xFF`), so a leaf and `mmu/setup.rs` cannot disagree.
pub const MAIR_IDX_DEVICE: u64 = 0;
pub const MAIR_IDX_NORMAL: u64 = 1;
pub const MAIR_IDX_NORMAL_NC: u64 = 2;
/// Same attribute as NC, own index, so a decoded leaf can tell WC from NC.
pub const MAIR_IDX_NORMAL_WC: u64 = 3;
pub const MAIR_ATTR_DEVICE_NGNRE: u64 = 0x04;
pub const MAIR_ATTR_NORMAL_WB: u64 = 0xFF;
pub const MAIR_ATTR_NORMAL_NC: u64 = 0x44;
pub const MAIR_VALUE: u64 = (MAIR_ATTR_NORMAL_WB << (8 * MAIR_IDX_NORMAL))
    | (MAIR_ATTR_DEVICE_NGNRE << (8 * MAIR_IDX_DEVICE))
    | (MAIR_ATTR_NORMAL_NC << (8 * MAIR_IDX_NORMAL_NC))
    | (MAIR_ATTR_NORMAL_NC << (8 * MAIR_IDX_NORMAL_WC));
const ATTRIDX_DEVICE: u64 = MAIR_IDX_DEVICE << ATTRIDX_SHIFT;
const ATTRIDX_NORMAL: u64 = MAIR_IDX_NORMAL << ATTRIDX_SHIFT;
const ATTRIDX_NORMAL_NC: u64 = MAIR_IDX_NORMAL_NC << ATTRIDX_SHIFT;
const ATTRIDX_NORMAL_WC: u64 = MAIR_IDX_NORMAL_WC << ATTRIDX_SHIFT;
/// Inner Shareable. Normal cacheable mappings on SMP must be IS.
const SH_INNER: u64 = 0b11 << 8;
const NG: u64 = 1 << 11;
const SW_COW: u64 = 1 << 55;
const SW_DIRTY: u64 = 1 << 56;

/// DBM is the indirect write bit under `A64_S1PIE`, and the dirty state's marker under `A64_HW_DIRTY` and `A64_DIRTY_FAULT` (neither with S1PIE).
/// Without `TCR_EL1.HD` the PE ignores it on a direct permission.
pub const WRITE_DBM: u64 = if azos_limits::A64_S1PIE_PROBE
    || azos_limits::A64_S1PIE_REQUIRE
    || azos_limits::A64_HW_DIRTY
    || azos_limits::A64_DIRTY_FAULT
{
    DBM
} else {
    0
};

/// A leaf with DBM keeps its write permission in AP\[2\] as the dirty state: clear is dirty (the PE clears it on a store through the leaf with `TCR_EL1.HD`, the fault handler without it), set is clean.
/// Only a leaf `A64_HW_DIRTY` or `A64_DIRTY_FAULT` marks this way carries state.
#[inline]
pub const fn hw_dirty(word: u64) -> Option<bool> {
    if (azos_limits::A64_HW_DIRTY || azos_limits::A64_DIRTY_FAULT) && word & DBM != 0 { Some(word & AP_RO == 0) } else { None }
}

/// Write protection with DBM kept: the next store sets the state again without a fault.
#[inline]
pub const fn clear_hw_dirty(word: u64) -> u64 {
    word | AP_RO
}

/// The state a store through the leaf would leave.
#[inline]
pub const fn set_hw_dirty(word: u64) -> u64 {
    word & !AP_RO
}

/// AF is always set.
fn attr_bits(perms: PagePerms) -> Result<u64, MmuError> {
    attr_bits_with(perms, WRITE_DBM)
}


pub fn attr_bits_with(perms: PagePerms, write_dbm: u64) -> Result<u64, MmuError> {
    if !perms.read {
        // VMSAv8 stage 1 has no EL0/EL1 "no read" encoding.
        return Err(MmuError::UnrepresentablePerms);
    }
    let mut attrs = AF | SH_INNER;
    attrs |= match perms.mem {
        MemType::WB => ATTRIDX_NORMAL,
        MemType::WC => ATTRIDX_NORMAL_WC,
        MemType::NC => ATTRIDX_NORMAL_NC,
        MemType::Device => ATTRIDX_DEVICE,
    };
    if perms.user {
        attrs |= AP_EL0;
        // EL1 must not execute a page EL0 can reach (ret2usr).
        attrs |= PXN;
    }
    if !perms.write {
        attrs |= AP_RO;
    } else {
        attrs |= write_dbm;
    }
    if !perms.exec {
        attrs |= PXN;
        if perms.user {
            attrs |= UXN;
        }
    }
    if !perms.user {
        // AP = 00 with UXN = 0 is EL0 execute-only. Kernel exec is decoded from PXN.
        attrs |= UXN;
    }
    if perms.user {
        attrs |= NG;
    }
    if perms.dirty {
        attrs |= SW_DIRTY;
    }
    if perms.guarded && perms.exec {
        attrs |= GP;
    }
    Ok(attrs)
}

/// FEAT_BTI guarded page. Reserved without the extension: a caller asks for it only where `Mmu::guards_user_text` says so.
const GP: u64 = 1 << 50;
pub const fn guarded(word: u64) -> u64 {
    word | GP
}

/// `0xF0` is Normal-Tagged, the type MTE checks. Gates vDSO `HWCAP_A64_MTE`.
pub const fn mair_has_tagged_normal() -> bool {
    let mut i = 0;
    while i < 8 {
        if (MAIR_VALUE >> (8 * i)) & 0xFF == 0xF0 {
            return true;
        }
        i += 1;
    }
    false
}

fn perms_from_attr_bits(word: u64) -> PagePerms {
    let user = word & AP_EL0 != 0;
    // A GCS leaf has AP[2] clear but grants no plain store. Decode it read-only or a rebuild becomes writable.
    let clean_writable = (azos_limits::A64_HW_DIRTY || azos_limits::A64_DIRTY_FAULT) && word & DBM != 0;
    let ro = (word & AP_RO != 0 && !clean_writable) || pie::is_gcs_leaf(word);
    // User exec comes from UXN. PXN is set on every user page (ret2usr), so
    // reading exec from PXN would strip it on a rewrite. Kernel leaves always
    // have UXN, so their exec comes from PXN.
    let exec = if user { word & UXN == 0 } else { word & PXN == 0 };
    PagePerms {
        read: true,
        write: !ro,
        exec,
        user,
        mem: match (word >> ATTRIDX_SHIFT) & 0b111 {
            MAIR_IDX_NORMAL => MemType::WB,
            MAIR_IDX_NORMAL_NC => MemType::NC,
            MAIR_IDX_NORMAL_WC => MemType::WC,
            _ => MemType::Device,
        },
        accessed: word & AF != 0,
        dirty: word & SW_DIRTY != 0,
        guarded: word & GP != 0,
    }
}

#[inline]
pub fn make_leaf(pa: usize, perms: PagePerms, level: usize) -> Result<u64, MmuError> {
    if pa & (PAGE_SIZE - 1) != 0 {
        return Err(MmuError::NotAligned);
    }
    let attrs = attr_bits(perms)?;
    let type_bit = if level == 0 { TYPE_TABLE_OR_PAGE } else { 0 };
    Ok(((pa as u64) & OA_MASK) | VALID | type_bit | attrs)
}

/// `run_pa` aligned to [`CONT_SIZE`]. Every member carries the same attributes.
#[inline]
pub fn make_contig_leaf(run_pa: usize, index: usize, perms: PagePerms) -> Result<u64, MmuError> {
    if run_pa & (CONT_SIZE - 1) != 0 || index >= CONT_PAGES {
        return Err(MmuError::NotAligned);
    }
    Ok(make_leaf(run_pa + index * PAGE_SIZE, perms, 0)? | CONT)
}

#[inline]
pub const fn is_contig(word: u64) -> bool {
    word & (VALID | CONT) == VALID | CONT
}

#[inline]
pub const fn clear_contig(word: u64) -> u64 {
    word & !CONT
}

#[inline]
pub fn perms_of(word: u64) -> PagePerms {
    perms_from_attr_bits(word)
}

/// Bit 55 also belongs to a page marker, so an invalid word is never COW.
#[inline]
pub const fn is_cow(word: u64) -> bool { is_valid(word) && word & SW_COW != 0 }

#[inline]
pub const fn share_cow(word: u64) -> u64 {
    share_cow_with(word, WRITE_DBM)
}

#[inline]
pub const fn share_cow_with(word: u64, write_dbm: u64) -> u64 {
    (word | AP_RO | SW_COW) & !write_dbm
}

#[inline]
pub const fn break_cow(word: u64) -> u64 {
    break_cow_with(word, WRITE_DBM)
}

#[inline]
pub const fn break_cow_with(word: u64, write_dbm: u64) -> u64 {
    (word & !SW_COW & !AP_RO) | SW_DIRTY | write_dbm
}

/// OR, not subtract: a physical address is never already in the upper half.
pub const KERNEL_VA_OFFSET: u64 = GRANULE.kernel_va_offset();
const _: () = assert!(
    PAGE_SHIFT != 12 || azos_arch_api::WIDE_VA || KERNEL_VA_OFFSET == 0xFFFF_FF80_0000_0000,
    "the 4 KiB build's upper half must stay where arch/aarch64/boot/linker-aarch64.ld links it",
);
/// Top of TTBR1's lower half. RAM never reaches it on a board this kernel boots.
pub const KSTACK_WINDOW_END: usize = (KERNEL_VA_OFFSET + (1u64 << (GRANULE.va_bits - 1))) as usize;

const TCR_T1SZ_SHIFT: u64 = 16;
const TCR_T1SZ_MASK: u64 = 0x3F << TCR_T1SZ_SHIFT;
/// Bit 23. Boot sets it. Clearing it is what turns TTBR1 walks on.
pub const TCR_EPD1: u64 = 1 << 23;
const TCR_IRGN1_SHIFT: u64 = 24;
const TCR_ORGN1_SHIFT: u64 = 26;
const TCR_SH1_SHIFT: u64 = 28;
const TCR_TG1_SHIFT: u64 = 30;

/// OR into a live `TCR_EL1`. Writing it alone clobbers TTBR0's fields.
/// Arm ARM §D8.2.10: `TG1 = 0b00` is reserved, 4 KiB is `0b10`. canary (a) swaps `0b10` for `0b00`.
pub const TCR_TTBR1_BITS: u64 = (GRANULE.tsz() << TCR_T1SZ_SHIFT) // T1SZ = 25 at 4/16 KiB
    | (0b01 << TCR_IRGN1_SHIFT)                             // IRGN1  Normal WB inner
    | (0b01 << TCR_ORGN1_SHIFT)                              // ORGN1  Normal WB outer
    | (0b11 << TCR_SH1_SHIFT)                                 // SH1    Inner shareable
    | (GRANULE.tg1() << TCR_TG1_SHIFT);                        // TG1    4 KiB = 0b10 (NOT TG0's 0b00)

/// Bit 56. Bit 55 is `E0PD0` and must stay clear: EL0 still walks TTBR0.
pub const TCR_E0PD1: u64 = 1 << 56;

#[inline]
pub const fn tcr_with_e0pd1(tcr: u64, on: bool) -> u64 {
    if on { tcr | TCR_E0PD1 } else { tcr & !TCR_E0PD1 }
}

#[inline]
pub const fn tcr_e0pd1(tcr: u64) -> bool {
    tcr & TCR_E0PD1 != 0
}

/// Bit 39.
pub const TCR_HA: u64 = 1 << 39;
/// Bit 40: the PE clears AP\[2\] of a DBM leaf on a store. Never set under `A64_S1PIE`, where DBM is an index bit.
pub const TCR_HD: u64 = 1 << 40;

#[inline]
pub const fn tcr_with_hd(tcr: u64) -> u64 {
    tcr | TCR_HD
}

#[inline]
pub const fn tcr_hd(tcr: u64) -> bool {
    tcr & TCR_HD != 0
}

#[inline]
pub const fn tcr_with_ha(tcr: u64) -> u64 {
    tcr | TCR_HA
}

#[inline]
pub const fn tcr_ha(tcr: u64) -> bool {
    tcr & TCR_HA != 0
}

/// The bits of `tcr` among `E0PD1`, `HA` and `HD` that a PE without FEAT_E0PD / FEAT_HAFDBS cannot hold, or that it must not (`hd_usable` false: no dirty-state update, or the Cortex-A55 erratum).
#[inline]
pub const fn tcr_controls_missing(tcr: u64, e0pd: bool, hafdbs: bool, hd_usable: bool) -> u64 {
    tcr & (if e0pd { 0 } else { TCR_E0PD1 } | if hafdbs { 0 } else { TCR_HA } | if hd_usable { 0 } else { TCR_HD })
}

/// Bits `[5:0]` of a live read, not the constant that asked for them.
#[inline]
pub const fn tcr_t0sz(tcr: u64) -> u64 {
    tcr & 0x3F
}

/// Bits `[21:16]`.
#[inline]
pub const fn tcr_t1sz(tcr: u64) -> u64 {
    (tcr & TCR_T1SZ_MASK) >> TCR_T1SZ_SHIFT
}

/// Bits `[34:32]`. Must match `ID_AA64MMFR0_EL1.PARange`, clamped.
#[inline]
pub const fn tcr_ips(tcr: u64) -> u64 {
    (tcr >> 32) & 0x7
}

/// Bit 36. A RES0 implementation ignores the request. The readback is what landed.
#[inline]
pub const fn tcr_as(tcr: u64) -> u64 {
    (tcr >> 36) & 0x1
}

#[cfg(test)]
#[path = "../cpu/midr.rs"]
mod midr;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clean_dbm_leaf_reads_writable() {
        let word = make_leaf(0x4000_0000, PagePerms::USER_RW, 0).unwrap();
        if !(azos_limits::A64_HW_DIRTY || azos_limits::A64_DIRTY_FAULT) {
            assert_eq!(hw_dirty(word), None, "no DBM, no state, whatever AP[2] says");
            return;
        }
        assert_eq!(hw_dirty(word), Some(true), "a fresh writable leaf is dirty");
        let clean = clear_hw_dirty(word);
        assert_eq!(hw_dirty(clean), Some(false));
        assert!(perms_of(clean).write, "a clean leaf with DBM is still writable");
        assert_eq!(clean & !AP_RO, word, "only AP[2] differs");
        assert_eq!(set_hw_dirty(clean), word, "the handler's store of the state undoes the clean");
    }

    #[test]
    fn cow_leaf_never_carries_dbm() {
        let word = make_leaf(0x4000_0000, PagePerms::USER_RW, 0).unwrap();
        for w in [word, clear_hw_dirty(word)] {
            let cow = share_cow(w);
            assert_eq!(cow & DBM, 0, "a shared leaf must fault on a store");
            assert!(!perms_of(cow).write);
            assert_eq!(hw_dirty(cow), None);
        }
        let ro = make_leaf(0x4000_0000, PagePerms { write: false, ..PagePerms::USER_RW }, 0).unwrap();
        assert_eq!(ro & DBM, 0, "a read-only leaf has no DBM");
        assert!(!perms_of(ro).write);
        assert_eq!(break_cow(share_cow(word)) & DBM, WRITE_DBM, "breaking the share restores it");
    }

    #[test]
    fn dbm_erratum_cores_are_refused() {
        use super::midr::Midr;
        let mk = |implementer, part_num| Midr { raw: 0, implementer, variant: 2, architecture: 0xF, part_num, revision: 0 };
        assert!(mk(Midr::IMPL_ARM, Midr::PART_CORTEX_A55).dbm_update_erratum());
        assert!(mk(Midr::IMPL_QUALCOMM, Midr::PART_QCOM_KRYO_4XX_SILVER).dbm_update_erratum());
        assert!(!mk(Midr::IMPL_ARM, Midr::PART_CORTEX_A76).dbm_update_erratum());
        assert!(!mk(Midr::IMPL_QUALCOMM, Midr::PART_CORTEX_A55).dbm_update_erratum(), "the part field is per implementer");
    }

    #[test]
    fn tcr_hd_follows_the_cpu() {
        let tcr = tcr_with_hd(tcr_with_ha(0));
        assert_eq!(tcr_controls_missing(tcr, true, true, true), 0);
        assert_eq!(tcr_controls_missing(tcr, true, true, false), TCR_HD, "HD is stripped where it is not usable");
        assert_eq!(tcr_controls_missing(tcr, true, false, true), TCR_HA);
    }

    #[test]
    fn user_rx_sets_pxn_but_decodes_executable() {
        let word = make_leaf(0x4000_0000, PagePerms::USER_RX, 0).unwrap();
        assert_ne!(word & PXN, 0, "user RX page must set PXN (ret2usr hardening)");
        assert_eq!(word & UXN, 0, "user RX page must NOT set UXN — EL0 may execute it");
        let decoded = perms_of(word);
        assert!(decoded.exec, "decode must still report exec=true for a user RX page");
        assert!(decoded.user);
        assert!(!decoded.write);
    }

    #[test]
    fn user_rw_sets_pxn_and_uxn_decodes_non_executable() {
        let word = make_leaf(0x4000_0000, PagePerms::USER_RW, 0).unwrap();
        assert_ne!(word & PXN, 0, "user RW page must set PXN");
        assert_ne!(word & UXN, 0, "user RW page must set UXN — EL0 must not execute it");
        let decoded = perms_of(word);
        assert!(!decoded.exec);
        assert!(decoded.user);
        assert!(decoded.write);
    }

    #[test]
    fn kernel_only_pages_are_never_el0_executable() {
        let rx = make_leaf(0x4000_0000, PagePerms::KERNEL_RX, 0).unwrap();
        assert_eq!(rx & PXN, 0, "kernel RX page must not set PXN");
        assert_ne!(rx & UXN, 0, "kernel RX page must set UXN — EL0 must never execute kernel text");
        assert!(perms_of(rx).exec);

        let rw = make_leaf(0x4000_0000, PagePerms::KERNEL_RW, 0).unwrap();
        assert_ne!(rw & PXN, 0, "kernel RW (non-exec) page must set PXN");
        assert!(!perms_of(rw).exec);
    }

    #[test]
    fn round_trip_every_named_perm() {
        for p in [
            PagePerms::KERNEL_RW, PagePerms::KERNEL_RX, PagePerms::KERNEL_RO,
            PagePerms::KERNEL_RWX, PagePerms::USER_RW, PagePerms::USER_RX,
            PagePerms::USER_RO, PagePerms::MMIO,
        ] {
            let word = make_leaf(0x4000_1000, p, 0).unwrap();
            let back = perms_of(word);
            assert_eq!(back.read, p.read);
            assert_eq!(back.write, p.write);
            assert_eq!(back.exec, p.exec, "exec mismatch for {:?}", p);
            assert_eq!(back.user, p.user);
        }
    }

    /// The GP bit is on executable pages only, and a rebuild of the leaf keeps it.
    #[test]
    fn guarded_text_round_trips() {
        for user in [PagePerms::USER_RX, PagePerms::USER_RO, PagePerms::USER_RW] {
            let word = make_leaf(0x4000_1000, PagePerms { guarded: true, ..user }, 0).unwrap();
            assert_eq!(word & GP != 0, user.exec, "{user:?}");
            assert_eq!(perms_of(word).guarded, user.exec);
            assert_eq!(make_leaf(0x4000_1000, user, 0).unwrap() & GP, 0);
        }
    }

    #[test]
    fn tcr_e0pd1_is_bit_56_and_touches_nothing_else() {
        assert_eq!(TCR_E0PD1, 1u64 << 56);
        let tcr = TCR_TTBR1_BITS | 25 | (1 << 36);
        let on = tcr_with_e0pd1(tcr, true);
        assert_eq!(on ^ tcr, 1 << 56);
        assert!(tcr_e0pd1(on) && !tcr_e0pd1(tcr));
        assert_eq!(on & (1 << 55), 0, "E0PD0 must stay clear");
        assert_eq!(tcr_with_e0pd1(on, false), tcr);
        assert_eq!(tcr_with_e0pd1(on, true), on, "idempotent");
        assert_eq!(tcr_with_e0pd1(u64::MAX, false), u64::MAX & !(1 << 56));
    }

    #[test]
    fn e0pd1_is_set_only_when_the_policy_and_the_cpu_agree() {
        use azos_arch_api::isa::ExtPolicy;
        for (policy, present, want) in [
            (ExtPolicy::Never, true, false), (ExtPolicy::Never, false, false),
            (ExtPolicy::Probe, true, true), (ExtPolicy::Probe, false, false),
            (ExtPolicy::Require, true, true),
        ] {
            let tcr = tcr_with_e0pd1(TCR_TTBR1_BITS, policy.gate(present));
            assert_eq!(tcr_e0pd1(tcr), want, "{policy:?} present={present}");
        }
    }

    #[test]
    fn boot_alias_extension_counts_the_slots_past_the_window() {
        let n = |base, start, end| boot_alias_extension_tables(Granule::for_page_shift(12, false), base, start, end);
        let gib = 1u64 << 30;
        assert_eq!(n(gib, gib, 2 * gib), 0);
        assert_eq!(boot_alias_extension_tables(Granule::for_page_shift(14, false), gib, gib, 6 * gib), 0);
        assert_eq!(n(gib, gib, 6 * gib), 4);
        assert_eq!(n(gib, gib, 6 * gib - 4096), 4);
        assert_eq!(n(gib, gib, 9 * gib), 7);
        assert_eq!(n(0, 0, 8 * gib), 7);
        assert_eq!(n(0, 0, gib), 0);
        assert_eq!(n(0, 0, 3 * gib / 2), 1);
    }
}
