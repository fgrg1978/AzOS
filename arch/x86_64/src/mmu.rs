// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Bit 7 is PS above level 0 and PAT at level 0. Neither PAT bit is set, so [`phys_addr`] needs no level.
//! CR3 bit 63 is never set. A write drops every non-global entry of the incoming PCID.
//! Kernel leaves carry G only while every user root shares the kernel half. A changed kernel mapping needs `invlpg` or a flush that includes globals (`invpcid` type 2 or a CR4.PGE toggle).

use azos_arch_api::{MemType, MmuError, PagePerms};

// `#[path]` so a host suite that includes this file still finds the same module.
#[path = "mmu/kaslr.rs"]
pub mod kaslr;
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
#[path = "mmu/kaslr_boot.rs"]
pub mod kaslr_boot;


#[path = "mmu/ptwin.rs"]
pub mod ptwin;

#[path = "mmu/isolate.rs"]
pub mod isolate;


pub const PAGE_SIZE: usize = azos_arch_api::PAGE_SIZE;

pub const PAGE_SHIFT: usize = azos_arch_api::PAGE_SHIFT;
const _: () = assert!(PAGE_SHIFT == 12, "x86_64 has 4 KiB base pages only");


pub const PT_ENTRIES: usize = 512;

pub const IDX_BITS: usize = 9;

pub const LEVELS_4: usize = 4;

pub const LEVELS_5: usize = 5;
/// The deepest level a leaf may sit at (PDPT, 1 GiB).
pub const MAX_LEAF_LEVEL: usize = 2;

pub const P: u64 = 1 << 0;
/// Writable. CR0.WP makes it bind the kernel too.
pub const RW: u64 = 1 << 1;
/// User (CPL 3). Effective only when set at every level.
pub const US: u64 = 1 << 2;
/// PAT index bit 0.
pub const PWT: u64 = 1 << 3;
/// PAT index bit 1.
pub const PCD: u64 = 1 << 4;
pub const A: u64 = 1 << 5;
/// Leaves only.
pub const D: u64 = 1 << 6;
/// Page size: a leaf at level 1 (2 MiB) or 2 (1 GiB).
pub const PS: u64 = 1 << 7;
/// PAT index bit 2 of a level-0 leaf (same position as [`PS`]). Never set.
pub const PAT_4K: u64 = 1 << 7;
/// Global: survives a CR3 write (CR4.PGE). Kernel leaves only.
pub const G: u64 = 1 << 8;
/// Software (ignored by the walker): copy-on-write shared leaf.
pub const SW_COW: u64 = 1 << 9;
/// Software: text of an image that has landing pads throughout. The CPU checks them per thread (IA32_U_CET), not per page: the
/// first entry into the image reads this.
pub const SW_PADS: u64 = 1 << 10;
/// Software: the page was written, on a leaf that no longer lets it be. The CPU takes a read-only leaf with D set for a shadow
/// stack, and with [`SAVE_DIRTY`] no other leaf has that form.
pub const SW_DIRTY: u64 = 1 << 58;
/// Kconfig `X86_CET_USER_SHSTK`. Without a shadow stack the CPU gives the form no meaning, and D stays where it is.
const SAVE_DIRTY: bool = azos_limits::X86_CET_USER_SHSTK;
/// PAT index bit 2 of a PS leaf. Never set.
pub const PAT_HUGE: u64 = 1 << 12;
/// Execute-disable (EFER.NXE; reserved, and a #PF, without it).
pub const NX: u64 = 1 << 63;

/// Bits 12..51. 52 is the architectural MAXPHYADDR. CPUID.80000008H:EAX[7:0] may be lower, and a PA above it is a reserved-bit #PF.
pub const PHYS_MASK: u64 = 0x000F_FFFF_FFFF_F000;

/// What `protect` rewrites.
const ATTR_MASK: u64 = RW | US | PWT | PCD | A | D | G | NX | SW_PADS | SW_DIRTY;

#[inline]
pub const fn level_shift(level: usize) -> usize {
    PAGE_SHIFT + IDX_BITS * level
}

#[inline]
pub const fn level_size(level: usize) -> usize {
    1 << level_shift(level)
}

/// LA57 only adds level 4. The split below it is the same at both depths.
#[inline]
pub const fn vpn(va: usize, level: usize) -> usize {
    (va >> level_shift(level)) & (PT_ENTRIES - 1)
}

#[inline]
pub const fn va_bits(levels: usize) -> usize {
    level_shift(levels)
}

/// Bits 63..va_bits-1 all equal. A non-canonical access is a #GP, not a #PF.
#[inline]
pub const fn is_canonical(va: usize, levels: usize) -> bool {
    let top = (va as i64) >> (va_bits(levels) - 1);
    top == 0 || top == -1
}

/// Upper half of the root. Every user root shares those next-level tables.
pub const KERNEL_HALF_FIRST_SLOT: usize = PT_ENTRIES / 2;

/// The last page below this stays unmapped. `sysret` to a non-canonical RIP is a #GP.
#[inline]
pub const fn user_top(levels: usize) -> usize {
    1 << (va_bits(levels) - 1)
}

/// Top 2 GiB. `-mcmodel=kernel` sign-extends 32-bit absolute references, so the image has to sit here. RAM is [`DIRECT_MAP_BASE`].
/// The physical place is not a constant. [`image_phys`] is `va - KERNEL_VA_OFFSET + slide`.
pub const KERNEL_VA_OFFSET: u64 = 0xFFFF_FFFF_8000_0000;

pub const KERNEL_IMAGE_BASE: u64 = KERNEL_VA_OFFSET;
/// A 512 GiB boundary, so the first PDPT indexes PA directly. Canonical under LA57 too, so one constant serves both depths.
pub const DIRECT_MAP_BASE: u64 = 0xFFFF_8880_0000_0000;
/// 64 TiB. RAM above it stays out of the frame allocator.
pub const DIRECT_MAP_BYTES: u64 = 1 << 46;
/// PML4 slot 256, which nothing else uses. At most 512 GiB.
pub const KSTACK_WINDOW_END: usize = 0xFFFF_8080_0000_0000;
/// Built before the memory map is known. RAM past this is added before the first frame there is touched.
pub const BOOT_MAP_GIB: usize = 4;
const _: () = assert!(BOOT_MAP_GIB <= 4, "boot.S puts bits 32..33 of a 2 MiB frame in the high dword");
/// One PDPT page, so 512 GiB.
pub const BOOT_MAP_MAX_BYTES: u64 = (PT_ENTRIES as u64) << 30;

/// The directories come from RAM, not `.bss`, so they are zeroed before the 2 MiB leaves are written.
pub fn fill_boot_extension(pdpt: &mut [u64; PT_ENTRIES], pds: &mut [[u64; PT_ENTRIES]], pd_pa: u64, end: u64) -> usize {
    let gib = |n: u64| n << 30;
    let first = BOOT_MAP_GIB as u64;
    let added = (end.saturating_add(gib(1) - 1) >> 30).saturating_sub(first).min(pds.len() as u64) as usize;
    for (i, pd) in pds[..added].iter_mut().enumerate() {
        fill_boot_gib(pd, gib(first + i as u64), end);
        pdpt[BOOT_MAP_GIB + i] = (pd_pa + 4096 * i as u64) | BOOT_P_RW;
    }
    added
}

const BOOT_P_RW: u64 = 0x3;

/// 1:1 leaves of 2 MiB from `base`, a whole GiB or up to `end`.
fn fill_boot_gib(pd: &mut [u64; PT_ENTRIES], base: u64, end: u64) {
    const LEAF_2M: u64 = 0x83;
    for (j, e) in pd.iter_mut().enumerate() {
        let pa = base + ((j as u64) << 21);
        *e = if pa < end { pa | LEAF_2M } else { 0 };
    }
}

/// How many GiB past the boot map the firmware's tables may lie in.
pub const BOOT_FAR_GIB: usize = 4;

/// Map the GiB of `pa` 1:1 for a firmware table past the boot map, with the next free of `pds` (zeroed, at physical `pd_pa`). False with none left, or past the PDPT.
/// The leaves are those of [`fill_boot_extension`], which may replace the entry later: a TLB entry of either serves the other.
pub fn map_boot_gib(pdpt: &mut [u64; PT_ENTRIES], pds: &mut [[u64; PT_ENTRIES]; BOOT_FAR_GIB], pd_pa: u64, pa: u64) -> bool {
    let gib = (pa >> 30) as usize;
    if gib >= PT_ENTRIES {
        return false;
    }
    if pdpt[gib] != 0 {
        return true;
    }
    let Some((i, pd)) = pds.iter_mut().enumerate().find(|(_, pd)| pd[0] == 0) else { return false };
    fill_boot_gib(pd, (gib as u64) << 30, u64::MAX);
    pdpt[gib] = (pd_pa + 4096 * i as u64) | BOOT_P_RW;
    true
}
const _: () = assert!(KERNEL_VA_OFFSET & ((1 << 30) - 1) == 0, "1 GiB-aligned: the boot tables map it with PDPT entries");
const _: () = assert!(vpn(KERNEL_VA_OFFSET as usize, 3) == PT_ENTRIES - 1);
const _: () = assert!(vpn(KERNEL_VA_OFFSET as usize, 4) == PT_ENTRIES - 1);
const _: () = assert!(vpn(KERNEL_VA_OFFSET as usize, 2) == PT_ENTRIES - 2);
const _: () = assert!(!is_user_va(KERNEL_VA_OFFSET as usize, LEVELS_4) && !is_user_va(KERNEL_VA_OFFSET as usize, LEVELS_5));
const _: () = assert!(DIRECT_MAP_BASE & ((1 << 39) - 1) == 0, "512 GiB-aligned: boot.S points its slot at the 1:1 PDPT");
const _: () = assert!(vpn(DIRECT_MAP_BASE as usize, 3) >= KERNEL_HALF_FIRST_SLOT);
const _: () = assert!(vpn(DIRECT_MAP_BASE as usize, 4) == vpn(KERNEL_VA_OFFSET as usize, 4));
const _: () = assert!(is_canonical(DIRECT_MAP_BASE as usize, LEVELS_4) && is_canonical(DIRECT_MAP_BASE as usize, LEVELS_5));
const _: () = assert!(vpn((DIRECT_MAP_BASE + DIRECT_MAP_BYTES - 1) as usize, 3) < vpn(KERNEL_VA_OFFSET as usize, 3),
    "the direct map ends below the image's slot");

/// `link VA - KERNEL_VA_OFFSET`, wrapping. 0 on PVH. Page-aligned when Limine placed the image. KASLR records `-s` because the run VA is `link + s`.
static IMAGE_SLIDE: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

pub fn set_image_slide(slide: u64) {
    IMAGE_SLIDE.store(slide, core::sync::atomic::Ordering::Release);
}

#[inline]
pub fn image_slide() -> u64 {
    IMAGE_SLIDE.load(core::sync::atomic::Ordering::Relaxed)
}

#[inline]
pub const fn image_phys_with(va: u64, slide: u64) -> u64 {
    va.wrapping_sub(KERNEL_VA_OFFSET).wrapping_add(slide)
}

#[inline]
pub fn image_phys(va: u64) -> u64 {
    image_phys_with(va, image_slide())
}

#[inline]
pub const fn slide_for(link_va: u64, phys: u64) -> u64 {
    phys.wrapping_sub(link_va.wrapping_sub(KERNEL_VA_OFFSET))
}

/// One page directory. The first GiB at [`KERNEL_VA_OFFSET`] (PDPT slot 510).
pub const IMAGE_WINDOW: u64 = 1 << 30;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ImageMapError {
    NotAligned,
    Empty,
    OutsideWindow,
    TooManyTables,
}

/// Every entry is written once, so rebuilding over a map a CPU is already on never shows a half-built table.
/// A loader-chosen physical base is not 2 MiB-aligned, so this map uses a table per 2 MiB. `vmm::map_kernel_image` uses large pages where the two addresses agree.
pub fn fill_image_map(
    pd: &mut [u64; PT_ENTRIES],
    pts: &mut [[u64; PT_ENTRIES]],
    pt_pa: impl Fn(usize) -> u64,
    start_va: u64,
    end_va: u64,
    slide: u64,
) -> Result<usize, ImageMapError> {
    if start_va & 0xFFF != 0 || slide & 0xFFF != 0 {
        return Err(ImageMapError::NotAligned);
    }
    if end_va <= start_va {
        return Err(ImageMapError::Empty);
    }
    let end_va = (end_va + 0xFFF) & !0xFFF;
    if start_va < KERNEL_VA_OFFSET || end_va - KERNEL_VA_OFFSET > IMAGE_WINDOW {
        return Err(ImageMapError::OutsideWindow);
    }
    let first = ((start_va - KERNEL_VA_OFFSET) >> 21) as usize;
    let last = ((end_va - 1 - KERNEL_VA_OFFSET) >> 21) as usize;
    let n = last - first + 1;
    if n > pts.len() {
        return Err(ImageMapError::TooManyTables);
    }
    for (k, pt) in pts.iter_mut().enumerate().take(n) {
        let slot = first + k;
        pd[slot] = pt_pa(k) | P | RW;
        for (j, e) in pt.iter_mut().enumerate() {
            let va = KERNEL_VA_OFFSET + ((slot as u64) << 21) + ((j as u64) << 12);
            *e = if va >= start_va && va < end_va { image_phys_with(va, slide) | P | RW } else { 0 };
        }
    }
    Ok(n)
}

#[inline]
pub const fn is_user_va(va: usize, levels: usize) -> bool {
    va < user_top(levels)
}

pub const IA32_PAT: u32 = 0x277;
pub const PAT_UC: u64 = 0x00;
pub const PAT_WC: u64 = 0x01;
pub const PAT_WT: u64 = 0x04;
pub const PAT_WP: u64 = 0x05;
pub const PAT_WB: u64 = 0x06;
pub const PAT_UC_MINUS: u64 = 0x07;
/// Linux's layout. Index 0 WB, 1 WC, 2 UC-, 3 UC, 4 WB, 5 WP, 6 UC-, 7 WT. This port uses 0, 1 (WC, PWT), 2 (UC-, PCD) and 3 (UC, PCD|PWT).
pub const PAT_VALUE: u64 = PAT_WB
    | (PAT_WC << 8)
    | (PAT_UC_MINUS << 16)
    | (PAT_UC << 24)
    | (PAT_WB << 32)
    | (PAT_WP << 40)
    | (PAT_UC_MINUS << 48)
    | (PAT_WT << 56);

/// The PAT bit is never set, so the index is PCD:PWT.
#[inline]
pub const fn pat_index(word: u64) -> u64 {
    ((word & PCD) >> 3) | ((word & PWT) >> 3)
}

#[inline]
pub const fn memory_type(word: u64) -> u64 {
    (PAT_VALUE >> (8 * pat_index(word))) & 0xFF
}

use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

/// Paging depth: [`LEVELS_4`], or [`LEVELS_5`] when boot.S set CR4.LA57.
static LEVELS: AtomicUsize = AtomicUsize::new(LEVELS_4);
/// CPUID.80000001H:EDX[26] and Kconfig `X86_GBPAGES` allow 1 GiB leaves.
static GBPAGES: AtomicBool = AtomicBool::new(false);
/// CR4.PCIDE is set: CR3 carries a PCID.
static PCID_ON: AtomicBool = AtomicBool::new(false);
/// `invpcid` may be executed (CPUID.(7,0):EBX[10] and Kconfig `X86_PCID`).
static INVPCID_ON: AtomicBool = AtomicBool::new(false);
/// CR4.SMAP is set: user accesses need the `stac` window.
static SMAP_ON: AtomicBool = AtomicBool::new(false);

/// Kconfig `X86_LA57` is `n`: the depth is a compile-time 4.
const LA57_NEVER: bool = !azos_arch_api::isa::x86_64::LA57.allowed();
/// Kconfig `X86_KERNEL_GLOBAL_PAGES`.
const KERNEL_GLOBAL: bool = azos_limits::X86_KERNEL_GLOBAL_PAGES;

/// Does the TLB treat a kernel leaf as global? With the kernel isolated CR4.PGE is off, whatever the leaves say: a global entry would outlive the change of root.
#[inline]
pub fn kernel_global() -> bool {
    KERNEL_GLOBAL && !isolate::on()
}

/// Kconfig `X86_LA57` for boot.S, which picks the depth before long mode:
/// 0 = n, 1 = probe, 2 = require.
#[no_mangle]
pub static AZOS_X86_LA57_POLICY: u32 = match azos_arch_api::isa::x86_64::LA57 {
    azos_arch_api::isa::ExtPolicy::Never => 0,
    azos_arch_api::isa::ExtPolicy::Probe => 1,
    azos_arch_api::isa::ExtPolicy::Require => 2,
};

#[inline]
pub fn levels() -> usize {
    if LA57_NEVER { LEVELS_4 } else { LEVELS.load(Ordering::Relaxed) }
}

pub fn set_levels(levels: usize) {
    LEVELS.store(if levels == LEVELS_5 && !LA57_NEVER { LEVELS_5 } else { LEVELS_4 }, Ordering::Relaxed);
}

#[inline]
pub fn gbpages() -> bool {
    GBPAGES.load(Ordering::Relaxed)
}

pub fn set_gbpages(on: bool) {
    GBPAGES.store(on, Ordering::Relaxed);
}

#[inline]
pub fn pcid_on() -> bool {
    PCID_ON.load(Ordering::Relaxed)
}

#[inline]
pub fn invpcid_on() -> bool {
    INVPCID_ON.load(Ordering::Relaxed)
}

/// The PCID ring 3 runs in, for the space the kernel holds in `pcid`. `None`: they are one, or there are none.
#[inline]
pub fn user_pcid(pcid: u16) -> Option<u16> {
    (isolate::on() && pcid_on()).then_some(pcid | isolate::USER_PCID)
}

#[inline]
pub fn smap_on() -> bool {
    SMAP_ON.load(Ordering::Relaxed)
}

#[inline]
pub const fn empty() -> u64 { 0 }

#[inline]
pub const fn is_valid(word: u64) -> bool { word & P != 0 }

/// A pointer to the next-level table when read AT `level`: present, above
/// level 0, PS clear (PS is reserved in PML4/PML5 entries, so always clear
/// there).
#[inline]
pub const fn is_table(word: u64, level: usize) -> bool {
    level > 0 && is_valid(word) && word & PS == 0
}

/// A leaf when read AT `level`: present, and level 0 (bit 7 is PAT there,
/// not PS), or PS set at level 1 / 2.
#[inline]
pub const fn is_leaf(word: u64, level: usize) -> bool {
    is_valid(word) && (level == 0 || (level <= MAX_LEAF_LEVEL && word & PS != 0))
}

/// The physical address a table pointer or a leaf names (bits 12..51; bit
/// 12 of a PS leaf is the PAT bit, never set by this port, and zero anyway
/// for a 2 MiB-aligned frame).
#[inline]
pub const fn phys_addr(word: u64) -> usize {
    (word & PHYS_MASK) as usize
}

/// A table pointer: P|RW|US. The walker ANDs RW and US over every level
/// and ORs NX, so the leaf alone decides the permissions.
#[inline]
pub const fn make_table(pa: usize) -> u64 {
    ((pa as u64) & PHYS_MASK) | P | RW | US
}

/// `read: false` has no encoding. A present page is readable. W+X is representable. W^X is mm's rule.
pub const fn attr_bits(perms: PagePerms) -> Result<u64, MmuError> {
    match attr_bits_with(perms, KERNEL_GLOBAL) {
        Ok(a) => Ok(finished(perms, a, SAVE_DIRTY)),
        e => e,
    }
}

/// The dirty state in its place, and the one leaf that is read only and dirty: a shadow-stack page, which the model writes as
/// ring 3's data that is guarded, read only and dirty.
pub const fn finished(perms: PagePerms, attrs: u64, save: bool) -> u64 {
    if save && perms.guarded && perms.dirty && perms.user && !perms.write && !perms.exec {
        attrs | SW_PADS
    } else {
        settled(attrs, save)
    }
}

/// A page only calls and returns write.
#[inline]
pub const fn is_shadow(word: u64) -> bool { word & (RW | US | D | NX | SW_PADS) == US | D | NX | SW_PADS }

/// `word` with its dirty state where its write permission wants it: in D while the CPU may set it, in [`SW_DIRTY`] on a leaf that is
/// read only. With `save` off, `word` as it is.
pub const fn settled(word: u64, save: bool) -> u64 {
    if !save {
        word
    } else if word & RW == 0 {
        if word & D != 0 { word & !D | SW_DIRTY } else { word }
    } else if word & SW_DIRTY != 0 {
        word & !SW_DIRTY | D
    } else {
        word
    }
}

/// Written since it was last cleaned?
#[inline]
pub const fn is_dirty(word: u64) -> bool { word & (D | SW_DIRTY) != 0 }

#[inline]
pub const fn set_dirty(word: u64) -> u64 { settled(word | D, SAVE_DIRTY) }

#[inline]
pub const fn clear_dirty(word: u64) -> u64 { word & !(D | SW_DIRTY) }

/// [`attr_bits`] with the G policy passed in. The host tests call this.
pub const fn attr_bits_with(perms: PagePerms, kernel_global: bool) -> Result<u64, MmuError> {
    if !perms.read {
        return Err(MmuError::UnrepresentablePerms);
    }
    let mut a = 0;
    if perms.write { a |= RW; }
    if perms.user {
        a |= US;
    } else if kernel_global {
        a |= G;
    }
    if !perms.exec { a |= NX; }
    a |= match perms.mem {
        MemType::WB => 0,
        MemType::WC => PWT,
        MemType::NC => PCD,
        MemType::Device => PCD | PWT,
    };
    if perms.accessed { a |= A; }
    if perms.dirty { a |= D; }
    if perms.guarded && perms.exec { a |= SW_PADS; }
    Ok(a)
}

/// Level-independent. Bit 7 is PAT or PS depending on the level, and neither is an attribute here.
pub const fn perms_from_bits(word: u64) -> PagePerms {
    PagePerms {
        read: true,
        write: word & RW != 0,
        exec: word & NX == 0,
        user: word & US != 0,
        mem: match pat_index(word) {
            0 => MemType::WB,
            1 => MemType::WC,
            2 => MemType::NC,
            _ => MemType::Device,
        },
        accessed: word & A != 0,
        dirty: is_dirty(word),
        guarded: word & SW_PADS != 0,
    }
}

/// No leaf exists at level 3 or 4. A level-2 leaf needs [`gbpages`].
pub fn make_leaf(pa: usize, perms: PagePerms, level: usize) -> Result<u64, MmuError> {
    make_leaf_with(pa, perms, level, gbpages())
}

/// [`make_leaf`] with the 1 GiB capability passed in.
pub const fn make_leaf_with(pa: usize, perms: PagePerms, level: usize, gb: bool)
    -> Result<u64, MmuError>
{
    if level > MAX_LEAF_LEVEL || (level == MAX_LEAF_LEVEL && !gb) {
        return Err(MmuError::UnrepresentablePerms);
    }
    if pa & (level_size(level) - 1) != 0 {
        return Err(MmuError::NotAligned);
    }
    if (pa as u64) & !PHYS_MASK != 0 {
        return Err(MmuError::BadPhys);
    }
    let attrs = match attr_bits(perms) {
        Ok(a) => a,
        Err(e) => return Err(e),
    };
    let ps = if level > 0 { PS } else { 0 };
    Ok((pa as u64) | P | ps | attrs)
}

#[inline]
pub const fn perms_of(word: u64) -> PagePerms { perms_from_bits(word) }

#[inline]
pub const fn is_cow(word: u64) -> bool { word & P != 0 && word & SW_COW != 0 }

#[inline]
pub const fn share_cow(word: u64) -> u64 { settled((word & !RW) | SW_COW, SAVE_DIRTY) }

#[inline]
pub const fn break_cow(word: u64) -> u64 { (word & !(SW_COW | SW_DIRTY)) | RW | D }

/// The PCID when CR4.PCIDE is set. PWT/PCD otherwise, and those stay 0.
pub const CR3_PCID_MASK: u64 = 0xFFF;
/// CR3 bit 63. Keep the incoming PCID's entries. Never set. A write drops them.
pub const CR3_NOFLUSH: u64 = 1 << 63;
pub const PCID_BITS: u32 = 12;

/// The 16-bit ASID truncates to 12 bits. That is harmless only because every write flushes the incoming PCID ([`CR3_NOFLUSH`] stays clear).
#[inline]
pub const fn make_cr3(root_phys: usize, asid: u16, pcid: bool) -> u64 {
    let tag = if pcid { (asid as u64) & CR3_PCID_MASK } else { 0 };
    ((root_phys as u64) & PHYS_MASK) | tag
}

#[inline]
pub const fn cr3_root(cr3: u64) -> usize { (cr3 & PHYS_MASK) as usize }

#[inline]
pub const fn cr3_pcid(cr3: u64) -> u16 { (cr3 & CR3_PCID_MASK) as u16 }

/// Edits entries only. The caller owns the TLB (`flush_tlb_page` for a new or widened mapping, `tlb_shootdown` for a removal, downgrade or repoint).
pub trait TableMem {
    fn read(&self, table: usize, idx: usize) -> u64;
    fn write(&mut self, table: usize, idx: usize, word: u64);
    /// A zeroed, 4 KiB-aligned frame, or `None`.
    fn alloc_table(&mut self) -> Option<usize>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WalkError {
    NotCanonical,
    Misaligned,
    NoMemory,
    AlreadyMapped,
    /// Splitting a larger leaf is the caller's policy.
    HugeLeafInTheWay,
    NotMapped,
    Mmu(MmuError),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Leaf {
    pub word: u64,
    /// 0, 1 or 2.
    pub level: usize,
    pub phys: usize,
}
fn descend<M: TableMem>(mem: &mut M, root: usize, levels: usize, va: usize,
                        stop_level: usize, alloc: bool) -> Result<(usize, usize), WalkError> {
    if !is_canonical(va, levels) {
        return Err(WalkError::NotCanonical);
    }
    let mut table = root;
    let mut level = levels - 1;
    while level > stop_level {
        let idx = vpn(va, level);
        let w = mem.read(table, idx);
        if is_table(w, level) {
            table = phys_addr(w);
        } else if is_leaf(w, level) {
            return Err(WalkError::HugeLeafInTheWay);
        } else if !alloc {
            return Err(WalkError::NotMapped);
        } else if w != 0 {
            // A non-empty word that is no table (a parked block): not a table to enter.
            return Err(WalkError::AlreadyMapped);
        } else {
            let t = mem.alloc_table().ok_or(WalkError::NoMemory)?;
            mem.write(table, idx, make_table(t));
            table = t;
        }
        level -= 1;
    }
    Ok((table, vpn(va, stop_level)))
}

/// `leaf_level` 0 is 4 KiB, 1 is 2 MiB, 2 is 1 GiB. `gb` is the 1 GiB capability.
#[allow(clippy::too_many_arguments, reason = "one parameter per walk input")]
pub fn map<M: TableMem>(mem: &mut M, root: usize, levels: usize, va: usize, pa: usize,
                        leaf_level: usize, perms: PagePerms, gb: bool) -> Result<(), WalkError> {
    if va & (level_size(leaf_level.min(MAX_LEAF_LEVEL)) - 1) != 0 {
        return Err(WalkError::Misaligned);
    }
    let word = make_leaf_with(pa, perms, leaf_level, gb).map_err(WalkError::Mmu)?;
    let (table, idx) = descend(mem, root, levels, va, leaf_level, true)?;
    if mem.read(table, idx) != 0 {
        return Err(WalkError::AlreadyMapped);
    }
    mem.write(table, idx, word);
    Ok(())
}

pub fn translate<M: TableMem>(mem: &M, root: usize, levels: usize, va: usize) -> Option<Leaf> {
    if !is_canonical(va, levels) {
        return None;
    }
    let mut table = root;
    let mut level = levels - 1;
    loop {
        let w = mem.read(table, vpn(va, level));
        if is_leaf(w, level) {
            let off = va & (level_size(level) - 1);
            return Some(Leaf { word: w, level, phys: phys_addr(w) + off });
        }
        if !is_table(w, level) {
            return None;
        }
        table = phys_addr(w);
        level -= 1;
    }
}

fn leaf_slot<M: TableMem>(mem: &M, root: usize, levels: usize, va: usize)
    -> Result<(usize, usize, usize), WalkError>
{
    if !is_canonical(va, levels) {
        return Err(WalkError::NotCanonical);
    }
    let mut table = root;
    let mut level = levels - 1;
    loop {
        let idx = vpn(va, level);
        let w = mem.read(table, idx);
        if is_leaf(w, level) {
            return Ok((table, idx, level));
        }
        if !is_table(w, level) {
            return Err(WalkError::NotMapped);
        }
        table = phys_addr(w);
        level -= 1;
    }
}

/// The caller shoots the TLB down before freeing the frame. Empty tables stay until the address space is torn down.
pub fn unmap<M: TableMem>(mem: &mut M, root: usize, levels: usize, va: usize) -> Result<Leaf, WalkError> {
    let (table, idx, level) = leaf_slot(mem, root, levels, va)?;
    let word = mem.read(table, idx);
    mem.write(table, idx, empty());
    Ok(Leaf { word, level, phys: phys_addr(word) + (va & (level_size(level) - 1)) })
}

/// Keeps the frame, the size and the software bits. A downgrade needs a shootdown. A widening only needs `flush_tlb_page`.
pub fn protect<M: TableMem>(mem: &mut M, root: usize, levels: usize, va: usize,
                            perms: PagePerms) -> Result<u64, WalkError> {
    let (table, idx, _level) = leaf_slot(mem, root, levels, va)?;
    let old = mem.read(table, idx);
    let attrs = attr_bits(perms).map_err(WalkError::Mmu)?;
    mem.write(table, idx, (old & !ATTR_MASK) | attrs);
    Ok(old)
}

/// One shared kernel half is what makes global kernel leaves sound.
pub fn share_kernel_half<M: TableMem>(mem: &mut M, kernel_root: usize, user_root: usize) {
    for i in KERNEL_HALF_FIRST_SLOT..PT_ENTRIES {
        let w = mem.read(kernel_root, i);
        mem.write(user_root, i, w);
    }
}

/// Upper-half addresses are sign-extended. `leaf.phys` is the frame, not the byte the VA hits.
pub fn for_each_leaf<M: TableMem>(mem: &M, root: usize, levels: usize,
                                  slots: core::ops::Range<usize>, f: &mut dyn FnMut(usize, Leaf)) {
    fn walk<M: TableMem>(mem: &M, table: usize, level: usize, base: usize, slots: core::ops::Range<usize>,
                         top: usize, f: &mut dyn FnMut(usize, Leaf)) {
        for i in slots {
            let w = mem.read(table, i);
            let mut va = base | (i << level_shift(level));
            if level == top && i >= PT_ENTRIES / 2 {
                va |= !((1usize << (level_shift(level) + IDX_BITS)) - 1);
            }
            if is_leaf(w, level) {
                f(va, Leaf { word: w, level, phys: phys_addr(w) });
            } else if is_table(w, level) {
                walk(mem, phys_addr(w), level - 1, va, 0..PT_ENTRIES, top, f);
            }
        }
    }
    let top = levels - 1;
    walk(mem, root, top, 0, slots.start..slots.end.min(PT_ENTRIES), top, f);
}

/// Offset 0 on boot.S's identity map. [`KERNEL_VA_OFFSET`] once the kernel's own tables are live.
pub struct DirectMap<F: FnMut() -> Option<usize>> {
    offset: usize,
    alloc: F,
}

impl<F: FnMut() -> Option<usize>> DirectMap<F> {
    /// # Safety
    /// Every table frame a walk reaches, and every frame `alloc` returns
    /// (zeroed, 4 KiB-aligned), must be mapped writable at `pa + offset`
    /// for the lifetime of the value, and no other CPU may edit the same
    /// tables concurrently (the address-space lock's job).
    pub const unsafe fn new(offset: usize, alloc: F) -> Self {
        Self { offset, alloc }
    }
}

impl<F: FnMut() -> Option<usize>> TableMem for DirectMap<F> {
    #[inline]
    fn read(&self, table: usize, idx: usize) -> u64 {
        // SAFETY: `new`'s contract: the table frame is mapped at +offset.
        unsafe { core::ptr::read_volatile((table + self.offset + idx * 8) as *const u64) }
    }
    #[inline]
    fn write(&mut self, table: usize, idx: usize, word: u64) {
        // SAFETY: as `read`. One aligned 8-byte store, so another CPU's walker sees it whole.
        unsafe { core::ptr::write_volatile((table + self.offset + idx * 8) as *mut u64, word) }
    }
    #[inline]
    fn alloc_table(&mut self) -> Option<usize> {
        (self.alloc)()
    }
}

/// The features of CR4 that change no translation and nothing a page allows: a CPU switches one at any time.
#[derive(Clone, Copy)]
#[repr(u64)]
pub enum Cr4Bit {
    /// A machine check is an exception, not a shutdown.
    Mce = 1 << 6,
    /// `rdpmc` from ring 3.
    Pce = azos_arch_api::pmu::X86_CR4_PCE,
    Cet = 1 << 23,
}

impl Cr4Bit {
    pub const fn put(self, cr4: u64, on: bool) -> u64 {
        if on { cr4 | self as u64 } else { cr4 & !(self as u64) }
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct PagingCaps {
    /// CR4.PCIDE (Kconfig `X86_PCID`, CPUID.1:ECX[17]).
    pub pcid: bool,
    /// CR4.PGE. Off with the kernel isolated ([`isolate`]).
    pub global: bool,
    /// `invpcid` (Kconfig `X86_PCID`, CPUID.(7,0):EBX[10]).
    pub invpcid: bool,
    /// 1 GiB leaves (Kconfig `X86_GBPAGES`, CPUID.80000001H:EDX[26]).
    pub gbpages: bool,
    /// CR4.SMEP (Kconfig `X86_SMEP`).
    pub smep: bool,
    /// CR4.SMAP (Kconfig `X86_SMAP`).
    pub smap: bool,
    /// CR4.UMIP (Kconfig `X86_UMIP`): SGDT/SIDT/SLDT/SMSW/STR fault in ring 3.
    pub umip: bool,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct PagingState {
    pub levels: usize,
    pub nxe: bool,
    pub wp: bool,
    pub pge: bool,
    pub pcide: bool,
    pub smep: bool,
    pub smap: bool,
    pub umip: bool,
    pub pks: bool,
    pub pat: u64,
}

pub const CR4_PGE: u64 = 1 << 7;
pub const CR4_PCIDE: u64 = 1 << 17;
/// Kept clear. The vDSO reads it as `HWCAP_X86_FSGSBASE`.
pub const CR4_FSGSBASE: u64 = 1 << 16;
/// Kept clear. The vDSO reads it as `HWCAP_X86_PKU`.
pub const CR4_PKE: u64 = 1 << 22;

/// CR4 for the kernel's address spaces, from what the CPU has. A loader may have left on what lets ring 3 write its GS base and
/// PKRU: no switch saves them, so the next task would find them.
pub const fn paging_cr4(found: u64, caps: &PagingCaps, cr3: u64) -> u64 {
    let mut cr4 = found & !(CR4_PGE | CR4_FSGSBASE | CR4_PKE);
    if caps.global {
        cr4 |= CR4_PGE;
    }
    // PCIDE with CR3[11:0] nonzero is a #GP. boot.S's root and every kernel root carry PCID 0.
    if caps.pcid && cr3 & CR3_PCID_MASK == 0 {
        cr4 |= CR4_PCIDE;
    }
    cr4
}

#[cfg(target_arch = "x86_64")]
pub mod cpu {
    //! Every caller is CPL 0.

    use super::*;
    use core::arch::asm;

    pub use super::{CR4_FSGSBASE, CR4_PKE};

    pub const CR0_WP: u64 = 1 << 16;
    pub const CR4_SMEP: u64 = 1 << 20;
    pub const CR4_SMAP: u64 = 1 << 21;
    pub const CR4_UMIP: u64 = 1 << 11;
    pub const CR4_LA57: u64 = 1 << 12;
    /// Ring 0's IBT sets it (`cpu/cfi.rs`). It says nothing about ring 3.
    pub const CR4_CET: u64 = 1 << 23;
    pub const IA32_EFER: u32 = 0xC000_0080;
    pub const EFER_NXE: u64 = 1 << 11;

    /// SDM Vol. 2A, INVPCID.
    pub const INVPCID_ADDR: u64 = 0;
    pub const INVPCID_SINGLE: u64 = 1;
    pub const INVPCID_ALL_GLOBAL: u64 = 2;
    pub const INVPCID_ALL_NONGLOBAL: u64 = 3;

    #[inline(always)]
    pub fn read_cr0() -> u64 {
        let v: u64;
        // SAFETY: reading CR0 has no side effect.
        unsafe { asm!("mov {}, cr0", out(reg) v, options(nomem, nostack, preserves_flags)) };
        v
    }

    #[inline(always)]
    fn write_cr0(v: u64) {
        // SAFETY: callers only set WP on the live value.
        unsafe { asm!("mov cr0, {}", in(reg) v, options(nostack, preserves_flags)) };
    }

    #[inline(always)]
    pub fn read_cr3() -> u64 {
        let v: u64;
        // SAFETY: reading CR3 has no side effect.
        unsafe { asm!("mov {}, cr3", out(reg) v, options(nomem, nostack, preserves_flags)) };
        v
    }

    /// Not `nomem`. Every later access walks the new root, so no memory access may move across it.
    #[inline(always)]
    pub(crate) fn write_cr3(v: u64) {
        // SAFETY: the caller passes a root whose kernel half maps the code and stack running here. Every root shares it.
        unsafe { asm!("mov cr3, {}", in(reg) v, options(nostack, preserves_flags)) };
    }

    #[inline(always)]
    pub fn read_cr4() -> u64 {
        let v: u64;
        // SAFETY: reading CR4 has no side effect.
        unsafe { asm!("mov {}, cr4", out(reg) v, options(nomem, nostack, preserves_flags)) };
        v
    }

    #[inline(always)]
    fn write_cr4(v: u64) {
        // SAFETY: callers set or clear bits the probe allowed.
        unsafe { asm!("mov cr4, {}", in(reg) v, options(nostack, preserves_flags)) };
    }

    /// CPUID names the feature, or the write is a #GP.
    pub(crate) fn switch(bit: Cr4Bit, on: bool) {
        write_cr4(bit.put(read_cr4(), on));
    }

    #[inline(always)]
    pub(super) fn rdmsr(msr: u32) -> u64 {
        let (lo, hi): (u32, u32);
        // SAFETY: an architectural MSR at CPL0.
        unsafe { asm!("rdmsr", in("ecx") msr, out("eax") lo, out("edx") hi, options(nomem, nostack, preserves_flags)) };
        ((hi as u64) << 32) | lo as u64
    }

    #[inline(always)]
    pub(super) fn wrmsr(msr: u32, v: u64) {
        // SAFETY: an architectural MSR at CPL0.
        unsafe { asm!("wrmsr", in("ecx") msr, in("eax") v as u32, in("edx") (v >> 32) as u32, options(nostack, preserves_flags)) };
    }

    /// This CPU's entries for `va` in the current space, and the global entry if any.
    #[inline(always)]
    pub fn invlpg(va: usize) {
        // SAFETY: invalidation only.
        unsafe { asm!("invlpg [{}]", in(reg) va, options(nostack, preserves_flags)) };
        if isolate::on() && is_user_va(va, levels()) {
            if let Some(user) = user_pcid(cr3_pcid(read_cr3())) {
                invpcid(INVPCID_ADDR, user, va);
            }
        }
    }

    /// Only when [`invpcid_on`].
    #[inline(always)]
    pub fn invpcid(kind: u64, pcid: u16, addr: usize) {
        let desc: [u64; 2] = [pcid as u64, addr as u64];
        // SAFETY: invalidation only; the probe allowed the instruction.
        unsafe { asm!("invpcid {}, [{}]", in(reg) kind, in(reg) &desc, options(nostack, preserves_flags)) };
    }

    /// A CR3 write with bit 63 clear. Drops the non-global entries of the space it names, ring 3's PCID of it included.
    #[inline]
    pub fn load_flushed(cr3: u64) {
        write_cr3(cr3 & !CR3_NOFLUSH);
        if let Some(user) = user_pcid(cr3_pcid(cr3)) {
            invpcid(INVPCID_SINGLE, user, 0);
        }
    }

    #[inline]
    pub fn flush_current() {
        load_flushed(read_cr3());
    }

    pub fn flush_all() {
        if invpcid_on() {
            invpcid(INVPCID_ALL_GLOBAL, 0, 0);
            return;
        }
        let cr4 = read_cr4();
        if cr4 & CR4_PGE != 0 {
            // Toggling PGE flushes every PCID, globals included.
            write_cr4(cr4 & !CR4_PGE);
            write_cr4(cr4);
        } else {
            // No global entry exists. With PCIDE only the live PCID is nameable. The others drop on switch-in.
            flush_current();
        }
    }

    /// Before the kernel's tables are built. They have to match the depth CR4.LA57 already chose.
    pub fn note_paging_depth() {
        set_levels(if read_cr4() & CR4_LA57 != 0 { LEVELS_5 } else { LEVELS_4 });
    }

    /// EFER.NXE is read back, never set. A leaf with NX and no NXE is a reserved-bit fault, so a clear NXE is reported for the caller to refuse the boot.
    pub fn setup_paging_regs(caps: &PagingCaps) -> PagingState {
        note_paging_depth();
        set_gbpages(caps.gbpages);
        let cr4 = write_paging_regs(caps);
        PCID_ON.store(cr4 & CR4_PCIDE != 0, Ordering::Relaxed);
        INVPCID_ON.store(caps.invpcid, Ordering::Relaxed);
        // The PAT change and PGE take effect for new walks; drop the rest.
        flush_all();
        state()
    }

    /// The registers alone. Every CPU reads `pcid_on` and its like: they say what the boot CPU has, and a CPU that differs must not change them.
    pub fn setup_paging_regs_secondary(caps: &PagingCaps) -> PagingState {
        write_paging_regs(caps);
        flush_all();
        state()
    }

    /// Returns CR4 as read back.
    fn write_paging_regs(caps: &PagingCaps) -> u64 {
        // Before any PCD/PWT leaf. Indices 0, 2, 3, 4 and 6 keep their reset values, so no `wbinvd`. 1, 5 and 7 change.
        wrmsr(IA32_PAT, PAT_VALUE);
        let cr0 = read_cr0();
        if cr0 & CR0_WP == 0 {
            write_cr0(cr0 | CR0_WP);
        }
        write_cr4(paging_cr4(read_cr4(), caps, read_cr3()));
        read_cr4()
    }

    /// After the heap exists. Every kernel access to user memory already goes through `UserAccess`.
    pub fn enable_access_protection(caps: &PagingCaps) -> PagingState {
        let st = enable_access_protection_secondary(caps);
        SMAP_ON.store(st.smap, Ordering::Relaxed);
        st
    }

    /// The registers alone, as [`setup_paging_regs_secondary`].
    pub fn enable_access_protection_secondary(caps: &PagingCaps) -> PagingState {
        let mut cr4 = read_cr4();
        if caps.smep { cr4 |= CR4_SMEP; }
        if caps.smap { cr4 |= CR4_SMAP; }
        if caps.umip { cr4 |= CR4_UMIP; }
        write_cr4(cr4);
        state()
    }

    pub fn state() -> PagingState {
        let cr4 = read_cr4();
        PagingState {
            levels: levels(),
            nxe: rdmsr(IA32_EFER) & EFER_NXE != 0,
            wp: read_cr0() & CR0_WP != 0,
            pge: cr4 & CR4_PGE != 0,
            pcide: cr4 & CR4_PCIDE != 0,
            smep: cr4 & CR4_SMEP != 0,
            smap: cr4 & CR4_SMAP != 0,
            umip: cr4 & CR4_UMIP != 0,
            pks: cr4 & ptwin::CR4_PKS != 0,
            pat: rdmsr(IA32_PAT),
        }
    }

    #[inline(always)]
    pub fn stac() {
        // SAFETY: sets RFLAGS.AC. Only reached with CR4.SMAP set. Not `preserves_flags` (it writes AC) and not `nomem` (the user accesses stay inside the window).
        unsafe { asm!("stac", options(nostack)) };
    }

    #[inline(always)]
    pub fn clac() {
        // SAFETY: clears RFLAGS.AC; as `stac` (a barrier too).
        unsafe { asm!("clac", options(nostack)) };
    }
}
