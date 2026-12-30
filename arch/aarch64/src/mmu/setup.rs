// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Identity map the early boot turns on.
//!
//! At 4 KiB, L1[0] is a 1 GiB Device-nGnRE block at PA 0 (GIC, UART, flash),
//! kernel-only. L1[1] points at an L2 for DRAM base .. base + 1 GiB. L2[0]
//! points at an L3 of pages for the first 2 MiB. Other L2 entries are 2 MiB
//! kernel-only Normal WB, inner-shareable blocks. [`IdentityMapConfig`] names
//! one user-code page and one user-stack page. Those L3 entries are AP=01.
//! The stack also gets UXN and PXN. Every other page stays kernel-only.
//!
//! At 16 KiB or 64 KiB ([`crate::mmu::GRANULE`]) one root entry spans 64 GiB
//! or 4 TiB, so both gigabytes share root slot 0 and its L2. The device
//! gigabyte is L2 blocks beside DRAM (32 × 32 MiB, or 2 × 512 MiB). The L3
//! covers DRAM's first L2 block: 32 MiB of 16 KiB pages, or 512 MiB of 64 KiB
//! pages. Those granules have no L1 block descriptor without 52-bit output.

#[cfg(target_arch = "aarch64")]
use crate::sysregs;

use core::sync::atomic::AtomicU64;
#[cfg(target_arch = "aarch64")]
use core::sync::atomic::Ordering;

/// One page of descriptors. Callers keep these as `static mut` and hand them
/// to [`build_identity_map`].
#[repr(C)]
pub struct PageTable(pub [u64; ENTRIES], [azos_arch_api::PageAlign; 0]);

impl PageTable {
    /// Const zero page, so it can initialise a `static mut`.
    pub const fn zero() -> Self {
        PageTable([0; ENTRIES], [])
    }
}

const _: () = assert!(core::mem::size_of::<PageTable>() == PAGE_SIZE as usize);
const _: () = assert!(core::mem::align_of::<PageTable>() == PAGE_SIZE as usize);

// Descriptor bits: Arm ARM §D8.3.

/// Valid L1/L2 block with AF. Bit 1 stays clear, which is a block at those levels.
const BLOCK_BASE: u64 = 1 | (1 << 10);
/// Valid L3 page with AF. Bit 1 set is a leaf at L3 and a table at L1/L2.
const PAGE_BASE: u64 = 0b11 | (1 << 10);
const TABLE_DESC: u64 = 0b11;
/// `AttrIdx`, bits [5:2].
const fn attr_idx(i: u64) -> u64 {
    i << 2
}
/// Inner Shareable, bits [9:8].
const SH_INNER: u64 = 0b11 << 8;
/// AP[1] set, AP[2] clear: EL0 and EL1 read-write.
const AP_EL0_RW: u64 = 0b01 << 6;
const UXN: u64 = 1 << 54;
const PXN: u64 = 1 << 53;

const G: crate::mmu::Granule = crate::mmu::GRANULE;
const PAGE_SHIFT: u64 = G.page_shift as u64;
const PAGE_SIZE: u64 = 1 << PAGE_SHIFT;
const ENTRIES: usize = G.entries();
const L2_BLOCK_SIZE: u64 = G.level_size(1) as u64;
const L3_INDEX_MASK: u64 = (ENTRIES - 1) as u64;
/// DRAM, and the device gigabyte (`mmu::boot_device_window`), that early boot maps.
const WINDOW: u64 = crate::mmu::BOOT_WINDOW;
const WINDOW_BLOCKS: usize = (WINDOW / L2_BLOCK_SIZE) as usize;
const _: () = assert!(WINDOW_BLOCKS >= 1 && WINDOW % L2_BLOCK_SIZE == 0);

// Same gate as `sysregs`. This crate is also built in the riscv64 workspace,
// where the identity-map code below is cfg'd out. An ungated import warns,
// and that warning fails the build.
#[cfg(target_arch = "aarch64")]
use crate::mmu::{MAIR_IDX_DEVICE, MAIR_IDX_NORMAL};

/// `TCR_EL1.AS` (bit 36). 1 selects a 16-bit ASID. With AS clear, ASID 257 is
/// cached as ASID 1. `ID_AA64MMFR0_EL1.ASIDBits == 0` makes the bit RES0, so
/// writing 1 never faults and needs no probe.
const TCR_AS: u64 = 1 << 36;

/// The build walks a fourth level (`A64_VA_48` at 4 KiB): each boot root is a table of its own above the three below, and what
/// they map hangs from its first slot.
pub const FOUR_LEVELS: bool = G.levels() > 3;

/// The table a boot map starts at: `top` in a four-level build.
pub const fn boot_root<T: Copy>(l1: T, top: T) -> T {
    if FOUR_LEVELS { top } else { l1 }
}

/// The slot of a four-level root that holds `va`.
#[cfg(target_arch = "aarch64")]
const fn top_slot(va: u64) -> usize {
    G.vpn(va as usize, 3)
}

/// `TCR_EL1` for TTBR0 only. `IPS` (bits `[34:32]`) is left out. Writing IPS
/// larger than `ID_AA64MMFR0_EL1.PARange` is CONSTRAINED UNPREDICTABLE, so
/// [`tcr_value_for_this_cpu`] ORs in the value for this PE.
const TCR_VALUE: u64 = G.tsz()             // T0SZ → walk starts at L1 (25 at 4/16 KiB)
    | (0b01 << 8)                          // IRGN0  Normal WB inner
    | (0b01 << 10)                         // ORGN0  Normal WB outer
    | (0b11 << 12)                         // SH0    Inner shareable
    | (G.tg0() << 14)                      // TG0    granule (4 KiB = 0b00)
    | (1 << 23)                            // EPD1   disable TTBR1 walks
    | TCR_AS;                              // AS     16-bit ASID

/// `ID_AA64MMFR0_EL1.PARange` (bits `[3:0]`), the same encoding as
/// `TCR_EL1.IPS` (0..=7, not a width). `IPS = 0` is a 32-bit physical
/// address, so RAM at or above 4 GiB cannot be mapped.
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
fn ips_field() -> u64 {
    // Clamp to 5 (48-bit). PARange 6 is 52-bit, and at 4 KiB it is legal only
    // with FEAT_LPA2 (`TCR_EL1.DS`). These 3-level tables never set DS.
    // QEMU `-cpu max` reports 6. Writing 6 asks for a walk this crate does not build.
    core::cmp::min(sysregs::read_id_aa64mmfr0_el1() & 0xF, 5)
}

/// [`TCR_VALUE`] plus this PE's `IPS`. Read on every call. PEs need not
/// report the same `PARange`. The cfg asks for `target_os = "none"`, not
/// `target_arch` alone: a host build is aarch64 at EL0, where
/// `ID_AA64MMFR0_EL1` is illegal.
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
fn tcr_value_for_this_cpu() -> u64 {
    TCR_VALUE | (ips_field() << 32)
}

/// Host stub. No EL1 ID read from here.
#[cfg(not(all(target_arch = "aarch64", target_os = "none")))]
fn tcr_value_for_this_cpu() -> u64 { TCR_VALUE }

/// L3 index of a PA in the first level-2 block above `base_pa`. Bits above
/// that block are masked off, so a PA past it aliases into this table.
fn l3_index(pa_offset: u64) -> usize {
    ((pa_offset >> PAGE_SHIFT) & L3_INDEX_MASK) as usize
}

/// Whether this PE implements the granule the build selected. Read it before
/// the first `TCR_EL1` write. A missing granule does not fault. The MMU simply
/// never translates. `aarch64_early_mmu_init` checks and stops.
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
pub fn granule_supported() -> bool {
    G.supported_by(sysregs::read_id_aa64mmfr0_el1())
}

/// Fill L2, and the L3 under the first DRAM block, for the [`WINDOW`] of DRAM
/// at `base_pa`. `vpn(base_pa)` picks the slots. `leaf` is the L3 attribute
/// for page `i`. `block` is the L2 attribute.
fn fill_dram_window(
    l2: &mut PageTable, l3: &mut PageTable, l3_pa: u64, base_pa: u64,
    leaf: impl Fn(usize) -> u64, block: u64,
) {
    for i in 0..ENTRIES {
        let pa = base_pa + (i as u64) * PAGE_SIZE;
        l3.0[i] = pa | PAGE_BASE | leaf(i);
    }
    let first = G.vpn(base_pa as usize, 1);
    l2.0[first] = l3_pa | TABLE_DESC;
    for i in 1..WINDOW_BLOCKS {
        let pa = base_pa + (i as u64) * L2_BLOCK_SIZE;
        l2.0[first + i] = pa | BLOCK_BASE | block;
    }
}

/// The level-2 and level-3 tables of a [`WINDOW`] of DRAM.
#[cfg(target_arch = "aarch64")]
pub struct WindowTables {
    pub l2: *mut PageTable,
    pub l3: *mut PageTable,
}

/// The store of a live boot entry. `azos_mm::pt`, the funnel of page-table words, is above this crate.
#[cfg(target_arch = "aarch64")]
fn store_live(entry: &AtomicU64, word: u64) {
    entry.store(word, Ordering::Relaxed);
}

/// Take what `is_ram(start, end)` denies out of the DRAM window. A Normal mapping lets the CPU read ahead, and a read
/// ahead of a device register is an access. Blocks become Device in the identity map `id`, where the console the boot
/// is about to drive may sit, and leave the upper-half `alias`. The first block goes page by page, unmapped in both.
/// Break-before-make: clear, flush the TLB, then write. Returns the blocks changed.
///
/// # Safety
/// `id` and `alias` are the tables [`build_identity_map`] and [`enable_ttbr1_alias`] built for `base_pa`. Boot CPU
/// only, both live. `is_ram` holds for all the kernel uses: its image and the firmware's tree.
#[cfg(target_arch = "aarch64")]
pub unsafe fn restrict_dram_window(
    id: WindowTables, alias: WindowTables, base_pa: u64, is_ram: impl Fn(u64, u64) -> bool,
) -> usize {
    let device = attr_idx(MAIR_IDX_DEVICE) | BLOCK_BASE | UXN | PXN;
    let holes = || crate::mmu::boot_window_holes(G, base_pa, &is_ram);
    unsafe {
        // The walker reads the table meanwhile: one load or store of a whole entry.
        let live_entry = |table: *mut PageTable, i: usize| AtomicU64::from_ptr(&raw mut (*table).0[i]);
        for i in 0..ENTRIES {
            let pa = base_pa + (i as u64) * PAGE_SIZE;
            if !is_ram(pa, pa + PAGE_SIZE) {
                store_live(live_entry(id.l3, i), 0);
                store_live(live_entry(alias.l3, i), 0);
            }
        }
        for (i, _) in holes() {
            store_live(live_entry(id.l2, i), 0);
            store_live(live_entry(alias.l2, i), 0);
        }
        core::arch::asm!("dsb ishst", options(nostack, preserves_flags));
        sysregs::tlbi_vmalle1is();
        for (i, pa) in holes() {
            store_live(live_entry(id.l2, i), pa | device);
        }
        core::arch::asm!("dsb ishst", "isb", options(nostack, preserves_flags));
    }
    holes().count()
}

/// Map the level-2 block holding `pa` as Device when
/// [`crate::mmu::boot_device_block`] says neither boot gigabyte holds it.
/// A shared root slot uses the DRAM window's L2 (`l2`). Otherwise `spare`,
/// a zeroed table at `spare_pa`, linked from `pa`'s root slot.
/// False when the input range cannot reach `pa`, or the slot is already
/// taken (some other root entry holds `spare`, or a table this did not
/// install). Boot CPU, map live in `TTBR0_EL1`, before anything touches `pa`.
/// An invalid slot needs no break-before-make. A later [`build_identity_map`]
/// on a secondary leaves the root slot and `spare` alone.
///
/// # Safety
/// `l1` and `l2` are the tables [`build_identity_map`] built for `base_pa`
/// (any address that reaches them). `spare` is a table nothing else uses,
/// at physical address `spare_pa`. No access to the block may be in flight.
#[cfg(target_arch = "aarch64")]
pub unsafe fn identity_map_device_block(
    l1: *mut PageTable,
    l2: *mut PageTable,
    spare: *mut PageTable,
    spare_pa: u64,
    base_pa: u64,
    pa: u64,
) -> bool {
    use crate::mmu::BootBlock;
    let device = attr_idx(MAIR_IDX_DEVICE) | BLOCK_BASE | UXN | PXN;
    unsafe {
        // The walker reads the table meanwhile: one load or store of a whole entry.
        let live_entry = |table: *mut PageTable, i: usize| AtomicU64::from_ptr(&raw mut (*table).0[i]);
        let (table, index, block) = match crate::mmu::boot_device_block(G, base_pa, pa) {
            BootBlock::Covered => return true,
            BootBlock::OutOfRange => return false,
            BootBlock::Shared { index, block } => (l2, index, block),
            BootBlock::Own { root, index, block } => {
                let link = spare_pa | TABLE_DESC;
                let slot = live_entry(l1, root);
                match slot.load(Ordering::Relaxed) {
                    0 => store_live(slot, link),
                    v if v == link => {}
                    _ => return false,
                }
                (spare, index, block)
            }
        };
        let entry = live_entry(table, index);
        match entry.load(Ordering::Relaxed) {
            0 => store_live(entry, block | device),
            v if v == block | device => {}
            _ => return false,
        }
        // The stores come first. The TLBI helper supplies the barriers.
        sysregs::tlbi_vmalle1is();
    }
    true
}

/// Arguments for [`build_identity_map`].
///
/// `l1`, `l2` and `l3` stay raw pointers. They are `static mut` tables shared
/// along the boot path. A `&mut` to a `static mut` at module scope would need
/// a lifetime that only lasts through boot. Each pointer is written once,
/// before the MMU is on.
pub struct IdentityMapConfig {
    /// The root of a four-level build ([`FOUR_LEVELS`]). Not touched otherwise.
    pub top: *mut PageTable,
    pub l1: *mut PageTable,
    pub l2: *mut PageTable,
    pub l3: *mut PageTable,
    /// DRAM base. The 1 GiB here is Normal WB, through its root slot, L2 and L3.
    /// The gigabyte `mmu::boot_device_window` names is Device.
    pub base_pa: u64,
    /// When `Some`, that L3 entry is AP=01 (EL0 and EL1 read-write, executable).
    /// The PA has to sit in the first level-2 block above `base_pa`.
    pub user_code_pa: Option<u64>,
    /// When `Some`, that L3 entry is AP=01, UXN and PXN (EL0 and EL1 read-write,
    /// no exec). Same range as `user_code_pa`.
    pub user_stack_pa: Option<u64>,
}

/// Write the boot identity tables, with this PE's MMU off. Boot CPU only.
/// Once it turns the MMU on the tables are live, and a secondary only walks
/// them ([`enable_boot_map`]).
///
/// # Safety
///
/// - Caller is at EL1, MMU off, and no other PE walks the tables yet.
/// - The three `PageTable` pointers are each exclusive and live for the
///   program.
/// - `base_pa` is the 1 GiB-aligned DRAM base the image was loaded at
///   (0x4000_0000 on QEMU virt, 0 on a Raspberry Pi 3).
/// - `user_code_pa` and `user_stack_pa`, when `Some`, sit in the first
///   level-2 block above `base_pa`. The L3 index is masked into that block.
#[cfg(target_arch = "aarch64")]
#[inline(never)]
pub unsafe fn build_identity_map(cfg: IdentityMapConfig) {
    unsafe {
        let user_code_idx = cfg
            .user_code_pa
            .map(|pa| l3_index(pa.wrapping_sub(cfg.base_pa)));
        let user_stack_idx = cfg
            .user_stack_pa
            .map(|pa| l3_index(pa.wrapping_sub(cfg.base_pa)));

        let l3 = &mut *cfg.l3;
        let l2 = &mut *cfg.l2;
        let normal = attr_idx(MAIR_IDX_NORMAL) | SH_INNER;
        fill_dram_window(l2, l3, cfg.l3 as u64, cfg.base_pa, |i| {
            if Some(i) == user_code_idx {
                normal | AP_EL0_RW // EL0 may RWX
            } else if Some(i) == user_stack_idx {
                normal | AP_EL0_RW | UXN | PXN // EL0 RW, no exec
            } else {
                normal | UXN // kernel-only
            }
        }, normal);

        // Device gigabyte (`mmu::boot_device_window`) plus the table to L2.
        // At 4 KiB those are two root slots. At 16 and 64 KiB both gigabytes
        // sit in root slot 0, so the device gigabyte is L2 blocks in the DRAM L2.
        let l1 = &mut *cfg.l1;
        let device = attr_idx(MAIR_IDX_DEVICE);
        let ram_root = G.vpn(cfg.base_pa as usize, 2);
        let dev_pa = crate::mmu::boot_device_window(cfg.base_pa);
        let dev_root = G.vpn(dev_pa as usize, 2);
        if dev_root != ram_root {
            l1.0[dev_root] = dev_pa | BLOCK_BASE | device;
        } else {
            let first = G.vpn(dev_pa as usize, 1);
            for i in 0..WINDOW_BLOCKS {
                l2.0[first + i] = (dev_pa + (i as u64) * L2_BLOCK_SIZE) | BLOCK_BASE | device;
            }
        }
        l1.0[ram_root] = (cfg.l2 as u64) | TABLE_DESC;
        if FOUR_LEVELS {
            (*cfg.top).0[top_slot(cfg.base_pa)] = (cfg.l1 as u64) | TABLE_DESC;
        }
    }
}

/// Turn this PE's MMU on over the boot identity tables at `root` ([`boot_root`]). `TTBR1_EL1`
/// walks stay off until the alias is attached.
///
/// # Safety
/// Caller is at EL1 with the MMU off, and [`build_identity_map`] has filled the tables.
#[cfg(target_arch = "aarch64")]
#[inline(never)]
pub unsafe fn enable_boot_map(root: *const PageTable) {
    sysregs::write_tcr_el1(tcr_value_for_this_cpu());
    unsafe { enable_kernel_map(root as usize) }
}

/// Turn this PE's MMU on over a table the primary already built.
/// `vmm::kernel_pagetable()` takes a `Mutex`, and a compare-exchange is
/// CONSTRAINED UNPREDICTABLE against Device memory while this PE's MMU is
/// off, so the PA arrives as a plain load (`SECONDARY_TTBR0_PA`).
///
/// `TCR_EL1` is left alone. Attaching the upper half stored [`TCR_BOOT_VALUE`],
/// the boot CPU's own value, so every PE translates with the same controls.
/// Only `TTBR0_EL1` differs.
///
/// # Safety
/// Caller is at EL1, `VBAR_EL1` is installed, and `TCR_EL1` already matches
/// `ttbr0_pa` ([`enable_boot_map`], or `TCR_BOOT_VALUE` after the attach).
/// `ttbr0_pa` is a table every PE that will walk it can use. On real silicon,
/// `dc cvac` and `dsb` the table before a second PE is handed the PA. QEMU
/// needs neither.
#[cfg(target_arch = "aarch64")]
#[inline(never)]
pub unsafe fn enable_kernel_map(ttbr0_pa: usize) {
    unsafe {
        // CPACR_EL1.FPEN = 0b11. EL1 may use FP/SIMD from here on.
        core::arch::asm!(
            "msr CPACR_EL1, {0}",
            "isb",
            in(reg) (0b11u64 << 20),
            options(nomem, nostack, preserves_flags),
        );
        sysregs::write_mair_el1(crate::mmu::mte::mair());
        sysregs::write_ttbr0_el1(ttbr0_pa, 0);

        core::arch::asm!("isb", options(nomem, nostack));
        sysregs::tlbi_vmalle1is();

        // MMU and caches in one write. MAIR already names real memory types, so
        // the D-cache does not cache MMIO.
        let sctlr = sysregs::read_sctlr_el1()
            | sysregs::SCTLR_EL1_M
            | sysregs::SCTLR_EL1_C
            | sysregs::SCTLR_EL1_I;
        sysregs::write_sctlr_el1(sctlr);
    }
}


/// Host-build stub.
#[cfg(not(target_arch = "aarch64"))]
pub unsafe fn enable_kernel_map(_ttbr0_pa: usize) {
    unreachable!("enable_kernel_map() is aarch64-only")
}

/// `TTBR1_EL1` as [`enable_ttbr1_alias`] left it. `kernel_main` prints it
/// (`[AARCH64-TTBR1]`) and `crates/core/sched` reads it after reap: a user
/// `TTBR0_EL1` switch must leave this register alone. `0` means not published
/// yet. After install the value is never 0. The alias tables sit at nonzero
/// static addresses.
pub static TTBR1_BOOT_VALUE: AtomicU64 = AtomicU64::new(0);

/// The one `TCR_EL1` every PE runs. The boot CPU's live value after the alias,
/// [`enable_e0pd1`] and [`enable_ha`]. A secondary writes it while attaching
/// the upper half and does not change it again.
pub static TCR_BOOT_VALUE: AtomicU64 = AtomicU64::new(0);

/// Arguments for [`enable_ttbr1_alias`].
pub struct Ttbr1AliasConfig {
    /// As [`IdentityMapConfig::top`].
    pub top: *mut PageTable,
    pub l1: *mut PageTable,
    pub l2: *mut PageTable,
    pub l3: *mut PageTable,
    /// Physical base of the 1 GiB window. The same RAM base
    /// [`build_identity_map`] was given, so the same bytes are reachable both ways.
    pub base_pa: u64,
    /// The kernel image at its slid base, when KASLR moved it out of the linear
    /// map ([`crate::mmu::kaslr`]). `None` when it still runs at its link
    /// address, inside the window above.
    pub image: Option<ImageAlias>,
}

/// Boot mapping of a slid kernel image. `blocks` level-2 blocks from
/// `va_block` onto the frames at `pa_block`, in their own level-2 table, hung
/// from the root entry `va_block` selects. The slide keeps that inside one
/// root entry (`kaslr::LAYOUT.no_cross`).
pub struct ImageAlias {
    /// Above `l2` in a four-level build, whose image window has a root slot of its own. Not touched otherwise.
    pub l1: *mut PageTable,
    pub l2: *mut PageTable,
    pub va_block: u64,
    pub pa_block: u64,
    pub blocks: u64,
}

/// Build the early TTBR1 alias: `[base_pa, base_pa + 1 GiB)` at
/// `base_pa | KERNEL_VA_OFFSET`, install it in `TTBR1_EL1`, and turn TTBR1
/// walks on. `EPD1` clears. The other upper-half fields come from
/// [`crate::mmu::TCR_TTBR1_BITS`].
///
/// A separate early table, not `KERNEL_PT`. `boot.S` adds `KERNEL_VA_OFFSET`
/// to PC and SP, branches high through this table, and installs the kernel
/// vectors there. `enable_paging` later replaces `TTBR1_EL1` with the real
/// kernel table.
///
/// The leaves are not `PXN`. The kernel fetches through this mapping the
/// instant the branch lands. `UXN` stays set. Rewriting `KERNEL_PT` while PC
/// is still low would miss low-VA lookups, and `enforce_wx` would still
/// describe a table the hardware no longer fetches through.
///
/// # Safety
/// Caller is at EL1, after [`build_identity_map`] has turned the MMU on.
/// Only TTBR1 is added. `SCTLR_EL1` and `TTBR0_EL1` stay as they are.
/// The three `PageTable` pointers are each exclusive and live for the
/// program, same contract as [`build_identity_map`].
#[cfg(target_arch = "aarch64")]
#[inline(never)]
pub unsafe fn enable_ttbr1_alias(cfg: Ttbr1AliasConfig) {
    unsafe {
        // Same shape as the identity map. UXN only. `boot.S` executes from this
        // mapping the instant it branches high, so PXN would fault the first
        // instruction after the jump.
        let l3 = &mut *cfg.l3;
        let l2 = &mut *cfg.l2;
        let normal = attr_idx(MAIR_IDX_NORMAL) | SH_INNER | UXN;
        fill_dram_window(l2, l3, cfg.l3 as u64, cfg.base_pa, |_| normal, normal);

        // Only the DRAM gigabyte's root slot, the same one `build_identity_map`
        // uses (index 1 at 4 KiB, 0 at 16 and 64 KiB). Nothing reads MMIO
        // through this alias, so the Device gigabyte stays empty.
        let l1 = &mut *cfg.l1;
        l1.0[G.vpn(cfg.base_pa as usize, 2)] = (cfg.l2 as u64) | TABLE_DESC;

        // A slid image gets its own level-2 block table, kernel RWX, same as the
        // window above. `boot.S` executes from it on the high branch. The root
        // entry is one the linear map leaves empty.
        if let Some(img) = cfg.image {
            let l2i = &mut *img.l2;
            let first = G.vpn(img.va_block as usize, 1);
            for i in 0..img.blocks as usize {
                l2i.0[first + i] = (img.pa_block + (i as u64) * L2_BLOCK_SIZE) | BLOCK_BASE | normal;
            }
            let link = (img.l2 as u64) | TABLE_DESC;
            if FOUR_LEVELS {
                (*img.l1).0[G.vpn(img.va_block as usize, 2)] = link;
                (*cfg.top).0[top_slot(img.va_block)] = (img.l1 as u64) | TABLE_DESC;
            } else {
                l1.0[G.vpn(img.va_block as usize, 2)] = link;
            }
        }
        if FOUR_LEVELS {
            (*cfg.top).0[top_slot(cfg.base_pa)] = (cfg.l1 as u64) | TABLE_DESC;
        }

        // TTBR1, so the identity map in TTBR0 stays put.
        sysregs::write_ttbr1_el1(boot_root(cfg.l1, cfg.top) as usize, 0);

        // Turn TTBR1 walks on. OR the upper-half fields into the live TCR_EL1.
        // A full write would wipe T0SZ and the other TTBR0 fields. Then clear EPD1.
        let tcr = (sysregs::read_tcr_el1() | crate::mmu::TCR_TTBR1_BITS) & !crate::mmu::TCR_EPD1;
        sysregs::write_tcr_el1(tcr);

        core::arch::asm!("isb", options(nomem, nostack));
        sysregs::tlbi_vmalle1is();

        // Read the registers back and publish that. It is the value the hardware latched.
        TTBR1_BOOT_VALUE.store(sysregs::read_ttbr1_el1(), Ordering::Release);
        TCR_BOOT_VALUE.store(sysregs::read_tcr_el1(), Ordering::Release);
    }
}

/// Map RAM `[ram_start, end)` past the gigabyte window of a boot table, less the blocks `is_ram(start, end)` denies.
/// `kernel_only` selects the TTBR1 alias. Otherwise this extends the identity
/// map in `TTBR0_EL1`, which EL0 can still execute. Level-2 blocks, with the
/// window's attributes, in the pages at `fresh` (physical `fresh_pa`,
/// [`crate::mmu::boot_alias_extension_tables`] of them, zeroed here), linked
/// from `l1`. `own_l2` is the window's table. Those slots were invalid, so
/// there is no break-before-make.
///
/// # Safety
/// `l1` and `own_l2` are the tables [`enable_ttbr1_alias`] or
/// [`build_identity_map`] was given for `base_pa`. `fresh` points at that many
/// exclusive pages, physical address `fresh_pa`. Boot CPU only, and nothing
/// is reading the range yet.
#[cfg(target_arch = "aarch64")]
pub unsafe fn extend_ttbr1_alias(
    l1: *mut PageTable, own_l2: *mut PageTable, fresh: *mut PageTable, fresh_pa: u64,
    base_pa: u64, ram_start: u64, end: u64, kernel_only: bool, is_ram: impl Fn(u64, u64) -> bool,
) {
    let normal = attr_idx(MAIR_IDX_NORMAL) | SH_INNER | if kernel_only { UXN } else { 0 };
    let own = G.vpn(base_pa as usize, 2);
    let mut used = 0usize;
    let mut table = own_l2;
    let mut slot = own;
    let mut pa = crate::mmu::boot_alias_extension_from(G, base_pa, ram_start);
    let n = crate::mmu::boot_alias_extension_tables(G, base_pa, ram_start, end);
    let end = end.min(G.boot_reach());
    unsafe {
        for i in 0..n {
            core::ptr::write_bytes(fresh.add(i), 0, 1);
        }
        while pa < end {
            let s = G.vpn(pa as usize, 2);
            if s != slot {
                slot = s;
                if s == own {
                    table = own_l2;
                } else {
                    if used == n {
                        break;
                    }
                    table = fresh.add(used);
                    (*l1).0[s] = (fresh_pa + (used as u64) * PAGE_SIZE) | TABLE_DESC;
                    used += 1;
                }
            }
            if is_ram(pa, pa + L2_BLOCK_SIZE) {
                (*table).0[G.vpn(pa as usize, 1)] = pa | BLOCK_BASE | normal;
            }
            pa += L2_BLOCK_SIZE;
        }
        core::arch::asm!("dsb ishst", "isb", options(nostack, preserves_flags));
    }
}

/// Set `TCR_EL1.E0PD1` on the boot CPU (Kconfig `A64_E0PD`, FEAT_E0PD), publish
/// the live register as [`TCR_BOOT_VALUE`] for the secondaries, and return the
/// bit read back. Call it before they start.
///
/// # Safety
/// EL1, with FEAT_E0PD implemented. The caller gates on the ID register: the
/// bit is RES0 elsewhere. [`enable_ttbr1_alias`] has already published
/// `TCR_BOOT_VALUE`.
#[cfg(target_arch = "aarch64")]
pub unsafe fn enable_e0pd1() -> bool {
    unsafe {
        sysregs::write_tcr_el1(crate::mmu::tcr_with_e0pd1(sysregs::read_tcr_el1(), true));
        core::arch::asm!("isb", options(nomem, nostack));
        let live = sysregs::read_tcr_el1();
        TCR_BOOT_VALUE.store(live, Ordering::Release);
        crate::mmu::tcr_e0pd1(live)
    }
}

/// Turn `TCR_EL1.HA` on for the boot CPU (Kconfig `A64_HAFDBS`) and publish it
/// the way [`enable_e0pd1`] does. Returns the bit read back, so a CPU that
/// latched nothing reports false.
///
/// # Safety
/// EL1, with FEAT_HAFDBS implemented. The caller gates on the ID register:
/// the bit is RES0 elsewhere. [`enable_ttbr1_alias`] has already published
/// `TCR_BOOT_VALUE`.
#[cfg(target_arch = "aarch64")]
pub unsafe fn enable_ha() -> bool {
    unsafe {
        sysregs::write_tcr_el1(crate::mmu::tcr_with_ha(sysregs::read_tcr_el1()));
        core::arch::asm!("isb", options(nomem, nostack));
        let live = sysregs::read_tcr_el1();
        TCR_BOOT_VALUE.store(live, Ordering::Release);
        crate::mmu::tcr_ha(live)
    }
}

/// Host-build stub.
#[cfg(not(target_arch = "aarch64"))]
pub unsafe fn enable_ha() -> bool {
    unreachable!("enable_ha() is aarch64-only")
}

/// Turn `TCR_EL1.HD` on for the boot CPU (Kconfig `A64_HW_DIRTY`) after [`enable_ha`] and publish it the same way. Returns the bit read back.
///
/// # Safety
/// EL1, ID_AA64MMFR1_EL1.HAFDBS >= 2 and no erratum on DBM updates (`cpu::hd_usable_here`): the bit is RES0 or unsafe elsewhere. HA is on and `TCR_BOOT_VALUE` published.
#[cfg(target_arch = "aarch64")]
pub unsafe fn enable_hd() -> bool {
    unsafe {
        sysregs::write_tcr_el1(crate::mmu::tcr_with_hd(sysregs::read_tcr_el1()));
        core::arch::asm!("isb", options(nomem, nostack));
        let live = sysregs::read_tcr_el1();
        TCR_BOOT_VALUE.store(live, Ordering::Release);
        crate::mmu::tcr_hd(live)
    }
}

/// Host-build stub.
#[cfg(not(target_arch = "aarch64"))]
pub unsafe fn enable_hd() -> bool {
    unreachable!("enable_hd() is aarch64-only")
}

/// Host-build stub.
#[cfg(not(target_arch = "aarch64"))]
pub unsafe fn enable_e0pd1() -> bool {
    unreachable!("enable_e0pd1() is aarch64-only")
}

/// Host-build stub.
#[cfg(not(target_arch = "aarch64"))]
pub unsafe fn enable_ttbr1_alias(_cfg: Ttbr1AliasConfig) {
    unreachable!("enable_ttbr1_alias() is aarch64-only")
}
