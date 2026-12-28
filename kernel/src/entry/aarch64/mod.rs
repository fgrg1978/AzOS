// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Trap frame the vector asm fills, the early map `boot.S` calls, and per-core boot state.

#![cfg(target_arch = "aarch64")]


mod asm;
pub(crate) mod ext;
pub(crate) mod irq;
pub mod fp;
pub(crate) mod resume;
pub(crate) mod seam;
pub(crate) mod smp;
pub(crate) mod trap;

/// After `.bss`, before `kernel_main`. An atomic against Device memory with the MMU off is CONSTRAINED UNPREDICTABLE.
/// `dram_base` is the image's physical address rounded down to 1 GiB. A secondary (`secondary` != 0) walks the
/// boot CPU's identity tables and never writes them: they are live on every other PE.
#[unsafe(no_mangle)]
pub extern "C" fn aarch64_early_mmu_init(dram_base: u64, secondary: u64) {
    use azos_arch::mmu::setup::{boot_root, build_identity_map, enable_boot_map, IdentityMapConfig};

    // A PE without this granule never translates once the MMU is on.
    if !azos_arch::mmu::setup::granule_supported() {
        early_halt(b"\r\n[AARCH64-GRANULE] FATAL: this CPU does not implement the translation \
granule the kernel was built for (ID_AA64MMFR0_EL1.TGran); halting\r\n");
    }
    if secondary != 0 {
        // SAFETY: EL1, MMU off, and the boot CPU filled the tables before it started any secondary.
        unsafe { enable_boot_map(boot_root(BOOT_ID_L1.as_ptr(), BOOT_ID_TOP.as_ptr())) };
        return;
    }
    unsafe {
        build_identity_map(IdentityMapConfig {
            top: boot_root(core::ptr::null_mut(), BOOT_ID_TOP.as_ptr()),
            l1: BOOT_ID_L1.as_ptr(),
            l2: BOOT_ID_L2.as_ptr(),
            l3: BOOT_ID_L3.as_ptr(),
            base_pa: dram_base,
            user_code_pa: None,
            user_stack_pa: None,
        });
        enable_boot_map(boot_root(BOOT_ID_L1.as_ptr(), BOOT_ID_TOP.as_ptr()));
    }
    BOOT_DRAM_BASE.store(dram_base, Ordering::Relaxed);
    BOOT_SPARE_L2_PA.store(BOOT_ID_SPARE_L2.as_ptr() as u64, Ordering::Relaxed);
    // `enable_boot_map` sets `FPEN = 0b11`. EL0 would use FP with nothing saved.
    let cpacr = fp::set_resting_state();
    let hart = azos_sched::smp::current_cpu_id();
    if let Some(slot) = CORE_CPACR.get(hart) {
        slot.store(cpacr, Ordering::Release);
    }
}

/// A fold of every boot identity table word, to show that no secondary wrote one.
pub(crate) fn boot_tables_digest() -> u64 {
    use azos_arch::mmu::setup::FOUR_LEVELS;
    let tables = [BOOT_ID_L1.as_ptr(), BOOT_ID_L2.as_ptr(), BOOT_ID_L3.as_ptr(), BOOT_ID_SPARE_L2.as_ptr()];
    let mut h = 0u64;
    // SAFETY: static tables read whole; a racing write is what the digest is meant to catch.
    unsafe {
        for t in tables.into_iter().chain(FOUR_LEVELS.then_some(BOOT_ID_TOP.as_ptr())) {
            for w in &(*t).0 {
                h = azos_arch_api::splitmix64(h ^ *w);
            }
        }
    }
    h
}

/// The root of a four-level build. Unreferenced in the others, so the linker drops it.
static BOOT_ID_TOP: azos_arch_api::BootTable<azos_arch::mmu::setup::PageTable> = azos_arch_api::BootTable::new(azos_arch::mmu::setup::PageTable::zero());
static BOOT_ID_L1: azos_arch_api::BootTable<azos_arch::mmu::setup::PageTable> = azos_arch_api::BootTable::new(azos_arch::mmu::setup::PageTable::zero());
static BOOT_ID_L2: azos_arch_api::BootTable<azos_arch::mmu::setup::PageTable> = azos_arch_api::BootTable::new(azos_arch::mmu::setup::PageTable::zero());
static BOOT_ID_L3: azos_arch_api::BootTable<azos_arch::mmu::setup::PageTable> = azos_arch_api::BootTable::new(azos_arch::mmu::setup::PageTable::zero());

/// Pi 3 under QEMU: RAM ends at 0x3C00_0000 and peripherals start at 0x3F00_0000, inside the 1 GiB window.
/// `is_ram` holds for the image and the tree too.
pub(crate) fn early_restrict_window(is_ram: impl Fn(u64, u64) -> bool) -> usize {
    use azos_arch::mmu::setup::{restrict_dram_window, WindowTables};
    let id = WindowTables { l2: BOOT_ID_L2.as_ptr(), l3: BOOT_ID_L3.as_ptr() };
    let alias = WindowTables { l2: boot_alias::L2.as_ptr(), l3: boot_alias::L3.as_ptr() };
    // SAFETY: the bootstrap maps' own tables for `dram_base`; the boot CPU alone runs, on the image `is_ram` keeps.
    unsafe { restrict_dram_window(id, alias, BOOT_DRAM_BASE.load(Ordering::Relaxed), is_ram) }
}

pub(crate) fn boot_alias_extension_pages(ram_start: u64, ram_end: u64) -> usize {
    let dram_base = BOOT_DRAM_BASE.load(Ordering::Relaxed);
    azos_arch::mmu::boot_alias_extension_tables(azos_arch::mmu::GRANULE, dram_base, ram_start, ram_end)
}

/// The alias tables take the first pages. A secondary's stack is in the PMM's RAM.
pub(crate) fn extend_boot_alias(ram_start: u64, ram_end: u64, fresh_pa: u64) {
    let dram_base = BOOT_DRAM_BASE.load(Ordering::Relaxed);
    let pages = boot_alias_extension_pages(ram_start, ram_end);
    let page = azos_arch::PAGE_SIZE as u64;
    let is_ram = |s: u64, e: u64| crate::boot::dt_ram::RAM_MAP.lock().0.mappable(s, e);
    let fresh = |pa: u64| azos_mm::addr::phys_to_virt(pa as usize) as *mut azos_arch::mmu::setup::PageTable;
    // SAFETY: boot CPU, before the PMM hands out a frame and before a secondary starts. The pages are the PMM's reserved prefix.
    unsafe {
        azos_arch::mmu::setup::extend_ttbr1_alias(
            boot_alias::L1.as_ptr(), boot_alias::L2.as_ptr(), fresh(fresh_pa), fresh_pa,
            dram_base, ram_start, ram_end, true, is_ram);
        let id_pa = fresh_pa + pages as u64 * page;
        azos_arch::mmu::setup::extend_ttbr1_alias(
            BOOT_ID_L1.as_ptr(), BOOT_ID_L2.as_ptr(), fresh(id_pa), id_pa,
            dram_base, ram_start, ram_end, false, is_ram);
    }
}

/// Stored with the MMU on, so a later cacheable read sees it.
pub(crate) static BOOT_DRAM_BASE: AtomicU64 = AtomicU64::new(0);

/// Physical address taken while the PC still runs at the image's physical address.
static BOOT_ID_SPARE_L2: azos_arch_api::BootTable<azos_arch::mmu::setup::PageTable> = azos_arch_api::BootTable::new(azos_arch::mmu::setup::PageTable::zero());
static BOOT_SPARE_L2_PA: AtomicU64 = AtomicU64::new(0);

/// Pi 5 PL011 at 0x10_7d00_1000 sits in neither gigabyte of the bootstrap map.
pub(crate) fn early_map_device(pa: u64) -> bool {
    let dram_base = BOOT_DRAM_BASE.load(Ordering::Relaxed);
    let spare_pa = BOOT_SPARE_L2_PA.load(Ordering::Relaxed);
    // SAFETY: the bootstrap map's own tables for `dram_base`, the spare table at its recorded physical address, and `pa` is still untouched.
    unsafe {
        azos_arch::mmu::setup::identity_map_device_block(
            BOOT_ID_L1.as_ptr(), BOOT_ID_L2.as_ptr(), BOOT_ID_SPARE_L2.as_ptr(), spare_pa, dram_base, pa)
    }
}

unsafe extern "C" {
    /// 0 when none is known. A secondary reads it with the MMU off.
    pub(crate) safe static AZOS_EARLY_UART: AtomicU64;
    fn azos_early_print(msg: *const u8, len: usize);
}

fn early_halt(msg: &[u8]) -> ! {
    // SAFETY: boot.S's printer reads the `len` bytes at `msg` and touches only caller-saved registers and the early console.
    unsafe { azos_early_print(msg.as_ptr(), msg.len()) };
    loop {
        unsafe { core::arch::asm!("wfe", options(nomem, nostack)) };
    }
}

/// Anything but `FPEN = 0b01` means EL0 could use FP without trapping.
pub static CORE_CPACR: [AtomicU64; crate::MAX_HARTS] =
    [const { AtomicU64::new(0) }; crate::MAX_HARTS];

pub(crate) fn tree_window(dtb: u64, dram_base: u64) -> usize {
    const WINDOW: u64 = 1 << 30;
    dtb.checked_sub(dram_base).and_then(|offset| WINDOW.checked_sub(offset)).unwrap_or(0) as usize
}

/// # Safety
/// Boot CPU, identity window live, with exclusive access to the loader's tree and image.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn aarch64_early_kaslr(dtb: u64, img: u64, img_end: u64, rela: u64, rela_end: u64, link_pa: u64, dram_base: u64) {
    let dtb_bytes = tree_window(dtb, dram_base);
    // SAFETY: boot CPU, EL1, identity map live, before any relocation and the jump to the upper half.
    if let Err(f) = unsafe {
        let seed = crate::boot::dt_handoff::kaslr_seed(dtb as usize, dtb_bytes, img, img_end);
        azos_arch::mmu::kaslr_boot::boot(seed, img, img_end, rela, rela_end, link_pa)
    } {
        early_halt(f.text());
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn aarch64_early_misplaced() -> ! {
    early_halt(b"\r\n[AARCH64-LOAD] FATAL: the image is not at its link address and Kconfig KASLR = n \
(not position-independent); build with KASLR probe or require; halting\r\n")
}

/// Kept so `pmm_floor` can add RAM past the first gigabyte.
pub(crate) mod boot_alias {
    use azos_arch::mmu::setup::PageTable;
    use azos_arch_api::BootTable;
    pub(crate) static L1: BootTable<PageTable> = BootTable::new(PageTable::zero());
    pub(crate) static L2: BootTable<PageTable> = BootTable::new(PageTable::zero());
    pub(crate) static L3: BootTable<PageTable> = BootTable::new(PageTable::zero());
}

/// No lock, no atomic: runs after `aarch64_early_mmu_init`, before `kernel_main`'s first lock.
#[unsafe(no_mangle)]
pub extern "C" fn aarch64_early_ttbr1_alias(img: u64, img_end: u64, dram_base: u64) {
    use azos_arch::mmu::kaslr;
    use azos_arch::mmu::setup::{boot_root, enable_ttbr1_alias, ImageAlias, PageTable, Ttbr1AliasConfig};
    use azos_arch_api::BootTable;

    // Unreferenced where the image does not slide, so the linker drops it.
    static L2_IMG: BootTable<PageTable> = BootTable::new(PageTable::zero());
    static L1_IMG: BootTable<PageTable> = BootTable::new(PageTable::zero());
    static TOP: BootTable<PageTable> = BootTable::new(PageTable::zero());
    use boot_alias::{L1, L2, L3};

    let image = if kaslr::image_slid() {
        let image_va = img.wrapping_add(kaslr::image_bias());
        let (va_block, pa_block, blocks) = azos_arch_api::kaslr::image_blocks(&kaslr::LAYOUT, image_va, img, img_end - img);
        Some(ImageAlias { l1: boot_root(core::ptr::null_mut(), L1_IMG.as_ptr()), l2: L2_IMG.as_ptr(), va_block, pa_block, blocks })
    } else {
        None
    };

    unsafe {
        enable_ttbr1_alias(Ttbr1AliasConfig {
            top: boot_root(core::ptr::null_mut(), TOP.as_ptr()),
            l1: L1.as_ptr(),
            l2: L2.as_ptr(),
            l3: L3.as_ptr(),
            base_pa: dram_base,
            image,
        });
    }
}

#[unsafe(no_mangle)]
pub static TTBR1_ALIAS_CANARY: u64 = 0xC0FF_EE15_A11A_5000;

/// The leaf's physical address and permissions are the ones the canary lives at.
pub fn ttbr1_alias_verify() -> (u64, u64, bool) {
    let low_va = &TTBR1_ALIAS_CANARY as *const u64 as u64;
    let high_va = low_va | azos_arch::mmu::KERNEL_VA_OFFSET;
    let low_value = unsafe { core::ptr::read_volatile(low_va as *const u64) };
    let high_value = unsafe { core::ptr::read_volatile(high_va as *const u64) };
    (low_value, high_value, low_value == high_value && low_value == TTBR1_ALIAS_CANARY)
}

/// 0 parks the PE. `TTBR1_EL1` is banked, so the primary's write never reaches it.
#[unsafe(no_mangle)]
pub extern "C" fn aarch64_secondary_ttbr1_attach() -> u64 {
    let ttbr1 = SECONDARY_TTBR1_PA.load(Ordering::Acquire) as u64;
    let tcr = azos_arch::mmu::setup::TCR_BOOT_VALUE.load(Ordering::Acquire);
    if ttbr1 == 0 || tcr == 0 {
        return 0;
    }
    if cfg!(feature = "a64-secondary-table-refill-canary") {
        aarch64_early_mmu_init(BOOT_DRAM_BASE.load(Ordering::Relaxed), 0);
    }
    // A bit this PE lacks is never written (RES0 here); `aarch64_secondary_stage1` then parks it.
    let r = azos_arch::cpu::features::read_id_regs();
    let mut tcr = tcr & !azos_arch::mmu::tcr_controls_missing(tcr, r.e0pd(), r.hafdbs(), azos_arch::cpu::hd_usable_here());
    if cfg!(feature = "a64-secondary-tcr-rebuild-canary") {
        tcr &= !(azos_arch::mmu::TCR_E0PD1 | azos_arch::mmu::TCR_HA);
    }
    unsafe {
        azos_arch::sysregs::load_tcr_el1(tcr);
        core::arch::asm!("msr TTBR1_EL1, {0}", "isb", in(reg) ttbr1, options(nostack));
        azos_arch::sysregs::tlbi_vmalle1is();
        core::arch::asm!("isb", options(nostack));
    }
    // The register, not the value just written.
    let hart = azos_sched::smp::current_cpu_id();
    if let Some(slot) = CORE_TTBR1.get(hart) {
        slot.store(azos_arch::sysregs::read_ttbr1_el1(), Ordering::Release);
    }
    1
}

/// A CPU that cannot follow leaves the page-table pool open, or a GCS page writable, on every CPU.
#[unsafe(no_mangle)]
pub extern "C" fn aarch64_secondary_stage1() {
    use azos_arch::mmu::pie;
    #[cfg(feature = "pt-protection")]
    let poe = azos_mm::ptprot::keyed();
    #[cfg(not(feature = "pt-protection"))]
    let poe = false;
    let pie_on = !azos_limits::A64_S1PIE_NEVER && pie::on();
    let why = if pie_on && !pie::wanted() {
        Some("the boot CPU runs indirect permissions and this one has no FEAT_S1PIE")
    } else if poe {
        use azos_arch::ArchPlatform;
        (!azos_arch::ARCH.pt_lock_this_cpu()).then_some("TCR2_EL1.POE / POR_EL1 did not take: the page-table pool stays writable")
    } else {
        if pie_on {
            // SAFETY: EL1, FEAT_S1PIE and FEAT_TCR2 present (`wanted`), the trampoline granted the registers, and TTBR0/TTBR1 hold the kernel's tables.
            unsafe { pie::write_tcr2(false, true) };
        }
        None
    };
    let why = why.or_else(|| (pie_on && !pie::active_this_cpu()).then_some("TCR2_EL1.PIE / PIR_EL1 did not take"));
    let r = azos_arch::cpu::features::read_id_regs();
    let tcr = azos_arch::mmu::setup::TCR_BOOT_VALUE.load(Ordering::Acquire);
    let why = why.or_else(|| azos_arch::mmu::mte::missing(tcr, r.pfr1).then_some("the boot CPU tags the kernel heap and this one has no FEAT_MTE2"));
    let why = why.or_else(|| (azos_arch::mmu::tcr_controls_missing(tcr, r.e0pd(), r.hafdbs(), azos_arch::cpu::hd_usable_here()) != 0)
        .then_some("the boot CPU sets TCR_EL1.E0PD1, HA or HD and this one lacks FEAT_E0PD or FEAT_HAFDBS, or has the DBM update erratum"));
    if let Some(why) = why {
        azos_records::kerr!("[SMP] FAILED: a CPU cannot follow the boot CPU's stage-1 controls ({}); halting it", why);
        loop {
            // SAFETY: parks this CPU.
            unsafe { core::arch::asm!("wfe", options(nomem, nostack)) };
        }
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn aarch64_secondary_mmu_init() {
    let ttbr0_pa = SECONDARY_TTBR0_PA.load(Ordering::Acquire);
    unsafe {
        azos_arch::mmu::setup::enable_kernel_map(ttbr0_pa);
        // The boot CPU's decision: `aarch64_secondary_stage1` refuses this CPU when it cannot follow it.
        azos_arch::mmu::mte::enable_this_cpu(false);
    }
    let cpacr = fp::set_resting_state();
    // The register, not the value just written.
    let hart = azos_sched::smp::current_cpu_id();
    if let Some(slot) = CORE_TTBR0.get(hart) {
        slot.store(azos_arch::sysregs::read_ttbr0_el1(), Ordering::Release);
    }
    if let Some(slot) = CORE_TCR.get(hart) {
        slot.store(azos_arch::sysregs::read_tcr_el1(), Ordering::Release);
    }
    if let Some(slot) = CORE_CPACR.get(hart) {
        slot.store(cpacr, Ordering::Release);
    }
}

/// Each secondary's live `TCR_EL1` once its MMU runs the kernel map.
pub static CORE_TCR: [AtomicU64; crate::MAX_HARTS] =
    [const { AtomicU64::new(0) }; crate::MAX_HARTS];

const NUM_GPR: usize = 31;

/// No FP file. A misaligned SP at EL1 faults with `EC=0x26` inside the entry that reports faults.
#[repr(C, align(16))]
#[derive(Clone, Copy, Debug, Default)]
pub struct TrapFrame {
    pub regs:    [u64; NUM_GPR],
    pub elr_el1: u64,
    pub spsr_el1: u64,
    pub sp_el0:  u64,
    pub far_el1: u64,
    pub esr_el1: u64,
    pub vector:  u64,
    /// Written once, when the task enters EL0, and by no trap. A later `svc` matches its EC.
    pub syscall_tag: u64,
}

const _: () = assert!(
    core::mem::size_of::<TrapFrame>() == 304,
    "aarch64 TrapFrame changed size: update entry/aarch64/asm/trap_entry.S's \
     frame reservation and this assertion together",
);
const _: () = assert!(
    core::mem::size_of::<TrapFrame>() % 16 == 0,
    "aarch64 TrapFrame must be a multiple of 16: SP is 16-byte aligned at EL1 \
     and a misaligned SP faults with EC=0x26 inside the trap entry itself",
);

/// The two halves `movz`/`movk` take.
pub(crate) const SCTLR_BOOT_LO: u16 = (azos_arch::sysregs::SCTLR_EL1_BOOT & 0xFFFF) as u16;
pub(crate) const SCTLR_BOOT_HI: u16 = ((azos_arch::sysregs::SCTLR_EL1_BOOT >> 16) & 0xFFFF) as u16;

/// `ESR_EL1.EC` of an `svc` from AArch64, so only a native task's syscall matches.
pub const SYSCALL_TAG_NATIVE: u64 = 0x15;

fn user_frame_tag() -> u64 {
    if azos_sched::scheduler::current_is_foreign() { 0 } else { SYSCALL_TAG_NATIVE }
}

/// Vector codes `trap_entry.S` writes into the frame, not the architectural slot numbers (§D1.10).
pub const VEC_SYNC_CURRENT_EL_SP0: u64 = 0;
pub const VEC_IRQ_CURRENT_EL_SP0:  u64 = 1;
pub const VEC_SYNC_LOWER_EL:        u64 = 4;
pub const VEC_IRQ_LOWER_EL:         u64 = 5;
pub const VEC_SERROR_CURRENT_EL_SPX: u64 = 0x17;
pub const VEC_SERROR_LOWER_EL:       u64 = 0x1b;

/// `ESR_EL1.EC`, bits [31:26].
const ESR_EC_SHIFT:       u64 = 26;
const ESR_EC_MASK:        u64 = 0x3F;
const EC_FP_ACCESS:       u64 = 0x07; // trapped by CPACR_EL1.FPEN
const EC_SVC64:           u64 = 0x15; // SVC from AArch64 EL0
const EC_INSTR_ABORT_EL0: u64 = 0x20;
const EC_INSTR_ABORT_EL1: u64 = 0x21;
const EC_DATA_ABORT_EL0:  u64 = 0x24;
const EC_DATA_ABORT_EL1:  u64 = azos_arch::sysregs::ESR_EC_DATA_ABORT_CUR;

/// SPSR_EL1.M[3:0] = 0 ⇒ came from EL0 (user).
const SPSR_M_MASK: u64 = 0xF;
/// `SPSR_EL1.BTYPE` (bits 11:10, FEAT_BTI).
const SPSR_BTYPE_MASK: u64 = 0b11 << 10;

/// x8 is the syscall number. x0 is the return.
const REG_X0: usize = 0;
const REG_X8: usize = 8;

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};

// FP-survives-interrupt canary. Everything else is still "report and park".

/// gate canary `a64clk-ppi-canary`: the PHYSICAL timer, while `CNTV_*` is programmed.
/// The tick never arrives. The boot parks right after the svc self-test (see `a64clk-ppi-canary`).
const TIMER_PPI_CANARY: Option<u32> =
    if cfg!(feature = "a64clk-ppi-canary") { Some(azos_arch::irq::gic::PPI_EL1_PHYS_TIMER) } else { None };

/// The line each CPU enables for its tick.
pub fn timer_ppi() -> u32 {
    TIMER_PPI_CANARY.unwrap_or_else(azos_arch::irq::gic::virt_timer_ppi)
}

pub static TICK_COUNT: AtomicU64 = AtomicU64::new(0);

/// 0 skips the vDSO update for that tick rather than dividing by it.
pub static VDSO_TIMEBASE_HZ: AtomicU64 = AtomicU64::new(0);

/// `MAX_HARTS`, not `MAX_CPUS`. The boot hart count is what sizes the other per-hart tables.
pub static TICK_PER_HART: [AtomicU64; crate::MAX_HARTS] =
    [const { AtomicU64::new(0) }; crate::MAX_HARTS];

/// A plain load. An exclusive access with the MMU off is CONSTRAINED UNPREDICTABLE.
pub static SECONDARY_TTBR0_PA: AtomicUsize = AtomicUsize::new(0);

/// Separate from `TTBR1_BOOT_VALUE`. Overwriting that would make the boot marker compare a value with itself. 0 parks the PE.
pub static SECONDARY_TTBR1_PA: AtomicUsize = AtomicUsize::new(0);

/// `task_satp == 0` installs this root. Leaving the live `TTBR0_EL1` keeps a dead user table.
#[unsafe(no_mangle)]
pub static AARCH64_KERNEL_TTBR0: AtomicU64 = AtomicU64::new(0);

/// A wrong `TPIDR_EL1` does not change what `MPIDR_EL1` itself reads, so this array says nothing about canary (b).
pub static CORE_MPIDR: [AtomicU64; crate::MAX_HARTS] =
    [const { AtomicU64::new(0) }; crate::MAX_HARTS];

/// Read after `set_percpu_base` rewrites `TPIDR_EL1`, so canary (b) (boot.S's secondary write dropped) passes.
/// That canary fails through `CORE_TTBR0` / `CORE_TTBR1` and the CPACR_EL1 readback.
pub static CORE_HART_ID: [AtomicU64; crate::MAX_HARTS] =
    [const { AtomicU64::new(u64::MAX) }; crate::MAX_HARTS];

/// `u64::MAX` means unpublished. 0 is a value the register can hold.
pub static CORE_TTBR0: [AtomicU64; crate::MAX_HARTS] =
    [const { AtomicU64::new(u64::MAX) }; crate::MAX_HARTS];
pub static CORE_TTBR1: [AtomicU64; crate::MAX_HARTS] =
    [const { AtomicU64::new(u64::MAX) }; crate::MAX_HARTS];

/// Hart 0's `MPIDR_EL1` can read 0, so a nonzero check cannot mean "published".
pub static CORE_ONLINE: [AtomicBool; crate::MAX_HARTS] =
    [const { AtomicBool::new(false) }; crate::MAX_HARTS];

pub static SGI_RECEIVED: [AtomicU64; crate::MAX_HARTS] =
    [const { AtomicU64::new(0) }; crate::MAX_HARTS];

/// The canary (unmap the device in the ITS, or skip `MAPTI`) leaves this array all-zero.
pub static LPI_VECTOR_COUNT: [AtomicU64; LPI_POOL_MAX] = [const { AtomicU64::new(0) }; LPI_POOL_MAX];

/// LPIs the pool of `ext::its_route::LPI_DOMAIN` can hand out (Kconfig `IRQ_MSI_IDS_MAX`, in whole words), and counters for each.
pub const LPI_POOL_MAX: usize = azos_limits::IRQ_MSI_IDS_MAX.div_ceil(64) * 64;

/// Published before the GIC enables the line, or the first interrupt finds nothing.
pub static PL011_RX_INTID: AtomicU32 = AtomicU32::new(0);
pub static PL011_RX_IRQS: AtomicU64 = AtomicU64::new(0);
pub static PL011_RX_WAKES: AtomicU64 = AtomicU64::new(0);

pub static TICK_ARMED: AtomicBool = AtomicBool::new(false);

static IRQ_STACK_BASE: AtomicUsize = AtomicUsize::new(0);
static IRQ_STACK_TOP:  AtomicUsize = AtomicUsize::new(0);

/// The handler does not print. The console lock masks interrupts.
static IRQ_STACK_PROBED:   AtomicBool = AtomicBool::new(false);
static IRQ_TOOK_OWN_STACK: AtomicBool = AtomicBool::new(false);

pub const SELFTEST_SVC_REPLY: u64 = 0x5E1F_7E57_0000_0000;

/// `handle_irq` zeroes `v8` on every IRQ. This is the value that must still be there.
#[cfg(feature = "boot-selftests")]
pub const FP_PROBE_PATTERN: u64 = 0xC0FF_EE12_34AB_CDEF;

pub fn set_irq_stack_bounds(base: usize, top: usize) {
    IRQ_STACK_BASE.store(base, Ordering::Relaxed);
    IRQ_STACK_TOP.store(top, Ordering::Relaxed);
}

#[cfg(feature = "boot-selftests")]
pub fn irq_stack_probe_result() -> (bool, bool) {
    (
        IRQ_STACK_PROBED.load(Ordering::Acquire),
        IRQ_TOOK_OWN_STACK.load(Ordering::Acquire),
    )
}
