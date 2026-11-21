// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
use super::*;

/// Switch to a page table (writes SATP on RISC-V, TTBR0_EL1 on aarch64).
pub fn switch_pagetable(pt_phys: usize) {
    ARCH.switch_pt(pt_phys, 0);
}

/// Forget the kernel page table. Host harnesses only: they recycle the page
/// arena, and a stale `KERNEL_PT` makes the next walk read another test's
/// page as entries.
#[cfg(not(target_os = "none"))]
pub fn shim_forget_kernel_pt() {
    *KERNEL_PT.lock() = 0;
    KERNEL_ROOT.store(0, Ordering::Relaxed);
}

/// The kernel page table's physical address.
pub fn kernel_pagetable() -> usize {
    *KERNEL_PT.lock()
}

/// Free intermediate page-table pages. Does not free mapped leaves.
pub fn destroy_pagetable(pt_phys: usize) {
    // Out of the merged-root roster before any table is freed, whatever the
    // caller (`pt_release` already cleared it; a direct caller may not have).
    meta_set_merged(pt_phys, false);
    destroy_pagetable_at_level(pt_phys, 2)
}

/// [`destroy_pagetable`] at `level`. aarch64's leaf test needs the level;
/// RISC-V's ignores it.
fn destroy_pagetable_at_level(pt_phys: usize, level: usize) {
    if pt_phys == 0 {
        return;
    }
    for i in 0..entries_per_table() {
        let pte_ptr = (crate::addr::phys_to_virt(pt_phys + i * 8)) as *const u64;
        let pte = unsafe { core::ptr::read_volatile(pte_ptr) };
        if ARCH.pte_is_valid(pte) && !ARCH.pte_is_leaf(pte, level) && level > 0 {
            destroy_pagetable_at_level(ARCH.pte_phys(pte), level - 1);
        }
    }
    let _ = pmm::free_page(PhysAddr::new(pt_phys));
}

/// Split each megapage overlapping `[start, end)` into 4 KiB leaves with the
/// same addresses and permissions. One PTE cannot be both RX text and RW data,
/// so [`enforce_wx`] needs this. Returns how many stayed whole because
/// `alloc_page` failed: a silent skip would let `enforce_wx` retag a 2 MiB
/// leaf (`verify_wx` reports those as `UnsplitMegapage`).
pub fn split_mega_range(start: usize, end: usize) -> usize {
    let kpt = *KERNEL_PT.lock();

    let mega_start = start & !(MEGA_SIZE - 1);
    let mega_end = (end + MEGA_SIZE - 1) & !(MEGA_SIZE - 1);

    let mut unsplit = 0usize;
    let mut addr = mega_start;
    while addr < mega_end {
        let vpn2 = ARCH.vpn(addr, 2);
        let vpn1 = ARCH.vpn(addr, 1);

        let l2t = l2_table(kpt, addr);
        if no_l2(l2t) {
            addr += MEGA_SIZE;
            continue;
        }
        let l2_pte_ptr = (crate::addr::phys_to_virt(l2t + vpn2 * 8)) as *const u64;
        let l2_pte = unsafe { core::ptr::read_volatile(l2_pte_ptr) };
        if !ARCH.pte_is_valid(l2_pte) || ARCH.pte_is_leaf(l2_pte, 2) {
            addr += MEGA_SIZE;
            continue;
        }

        let l1_pt = ARCH.pte_phys(l2_pte);
        let l1_pte_ptr = (crate::addr::phys_to_virt(l1_pt + vpn1 * 8)) as *mut u64;
        let l1_pte = unsafe { core::ptr::read_volatile(l1_pte_ptr) };

        if !ARCH.pte_is_valid(l1_pte) || !ARCH.pte_is_leaf(l1_pte, 1) {
            addr += MEGA_SIZE;
            continue;
        }

        let mega_phys = ARCH.pte_phys(l1_pte);
        // The leaves keep this megapage's permissions. Forcing KERNEL_RWX would widen a mapping `enforce_wx` never revisits past `kernel_end`.
        let mega_flags = ARCH.pte_perms(l1_pte);

        let l0_page = match table_page(kpt, 0) {
            Ok(p) => p,
            Err(_) => {
                // Stays a 2 MiB leaf. Counted: a silent skip is what let boot claim W^X over an unsplit kernel.
                unsplit += 1;
                addr += MEGA_SIZE;
                continue;
            }
        };
        let l0_pt = l0_page.as_usize();

        for i in 0..PTES {
            let pa = mega_phys + i * PAGE_SIZE;
            let pte = ARCH.pte_make_leaf(pa, mega_flags, 0)
                .expect("re-encoding a decoded leaf at a page-aligned address")
                | keep_global(l1_pte);
            unsafe {
                crate::pt::pt_set((crate::addr::phys_to_virt(l0_pt + i * 8)) as *mut u64, pte);
            }
        }

        let new_l1 = ARCH.pte_make_table(l0_pt);
        unsafe { crate::pt::pt_set(l1_pte_ptr, new_l1) };

        for i in 0..PTES {
            ARCH.flush_tlb_page(addr + i * PAGE_SIZE);
        }

        addr += MEGA_SIZE;
    }
    unsplit
}

/// The VA of a kernel mapping of `pa`. Identity on riscv64. On aarch64 the
/// kernel runs in the upper half (`TTBR1_EL1`), so the table is keyed on
/// `phys_to_virt`, the same offset the linker and `boot.S` use.
#[inline]
fn kernel_va(pa: usize) -> usize {
    crate::addr::phys_to_virt(pa)
}

/// The physical end of the RAM [`init`] mapped (0 before it ran).
static RAM_END: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

/// The physical end of the RAM the kernel maps (`text_poke` places
/// its alias above it).
pub fn ram_end() -> usize {
    RAM_END.load(core::sync::atomic::Ordering::Relaxed)
}

/// Out of table pages is a boot that has lost memory, so it is reported.
/// Any other answer (a block already mapped) is success.
fn ram_mapped(r: KResult<()>) -> KResult<()> {
    match r {
        Err(KernelError::OutOfMemory) => Err(KernelError::OutOfMemory),
        _ => Ok(()),
    }
}

pub fn init(mem_start: usize, mem_size: usize) -> KResult<()> {
    let kpt = create_kernel_pagetable(mem_size)?;
    *KERNEL_PT.lock() = kpt;
    KERNEL_ROOT.store(kpt, Ordering::Relaxed);
    // The device windows recorded belong to the kernel table `init` replaces:
    // a new table has none mapped, so [`map_mmio_region`] must not skip a
    // window because an earlier record covers it (the kernel runs `init` once,
    // before any window; a host test builds a fresh table per case).
    *MMIO_REGION_COUNT.lock() = 0;

    let mem_end = mem_start + mem_size;
    RAM_END.store(mem_end, core::sync::atomic::Ordering::Relaxed);

    // 4 KiB pages for the unaligned head, megapages for the aligned bulk, 4 KiB for the tail.
    let mega_start = (mem_start + MEGA_SIZE - 1) & !(MEGA_SIZE - 1);
    let mut addr = mem_start;
    while addr < mega_start && addr < mem_end {
        ram_mapped(map(kpt, kernel_va(addr), addr, PagePerms::KERNEL_RWX))?;
        addr += PAGE_SIZE;
    }

    let mega_end = mem_end & !(MEGA_SIZE - 1);
    addr = mega_start;
    while addr < mega_end {
        ram_mapped(map_mega(kpt, kernel_va(addr), addr, PagePerms::KERNEL_RWX))?;
        addr += MEGA_SIZE;
    }

    while addr < mem_end {
        ram_mapped(map(kpt, kernel_va(addr), addr, PagePerms::KERNEL_RWX))?;
        addr += PAGE_SIZE;
    }

    Ok(())
}

/// The kernel root, readable without [`KERNEL_PT`]'s lock: [`map`] and
/// [`map_mega`] compare against it while a caller may hold that lock.
pub(super) static KERNEL_ROOT: AtomicUsize = AtomicUsize::new(0);

/// First VPN[2] slot no user root reaches (`usize::MAX` before
/// [`set_user_ceiling`]). From here up, one kernel L1 is linked into every
/// user root. Below it, the kernel's entries sit in the user root's own L1.
pub(super) static KERNEL_ONLY_FROM: AtomicUsize = AtomicUsize::new(usize::MAX);

/// Kernel leaves of a kernel-only slot carry the Sv39 G bit. riscv64 only.
pub(super) const KERNEL_GLOBAL: bool = KERNEL_HALF_IN_ROOT && azos_limits::RV_KERNEL_GLOBAL;

/// riscv64 keeps the kernel half in the user root, so kernel-only slots exist
/// there. aarch64's kernel is `TTBR1_EL1`; x86_64 merges below the root.
const KERNEL_HALF_IN_ROOT: bool = <azos_arch::ArchImpl as ArchPlatform>::KERNEL_HALF_IN_USER_ROOT;

/// aarch64: the kernel's table is `TTBR1_EL1`'s, which a task's root never
/// reaches; a task's root receives only the device windows, page by page.
pub(super) const KERNEL_ROOT_SEPARATE: bool = <azos_arch::ArchImpl as ArchPlatform>::KERNEL_ROOT_SEPARATE;

/// Slots at and above `ceiling` are kernel-only. Once, before [`init`], so
/// the kernel map is built with G already set. Slot 0 never is.
pub fn set_user_ceiling(ceiling: usize) {
    if !KERNEL_HALF_IN_ROOT {
        return;
    }
    let span = PAGE_SIZE * entries_per_table() * entries_per_table();
    let slot = ceiling.div_ceil(span).max(1);
    KERNEL_ONLY_FROM.store(slot, Ordering::Relaxed);
}

/// The first kernel-only VPN[2] slot ([`set_user_ceiling`]), `usize::MAX`
/// when none is recorded.
pub fn kernel_only_from() -> usize {
    KERNEL_ONLY_FROM.load(Ordering::Relaxed)
}

/// Whether kernel leaves carry G on this build (Kconfig `RV_KERNEL_GLOBAL`).
pub const fn kernel_global() -> bool {
    KERNEL_GLOBAL
}

/// G for a leaf at `va` in `pt`: kernel root, kernel-only slot only. A G
/// entry matches under any ASID, so a merge slot never gets it.
#[inline(always)]
pub(super) fn kernel_global_bit(pt: usize, va: usize) -> u64 {
    if !KERNEL_GLOBAL
        || pt != KERNEL_ROOT.load(Ordering::Relaxed)
        || ARCH.vpn(va, 2) < KERNEL_ONLY_FROM.load(Ordering::Relaxed)
    {
        return 0;
    }
    ARCH.pte_global_bit()
}

/// A leaf re-encoded through `pte_perms` keeps the G bit of the word it
/// replaces (`PagePerms` does not carry it).
#[inline(always)]
pub(super) fn keep_global(old: u64) -> u64 {
    if KERNEL_GLOBAL { old & ARCH.pte_global_bit() } else { 0 }
}

/// Map the kernel image `[va_start, va_end)` onto its frames where that is
/// not the RAM map [`init`] built (`addr::image_is_separate`). Megapages only
/// where both addresses are 2 MiB-aligned. `KERNEL_RWX`, as `init`; the W^X
/// pass splits and tightens. Returns bytes mapped.
pub fn map_kernel_image(va_start: usize, va_end: usize) -> KResult<usize> {
    if !crate::addr::image_is_separate() {
        return Ok(0);
    }
    let kpt = *KERNEL_PT.lock();
    let start = va_start & !(PAGE_SIZE - 1);
    let end = (va_end + PAGE_SIZE - 1) & !(PAGE_SIZE - 1);
    let mut va = start;
    while va < end {
        let pa = crate::addr::virt_to_phys(va);
        if va & (MEGA_SIZE - 1) == 0 && pa & (MEGA_SIZE - 1) == 0 && va + MEGA_SIZE <= end {
            map_mega(kpt, va, pa, PagePerms::KERNEL_RWX)?;
            va += MEGA_SIZE;
        } else {
            map(kpt, va, pa, PagePerms::KERNEL_RWX)?;
            va += PAGE_SIZE;
        }
    }
    Ok(end - start)
}

/// Device windows replayed into a task's page table.
///
/// On aarch64 the kernel runs from `TTBR1_EL1` and a task switch rewrites
/// `TTBR0_EL1`, but device registers sit in the low half the task owns. A
/// kernel access while that task is current resolves through the task's
/// table, so the window is [`PagePerms::MMIO`]: present at EL1, absent at
/// EL0. Fixed capacity (Kconfig `MAX_MMIO_REGIONS`): this can run before the heap.
const MAX_MMIO_REGIONS: usize = azos_limits::MAX_MMIO_REGIONS;
static MMIO_REGIONS: SpinLock<[(usize, usize); MAX_MMIO_REGIONS]> =
    SpinLock::new([(0, 0); MAX_MMIO_REGIONS]);
static MMIO_REGION_COUNT: SpinLock<usize> = SpinLock::new(0);

/// The device-only table installed in the low half once the kernel moved to
/// the upper half, or 0 before that. Device windows mapped after it is built
/// have to reach it too, or the kernel loses the register it just mapped the
/// moment a task's table is installed.
static DEVICE_PT: SpinLock<usize> = SpinLock::new(0);

/// Replay the recorded device windows into `pt`. Returns pages mapped.
pub fn map_recorded_mmio_into(pt: usize) -> usize {
    let regions = *MMIO_REGIONS.lock();
    let count = *MMIO_REGION_COUNT.lock();
    let mut entries = 0usize;
    for &(base, size) in regions.iter().take(count) {
        if size == 0 {
            continue;
        }
        // 2 MiB blocks: this runs on every fork, and the windows are device space no task maps (lowest 0x0800_0000, above the 0x20_0000 link address). A larger granule's level-1 block would swallow that link address, so those builds map page by page.
        if MEGA_SIZE == 2 * 1024 * 1024 {
            let block_start = base & !(MEGA_SIZE - 1);
            let block_end = (base + size + MEGA_SIZE - 1) & !(MEGA_SIZE - 1);
            let mut addr = block_start;
            while addr < block_end {
                if map_mega(pt, addr, addr, PagePerms::MMIO).is_ok() {
                    entries += 1;
                }
                addr += MEGA_SIZE;
            }
        } else {
            let mut addr = base & !(PAGE_SIZE - 1);
            let end = (base + size + PAGE_SIZE - 1) & !(PAGE_SIZE - 1);
            while addr < end {
                if map(pt, addr, addr, PagePerms::MMIO).is_ok() {
                    entries += 1;
                }
                addr += PAGE_SIZE;
            }
        }
    }
    entries
}

/// The first recorded device-window page `user_pt` already maps, as
/// `(vpn2, vpn1)`, or `None`. Page-granular counterpart of
/// [`kernel_entry_collision`], for windows mapped page by page.
pub(super) fn mmio_page_collision(user_pt: usize) -> Option<(usize, usize)> {
    let regions = *MMIO_REGIONS.lock();
    let count = *MMIO_REGION_COUNT.lock();
    for &(base, size) in regions.iter().take(count) {
        if size == 0 { continue; }
        let mut va = base & !(PAGE_SIZE - 1);
        let end = (base + size + PAGE_SIZE - 1) & !(PAGE_SIZE - 1);
        while va < end {
            if translate(user_pt, va).is_some() {
                return Some((ARCH.vpn(va, 2), ARCH.vpn(va, 1)));
            }
            va += PAGE_SIZE;
        }
    }
    None
}

/// Device windows [`map_mmio_region`] refused because the record was full.
/// The kernel reports the first; this counts every one.
static MMIO_REGIONS_REFUSED: AtomicUsize = AtomicUsize::new(0);

/// How many device windows [`map_mmio_region`] refused for a full record.
pub fn mmio_regions_refused() -> usize {
    MMIO_REGIONS_REFUSED.load(Ordering::Relaxed)
}

/// Map `[base, base + size)` as device memory into the kernel table and the
/// aarch64 device-only table, record it, and push it into live roots.
/// `Err` takes the record back. `CapacityFull` maps nothing and is counted.
/// A window an earlier record already covers is `Ok` with no second record.
pub fn map_mmio_region(base: usize, size: usize) -> KResult<()> {
    {
        let mut count = MMIO_REGION_COUNT.lock();
        let mut regions = MMIO_REGIONS.lock();
        let end = base.saturating_add(size);
        if size != 0
            && regions.iter().take(*count).any(|&(b, s)| s != 0 && b <= base && end <= b.saturating_add(s))
        {
            return Ok(());
        }
        if *count >= MAX_MMIO_REGIONS {
            MMIO_REGIONS_REFUSED.fetch_add(1, Ordering::Relaxed);
            return Err(KernelError::CapacityFull);
        }
        regions[*count] = (base, size);
        *count += 1;
    }
    let kpt = *KERNEL_PT.lock();
    let device_pt = *DEVICE_PT.lock();
    let aligned_base = base & !(PAGE_SIZE - 1);
    let end = (base + size + PAGE_SIZE - 1) & !(PAGE_SIZE - 1);
    let mapped = |r: KResult<()>| matches!(r, Ok(()) | Err(KernelError::AlreadyMapped));
    let mut addr = aligned_base;
    let mut failed = None;
    while addr < end {
        let mut r = map(kpt, addr, addr, PagePerms::MMIO);
        if device_pt != 0 && mapped(r) {
            r = map(device_pt, addr, addr, PagePerms::MMIO);
        }
        if !mapped(r) {
            failed = r.err();
            break;
        }
        addr += PAGE_SIZE;
    }
    ARCH.flush_tlb_all();
    if let Some(e) = failed {
        let mut count = MMIO_REGION_COUNT.lock();
        let mut regions = MMIO_REGIONS.lock();
        if let Some(i) = regions.iter().take(*count).position(|&r| r == (base, size)) {
            regions[i] = regions[*count - 1];
            *count -= 1;
        }
        return Err(e);
    }
    // Live roots were built before this window.
    let _ = propagate_kernel_entries();
    Ok(())
}

/// Map `[pa, pa + len)` read/write, never executable, type `mem`, at
/// `phys_to_virt(pa)`. Returns that address and the type the leaf really
/// carries (`WB` where `mem` has no encoding). An existing mapping is
/// rewritten in place, cache cleaned first, so there is no second cacheable
/// alias. Not an MMIO record: replay would give the frames a second type.
/// The caller owns the range for the remap.
pub fn map_framebuffer(pa: usize, len: usize, mem: MemType) -> KResult<(usize, MemType)> {
    let start = pa & !(PAGE_SIZE - 1);
    let end = (pa + len + PAGE_SIZE - 1) & !(PAGE_SIZE - 1);
    let kpt = *KERNEL_PT.lock();
    let want = PagePerms { mem, ..PagePerms::KERNEL_RW };
    // A type with no encoding of its own leaves the pages as they are.
    let distinct = ARCH.pte_make_leaf(0, want, 0) != ARCH.pte_make_leaf(0, PagePerms::KERNEL_RW, 0);
    let perms = if distinct { want } else { PagePerms::KERNEL_RW };
    let mut p = start;
    while p < end {
        let va = crate::addr::phys_to_virt(p);
        let mapped = translate(kpt, va).is_some();
        if mapped && !distinct {
            p += PAGE_SIZE;
            continue;
        }
        if mapped {
            // SAFETY: `va` is mapped (just translated) and the caller owns the page.
            unsafe { ARCH.dcache_clean(va, PAGE_SIZE) };
            unmap_kernel(kpt, va);
        }
        map(kpt, va, p, perms)?;
        p += PAGE_SIZE;
    }
    ARCH.flush_tlb_all();
    let _ = propagate_kernel_entries();
    Ok((crate::addr::phys_to_virt(pa), perms.mem))
}

/// Tighten kernel sections after paging: `.text` RX, `.rodata` RO, `.data`/`.bss` RW.
/// A page shared by text and rodata stays RX. Call after `split_mega_range`.
pub fn enforce_wx(
    text_start: usize, text_end: usize,
    rodata_start: usize, rodata_end: usize,
    data_start: usize, kernel_end: usize,
) {
    let kpt = *KERNEL_PT.lock();

    // `wx::plan` is the one copy of the ranges, so `verify_wx` cannot disagree on a shared boundary page.
    for r in wx::plan_with_ro(text_start, text_end, rodata_start, rodata_end,
                              data_start, kernel_end, ro_after_init()) {
        if !r.is_empty() {
            remap_range(kpt, r.start, r.end, r.flags);
        }
    }

    ARCH.flush_tlb_all();
}

// `.data.ro_after_init` holds the boot hooks (and the x86_64 IDT). [`enforce_wx`]
// maps it RW; [`seal_ro_after_init`] flips it RO.

static RO_START: AtomicUsize = AtomicUsize::new(0);
static RO_END: AtomicUsize = AtomicUsize::new(0);
static RO_SEALED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Tell the VMM where `.data.ro_after_init` lies (the linker's
/// `__ro_after_init_start`/`_end`). Boot, once, BEFORE [`enforce_wx`], so the
/// planner carves the span out of the data range from the first call on.
pub fn set_ro_after_init(start: usize, end: usize) {
    RO_START.store(start, Ordering::Relaxed);
    RO_END.store(end, Ordering::Relaxed);
}

fn ro_after_init() -> wx::RoAfterInit {
    wx::RoAfterInit {
        start: RO_START.load(Ordering::Relaxed),
        end: RO_END.load(Ordering::Relaxed),
        sealed: RO_SEALED.load(Ordering::Acquire),
    }
}

#[cfg(feature = "pt-protection")]
struct ArchWindow;

#[cfg(feature = "pt-protection")]
impl crate::ptprot::Window for ArchWindow {
    fn open(&self, _va: usize) -> u64 {
        ARCH.pt_window_open()
    }
    fn close(&self, _va: usize, saved: u64) {
        ARCH.pt_window_close(saved)
    }
}

/// Software window: the pool is read-only in the direct map, and one page is
/// flipped writable for one store, interrupts off. The pool's own leaves live
/// in the table zone and stay writable, so the window does not re-enter itself.
/// Remote TLBs are flushed only where that is safe with interrupts masked;
/// elsewhere a CPU that read during the window keeps a writable translation
/// until eviction. Hardening, not an attacker boundary.
#[cfg(feature = "pt-protection-soft")]
struct SoftWindow;

#[cfg(feature = "pt-protection-soft")]
static SOFT: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
#[cfg(feature = "pt-protection-soft")]
static SOFT_BUSY: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
/// The tables a split of the pool's range builds come from the table zone, not the pool.
#[cfg(feature = "pt-protection-soft")]
pub(super) static SOFT_SPLIT: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
/// Runtime canary `canary=pt-soft-leak`: a closed window leaves its page writable.
#[cfg(feature = "pt-protection-soft")]
static SOFT_LEAK: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Arm the `pt-soft-leak` canary.
#[cfg(feature = "pt-protection-soft")]
pub fn pt_soft_leak_canary() {
    SOFT_LEAK.store(true, Ordering::Relaxed);
}

/// Is the leaf at `leaf` in a page of the pool?
#[cfg(feature = "pt-protection-soft")]
fn leaf_in_pool(leaf: *const u64) -> bool {
    crate::ptpool::contains(crate::addr::PhysAddr::new(crate::addr::virt_to_phys(leaf as usize) & !(PAGE_SIZE - 1)))
}

/// The leaf of the pool page at `va` set writable or read-only, this CPU's
/// translation of it dropped.
#[cfg(feature = "pt-protection-soft")]
fn pool_leaf(va: usize, writable: bool) {
    let page = va & !(PAGE_SIZE - 1);
    let Ok((leaf, 0)) = walk_level(KERNEL_ROOT.load(Ordering::Relaxed), page, false, false) else {
        panic!("a pool page is not a 4 KiB leaf of the kernel root");
    };
    // A leaf in a pool page would be written through this window itself.
    assert!(!leaf_in_pool(leaf), "a pool page's leaf lives in the pool");
    // SAFETY: a live level-0 leaf of the kernel root, in a table outside the pool.
    unsafe {
        let old = core::ptr::read_volatile(leaf);
        let perms = if writable { PagePerms::KERNEL_RW } else { PagePerms::KERNEL_RO };
        let new = ARCH.pte_make_leaf(ARCH.pte_phys(old), perms, 0).expect("re-encoding a pool leaf") | keep_global(old);
        crate::pt::pt_set(leaf, new);
    }
    ARCH.flush_tlb_page(page);
}

#[cfg(feature = "pt-protection-soft")]
impl crate::ptprot::Window for SoftWindow {
    fn open(&self, va: usize) -> u64 {
        use azos_arch::Interrupts;
        let irq = ARCH.disable_all();
        while SOFT_BUSY.compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed).is_err() {
            core::hint::spin_loop();
        }
        pool_leaf(va, true);
        irq.0
    }
    fn close(&self, va: usize, saved: u64) {
        use azos_arch::Interrupts;
        if !SOFT_LEAK.load(Ordering::Relaxed) {
            pool_leaf(va, false);
            if ARCH.tlb_remote_flush_masked_ok() {
                ARCH.flush_tlb_page_all(va & !(PAGE_SIZE - 1));
            }
        }
        SOFT_BUSY.store(false, Ordering::Release);
        ARCH.restore(azos_arch_api::InterruptState(saved));
    }
}

/// Every 2 MiB of `[lo, hi)` whose level-0 table came from the pool (an earlier
/// split of the image or the RAM map took it there) gets a copy in a table-zone
/// page, and the level-1 entry is swung to it. False when a page is short.
#[cfg(feature = "pt-protection-soft")]
fn rehome_pool_leaf_tables(lo: usize, hi: usize) -> bool {
    let kpt = *KERNEL_PT.lock();
    let mut addr = lo & !(MEGA_SIZE - 1);
    while addr < hi {
        let l2t = l2_table(kpt, addr);
        if !no_l2(l2t) {
            let l2_pte = unsafe { core::ptr::read_volatile(crate::addr::phys_to_virt(l2t + ARCH.vpn(addr, 2) * 8) as *const u64) };
            if ARCH.pte_is_valid(l2_pte) && !ARCH.pte_is_leaf(l2_pte, 2) {
                let l1_ptr = crate::addr::phys_to_virt(ARCH.pte_phys(l2_pte) + ARCH.vpn(addr, 1) * 8) as *mut u64;
                let l1_pte = unsafe { core::ptr::read_volatile(l1_ptr) };
                let l0 = ARCH.pte_phys(l1_pte);
                if ARCH.pte_is_valid(l1_pte) && !ARCH.pte_is_leaf(l1_pte, 1) && crate::ptpool::contains(crate::addr::PhysAddr::new(l0)) {
                    let Ok(fresh) = pmm::alloc_page_zone(Zone::PageTable) else {
                        return false;
                    };
                    for i in 0..PTES {
                        // SAFETY: the old table is live, the new one ours; neither is armed yet.
                        unsafe {
                            let w = core::ptr::read_volatile(crate::addr::phys_to_virt(l0 + i * 8) as *const u64);
                            core::ptr::write_volatile(crate::addr::phys_to_virt(fresh.as_usize() + i * 8) as *mut u64, w);
                        }
                    }
                    // SAFETY: the entry of a live level-1 table; the pool is not armed.
                    unsafe { crate::pt::pt_set(l1_ptr, ARCH.pte_make_table(fresh.as_usize())) };
                    for i in 0..PTES {
                        ARCH.flush_tlb_page(addr + i * PAGE_SIZE);
                    }
                }
            }
        }
        addr += MEGA_SIZE;
    }
    true
}

#[cfg(feature = "pt-protection")]
fn pool_write(pa: usize, expected: u64, new: u64, _level: usize) -> Result<(), u64> {
    // SAFETY: `pa` is an entry of a pool page, which the direct map covers.
    let slot = unsafe { &*(crate::addr::phys_to_virt(pa) as *const core::sync::atomic::AtomicU64) };
    #[cfg(feature = "pt-protection-soft")]
    if SOFT.load(Ordering::Relaxed) {
        return crate::ptprot::write(&SoftWindow, slot, expected, new).map(|_| ());
    }
    crate::ptprot::write(&ArchWindow, slot, expected, new).map(|_| ())
}

/// PT_PROTECTION: the pool's writer. Before the seal (the hook is read-only
/// after it); inert until [`engage_pt_protection`] arms the pool.
#[cfg(feature = "pt-protection")]
pub fn install_pt_protection_hook() {
    crate::ptpool::set_writer_hook(pool_write);
}

/// Make the pool's pages unwritable, then arm it so every later word goes
/// through a write window. With a key: tag the pages and deny writes to the
/// key on this CPU. Without one (`PT_PROTECTION_SOFT`): read-only in the
/// direct map. After `seal_ro_after_init`, one CPU, no user root yet.
#[cfg(feature = "pt-protection")]
pub fn engage_pt_protection() -> crate::ptprot::Engaged {
    use crate::ptprot::Engaged;
    let keyed = ARCH.pt_key_present();
    if !keyed && !cfg!(feature = "pt-protection-soft") {
        return Engaged::NoKey;
    }
    let (base, _, pages) = crate::ptpool::extent();
    let lo = crate::addr::phys_to_virt(base);
    let hi = lo + pages * PAGE_SIZE;
    #[cfg(feature = "pt-protection-soft")]
    SOFT_SPLIT.store(!keyed, Ordering::Relaxed);
    let unsplit = split_mega_range(lo, hi);
    #[cfg(feature = "pt-protection-soft")]
    SOFT_SPLIT.store(false, Ordering::Relaxed);
    if unsplit != 0 {
        return Engaged::Untaggable;
    }
    #[cfg(feature = "pt-protection-soft")]
    if !keyed && !rehome_pool_leaf_tables(lo, hi) {
        return Engaged::Untaggable;
    }
    let kpt = *KERNEL_PT.lock();
    // Every page is checked before any leaf changes: a refusal leaves the pool
    // as it was (writable, untagged), never part read-only and unarmed.
    for addr in (lo..hi).step_by(PAGE_SIZE) {
        match walk_level(kpt, addr, false, false) {
            Ok((_, 0)) if keyed => {}
            #[cfg(feature = "pt-protection-soft")]
            Ok((leaf, 0)) if !leaf_in_pool(leaf) => {}
            _ => return Engaged::Untaggable,
        }
    }
    for addr in (lo..hi).step_by(PAGE_SIZE) {
        let Ok((leaf, 0)) = walk_level(kpt, addr, false, false) else {
            unreachable!("a pool page's leaf changed between the check and the flip");
        };
        if keyed {
            // SAFETY: a live level-0 leaf of the kernel root; the pool is not armed yet, so this is a store.
            unsafe { crate::pt::pt_set(leaf, ARCH.pt_tag_leaf(core::ptr::read_volatile(leaf))) };
        } else {
            #[cfg(feature = "pt-protection-soft")]
            pool_leaf(addr, false);
        }
    }
    ARCH.flush_tlb_all();
    if keyed && !ARCH.pt_lock_this_cpu() {
        return Engaged::LockFailed;
    }
    #[cfg(feature = "pt-protection-soft")]
    SOFT.store(!keyed, Ordering::Relaxed);
    crate::ptpool::arm();
    crate::ptprot::mark_engaged(keyed);
    let used = crate::ptpool::extent().1;
    if keyed { Engaged::Locked { pages: used } } else { Engaged::SoftLocked { pages: used, remote: ARCH.tlb_remote_flush_masked_ok() } }
}

/// PT_PROTECTION read back from the kernel root: `(pool pages, pages whose leaf
/// is not a 4 KiB leaf that carries the key, or under the software window is
/// still writable or sits in a table of the pool)`.
#[cfg(feature = "pt-protection")]
pub fn verify_pt_pool() -> (usize, usize) {
    let (base, _, pages) = crate::ptpool::extent();
    let lo = crate::addr::phys_to_virt(base);
    let kpt = *KERNEL_PT.lock();
    let mut bad = 0;
    for addr in (lo..lo + pages * PAGE_SIZE).step_by(PAGE_SIZE) {
        match walk_level(kpt, addr, false, false) {
            // SAFETY: a live level-0 leaf of the kernel root.
            Ok((leaf, 0)) => {
                let w = unsafe { core::ptr::read_volatile(leaf) };
                #[cfg(feature = "pt-protection-soft")]
                let soft = SOFT.load(Ordering::Relaxed);
                #[cfg(not(feature = "pt-protection-soft"))]
                let soft = false;
                #[cfg(feature = "pt-protection-soft")]
                let in_pool = soft && leaf_in_pool(leaf);
                #[cfg(not(feature = "pt-protection-soft"))]
                let in_pool = false;
                let open = in_pool || if soft { ARCH.pte_perms(w).write } else { ARCH.pt_tag_leaf(w) != w };
                bad += open as usize;
            }
            _ => bad += 1,
        }
    }
    (pages, bad)
}

/// The span as 4 KiB-aligned `(start, end)` in the image's VAs, and, where the
/// image is mapped twice (x86_64: link address and direct map), its alias.
fn ro_after_init_spans() -> [(usize, usize); 2] {
    let ro = ro_after_init();
    let s = ro.start & !(PAGE_SIZE - 1);
    let e = (ro.end + PAGE_SIZE - 1) & !(PAGE_SIZE - 1);
    if s >= e {
        return [(0, 0); 2];
    }
    if crate::addr::KERNEL_IMAGE_OFFSET != crate::addr::KERNEL_PHYS_TO_VIRT_OFFSET {
        let a = crate::addr::phys_to_virt(crate::addr::virt_to_phys(s));
        [(s, e), (a, a + (e - s))]
    } else {
        [(s, e), (0, 0)]
    }
}

/// Map the 4 KiB leaves of `[start, end)` as branch-target-guarded pages
/// (`Mmu::pte_guarded`), after the W^X pass; returns `(guarded, skipped)`. A
/// page that is unmapped or in a block is skipped and counted: the range is not
/// fully guarded then. The caller owns the TLB flush.
pub fn guard_range(start: usize, end: usize) -> (usize, usize) {
    let kpt = *KERNEL_PT.lock();
    let (mut n, mut skipped) = (0, 0);
    for addr in (start & !(PAGE_SIZE - 1)..end).step_by(PAGE_SIZE) {
        match walk_level(kpt, addr, false, false) {
            Ok((leaf, 0)) => {
                // SAFETY: a live level-0 leaf of the kernel root.
                let old = unsafe { core::ptr::read_volatile(leaf) };
                if ARCH.pte_is_valid(old) {
                    // SAFETY: as above.
                    unsafe { crate::pt::pt_set(leaf, ARCH.pte_guarded(old)) };
                    n += 1;
                } else {
                    skipped += 1;
                }
            }
            _ => skipped += 1,
        }
    }
    (n, skipped)
}

/// Read back [`guard_range`]: `(pages in [start, end), those not a guarded 4 KiB leaf)`.
pub fn verify_guarded(start: usize, end: usize) -> (usize, usize) {
    let kpt = *KERNEL_PT.lock();
    let (mut checked, mut open) = (0, 0);
    for addr in (start & !(PAGE_SIZE - 1)..end).step_by(PAGE_SIZE) {
        checked += 1;
        match walk_level(kpt, addr, false, false) {
            Ok((leaf, 0)) => {
                // SAFETY: a live level-0 leaf of the kernel root.
                let w = unsafe { core::ptr::read_volatile(leaf) };
                open += (!ARCH.pte_is_valid(w) || ARCH.pte_guarded(w) != w) as usize;
            }
            _ => open += 1,
        }
    }
    (checked, open)
}

/// Make `.data.ro_after_init` read-only, including its x86_64 direct-map
/// alias (a writable alias would defeat it). Once, after every boot hook is
/// installed and no other CPU runs. Returns pages remapped, 0 if no span was
/// registered. The caller seals `azos_common::hook` first, while the page is
/// still writable.
pub fn seal_ro_after_init() -> usize {
    let spans = ro_after_init_spans();
    RO_SEALED.store(true, Ordering::Release);
    let mut pages = 0;
    for &(s, e) in &spans {
        if s >= e { continue; }
        // The alias sits in the RAM map's megapages; the image's own range was
        // split by the boot's W^X pass. A failed split shows in the readback.
        let _ = split_mega_range(s, e);
        let kpt = *KERNEL_PT.lock();
        remap_range(kpt, s, e, PagePerms::KERNEL_RO);
        pages += (e - s) / PAGE_SIZE;
    }
    ARCH.flush_tlb_all();
    pages
}

/// Read `.data.ro_after_init` back, every mapping of it, expecting read-only.
pub fn verify_ro_after_init() -> wx::WxReport {
    let mut ranges = [wx::WxRange { start: 0, end: 0, flags: PagePerms::KERNEL_RO,
                                    name: ".data.ro_after_init" }; 2];
    for (r, (s, e)) in ranges.iter_mut().zip(ro_after_init_spans()) {
        r.start = s;
        r.end = e;
    }
    verify_ranges(&ranges)
}

/// Read the kernel image back against the same plan as [`enforce_wx`].
/// `remap_range` skips a non-leaf and `split_mega_range` skips a megapage it
/// cannot split, both silently. Outside the image is [`strip_exec_outside_image`].
pub fn verify_wx(
    text_start: usize, text_end: usize,
    rodata_start: usize, rodata_end: usize,
    data_start: usize, kernel_end: usize,
) -> wx::WxReport {
    verify_ranges(&wx::plan_with_ro(text_start, text_end, rodata_start, rodata_end,
                                    data_start, kernel_end, ro_after_init()))
}

/// Read the page table back against `ranges`, page by page.
fn verify_ranges(ranges: &[wx::WxRange]) -> wx::WxReport {
    let kpt = *KERNEL_PT.lock();
    let mut report = wx::WxReport::default();

    for r in ranges {
        if r.is_empty() { continue; }
        let mut addr = r.start;
        while addr < r.end {
            let verdict = if megapage_leaf_at(kpt, addr) {
                // One unsplit 2 MiB leaf: count it once, not 512 times.
                wx::PageVerdict::UnsplitMegapage
            } else {
                match walk(kpt, addr, false) {
                    Ok(ptr) => {
                        let pte = unsafe { core::ptr::read_volatile(ptr) };
                        if ARCH.pte_is_valid(pte) && ARCH.pte_is_leaf(pte, 0) {
                            wx::judge(r.flags, ARCH.pte_perms(pte))
                        } else {
                            wx::PageVerdict::Unmapped
                        }
                    }
                    Err(_) => wx::PageVerdict::Unmapped,
                }
            };
            report.record(addr, verdict);
            if verdict == wx::PageVerdict::UnsplitMegapage {
                addr = (addr & !(MEGA_SIZE - 1)) + MEGA_SIZE;
            } else {
                addr += PAGE_SIZE;
            }
        }
    }
    report
}

/// One leaf at a time of RAM outside the kernel image, shared by the EXEC
/// strip and its readback. `f` gets `(vaddr, pte_ptr, level)` (`2` gigapage,
/// `1` megapage, `0` page). A megapage is visited once: walking it per page
/// would rewrite one L1 entry 512 times and count addresses, not mappings.
fn for_each_leaf_outside_image(
    pt_phys: usize,
    mem_start: usize, mem_end: usize,
    image_start: usize, image_end: usize,
    mut f: impl FnMut(usize, *mut u64, usize),
) {
    let mut addr = mem_start & !(PAGE_SIZE - 1);
    while addr < mem_end {
        // Skip the kernel image: `enforce_wx` owns it and `.text` must keep X.
        if addr >= image_start && addr < image_end {
            addr = image_end;
            continue;
        }
        let l2t = l2_table(pt_phys, addr);
        if no_l2(l2t) {
            addr = (addr & !(MEGA_SIZE - 1)) + MEGA_SIZE;
            continue;
        }
        let l2_ptr = (crate::addr::phys_to_virt(l2t + ARCH.vpn(addr, 2) * 8)) as *mut u64;
        let l2 = unsafe { core::ptr::read_volatile(l2_ptr) };
        if !ARCH.pte_is_valid(l2) {
            addr = (addr & !(MEGA_SIZE - 1)) + MEGA_SIZE;
            continue;
        }
        if ARCH.pte_is_leaf(l2, 2) {
            // A gigapage. `init` does not make one; skipping it would hide a gigabyte.
            f(addr, l2_ptr, 2);
            addr = (addr & !(GIGA_SIZE - 1)) + GIGA_SIZE;
            continue;
        }
        let l1_ptr = (crate::addr::phys_to_virt(ARCH.pte_phys(l2) + ARCH.vpn(addr, 1) * 8)) as *mut u64;
        let l1 = unsafe { core::ptr::read_volatile(l1_ptr) };
        if !ARCH.pte_is_valid(l1) {
            addr = (addr & !(MEGA_SIZE - 1)) + MEGA_SIZE;
            continue;
        }
        if ARCH.pte_is_leaf(l1, 1) {
            let mega_base = addr & !(MEGA_SIZE - 1);
            // Not a megapage that overlaps the image: retagging it would strip X from `.text`.
            if mega_base >= image_end || mega_base + MEGA_SIZE <= image_start {
                f(addr, l1_ptr, 1);
            }
            addr = mega_base + MEGA_SIZE;
            continue;
        }
        let l0_ptr = (crate::addr::phys_to_virt(ARCH.pte_phys(l1) + ARCH.vpn(addr, 0) * 8)) as *mut u64;
        let l0 = unsafe { core::ptr::read_volatile(l0_ptr) };
        if ARCH.pte_is_valid(l0) && ARCH.pte_is_leaf(l0, 0) {
            f(addr, l0_ptr, 0);
        }
        addr += PAGE_SIZE;
    }
}

/// Remove EXEC from every RAM mapping outside the kernel image. Not a flag
/// in [`init`]: that runs before paging, out of the memory it maps, so `.text`
/// without X dies on the first fetch. This runs once paging is live.
pub fn strip_exec_outside_image(
    mem_start: usize, mem_end: usize,
    image_start: usize, image_end: usize,
) -> wx::RamExecReport {
    let kpt = *KERNEL_PT.lock();
    let mut rep = wx::RamExecReport::default();
    for_each_leaf_outside_image(kpt, mem_start, mem_end, image_start, image_end,
        |vaddr, ptr, level| {
            let pte = unsafe { core::ptr::read_volatile(ptr) };
            if let Some(flags) = wx::without_exec(ARCH.pte_perms(pte)) {
                let new_word = ARCH.pte_make_leaf(ARCH.pte_phys(pte), flags, level)
                    .expect("re-encoding a decoded leaf")
                    | keep_global(pte);
                unsafe { crate::pt::pt_set(ptr, new_word) };
                if level > 0 { rep.record_mega(vaddr) } else { rep.record_page(vaddr) }
            }
        });
    ARCH.flush_tlb_all();
    rep
}

/// What is still executable outside the kernel image, the readback of
/// [`strip_exec_outside_image`].
pub fn verify_no_exec_outside_image(
    mem_start: usize, mem_end: usize,
    image_start: usize, image_end: usize,
) -> wx::RamExecReport {
    let kpt = *KERNEL_PT.lock();
    let mut rep = wx::RamExecReport::default();
    for_each_leaf_outside_image(kpt, mem_start, mem_end, image_start, image_end,
        |vaddr, ptr, level| {
            let pte = unsafe { core::ptr::read_volatile(ptr) };
            if wx::is_exec(ARCH.pte_perms(pte)) {
                if level > 0 { rep.record_mega(vaddr) } else { rep.record_page(vaddr) }
            }
        });
    rep
}

/// Is `vaddr` a level-1 leaf? `walk` returns a megapage and a 4 KiB leaf
/// through the same pointer, so an unsplit megapage would look like a page.
fn megapage_leaf_at(pt_phys: usize, vaddr: usize) -> bool {
    let l2t = l2_table(pt_phys, vaddr);
    if no_l2(l2t) { return false; }
    let l2 = unsafe {
        core::ptr::read_volatile((crate::addr::phys_to_virt(l2t + ARCH.vpn(vaddr, 2) * 8)) as *const u64)
    };
    if !ARCH.pte_is_valid(l2) || ARCH.pte_is_leaf(l2, 2) {
        // A gigapage is the same problem one level up. An invalid entry is not a megapage.
        return ARCH.pte_is_valid(l2) && ARCH.pte_is_leaf(l2, 2);
    }
    let l1 = l1_read(crate::addr::phys_to_virt(ARCH.pte_phys(l2) + ARCH.vpn(vaddr, 1) * 8) as *const u64);
    ARCH.pte_is_valid(l1) && ARCH.pte_is_leaf(l1, 1)
}

/// Replace the bootstrap identity map in `TTBR0_EL1` with device windows only.
/// Until this runs the kernel can still reach RAM by its raw address, and VA 0
/// sits in the 1 GiB device block, so a null dereference does not fault.
/// Returns the pages mapped.
pub fn install_device_only_ttbr0() -> KResult<usize> {
    let pt = create_pagetable()?;
    let pages = map_recorded_mmio_into(pt);
    *DEVICE_PT.lock() = pt;
    ARCH.switch_pt(pt, 0);
    ARCH.flush_tlb_all();
    Ok(pages)
}

/// Unmap page 0 so a null dereference faults.
pub fn null_guard() {
    let kpt = *KERNEL_PT.lock();
    unmap(kpt, 0);
}

/// Rewrite valid 4 KiB leaves in `[start, end)` with `flags`. Skips a non-leaf.
fn remap_range(pt_phys: usize, start: usize, end: usize, flags: PagePerms) {
    let mut addr = start & !(PAGE_SIZE - 1);
    while addr < end {
        if let Ok(pte_ptr) = walk(pt_phys, addr, false) {
            let old = unsafe { core::ptr::read_volatile(pte_ptr) };
            if ARCH.pte_is_valid(old) && ARCH.pte_is_leaf(old, 0) {
                let new_pte = ARCH.pte_make_leaf(ARCH.pte_phys(old), flags, 0)
                    .expect("re-encoding a page-aligned leaf at level 0")
                    | keep_global(old);
                unsafe { crate::pt::pt_set(pte_ptr, new_pte) };
            }
        }
        addr += PAGE_SIZE;
    }
}

/// Activate the kernel page table (write SATP, enable Sv39 paging).
pub fn enable_paging() {
    let kpt = *KERNEL_PT.lock();
    // The KERNEL's table, not a task's: on aarch64 these are different
    // registers (TTBR1 vs TTBR0) and going through `switch_pt` here would
    // put the kernel's mappings somewhere the next user task overwrites.
    // On riscv64 both are `satp` and the implementation says so.
    ARCH.switch_kernel_pt(kpt);
}
