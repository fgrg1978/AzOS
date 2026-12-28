// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
use super::*;

/// Switch to a page table (writes SATP on RISC-V, TTBR0_EL1 on aarch64).
pub fn switch_pagetable(pt_phys: usize) {
    ARCH.switch_pt(pt_phys, 0);
}

/// Host harnesses recycle the page arena. A stale `KERNEL_PT` makes the next walk read another test's page as entries.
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
    // Out of the merged-root roster before any table is freed. A direct caller may not have cleared it.
    meta_set_merged(pt_phys, false);
    if pt_phys != 0 {
        free_tables_below(pt_phys, 2);
        root_free(pt_phys);
    }
}

/// aarch64's leaf test needs the level. RISC-V's ignores it.
fn free_tables_below(pt_phys: usize, level: usize) {
    for i in 0..entries_per_table() {
        let pte = pt_read(pt_phys, i);
        if ARCH.pte_is_valid(pte) && !ARCH.pte_is_leaf(pte, level) && level > 0 {
            free_tables_below(ARCH.pte_phys(pte), level - 1);
            pmm::free_page(PhysAddr::new(ARCH.pte_phys(pte)));
        }
    }
}

/// [`enforce_wx`] needs 4 KiB leaves. Returns how many stayed whole because `alloc_page` failed (`verify_wx` calls those `UnsplitMegapage`).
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
        let l2_pte = pt_read(l2t, vpn2);
        if !ARCH.pte_is_valid(l2_pte) {
            addr += MEGA_SIZE;
            continue;
        }
        let l1_pt = if ARCH.pte_is_leaf(l2_pte, 2) {
            match split_direct_giga(kpt, word_at(l2t, vpn2), l2_pte) {
                Ok(table) => table,
                Err(_) => {
                    unsplit += 1;
                    addr += MEGA_SIZE;
                    continue;
                }
            }
        } else { ARCH.pte_phys(l2_pte) };
        let l1_pte_ptr = word_at(l1_pt, vpn1);
        let l1_pte = pt_peek(l1_pte_ptr);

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
            pt_put(word_at(l0_pt, i), pte);
        }

        let new_l1 = ARCH.pte_make_table(l0_pt);
        pt_put(l1_pte_ptr, new_l1);

        for i in 0..PTES {
            ARCH.flush_tlb_page(addr + i * PAGE_SIZE);
        }

        addr += MEGA_SIZE;
    }
    unsplit
}

/// Identity on riscv64. On aarch64 the kernel is in the upper half, so the table is keyed on `phys_to_virt`.
#[inline]
fn kernel_va(pa: usize) -> usize {
    crate::addr::phys_to_virt(pa)
}

/// The physical end of the RAM [`init`] mapped (0 before it ran).
static RAM_END: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

/// `text_poke` places its alias above this.
pub fn ram_end() -> usize {
    RAM_END.load(core::sync::atomic::Ordering::Relaxed)
}

pub fn init(mem_start: usize, mem_size: usize, image: core::ops::Range<usize>) -> KResult<()> {
    let mem_end = mem_start.checked_add(mem_size).ok_or(KernelError::InvalidArg)?;
    let giga = GIGA_SIZE == 1 << 30 && kernel_va(0) % GIGA_SIZE == 0
        && ARCH.pte_make_leaf(0, PagePerms::KERNEL_RW, 2).is_ok();
    let kpt = create_kernel_pagetable(mem_size, giga)?;
    *KERNEL_PT.lock() = kpt;
    KERNEL_ROOT.store(kpt, Ordering::Relaxed);
    // A new table has none of these mapped, so [`map_mmio_region`] must not skip a window an earlier record covers.
    *WINDOWS.lock() = WindowRecords::new();

    RAM_END.store(mem_end, core::sync::atomic::Ordering::Relaxed);

    // Only whole, aligned blocks of RAM get a large leaf.
    let mega_start = (mem_start + MEGA_SIZE - 1) & !(MEGA_SIZE - 1);
    let mut addr = mem_start;
    while addr < mega_start && addr < mem_end {
        map(kpt, kernel_va(addr), addr, PagePerms::KERNEL_RWX)?;
        addr += PAGE_SIZE;
    }

    let mega_end = mem_end & !(MEGA_SIZE - 1);
    addr = mega_start;
    while addr < mega_end {
        if giga && addr % GIGA_SIZE == 0 && mem_end - addr >= GIGA_SIZE
            && (image.is_empty() || addr >= image.end || addr + GIGA_SIZE <= image.start)
            && map_direct_giga(kpt, addr)?
        {
            addr += GIGA_SIZE;
            continue;
        }
        map_mega(kpt, kernel_va(addr), addr, PagePerms::KERNEL_RWX)?;
        addr += MEGA_SIZE;
    }

    while addr < mem_end {
        map(kpt, kernel_va(addr), addr, PagePerms::KERNEL_RWX)?;
        addr += PAGE_SIZE;
    }

    Ok(())
}

/// Readable without [`KERNEL_PT`]'s lock: [`map`] may already hold it.
pub(super) static KERNEL_ROOT: AtomicUsize = AtomicUsize::new(0);

/// First VPN[2] slot no user root reaches. From here up, one kernel L1 is linked into every user root.
pub(super) static KERNEL_ONLY_FROM: AtomicUsize = AtomicUsize::new(usize::MAX);

/// Kernel leaves of a kernel-only slot carry the Sv39 G bit. riscv64 only.
pub(super) const KERNEL_GLOBAL: bool = KERNEL_HALF_IN_ROOT && azos_limits::RV_KERNEL_GLOBAL;

/// riscv64 keeps the kernel half in the user root. aarch64's kernel is `TTBR1_EL1`.
const KERNEL_HALF_IN_ROOT: bool = <azos_arch::ArchImpl as ArchPlatform>::KERNEL_HALF_IN_USER_ROOT;

/// aarch64: a task's root never reaches `TTBR1_EL1`, so it receives only the device windows.
pub(super) const KERNEL_ROOT_SEPARATE: bool = <azos_arch::ArchImpl as ArchPlatform>::KERNEL_ROOT_SEPARATE;

/// Once, before [`init`], so the kernel map is built with G already set. Slot 0 never is.
pub fn set_user_ceiling(ceiling: usize) {
    if !KERNEL_HALF_IN_ROOT {
        return;
    }
    let span = PAGE_SIZE * entries_per_table() * entries_per_table();
    let slot = ceiling.div_ceil(span).max(1);
    KERNEL_ONLY_FROM.store(slot, Ordering::Relaxed);
}

/// `usize::MAX` when none is recorded.
pub fn kernel_only_from() -> usize {
    KERNEL_ONLY_FROM.load(Ordering::Relaxed)
}

/// Whether kernel leaves carry G on this build (Kconfig `RV_KERNEL_GLOBAL`).
pub const fn kernel_global() -> bool {
    KERNEL_GLOBAL
}

/// Kernel root, kernel-only slot only. A G entry matches under any ASID, so a merge slot never gets it.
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

/// `PagePerms` does not carry G, so a re-encoded leaf keeps the bit of the word it replaces.
#[inline(always)]
pub(super) fn keep_global(old: u64) -> u64 {
    if KERNEL_GLOBAL { old & ARCH.pte_global_bit() } else { 0 }
}

/// Where the image is not the RAM map [`init`] built. Megapages only when both addresses are 2 MiB-aligned. The W^X pass splits and tightens.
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

/// On aarch64 a task switch rewrites `TTBR0_EL1`, and device registers sit in that half.
/// The window is [`PagePerms::MMIO`]: present at EL1, absent at EL0. Fixed capacity: this can run before the heap.
const MAX_MMIO_REGIONS: usize = azos_limits::MAX_MMIO_REGIONS;
static WINDOWS: SpinLock<WindowRecords<MAX_MMIO_REGIONS>> = SpinLock::new(WindowRecords::new());

/// Windows mapped after the kernel moved to the upper half have to reach this table, or the kernel loses the register when a task's table is installed.
static DEVICE_PT: SpinLock<usize> = SpinLock::new(0);

/// Replay the recorded device windows into `pt`. Returns pages mapped.
pub fn map_recorded_mmio_into(pt: usize) -> usize {
    let held = *WINDOWS.lock();
    let mut entries = 0usize;
    for &Window { base, size, .. } in held.windows() {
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

/// The first recorded device-window page `user_pt` already maps, as `(vpn2, vpn1)`.
pub(super) fn mmio_page_collision(user_pt: usize) -> Option<(usize, usize)> {
    let held = *WINDOWS.lock();
    for &Window { base, size, .. } in held.windows() {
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

/// What a device window takes of a task's table: the task's own pages and the window's share no table of this span.
const WINDOW_BLOCK: usize = 2 * 1024 * 1024;

fn window_blocks(base: usize, size: usize) -> (usize, usize) {
    (base & !(WINDOW_BLOCK - 1), base.saturating_add(size).checked_next_multiple_of(WINDOW_BLOCK).unwrap_or(usize::MAX))
}

/// The stack of the task under `root` is, or is about to be, `[lo, hi)`. Before its first page is mapped, and before [`device_window_in`] is
/// asked: [`map_mmio_region`] looks for stacks and records its window in one hold, so either it finds this stack or the caller finds the window.
pub fn note_stack(root: usize, lo: usize, hi: usize) {
    let mut meta = PT_META.lock();
    if let Some(i) = meta_find(&meta, root) {
        meta[i].stack = [(lo / WINDOW_BLOCK) as u32, hi.div_ceil(WINDOW_BLOCK) as u32];
    }
}

/// A fork inherits both device exclusions in one hold.
#[cfg(any(test, feature = "ktest", feature = "personality-linux", feature = "personality-foreign"))]
pub(crate) fn inherit_stack(parent: usize, child: usize) {
    let mut meta = PT_META.lock();
    if let (Some(p), Some(c)) = (meta_find(&meta, parent), meta_find(&meta, child)) {
        meta[c].stack = meta[p].stack;
        meta[c].image = meta[p].image;
    }
}

/// Does a recorded device window take a block `[start, end)` touches?
pub fn device_window_in(start: usize, end: usize) -> bool {
    WINDOWS.lock().windows().iter().any(|w| {
        let (lo, hi) = window_blocks(w.base, w.size);
        lo < end && start < hi
    })
}

/// The start of the free suffix of this placement band, in whole device blocks.
pub fn device_free_tail(start: usize, end: usize) -> usize {
    WINDOWS.lock().windows().iter().map(|w| window_blocks(w.base, w.size))
        .filter(|&(lo, hi)| lo < end && start < hi)
        .fold(start, |from, (_, hi)| from.max(hi.min(end)))
}

/// Publish the moved program's upper band before checking for an earlier window.
pub fn claim_image(root: usize, start: usize, end: usize) -> bool {
    {
        let mut meta = PT_META.lock();
        let Some(i) = meta_find(&meta, root) else { return false };
        meta[i].image = [(start / WINDOW_BLOCK) as u32, end.div_ceil(WINDOW_BLOCK) as u32];
    }
    !device_window_in(start, end)
}

fn live_image_or_stack_in(base: usize, size: usize) -> bool {
    let (lo, hi) = window_blocks(base, size);
    let overlaps = |blocks: [u32; 2]| {
        let [first, end] = blocks.map(|b| b as usize * WINDOW_BLOCK);
        first < end && first < hi && lo < end
    };
    PT_META.lock().iter().any(|m| overlaps(m.stack) || overlaps(m.image))
}

/// What a task's root gets a window in: the whole megapages of [`map_recorded_mmio_into`] where the kernel has a root of its own, else the kernel's page leaves.
pub const fn replayed_unit(kernel_root_separate: bool, mega: usize) -> usize {
    if kernel_root_separate && mega == WINDOW_BLOCK { mega } else { PAGE_SIZE }
}

/// Everything [`map`] can fail for over the frames `[start, end)` at `va_of`: the tables under `root`, and a leaf the ISA can write for
/// the last one. Done first, a window is mapped whole or not at all; the tables of one refused later stay, blank, for the next.
fn window_tables(root: usize, va_of: impl Fn(usize) -> Option<usize>, start: usize, end: usize, perms: PagePerms) -> KResult<()> {
    if root == 0 {
        return Ok(());
    }
    ARCH.pte_make_leaf(end - PAGE_SIZE, perms, 0).map_err(mmu_error_to_kernel_error)?;
    let table = PAGE_SIZE * entries_per_table();
    let mut made = None;
    for va in (start..end).step_by(PAGE_SIZE).filter_map(va_of) {
        if made != Some(va / table) {
            walk(root, va, true)?;
            made = Some(va / table);
        }
    }
    Ok(())
}

/// The kernel reports the first full record. This counts every one.
static MMIO_REGIONS_REFUSED: AtomicUsize = AtomicUsize::new(0);

/// How many device windows [`map_mmio_region`] refused for a full record.
pub fn mmio_regions_refused() -> usize {
    MMIO_REGIONS_REFUSED.load(Ordering::Relaxed)
}

/// Whether `pt` can hold device page `pa` at `pa`: free, or already this page with this type.
/// Any other leaf there would send register accesses to its frame.
fn window_page_fits(pt: usize, pa: usize) -> bool {
    if cfg!(feature = "mmio-any-leaf-canary") {
        return true;
    }
    let Some((word, mask)) = user_leaf(pt, pa) else { return true };
    let same_type = ARCH
        .pte_make_leaf(pa, PagePerms::MMIO, 0)
        .is_ok_and(|w| ARCH.pte_perms(w).mem == ARCH.pte_perms(word).mem);
    same_type && ARCH.pte_phys(word) & !mask == pa & !mask
}

/// `InvalidArg` for no length, one that wraps, one past `DEVICE_REACH` or larger than Kconfig MM_DEVICE_WINDOW_MAX_MIB, `CapacityFull` for a full record, `AlreadyMapped` where a page holds something else:
/// those map and record nothing. A later `Err` takes the record back. `Ok`: every page of the window is mapped, by this call or by one that ended.
/// `PermissionDenied`, and nothing mapped: [`check_device_window`] finds memory under it, or a moved vDSO, or a live stack or a moved image, is in one of the window's 2 MiB blocks, and the window would lie over it in that task.
pub fn map_mmio_region(base: usize, size: usize) -> KResult<()> {
    const REACH: usize = <azos_arch::ArchImpl as ArchPlatform>::DEVICE_REACH;
    base.checked_add(size).filter(|&e| size != 0 && e <= REACH).ok_or(KernelError::InvalidArg)?;
    let kpt = *KERNEL_PT.lock();
    let device_pt = *DEVICE_PT.lock();
    // Once the device root exists the kernel root's copy is only an alias, and aarch64 has the image where a page past the linear map would land.
    let in_kernel_root = |pa: usize| device_pt == 0 || !crate::addr::is_image_va(crate::addr::phys_to_virt(pa));
    if WINDOWS.lock().mapped(base, size) {
        return Ok(());
    }
    let replayed = replayed_unit(KERNEL_ROOT_SEPARATE, MEGA_SIZE);
    let (aligned_base, end) = check_device_window(WindowKind::Registers, base, size, replayed)?;
    let fits = |pa: usize| {
        (!in_kernel_root(pa) || window_page_fits(kpt, pa)) && (device_pt == 0 || window_page_fits(device_pt, pa))
    };
    if !(aligned_base..end).step_by(PAGE_SIZE).all(fits) {
        return Err(KernelError::AlreadyMapped);
    }
    if !crate::vdso::claim_device_window(base, size) {
        return Err(KernelError::PermissionDenied);
    }
    window_tables(kpt, |pa| in_kernel_root(pa).then_some(pa), aligned_base, end, PagePerms::MMIO)?;
    window_tables(device_pt, Some, aligned_base, end, PagePerms::MMIO)?;
    {
        let mut held = WINDOWS.lock();
        match held.hold(base, size) {
            Hold::Mapped => return Ok(()),
            Hold::Full => {
                MMIO_REGIONS_REFUSED.fetch_add(1, Ordering::Relaxed);
                return Err(KernelError::CapacityFull);
            }
            Hold::Held => {}
        }
        if live_image_or_stack_in(base, size) {
            held.settle(base, size, false);
            return Err(KernelError::PermissionDenied);
        }
    }
    let put = |pt: usize, pa: usize| match map(pt, pa, pa, PagePerms::MMIO) {
        Err(KernelError::AlreadyMapped) if window_page_fits(pt, pa) => Ok(()),
        r => r,
    };
    let mut addr = aligned_base;
    let mut failed = None;
    while addr < end {
        let mut r = if in_kernel_root(addr) { put(kpt, addr) } else { Ok(()) };
        if device_pt != 0 && r.is_ok() {
            r = put(device_pt, addr);
        }
        if r.is_err() {
            failed = r.err();
            break;
        }
        addr += PAGE_SIZE;
    }
    ARCH.flush_tlb_all();
    if let Some(e) = failed {
        WINDOWS.lock().settle(base, size, false);
        return Err(e);
    }
    // Live roots were built before this window.
    let _ = propagate_kernel_entries();
    WINDOWS.lock().settle(base, size, true);
    Ok(())
}

/// Rewritten in place, cache cleaned first, so there is no second cacheable alias.
/// Not an MMIO record: replay would give the frames a second type. `WB` where `mem` has no encoding.
/// `kind`: [`WindowKind::Pixels`] for a buffer of the kernel's own, [`WindowKind::Registers`] for an address the firmware gave.
pub fn map_framebuffer(kind: WindowKind, pa: usize, len: usize, mem: MemType) -> KResult<(usize, MemType)> {
    let (start, end) = check_device_window(kind, pa, len, PAGE_SIZE)?;
    // Past it the leaf would land on an address of the kernel's own, on riscv64 on a low one.
    if end > <azos_arch::ArchImpl as ArchPlatform>::RAM_MAP_REACH {
        return Err(KernelError::InvalidArg);
    }
    let kpt = *KERNEL_PT.lock();
    let want = PagePerms { mem, ..PagePerms::KERNEL_RW };
    // A type with no encoding of its own leaves the pages as they are.
    let distinct = ARCH.pte_make_leaf(0, want, 0) != ARCH.pte_make_leaf(0, PagePerms::KERNEL_RW, 0);
    let perms = if distinct { want } else { PagePerms::KERNEL_RW };
    if distinct && split_mega_range(kernel_va(start), kernel_va(end)) != 0 {
        return Err(KernelError::OutOfMemory);
    }
    window_tables(kpt, |p| Some(crate::addr::phys_to_virt(p)), start, end, perms)?;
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

// `.data.ro_after_init` holds the boot hooks (and the x86_64 IDT). [`enforce_wx`] maps it RW. [`seal_ro_after_init`] flips it RO.

static RO_START: AtomicUsize = AtomicUsize::new(0);
static RO_END: AtomicUsize = AtomicUsize::new(0);
static RO_SEALED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Once, before [`enforce_wx`], so the planner carves the span out of the data range.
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

/// The pool is read-only in the direct map. One page is flipped writable for one store, interrupts off.
/// Remote TLBs are flushed only where that is safe with interrupts masked. Hardening, not an attacker boundary.
#[cfg(feature = "pt-protection-soft")]
struct SoftWindow;

#[cfg(feature = "pt-protection-soft")]
static SOFT: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
#[cfg(feature = "pt-protection-soft")]
static SOFT_BUSY: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
#[cfg(feature = "pt-protection-soft")]
static SOFT_ORDER: azos_sync::lockdep::OrderClass = azos_sync::lockdep::OrderClass::raw();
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
fn leaf_in_pool(leaf: PtSlot) -> bool {
    crate::ptpool::contains(crate::addr::PhysAddr::new(leaf.table()))
}

/// Writable or read-only, and this CPU's translation of it dropped.
#[cfg(feature = "pt-protection-soft")]
fn pool_leaf(va: usize, writable: bool) {
    let page = va & !(PAGE_SIZE - 1);
    let Ok((leaf, 0)) = walk_level(KERNEL_ROOT.load(Ordering::Relaxed), page, false, false) else {
        panic!("a pool page is not a 4 KiB leaf of the kernel root");
    };
    // A leaf in a pool page would be written through this window itself.
    assert!(!leaf_in_pool(leaf), "a pool page's leaf lives in the pool");
    let old = pt_peek(leaf);
    let perms = if writable { PagePerms::KERNEL_RW } else { PagePerms::KERNEL_RO };
    let new = ARCH.pte_make_leaf(ARCH.pte_phys(old), perms, 0).expect("re-encoding a pool leaf") | keep_global(old);
    pt_put(leaf, new);
    ARCH.flush_tlb_page(page);
}

#[cfg(feature = "pt-protection-soft")]
impl crate::ptprot::Window for SoftWindow {
    fn open(&self, va: usize) -> u64 {
        use azos_arch::Interrupts;
        let irq = ARCH.disable_all();
        SOFT_ORDER.acquire(&SOFT_BUSY);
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
            crate::shoot::kernel_page_masked(va & !(PAGE_SIZE - 1));
        }
        SOFT_ORDER.release(&SOFT_BUSY);
        SOFT_BUSY.store(false, Ordering::Release);
        ARCH.restore(azos_arch_api::InterruptState(saved));
    }
}

/// A level-0 table that came from the pool is copied into the table zone and the level-1 entry swung to it. False when a page is short.
#[cfg(feature = "pt-protection-soft")]
fn rehome_pool_leaf_tables(lo: usize, hi: usize) -> bool {
    let kpt = *KERNEL_PT.lock();
    let mut addr = lo & !(MEGA_SIZE - 1);
    while addr < hi {
        let l2t = l2_table(kpt, addr);
        if !no_l2(l2t) {
            let l2_pte = pt_read(l2t, ARCH.vpn(addr, 2));
            if ARCH.pte_is_valid(l2_pte) && !ARCH.pte_is_leaf(l2_pte, 2) {
                let l1_ptr = word_at(ARCH.pte_phys(l2_pte), ARCH.vpn(addr, 1));
                let l1_pte = pt_peek(l1_ptr);
                let l0 = ARCH.pte_phys(l1_pte);
                if ARCH.pte_is_valid(l1_pte) && !ARCH.pte_is_leaf(l1_pte, 1) && crate::ptpool::contains(crate::addr::PhysAddr::new(l0)) {
                    let Ok(fresh) = pmm::alloc_page_zone(Zone::PageTable) else {
                        return false;
                    };
                    for i in 0..PTES {
                        pt_word(fresh.as_usize(), i).store(pt_read(l0, i), Ordering::Relaxed);
                    }
                    pt_put(l1_ptr, ARCH.pte_make_table(fresh.as_usize()));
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
    let slot = pt_word(pa & !(PAGE_SIZE - 1), (pa % PAGE_SIZE) / 8);
    #[cfg(feature = "pt-protection-soft")]
    if SOFT.load(Ordering::Relaxed) {
        return crate::ptprot::write(&SoftWindow, slot, expected, new).map(|_| ());
    }
    crate::ptprot::write(&ArchWindow, slot, expected, new).map(|_| ())
}

/// Before the seal: the hook is read-only after it. Inert until [`engage_pt_protection`] arms the pool.
#[cfg(feature = "pt-protection")]
pub fn install_pt_protection_hook() {
    crate::ptpool::set_writer_hook(pool_write);
}

/// With a key, tag the pages and deny writes to it on this CPU. Without one, read-only in the direct map. After the seal, one CPU, no user root yet.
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
    // Every page is checked before any leaf changes. A refusal leaves the pool writable and untagged.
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
            pt_put(leaf, ARCH.pt_tag_leaf(pt_peek(leaf)));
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

/// `(pool pages, pages whose leaf is not a keyed 4 KiB leaf, or is still writable, or sits in a table of the pool)`.
#[cfg(feature = "pt-protection")]
pub fn verify_pt_pool() -> (usize, usize) {
    let (base, _, pages) = crate::ptpool::extent();
    let lo = crate::addr::phys_to_virt(base);
    let kpt = *KERNEL_PT.lock();
    let mut bad = 0;
    for addr in (lo..lo + pages * PAGE_SIZE).step_by(PAGE_SIZE) {
        match walk_level(kpt, addr, false, false) {
            Ok((leaf, 0)) => {
                let w = pt_peek(leaf);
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

/// `.data.ro_after_init` in whole pages. Its only mapping: the boot unmaps the RAM map's alias of the image's writable sections.
fn ro_after_init_span() -> (usize, usize) {
    let ro = ro_after_init();
    (ro.start & !(PAGE_SIZE - 1), (ro.end + PAGE_SIZE - 1) & !(PAGE_SIZE - 1))
}

/// After the W^X pass. Returns `(guarded, skipped)`. An unmapped page or a block is skipped: the range is not fully guarded. The caller flushes the TLB.
pub fn guard_range(start: usize, end: usize) -> (usize, usize) {
    let kpt = *KERNEL_PT.lock();
    let (mut n, mut skipped) = (0, 0);
    for addr in (start & !(PAGE_SIZE - 1)..end).step_by(PAGE_SIZE) {
        match walk_level(kpt, addr, false, false) {
            Ok((leaf, 0)) => {
                let old = pt_peek(leaf);
                if ARCH.pte_is_valid(old) {
                    pt_put(leaf, ARCH.pte_guarded(old));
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
                let w = pt_peek(leaf);
                open += (!ARCH.pte_is_valid(w) || ARCH.pte_guarded(w) != w) as usize;
            }
            _ => open += 1,
        }
    }
    (checked, open)
}

/// The caller seals `azos_common::hook` first, while the page is still writable.
pub fn seal_ro_after_init() -> usize {
    let (s, e) = ro_after_init_span();
    RO_SEALED.store(true, Ordering::Release);
    if s >= e {
        return 0;
    }
    let kpt = *KERNEL_PT.lock();
    remap_range(kpt, s, e, PagePerms::KERNEL_RO);
    ARCH.flush_tlb_all();
    (e - s) / PAGE_SIZE
}

/// Read `.data.ro_after_init` back, expecting read-only.
pub fn verify_ro_after_init() -> wx::WxReport {
    let (start, end) = ro_after_init_span();
    verify_ranges(&[wx::WxRange { start, end, flags: PagePerms::KERNEL_RO, name: ".data.ro_after_init" }])
}

/// Same plan as [`enforce_wx`]. A skipped non-leaf or an unsplit megapage is silent. Outside the image is [`strip_exec_outside_image`].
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
                        let pte = pt_peek(ptr);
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

/// `f` gets `(vaddr, pte_ptr, level)` (`2` gigapage, `1` megapage, `0` page). A megapage is visited once: per page would rewrite one L1 entry 512 times.
fn for_each_leaf_outside_image(
    pt_phys: usize,
    mem_start: usize, mem_end: usize,
    image_start: usize, image_end: usize,
    mut f: impl FnMut(usize, PtSlot, usize),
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
        let l2_ptr = word_at(l2t, ARCH.vpn(addr, 2));
        let l2 = pt_peek(l2_ptr);
        if !ARCH.pte_is_valid(l2) {
            addr = (addr & !(MEGA_SIZE - 1)) + MEGA_SIZE;
            continue;
        }
        if ARCH.pte_is_leaf(l2, 2) {
            // Direct-map gigapages are disjoint from the image.
            f(addr, l2_ptr, 2);
            addr = (addr & !(GIGA_SIZE - 1)) + GIGA_SIZE;
            continue;
        }
        let l1_ptr = word_at(ARCH.pte_phys(l2), ARCH.vpn(addr, 1));
        let l1 = pt_peek(l1_ptr);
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
        let l0_ptr = word_at(ARCH.pte_phys(l1), ARCH.vpn(addr, 0));
        let l0 = pt_peek(l0_ptr);
        if ARCH.pte_is_valid(l0) && ARCH.pte_is_leaf(l0, 0) {
            f(addr, l0_ptr, 0);
        }
        addr += PAGE_SIZE;
    }
}

/// Not a flag in [`init`]: that runs before paging, so `.text` without X dies on the first fetch.
pub fn strip_exec_outside_image(
    mem_start: usize, mem_end: usize,
    image_start: usize, image_end: usize,
) -> wx::RamExecReport {
    let kpt = *KERNEL_PT.lock();
    let mut rep = wx::RamExecReport::default();
    for_each_leaf_outside_image(kpt, mem_start, mem_end, image_start, image_end,
        |vaddr, ptr, level| {
            let pte = pt_peek(ptr);
            if let Some(flags) = wx::without_exec(ARCH.pte_perms(pte)) {
                let new_word = ARCH.pte_make_leaf(ARCH.pte_phys(pte), flags, level)
                    .expect("re-encoding a decoded leaf")
                    | keep_global(pte);
                pt_put(ptr, new_word);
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
            let pte = pt_peek(ptr);
            if wx::is_exec(ARCH.pte_perms(pte)) {
                if level > 0 { rep.record_mega(vaddr) } else { rep.record_page(vaddr) }
            }
        });
    rep
}

/// `walk` returns a megapage and a 4 KiB leaf through the same pointer, so an unsplit megapage would look like a page.
fn megapage_leaf_at(pt_phys: usize, vaddr: usize) -> bool {
    let l2t = l2_table(pt_phys, vaddr);
    if no_l2(l2t) { return false; }
    let l2 = pt_read(l2t, ARCH.vpn(vaddr, 2));
    if !ARCH.pte_is_valid(l2) || ARCH.pte_is_leaf(l2, 2) {
        // A gigapage is the same problem one level up. An invalid entry is not a megapage.
        return ARCH.pte_is_valid(l2) && ARCH.pte_is_leaf(l2, 2);
    }
    let l1 = l1_read(word_at(ARCH.pte_phys(l2), ARCH.vpn(vaddr, 1)));
    ARCH.pte_is_valid(l1) && ARCH.pte_is_leaf(l1, 1)
}

/// Until this runs the kernel can still reach RAM by its raw address, and VA 0 sits in the 1 GiB device block.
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
            let old = pt_peek(pte_ptr);
            if ARCH.pte_is_valid(old) && ARCH.pte_is_leaf(old, 0) {
                let new_pte = ARCH.pte_make_leaf(ARCH.pte_phys(old), flags, 0)
                    .expect("re-encoding a page-aligned leaf at level 0")
                    | keep_global(old);
                pt_put(pte_ptr, new_pte);
            }
        }
        addr += PAGE_SIZE;
    }
}

/// Activate the kernel page table (write SATP, enable Sv39 paging).
pub fn enable_paging() {
    let kpt = *KERNEL_PT.lock();
    // The kernel's table, not a task's. On aarch64 `switch_pt` writes TTBR0, and the next user task would overwrite it. On riscv64 both are `satp`.
    ARCH.switch_kernel_pt(kpt);
}
