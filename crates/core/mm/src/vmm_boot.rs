// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
use super::*;

/// Switch to a page table (writes SATP on RISC-V, TTBR0_EL1 on aarch64).
pub fn switch_pagetable(pt_phys: usize) {
    ARCH.switch_pt(pt_phys, 0);
}

/// Get the kernel page table physical address.
/// Forget the kernel page table. **Host test harnesses only.**
///
/// Not a kernel operation and compiled out on the target: on a board, losing
/// the kernel page table mid-flight is the fault this file exists to prevent.
///
/// Host suites recycle the page arena between tests, and a recycled page is
/// handed straight back out. `KERNEL_PT` survived that reset holding the
/// physical address of a page some later test now owns, so the next walk read
/// another test's data as page-table entries -- returning arbitrary answers on
/// a good day and segfaulting on a bad one. The failure looked like a bug in
/// whichever test ran second, which is the worst shape a harness defect can
/// take.
///
/// Nothing read `KERNEL_PT` outside the two tests that set it, so this sat
/// dormant until `va_is_kernel_mapped` gave every memory syscall a reason to
/// consult it.
#[cfg(not(target_os = "none"))]
pub fn shim_forget_kernel_pt() {
    *KERNEL_PT.lock() = 0;
    KERNEL_ROOT.store(0, Ordering::Relaxed);
}

pub fn kernel_pagetable() -> usize {
    *KERNEL_PT.lock()
}

/// Recursively destroy a page table, freeing all intermediate PT pages.
/// Does NOT free leaf (mapped) physical pages.
pub fn destroy_pagetable(pt_phys: usize) {
    // Out of the merged-root roster before any table is freed, whatever the
    // caller (`pt_release` already cleared it; a direct caller may not have).
    meta_set_merged(pt_phys, false);
    destroy_pagetable_at_level(pt_phys, 2)
}

/// [`destroy_pagetable`], tracking `level` through the recursion so
/// `pte_is_leaf` is asked at the level it is actually reading — the root
/// call is level 2 (RISC-V L2), its recursion into a table pointer is
/// level 1, and so on. RISC-V's leaf check ignores `level` entirely, so
/// this was equivalent to a level-blind recursion before the page-table
/// abstraction; aarch64's genuinely needs the right level at each depth.
fn destroy_pagetable_at_level(pt_phys: usize, level: usize) {
    if pt_phys == 0 {
        return;
    }
    for i in 0..entries_per_table() {
        let pte_ptr = (crate::addr::phys_to_virt(pt_phys + i * 8)) as *const u64;
        let pte = unsafe { core::ptr::read_volatile(pte_ptr) };
        if ARCH.pte_is_valid(pte) && !ARCH.pte_is_leaf(pte, level) && level > 0 {
            // Intermediate table — recurse one level down.
            destroy_pagetable_at_level(ARCH.pte_phys(pte), level - 1);
        }
    }
    // Free this page table page
    let _ = pmm::free_page(PhysAddr::new(pt_phys));
}

/// Split megapages covering a range into 4K pages.
///
/// This is necessary before enforce_wx(), because different kernel sections
/// (text, rodata, data) within the same 2 MiB megapage need different
/// permissions. A megapage is one PTE covering 2 MiB — we can't set
/// text=RX and data=RW within the same PTE.
///
/// For each megapage that overlaps [start, end): allocate an L0 table,
/// create 512 individual 4K PTEs with the same physical addresses,
/// and replace the megapage L1 entry with a pointer to the L0 table.
/// Returns the number of megapages it could NOT split because `alloc_page`
/// failed. A non-zero count means `enforce_wx` is about to write 4 KiB flags
/// into a 2 MiB leaf and retag the whole thing — `verify_wx` reports the same
/// megapages as `UnsplitMegapage`, so the two agree by construction, but the
/// caller gets the number before any damage rather than after.
pub fn split_mega_range(start: usize, end: usize) -> usize {
    let kpt = *KERNEL_PT.lock();

    // Align to megapage boundaries
    let mega_start = start & !(MEGA_SIZE - 1);
    let mega_end = (end + MEGA_SIZE - 1) & !(MEGA_SIZE - 1);

    let mut unsplit = 0usize;
    let mut addr = mega_start;
    while addr < mega_end {
        // Check if this address is mapped as a megapage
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
            // Not a megapage (already 4K or invalid) — skip
            addr += MEGA_SIZE;
            continue;
        }

        // This is a megapage at L1. Split it into 512 × 4K pages.
        let mega_phys = ARCH.pte_phys(l1_pte);
        // Carry the megapage's OWN permissions down to the 512 leaves. This
        // used to read `PteFlags::KERNEL_RWX; // preserve original flags`,
        // which preserved nothing — it forced RWX onto every page of every
        // megapage it touched, including the part past `kernel_end` that
        // `enforce_wx` never revisits. Today `init` maps all of RAM RWX so
        // the constant happened to equal the truth; the comment was a
        // promise the code did not keep, and the first mapping created with
        // anything else would have been silently widened.
        let mega_flags = ARCH.pte_perms(l1_pte);

        // Allocate a new L0 page table
        let l0_page = match table_page(kpt, 0) {
            Ok(p) => p,
            Err(_) => {
                // OOM — this megapage stays a 2 MiB leaf. Counted, not
                // swallowed: leaving it silent is what made the boot log say
                // "W^X enforced" over an unenforced kernel.
                unsplit += 1;
                addr += MEGA_SIZE;
                continue;
            }
        };
        let l0_pt = l0_page.as_usize();

        // Fill L0 with 512 entries pointing to consecutive 4K pages
        for i in 0..PTES {
            let pa = mega_phys + i * PAGE_SIZE;
            let pte = ARCH.pte_make_leaf(pa, mega_flags, 0)
                .expect("re-encoding a decoded leaf at a page-aligned address")
                | keep_global(l1_pte);
            unsafe {
                crate::pt::pt_set((crate::addr::phys_to_virt(l0_pt + i * 8)) as *mut u64, pte);
            }
        }

        // Replace the L1 megapage entry with a pointer to the L0 table
        let new_l1 = ARCH.pte_make_table(l0_pt);
        unsafe { crate::pt::pt_set(l1_pte_ptr, new_l1) };

        // Flush TLB for this range
        for i in 0..PTES {
            ARCH.flush_tlb_page(addr + i * PAGE_SIZE);
        }

        addr += MEGA_SIZE;
    }
    unsplit
}

/// Initialize the VMM: create kernel page table with identity mapping.
///
/// `mem_start`: physical RAM start (e.g., 0x8000_0000)
/// `mem_size`: total RAM in bytes
///
/// Uses 2 MiB megapages for the bulk of RAM (reduces PT pages from ~90 to ~2
/// for 128 MiB), with 4 KiB pages for unaligned head/tail regions.
/// The VA the kernel's own mappings live at for a given physical address.
///
/// Identity on riscv64 (one address space, `satp`). On aarch64 the kernel
/// executes in the upper half through `TTBR1_EL1`, so its table must be
/// keyed on the SAME virtual addresses the linker gave its symbols —
/// `crate::addr::phys_to_virt` is that one offset, shared with the linker
/// script and `boot.S` through a single constant.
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

/// A RAM map that ran out of table pages is a boot that has lost memory: it is
/// reported, not skipped. Any other answer (a block already there) is as before.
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

    // Phase 1: 4 KiB pages for any unaligned head (mem_start → first 2M boundary)
    let mega_start = (mem_start + MEGA_SIZE - 1) & !(MEGA_SIZE - 1);
    let mut addr = mem_start;
    while addr < mega_start && addr < mem_end {
        ram_mapped(map(kpt, kernel_va(addr), addr, PagePerms::KERNEL_RWX))?;
        addr += PAGE_SIZE;
    }

    // Phase 2: 2 MiB megapages for the aligned bulk
    let mega_end = mem_end & !(MEGA_SIZE - 1);
    addr = mega_start;
    while addr < mega_end {
        ram_mapped(map_mega(kpt, kernel_va(addr), addr, PagePerms::KERNEL_RWX))?;
        addr += MEGA_SIZE;
    }

    // Phase 3: 4 KiB pages for any unaligned tail (last partial 2M block)
    while addr < mem_end {
        ram_mapped(map(kpt, kernel_va(addr), addr, PagePerms::KERNEL_RWX))?;
        addr += PAGE_SIZE;
    }

    // NOTE: MMIO mappings are NOT done here — they are platform-specific
    // and are added by kernel_main() after vmm::init() returns.
    // Use map_mmio_region() for each platform's device addresses.

    Ok(())
}

/// The kernel root, readable without [`KERNEL_PT`]'s lock: [`map`] and
/// [`map_mega`] compare against it while a caller may hold that lock.
pub(super) static KERNEL_ROOT: AtomicUsize = AtomicUsize::new(0);

/// The first VPN[2] slot no user root reaches, or `usize::MAX` before
/// [`set_user_ceiling`]. Every slot from here up is a kernel-only slot: one
/// L1 table the kernel root owns and [`copy_kernel_entries_to_user`] links
/// (the root PTE copied word for word, never the table) into every user
/// root, so all roots map it identically. Below it are the merge slots,
/// where the kernel's entries sit in the user root's own L1.
pub(super) static KERNEL_ONLY_FROM: AtomicUsize = AtomicUsize::new(usize::MAX);

/// Kconfig `RV_KERNEL_GLOBAL`: kernel leaves of a kernel-only slot carry the
/// Sv39 G bit. riscv64 only: aarch64's kernel half is `TTBR1_EL1` (global by
/// construction), x86_64 would use `PG_GLOBAL` and does not yet.
pub(super) const KERNEL_GLOBAL: bool = KERNEL_HALF_IN_ROOT && azos_limits::RV_KERNEL_GLOBAL;

/// riscv64: the kernel half lives in the user root's own level-2 table
/// (one `satp`), so kernel-only slots exist there. aarch64 keeps the kernel
/// in `TTBR1_EL1` (its user roots hold device windows above the stack, owned
/// by the root) and x86_64 merges at the PDPT level below a four-level root.
const KERNEL_HALF_IN_ROOT: bool = <azos_arch::ArchImpl as ArchPlatform>::KERNEL_HALF_IN_USER_ROOT;

/// aarch64: the kernel's table is `TTBR1_EL1`'s, which a task's root never
/// reaches; a task's root receives only the device windows, page by page.
pub(super) const KERNEL_ROOT_SEPARATE: bool = <azos_arch::ArchImpl as ArchPlatform>::KERNEL_ROOT_SEPARATE;

/// Record where the user address space ends (`USER_STACK_TOP`, from the
/// board's layout): the slots at and above the one holding `ceiling`'s
/// round-up are kernel-only. Called once by the boot hart before [`init`],
/// so the kernel map is built with G already in place. Slot 0 is never
/// kernel-only (user code links at `0x20_0000`).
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

/// The G bit for a leaf `map`/`map_mega` writes at `va` into `pt`: set only
/// in the kernel root, only in a kernel-only slot. A merge slot (the
/// kernel's low MMIO beside user code and the user window) never gets it:
/// a G entry matches under any ASID, so it is sound only at a VA every root
/// maps the same way.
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

/// Map the kernel image `[va_start, va_end)` (its run addresses) onto the
/// frames it occupies (`addr::virt_to_phys`), where that differs from the RAM
/// map [`init`] built (x86_64: the image in the top 2 GiB, RAM in the direct
/// map; aarch64 with KASLR: the image in its own window); nothing to do where
/// they are one map (`addr::image_is_separate`). The frames are wherever the
/// loader put the image, so a megapage is used only where the virtual and
/// physical addresses are both 2 MiB-aligned; `KERNEL_RWX` as `init` maps
/// RAM: the W^X pass that follows splits and tightens it. Returns the bytes
/// mapped.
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

/// Device windows the kernel has mapped, recorded so they can be replayed
/// into a task's page table.
///
/// **Why a task's table needs them at all.** On aarch64 the kernel executes
/// from `TTBR1_EL1` while every task switch rewrites `TTBR0_EL1`, and device
/// registers live at LOW physical addresses — the half a task owns. A kernel
/// that touches a device while a user task is current (a `write` syscall
/// reaching the UART, a virtio doorbell on the task's own behalf) resolves
/// that address through the TASK's table, so the window has to be there.
/// They are mapped [`PagePerms::MMIO`]: present for EL1, absent for EL0, and
/// device memory there as in the kernel's table (one type per frame).
///
/// Fixed capacity, no allocation: this runs before the heap on some paths.
/// Kconfig `MAX_MMIO_REGIONS` (was the literal 16).
const MAX_MMIO_REGIONS: usize = azos_limits::MAX_MMIO_REGIONS;
static MMIO_REGIONS: SpinLock<[(usize, usize); MAX_MMIO_REGIONS]> =
    SpinLock::new([(0, 0); MAX_MMIO_REGIONS]);
static MMIO_REGION_COUNT: SpinLock<usize> = SpinLock::new(0);

/// The device-only table installed in the low half once the kernel moved to
/// the upper half, or 0 before that. Device windows mapped after it is built
/// have to reach it too, or the kernel loses the register it just mapped the
/// moment a task's table is installed.
static DEVICE_PT: SpinLock<usize> = SpinLock::new(0);

/// Replay the recorded device windows into `pt`.
///
/// Returns how many pages were mapped, so a caller can print a read-back
/// number rather than asserting that it worked.
pub fn map_recorded_mmio_into(pt: usize) -> usize {
    let regions = *MMIO_REGIONS.lock();
    let count = *MMIO_REGION_COUNT.lock();
    let mut entries = 0usize;
    for &(base, size) in regions.iter().take(count) {
        if size == 0 {
            continue;
        }
        // **2 MiB blocks, not 4 KiB pages.** This runs for every task's page
        // table, so the cost lands on `fork`: mapping the GIC's
        // redistributor window page by page (a megabyte for eight cores)
        // took `fork+exit` on aarch64 from 139,955 to 283,454 instructions,
        // measured. One entry per 2 MiB brings it back. A block is safe here
        // because every recorded window is device space that no task maps:
        // the lowest is at 0x0800_0000, far above the 0x20_0000 a ring-3 ELF
        // links at, and nothing rounds down into VA 0 (the null guard).
        //
        // **Pages, not blocks, above a 4 KiB granule.** A level-1 block is
        // 32 MiB at an aarch64 16 KiB granule and 512 MiB at 64 KiB: rounded
        // out to that, the window at 0x0800_0000 would claim the slot the
        // ring-3 image links into (0x20_0000) under 64 KiB, and a 32 MiB slot
        // around every window under 16 KiB. A page there is 16 or 64 KiB, so
        // the page-by-page cost that motivated the blocks is 4x / 16x
        // smaller to begin with.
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
/// `(vpn2, vpn1)` for the exec refusal message, or `None`. The page-granular
/// counterpart of [`kernel_entry_collision`]'s slot check, for the layout
/// where device windows are mapped into a task's table page by page.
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

/// Device windows [`map_mmio_region`] refused because the record was full
/// (N12i): the kernel reports the first refusal on the console, this counts
/// every one.
static MMIO_REGIONS_REFUSED: AtomicUsize = AtomicUsize::new(0);

/// How many device windows [`map_mmio_region`] refused for a full record.
pub fn mmio_regions_refused() -> usize {
    MMIO_REGIONS_REFUSED.load(Ordering::Relaxed)
}

/// Map the device window `[base, base + size)` into the kernel's table (and
/// the aarch64 device-only table), record it for replay into task tables,
/// and push it into the live roots.
///
/// **Device memory** ([`PagePerms::MMIO`]): aarch64 Device-nGnRE,
/// x86 PAT UC, riscv64 Svpbmt `IO` where the extension is on (the PMA decides
/// otherwise). It used to be `KERNEL_RW`, write-back: on aarch64 every window
/// above the boot's 1 GiB Device block (a Raspberry Pi 5's peripherals, PCIe
/// BARs, a high ECAM) was cacheable Normal memory, open to speculative reads
/// and merged writes; on x86 only an MTRR that happened to cover the range
/// made it uncached. Device memory faults on an unaligned access where Normal
/// memory did not: a window is for register accesses only.
///
/// **Published before it returns**: the leaves are made visible to the next
/// table walk (`flush_tlb_all`, the barrier and invalidate each ISA needs
/// after a PTE write), so a caller may touch a register at once.
///
/// `Err` when a page could not be mapped (no frame for a table, an address
/// the format cannot hold): the record is taken back, so a later call maps
/// the window again instead of finding it "covered". A page some other
/// window already maps (two devices in one page) is not an error.
///
/// `Err(CapacityFull)`, with NOTHING mapped, when the record already holds
/// Kconfig `MAX_MMIO_REGIONS` windows (it used to map the window and
/// drop the record silently, so the kernel reached the device and every task
/// table built later did not). The refusal is counted
/// ([`mmio_regions_refused`]); the caller says it.
///
/// A window an earlier record already covers is `Ok` without a second record
/// and without mapping again: two owners of one node (the SoC pin framework and
/// the GPIO driver share the pad controller's window) cost one slot, not two.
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
    // Roots built before this window: without
    // this a task current on another hart could not reach the device.
    let _ = propagate_kernel_entries();
    Ok(())
}

/// Map the framebuffer `[pa, pa + len)` into the kernel's table as read/write,
/// never-executable memory of type `mem` (write-combining for pixels), at
/// `phys_to_virt(pa)`. Returns that address and the memory type the leaf
/// really carries: on a machine where `mem` has no encoding of its own (a
/// riscv64 hart without Svpbmt, whose PTE has no type field) the pages stay
/// plain and the answer is `WB`.
///
/// A page the kernel already maps (the ramfb buffer is `.bss`, direct-mapped
/// write-back; a framebuffer inside RAM is in the direct map too) is
/// REWRITTEN in place, so there is never a second, cacheable alias of the
/// same frame: it is cleaned out of the data cache (aarch64), unmapped (which
/// splits a 2 MiB leaf) and mapped again with the new type. A page nothing
/// maps (the Limine framebuffer, a PCI BAR) is mapped fresh. Not recorded as
/// an MMIO window: the replay into task tables maps device memory
/// (`PagePerms::MMIO`), a second type for the same frames.
///
/// The caller owns the range: nothing else may touch it while it is remapped.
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

// REQ-013
/// Enforce W^X policy: remap kernel sections with correct permissions.
///
/// After init(), everything is KERNEL_RWX (needed during boot before paging).
/// This function tightens permissions per section:
///   .text      → RX (no write — prevent code injection)
///   .rodata    → RO (no write, no execute)
///   .data/.bss → RW (no execute — prevent data execution)
///
/// Page-boundary handling: if .text and .rodata share a 4K page (the
/// boundary falls mid-page), that page stays RX (text wins, since
/// removing X would crash any code in that page).
///
/// Must be called AFTER split_mega_range() and enable_paging().
pub fn enforce_wx(
    text_start: usize, text_end: usize,
    rodata_start: usize, rodata_end: usize,
    data_start: usize, kernel_end: usize,
) {
    let kpt = *KERNEL_PT.lock();

    // The boundary arithmetic lives in `wx::plan` so `verify_wx` below reads
    // the SAME ranges rather than re-deriving them. A verifier with its own
    // copy of this rule would agree everywhere except the shared boundary
    // pages, which are the only part worth checking.
    for r in wx::plan_with_ro(text_start, text_end, rodata_start, rodata_end,
                              data_start, kernel_end, ro_after_init()) {
        if !r.is_empty() {
            remap_range(kpt, r.start, r.end, r.flags);
        }
    }

    // Flush TLB on ALL harts to apply new permissions
    ARCH.flush_tlb_all();
}

// ── `.data.ro_after_init`: set-once hooks, sealed read-only after boot ─────
//
// `azos_common::hook` places every boot-installed function-pointer hook (and
// the x86_64 IDT) in the linker section `.data.ro_after_init`: page-aligned at
// both ends, inside the data range, so [`enforce_wx`] maps it RW while the
// boot installs the hooks. [`seal_ro_after_init`] then flips it RO.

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

/// The software window (Kconfig `PT_PROTECTION_SOFT`): the pool is read-only in
/// the direct map, and a word is written with its page flipped writable for the
/// one store, interrupts off, one window at a time. The leaves of the pool's
/// pages sit in tables of the table zone (re-homed at engage if an earlier
/// split took them from the pool), which stay writable. It does not nest and
/// never re-enters itself: a window's own writes are to those tables, never to
/// the pool. Where the ISA can flush remote TLBs with interrupts masked
/// (`tlb_remote_flush_masked_ok`) the close reaches every CPU; elsewhere a CPU
/// that read the page during a window keeps a writable translation until it is
/// evicted, and the protection holds on the writing CPU only. Bug hardening,
/// not a boundary against an attacker.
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

/// PT_PROTECTION: make the pool's pages unwritable to the kernel, then arm the
/// pool so every later word of it goes through a write window. With the ISA's
/// key: tag the pages and deny writes to the key on this CPU. Without one and
/// with `PT_PROTECTION_SOFT`: read-only in the direct map. After
/// `seal_ro_after_init`, with one CPU up and no user root yet (the changes are
/// written into the one kernel root).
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

/// Make `.data.ro_after_init` read-only, in the image's mapping and, on
/// x86_64, in its direct-map alias (a writable alias would defeat the point).
/// Call once every boot-time hook is installed and no other CPU runs: the
/// remap ends with a TLB flush. Returns the pages remapped; 0 when no span was
/// registered.
///
/// The caller seals `azos_common::hook` first (that flag is stored while the
/// page is still writable) and reads the result back with
/// [`verify_ro_after_init`].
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

// REQ-013
/// Read the kernel page table back and report what W^X actually achieved.
///
/// `enforce_wx` returns nothing, `remap_range` silently skips anything that is
/// not a valid 4 KiB leaf, and `split_mega_range` skips a megapage without a
/// word when `alloc_page` fails. Every one of those failures leaves the boot
/// log printing `W^X enforced` over a kernel that is still writable and
/// executable. This is the readback that turns that line into a measurement.
///
/// Takes the same six section bounds as `enforce_wx` and must be called with
/// the same values — it re-plans from them rather than trusting a cached
/// result, so passing different bounds reports on different memory, which is
/// the caller's business.
///
/// Reports on the kernel image ONLY. Everything outside it — the heap, page
/// frames, task stacks — is mapped `KERNEL_RWX` by `init` and loses EXEC in a
/// separate pass once paging is on ([`strip_exec_outside_image`]); the
/// readback for that pass is a different function, not this one.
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
                // One unsplit 2 MiB leaf covers this address and 511 others.
                // Counting it 512 times would drown the report, so charge it
                // once and skip the megapage.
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

/// Walk the RAM *outside* the kernel image, one leaf at a time.
///
/// Factored out so the sweep that strips EXEC and the sweep that verifies it
/// cannot disagree about what "outside the image" means or about how to step
/// over a megapage. `f` is handed `(vaddr, pte_ptr, level)` — `level` is the
/// trait level the leaf was found at (2 = gigapage, 1 = megapage, 0 = 4 KiB
/// page), not just a "is this big" bool, so a caller that needs to rebuild
/// the word (e.g. after `wx::without_exec`) has what `pte_make_leaf` needs.
///
/// Megapages are visited ONCE and then skipped whole. Walking them 4 KiB at a
/// time would rewrite the same L1 entry 512 times — harmless for the flags,
/// but it would make any count returned mean "addresses visited" rather than
/// "mappings changed", which is the kind of number that reads as a
/// measurement and is not one.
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
            // A gigapage. Not produced by `init` today, handled so a future
            // change to it cannot silently skip a gigabyte.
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
            // Only whole megapages, and only ones that do not overlap the
            // image. A megapage straddling `image_end` would have been split
            // by `split_mega_range`, so this is belt to that brace: retagging
            // a straddling leaf would strip X from kernel `.text`.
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

// REQ-013
/// Remove EXEC from every RAM mapping that is not the kernel image.
///
/// **Why this is a separate pass and not a flag change in [`init`].** `init`
/// runs before `enable_paging()`, and the kernel is executing out of the very
/// memory it is mapping. Mapping `.text` without X there would fault on the
/// first instruction fetch after paging comes on — a silent boot death with
/// no output to diagnose it from. So `init` keeps `KERNEL_RWX`, `enforce_wx`
/// tightens the image, and this strips everything else, with paging already
/// live so a mistake presents as a fault at a known PC.
///
/// **What this closes.** `init` maps ALL of RAM `KERNEL_RWX` and `enforce_wx`
/// only ever touched the image — on a 128 MiB board that left ~121 MiB
/// writable and executable in the kernel's own page table: the heap, every
/// frame `pmm` hands out, every task stack. Ring 3 never executed through
/// those mappings (it runs from its own table with `USER_RX`), so this is a
/// mitigation that was missing rather than a hole that was being used.
///
/// Verified before doing it that nothing executes outside `.text`:
/// `arch/riscv/boot/linker.ld` has the sections in order with `_kernel_end` after
/// `.bss`, the tree's only `#[link_section]` is the secure-boot public key,
/// and the vDSO page holds atomics, not code.
///
/// Returns what it changed.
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

/// Read back what is still executable outside the kernel image.
///
/// The companion to [`strip_exec_outside_image`], and the reason that function
/// is worth trusting: it reports what it changed, this reports what remains.
/// A clean sweep is the two agreeing that nothing is left.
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

/// Is `vaddr` covered by a 2 MiB leaf at L1 (i.e. never split)?
///
/// `walk` returns a megapage leaf and a 4 KiB leaf through the same
/// `*mut u64`, with nothing to tell them apart — which is exactly how an
/// unsplit megapage would read as a well-behaved page here. So this descends
/// by hand instead of asking `walk`.
fn megapage_leaf_at(pt_phys: usize, vaddr: usize) -> bool {
    let l2t = l2_table(pt_phys, vaddr);
    if no_l2(l2t) { return false; }
    let l2 = unsafe {
        core::ptr::read_volatile((crate::addr::phys_to_virt(l2t + ARCH.vpn(vaddr, 2) * 8)) as *const u64)
    };
    if !ARCH.pte_is_valid(l2) || ARCH.pte_is_leaf(l2, 2) {
        // A gigapage leaf at L2 is the same problem one level up; an invalid
        // entry is not a megapage and is reported as unmapped by the caller.
        return ARCH.pte_is_valid(l2) && ARCH.pte_is_leaf(l2, 2);
    }
    let l1 = l1_read(crate::addr::phys_to_virt(ARCH.pte_phys(l2) + ARCH.vpn(vaddr, 1) * 8) as *const u64);
    ARCH.pte_is_valid(l1) && ARCH.pte_is_leaf(l1, 1)
}

/// Unmap page 0 (null pointer guard).
///
/// Dereferencing a null pointer (address 0x0) will cause a page fault
/// Replace the boot-time identity map in `TTBR0_EL1` with a table that maps
/// ONLY the device windows.
///
/// aarch64 only, and only once the kernel is executing from `TTBR1_EL1`.
/// Until this runs, the low half still carries the bootstrap identity map,
/// which means two things that are both wrong once the split exists: the
/// kernel can still reach any physical RAM by its raw address (the very
/// aliasing this migration removes), and VA 0 is covered by the bootstrap's
/// 1 GiB device block, so a null dereference does NOT fault — the null-guard
/// probe caught exactly that.
///
/// Returns the pages mapped, so the caller can print a read-back count.
pub fn install_device_only_ttbr0() -> KResult<usize> {
    let pt = create_pagetable()?;
    let pages = map_recorded_mmio_into(pt);
    *DEVICE_PT.lock() = pt;
    ARCH.switch_pt(pt, 0);
    ARCH.flush_tlb_all();
    Ok(pages)
}

/// instead of silently reading/writing address 0.
pub fn null_guard() {
    let kpt = *KERNEL_PT.lock();
    unmap(kpt, 0);
}

/// Remap a range of 4K pages with new flags (for W^X enforcement).
/// Only modifies leaf PTEs that are already valid.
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
