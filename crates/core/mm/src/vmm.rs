// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
/// Page tables, identity maps, COW, and table refcounts.
///
/// Every PTE word is a raw `u64` through [`azos_arch_api::Mmu`]. Trait level
/// 0 is the 4 KiB leaf; the root is level `ARCH.levels() - 1` (2 on Sv39 and
/// aarch64, 3 for PML4, 4 under LA57).

use azos_arch::ARCH;
use azos_arch::ArchPlatform;
use azos_arch_api::{MemType, Mmu, MmuError, PagePerms, PAGE_SHIFT, PAGE_SIZE};
use azos_sync::SpinLock;
use core::sync::atomic::{AtomicUsize, Ordering};
use azos_common::error::{KResult, KernelError};
use crate::addr::PhysAddr;
use crate::memobj::LeafClear;
use crate::pmm;
use crate::wx;
use crate::zone::Zone;

/// Entries per table (512 at a 4 KiB granule).
#[inline]
fn entries_per_table() -> usize { ARCH.entries_per_table() }

/// Root slots the walk can select. Not [`entries_per_table`] on an aarch64
/// 16/64 KiB granule (8/64).
#[inline]
fn root_entries() -> usize { ARCH.root_entries() }

/// Root trait level: 2 on riscv64 and aarch64, 3 on x86_64 (PML4), 4 under LA57.
#[inline(always)]
pub(crate) fn root_level() -> usize { ARCH.levels() - 1 }

/// Level-2 table mapping `vaddr` under `root`, or 0 if an upper entry is empty.
/// `root` itself on a three-level MMU. Above level 2, PS is reserved, so those
/// entries are tables.
#[inline(always)]
pub(crate) fn l2_table(root: usize, vaddr: usize) -> usize {
    if root_level() <= 2 || root == 0 {
        return root;
    }
    l2_table_upper(root, vaddr)
}

/// [`l2_table`] found no level-2 table. Always false on a three-level MMU.
#[inline(always)]
fn no_l2(l2t: usize) -> bool {
    root_level() > 2 && l2t == 0
}

#[inline(never)]
fn l2_table_upper(root: usize, vaddr: usize) -> usize {
    let mut pt = root;
    let mut level = root_level();
    while level > 2 {
        let e = unsafe { core::ptr::read_volatile((crate::addr::phys_to_virt(pt + ARCH.vpn(vaddr, level) * 8)) as *const u64) };
        if !ARCH.pte_is_table(e, level) {
            return 0;
        }
        pt = ARCH.pte_phys(e);
        level -= 1;
    }
    pt
}

/// [`l2_table`] allocating any missing upper table, charged to `root`'s owner.
/// Also the kernel's level-2 table on that path (0 if none, or for the kernel's
/// own root). Refuses to descend into an upper table the kernel shares.
#[inline(always)]
fn l2_table_alloc(root: usize, vaddr: usize) -> KResult<(usize, usize)> {
    if root_level() <= 2 {
        return Ok((root, writer_shadow_root(root)));
    }
    l2_table_alloc_upper(root, vaddr)
}

#[inline(never)]
fn l2_table_alloc_upper(root: usize, vaddr: usize) -> KResult<(usize, usize)> {
    let mut pt = root;
    let mut kt = writer_shadow_root(root);
    let mut level = root_level();
    while level > 2 {
        let vpn = ARCH.vpn(vaddr, level);
        let pte_ptr = (crate::addr::phys_to_virt(pt + vpn * 8)) as *mut u64;
        let pte = pt_word(pt, vpn).load(Ordering::Relaxed);
        if ARCH.pte_is_table(pte, level) {
            pt = ARCH.pte_phys(pte);
            if kt != 0 {
                core::sync::atomic::fence(Ordering::Acquire);
                kt = kernel_shadow_step(kt, vpn, level, pt)?;
            }
        } else if ARCH.pte_is_valid(pte) {
            return Err(KernelError::AlreadyMapped);
        } else {
            let new_pt = alloc_table(root, false, level - 1)?;
            let new_pte = ARCH.pte_make_table(new_pt.as_usize());
            // SAFETY: `pte_ptr` is an aligned entry of a live table page. Threads
            // of one process share the root, so the install is a CAS.
            let slot = unsafe { &*(pte_ptr as *const core::sync::atomic::AtomicU64) };
            match crate::pt::pt_cas(slot, pte, new_pte) {
                Ok(_) => pt = new_pt.as_usize(),
                Err(cur) => {
                    table_page_free(new_pt);
                    let _ = table_charge(root, TableCharge::Return);
                    if !ARCH.pte_is_table(cur, level) {
                        return Err(KernelError::NotMapped);
                    }
                    pt = ARCH.pte_phys(cur);
                }
            }
            if kt != 0 {
                kt = kernel_shadow_step(kt, vpn, level, pt)?;
            }
        }
        level -= 1;
    }
    Ok((pt, kt))
}

/// Slots of a level-2 table: the root's count on a three-level MMU, else a
/// full table.
#[inline(always)]
pub(crate) fn l2_slots() -> usize {
    if root_level() <= 2 { root_entries() } else { entries_per_table() }
}

/// VA bits an index at `level` selects. The top level's upper half is
/// sign-extended (x86_64 canonical form).
#[inline]
fn upper_va(level: usize, idx: usize) -> usize {
    let shift = PAGE_SHIFT + level * IDX_BITS;
    let va = idx << shift;
    if level == root_level() && idx >= entries_per_table() / 2 {
        va | !((1usize << (shift + IDX_BITS)) - 1)
    } else {
        va
    }
}

/// Call `f(user_l2, kernel_l2, va_base)` for every level-2 table `user_pt`
/// owns. On a three-level MMU that is one call. On x86_64 every PML4/PML5
/// entry is followed except the kernel entry [`copy_kernel_entries_to_user`]
/// copied in: that table is borrowed, and nothing of the task's is below it.
#[inline(always)]
pub(crate) fn for_each_user_l2(user_pt: usize, kpt: usize,
                               mut f: impl FnMut(usize, usize, usize) -> KResult<()>) -> KResult<()> {
    if root_level() <= 2 {
        return f(user_pt, kpt, 0);
    }
    user_l2_upper(user_pt, kpt, root_level(), 0, &mut f)
}

#[inline(never)]
fn user_l2_upper(u: usize, k: usize, level: usize, base: usize,
                 f: &mut dyn FnMut(usize, usize, usize) -> KResult<()>) -> KResult<()> {
    if level <= 2 {
        return f(u, k, base);
    }
    let n = if level == root_level() { root_entries() } else { entries_per_table() };
    let mut next = 0usize;
    loop {
        let i = next_valid(u, next, n);
        if i >= n { break; }
        next = i + 1;
        let ue = unsafe { core::ptr::read_volatile((crate::addr::phys_to_virt(u + i * 8)) as *const u64) };
        if !ARCH.pte_is_table(ue, level) { continue; }
        let uc = ARCH.pte_phys(ue);
        let kc = if k != 0 {
            let ke = unsafe { core::ptr::read_volatile((crate::addr::phys_to_virt(k + i * 8)) as *const u64) };
            if ARCH.pte_is_table(ke, level) { ARCH.pte_phys(ke) } else { 0 }
        } else { 0 };
        if kc != 0 && kc == uc {
            continue; // the kernel's table, borrowed wholesale
        }
        user_l2_upper(uc, kc, level - 1, base | upper_va(level, i), f)?;
    }
    Ok(())
}

/// Free upper tables `user_pt` owns (x86_64 PDPTs, and PML4s under LA57),
/// not ones borrowed from the kernel. Nothing on a three-level MMU.
#[inline(always)]
fn free_user_upper_tables(user_pt: usize, kpt: usize) {
    if root_level() > 2 {
        free_upper(user_pt, kpt, root_level());
    }
}

#[inline(never)]
fn free_upper(u: usize, k: usize, level: usize) {
    if level <= 2 { return; }
    let n = if level == root_level() { root_entries() } else { entries_per_table() };
    for i in 0..n {
        let ue = unsafe { core::ptr::read_volatile((crate::addr::phys_to_virt(u + i * 8)) as *const u64) };
        if !ARCH.pte_is_table(ue, level) { continue; }
        let uc = ARCH.pte_phys(ue);
        let kc = if k != 0 {
            let ke = unsafe { core::ptr::read_volatile((crate::addr::phys_to_virt(k + i * 8)) as *const u64) };
            if ARCH.pte_is_table(ke, level) { ARCH.pte_phys(ke) } else { 0 }
        } else { 0 };
        if kc != 0 && kc == uc { continue; }
        if level > 3 {
            free_upper(uc, kc, level - 1);
        }
        // `uc` is the task's table one level down. At level 3 its children
        // were already freed with the level-2 teardown.
        let _ = pmm::free_page(PhysAddr::new(uc));
    }
}

/// Index bits per level (9 at 4 KiB: one page of 8-byte entries).
const IDX_BITS: usize = PAGE_SHIFT - 3;
/// Entries in one table.
const PTES: usize = PAGE_SIZE / 8;
/// VA bit where the level-1 index starts (21 at 4 KiB). Level 2 is twice that.
const L1_SHIFT: usize = PAGE_SHIFT + IDX_BITS;
const L2_SHIFT: usize = PAGE_SHIFT + 2 * IDX_BITS;

#[inline]
fn mmu_error_to_kernel_error(e: MmuError) -> KernelError {
    match e {
        MmuError::NotAligned | MmuError::BadPhys => KernelError::NotAligned,
        MmuError::UnrepresentablePerms => KernelError::InvalidArg,
    }
}

/// Lowest user VA a fault may materialize. Below it, the fault kills the task
/// instead of mapping a zero page over a null pointer.
///
/// `0x10000` is the lowest VA a legitimate image uses (lld's riscv64 default;
/// native images start at `0x200000`). Widening past an image base makes that
/// binary fault on its own entry point.
pub const USER_GUARD_LIMIT: usize = 0x1_0000;

/// `vaddr` is strictly below [`USER_GUARD_LIMIT`].
#[inline]
pub fn in_null_guard(vaddr: usize) -> bool {
    vaddr < USER_GUARD_LIMIT
}

/// COW and demand faults fixed without a log line. An unresolved-fault
/// post-mortem prints them, so a crash still shows how many were fixed first.
static COW_FAULTS_RESOLVED:    core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
static DEMAND_FAULTS_RESOLVED: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// Count one COW fault fixed without a log line.
#[inline]
pub fn note_cow_resolved() {
    COW_FAULTS_RESOLVED.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    fault_hook();
}

/// Count one demand fault fixed without a log line.
#[inline]
pub fn note_demand_resolved() {
    DEMAND_FAULTS_RESOLVED.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    fault_hook();
}

// This crate cannot see tasks, so the scheduler installs the hooks below.
// Unset (host tests, early boot) they charge nothing and count nothing.

/// What a [`TABLE_HOOK`] call asks about one page-table frame.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum TableCharge {
    /// A table is about to be allocated: `false` refuses it.
    Take,
    /// Like `Take`, for a table a reserved page's first touch needs. The
    /// reservation already promised the page, so the hook must take the frame
    /// and answer `true`.
    Promised,
    /// The table was not allocated after all, or has been freed.
    Return,
}

azos_common::ro_hook! {
    /// `fn(root, what) -> allowed`: before a table is allocated under user root
    /// `root`, and when that allocation fails or the table is freed.
    static TABLE_HOOK: fn(usize, TableCharge) -> bool;
}
azos_common::ro_hook! {
    /// `fn()`: one user page fault was resolved for the current task.
    static FAULT_HOOK: fn();
}

/// Install the page-table charge hook.
pub fn set_table_hook(f: fn(usize, TableCharge) -> bool) {
    TABLE_HOOK.set(f);
}

/// Install the per-task fault hook.
pub fn set_fault_hook(f: fn()) {
    FAULT_HOOK.set(f);
}

#[inline]
pub(crate) fn table_charge(root: usize, what: TableCharge) -> bool {
    match TABLE_HOOK.get() {
        Some(f) => f(root, what),
        None => true,
    }
}

#[inline]
fn fault_hook() {
    if let Some(f) = FAULT_HOOK.get() {
        f()
    }
}

/// A zeroed page for a table of `level` under `root`: the kernel-half pool
/// for the kernel's root when the pool is in use, the table zone otherwise.
fn table_page(root: usize, level: usize) -> KResult<crate::addr::PhysAddr> {
    #[cfg(feature = "pt-pool")]
    if root == KERNEL_ROOT.load(Ordering::Relaxed) {
        #[cfg(feature = "pt-protection-soft")]
        if SOFT_SPLIT.load(Ordering::Relaxed) {
            return pmm::alloc_page_zone(Zone::PageTable);
        }
        return crate::ptpool::take(level);
    }
    #[cfg(not(feature = "pt-pool"))]
    let _ = (root, level);
    pmm::alloc_page_zone(Zone::PageTable)
}

/// Give back a table page a lost race left unlinked.
fn table_page_free(page: crate::addr::PhysAddr) {
    #[cfg(feature = "pt-pool")]
    if crate::ptpool::contains(page) {
        return crate::ptpool::give_back(page);
    }
    let _ = pmm::free_page(page);
}

/// Allocate a page-table frame under `root`, charged through [`TABLE_HOOK`]:
/// `promised` for the table a reserved page's first touch needs.
fn alloc_table(root: usize, promised: bool, level: usize) -> KResult<crate::addr::PhysAddr> {
    let take = if promised { TableCharge::Promised } else { TableCharge::Take };
    if !table_charge(root, take) {
        return Err(KernelError::OutOfMemory);
    }
    match table_page(root, level) {
        Ok(p) => Ok(p),
        Err(e) => {
            let _ = table_charge(root, TableCharge::Return);
            Err(e)
        }
    }
}

/// `(cow, demand)` faults resolved since boot.
pub fn faults_resolved() -> (u64, u64) {
    (
        COW_FAULTS_RESOLVED.load(core::sync::atomic::Ordering::Relaxed),
        DEMAND_FAULTS_RESOLVED.load(core::sync::atomic::Ordering::Relaxed),
    )
}

/// Slots in [`PT_META`]: one per live task plus COW forks, so this is
/// `MAX_TASKS` and not a lower ceiling. `meta_find` scans the whole array
/// (16 bytes a slot; 256 KiB at 16384 tasks) on every fork, exit, and
/// `pt_getref`.
const MAX_PT_TRACKED: usize = azos_limits::MAX_TASKS;

struct PtMetadata {
    pt: usize,
    refcount: i32,
    /// Kernel half is installed and teardown has not started, so the roster
    /// may walk this root. Fits in the struct's padding (still 16 bytes).
    merged: bool,
}

static PT_META: SpinLock<[PtMetadata; MAX_PT_TRACKED]> = SpinLock::new({
    const EMPTY: PtMetadata = PtMetadata { pt: 0, refcount: 0, merged: false };
    [EMPTY; MAX_PT_TRACKED]
});

/// The kernel page table (set during `vmm_init`).
static KERNEL_PT: SpinLock<usize> = SpinLock::new(0);

fn meta_find(meta: &[PtMetadata; MAX_PT_TRACKED], pt: usize) -> Option<usize> {
    meta.iter().position(|m| m.pt == pt && pt != 0)
}

fn meta_add(pt: usize) -> KResult<()> {
    let mut meta = PT_META.lock();
    if meta_find(&meta, pt).is_some() {
        return Ok(());
    }
    for slot in meta.iter_mut() {
        if slot.pt == 0 {
            slot.pt = pt;
            slot.refcount = 1;
            slot.merged = false;
            return Ok(());
        }
    }
    Err(KernelError::CapacityFull)
}

/// Drop `pt`'s tracking slot. Every teardown of a [`create_pagetable`] root
/// must call this: `meta_add` never reclaims on its own, and a stuck slot
/// makes later `create_pagetable` return `CapacityFull` for good.
fn meta_remove(pt: usize) {
    if pt == 0 { return; }
    let mut meta = PT_META.lock();
    if let Some(idx) = meta_find(&meta, pt) {
        meta[idx].pt = 0;
        meta[idx].refcount = 0;
        meta[idx].merged = false;
    }
}

/// Put `pt` on the merged-root roster, or take it off. It enters when
/// [`copy_kernel_entries_to_user`] has merged it, and leaves before teardown
/// frees its first table. No-op if [`PT_META`] does not track it.
fn meta_set_merged(pt: usize, merged: bool) {
    if pt == 0 { return; }
    let mut meta = PT_META.lock();
    if let Some(idx) = meta_find(&meta, pt) {
        meta[idx].merged = merged;
    }
}

/// Drop one reference. At zero the page table is destroyed.
pub fn pt_release(pt: usize) -> KResult<i32> {
    let mut meta = PT_META.lock();
    if let Some(idx) = meta_find(&meta, pt) {
        meta[idx].refcount -= 1;
        let rc = meta[idx].refcount;
        if rc <= 0 {
            meta[idx].pt = 0;
            meta[idx].refcount = 0;
            meta[idx].merged = false;
            // Drop the lock first: `destroy_pagetable` may allocate locks.
            drop(meta);
            destroy_pagetable(pt);
        }
        Ok(rc)
    } else {
        Err(KernelError::NotFound)
    }
}

/// Current reference count, if `pt` is tracked.
pub fn pt_getref(pt: usize) -> Option<i32> {
    let meta = PT_META.lock();
    meta_find(&meta, pt).map(|idx| meta[idx].refcount)
}

/// A new zeroed page table, refcount 1.
pub fn create_pagetable() -> KResult<usize> {
    let page = pmm::alloc_page_zone(Zone::PageTable)?; // zeroed, as alloc_page
    let pt_phys = page.as_usize();
    // Free the page if it cannot be tracked. A full table must deny the
    // caller, not leak a frame on every later fork.
    if let Err(e) = meta_add(pt_phys) {
        let _ = pmm::free_page(page);
        return Err(e);
    }
    Ok(pt_phys)
}

/// The kernel's root: the pool's first page when the kernel half has one,
/// otherwise a table-zone page.
fn create_kernel_pagetable(ram: usize) -> KResult<usize> {
    #[cfg(not(feature = "pt-pool"))]
    let _ = ram;
    #[cfg(feature = "pt-pool")]
    {
        let pages = crate::ptpool::pages_for(ram, ARCH.levels(), entries_per_table(), crate::kstack::TABLES, azos_limits::PT_POOL_MARGIN as usize)
            .ok_or(KernelError::OutOfMemory)?;
        crate::ptpool::init(pmm::alloc_contiguous(pages)?, pages);
        let page = crate::ptpool::take(root_level())?;
        meta_add(page.as_usize())?;
        Ok(page.as_usize())
    }
    #[cfg(not(feature = "pt-pool"))]
    create_pagetable()
}

/// Physical address of the kernel's table for this slot, or 0.
///
/// `vpn1 = None` is the kernel's L1 under `vpn2`; `Some(v)` is its L0 under
/// that L1. Same comparisons `destroy_user_pagetable` uses for what it must
/// not free.
fn kernel_table_at(vaddr: usize, vpn1: Option<usize>) -> usize {
    let kpt = l2_table(*KERNEL_PT.lock(), vaddr);
    if kpt == 0 { return 0; }
    let vpn2 = ARCH.vpn(vaddr, 2);
    let kl2: u64 = unsafe { core::ptr::read_volatile((crate::addr::phys_to_virt(kpt + vpn2 * 8)) as *const u64) };
    if !ARCH.pte_is_valid(kl2) || ARCH.pte_is_leaf(kl2, 2) { return 0; }
    let k_l1 = ARCH.pte_phys(kl2);
    match vpn1 {
        None => k_l1,
        Some(v) => {
            let kl1: u64 = unsafe { core::ptr::read_volatile((crate::addr::phys_to_virt(k_l1 + v * 8)) as *const u64) };
            if ARCH.pte_is_valid(kl1) && !ARCH.pte_is_leaf(kl1, 1) { ARCH.pte_phys(kl1) } else { 0 }
        }
    }
}

/// Would writing `vaddr` in `pt_phys` land in a table the kernel owns?
///
/// `copy_kernel_entries_to_user` stores the kernel's non-leaf PTE, a pointer,
/// so the user's L1 and L0 for that region are the kernel's tables. An empty
/// slot there is still the kernel's to fill. This is not "is the address
/// mapped": a hole in a shared table is still a shared table. False for the
/// kernel's own root.
pub fn write_would_enter_kernel_table(pt_phys: usize, vaddr: usize) -> bool {
    let kpt = *KERNEL_PT.lock();
    if kpt == 0 || pt_phys == kpt { return false; }

    let ul2 = l2_table(pt_phys, vaddr);
    if no_l2(ul2) { return false; }               // nothing there yet; walk will allocate ours
    // x86_64: a PML4 (PML5) entry copied from the kernel makes the whole
    // level-2 table the kernel's.
    if root_level() > 2 && ul2 == l2_table(kpt, vaddr) { return true; }
    let vpn2 = ARCH.vpn(vaddr, 2);
    let l2: u64 = unsafe { core::ptr::read_volatile((crate::addr::phys_to_virt(ul2 + vpn2 * 8)) as *const u64) };
    if !ARCH.pte_is_valid(l2) { return false; }  // nothing there yet; walk will allocate ours
    if ARCH.pte_is_leaf(l2, 2) { return false; } // a gigapage is not a table to descend into

    let u_l1 = ARCH.pte_phys(l2);
    if u_l1 == kernel_table_at(vaddr, None) {
        return true;                            // L1 borrowed wholesale from the kernel
    }

    let vpn1 = ARCH.vpn(vaddr, 1);
    let l1: u64 = unsafe { core::ptr::read_volatile((crate::addr::phys_to_virt(u_l1 + vpn1 * 8)) as *const u64) };
    if !ARCH.pte_is_valid(l1) || ARCH.pte_is_leaf(l1, 1) { return false; }
    ARCH.pte_phys(l1) == kernel_table_at(vaddr, Some(vpn1))
}

/// Is `[start, end)` empty in user table `pt_phys`, and reachable without
/// entering a table the kernel shares? A reservation must match what eager
/// `mmap` rejected as `AlreadyMapped`, or a region lands on someone else's
/// page and only fails at first touch. A missing table vacates its whole span.
pub fn user_range_vacant(pt_phys: usize, start: usize, end: usize) -> bool {
    const SPAN: usize = PAGE_SIZE << (azos_arch_api::PAGE_SHIFT - 3);
    let empty = ARCH.pte_empty();
    let mut va = start;
    while va < end {
        let stop = match (va | (SPAN - 1)).checked_add(1) {
            Some(b) => b.min(end),
            None => end,
        };
        if write_would_enter_kernel_table(pt_phys, va) {
            return false;
        }
        if let Ok(p) = walk(pt_phys, va, false) {
            // `p` is `va`'s leaf-table entry, or a higher leaf (valid, so the
            // first read already refuses).
            let n = (stop - va) >> azos_arch_api::PAGE_SHIFT;
            for i in 0..n {
                // SAFETY: entries `vpn0(va)..vpn0(va) + n` lie in one leaf-table
                // page (`stop` never crosses its span).
                if unsafe { core::ptr::read_volatile(p.add(i)) } != empty {
                    return false;
                }
            }
        }
        va = stop;
    }
    true
}

/// Word `i` of the page-table frame at physical `table`. Concurrent installs
/// go through [`crate::pte_install`].
#[inline(always)]
fn pt_word<'a>(table: usize, i: usize) -> &'a core::sync::atomic::AtomicU64 {
    // SAFETY: `table` is a live, mapped page-table frame and `i` indexes it.
    // `AtomicU64` has the layout of the `u64` word.
    unsafe { &*((crate::addr::phys_to_virt(table + i * 8)) as *const core::sync::atomic::AtomicU64) }
}

/// Load a level-1 slot, spinning while it is [`azos_arch_api::PTE_BBM_PARK`].
/// [`promote_user_block`] is between break and make on another CPU; reading
/// the park as empty would build a table over the run. A plain load when
/// promotion is compiled out.
#[inline(always)]
fn l1_load(slot: &core::sync::atomic::AtomicU64) -> u64 {
    let mut w = slot.load(Ordering::Acquire);
    if crate::resv::ENABLED {
        while w == azos_arch_api::PTE_BBM_PARK {
            core::hint::spin_loop();
            w = slot.load(Ordering::Acquire);
        }
    }
    w
}

/// [`l1_load`] for a slot reached by raw pointer.
#[inline(always)]
fn l1_read(slot: *const u64) -> u64 {
    // SAFETY: `slot` is an aligned entry of a live table page. `AtomicU64`
    // has the layout of the `u64` word.
    l1_load(unsafe { &*(slot as *const core::sync::atomic::AtomicU64) })
}

/// The whole page-table frame at physical `table`, as atomic words.
fn table_words<'a>(table: usize) -> &'a [core::sync::atomic::AtomicU64] {
    // SAFETY: as `pt_word`, for every index below `entries_per_table()`.
    unsafe {
        core::slice::from_raw_parts(
            crate::addr::phys_to_virt(table) as *const core::sync::atomic::AtomicU64,
            entries_per_table(),
        )
    }
}

/// Where a writer walking `root` starts its kernel shadow: the kernel root,
/// or 0 for the kernel's own table and before `init` set one.
#[inline(always)]
fn writer_shadow_root(root: usize) -> usize {
    let k = KERNEL_ROOT.load(Ordering::Relaxed);
    if k == root { 0 } else { k }
}

/// May a user unmap clear leaf `w`? Not when it is the kernel's own
/// translation. See [`crate::pte_install::user_may_modify`].
#[inline]
fn user_may_modify(w: u64, va: usize, level: usize) -> bool {
    crate::pte_install::user_may_modify(
        w,
        |w| ARCH.pte_is_valid(w),
        |w| ARCH.pte_perms(w).user,
        || {
            let k = KERNEL_ROOT.load(Ordering::Relaxed);
            let page = va & !(PAGE_SIZE - 1);
            let span = PAGE_SIZE << (level * (PAGE_SHIFT - 3));
            k != 0 && translate(k, page) == Some(ARCH.pte_phys(w) + (page & (span - 1)))
        },
    )
}

/// One shadow step: refuse `child` when it is the table `kt` links at `vpn`,
/// else the kernel's next table (0 if none).
#[inline]
fn kernel_shadow_step(kt: usize, vpn: usize, level: usize, child: usize) -> KResult<usize> {
    crate::pte_install::shadow_step(
        kt,
        child,
        || pt_word(kt, vpn).load(Ordering::Relaxed),
        |w| ARCH.pte_is_table(w, level),
        |w| ARCH.pte_phys(w),
    )
    .map_err(|()| KernelError::AlreadyMapped)
}

/// Host only: is `vaddr`'s leaf table hooked in, blank or not?
#[cfg(not(target_os = "none"))]
pub fn leaf_table_present(pt_phys: usize, vaddr: usize) -> bool {
    walk(pt_phys, vaddr, false).is_ok()
}

#[path = "vmm_walk.rs"]
mod vmm_walk;
pub use vmm_walk::*;
#[path = "vmm_boot.rs"]
mod vmm_boot;
pub use vmm_boot::*;
#[path = "vmm_fault.rs"]
mod vmm_fault;
pub use vmm_fault::*;
#[path = "vmm_user.rs"]
mod vmm_user;
pub use vmm_user::*;
#[cfg(feature = "kmod")]
#[path = "vmm_kmod.rs"]
mod vmm_kmod;
#[cfg(feature = "kmod")]
pub use vmm_kmod::*;
