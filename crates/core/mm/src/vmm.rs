// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
/// Trait level 0 is the 4 KiB leaf. The root is `ARCH.levels() - 1` (2 on Sv39 and aarch64, 3 for PML4, 4 under LA57).

use azos_arch::ARCH;
use azos_arch::ArchPlatform;
use azos_sync::lockdep::PARK;
use azos_arch_api::{MemType, Mmu, MmuError, PagePerms, PAGE_SHIFT, PAGE_SIZE};
use azos_sync::SpinLock;
pub use azos_percpu::CpuMask;
use core::sync::atomic::{AtomicUsize, Ordering};
use azos_common::error::{KResult, KernelError};
use crate::addr::PhysAddr;
use crate::memobj::LeafClear;
use crate::pmm;
use crate::wx;
use crate::zone::Zone;

#[inline]
fn entries_per_table() -> usize { ARCH.entries_per_table() }

/// Not [`entries_per_table`] on an aarch64 16/64 KiB granule (8/64).
#[inline]
fn root_entries() -> usize { ARCH.root_entries() }

/// Root trait level: 2 on riscv64 and aarch64, 3 on x86_64 (PML4), 4 under LA57.
#[inline(always)]
pub(crate) fn root_level() -> usize { ARCH.levels() - 1 }

/// 0 if an upper entry is empty. `root` itself on a three-level MMU. Above level 2, PS is reserved, so those entries are tables.
#[inline(always)]
pub(crate) fn l2_table(root: usize, vaddr: usize) -> usize {
    if root_level() <= 2 || root == 0 {
        return root;
    }
    l2_table_upper(root, vaddr)
}

/// Always false on a three-level MMU.
#[inline(always)]
fn no_l2(l2t: usize) -> bool {
    root_level() > 2 && l2t == 0
}

#[inline(never)]
fn l2_table_upper(root: usize, vaddr: usize) -> usize {
    let mut pt = root;
    let mut level = root_level();
    while level > 2 {
        let e = pt_read(pt, ARCH.vpn(vaddr, level));
        if !ARCH.pte_is_table(e, level) {
            return 0;
        }
        pt = ARCH.pte_phys(e);
        level -= 1;
    }
    pt
}

/// Also returns the kernel's level-2 table on that path (0 if none). Refuses an upper table the kernel shares.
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
        let slot = pt_word(pt, vpn);
        let pte = slot.load(Ordering::Relaxed);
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
            // Threads share the root, so the install is a CAS.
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

/// The root's count on a three-level MMU, else a full table.
#[inline(always)]
pub(crate) fn l2_slots() -> usize {
    if root_level() <= 2 { root_entries() } else { entries_per_table() }
}

/// The top level's upper half is sign-extended (x86_64 canonical form).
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

/// One call on a three-level MMU. On x86_64 the kernel entry copied in is borrowed, and nothing of the task's is below it.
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
        let ue = pt_read(u, i);
        if !ARCH.pte_is_table(ue, level) { continue; }
        let uc = ARCH.pte_phys(ue);
        let kc = if k != 0 {
            let ke = pt_read(k, i);
            if ARCH.pte_is_table(ke, level) { ARCH.pte_phys(ke) } else { 0 }
        } else { 0 };
        if kc != 0 && kc == uc {
            continue; // the kernel's table, borrowed wholesale
        }
        user_l2_upper(uc, kc, level - 1, base | upper_va(level, i), f)?;
    }
    Ok(())
}

/// x86_64 PDPTs, and PML4s under LA57. Not tables borrowed from the kernel. Nothing on a three-level MMU.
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
        let ue = pt_read(u, i);
        if !ARCH.pte_is_table(ue, level) { continue; }
        let uc = ARCH.pte_phys(ue);
        let kc = if k != 0 {
            let ke = pt_read(k, i);
            if ARCH.pte_is_table(ke, level) { ARCH.pte_phys(ke) } else { 0 }
        } else { 0 };
        if kc != 0 && kc == uc { continue; }
        if level > 3 {
            free_upper(uc, kc, level - 1);
        }
        // At level 3 its children were already freed with the level-2 teardown.
        pmm::free_page(PhysAddr::new(uc));
    }
}

/// 9 at a 4 KiB page: one page of 8-byte entries.
const IDX_BITS: usize = PAGE_SHIFT - 3;
const PTES: usize = PAGE_SIZE / 8;
/// 21 at a 4 KiB page. Level 2 is twice that.
const L1_SHIFT: usize = PAGE_SHIFT + IDX_BITS;
const L2_SHIFT: usize = PAGE_SHIFT + 2 * IDX_BITS;

#[inline]
fn mmu_error_to_kernel_error(e: MmuError) -> KernelError {
    match e {
        MmuError::NotAligned | MmuError::BadPhys => KernelError::NotAligned,
        MmuError::UnrepresentablePerms => KernelError::InvalidArg,
    }
}

/// Below this a fault kills the task instead of mapping a zero page. `0x10000` is lld's riscv64 default. Native images start at `0x200000`.
pub const USER_GUARD_LIMIT: usize = 0x1_0000;

#[inline]
pub fn in_null_guard(vaddr: usize) -> bool {
    vaddr < USER_GUARD_LIMIT
}

/// Fixed without a log line. An unresolved-fault post-mortem prints the counts.
static COW_FAULTS_RESOLVED:    core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
static DEMAND_FAULTS_RESOLVED: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

#[inline]
pub fn note_cow_resolved() {
    COW_FAULTS_RESOLVED.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    fault_hook();
}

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
    /// `false` refuses the table.
    Take,
    /// A table or slot page the first touch of a reserved page needs: the hook must take it and answer `true`.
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
    pmm::free_page(page);
}

/// Allocate a page-table frame under `root`, charged through [`TABLE_HOOK`]:
/// `promised` for the table a reserved page's first touch needs. `Quota` when the Domain's limit refuses the charge.
fn alloc_table(root: usize, promised: bool, level: usize) -> KResult<crate::addr::PhysAddr> {
    let take = if promised { TableCharge::Promised } else { TableCharge::Take };
    if !table_charge(root, take) {
        return Err(KernelError::Quota);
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

/// One slot per live task plus COW forks, so this is `MAX_TASKS`. `meta_find` scans the whole array.
const MAX_PT_TRACKED: usize = azos_limits::MAX_TASKS;

struct PtMetadata {
    pt: usize,
    refcount: i32,
    /// Kernel half is installed and teardown has not started. Fits in the padding.
    merged: bool,
    /// The [`WINDOW_BLOCK`]s of the task's stack, `[first, end)`, from before its first page is mapped until teardown starts ([`note_stack`]). A page may be reserved or swapped out: no walk of the table would find it.
    stack: [u32; 2],
    image: [u32; 2],
}

static PT_META: SpinLock<[PtMetadata; MAX_PT_TRACKED]> = SpinLock::new({
    const EMPTY: PtMetadata = PtMetadata { pt: 0, refcount: 0, merged: false, stack: [0; 2], image: [0; 2] };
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
            slot.stack = [0; 2];
            slot.image = [0; 2];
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
        meta[idx].stack = [0; 2];
        meta[idx].image = [0; 2];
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
        if !merged {
            meta[idx].stack = [0; 2];
        }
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
            meta[idx].stack = [0; 2];
            meta[idx].image = [0; 2];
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

/// The frames of a new root, zeroed: one, or the pair of [`Mmu::user_root_is_pair`].
fn root_alloc() -> KResult<usize> {
    if !ARCH.user_root_is_pair() {
        return pmm::alloc_page_zone(Zone::PageTable).map(|p| p.as_usize());
    }
    // A run the zone hands out again has no alignment of its own. Three frames hold a pair either way, and the odd one goes back.
    let run = pmm::alloc_run_zone(Zone::PageTable, 3)?.as_usize();
    let (pair, spare) = pair_of_three(run);
    pmm::free_page(PhysAddr::new(spare));
    ARCH.user_root_init(pair);
    Ok(pair)
}

/// The aligned pair in a run of three frames, and the frame left over.
pub const fn pair_of_three(run: usize) -> (usize, usize) {
    if run & PAGE_SIZE == 0 { (run, run + 2 * PAGE_SIZE) } else { (run + PAGE_SIZE, run) }
}

fn root_free(pt_phys: usize) {
    let page = PhysAddr::new(pt_phys);
    if ARCH.user_root_is_pair() { pmm::free_run(page, 2) } else { pmm::free_page(page) }
}

/// A new zeroed page table, refcount 1.
pub fn create_pagetable() -> KResult<usize> {
    let pt_phys = root_alloc()?;
    // Free the page if it cannot be tracked. A full table must deny the
    // caller, not leak a frame on every later fork.
    if let Err(e) = meta_add(pt_phys) {
        root_free(pt_phys);
        return Err(e);
    }
    Ok(pt_phys)
}

/// The kernel's root: the pool's first page when the kernel half has one,
/// otherwise a table-zone page.
fn create_kernel_pagetable(ram: usize, giga: bool) -> KResult<usize> {
    #[cfg(not(feature = "pt-pool"))]
    let _ = (ram, giga);
    #[cfg(feature = "pt-pool")]
    {
        let pages = crate::ptpool::pages_for(ram, ARCH.levels(), entries_per_table(), giga, crate::kstack::TABLES, azos_limits::PT_POOL_MARGIN as usize)
            .ok_or(KernelError::OutOfMemory)?;
        crate::ptpool::init(pmm::alloc_contiguous(pages)?, pages);
        let page = crate::ptpool::take(root_level())?;
        meta_add(page.as_usize())?;
        Ok(page.as_usize())
    }
    #[cfg(not(feature = "pt-pool"))]
    create_pagetable()
}

/// `vpn1 = None` is the kernel's L1 under `vpn2`. `Some(v)` is its L0 under that L1. 0 if there is none.
fn kernel_table_at(vaddr: usize, vpn1: Option<usize>) -> usize {
    let kpt = l2_table(*KERNEL_PT.lock(), vaddr);
    if kpt == 0 { return 0; }
    let vpn2 = ARCH.vpn(vaddr, 2);
    let kl2: u64 = pt_read(kpt, vpn2);
    if !ARCH.pte_is_valid(kl2) || ARCH.pte_is_leaf(kl2, 2) { return 0; }
    let k_l1 = ARCH.pte_phys(kl2);
    match vpn1 {
        None => k_l1,
        Some(v) => {
            let kl1: u64 = pt_read(k_l1, v);
            if ARCH.pte_is_valid(kl1) && !ARCH.pte_is_leaf(kl1, 1) { ARCH.pte_phys(kl1) } else { 0 }
        }
    }
}

/// A hole in a shared table is still the kernel's table. False for the kernel's own root.
pub fn write_would_enter_kernel_table(pt_phys: usize, vaddr: usize) -> bool {
    let kpt = *KERNEL_PT.lock();
    if kpt == 0 || pt_phys == kpt { return false; }

    let ul2 = l2_table(pt_phys, vaddr);
    if no_l2(ul2) { return false; }               // nothing there yet; walk will allocate ours
    // A PML4 or PML5 entry copied from the kernel makes the whole level-2 table the kernel's.
    if root_level() > 2 && ul2 == l2_table(kpt, vaddr) { return true; }
    let vpn2 = ARCH.vpn(vaddr, 2);
    let l2: u64 = pt_read(ul2, vpn2);
    if !ARCH.pte_is_valid(l2) { return false; }  // nothing there yet; walk will allocate ours
    if ARCH.pte_is_leaf(l2, 2) { return false; } // a gigapage is not a table to descend into

    let u_l1 = ARCH.pte_phys(l2);
    if u_l1 == kernel_table_at(vaddr, None) {
        return true;                            // L1 borrowed wholesale from the kernel
    }

    let vpn1 = ARCH.vpn(vaddr, 1);
    let l1: u64 = pt_read(u_l1, vpn1);
    if !ARCH.pte_is_valid(l1) || ARCH.pte_is_leaf(l1, 1) { return false; }
    ARCH.pte_phys(l1) == kernel_table_at(vaddr, Some(vpn1))
}

/// A reservation must match what eager `mmap` rejected, or the region fails only at first touch. A missing table vacates its span.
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
        // `stop` never crosses the span of one leaf table.
        let first = ARCH.vpn(va, 0);
        let entries = first..first + ((stop - va) >> azos_arch_api::PAGE_SHIFT);
        let vacant = match user_l1_slot(pt_phys, va) {
            None => l1_slot_is_empty(pt_phys, va),
            // A block, or one being made or split (parked), is not vacant.
            Some(slot) => crate::uaccess::walking(|| match l1_peek(slot) {
                w if ARCH.pte_is_table(w, 1) => {
                    table_words(ARCH.pte_phys(w))[entries].iter().all(|e| e.load(Ordering::Relaxed) == empty)
                }
                w => w == empty,
            }),
        };
        if !vacant {
            return false;
        }
        va = stop;
    }
    true
}

/// Reading [`azos_arch_api::PTE_BBM_PARK`] as empty would build a table over a promotion in flight. A plain load when promotion is compiled out.
#[inline(always)]
fn l1_load(slot: &core::sync::atomic::AtomicU64) -> u64 {
    let mut w = slot.load(Ordering::Acquire);
    if crate::resv::ENABLED {
        if w == azos_arch_api::PTE_BBM_PARK {
            PARK.wait();
        }
        while w == azos_arch_api::PTE_BBM_PARK {
            core::hint::spin_loop();
            w = slot.load(Ordering::Acquire);
        }
    }
    w
}

/// The word as it is, a park included: a reader that may not wait for the CPU that parked it reads this and takes the word for absent ([`azos_arch_api::PTE_BBM_PARK`] is not valid on any ISA).
#[inline(always)]
fn l1_peek(slot: &core::sync::atomic::AtomicU64) -> u64 {
    slot.load(Ordering::Acquire)
}

/// [`l1_load`] for a slot of a walk.
#[inline(always)]
fn l1_read(slot: PtSlot) -> u64 {
    l1_load(pt_slot(slot))
}

/// 0 for the kernel's own table, and before `init` set one.
#[inline(always)]
fn writer_shadow_root(root: usize) -> usize {
    let k = KERNEL_ROOT.load(Ordering::Relaxed);
    if k == root { 0 } else { k }
}

/// Not when the leaf is the kernel's own translation.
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

/// Refuse `child` when it is the table `kt` links at `vpn`. Otherwise the kernel's next table, or 0.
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
#[path = "window_records.rs"]
mod window_records;
use window_records::{Hold, Window, WindowRecords};
#[path = "device_window.rs"]
mod device_window;
pub use device_window::*;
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
