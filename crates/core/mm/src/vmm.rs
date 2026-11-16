// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
/// Virtual Memory Manager (VMM).
///
/// 3-level page table management with identity mapping, COW, and page
/// table reference counting — level-aware and ISA-neutral since the
/// page-table abstraction (B2): every word this file reads or writes is a
/// raw `u64` built and decoded through `azos_arch_api::Mmu`
/// (`ARCH.pte_*`), never a RISC-V `Pte`/`PteFlags` value. Trait level `0`
/// is the leaf level (4 KiB pages), level `2` the root — RISC-V Sv39
/// `L0..L2`; the walk loops below (`for level in (1..=2).rev()`, VPN2 →
/// VPN1 → VPN0) are unchanged from the Sv39-only version because the
/// numbering already matched.
///
/// Ported from kernel/mm/vmm.c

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

/// Entries per table (512 on both RISC-V Sv39 and aarch64 VMSAv8-64 at 4
/// KiB granule) — read once through the trait rather than at every call
/// site.
#[inline]
fn entries_per_table() -> usize { ARCH.entries_per_table() }

/// Root-table slots the walk can select (`entries_per_table()` except on an
/// aarch64 16/64 KiB granule, whose root indexes 8/64 slots).
#[inline]
fn root_entries() -> usize { ARCH.root_entries() }

/// The root's trait level: 2 on riscv64 (Sv39) and aarch64, whose roots are
/// level-2 tables; 3 on x86_64 (PML4), 4 under LA57 (PML5). A constant on
/// the first two, so every walk below folds to its three-level form there
/// and costs nothing it did not cost before.
#[inline(always)]
pub(crate) fn root_level() -> usize { ARCH.levels() - 1 }

/// The level-2 table that maps `vaddr` under `root`, or 0 when an upper
/// entry is empty. `root` itself on a three-level MMU (the loop is dead
/// there); on x86_64 the walk through the PML4 (and PML5) entry, which are
/// always tables (PS is reserved above level 2).
#[inline(always)]
pub(crate) fn l2_table(root: usize, vaddr: usize) -> usize {
    if root_level() <= 2 || root == 0 {
        return root;
    }
    l2_table_upper(root, vaddr)
}

/// [`l2_table`] found no level-2 table. Constant `false` on a three-level
/// MMU (the root is the table), so the check costs nothing there.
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

/// [`l2_table`], allocating (charged to `root`'s owner) any upper table that
/// is missing: the `walk(.., alloc = true)` half. Also returns the kernel's
/// level-2 table on the same path (0 if none, or for the kernel's own root),
/// for the caller's next shadow step: like `walk`, this refuses to descend
/// into an upper table the kernel shares (N12i).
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
            // SAFETY: `pte_ptr` is an aligned entry of a live table page. CAS
            // as in `walk`: threads of one process share the root.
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

/// Slots of a level-2 table: the root's count on a three-level MMU (an
/// aarch64 16/64 KiB granule's root indexes 8/64), a full table otherwise.
#[inline(always)]
pub(crate) fn l2_slots() -> usize {
    if root_level() <= 2 { root_entries() } else { entries_per_table() }
}

/// The VA bits an index at `level` selects, the top level's upper half
/// sign-extended (x86_64's canonical form; riscv64's Sv39 never gets here).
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

/// Run `f(user_l2, kernel_l2, va_base)` for every level-2 table `user_pt`
/// reaches through tables of its own: `(user_pt, kernel root, 0)` once on a
/// three-level MMU. On x86_64 every PML4 (PML5) entry is followed, except
/// one that is the kernel's own entry copied in by
/// [`copy_kernel_entries_to_user`] (borrowed wholesale: nothing of the
/// task's is below it). `kernel_l2` is the kernel's level-2 table on the
/// same path, 0 if it has none; `va_base` the VA the table's index 0 maps.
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

/// Free the tables below the root and at or above level 2 that `user_pt`
/// owns (x86_64's PDPTs and, under LA57, PML4s), leaving any borrowed from
/// the kernel; their contents below level 2 are already gone. Nothing on a
/// three-level MMU, where the root is the level-2 table.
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
        // `uc` is the task's table at level - 1 (at level 3, a level-2
        // table whose own tables the level-2 teardown already freed).
        let _ = pmm::free_page(PhysAddr::new(uc));
    }
}

/// Index bits per level: a table is one page of 8-byte entries (9 at 4 KiB).
const IDX_BITS: usize = PAGE_SHIFT - 3;
/// Entries per table as a constant, for loops over one table's worth of
/// leaves (`split_mega_range`, the megapage split in `unmap_inner`).
const PTES: usize = PAGE_SIZE / 8;
/// The VA bit the level-1 and level-2 indices start at (21 and 30 at 4 KiB).
const L1_SHIFT: usize = PAGE_SHIFT + IDX_BITS;
const L2_SHIFT: usize = PAGE_SHIFT + 2 * IDX_BITS;

#[inline]
fn mmu_error_to_kernel_error(e: MmuError) -> KernelError {
    match e {
        MmuError::NotAligned | MmuError::BadPhys => KernelError::NotAligned,
        MmuError::UnrepresentablePerms => KernelError::InvalidArg,
    }
}

/// Lowest user VA a page-fault handler is allowed to materialize a page at.
///
/// Everything strictly below this is a **null guard region**: no fault in it
/// is ever resolvable, so the faulting task dies instead of continuing.
///
/// Why 64 KiB, and why this is not an invented number:
///   - A native ring-3 image starts at its target spec's image base
///     (`--image-base`, sdk/targets: 0x200000), and a static Linux image
///     (the personality) at its toolchain's, `0x10000` at the lowest (lld's
///     riscv64 default). So `0x10000` is the lowest VA a legitimate binary
///     uses — the guard is as wide as it can be without refusing one.
///   - Everything else a user address space contains sits far above it:
///     the `brk` heap grows up from the image and is capped at
///     `USER_LOW_MAX = 0x0200_0000`, the vDSO is at `VDSO_USER_BASE =
///     0x2000_0000` (`crates/core/abi/src/vdso.rs`, moved from
///     `0x5000_0000` — see that module's doc for why), the driver/shm MMIO
///     window at `0x6000_0000` (same class of VPN[2]=1 collision with
///     VF2/aarch64 RAM the vDSO had, not fixed by this task — see
///     `crates/core/abi/src/vdso.rs`'s report), the stack just under
///     `USER_STACK_TOP = 0x8000_0000` (see `sched::process`).
///
/// What it closes: an instruction fetch or a load/store at VA 0 is the most
/// common bug there is (null pointer / jump through a null function
/// pointer). Before this, a reservation at a low VA (a break that was never
/// initialized is 0) let the first-touch path SUCCEED there: the kernel
/// mapped a zero page over the null pointer and let ring 3 keep running on it.
/// A null dereference then executes zeros silently instead of killing the
/// task. On a robot that is a control task that never stops and never
/// reports; a dead task at least trips the supervisor.
///
/// If this is ever widened, check the image bases first (sdk/targets and
/// the Linux toolchains'): a binary linked below the new limit stops loading (it will fault on its own entry
/// point and be killed, which is the correct-but-confusing symptom).
pub const USER_GUARD_LIMIT: usize = 0x1_0000; // 64 KiB — lowest legit user VA

/// True when `vaddr` falls in the null guard region (see [`USER_GUARD_LIMIT`]).
#[inline]
pub fn in_null_guard(vaddr: usize) -> bool {
    vaddr < USER_GUARD_LIMIT
}

/// Faults resolved without any UART output, split by kind.
///
/// Bumped by the kernel's page-fault arm (`kernel/src/entry/riscv64/trap.rs`) on the paths
/// that used to print a `[PAGE FAULT]` banner for a fault that was about to
/// be fixed. They exist so removing that print does not remove the evidence:
/// the counters are dumped in the post-mortem block of an *unresolved* fault
/// (and by `trace_dump` consumers), so a crash report still says "this
/// system fixed N COW faults and M demand faults before dying here".
///
/// Cost on the common path is one relaxed `fetch_add` — no lock, no UART.
static COW_FAULTS_RESOLVED:    core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
static DEMAND_FAULTS_RESOLVED: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// Record one silently-resolved COW fault. See [`faults_resolved`].
#[inline]
pub fn note_cow_resolved() {
    COW_FAULTS_RESOLVED.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    fault_hook();
}

/// Record one silently-resolved demand-paging fault. See [`faults_resolved`].
#[inline]
pub fn note_demand_resolved() {
    DEMAND_FAULTS_RESOLVED.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    fault_hook();
}

// ── Charging page tables and counting faults per task ──────────────────────
//
// This crate cannot see tasks (`azos_sched` depends on it), so the
// scheduler installs two plain function pointers at boot, the same seam
// `task_exit`'s hooks use. Unset (host tests, early boot) they charge nothing.

/// What a [`TABLE_HOOK`] call asks about one page-table frame.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum TableCharge {
    /// A table is about to be allocated: `false` refuses it.
    Take,
    /// As `Take`, for a table the first touch of a reserved page needs. The
    /// reservation was charged whole and promised the page, so the touch has
    /// nowhere to report a refusal: the hook takes the frame whatever the
    /// limit says and answers `true`.
    Promised,
    /// The table was not allocated after all, or has been freed.
    Return,
}

azos_common::ro_hook! {
    /// `fn(root, what) -> allowed`: asked before a page table is allocated under
    /// the user root `root` ([`TableCharge::Take`], [`TableCharge::Promised`]),
    /// and told if that allocation then failed or the table went
    /// ([`TableCharge::Return`]).
    static TABLE_HOOK: fn(usize, TableCharge) -> bool;
}
azos_common::ro_hook! {
    /// `fn()`: one user page fault was resolved for the current task.
    static FAULT_HOOK: fn();
}

/// Install the page-table charge hook. See [`TABLE_HOOK`].
pub fn set_table_hook(f: fn(usize, TableCharge) -> bool) {
    TABLE_HOOK.set(f);
}

/// Install the per-task fault hook. See [`FAULT_HOOK`].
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

/// `(cow, demand)` faults resolved since boot, system-wide.
///
/// Consulted from the unresolved-fault post-mortem in `kernel/src/entry/riscv64/trap.rs`
/// (both the U-mode kill path and the S-mode fatal path). Free to call from
/// a shell command too — it is a pair of relaxed loads.
pub fn faults_resolved() -> (u64, u64) {
    (
        COW_FAULTS_RESOLVED.load(core::sync::atomic::Ordering::Relaxed),
        DEMAND_FAULTS_RESOLVED.load(core::sync::atomic::Ordering::Relaxed),
    )
}

/// Maximum number of page tables we track for reference counting.
///
/// This used to be a bare `128` — a ceiling on live address spaces
/// independent of, and far below, Kconfig `MAX_TASKS` (up to 16384; 4096 on
/// the fleet profile). `create_pagetable` is called once per live task
/// (`sched::process`) and once per COW fork (`cow.rs`), so a task count
/// Kconfig says the board supports could not actually run: the 129th
/// `fork`/`exec` failed with `CapacityFull` while `MAX_TASKS` still had
/// thousands of room left. Derived from the same limit the scheduler sizes
/// its own task table from, so the two ceilings cannot drift apart again.
///
/// **Cost of the derivation, stated rather than hidden.** `PT_META` is a
/// flat `[PtMetadata; MAX_PT_TRACKED]` behind one lock, and `meta_find` is a
/// linear scan of it on every `fork`/`exit`/`pt_getref`: sizing this from
/// `MAX_TASKS` trades a hard cap that was too low for a working set that is
/// correct but, on a `MAX_TASKS = 16384` profile, 128× larger to scan and
/// 128× more `.bss` (`PtMetadata` is 16 bytes; 128 slots = 2 KiB, 16384 =
/// 256 KiB). Turning `meta_find` into something other than a linear scan is
/// a separate change; this one only removes the silent ceiling below what
/// Kconfig promises.
const MAX_PT_TRACKED: usize = azos_limits::MAX_TASKS;

struct PtMetadata {
    pt: usize,    // Physical address of page table (0 = empty slot)
    refcount: i32,
    /// The root holds the kernel half ([`copy_kernel_entries_to_user`] ran
    /// on it) and is not being torn down: the roster
    /// [`propagate_kernel_entries`] and [`with_merged_roots`] walk. Fits in
    /// the struct's padding (still 16 bytes).
    merged: bool,
}

static PT_META: SpinLock<[PtMetadata; MAX_PT_TRACKED]> = SpinLock::new({
    const EMPTY: PtMetadata = PtMetadata { pt: 0, refcount: 0, merged: false };
    [EMPTY; MAX_PT_TRACKED]
});

/// The kernel page table (set during vmm_init).
static KERNEL_PT: SpinLock<usize> = SpinLock::new(0);

// ---- Reference counting ----

fn meta_find(meta: &[PtMetadata; MAX_PT_TRACKED], pt: usize) -> Option<usize> {
    meta.iter().position(|m| m.pt == pt && pt != 0)
}

fn meta_add(pt: usize) -> KResult<()> {
    let mut meta = PT_META.lock();
    if meta_find(&meta, pt).is_some() {
        return Ok(()); // Already tracked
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

/// Drop a page table's tracking slot.
///
/// Must be called by every teardown path that frees a root page table
/// obtained from [`create_pagetable`]. `PT_META` has only `MAX_PT_TRACKED`
/// (128) slots and `meta_add` never reclaims them on its own: a loader that
/// frees the root page but leaves the slot occupied turns a repeatable
/// ring-3 failure (a malformed ELF handed to `exec`) into a permanent kernel
/// resource kill — after 128 attempts `create_pagetable` returns
/// `CapacityFull` forever and no process can ever be created again.
fn meta_remove(pt: usize) {
    if pt == 0 { return; }
    let mut meta = PT_META.lock();
    if let Some(idx) = meta_find(&meta, pt) {
        meta[idx].pt = 0;
        meta[idx].refcount = 0;
        meta[idx].merged = false;
    }
}

/// Take `pt` out of (or put it into) the merged-root roster. A root enters
/// when [`copy_kernel_entries_to_user`] has merged it; it leaves before
/// teardown frees its first table, so the roster never names a half-freed
/// root. No-op for a table `PT_META` does not track (smoke roots built by
/// hand).
fn meta_set_merged(pt: usize, merged: bool) {
    if pt == 0 { return; }
    let mut meta = PT_META.lock();
    if let Some(idx) = meta_find(&meta, pt) {
        meta[idx].merged = merged;
    }
}

/// Decrement reference count. If it reaches 0, the page table is destroyed.
pub fn pt_release(pt: usize) -> KResult<i32> {
    let mut meta = PT_META.lock();
    if let Some(idx) = meta_find(&meta, pt) {
        meta[idx].refcount -= 1;
        let rc = meta[idx].refcount;
        if rc <= 0 {
            meta[idx].pt = 0;
            meta[idx].refcount = 0;
            meta[idx].merged = false;
            // Drop lock before destroying (destroy_pagetable may allocate locks)
            drop(meta);
            destroy_pagetable(pt);
        }
        Ok(rc)
    } else {
        Err(KernelError::NotFound)
    }
}

/// Get current reference count.
pub fn pt_getref(pt: usize) -> Option<i32> {
    let meta = PT_META.lock();
    meta_find(&meta, pt).map(|idx| meta[idx].refcount)
}

// ---- Page table operations ----

/// Create a new (zeroed) page table. Registered with refcount=1.
pub fn create_pagetable() -> KResult<usize> {
    let page = pmm::alloc_page_zone(Zone::PageTable)?; // zeroed, as alloc_page
    let pt_phys = page.as_usize();
    // Give the page back if we cannot track it. Propagating `?` here used to
    // drop the freshly allocated frame on the floor: once `PT_META` is full
    // every further `create_pagetable` both fails *and* burns a physical page,
    // so a ring-3 fork/exec loop drains the PMM rather than just being denied.
    if let Err(e) = meta_add(pt_phys) {
        let _ = pmm::free_page(page);
        return Err(e);
    }
    Ok(pt_phys)
}

/// The kernel's root: the first page of the pool when the kernel half has one,
/// a table-zone page otherwise.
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

/// Walk the page table to find the PTE for `vaddr`.
/// If `alloc` is true, allocate missing intermediate tables.
/// Returns a pointer to the leaf PTE (L0 for 4K pages).
/// If a megapage (leaf at L1) is encountered, returns a pointer to that PTE.
///
/// `pub(crate)` so sibling modules (`cow`, `pager`) can share this walker.
/// The physical address of the table the KERNEL uses for this slot, or 0.
///
/// `vpn1 = None` asks for the kernel's L1 under `vpn2`; `Some(v)` asks for its
/// L0 under that L1. These are the same two comparisons
/// `destroy_user_pagetable` already makes to decide what it must
/// not free — stated once here so the two cannot drift.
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

/// Would mutating `vaddr` in `pt_phys` write into a table the kernel owns?
///
/// **The question a per-address ceiling cannot answer, and the reason this is
/// a predicate on TABLES rather than on addresses.** A user page table does not
/// hold a copy of the kernel's mappings: `copy_kernel_entries_to_user` writes
/// the kernel's non-leaf PTE, which is a POINTER, so the user's L1 and L0 for
/// the shared region ARE the kernel's tables. Anything that walks a user page
/// table and writes a PTE for an address in that region writes into the kernel
/// page table, and it does not need the address to be mapped for that to be
/// true — an EMPTY slot in a kernel-owned L0 is still the kernel's to fill.
///
/// That is the difference between "is this address mapped by the kernel", which
/// `va_is_kernel_mapped` answers, and "does this write land in the kernel's
/// table", which is the one that matters. The first misses every hole; a
/// mapper marching upward through a user address space reaches a hole before it
/// reaches a mapping.
///
/// Returns false for the kernel's own page table: the kernel may write its own
/// tables, which is what boot does.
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

/// Is `[start, end)` (page-aligned) empty in the user table `pt_phys` — no
/// leaf, no entry of any kind — and reachable without
/// entering a table the kernel shares? A reservation
/// must answer what the eager `mmap` loop answered through `map`'s
/// `AlreadyMapped`, or a region could be laid over a page something else
/// owns, or over the kernel's MMIO tables, and only fail at first touch.
///
/// Cost is per leaf table, not per page: a missing table vacates its whole
/// span at once, and a present one is read entry by entry without a walk.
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
            // `p` is `va`'s entry in its leaf table, or a higher-level leaf
            // (valid, so the first read already refuses).
            let n = (stop - va) >> azos_arch_api::PAGE_SHIFT;
            for i in 0..n {
                // SAFETY: entries `vpn0(va)..vpn0(va) + n` lie in the same
                // leaf table page (`stop` never crosses its span).
                if unsafe { core::ptr::read_volatile(p.add(i)) } != empty {
                    return false;
                }
            }
        }
        va = stop;
    }
    true
}

/// Word `i` of the page-table frame at physical `table`, as an atomic: the
/// words two writers may install concurrently go through
/// [`crate::pte_install`] (N12h).
#[inline(always)]
fn pt_word<'a>(table: usize, i: usize) -> &'a core::sync::atomic::AtomicU64 {
    // SAFETY: `table` is a live, mapped page-table frame and `i` indexes
    // within it; `AtomicU64` has the layout of the `u64` word.
    unsafe { &*((crate::addr::phys_to_virt(table + i * 8)) as *const core::sync::atomic::AtomicU64) }
}

/// Load a level-1 slot, waiting out a break-before-make window: while the
/// word is [`azos_arch_api::PTE_BBM_PARK`], [`promote_user_block`] is between
/// its break and its make on another CPU (interrupts off, no lock to take, a
/// few hundred instructions plus the shootdown), and the slot is neither
/// "no table here" nor "nothing mapped" but about to hold the block's leaf.
/// A walker that read it as empty would build a table over the run; one that
/// read it as unmapped would fail an access the block serves. Folds to a
/// plain load when promotion is compiled out.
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
    // SAFETY: `slot` is an aligned entry of a live table page; `AtomicU64`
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

/// Where a writer walking `root` starts its kernel shadow (N12i): the kernel
/// root, or 0 — no shadow — for the kernel's own table (the kernel writes
/// its tables) and before `init` set one.
#[inline(always)]
fn writer_shadow_root(root: usize) -> usize {
    let k = KERNEL_ROOT.load(Ordering::Relaxed);
    if k == root { 0 } else { k }
}

/// May a user unmap path clear `w`, the leaf at `level` that maps `va` in a
/// user root (N12i)? Not a copy of the kernel's own translation; see
/// [`crate::pte_install::user_may_modify`].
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

/// One shadow step at `level` (N12i): refuse `child` when it is the table
/// the kernel table `kt` links at `vpn`, else the kernel's next table (0 if
/// none). See [`crate::pte_install::shadow_step`].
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

/// Host suites only: is the leaf table that maps `vaddr` hooked into the tree
/// (blank or not)?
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
