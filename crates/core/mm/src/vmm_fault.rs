// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
use super::*;

// COW (AQ9) lives in the sibling module `cow`; its public API is re-exported
// here for the callers that reach it through `vmm::`.
pub use crate::access::Access;
pub use crate::cow::{fork_cow, fork_cow_shared_held, handle_cow_fault, page_addref, page_decref, page_getref};

/// Resolve a fault on a page of a mapping of `space` (`crate::pager`: a first
/// touch, a page the reclaimer has out, a file page), refusing anything in the
/// null guard region (see [`USER_GUARD_LIMIT`]): a jump through a null pointer
/// kills, it never runs on a page of zeros.
///
/// `InvalidArg` (not `NotMapped`) on a guard hit, so the caller can tell
/// "there was nothing to resolve here" from "I refuse to resolve this". An
/// address outside every mapping is `NotMapped`, and the caller kills the task.
/// A word parked by a run break is waited out and answers `Ok` (the access
/// retries).
pub fn handle_demand_fault(space: crate::aspace::SpaceRef, fault_addr: usize) -> KResult<()> {
    demand_fault(space.root(), Some(space), fault_addr)
}

/// What a ring-3 page fault the pagers were asked about came to
/// ([`handle_user_fault`]).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum UserFault {
    /// Resolved here: the access retries.
    Resolved,
    /// Nothing to resolve: a leaf that allows the access maps the page now (a
    /// sibling's install between the access and this, a block promoted
    /// meanwhile). The access retries, as Linux's spurious fault does.
    Spurious,
    /// The page's first touch needs memory the Domain's limit refused (a
    /// chunk of slot words): the task is at its limit, not at a bad pointer.
    QuotaRefused,
    /// Not resolved: the task's own fault.
    No,
}

/// [`handle_demand_fault`] for the trap, which also knows what the `access`
/// was: a fault that lost the race to another install finds the page mapped
/// and is not the task's fault.
///
/// Canary `spurious-fault-canary`: such a fault is the task's, which dies.
pub fn handle_user_fault(space: crate::aspace::SpaceRef, fault_addr: usize, access: Access) -> UserFault {
    match handle_demand_fault(space, fault_addr) {
        Ok(()) => UserFault::Resolved,
        Err(KernelError::QuotaRefused) => UserFault::QuotaRefused,
        Err(_) if !cfg!(feature = "spurious-fault-canary") && access_allowed(space.root(), fault_addr, access) => {
            UserFault::Spurious
        }
        Err(_) => UserFault::No,
    }
}

/// Does the leaf that maps `va` in `pt_phys` now, at any level, allow the user
/// `access` without faulting? A fetch needs an executable leaf: a readable one
/// that is not would fault again on every retry. Its Accessed bit (and Dirty
/// for a write) must be set where the CPU does not set them itself, or the
/// access faults again and is the aging path's to resolve.
fn access_allowed(pt_phys: usize, va: usize, access: Access) -> bool {
    let Some((w, _)) = user_leaf(pt_phys, va) else { return false };
    let p = ARCH.pte_perms(w);
    let hw = ARCH.accessed_in_hardware();
    let write = access == Access::Write;
    let kind = match access {
        Access::Read => p.read,
        Access::Write => p.read && p.write,
        Access::Fetch => p.exec,
    };
    p.user && kind && (hw || p.accessed) && (hw || !write || p.dirty)
}

/// [`handle_demand_fault`] under `pt`, whose records are `space`'s (none: the
/// root has no regions).
pub(super) fn demand_fault(pt: usize, space: Option<crate::aspace::SpaceRef>, fault_addr: usize) -> KResult<()> {
    if in_null_guard(fault_addr) {
        return Err(KernelError::InvalidArg);
    }
    // A word a run break has parked for a moment is no fault to resolve: the
    // page stays mapped, the access retries.
    if wait_out_parked_fault(pt, fault_addr) {
        return Ok(());
    }
    // Canary `demand-region-canary`: the pagers are never asked.
    match space {
        Some(r) if !cfg!(feature = "demand-region-canary") => crate::pager::resolve_fault(r, fault_addr),
        _ => Err(KernelError::NotMapped),
    }
}

/// Page aging's software half, for the user page-fault path: when the CPU
/// does not set the Accessed bit itself ([`Mmu::accessed_in_hardware`] false),
/// a user leaf whose A the aging scan cleared faults on its next access;
/// set A again ([`Mmu::resolve_accessed_fault`]) and report the fault resolved
/// so the access retries. `false` when the CPU keeps A in hardware or `pt` has
/// no user leaf at `fault_addr` with A clear: the fault is something else.
pub fn handle_accessed_fault(pt: usize, fault_addr: usize) -> bool {
    if ARCH.accessed_in_hardware() || !ARCH.resolve_accessed_fault(pt, fault_addr) {
        return false;
    }
    fault_hook();
    true
}

/// Copy kernel page-table entries into a user page table.
///
/// After this call the user PT contains all kernel mappings (code, MMIO)
/// alongside the user-space mappings.  Kernel pages have no USER bit so
/// U-mode code cannot access them directly; they are only reachable in
/// S-mode (trap handler, syscall dispatch).
///
/// This is required so that when an ecall fires while the user PT is active
/// the CPU can still fetch from trap_vector (~0x80200000, VPN[2]=2) and
/// the trap handler can write to UART/MMIO (VPN[2]=0, high VPN[1] slots).
///
/// For VPN[2] entries present only in the kernel PT, the L2 PTE is copied
/// directly.  For VPN[2]=0, where both PTs have an intermediate L1 table,
/// the two tables are merged at L1 level: kernel L1 entries (MMIO) are
/// written into any empty slots in the user L1 table (user code occupies
/// different VPN[1] slots, so there is no collision).
///
/// # Ordering invariant — call this LAST
///
/// This must run **after** every user mapping is installed, never before.
/// On an empty user PT the wholesale branch below fires for *every* kernel
/// L2 slot, so `user_pt.L2[vpn2]` ends up holding a pointer to the kernel's
/// own L1 table — shared, not copied. Userspace links at `0x20_0000` and the
/// kernel maps the CLINT at `0x0200_0000`; both are VPN[2]=0, so a
/// subsequent `map(user_pt, 0x20_0000, ..)` allocates an L0 table *inside the
/// kernel's L1* and installs USER leaves in the kernel page table. Every
/// address space then inherits the previous process's mappings, user pages
/// become visible to (and clobberable by) the kernel, and the next
/// `load_elf` memcpy's over the live `.text` of an already-running process.
/// Mapping first means the user PT owns its own L1 tables and the merge
/// path below — the branch that keeps kernel and user separate — is the one
/// that actually runs. A fork's child gets its anonymous pages' leaves after
/// this (`pager::fork_clone`), into leaf tables the fork's walk built before
/// it (`cow::fork_cow_shared_held`); an allocating walk refuses a table the kernel
/// shares in any case ([`walk_level`]).
///
/// Because the copy grafts kernel-owned tables into `user_pt`, any teardown
/// of that PT must go through [`destroy_user_pagetable`], which knows how to
/// tell the borrowed kernel tables from the user's own.
pub fn copy_kernel_entries_to_user(user_pt: usize) {
    // aarch64: the kernel lives in the OTHER half. `TTBR1_EL1` holds its
    // table and a task's `TTBR0_EL1` cannot reach it, so there are no kernel
    // entries to copy and copying any would hand a task exactly the reach
    // this split exists to remove. What a task's table DOES need is the
    // device windows, because the kernel touches devices while that task is
    // current and device registers live in the low half — mapped
    // `PagePerms::MMIO` (no USER bit), so EL0 still cannot see them.
    if KERNEL_ROOT_SEPARATE {
        let _ = map_recorded_mmio_into(user_pt);
        return;
    }

    {
    // Into the roster only once merged, so a roster walker never sees a
    // half-merged root. A kernel mapping `propagate_kernel_entries` pushed
    // while this merge ran (it bumps `PROPAGATE_GEN` under `PT_META`, after
    // the kernel write) may have been missed by the reads above and the root
    // was not in its roster yet: merge again under the lock, then mark. The
    // caller has installed every user mapping by now, so the roster never
    // names a root the wholesale branch would corrupt.
    let gen = PROPAGATE_GEN.load(Ordering::Acquire);
    let kpt = *KERNEL_PT.lock();
    let _ = merge_kernel_entries(kpt, user_pt, root_level());
    let mut meta = PT_META.lock();
    if PROPAGATE_GEN.load(Ordering::Relaxed) != gen {
        let _ = merge_kernel_entries(kpt, user_pt, root_level());
    }
    if let Some(idx) = meta_find(&meta, user_pt) {
        meta[idx].merged = true;
    }
    }
}

/// Bumped under `PT_META` by every [`propagate_kernel_entries`] (N12g), so a
/// merge that ran outside the lock can tell it may have missed a push.
static PROPAGATE_GEN: AtomicUsize = AtomicUsize::new(0);

/// Push the kernel's current entries into every root of the merged-root
/// roster: a kernel mapping created after task
/// roots exist — a driver's low MMIO in a merge slot, or a kernel-only slot
/// first used late — reaches them. It is the same idempotent merge
/// [`copy_kernel_entries_to_user`] runs: a kernel-only slot the root lacks
/// is linked word for word (the kernel's fixed L1; G as the kernel root has
/// it), a merge-slot L1 entry the root lacks is filled (never G: only
/// kernel-only slots get G, see [`kernel_global_bit`]). Each of those words
/// goes in by CAS from empty ([`crate::pte_install`]): a user `map`
/// racing for the same word is never overwritten. Where the root owns its own
/// L0 table and the kernel has one too (it won that race, or mapped its pages
/// there first), the kernel's leaves are copied into the root's empty words;
/// a word the root uses is left alone (not counted), and a kernel 2 MiB leaf
/// over a root's table cannot be copied. Walks the roster with
/// [`with_merged_roots`], one `PT_META` hold per root (FX8): teardown takes
/// that lock before it frees a root, so each root is live through its merge,
/// and no hold grows with the task count. No allocation, no other lock,
/// nothing that sleeps.
/// Each root that received an entry gets an all-range shootdown (all-ASID
/// form where its ASID is not recorded), after the local all-ASID
/// `flush_tlb_all` the kernel-table paths use.
///
/// Returns `(roots walked, entries written)`, the readback a caller prints.
/// aarch64: `(0, 0)`; its task roots hold device windows replayed from
/// `MMIO_REGIONS` at creation, and none is mapped late (N12h). Every
/// `map_mmio_region` caller an aarch64 boot reaches runs in `kernel_main`
/// before the first task root exists: `boot::early` (UART, GIC), the
/// `map_late_mmio` hook (VirtIO-MMIO), the PCI ECAM window, and the PCI BAR
/// maps of the MSI-X self-test, the SDHCI flush smoke and `virtio::net::
/// init_pci` (all before `net_init` and task creation). Kernel tasks run on
/// `DEVICE_PT`, which `map_mmio_region` writes directly. A future runtime
/// caller needs a push, and two things differ from the riscv64/x86_64 one:
/// the roster is empty here (the aarch64 branch of
/// [`copy_kernel_entries_to_user`] never sets `merged`), and a root that
/// lacks the window's level-1 table needs a new table, so `map_mega` would
/// reach `alloc_table` and `TABLE_HOOK` under `PT_META`. Allocate one table
/// per roster root outside the lock, install inside, retry if
/// `PROPAGATE_GEN` moved, free what was not used. Under
/// canary `kernel-l1-copy` also `(0, 0)`: the property that canary breaks
/// is "a kernel mapping added later reaches every root".
pub fn propagate_kernel_entries() -> (usize, usize) {
    if KERNEL_ROOT_SEPARATE {
        return (0, 0);
    }
    {
    if CANARY_L1_COPY.load(Ordering::Relaxed) {
        return (0, 0);
    }
    let kpt = *KERNEL_PT.lock();
    if kpt == 0 {
        return (0, 0);
    }
    // The bump has its own hold, before the walk's first, and is taken
    // even when the roster is empty: a root that is marked `merged` after
    // it sees the moved generation under `PT_META` and re-merges in
    // `copy_kernel_entries_to_user`; a root marked before it is in the
    // roster when the walk starts and is visited unless it leaves first.
    {
        let _meta = PT_META.lock();
        PROPAGATE_GEN.fetch_add(1, Ordering::Release);
    }
    // One `PT_META` hold per root (the FX7 walk): the root is live
    // through its merge and its shootdown, and the hold no longer grows
    // with the task count.
    let mut written = 0usize;
    let roots = with_merged_roots(|pt| {
        let n = merge_kernel_entries(kpt, pt, root_level());
        if n != 0 {
            written += n;
            ARCH.tlb_shootdown(pt, 0, azos_arch_api::TLB_ALL);
        }
        Ok::<(), core::convert::Infallible>(())
    })
    .unwrap_or_else(|e| match e {});
    if written != 0 {
        ARCH.flush_tlb_all();
    }
    (roots, written)
    }
}

/// Run `f` on every root of the merged-root roster, each under `PT_META`: a
/// root cannot be freed while `f` reads it (teardown leaves the roster under
/// the same lock before its first free). The lock is taken once per root and
/// dropped between roots (FX7), so one hold is one roster scan plus one `f`,
/// whatever the roster's length: under the lock for the whole walk, a ktest
/// checking every root held it 140 us (`LOCK_MAX_HOLD_US` 100) under
/// -icount. A root that enters or leaves the roster between two holds may or
/// may not be visited; every root that is visited is live through its `f`.
/// `f` must not sleep, allocate a page table or take `PT_META`. Stops at the
/// first `Err`; `Ok(roots visited)`.
pub fn with_merged_roots<E>(mut f: impl FnMut(usize) -> Result<(), E>) -> Result<usize, E> {
    let kpt = KERNEL_ROOT.load(Ordering::Relaxed);
    crate::roster::resume_walk(
        MAX_PT_TRACKED,
        || PT_META.lock(),
        |meta, i| meta[i].pt != 0 && meta[i].merged && meta[i].pt != kpt,
        |meta, i| f(meta[i].pt),
    )
}

/// [`copy_kernel_entries_to_user`] at one level: above level 2 (x86_64) a
/// kernel entry the task lacks is copied, one both have is descended; at
/// level 2 the merge below.
#[inline(always)]
fn merge_kernel_entries(kpt: usize, user_pt: usize, level: usize) -> usize {
    if level <= 2 {
        merge_kernel_l2(kpt, user_pt)
    } else {
        merge_kernel_upper(kpt, user_pt, level)
    }
}

#[inline(never)]
fn merge_kernel_upper(kpt: usize, user_pt: usize, level: usize) -> usize {
    let n = if level == root_level() { root_entries() } else { entries_per_table() };
    let mut next = 0usize;
    let mut written = 0usize;
    loop {
        let i = next_valid(kpt, next, n);
        if i >= n { break; }
        next = i + 1;
        let kpte: u64 = unsafe { core::ptr::read_volatile((crate::addr::phys_to_virt(kpt + i * 8)) as *const u64) };
        if !ARCH.pte_is_table(kpte, level) { continue; }
        let slot = pt_word(user_pt, i);
        let mut upte = slot.load(Ordering::Relaxed);
        if !ARCH.pte_is_valid(upte) {
            // By CAS (N12h): the task's own mapper may install a table here
            // at the same moment; the loser adopts the winner's.
            match crate::pte_install::install(slot, upte, kpte) {
                Ok(()) => { written += 1; continue; }
                Err(cur) => upte = cur,
            }
        }
        if ARCH.pte_is_table(upte, level) && ARCH.pte_phys(upte) != ARCH.pte_phys(kpte) {
            written += merge_kernel_entries(ARCH.pte_phys(kpte), ARCH.pte_phys(upte), level - 1);
        }
    }
    written
}

/// The two-level merge: `kpt` and `user_pt` are level-2 tables (the roots on
/// riscv64; on x86_64 the PDPTs one path reaches).
fn merge_kernel_l2(kpt: usize, user_pt: usize) -> usize {
    let mut vpn2_next = 0usize;
    let mut written = 0usize;
    loop {
        let vpn2 = next_valid(kpt, vpn2_next, l2_slots());
        if vpn2 >= l2_slots() { break; }
        vpn2_next = vpn2 + 1;
        let kpte: u64 = unsafe {
            core::ptr::read_volatile((crate::addr::phys_to_virt(kpt + vpn2 * 8)) as *const u64)
        };
        if !ARCH.pte_is_valid(kpte) {
            continue;
        }

        let uslot = pt_word(user_pt, vpn2);
        let mut upte = uslot.load(Ordering::Relaxed);

        if !ARCH.pte_is_valid(upte) {
            // User has no L2 entry here — link the kernel's: the root PTE
            // word for word, so the root shares the kernel's L1 (a
            // kernel-only slot's fixed table, `KERNEL_ONLY_FROM`). By CAS
            // (N12h): if the task's mapper installed its own L1 meanwhile,
            // merge into that one below instead of overwriting it.
            let link = canary_private_l1(kpt, vpn2, kpte);
            match crate::pte_install::install(uslot, upte, link) {
                Ok(()) => { written += 1; continue; }
                Err(cur) => upte = cur,
            }
        }
        if ARCH.pte_is_valid(upte) && !ARCH.pte_is_leaf(kpte, 2) && !ARCH.pte_is_leaf(upte, 2) {
            // Both sides have intermediate L1 tables — merge kernel L1
            // entries into user L1.  Kernel entries fill only empty slots
            // (user mappings are never overwritten).
            let k_l1 = ARCH.pte_phys(kpte);
            let u_l1 = ARCH.pte_phys(upte);
            let mut vpn1_next = 0usize;
            loop {
                let vpn1 = next_valid(k_l1, vpn1_next, entries_per_table());
                if vpn1 >= entries_per_table() { break; }
                vpn1_next = vpn1 + 1;
                let kl1pte: u64 = unsafe {
                    core::ptr::read_volatile((crate::addr::phys_to_virt(k_l1 + vpn1 * 8)) as *const u64)
                };
                if !ARCH.pte_is_valid(kl1pte) {
                    continue;
                }
                let ul1 = pt_word(u_l1, vpn1);
                let mut ul1pte = ul1.load(Ordering::Relaxed);
                if !ARCH.pte_is_valid(ul1pte) {
                    // By CAS (N12h): a user `map` in this 2 MiB block may
                    // install its own L0 table at the same moment. A plain
                    // store here would drop that table and its pages.
                    match crate::pte_install::install(ul1, ul1pte, kl1pte) {
                        Ok(()) => { written += 1; continue; }
                        Err(cur) => ul1pte = cur,
                    }
                }
                // The root owns an L0 table where the kernel has one (it won
                // the race above, or the kernel mapped this block after the
                // root mapped its own pages here): adopt it, copying the
                // kernel's leaves into its empty words. Kernel leaves have no
                // USER bit, so teardown never frees their frames; a word the
                // root uses is left alone.
                if ARCH.pte_is_table(kl1pte, 1) && ARCH.pte_is_table(ul1pte, 1)
                    && ARCH.pte_phys(kl1pte) != ARCH.pte_phys(ul1pte)
                {
                    written += crate::pte_install::fill_empty(
                        table_words(ARCH.pte_phys(ul1pte)),
                        table_words(ARCH.pte_phys(kl1pte)),
                        ARCH.pte_empty(),
                        |w| ARCH.pte_is_valid(w),
                        |w| ARCH.pte_is_leaf(w, 0) && !ARCH.pte_perms(w).user,
                    );
                }
            }
        }
        // Both sides have leaf entries (megapages) — kernel PT owns it, skip.
    }
    written
}
/// Runtime canary `kernel-l1-copy` (ktest `kernel_half_shared_by_every_root`).
static CANARY_L1_COPY: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Arm canary `kernel-l1-copy`: the first kernel-only slot of every root
/// built from now on gets a private copy of the kernel's L1 instead of a
/// link, so a kernel mapping added to that slot later is missing there.
/// It also turns [`propagate_kernel_entries`] off, so a merge-slot entry
/// mapped after a root exists is missing there too (N12g). Teardown and
/// fork skip kernel-only slots, so the copy is leaked, never walked.
pub fn canary_kernel_l1_copy() {
    CANARY_L1_COPY.store(true, Ordering::Relaxed);
}

/// The root PTE [`merge_kernel_l2`] installs for kernel slot `vpn2`: `kpte`
/// itself, or under canary `kernel-l1-copy` a link to a private copy of the
/// first kernel-only slot's L1.
#[inline(always)]
fn canary_private_l1(_kpt: usize, vpn2: usize, kpte: u64) -> u64 {
    if !CANARY_L1_COPY.load(Ordering::Relaxed)
        || root_level() > 2
        || vpn2 != KERNEL_ONLY_FROM.load(Ordering::Relaxed)
        || !ARCH.pte_is_table(kpte, 2)
    {
        return kpte;
    }
    let Ok(copy) = pmm::alloc_page_zone(Zone::PageTable) else { return kpte };
    let src = crate::addr::phys_to_virt(ARCH.pte_phys(kpte)) as *const u64;
    let dst = crate::addr::phys_to_virt(copy.as_usize()) as *mut u64;
    for i in 0..entries_per_table() {
        // SAFETY: both are whole, mapped page-table frames.
        unsafe { crate::pt::pt_set(dst.add(i), core::ptr::read_volatile(src.add(i))) };
    }
    ARCH.pte_make_table(copy.as_usize())
}

/// Is `vpn2` a kernel-only slot of a three-level root ([`KERNEL_ONLY_FROM`])?
/// Teardown and fork never descend into one: its table is the kernel's
/// fixed L1, never the task's to free or copy.
#[inline(always)]
pub(crate) fn kernel_only_slot(vpn2: usize) -> bool {
    root_level() <= 2 && vpn2 >= KERNEL_ONLY_FROM.load(Ordering::Relaxed)
}

/// Why `root`'s kernel half differs from the kernel root's, or `None`
/// (ktest `kernel_half_shared_by_every_root`): [`kernel_leaves_mismatch`],
/// then [`kernel_half_links_mismatch`]. `None` at once where there are no
/// kernel-only slots.
pub fn kernel_half_mismatch(root: usize) -> Option<&'static str> {
    kernel_leaves_mismatch().or_else(|| kernel_half_links_mismatch(root))
}

/// The kernel root's half of [`kernel_half_mismatch`], which no user root
/// changes: no kernel leaf of a merge slot may carry G; with
/// [`kernel_global`] every kernel leaf of a kernel-only slot must, without
/// it none. Reads every kernel level-0 table, so it runs once, not once per
/// root and not under `PT_META` (FX7). `None` where there are no kernel-only
/// slots.
pub fn kernel_leaves_mismatch() -> Option<&'static str> {
    let from = KERNEL_ONLY_FROM.load(Ordering::Relaxed);
    let kpt = KERNEL_ROOT.load(Ordering::Relaxed);
    if from == usize::MAX || kpt == 0 || root_level() > 2 {
        return None;
    }
    let g = ARCH.pte_global_bit();
    // `want_g`: whether every kernel leaf under `l1` must carry G.
    let leaves_ok = |l1: usize, want_g: bool| -> bool {
        for j in 0..entries_per_table() {
            let e = pt_read(l1, j);
            if !ARCH.pte_is_valid(e) { continue; }
            if ARCH.pte_is_leaf(e, 1) {
                if (e & g != 0) != want_g { return false; }
                continue;
            }
            let l0 = ARCH.pte_phys(e);
            for k in 0..entries_per_table() {
                let w = pt_read(l0, k);
                if ARCH.pte_is_valid(w) && ARCH.pte_is_leaf(w, 0) && (w & g != 0) != want_g {
                    return false;
                }
            }
        }
        true
    };
    for vpn2 in 0..l2_slots() {
        let k = pt_read(kpt, vpn2);
        if !ARCH.pte_is_table(k, 2) { continue; }
        if vpn2 >= from {
            if !leaves_ok(ARCH.pte_phys(k), KERNEL_GLOBAL) {
                return Some(if KERNEL_GLOBAL {
                    "a kernel leaf of a kernel-only slot lacks G"
                } else {
                    "a kernel leaf carries G with RV_KERNEL_GLOBAL off"
                });
            }
        } else if !leaves_ok(ARCH.pte_phys(k), false) {
            return Some("a kernel leaf of a merge slot carries G");
        }
    }
    None
}

/// `root`'s half of [`kernel_half_mismatch`]: every kernel-only slot must
/// hold the kernel root's PTE word for word (a link to the same fixed L1);
/// every kernel L1 entry of a merge slot must be in `root`'s own L1, equal,
/// or, where both hold an L0 table there, every kernel leaf of it in the
/// root's L0, equal.
/// Reads the root, its merge-slot L1s and the kernel's: what one
/// [`with_merged_roots`] hold covers per root. `None` where there are no
/// kernel-only slots.
pub fn kernel_half_links_mismatch(root: usize) -> Option<&'static str> {
    let from = KERNEL_ONLY_FROM.load(Ordering::Relaxed);
    let kpt = KERNEL_ROOT.load(Ordering::Relaxed);
    if from == usize::MAX || kpt == 0 || root == 0 || root_level() > 2 {
        return None;
    }
    for vpn2 in 0..l2_slots() {
        let k = pt_read(kpt, vpn2);
        if !ARCH.pte_is_valid(k) { continue; }
        let u = pt_read(root, vpn2);
        if vpn2 >= from {
            if u != k {
                return Some("a kernel-only slot is not the kernel root's PTE (copied, not linked)");
            }
            continue;
        }
        if !ARCH.pte_is_table(k, 2) { continue; }
        if !ARCH.pte_is_table(u, 2) {
            return Some("a merge slot the kernel maps is missing from the root");
        }
        let (k_l1, u_l1) = (ARCH.pte_phys(k), ARCH.pte_phys(u));
        if u_l1 == k_l1 { continue; }
        for j in 0..entries_per_table() {
            let e = pt_read(k_l1, j);
            if !ARCH.pte_is_valid(e) { continue; }
            let w = pt_read(u_l1, j);
            if w == e { continue; }
            // The root owns its own L0 table where the kernel has one (the
            // root mapped its pages in that 2 MiB block first: a Linux image at
            // 0x1_0000 beside the low MMIO): `merge_kernel_l2` adopts it and
            // copies the kernel's leaves in, so each must be there, equal.
            if ARCH.pte_is_table(e, 1) && ARCH.pte_is_table(w, 1) {
                let (k_l0, u_l0) = (ARCH.pte_phys(e), ARCH.pte_phys(w));
                for i in 0..entries_per_table() {
                    let leaf = pt_read(k_l0, i);
                    if ARCH.pte_is_valid(leaf) && pt_read(u_l0, i) != leaf {
                        return Some("a kernel page of a merge slot is missing from the root's own L0");
                    }
                }
                continue;
            }
            return Some("a kernel entry of a merge slot is missing from the root's L1");
        }
    }
    None
}

/// One page-table word, read volatile. `t` must be a live page-table frame
/// and `i` below its entry count.
#[inline(always)]
fn pt_read(t: usize, i: usize) -> u64 {
    // SAFETY: the callers' contract above.
    unsafe { core::ptr::read_volatile(crate::addr::phys_to_virt(t + i * 8) as *const u64) }
}

/// A VA for ktest `kernel_half_shared_by_every_root` to map one low MMIO
/// page at after roots exist (N12g): the first page of the highest 2 MiB
/// block (VPN[1] > 0; user code links in block 0) of a merge slot where the
/// kernel root has an L1 table but no entry, and no roster root owns that L1
/// entry either. Chosen under `PT_META`, so no root enters or leaves the
/// roster mid-scan. `None` with no kernel-only slots, or when every block is
/// taken. Board-neutral: QEMU virt's slot 0 is MMIO and user code, VF2's
/// also holds the user stack.
pub fn free_merge_block() -> Option<usize> {
    let from = KERNEL_ONLY_FROM.load(Ordering::Relaxed);
    let kpt = KERNEL_ROOT.load(Ordering::Relaxed);
    if from == usize::MAX || kpt == 0 || root_level() > 2 {
        return None;
    }
    let rd = |t: usize, i: usize| -> u64 {
        // SAFETY: `t` is a live page-table frame, `i` below its entry count.
        unsafe { core::ptr::read_volatile(crate::addr::phys_to_virt(t + i * 8) as *const u64) }
    };
    let meta = PT_META.lock();
    for vpn2 in 0..from.min(l2_slots()) {
        let k = rd(kpt, vpn2);
        if !ARCH.pte_is_table(k, 2) { continue; }
        let k_l1 = ARCH.pte_phys(k);
        'block: for vpn1 in (1..entries_per_table()).rev() {
            if ARCH.pte_is_valid(rd(k_l1, vpn1)) { continue; }
            for m in meta.iter() {
                if m.pt == 0 || !m.merged || m.pt == kpt { continue; }
                let u = rd(m.pt, vpn2);
                if !ARCH.pte_is_table(u, 2) { continue 'block; }
                let u_l1 = ARCH.pte_phys(u);
                if u_l1 != k_l1 && ARCH.pte_is_valid(rd(u_l1, vpn1)) { continue 'block; }
            }
            return Some((vpn2 << L2_SHIFT) | (vpn1 << L1_SHIFT));
        }
    }
    None
}

/// The kernel's L1 table for VPN[2] slot `vpn2` of the kernel level-2 table
/// `kpt` ([`for_each_user_l2`]'s `kernel_l2`), if it has one.
///
/// Returns `None` when the kernel has no entry there, or when the entry is a
/// gigapage leaf (no L1 table to speak of). Used by the teardown and COW
/// walkers to recognise a table that is *borrowed* from the kernel PT rather
/// than owned by the user PT they are traversing.
#[inline(never)]
pub(crate) fn kernel_l1_in(kpt: usize, vpn2: usize) -> Option<usize> {
    if kpt == 0 || vpn2 >= entries_per_table() { return None; }
    let kpte: u64 = unsafe { core::ptr::read_volatile((crate::addr::phys_to_virt(kpt + vpn2 * 8)) as *const u64) };
    if ARCH.pte_is_valid(kpte) && !ARCH.pte_is_leaf(kpte, 2) { Some(ARCH.pte_phys(kpte)) } else { None }
}

/// Check, without writing anything, whether [`copy_kernel_entries_to_user`]
/// would be able to install *every* kernel mapping into `user_pt`.
///
/// The merge only fills empty slots — it never overwrites a user mapping. That
/// is the right precedence for memory safety, but it means a user layout that
/// happens to occupy a VPN[2] (or VPN[2]/VPN[1]) slot the kernel also needs
/// silently *loses* the kernel entry. The failure is not a fault at load time:
/// the process starts, runs, and then the first timer interrupt or `kprintln`
/// taken while its SATP is live faults in S-mode on a CLINT/UART address the
/// kernel believes is identity-mapped. On a robot that is a hang with the
/// actuators still energised.
///
/// So exec refuses the image instead. Returns `None` when everything fits, or
/// `Some((vpn2, vpn1))` naming the first slot that collides (`vpn1 ==
/// entries_per_table()` means the collision is at L2 itself). Call it *before*
/// `copy_kernel_entries_to_user` so the rejection path still sees a page table
/// that contains nothing but user-owned tables.
///
/// Note for platforms whose RAM base is 0 (K1: `RAM_BASE = 0x0000_0000`): the
/// kernel identity-maps a megapage over the very VA range userspace links at
/// (`0x20_0000`), so this predicate fires and exec fails. That is intentional and
/// strictly better than today's behaviour there — see the report on the K1 VA
/// layout; fixing it needs a user-image relocation, not a change here.
/// Is `vaddr` mapped in the KERNEL's own page table?
///
/// The question a ring-3 memory syscall has to answer before it walks a user
/// page table, and the reason it cannot be answered with a constant.
///
/// Every user page table carries the kernel's mappings, merged in at exec and
/// fork by [`copy_kernel_entries_to_user`]. That merge copies the kernel's
/// PTE, and a non-leaf PTE is a POINTER to the kernel's next-level table -- so
/// the user's page table does not hold a COPY of the kernel's mappings, it
/// holds the kernel's actual tables. A walk down a user page table to any
/// address in the shared region arrives at the kernel's own L0 entry, and a
/// write there is a write to the kernel's page table.
///
/// A VA ceiling cannot express this. `USER_VA_TOP` is 2 GiB and every MMIO
/// window this OS maps -- CLINT at 32 MiB, PLIC at 192 MiB, UART at 256 MiB --
/// sits below it, so a ceiling check waves all of them through. Nor can a
/// floor: which addresses the kernel maps is a per-board fact, and a constant
/// tracking it would be one board port away from being wrong in the direction
/// that loses the console.
///
/// So ask the page table. It is the same source of truth that made the mapping,
/// it cannot drift from the board, and a new MMIO window is protected the
/// moment it is mapped rather than the moment someone remembers this function.
pub fn va_is_kernel_mapped(vaddr: usize) -> bool {
    let kpt = *KERNEL_PT.lock();
    if kpt == 0 {
        // No kernel page table yet means no MMU, and nothing to protect from a
        // walk that cannot happen. Reporting "mapped" here would refuse every
        // memory syscall before `vmm::init`.
        return false;
    }
    translate(kpt, vaddr).is_some()
}

/// The lowest address at or above `brk` from which a heap can grow to the end
/// of `brk`'s 2 MiB block without meeting a page the kernel has mapped.
///
/// A user image that ends below a low device page (riscv64 QEMU `virt`: the
/// `sifive_test` finisher at 0x100000 and the goldfish RTC at 0x101000, both
/// identity-mapped in every address space because the kernel reaches them
/// under a task's root) must not start its heap in front of it: `brk` and
/// `mmap` grow upward from the break and the first page that is the kernel's
/// stops them, a megabyte-sized heap fell 43 pages short. The break starts
/// past the last such page of the block instead; the pages in between stay
/// unmapped address space. A native image links above that block (its target
/// spec's image base, 0x20_0000: sdk/targets); a static Linux image linked at
/// 0x1_0000 (lld's riscv64 default) ends below them.
///
/// Only the block `brk` is in is scanned (a page per step, at most 512 at a
/// 4 KiB base): the device windows of a board sit in blocks of their own,
/// far above the heap's ceiling (`USER_LOW_MAX`), except for these low pages.
pub fn heap_floor(brk: usize) -> usize {
    let kpt = *KERNEL_PT.lock();
    if kpt == 0 {
        return brk;
    }
    const BLOCK: usize = 2 * 1024 * 1024;
    let end = (brk / BLOCK + 1) * BLOCK;
    let mut floor = brk;
    let mut va = brk & !(PAGE_SIZE - 1);
    while va < end {
        if translate(kpt, va).is_some() {
            floor = va + PAGE_SIZE;
        }
        va += PAGE_SIZE;
    }
    floor
}

pub fn kernel_entry_collision(user_pt: usize) -> Option<(usize, usize)> {
    // aarch64 above a 4 KiB granule: the kernel's own table is in TTBR1 and a
    // task's table receives no kernel entries, only the device windows, page
    // by page (`map_recorded_mmio_into`). The slot comparison below would
    // then report the device windows' level-1 slot — 512 MiB at 64 KiB,
    // which also holds the ring-3 image at 0x20_0000 — although nothing is
    // shared. What must not collide is a user page with a device page.
    if KERNEL_ROOT_SEPARATE && MEGA_SIZE != 2 * 1024 * 1024 {
        return mmio_page_collision(user_pt);
    }
    let kpt = *KERNEL_PT.lock();
    if kpt == 0 { return None; }
    kernel_collision_at(kpt, user_pt, root_level())
}

#[inline(always)]
fn kernel_collision_at(kpt: usize, user_pt: usize, level: usize) -> Option<(usize, usize)> {
    if level <= 2 {
        kernel_collision_l2(kpt, user_pt)
    } else {
        kernel_collision_upper(kpt, user_pt, level)
    }
}

/// Above level 2 (x86_64): a kernel entry the task lacks is copied whole by
/// the merge; one both have as different tables is compared one level down.
#[inline(never)]
fn kernel_collision_upper(kpt: usize, user_pt: usize, level: usize) -> Option<(usize, usize)> {
    let n = if level == root_level() { root_entries() } else { entries_per_table() };
    let mut next = 0usize;
    loop {
        let i = next_valid(kpt, next, n);
        if i >= n { break; }
        next = i + 1;
        let kpte: u64 = unsafe { core::ptr::read_volatile((crate::addr::phys_to_virt(kpt + i * 8)) as *const u64) };
        if !ARCH.pte_is_table(kpte, level) { continue; }
        let upte: u64 = unsafe { core::ptr::read_volatile((crate::addr::phys_to_virt(user_pt + i * 8)) as *const u64) };
        if !ARCH.pte_is_valid(upte) { continue; }
        if !ARCH.pte_is_table(upte, level) { return Some((i, entries_per_table())); }
        if ARCH.pte_phys(upte) == ARCH.pte_phys(kpte) { continue; }
        if let Some(c) = kernel_collision_at(ARCH.pte_phys(kpte), ARCH.pte_phys(upte), level - 1) {
            return Some(c);
        }
    }
    None
}

fn kernel_collision_l2(kpt: usize, user_pt: usize) -> Option<(usize, usize)> {
    let mut vpn2_next = 0usize;
    loop {
        let vpn2 = next_valid(kpt, vpn2_next, l2_slots());
        if vpn2 >= l2_slots() { break; }
        vpn2_next = vpn2 + 1;
        let kpte: u64 = unsafe {
            core::ptr::read_volatile((crate::addr::phys_to_virt(kpt + vpn2 * 8)) as *const u64)
        };
        if !ARCH.pte_is_valid(kpte) { continue; }

        let upte: u64 = unsafe {
            core::ptr::read_volatile((crate::addr::phys_to_virt(user_pt + vpn2 * 8)) as *const u64)
        };
        if !ARCH.pte_is_valid(upte) {
            continue; // wholesale copy will install it
        }
        if ARCH.pte_is_leaf(kpte, 2) || ARCH.pte_is_leaf(upte, 2) {
            // A gigapage on either side cannot be merged — the kernel entry
            // would be dropped entirely.
            return Some((vpn2, entries_per_table()));
        }

        let k_l1 = ARCH.pte_phys(kpte);
        let u_l1 = ARCH.pte_phys(upte);
        let mut vpn1_next = 0usize;
        loop {
            let vpn1 = next_valid(k_l1, vpn1_next, entries_per_table());
            if vpn1 >= entries_per_table() { break; }
            vpn1_next = vpn1 + 1;
            let kl1: u64 = unsafe {
                core::ptr::read_volatile((crate::addr::phys_to_virt(k_l1 + vpn1 * 8)) as *const u64)
            };
            if !ARCH.pte_is_valid(kl1) { continue; }
            let ul1: u64 = unsafe {
                core::ptr::read_volatile((crate::addr::phys_to_virt(u_l1 + vpn1 * 8)) as *const u64)
            };
            if !ARCH.pte_is_valid(ul1) { continue; }
            // Both hold an L0 table in this 2 MiB block (a Linux image at
            // 0x1_0000 beside a low MMIO page the kernel mapped, e.g. the
            // goldfish RTC at 0x101000): `merge_kernel_l2` adopts the
            // user's table and copies the kernel's leaves into its empty
            // words, so only a word both use is lost.
            if ARCH.pte_is_table(kl1, 1) && ARCH.pte_is_table(ul1, 1) {
                let (k_l0, u_l0) = (ARCH.pte_phys(kl1), ARCH.pte_phys(ul1));
                let lost = (0..entries_per_table()).any(|i| {
                    let rd = |t: usize| -> u64 {
                        // SAFETY: a live page-table frame, `i` below its entry count.
                        unsafe { core::ptr::read_volatile(crate::addr::phys_to_virt(t + i * 8) as *const u64) }
                    };
                    ARCH.pte_is_valid(rd(k_l0)) && ARCH.pte_is_valid(rd(u_l0))
                });
                if !lost { continue; }
            }
            return Some((vpn2, vpn1));
        }
    }
    None
}

/// Page-table teardowns [`destroy_user_pagetable`] refused because
/// a hart still translated through the root. Zero on a correct kernel: every
/// path that frees a lived table first moves every hart off it.
pub static LIVE_ROOT_REFUSALS: core::sync::atomic::AtomicU32 =
    core::sync::atomic::AtomicU32::new(0);
