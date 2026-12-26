// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
use super::*;

pub use crate::access::Access;
pub use crate::cow::{handle_cow_fault, page_addref, page_decref, page_getref};
#[cfg(any(test, feature = "ktest", feature = "personality-linux", feature = "personality-foreign"))]
pub use crate::cow::{fork_cow, fork_cow_shared_held};

/// A null-guard hit is `InvalidArg`, not `NotMapped`. Outside every mapping is `NotMapped`. A parked word is waited out and answers `Ok`.
pub fn handle_demand_fault(space: crate::aspace::SpaceRef, fault_addr: usize) -> KResult<()> {
    demand_fault(space.root(), Some(space), fault_addr)
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum UserFault {
    Resolved,
    /// A leaf that allows the access is there now. The access retries.
    Spurious,
    /// The access is good and there is no free frame for it.
    OutOfMemory,
    /// The access is good and its page did not stay in the cache long enough to be mapped. No frame is missing.
    Busy,
    /// The access is good and the Domain's own limit refused the page table it needs. The machine may have memory free.
    OverLimit,
    No,
}

/// A fault that lost the race to another install finds the page mapped and is not the task's fault.
///
/// Canary `spurious-fault-canary`: such a fault is the task's, which dies.
pub fn handle_user_fault(space: crate::aspace::SpaceRef, fault_addr: usize, access: Access) -> UserFault {
    match handle_demand_fault(space, fault_addr) {
        Ok(()) => UserFault::Resolved,
        Err(_) if !cfg!(feature = "spurious-fault-canary") && access_allowed(space.root(), fault_addr, access) => {
            UserFault::Spurious
        }
        Err(KernelError::OutOfMemory) => UserFault::OutOfMemory,
        Err(KernelError::Busy) => UserFault::Busy,
        Err(KernelError::Quota) => UserFault::OverLimit,
        Err(_) => UserFault::No,
    }
}

/// A fetch needs an executable leaf. Where the CPU does not set Accessed and Dirty, a clear bit faults again and is the aging path's.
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
    // A leaf the write-back cleaned, where the handler keeps the state, is that handler's fault, not one that is over by now.
    let cleaned = write && ARCH.dirty_by_fault() && ARCH.pte_hw_dirty(w) == Some(false);
    p.user && kind && !cleaned && (hw || p.accessed) && (hw || !write || p.dirty)
}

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

/// `false` when the CPU keeps Accessed in hardware, or no user leaf here has it clear.
pub fn handle_accessed_fault(pt: usize, fault_addr: usize) -> bool {
    !ARCH.accessed_in_hardware() && set_leaf_state(|| ARCH.resolve_accessed_fault(pt, fault_addr))
}

/// `resolve` walks to a leaf and swaps its word with no lock of the space, so it is one read section.
fn set_leaf_state(resolve: impl FnOnce() -> bool) -> bool {
    let set = crate::uaccess::walking(resolve);
    if set {
        fault_hook();
    }
    set
}

/// A store to a user leaf the write-back cleaned, where the CPU keeps no dirty state ([`Mmu::dirty_by_fault`]): its state is set and the store retries. `false` for a COW share, a read-only leaf, a leaf already dirty (another hart's stale entry, which the caller's spurious check answers) and any other fault.
pub fn handle_dirty_fault(pt: usize, fault_addr: usize) -> bool {
    ARCH.dirty_by_fault() && set_leaf_state(|| ARCH.resolve_dirty_fault(pt, fault_addr))
}

/// After every user mapping. On an empty user PT the wholesale branch shares the kernel L1. Userspace at `0x20_0000` and the CLINT at `0x0200_0000` are both VPN[2]=0, so a later `map` installs USER leaves in the kernel page table. Teardown goes through [`destroy_user_pagetable`].
pub fn copy_kernel_entries_to_user(user_pt: usize) {
    // aarch64: `TTBR1_EL1` holds the kernel and a task's `TTBR0_EL1` cannot reach it. Copying kernel entries would hand a task that reach. Device windows stay, mapped `PagePerms::MMIO` (no USER bit).
    if KERNEL_ROOT_SEPARATE {
        let _ = map_recorded_mmio_into(user_pt);
        return;
    }

    {
    // Into the roster only once merged, so a walker never sees a half-merged root.
    // A push that bumped `PROPAGATE_GEN` under `PT_META` during the merge may have been missed. Merge again, then mark. Every user mapping is already installed, so the roster never names a root the wholesale branch would corrupt.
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

/// Bumped under `PT_META` by every `propagate_kernel_entries`, so a merge outside the lock can tell it may have missed a push.
static PROPAGATE_GEN: AtomicUsize = AtomicUsize::new(0);

/// One `PT_META` hold per root. Teardown takes that lock before it frees a root. Words go in by CAS from empty. `(roots walked, entries written)`. aarch64 is `(0, 0)`: task roots replay device windows at creation and the roster stays empty.
///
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
    // Its own hold, before the walk's, even on an empty roster. A root marked `merged` after this sees the new generation and re-merges. One marked before is in the roster when the walk starts.
    {
        let _meta = PT_META.lock();
        PROPAGATE_GEN.fetch_add(1, Ordering::Release);
    }
    // One `PT_META` hold per root. The root stays live through its merge and its shootdown, and the hold no longer grows with the task count.
    let mut written = 0usize;
    let roots = with_merged_roots(|pt| {
        let n = merge_kernel_entries(kpt, pt, root_level());
        if n != 0 {
            written += n;
            crate::shoot::space(pt, 0, azos_arch_api::TLB_ALL);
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

/// One `PT_META` hold per root. A walk that held the lock the whole time exceeded `LOCK_MAX_HOLD_US`. `f` must not sleep, allocate a page table, or take `PT_META`.
pub fn with_merged_roots<E>(mut f: impl FnMut(usize) -> Result<(), E>) -> Result<usize, E> {
    let kpt = KERNEL_ROOT.load(Ordering::Relaxed);
    crate::roster::resume_walk(
        MAX_PT_TRACKED,
        || PT_META.lock(),
        |meta, i| meta[i].pt != 0 && meta[i].merged && meta[i].pt != kpt,
        |meta, i| f(meta[i].pt),
    )
}

/// Above level 2 (x86_64) a kernel entry the task lacks is copied, and one both have is descended. At level 2, the merge below.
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
        let kpte: u64 = pt_read(kpt, i);
        if !ARCH.pte_is_table(kpte, level) { continue; }
        let slot = pt_word(user_pt, i);
        let mut upte = slot.load(Ordering::Relaxed);
        if !ARCH.pte_is_valid(upte) {
            // CAS: the task's mapper may install a table here at the same moment. The loser adopts the winner's.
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

/// Level-2 tables: the roots on riscv64, the PDPTs one path reaches on x86_64.
fn merge_kernel_l2(kpt: usize, user_pt: usize) -> usize {
    let mut vpn2_next = 0usize;
    let mut written = 0usize;
    loop {
        let vpn2 = next_valid(kpt, vpn2_next, l2_slots());
        if vpn2 >= l2_slots() { break; }
        vpn2_next = vpn2 + 1;
        let kpte: u64 = pt_read(kpt, vpn2);
        if !ARCH.pte_is_valid(kpte) {
            continue;
        }

        let uslot = pt_word(user_pt, vpn2);
        let mut upte = uslot.load(Ordering::Relaxed);

        if !ARCH.pte_is_valid(upte) {
            // The root PTE word for word, so the root shares the kernel's L1 (`KERNEL_ONLY_FROM`).
            // CAS: if the task's mapper installed its own L1 meanwhile, merge into that one below.
            let link = canary_private_l1(kpt, vpn2, kpte);
            match crate::pte_install::install(uslot, upte, link) {
                Ok(()) => { written += 1; continue; }
                Err(cur) => upte = cur,
            }
        }
        if ARCH.pte_is_valid(upte) && !ARCH.pte_is_leaf(kpte, 2) && !ARCH.pte_is_leaf(upte, 2) {
            // Kernel entries fill only empty slots. A user mapping stays.
            let k_l1 = ARCH.pte_phys(kpte);
            let u_l1 = ARCH.pte_phys(upte);
            let mut vpn1_next = 0usize;
            loop {
                let vpn1 = next_valid(k_l1, vpn1_next, entries_per_table());
                if vpn1 >= entries_per_table() { break; }
                vpn1_next = vpn1 + 1;
                let kl1pte: u64 = pt_read(k_l1, vpn1);
                if !ARCH.pte_is_valid(kl1pte) {
                    continue;
                }
                let ul1 = pt_word(u_l1, vpn1);
                let mut ul1pte = ul1.load(Ordering::Relaxed);
                if !ARCH.pte_is_valid(ul1pte) {
                    // CAS: a user `map` in this 2 MiB block may install its own L0 at the same moment. A plain store would drop that table and its pages.
                    match crate::pte_install::install(ul1, ul1pte, kl1pte) {
                        Ok(()) => { written += 1; continue; }
                        Err(cur) => ul1pte = cur,
                    }
                }
                // The root owns an L0 where the kernel has one. Copy the kernel's leaves into its empty words.
                // Kernel leaves have no USER bit, so teardown never frees their frames. A word the root uses stays.
                if ARCH.pte_is_table(kl1pte, 1) && ARCH.pte_is_table(ul1pte, 1)
                    && ARCH.pte_phys(kl1pte) != ARCH.pte_phys(ul1pte)
                {
                    // The root's table may be a promotion's to free since the read above: read again in the section that holds it.
                    written += crate::uaccess::walking(|| {
                        let now = l1_peek(ul1);
                        if !ARCH.pte_is_table(now, 1) {
                            return 0;
                        }
                        crate::pte_install::fill_empty(
                            table_words(ARCH.pte_phys(now)),
                            table_words(ARCH.pte_phys(kl1pte)),
                            ARCH.pte_empty(),
                            |w| ARCH.pte_is_valid(w),
                            |w| ARCH.pte_is_leaf(w, 0) && !ARCH.pte_perms(w).user,
                        )
                    });
                }
            }
        }
        // Both sides are megapage leaves. The kernel PT owns the slot.
    }
    written
}
/// Runtime canary `kernel-l1-copy` (ktest `kernel_half_shared_by_every_root`).
static CANARY_L1_COPY: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Arm canary `kernel-l1-copy`: the first kernel-only slot of every root gets a private L1, so a later kernel mapping there is missing. Propagation stays off, so a later merge-slot entry is missing too. Teardown and fork skip the slot, so the copy is leaked, never walked.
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
    for i in 0..entries_per_table() {
        crate::pt::pt_store(pt_word(copy.as_usize(), i), pt_read(ARCH.pte_phys(kpte), i), Ordering::Relaxed);
    }
    ARCH.pte_make_table(copy.as_usize())
}

/// Teardown and fork never descend into one: its table is the kernel's fixed L1.
#[inline(always)]
pub(crate) fn kernel_only_slot(vpn2: usize) -> bool {
    root_level() <= 2 && vpn2 >= KERNEL_ONLY_FROM.load(Ordering::Relaxed)
}

/// ktest `kernel_half_shared_by_every_root`. `None` where there are no kernel-only slots.
pub fn kernel_half_mismatch(root: usize) -> Option<&'static str> {
    kernel_leaves_mismatch().or_else(|| kernel_half_links_mismatch(root))
}

/// No kernel leaf of a merge slot may carry G. With `kernel_global`, every kernel leaf of a kernel-only slot must. Without it, none.
/// Reads every kernel level-0 table, so once, and not under `PT_META`. `None` where there are no kernel-only slots.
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

/// Every kernel-only slot holds the kernel root's PTE word for word. Every kernel leaf of a merge slot is in the root's own table, equal.
/// One `with_merged_roots` hold covers this read. `None` where there are no kernel-only slots.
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
            // A Linux image at 0x1_0000 beside the low MMIO. `merge_kernel_l2` copies the kernel's leaves in, so each must be there, equal.
            if ARCH.pte_is_table(e, 1) && ARCH.pte_is_table(w, 1) {
                let (k_l0, u_l0) = (ARCH.pte_phys(e), ARCH.pte_phys(w));
                // A slot that changed is a block of the task's own by now.
                let missing = crate::uaccess::walking(|| {
                    pt_read(u_l1, j) == w && (0..entries_per_table()).any(|i| {
                        let leaf = pt_read(k_l0, i);
                        ARCH.pte_is_valid(leaf) && pt_read(u_l0, i) != leaf
                    })
                });
                if missing {
                    return Some("a kernel page of a merge slot is missing from the root's own L0");
                }
                continue;
            }
            return Some("a kernel entry of a merge slot is missing from the root's L1");
        }
    }
    None
}

/// The first page of the highest empty 2 MiB block (VPN[1] > 0) of a merge slot, chosen under `PT_META`.
/// `None` with no kernel-only slots, or when every block is taken. QEMU virt's slot 0 is MMIO and user code. VF2's also holds the user stack.
pub fn free_merge_block() -> Option<usize> {
    let from = KERNEL_ONLY_FROM.load(Ordering::Relaxed);
    let kpt = KERNEL_ROOT.load(Ordering::Relaxed);
    if from == usize::MAX || kpt == 0 || root_level() > 2 {
        return None;
    }
    let meta = PT_META.lock();
    for vpn2 in 0..from.min(l2_slots()) {
        let k = pt_read(kpt, vpn2);
        if !ARCH.pte_is_table(k, 2) { continue; }
        let k_l1 = ARCH.pte_phys(k);
        'block: for vpn1 in (1..entries_per_table()).rev() {
            if ARCH.pte_is_valid(pt_read(k_l1, vpn1)) { continue; }
            for m in meta.iter() {
                if m.pt == 0 || !m.merged || m.pt == kpt { continue; }
                let u = pt_read(m.pt, vpn2);
                if !ARCH.pte_is_table(u, 2) { continue 'block; }
                let u_l1 = ARCH.pte_phys(u);
                if u_l1 != k_l1 && ARCH.pte_is_valid(pt_read(u_l1, vpn1)) { continue 'block; }
            }
            return Some((vpn2 << L2_SHIFT) | (vpn1 << L1_SHIFT));
        }
    }
    None
}

/// `None` when the kernel has no entry there, or the entry is a gigapage. Teardown and COW treat the table as the kernel's.
#[inline(never)]
#[cfg(any(test, feature = "ktest", feature = "personality-linux", feature = "personality-foreign"))]
pub(crate) fn kernel_l1_in(kpt: usize, vpn2: usize) -> Option<usize> {
    if kpt == 0 || vpn2 >= entries_per_table() { return None; }
    let kpte: u64 = pt_read(kpt, vpn2);
    if ARCH.pte_is_valid(kpte) && !ARCH.pte_is_leaf(kpte, 2) { Some(ARCH.pte_phys(kpte)) } else { None }
}

/// A user page table holds the kernel's own tables. A write in the shared region lands on the kernel's L0. CLINT at 32 MiB, PLIC at 192 MiB and UART at 256 MiB all sit under `USER_VA_TOP`.
pub fn va_is_kernel_mapped(vaddr: usize) -> bool {
    let kpt = *KERNEL_PT.lock();
    if kpt == 0 {
        // No kernel page table yet means no MMU. Reporting mapped would refuse every memory syscall before `vmm::init`.
        return false;
    }
    translate(kpt, vaddr).is_some()
}

/// The lowest address at or above `brk` that can grow to the end of its 2 MiB block without meeting a kernel page.
/// riscv64 QEMU `virt` identity-maps the `sifive_test` finisher at 0x100000 and the goldfish RTC at 0x101000. A heap in front of them stops 43 pages short.
/// A native image links at 0x20_0000. A static Linux image at 0x1_0000 ends below them. Only this block is scanned.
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
    // aarch64 above a 4 KiB granule: the kernel table is TTBR1, and a task table gets device windows page by page. That level-1 slot is 512 MiB at 64 KiB and also holds the image at 0x20_0000.
    // What must not collide is a user page with a device page.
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

/// Above level 2 (x86_64) a kernel entry the task lacks is copied whole. Different tables are compared one level down.
#[inline(never)]
fn kernel_collision_upper(kpt: usize, user_pt: usize, level: usize) -> Option<(usize, usize)> {
    let n = if level == root_level() { root_entries() } else { entries_per_table() };
    let mut next = 0usize;
    loop {
        let i = next_valid(kpt, next, n);
        if i >= n { break; }
        next = i + 1;
        let kpte: u64 = pt_read(kpt, i);
        if !ARCH.pte_is_table(kpte, level) { continue; }
        let upte: u64 = pt_read(user_pt, i);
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
        let kpte: u64 = pt_read(kpt, vpn2);
        if !ARCH.pte_is_valid(kpte) { continue; }

        let upte: u64 = pt_read(user_pt, vpn2);
        if !ARCH.pte_is_valid(upte) {
            continue;
        }
        if ARCH.pte_is_leaf(kpte, 2) || ARCH.pte_is_leaf(upte, 2) {
            // A gigapage on either side cannot be merged. The kernel entry would be dropped entirely.
            return Some((vpn2, entries_per_table()));
        }

        let k_l1 = ARCH.pte_phys(kpte);
        let u_l1 = ARCH.pte_phys(upte);
        let mut vpn1_next = 0usize;
        loop {
            let vpn1 = next_valid(k_l1, vpn1_next, entries_per_table());
            if vpn1 >= entries_per_table() { break; }
            vpn1_next = vpn1 + 1;
            let kl1: u64 = pt_read(k_l1, vpn1);
            if !ARCH.pte_is_valid(kl1) { continue; }
            let ul1: u64 = pt_read(u_l1, vpn1);
            if !ARCH.pte_is_valid(ul1) { continue; }
            // Both hold an L0 in this 2 MiB block (a Linux image at 0x1_0000 beside low MMIO, e.g. the goldfish RTC at 0x101000). Only a word both use is lost.
            if ARCH.pte_is_table(kl1, 1) && ARCH.pte_is_table(ul1, 1) {
                let (k_l0, u_l0) = (ARCH.pte_phys(kl1), ARCH.pte_phys(ul1));
                let lost = (0..entries_per_table()).any(|i| {
                    ARCH.pte_is_valid(pt_read(k_l0, i)) && ARCH.pte_is_valid(pt_read(u_l0, i))
                });
                if !lost { continue; }
            }
            return Some((vpn2, vpn1));
        }
    }
    None
}

/// Teardowns `destroy_user_pagetable` refused because a hart still translated through the root. Zero when every free moves the harts off first.
pub static LIVE_ROOT_REFUSALS: core::sync::atomic::AtomicU32 =
    core::sync::atomic::AtomicU32::new(0);
