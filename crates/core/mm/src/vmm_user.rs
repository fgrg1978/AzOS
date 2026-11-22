// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
use super::*;

/// Is the frame behind this user leaf the task's own?
///
/// No `USER` bit: never ours (several checks keep a kernel leaf from arriving;
/// dropping one makes this arm the backstop). Frames another owner holds have
/// no count; callers clear those first. The riscv64 sigreturn trampoline is
/// the kernel's page. `page_decref` refuses a page another task still holds.
fn user_leaf_is_task_owned(l0: u64, tramp_phys: usize) -> bool {
    if !ARCH.pte_perms(l0).user { return false; }
    let phys = ARCH.pte_phys(l0);
    if tramp_phys != 0 && phys == tramp_phys { return false; }
    crate::cow::page_decref(phys)
}

/// Unmap one user page and free its frame if the task owns it.
/// `page_decref` runs once inside [`user_leaf_is_task_owned`]; a second call
/// would drop a shared COW page. The shootdown is before the free.
pub fn unmap_user_and_free(pt_phys: usize, vaddr: usize) -> bool {
    // A page of a promoted block: split it first (`false` if it stays whole).
    if !split_user_mega(pt_phys, vaddr) {
        return false;
    }
    match take_user_leaf(pt_phys, vaddr, true) {
        None => false,
        Some(owned) => {
            // Shoot down BEFORE the free: another hart must not read a frame
            // the allocator may already have reissued.
            user_shootdown(pt_phys, vaddr & !(PAGE_SIZE - 1), PAGE_SIZE);
            if owned != 0 {
                let _ = pmm::free_page(PhysAddr::new(owned));
                return true;
            }
            false
        }
    }
}

/// Pages cleared per shootdown by [`unmap_user_range_and_free`] when the
/// frames waiting for it are held on the stack (8 B each).
pub const UNMAP_BATCH_PAGES: usize = 32;

/// The same when they are held on a page of their own.
pub const UNMAP_GATHER_PAGES: usize = PAGE_SIZE / core::mem::size_of::<usize>();

/// [`unmap_user_and_free`] over `[start, end)`: clear a batch, shoot it down,
/// then free. Past [`UNMAP_BATCH_PAGES`] the frames sit on a borrowed page.
/// Returns frames released.
pub fn unmap_user_range_and_free(pt_phys: usize, start: usize, end: usize) -> u32 {
    unmap_user_range(pt_phys, start, end, true)
}

/// [`unmap_user_range_and_free`] for a range of frames another owner holds (a
/// shared object, a shared file, a physical range): the leaves go, the
/// shootdown completes, and no frame is freed. A level-1 leaf in the range (a
/// locked row's region) goes too.
pub fn unmap_user_range_keep(pt_phys: usize, start: usize, end: usize) {
    unmap_user_range(pt_phys, start, end, false);
}

/// Clear the 4 KiB user leaf at `va`, freeing nothing and shooting nothing
/// down: the caller does ([`shootdown_user_range`]) before the frame is reused.
/// A contiguous-run member splits the run here; on aarch64 without FEAT_BBM
/// level 2 that split's shootdown is a broadcast with no IPI.
/// [`LeafClear::Refused`]: a block, a kernel table, or a copied kernel translation.
pub fn clear_user_leaf_unflushed(pt_phys: usize, va: usize) -> LeafClear {
    let va = va & !(PAGE_SIZE - 1);
    match take_leaf0(pt_phys, va, false, true) {
        Took::Absent => LeafClear::Absent,
        Took::Refused => LeafClear::Refused,
        Took::Cleared { split: Some((first, pages)), .. } => LeafClear::Cleared { va: first, pages },
        Took::Cleared { split: None, .. } => LeafClear::Cleared { va, pages: 1 },
    }
}

/// Shoot `[va, va + len)` of the table rooted at `root` down on every hart that
/// may hold it, then wait out the user-copy sections that may have walked it:
/// the second half of [`clear_user_leaf_unflushed`].
pub fn shootdown_user_range(root: usize, va: usize, len: usize) {
    let _ = user_shootdown(root, va, len);
}

fn unmap_user_range(pt_phys: usize, start: usize, end: usize, free: bool) -> u32 {
    // Promoted blocks (Kconfig `MM_THP_RESV`) first: a whole one is freed
    // here, a partly covered one is split for the loop below. A locked row's
    // region is cleared whole, and never freed.
    let mut freed: u32 = 0;
    if free {
        freed = release_megas(pt_phys, start, end);
    } else {
        clear_user_megas(pt_phys, start, end);
    }
    let mut va = start & !(PAGE_SIZE - 1);
    let span = end.saturating_sub(va).div_ceil(PAGE_SIZE);
    let ceiling = azos_limits::TLB_FLUSH_CEILING_PAGES as usize;
    // `unmap-stack-batch-canary`: never borrowed, a shootdown per 32 pages.
    let gather = if span > UNMAP_BATCH_PAGES && !cfg!(feature = "unmap-stack-batch-canary") {
        pmm::alloc_page().ok()
    } else {
        None
    };
    let mut on_stack = [0usize; UNMAP_BATCH_PAGES];
    let frames: &mut [usize] = match gather {
        // SAFETY: a page just allocated, ours until it is freed below; the
        // kernel's map of it, usize-aligned, this many words long.
        Some(p) => unsafe {
            core::slice::from_raw_parts_mut(crate::addr::phys_to_virt(p.as_usize()) as *mut usize, UNMAP_GATHER_PAGES)
        },
        None => &mut on_stack,
    };
    while va < end {
        let batch_start = va;
        let mut n = 0;
        let mut cleared = false;
        let mut i = 0;
        while i < frames.len() && va < end {
            if let Some(owned) = take_user_leaf(pt_phys, va, free) {
                cleared = true;
                if owned != 0 { frames[n] = owned; n += 1; }
            }
            va += PAGE_SIZE;
            i += 1;
        }
        if cleared {
            if span > ceiling && i <= ceiling {
                user_shootdown(pt_phys, 0, azos_arch_api::TLB_ALL);
            } else {
                user_shootdown(pt_phys, batch_start, va - batch_start);
            }
        }
        for &f in &frames[..n] {
            let _ = pmm::free_page(PhysAddr::new(f));
            freed = freed.saturating_add(1);
        }
    }
    if let Some(p) = gather {
        let _ = pmm::free_page(p);
    }
    freed
}

/// Free leaf tables a fork found empty and already unhooked from the
/// parent's root (`cow::fork_cow`'s pruning), after the caller's shootdown of
/// that root: each frame goes back, and its charge to the root's owner.
pub(crate) fn release_pruned_tables(root: usize, tables: &[usize]) {
    for &t in tables {
        let _ = pmm::free_page(PhysAddr::new(t));
        let _ = table_charge(root, TableCharge::Return);
    }
}

/// What one user page of an address space is, for `mprotect`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum UserPage {
    /// No leaf: nothing there, or a page of a mapping that is not in the
    /// table (not touched yet, or out with the reclaimer: see `pager`).
    Missing,
    /// A 4 KiB user leaf; `exec`: its execute bit.
    Leaf { exec: bool },
    /// Something `mprotect` does not touch: a kernel table or mapping, a
    /// megapage or gigapage, a non-user leaf.
    Other,
}

/// The vDSO page and the signal trampoline: every address space maps the same
/// frames, so a user table never gets write on them. Canary `vdso-write-canary`:
/// answers `false`.
fn kernel_shared_user_frame(phys: usize) -> bool {
    if cfg!(feature = "vdso-write-canary") {
        return false;
    }
    let vdso = crate::vdso::vdso_phys();
    let tramp = crate::vdso::code_page_phys();
    (vdso != 0 && phys == vdso) || (tramp != 0 && phys == tramp) || crate::sealed::contains(phys)
}

/// Does the user leaf at `vaddr` map a [`kernel_shared_user_frame`]? What
/// `mprotect` refuses a write over (`Denied`).
pub fn user_leaf_is_kernel_shared(pt_phys: usize, vaddr: usize) -> bool {
    match user_l0_leaf(pt_phys, vaddr) {
        Some(ptr) => {
            let pte = unsafe { core::ptr::read_volatile(ptr) };
            ARCH.pte_perms(pte).user && kernel_shared_user_frame(ARCH.pte_phys(pte))
        }
        None => false,
    }
}

pub fn user_page(pt_phys: usize, vaddr: usize) -> UserPage {
    if write_would_enter_kernel_table(pt_phys, vaddr) {
        return UserPage::Other;
    }
    let Ok(ptr) = walk(pt_phys, vaddr, false) else { return UserPage::Missing };
    let pte = unsafe { core::ptr::read_volatile(ptr) };
    if pte == 0 {
        return UserPage::Missing;
    }
    if !ARCH.pte_is_valid(pte) {
        return UserPage::Other;
    }
    // A page of a promoted block is a user leaf like any other (Kconfig
    // `MM_THP_RESV`); `walk` returned the block's level-1 word.
    if let Some((_, w)) = promoted_leaf(pt_phys, vaddr) {
        return UserPage::Leaf { exec: ARCH.pte_perms(w).exec };
    }
    if !ARCH.pte_is_leaf(pte, 0) {
        return UserPage::Other;
    }
    let f = ARCH.pte_perms(pte);
    if !f.user { UserPage::Other } else { UserPage::Leaf { exec: f.exec } }
}

/// Give every user leaf in `[start, end)` write permission `write`, then one
/// shootdown if anything changed. Execute is never combined with write.
/// A COW leaf made writable stays COW; made read-only it loses the marker.
/// A read-only leaf another space maps becomes COW rather than writable in
/// place. Returns how many entries changed.
pub fn protect_user_range(pt_phys: usize, start: usize, end: usize, write: bool) -> usize {
    let mut changed = protect_megas(pt_phys, start, end, write);
    let first = start & !(PAGE_SIZE - 1);
    let mut va = first;
    while va < end {
        if let Some(next) = skip_promoted(pt_phys, va, first) {
            va = next;
            continue;
        }
        if !write_would_enter_kernel_table(pt_phys, va) {
            if let Ok(ptr) = walk(pt_phys, va, false) {
                let _ = break_contig_run(pt_phys, va, ptr, false);
                let pte = unsafe { core::ptr::read_volatile(ptr) };
                if ARCH.pte_is_valid(pte) && ARCH.pte_is_leaf(pte, 0) {
                    let f = ARCH.pte_perms(pte);
                    let cow = ARCH.pte_is_cow(pte);
                    let keep = !f.user
                        || (write && (f.exec || kernel_shared_user_frame(ARCH.pte_phys(pte))))
                        || (write && cow)
                        || (f.write == write && !cow);
                    // Written here, under the refcount table: adding write to a
                    // frame another space maps is a COW grant.
                    if !keep && rewrite_leaf_write(ptr, pte, f, write) {
                        changed += 1;
                    }
                }
            }
        }
        va += PAGE_SIZE;
    }
    if changed != 0 {
        user_shootdown(pt_phys, first, va - first);
    }
    changed
}

/// Set `write` on the user leaf at `ptr` and clear COW, unless another holder
/// exists: then the leaf becomes COW, so this space cannot write a frame
/// another maps. The count is read, the entry written, and the count read
/// again; a fork that addrefs between them is caught by the second read.
/// Canary `mprotect-shared-canary`: the bit is set whatever the count.
fn rewrite_leaf_write(ptr: *mut u64, pte: u64, f: PagePerms, write: bool) -> bool {
    let phys = ARCH.pte_phys(pte);
    let Ok(word) = ARCH.pte_make_leaf(phys, PagePerms { write, ..f }, 0) else { return false };
    let checked = write && !cfg!(feature = "mprotect-shared-canary");
    let cow = checked && crate::cow_table::page_is_shared(phys);
    let word = if cow { ARCH.pte_share_cow(word) } else { word };
    // SAFETY: `ptr` is an aligned L0 entry of a live user table.
    unsafe { crate::pt::pt_set(ptr, word) };
    if checked && !cow && crate::cow_table::page_is_shared(phys) {
        // SAFETY: as above.
        unsafe { crate::pt::pt_set(ptr, ARCH.pte_share_cow(word)) };
    }
    true
}

/// Set or clear write on every 4 KiB USER leaf in `[start, end)`, then one
/// shootdown if a leaf changed. Same leaves as [`add_user_leaf_perms`]: never
/// a kernel table, a superpage, or write added to an executable leaf. The
/// removal's shootdown is what makes it a guarantee.
pub fn set_user_range_write(pt_phys: usize, start: usize, end: usize, write: bool) -> usize {
    let mut changed = protect_megas(pt_phys, start, end, write);
    let first = start & !(PAGE_SIZE - 1);
    let mut va = first;
    while va < end {
        if let Some(l0_ptr) = user_l0_leaf(pt_phys, va) {
            let pte: u64 = unsafe { core::ptr::read_volatile(l0_ptr) };
            let f = ARCH.pte_perms(pte);
            if f.user && f.write != write
                && !(write && (f.exec || kernel_shared_user_frame(ARCH.pte_phys(pte))))
                && rewrite_leaf_write(l0_ptr, pte, f, write)
            {
                changed += 1;
            }
        }
        va += PAGE_SIZE;
    }
    if changed != 0 {
        user_shootdown(pt_phys, first, va - first);
    }
    changed
}

/// Flip every 4 KiB USER leaf in `[start, end)` to read-execute, all or
/// nothing, then shoot the range down. `Err` changes nothing.
pub fn set_user_range_exec(pt_phys: usize, start: usize, end: usize) -> KResult<usize> {
    Ok(freeze_user_range(pt_phys, start, end)?.commit())
}

/// A range [`freeze_user_range`] made read-only and not executable. The
/// reclaimer stays off it until [`ExecFreeze::commit`] or [`ExecFreeze::abort`].
#[must_use = "a frozen range stays read-only until it is committed or aborted"]
pub struct ExecFreeze {
    pt: usize,
    start: usize,
    end: usize,
    _reclaim: Option<crate::pager::ReclaimPause>,
}

/// Make every 4 KiB USER leaf in `[start, end)` read-only and not executable,
/// all or nothing, then shoot the range down. The only path that turns ring-3
/// data into code. Every page must already be a writable, non-executable user
/// leaf, not shared and in no shared, file or physical mapping. The reclaimer
/// stays off until commit, so a page cannot come back writable. `Err` changes
/// nothing.
pub fn freeze_user_range(pt_phys: usize, start: usize, end: usize) -> KResult<ExecFreeze> {
    if start & (PAGE_SIZE - 1) != 0 || end <= start || end & (PAGE_SIZE - 1) != 0 {
        return Err(KernelError::InvalidArg);
    }
    // Promoted blocks (Kconfig `MM_THP_RESV`) into 4 KiB leaves: the checks
    // below read level-0 leaves only. One that cannot be split refuses.
    if crate::resv::ENABLED {
        let mut b = start & !(MEGA_SIZE - 1);
        while b < end {
            if !split_user_mega(pt_phys, b) { return Err(KernelError::OutOfMemory); }
            b = match b.checked_add(MEGA_SIZE) { Some(v) => v, None => break };
        }
    }
    // The reclaimer takes no page of the space meanwhile: a leaf it swapped
    // for its marker between the rewrite's read and its store would be
    // overwritten with a valid leaf on a frame it is freeing (as `mprotect`).
    // Gate canary `exec-reclaim-canary`: not held.
    let space = crate::aspace::current_with_root(pt_phys);
    // No space for the root: nothing says which of its pages are another
    // owner's, so none is flipped. Canary `exec-no-space-canary`: they are.
    if space.is_none() && !cfg!(feature = "exec-no-space-canary") {
        return Err(KernelError::InvalidArg);
    }
    let reclaim = if cfg!(feature = "exec-reclaim-canary") {
        None
    } else {
        space.and_then(crate::pager::reclaim_pause)
    };
    // The space's lock is held from the look at its records to the last flip:
    // a mapping of a shared object cannot be recorded, nor its frames mapped,
    // between the two. Canary `exec-flip-unlocked-canary`: it is dropped after
    // the look.
    let mut records = space.and_then(|r| r.lock());
    // Canary `exec-shared-record-canary`: the records are not asked.
    if !cfg!(feature = "exec-shared-record-canary")
        && records.as_ref().is_some_and(|sp| sp.recorded && sp.set.has_whole(start, end))
    {
        return Err(KernelError::InvalidArg);
    }
    if cfg!(feature = "exec-flip-unlocked-canary") {
        records = None;
    }
    let mut va = start;
    while va < end {
        let Some(l0_ptr) = user_l0_leaf(pt_phys, va) else { return Err(KernelError::InvalidArg) };
        let pte: u64 = unsafe { core::ptr::read_volatile(l0_ptr) };
        let f = ARCH.pte_perms(pte);
        let phys = ARCH.pte_phys(pte);
        if !f.user || !f.read || !f.write || f.exec || ARCH.pte_is_cow(pte) || crate::cow::page_getref(phys) > 1 {
            return Err(KernelError::InvalidArg);
        }
        va += PAGE_SIZE;
    }
    exec_hook();
    va = start;
    while va < end {
        if let Some(l0_ptr) = user_l0_leaf(pt_phys, va) {
            let pte: u64 = unsafe { core::ptr::read_volatile(l0_ptr) };
            let f = ARCH.pte_perms(pte);
            // Host canary `exec-freeze-executable-canary`: executable already.
            let ro = PagePerms { write: false, exec: cfg!(feature = "exec-freeze-executable-canary"), ..f };
            let word = ARCH.pte_make_leaf(ARCH.pte_phys(pte), ro, 0).map_err(mmu_error_to_kernel_error)?;
            unsafe { crate::pt::pt_set(l0_ptr, word) };
        }
        va += PAGE_SIZE;
    }
    drop(records);
    user_shootdown(pt_phys, start, end - start);
    Ok(ExecFreeze { pt: pt_phys, start, end, _reclaim: reclaim })
}

impl ExecFreeze {
    /// Phase two: every page of the range goes from read-only to
    /// read-execute, in one PTE update per page, and the range is shot down
    /// again. Instruction-cache synchronisation is the caller's. Returns the
    /// pages flipped.
    pub fn commit(self) -> usize {
        let mut changed = 0usize;
        let mut va = self.start;
        while va < self.end {
            if let Some(l0_ptr) = user_l0_leaf(self.pt, va) {
                let pte: u64 = unsafe { core::ptr::read_volatile(l0_ptr) };
                let f = ARCH.pte_perms(pte);
                // Gate canary only (`lx-wx-canary`): leave the page writable as
                // well, so the readback in `DOMAIN_MODULE_MAP_X` must catch it.
                let rx = PagePerms { write: cfg!(feature = "lx-wx-canary"), exec: true, ..f };
                if let Ok(word) = ARCH.pte_make_leaf(ARCH.pte_phys(pte), rx, 0) {
                    unsafe { crate::pt::pt_set(l0_ptr, word) };
                    changed += 1;
                }
            }
            va += PAGE_SIZE;
        }
        user_shootdown(self.pt, self.start, self.end - self.start);
        changed
    }

    /// The range is not what its owner promised: unmap it and free its
    /// frames. They are the caller's own, held by no other task (proven at
    /// the freeze) and never executed.
    pub fn abort(self) {
        let (pt, start, end) = (self.pt, self.start, self.end);
        drop(self);
        unmap_user_range_and_free(pt, start, end);
    }
}


/// Host suites only: run once between [`set_user_range_exec`]'s checks and its
/// flips, where a sibling thread of the caller would act.
#[cfg(not(target_os = "none"))]
static EXEC_HOOK: SpinLock<Option<fn()>> = SpinLock::new(None);

/// Host suites only: install or remove [`EXEC_HOOK`].
#[cfg(not(target_os = "none"))]
pub fn shim_set_exec_hook(hook: Option<fn()>) {
    *EXEC_HOOK.lock() = hook;
}

#[cfg(not(target_os = "none"))]
fn exec_hook() {
    let h = *EXEC_HOOK.lock();
    if let Some(f) = h {
        f();
    }
}

#[cfg(target_os = "none")]
#[inline(always)]
fn exec_hook() {}

/// The valid 4 KiB leaf PTE at `vaddr` in a user table, by the hand descent
/// [`take_user_leaf`] uses, or `None` (a kernel table, a megapage/gigapage,
/// nothing mapped).
fn user_l0_leaf(pt_phys: usize, vaddr: usize) -> Option<*mut u64> {
    if write_would_enter_kernel_table(pt_phys, vaddr) { return None; }
    let l2t = l2_table(pt_phys, vaddr);
    if no_l2(l2t) { return None; }
    let vpn2 = ARCH.vpn(vaddr, 2);
    let l2: u64 = unsafe { core::ptr::read_volatile((crate::addr::phys_to_virt(l2t + vpn2 * 8)) as *const u64) };
    if !ARCH.pte_is_valid(l2) || ARCH.pte_is_leaf(l2, 2) { return None; }
    let vpn1 = ARCH.vpn(vaddr, 1);
    let l1 = l1_read(crate::addr::phys_to_virt(ARCH.pte_phys(l2) + vpn1 * 8) as *const u64);
    if !ARCH.pte_is_valid(l1) || ARCH.pte_is_leaf(l1, 1) { return None; }
    let vpn0 = ARCH.vpn(vaddr, 0);
    let l0_ptr = (crate::addr::phys_to_virt(ARCH.pte_phys(l1) + vpn0 * 8)) as *mut u64;
    // Every caller changes the leaf it gets: a member of a contiguous run is
    // handed out as a plain leaf.
    let _ = break_contig_run(pt_phys, vaddr, l0_ptr, false);
    let l0: u64 = unsafe { core::ptr::read_volatile(l0_ptr) };
    if !ARCH.pte_is_valid(l0) || !ARCH.pte_is_leaf(l0, 0) { return None; }
    Some(l0_ptr)
}

/// Clear the 4 KiB user leaf at `vaddr` without a TLB shootdown.
/// `None`: nothing of ours (absent, a superpage, a kernel table). `Some(0)`:
/// cleared, frame not the task's. `Some(phys)`: the task's frame. The caller
/// shoots the address down before freeing `phys`.
fn take_user_leaf(pt_phys: usize, vaddr: usize, free: bool) -> Option<usize> {
    match take_leaf0(pt_phys, vaddr, free, false) {
        Took::Cleared { owned, .. } => Some(owned),
        Took::Absent | Took::Refused => None,
    }
}

/// What [`take_leaf0`] did at one address.
enum Took {
    /// Nothing is mapped there.
    Absent,
    /// A translation is there that is not ours to clear: a kernel table, a
    /// megapage or gigapage, a copy of a kernel translation.
    Refused,
    /// The leaf went. `owned` as [`take_user_leaf`] answers it; `split` the
    /// contiguous run it was a member of, split in place and not yet shot down
    /// (only when asked to `defer`).
    Cleared { owned: usize, split: Option<(usize, usize)> },
}

/// [`take_user_leaf`], telling a leaf it may not touch from none, and with a
/// run's split shootdown left to the caller when `defer` (see [`break_contig_run`]).
fn take_leaf0(pt_phys: usize, vaddr: usize, free: bool, defer: bool) -> Took {
    if write_would_enter_kernel_table(pt_phys, vaddr) { return Took::Refused; }

    // Not `walk`: it returns a superpage leaf, and treating that as 4 KiB
    // would hand `page_decref` the base of a 2 MiB region.
    let l2t = l2_table(pt_phys, vaddr);
    if no_l2(l2t) { return Took::Absent; }
    let vpn2 = ARCH.vpn(vaddr, 2);
    let l2: u64 = unsafe { core::ptr::read_volatile((crate::addr::phys_to_virt(l2t + vpn2 * 8)) as *const u64) };
    if !ARCH.pte_is_valid(l2) { return Took::Absent; }
    if ARCH.pte_is_leaf(l2, 2) { return Took::Refused; }

    let vpn1 = ARCH.vpn(vaddr, 1);
    let l1 = l1_read(crate::addr::phys_to_virt(ARCH.pte_phys(l2) + vpn1 * 8) as *const u64);
    if !ARCH.pte_is_valid(l1) { return Took::Absent; }
    if ARCH.pte_is_leaf(l1, 1) { return Took::Refused; }

    let vpn0 = ARCH.vpn(vaddr, 0);
    let l0_ptr = (crate::addr::phys_to_virt(ARCH.pte_phys(l1) + vpn0 * 8)) as *mut u64;
    // A member of a contiguous run is cleared as a plain leaf, never alone:
    // the rest of the run would keep translating it (break, then clear).
    let split = break_contig_run(pt_phys, vaddr, l0_ptr, defer);
    let l0: u64 = unsafe { core::ptr::read_volatile(l0_ptr) };
    if !ARCH.pte_is_valid(l0) || !ARCH.pte_is_leaf(l0, 0) {
        return if split.is_some() { Took::Cleared { owned: 0, split } } else { Took::Absent };
    }
    // A copy of the kernel's translation is not the task's to clear or free.
    if !user_may_modify(l0, vaddr, 0) { return Took::Refused; }
    // Kconfig SYSCALL_VDSO_ONLY: the code page stays (`vdso::code_page_pinned`).
    if crate::vdso::code_page_pinned(vaddr, vaddr + 1) && ARCH.pte_phys(l0) == crate::vdso::code_page_phys() {
        return Took::Refused;
    }

    let owned = free && user_leaf_is_task_owned(l0, crate::vdso::code_page_phys());
    let phys = ARCH.pte_phys(l0);

    unsafe { crate::pt::pt_set(l0_ptr, ARCH.pte_empty()) };

    Took::Cleared { owned: if owned { phys } else { 0 }, split }
}

/// Tear down a user page table: its tables and USER leaves, then the `PT_META`
/// slot. [`destroy_pagetable`] would free kernel tables grafted in. Another
/// owner's frames are cleared first. Refused whole, freeing nothing, while any
/// hart still translates through it: reissuing a frame under a live walker
/// faults in kernel text. Returns that hart mask, or 0.
pub fn destroy_user_pagetable(pt_phys: usize) -> usize {
    if pt_phys == 0 { return 0; }
    // Out of the merged-root roster before the first frame is freed.
    // `propagate_kernel_entries` writes roster roots under `PT_META`, and this
    // lock orders after a merge in progress. A refused teardown leaks the root.
    meta_set_merged(pt_phys, false);

    let holders = ARCH.root_holders(pt_phys);
    if holders != 0 {
        LIVE_ROOT_REFUSALS.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        return holders;
    }

    let kpt = *KERNEL_PT.lock();
    let tramp_phys = crate::vdso::code_page_phys();

    let _ = for_each_user_l2(pt_phys, kpt, |u_l2, k_l2, base| {
        let mut vpn2_next = 0usize;
        loop {
            let vpn2 = crate::vmm::next_valid(u_l2, vpn2_next, l2_slots());
            if vpn2 >= l2_slots() { break; }
            vpn2_next = vpn2 + 1;
            let l2: u64 = unsafe {
                core::ptr::read_volatile((crate::addr::phys_to_virt(u_l2 + vpn2 * 8)) as *const u64)
            };
            // A kernel gigapage: not this table's.
            if !ARCH.pte_is_valid(l2) || ARCH.pte_is_leaf(l2, 2) { continue; }
            let u_l1 = ARCH.pte_phys(l2);

            let k_l1 = if k_l2 != 0 {
                let kpte: u64 = unsafe {
                    core::ptr::read_volatile((crate::addr::phys_to_virt(k_l2 + vpn2 * 8)) as *const u64)
                };
                if ARCH.pte_is_valid(kpte) && !ARCH.pte_is_leaf(kpte, 2) { ARCH.pte_phys(kpte) } else { 0 }
            } else { 0 };

            if k_l1 != 0 && k_l1 == u_l1 {
                continue; // borrowed wholesale from the kernel PT — not ours to free
            }
            // A kernel-only slot is the kernel's fixed L1 (linked into every
            // root), never freed; a table that is not the kernel's there is
            // canary `kernel-l1-copy`'s copy, leaked rather than walked.
            if base == 0 && kernel_only_slot(vpn2) {
                continue;
            }

            let mut vpn1_next = 0usize;
            loop {
                let vpn1 = crate::vmm::next_valid(u_l1, vpn1_next, entries_per_table());
                if vpn1 >= entries_per_table() { break; }
                vpn1_next = vpn1 + 1;
                let l1: u64 = unsafe {
                    core::ptr::read_volatile((crate::addr::phys_to_virt(u_l1 + vpn1 * 8)) as *const u64)
                };
                // A level-1 leaf is not this table's: a kernel mapping, a locked
                // region's pinned frames, or (the exception) a promoted block
                // of the task's own frames.
                if !ARCH.pte_is_valid(l1) { continue; }
                if ARCH.pte_is_leaf(l1, 1) {
                    if crate::resv::ENABLED && ARCH.pte_perms(l1).user
                        && !locked_region_frame(ARCH.pte_phys(l1))
                    {
                        let _ = free_mega_frames(ARCH.pte_phys(l1));
                    }
                    continue;
                }
                let u_l0 = ARCH.pte_phys(l1);

                if k_l1 != 0 {
                    let kl1: u64 = unsafe {
                        core::ptr::read_volatile((crate::addr::phys_to_virt(k_l1 + vpn1 * 8)) as *const u64)
                    };
                    if ARCH.pte_is_valid(kl1) && !ARCH.pte_is_leaf(kl1, 1) && ARCH.pte_phys(kl1) == u_l0 {
                        continue; // merged kernel L0 table — not ours to free
                    }
                }

                let mut vpn0_next = 0usize;
                loop {
                    let vpn0 = crate::vmm::next_valid(u_l0, vpn0_next, entries_per_table());
                    if vpn0 >= entries_per_table() { break; }
                    vpn0_next = vpn0 + 1;
                    let l0: u64 = unsafe {
                        core::ptr::read_volatile((crate::addr::phys_to_virt(u_l0 + vpn0 * 8)) as *const u64)
                    };
                    if !ARCH.pte_is_valid(l0) || !ARCH.pte_is_leaf(l0, 0) { continue; }
                    // No USER bit: a kernel mapping, not ours.
                    if user_leaf_is_task_owned(l0, tramp_phys) {
                        let _ = pmm::free_page(PhysAddr::new(ARCH.pte_phys(l0)));
                    }
                }
                let _ = pmm::free_page(PhysAddr::new(u_l0));
            }
            let _ = pmm::free_page(PhysAddr::new(u_l1));
        }

        Ok(())
    });
    free_user_upper_tables(pt_phys, kpt);

    meta_remove(pt_phys);
    let _ = pmm::free_page(PhysAddr::new(pt_phys));
    0
}

/// A run of mapped user pages: adjacent, with the same permissions.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UserRun {
    pub start: usize,
    /// Exclusive.
    pub end: usize,
    pub read: bool,
    /// A copy-on-write page counts as writable: the task's next store succeeds.
    pub write: bool,
    pub exec: bool,
}

/// User-page runs in `pt_phys`, lowest address first. Stores the first
/// `out.len()` and returns `(stored, total)`. Read only, no lock, no
/// allocation (a fault-killed task's crash dump). Skips non-USER leaves and
/// tables borrowed from the kernel; a promoted block is one run.
pub fn user_runs(pt_phys: usize, out: &mut [UserRun]) -> (usize, usize) {
    struct Acc<'a> {
        out: &'a mut [UserRun],
        stored: usize,
        total: usize,
        cur: Option<UserRun>,
    }
    impl Acc<'_> {
        fn flush(&mut self) {
            if let Some(r) = self.cur.take() {
                self.total += 1;
                if self.stored < self.out.len() {
                    self.out[self.stored] = r;
                    self.stored += 1;
                }
            }
        }
        fn page(&mut self, va: usize, size: usize, w: u64) {
            let f = ARCH.pte_perms(w);
            let run = UserRun { start: va, end: va + size, read: f.read, write: f.write || ARCH.pte_is_cow(w), exec: f.exec };
            match &mut self.cur {
                Some(c) if c.end == va && (c.read, c.write, c.exec) == (run.read, run.write, run.exec) => c.end = run.end,
                _ => {
                    self.flush();
                    self.cur = Some(run);
                }
            }
        }
    }
    if pt_phys == 0 {
        return (0, 0);
    }
    let mut acc = Acc { out, stored: 0, total: 0, cur: None };
    let kpt = *KERNEL_PT.lock();
    let _ = for_each_user_l2(pt_phys, kpt, |u_l2, k_l2, base| {
        let mut vpn2_next = 0usize;
        loop {
            let vpn2 = next_valid(u_l2, vpn2_next, l2_slots());
            if vpn2 >= l2_slots() { break; }
            vpn2_next = vpn2 + 1;
            let l2 = pt_word(u_l2, vpn2).load(Ordering::Relaxed);
            if !ARCH.pte_is_valid(l2) || ARCH.pte_is_leaf(l2, 2) { continue; }
            let u_l1 = ARCH.pte_phys(l2);
            let k_l1 = if k_l2 != 0 {
                let kpte = pt_word(k_l2, vpn2).load(Ordering::Relaxed);
                if ARCH.pte_is_valid(kpte) && !ARCH.pte_is_leaf(kpte, 2) { ARCH.pte_phys(kpte) } else { 0 }
            } else { 0 };
            if k_l1 != 0 && k_l1 == u_l1 { continue; }
            if base == 0 && kernel_only_slot(vpn2) { continue; }
            for vpn1 in 0..entries_per_table() {
                let l1 = l1_load(pt_word(u_l1, vpn1));
                if !ARCH.pte_is_valid(l1) { continue; }
                let l1_va = base | (vpn2 << L2_SHIFT) | (vpn1 << L1_SHIFT);
                if ARCH.pte_is_leaf(l1, 1) {
                    if ARCH.pte_perms(l1).user { acc.page(l1_va, MEGA_SIZE, l1); }
                    continue;
                }
                let u_l0 = ARCH.pte_phys(l1);
                if k_l1 != 0 {
                    let kl1 = l1_load(pt_word(k_l1, vpn1));
                    if ARCH.pte_is_valid(kl1) && !ARCH.pte_is_leaf(kl1, 1) && ARCH.pte_phys(kl1) == u_l0 { continue; }
                }
                let mut vpn0_next = 0usize;
                loop {
                    let vpn0 = next_valid(u_l0, vpn0_next, entries_per_table());
                    if vpn0 >= entries_per_table() { break; }
                    vpn0_next = vpn0 + 1;
                    let l0 = pt_word(u_l0, vpn0).load(Ordering::Relaxed);
                    if !ARCH.pte_is_valid(l0) || !ARCH.pte_is_leaf(l0, 0) || !ARCH.pte_perms(l0).user { continue; }
                    acc.page(l1_va | (vpn0 << PAGE_SHIFT), PAGE_SIZE, l0);
                }
            }
        }
        Ok(())
    });
    acc.flush();
    (acc.stored, acc.total)
}

// A filled reservation becomes one level-1 user leaf. Callers that want 4 KiB
// leaves settle those blocks first: a user level-1 leaf is otherwise a locked
// row's region. A promoted block's frames are the task's; a locked region's
// are pinned. Folds away when `resv::ENABLED` is false.

const _: () = assert!(crate::resv::BLOCK_SIZE == MEGA_SIZE);

/// Does the frame at `pa` lie in a locked row's boot-reserved region? Those
/// frames are pinned for the whole boot (`pmm::F_PINNED`), which no promoted
/// block's frame is.
fn locked_region_frame(pa: usize) -> bool {
    pmm::frame_state(pa).is_some_and(|f| f & crate::frame::F_PINNED != 0)
}

/// Clear the level-1 leaves of the locked rows' regions in `[start, end)`,
/// then shoot the range down. No frame is freed: the row keeps its region.
fn clear_user_megas(pt_phys: usize, start: usize, end: usize) {
    let mut cleared = false;
    let mut b = start & !(MEGA_SIZE - 1);
    while b < end {
        if let Some(slot) = user_l1_slot(pt_phys, b) {
            let w = l1_load(slot);
            if ARCH.pte_is_valid(w)
                && ARCH.pte_is_leaf(w, 1)
                && ARCH.pte_perms(w).user
                && locked_region_frame(ARCH.pte_phys(w))
                && crate::pt::pt_cas(slot, w, ARCH.pte_empty()).is_ok()
            {
                cleared = true;
            }
        }
        b = match b.checked_add(MEGA_SIZE) { Some(v) => v, None => break };
    }
    if cleared {
        user_shootdown(pt_phys, start & !(MEGA_SIZE - 1), end.saturating_sub(start & !(MEGA_SIZE - 1)));
    }
}

/// The level-1 slot that maps `vaddr` in the user table `pt_phys`, or `None`
/// when no level-2 table is there, or the slot's table is the kernel's.
fn user_l1_slot(pt_phys: usize, vaddr: usize) -> Option<&'static core::sync::atomic::AtomicU64> {
    if write_would_enter_kernel_table(pt_phys, vaddr) {
        return None;
    }
    let l2t = l2_table(pt_phys, vaddr);
    if no_l2(l2t) {
        return None;
    }
    let l2 = pt_word(l2t, ARCH.vpn(vaddr, 2)).load(Ordering::Acquire);
    if !ARCH.pte_is_valid(l2) || ARCH.pte_is_leaf(l2, 2) {
        return None;
    }
    Some(pt_word(ARCH.pte_phys(l2), ARCH.vpn(vaddr, 1)))
}

/// The level-1 slot and word of the promoted block that maps `vaddr`, if the
/// slot holds one.
fn promoted_leaf(pt_phys: usize, vaddr: usize) -> Option<(&'static core::sync::atomic::AtomicU64, u64)> {
    if !crate::resv::ENABLED {
        return None;
    }
    let slot = user_l1_slot(pt_phys, vaddr)?;
    let w = l1_load(slot);
    let ours = ARCH.pte_is_valid(w)
        && ARCH.pte_is_leaf(w, 1)
        && ARCH.pte_perms(w).user
        && !locked_region_frame(ARCH.pte_phys(w));
    ours.then_some((slot, w))
}

/// Is the block at `block_va` untouched in the user table `pt_phys`: no
/// level-1 entry of any kind, and not reached through a kernel table? A
/// reservation is made only in such a block; one that has a table already
/// has had a fault, which either made a reservation (found by its entry) or
/// declined it.
pub(crate) fn user_block_untouched(pt_phys: usize, block_va: usize) -> bool {
    if write_would_enter_kernel_table(pt_phys, block_va) {
        return false;
    }
    let l2t = l2_table(pt_phys, block_va);
    if no_l2(l2t) {
        return true;
    }
    let l2 = pt_word(l2t, ARCH.vpn(block_va, 2)).load(Ordering::Acquire);
    if !ARCH.pte_is_valid(l2) {
        return true;
    }
    if ARCH.pte_is_leaf(l2, 2) {
        return false;
    }
    pt_word(ARCH.pte_phys(l2), ARCH.vpn(block_va, 1)).load(Ordering::Acquire) == ARCH.pte_empty()
}

/// Replace the level-1 word `old` at `block_va` with `new`. `None`: the slot
/// no longer held `old`. `Some(flushed)`: done, and `flushed` means every CPU
/// has already dropped the block's old translations.
///
/// Without break-before-make, one CAS and the caller shoots down afterwards.
/// With it: park the slot (`PTE_BBM_PARK`) by CAS, shoot the block down (an
/// aarch64 broadcast, no IPI), then store `new`, interrupts off so a
/// preemption cannot stretch the window. A walker waits in [`l1_load`] rather
/// than reading the park as empty. The caller holds the space lock across the
/// window, so a fault handler runs after the make.
fn l1_replace(pt_phys: usize, block_va: usize, slot: &core::sync::atomic::AtomicU64, old: u64, new: u64) -> Option<bool> {
    if !ARCH.block_change_needs_bbm() {
        return crate::pt::pt_cas(slot, old, new).ok().map(|_| false);
    }
    use azos_arch_api::Interrupts;
    let irq = ARCH.disable_all();
    let broke = crate::pt::pt_cas(slot, old, azos_arch_api::PTE_BBM_PARK).is_ok();
    if broke {
        user_shootdown(pt_phys, block_va, MEGA_SIZE);
        crate::pt::pt_store(slot, new, Ordering::Release);
        // The barrier every install ends with: the walker sees the word.
        ARCH.flush_tlb_page(block_va);
    }
    ARCH.restore(irq);
    broke.then_some(true)
}

/// Replace the block's level-0 table with one level-1 leaf onto `run_pa` when
/// every entry is a user leaf of that run (writable iff `write`, not executable,
/// not COW). `None`: nothing changed. Returns the old table and whether the
/// swap already flushed. The caller holds the space lock. [`l1_replace`]: one
/// CAS, or the BBM sequence on Cortex-A53 and A76 (QEMU does not model the
/// conflict abort).
pub(crate) fn promote_user_block(pt_phys: usize, block_va: usize, run_pa: usize, write: bool) -> Option<(usize, bool)> {
    if !crate::resv::ENABLED {
        return None;
    }
    let slot = user_l1_slot(pt_phys, block_va)?;
    let w = slot.load(Ordering::Acquire);
    if !ARCH.pte_is_valid(w) || ARCH.pte_is_leaf(w, 1) {
        return None;
    }
    let l0 = ARCH.pte_phys(w);
    for i in 0..entries_per_table() {
        let e = pt_word(l0, i).load(Ordering::Acquire);
        if !ARCH.pte_is_valid(e)
            || !ARCH.pte_is_leaf(e, 0)
            || ARCH.pte_is_cow(e)
            || ARCH.pte_phys(e) != run_pa + i * PAGE_SIZE
        {
            return None;
        }
        let f = ARCH.pte_perms(e);
        if !f.user || !f.read || f.write != write || f.exec {
            return None;
        }
    }
    let perms = PagePerms { write, dirty: write, accessed: true, ..PagePerms::USER_RW };
    let leaf = ARCH.pte_make_leaf(run_pa, perms, 1).ok()?;
    let flushed = l1_replace(pt_phys, block_va, slot, w, leaf)?;
    Some((l0, flushed))
}

/// The second half of [`promote_user_block`], outside every lock: shoot the
/// space's translations down (`flushed`: the break already did the block's, in
/// the forms that reach walk caches on the one ISA that breaks, as
/// `promote_user_block` says, and asking the CPU again could answer
/// differently), then free the table and its charge.
pub(crate) fn promote_finish(pt_phys: usize, block_va: usize, old_l0: usize, flushed: bool) {
    if !flushed {
        // Whole: a walk cache may hold the table about to be freed, and on
        // RISC-V an `sfence.vma` that names an address reaches leaf entries
        // only (Linux `pmdp_collapse_flush` flushes the whole mm for this).
        // `promote-ranged-flush-canary`: the block's range only.
        if cfg!(feature = "promote-ranged-flush-canary") {
            user_shootdown(pt_phys, block_va, MEGA_SIZE);
        } else {
            user_shootdown(pt_phys, 0, azos_arch_api::TLB_ALL);
        }
    }
    let _ = pmm::free_page(PhysAddr::new(old_l0));
    let _ = table_charge(pt_phys, TableCharge::Return);
}

/// Split the promoted block at `vaddr` back into 4 KiB leaves. `true` when
/// none remains; `false` when the table could not be had. A refused table
/// charge does not stop the split: promotion gave a table back and this one
/// replaces it. Goes through [`l1_replace`].
pub(crate) fn split_user_mega(pt_phys: usize, vaddr: usize) -> bool {
    let Some((slot, w)) = promoted_leaf(pt_phys, vaddr) else { return true };
    let base = ARCH.pte_phys(w);
    let perms = ARCH.pte_perms(w);
    let charged = table_charge(pt_phys, TableCharge::Take);
    let l0 = match pmm::alloc_page_zone(Zone::PageTable) {
        Ok(p) => p.as_usize(),
        Err(_) => {
            if charged {
                let _ = table_charge(pt_phys, TableCharge::Return);
            }
            return false;
        }
    };
    for i in 0..entries_per_table() {
        // `perms` decoded from a valid leaf encodes again (`unmap`'s split).
        let word = ARCH.pte_make_leaf(base + i * PAGE_SIZE, perms, 0).expect("re-encoding a decoded leaf");
        crate::pt::pt_store(pt_word(l0, i), word, Ordering::Relaxed);
    }
    let block = vaddr & !(MEGA_SIZE - 1);
    let Some(flushed) = l1_replace(pt_phys, block, slot, w, ARCH.pte_make_table(l0)) else {
        let _ = pmm::free_page(PhysAddr::new(l0));
        if charged {
            let _ = table_charge(pt_phys, TableCharge::Return);
        }
        return promoted_leaf(pt_phys, vaddr).is_none();
    };
    if !flushed {
        user_shootdown(pt_phys, block, MEGA_SIZE);
    }
    true
}

/// Split every promoted block of `pt_phys`. For a fork: the copy-on-write walk
/// skips level-1 leaves (a locked row's region is not the child's), so a
/// promoted block it passed would be a hole in the child. `false`: a block
/// could not be split and the fork must be refused.
pub fn demote_all_user_megas(pt_phys: usize) -> bool {
    if !crate::resv::ENABLED {
        return true;
    }
    let kpt = *KERNEL_PT.lock();
    let mut ok = true;
    let _ = for_each_user_l2(pt_phys, kpt, |u_l2, k_l2, base| {
        let mut vpn2_next = 0usize;
        loop {
            let vpn2 = next_valid(u_l2, vpn2_next, l2_slots());
            if vpn2 >= l2_slots() { break; }
            vpn2_next = vpn2 + 1;
            let l2 = pt_word(u_l2, vpn2).load(Ordering::Acquire);
            if !ARCH.pte_is_valid(l2) || ARCH.pte_is_leaf(l2, 2) { continue; }
            let u_l1 = ARCH.pte_phys(l2);
            // The kernel's tables are not the task's (see `destroy_user_pagetable`).
            let k_l1 = if k_l2 != 0 {
                let kpte = pt_word(k_l2, vpn2).load(Ordering::Acquire);
                if ARCH.pte_is_valid(kpte) && !ARCH.pte_is_leaf(kpte, 2) { ARCH.pte_phys(kpte) } else { 0 }
            } else { 0 };
            if k_l1 != 0 && k_l1 == u_l1 { continue; }
            if base == 0 && kernel_only_slot(vpn2) { continue; }
            let mut vpn1_next = 0usize;
            loop {
                let vpn1 = next_valid(u_l1, vpn1_next, entries_per_table());
                if vpn1 >= entries_per_table() { break; }
                vpn1_next = vpn1 + 1;
                let l1 = pt_word(u_l1, vpn1).load(Ordering::Acquire);
                if ARCH.pte_is_valid(l1) && ARCH.pte_is_leaf(l1, 1)
                    && ARCH.pte_perms(l1).user && !locked_region_frame(ARCH.pte_phys(l1))
                {
                    let va = base | (vpn2 << L2_SHIFT) | (vpn1 << L1_SHIFT);
                    ok &= split_user_mega(pt_phys, va);
                }
            }
        }
        Ok(())
    });
    ok
}

/// Give back the frames of a promoted block, each through `page_decref` as a
/// 4 KiB leaf's is. Returns how many were released.
fn free_mega_frames(base: usize) -> u32 {
    let mut n = 0u32;
    for i in 0..entries_per_table() {
        let pa = base + i * PAGE_SIZE;
        if crate::cow::page_decref(pa) {
            let _ = pmm::free_page(PhysAddr::new(pa));
            n += 1;
        }
    }
    n
}

/// Unmap the whole promoted block at `block_va`: clear the leaf, shoot it
/// down, then free its frames. Returns the frames released.
fn free_user_mega(pt_phys: usize, block_va: usize) -> u32 {
    let Some((slot, w)) = promoted_leaf(pt_phys, block_va) else { return 0 };
    if crate::pt::pt_cas(slot, w, ARCH.pte_empty()).is_err() {
        return 0;
    }
    user_shootdown(pt_phys, block_va, MEGA_SIZE);
    free_mega_frames(ARCH.pte_phys(w))
}

/// For `munmap` of `[start, end)`: free each promoted block the range holds
/// whole, split each it holds a part of. Returns the frames released; a block
/// that cannot be split (no table) stays mapped.
fn release_megas(pt_phys: usize, start: usize, end: usize) -> u32 {
    if !crate::resv::ENABLED {
        return 0;
    }
    let mut freed = 0u32;
    let mut b = start & !(MEGA_SIZE - 1);
    while b < end {
        if promoted_leaf(pt_phys, b).is_some() {
            if b >= start && b + MEGA_SIZE <= end {
                freed = freed.saturating_add(free_user_mega(pt_phys, b));
            } else {
                let _ = split_user_mega(pt_phys, b);
            }
        }
        b = match b.checked_add(MEGA_SIZE) { Some(v) => v, None => break };
    }
    freed
}

/// For `mprotect`: give every promoted block in
/// `[start, end)` the write permission `write`. A block the range holds whole
/// is rewritten in place (it stays one leaf); one it holds a part of is split,
/// and the caller's 4 KiB loop does the rest. A block that cannot be split is
/// restricted whole when `write` is being taken away (an over-restriction is
/// safe) and left as it is when it is being given. Returns the entries
/// changed; the caller shoots the range down.
fn protect_megas(pt_phys: usize, start: usize, end: usize, write: bool) -> usize {
    if !crate::resv::ENABLED {
        return 0;
    }
    let mut changed = 0usize;
    let mut b = start & !(MEGA_SIZE - 1);
    while b < end {
        if let Some((slot, w)) = promoted_leaf(pt_phys, b) {
            let whole = b >= start && b + MEGA_SIZE <= end;
            if !whole && split_user_mega(pt_phys, b) {
                // 4 KiB leaves now.
            } else if whole || !write {
                let f = ARCH.pte_perms(w);
                if f.write != write {
                    let perms = PagePerms { write, accessed: true, dirty: f.dirty || write, ..f };
                    if let Ok(word) = ARCH.pte_make_leaf(ARCH.pte_phys(w), perms, 1) {
                        if crate::pt::pt_cas(slot, w, word | keep_global(w)).is_ok() {
                            changed += entries_per_table();
                        }
                    }
                }
            }
        }
        b = match b.checked_add(MEGA_SIZE) { Some(v) => v, None => break };
    }
    changed
}

/// Where a 4 KiB loop over a user range must jump when `va` is in a promoted
/// block that is still a leaf: the walk would return the level-1 word as if
/// it were a level-0 entry. Asked at the range's first page and at each block
/// boundary only.
#[inline]
fn skip_promoted(pt_phys: usize, va: usize, first: usize) -> Option<usize> {
    if !crate::resv::ENABLED || (va != first && va & (MEGA_SIZE - 1) != 0) {
        return None;
    }
    promoted_leaf(pt_phys, va).map(|_| (va | (MEGA_SIZE - 1)).saturating_add(1))
}
