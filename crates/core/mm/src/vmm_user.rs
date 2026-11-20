// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
use super::*;

/// Is the frame behind this user leaf the task's own, and therefore its to
/// release?
///
/// Four conditions, and each excludes a different kind of frame that a user
/// page table can legitimately point at without owning:
///
/// * **No `USER` bit** — a kernel mapping that reached a user table. Never
///   ours. This arm has **no test and cannot be given a useful one**: mutating
///   it away fails nothing, because nothing upstream can put a kernel leaf
///   where this function would see one. Kept as defence in depth, and
///   recorded here as an untested guard rather than given a test that would
///   pass against any mutation of it.
///
///   "Nothing upstream" is an enumeration, not a hope — re-derived
///   because the previous wording credited it all to one guard and there are
///   two. Every function in this file that WRITES a PTE, and what stops each:
///
///   - `map` and `unmap` — `write_would_enter_kernel_table`, which is the
///     guard the old comment named.
///   - `add_user_leaf_perms` — **not that guard.** It has its own: it refuses
///     any leaf above L0 (a superpage means the kernel's merged entries, or
///     a locked row's region, which must stay as mapped) and
///     refuses any leaf without `USER`, so it can only ever rewrite a user
///     leaf. Remove that `USER` check and this arm becomes reachable; the
///     other guard will not catch it. (Its own doc comment, "Verified true,
///     not just asserted", cites these same two lines back at this one.)
///   - `remap_range` — never called with a user root: its only callers pass
///     `kpt`, the kernel table, during boot-time permission hardening.
///   - `map_mega` — with a user root from two callers, neither of which
///     reaches this function: `map_recorded_mmio_into` (aarch64 device
///     windows, `KERNEL_RW`: no `USER` bit) and `map_user_mega_range` (a
///     locked row's boot-reserved region, Kconfig `LOCKED_HUGE_LEAVES`).
///     Both are LEVEL-1 leaves, which teardown and `take_user_leaf` skip
///     before they get here: only level-0 leaves are judged by this function.
///
///   So the property holds, and it holds through two independent mechanisms
///   in different functions. A reader deleting one of them on the strength of
///   the other is the failure this note exists to prevent.
/// * **A mapping of frames another owner holds, anywhere.** Nothing here tells
///   it from a task's own: no count, no marker. The space's records do (a
///   shared object, a shared file, a physical range: the vDSO page, a device
///   window, a ring page), and the callers clear those leaves first
///   (`pager::unmap_shared`, from `release_range` and `aspace::destroy`). A
///   reader who drops that call brings back a free of a frame another mapper
///   or a device holds.
/// * **The riscv64 sigreturn trampoline** — the kernel's own page, mapped
///   executable in every address space by the loader, with no record: it is
///   not a physical range, which is never executable.
/// * **`cow::page_decref` says no** — a COW page another task still holds.
///
/// Extracted so `unmap_user_and_free` and `destroy_user_pagetable`
/// cannot disagree about what a task owns. They used to be the same rule
/// written once: teardown had it, and `sys_munmap` had nothing at all, which
/// is how every mmap/munmap pair leaked its frames for the life of the boot.
fn user_leaf_is_task_owned(l0: u64, tramp_phys: usize) -> bool {
    if !ARCH.pte_perms(l0).user { return false; }
    let phys = ARCH.pte_phys(l0);
    // Nor the riscv64 sigreturn trampoline (the kernel's own page).
    if tramp_phys != 0 && phys == tramp_phys { return false; }
    crate::cow::page_decref(phys)
}

/// Unmap one user page and release its frame if the task owns it.
///
/// `sys_munmap` used `unmap`, which clears the PTE and frees nothing. There is
/// no per-task frame list, and exit teardown only frees what is still mapped —
/// so every `mmap` + `munmap` pair leaked its frames permanently. A fork+exec
/// loop repeats it with a fresh break each time, and the end state is a PMM
/// with nothing left: no further fork, exec, mmap or page-table allocation for
/// the rest of the boot. For a robot that is not a crash, it is a machine that
/// cannot respawn its controller.
///
/// Returns whether a frame was actually released, so a caller can count.
///
/// **`page_decref` has a side effect and is called exactly once per page**, in
/// `user_leaf_is_task_owned`. Calling it twice for one unmap would drop a
/// shared COW page while another task still reads it — the failure mode of a
/// double free here is not a leak but kernel memory handed to two owners.
///
/// Single-page form of [`unmap_user_range_and_free`]; `sys_munmap` uses the
/// range form. Kept for callers that remove one page (host tests today).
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

/// [`unmap_user_and_free`] over `[start, end)`, with ONE shootdown per batch
/// instead of one per page: clear the batch's PTEs, shoot them down, and only
/// then free its frames. A range past [`UNMAP_BATCH_PAGES`] gathers its frames
/// on a borrowed page, [`UNMAP_GATHER_PAGES`] per batch (Linux's `mmu_gather`
/// batch page); with none to borrow, on the stack, where a batch alone may not
/// reach `TLB_FLUSH_CEILING_PAGES`: a range past it then flushes each batch
/// whole, as the ISA's shootdown does with any batch past it.
/// Returns the frames released.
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

/// Clear the 4 KiB user leaf at `va` of `pt_phys`, freeing no frame and
/// shooting nothing down: the caller does ([`shootdown_user_range`], over the
/// range [`LeafClear::Cleared`] names) before the frame it named is read,
/// reused or freed. The take of a shared object's page clears with the object
/// table held and shoots down after it drops it (`memobj::memobj_swap_take`).
/// A member of a contiguous run splits the run in place and names the whole run;
/// on an ISA that needs break-before-make for that (aarch64 without FEAT_BBM
/// level 2) the split's shootdown runs here, a broadcast with no IPI. A
/// translation that is not the task's to clear (a block, a kernel table, a copy
/// of a kernel translation) is [`LeafClear::Refused`].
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

/// Classify the page at `vaddr` (page-aligned) of the user table `pt_phys`.
/// The kernel's frames every address space maps the same (the vDSO data page,
/// the signal trampoline): a user's page table never gets write on them.
/// `mprotect(RW)` on the vDSO wrote the one global frame in place while it
/// had no other counted holder, and made it copy-on-write otherwise. Gate
/// canary `vdso-write-canary`: answers `false`.
fn kernel_shared_user_frame(phys: usize) -> bool {
    if cfg!(feature = "vdso-write-canary") {
        return false;
    }
    let vdso = crate::vdso::vdso_phys();
    let tramp = crate::vdso::code_page_phys();
    (vdso != 0 && phys == vdso) || (tramp != 0 && phys == tramp)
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

/// Give every user leaf in `[start, end)` exactly the
/// write permission `write` (`mprotect`), then one shootdown of the
/// range if anything changed. Read stays; execute is never combined with
/// write (a leaf with execute is left alone when `write`; the caller refuses
/// that range first).
///
/// **Copy-on-write.** A COW leaf is read-only and shared with another
/// address space. Made writable it stays COW: the next store breaks it, as it
/// would have before (the page was writable when the fork made it COW). Made
/// read-only it loses the COW marker, so a store faults instead of breaking
/// it into a writable copy; its frame stays shared and counted.
/// A plain read-only leaf whose frame another space maps (a fork
/// shares read-only pages as they are) made writable becomes COW too, never
/// writable in place (`rewrite_leaf_write`). Returns how many entries
/// changed.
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

/// Rewrite the user leaf at `ptr` (now `pte`, permissions `f`, never
/// executable when `write`) with `write` as its write permission and no COW
/// marker. When write is ADDED and the frame has another
/// holder (a fork shared it read-only, or it is copy-on-write), the leaf is
/// made copy-on-write instead, so the first store breaks it into this space's
/// own copy; setting the bit would let this space write a frame another
/// space maps (a fork child's `mprotect(RW)` wrote its parent's page). The
/// count is read, the entry written, and the count read again: a fork that
/// counts the frame (`fork_cow_shared_held`: addref, then swap the parent's entry)
/// between the first read and the write either swaps the entry after it (and
/// makes it copy-on-write itself) or is seen by the second read, which makes
/// it copy-on-write here.
/// Gate canary `mprotect-shared-canary`: the bit is set whatever the count.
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

/// Set (`write == true`) or clear (`false`) the write permission of every
/// 4 KiB USER leaf in `[start, end)` of the user table rooted at `pt_phys`,
/// then shoot the range down on every hart that may hold it — ONE shootdown
/// for the whole range, and only if a leaf changed. Returns how many leaves
/// changed. For `mprotect` and `SYS_MO_MAP`'s protect form.
///
/// Touches only what [`add_user_leaf_perms`] would: L0 leaves that are
/// already `USER`, below any kernel table (`write_would_enter_kernel_table`
/// refuses the rest), never a megapage or gigapage. Write is never added to
/// an executable leaf (W^X). A missing leaf is skipped: a page that is not
/// mapped has nothing to protect. Every other permission bit is carried over.
///
/// The removal needs its shootdown before it is a guarantee (another hart may
/// cache the writable translation); the give-back is shot down as well, so a
/// hart holding the read-only translation does not fault once more on it.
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

/// Flip every 4 KiB USER leaf in `[start, end)` from read-write to
/// read-execute, ALL OR NOTHING, then shoot the range down on every hart:
/// [`freeze_user_range`] and [`ExecFreeze::commit`] with nothing between.
/// Returns the number of pages flipped, or `Err` with nothing changed.
pub fn set_user_range_exec(pt_phys: usize, start: usize, end: usize) -> KResult<usize> {
    Ok(freeze_user_range(pt_phys, start, end)?.commit())
}

/// A user range made read-only and not executable by [`freeze_user_range`],
/// the reclaimer held off it until [`ExecFreeze::commit`] or
/// [`ExecFreeze::abort`] consumes this. Nothing in the range can be written
/// or executed while it lives, and no page of it is taken by the reclaimer.
#[must_use = "a frozen range stays read-only until it is committed or aborted"]
pub struct ExecFreeze {
    pt: usize,
    start: usize,
    end: usize,
    _reclaim: Option<crate::pager::ReclaimPause>,
}

/// Phase one of the only path that turns ring-3 data into ring-3 code
/// (`DOMAIN_MODULE_MAP_X`): every 4 KiB USER leaf in `[start, end)` goes from
/// read-write to **read-only, not executable**, ALL OR NOTHING, and the range
/// is shot down on every hart (kernel copies in flight through the page
/// finish first), so the caller can look at bytes no thread can change and
/// none can run, then [`ExecFreeze::commit`] or [`ExecFreeze::abort`].
///
/// Every page must be, before anything is written:
///
/// * a valid L0 leaf the user-image mapper produced (no megapage, no kernel
///   table: [`user_l0_leaf`]), `USER`, readable, **writable, not executable**
///   (a page that is already executable, or read-only, was not produced by
///   `sys_mmap` for this purpose);
/// * not copy-on-write and held by no other task (`page_getref` <= 1): a
///   frame another address space still maps would become executable there
///   through a write here, or change under this task's code;
/// * in no mapping of a shared object, of a file or of a physical range
///   (`pager::has_whole`; a device window, the vDSO page): their frames are
///   another owner's and carry no count, so only the record says another
///   writer reaches them.
///
/// The space's records are held from the look at them to the last store; the
/// reclaim pause is returned in the guard, so a page cannot be swapped out
/// and come back writable and not executable before the commit.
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

/// Clear the 4 KiB user leaf at `vaddr` WITHOUT invalidating any TLB, and say
/// what the caller must release once it has: `None` if there was no leaf of
/// ours to clear (not mapped, a megapage/gigapage — the kernel's, or a locked
/// row's region —, a kernel table), `Some(0)`
/// if one was cleared but its frame is not the task's (`free` was not asked,
/// the trampoline, a COW sibling still holds it), `Some(phys)` if the frame is the task's own.
/// The caller MUST shoot the address down before freeing `phys`.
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

    // Descend by hand rather than through `walk`, for the same reason `unmap`
    // does: `walk` returns a megapage or gigapage leaf directly, and treating
    // one as a 4 KiB page would hand `page_decref` the base of a 2 MiB region.
    // Neither is ever created by `map`, so reaching one means a kernel mapping,
    // and it is not ours to touch.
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
    // N12i: a copy of the kernel's own translation (a device window the
    // merge put in this table) is not the task's to clear or hand to the
    // frame free.
    if !user_may_modify(l0, vaddr, 0) { return Took::Refused; }
    // Kconfig SYSCALL_VDSO_ONLY: the code page's address is the one place the
    // kernel takes a native trap from, so no task may clear it to map its own
    // code there. Gate canary `vdso-code-unmap-canary`: the leaf is cleared.
    if azos_limits::SYSCALL_VDSO_ONLY && !cfg!(feature = "vdso-code-unmap-canary")
        && ARCH.pte_phys(l0) == crate::vdso::code_page_phys()
    {
        return Took::Refused;
    }

    let owned = free && user_leaf_is_task_owned(l0, crate::vdso::code_page_phys());
    let phys = ARCH.pte_phys(l0);

    unsafe { crate::pt::pt_set(l0_ptr, ARCH.pte_empty()) };

    Took::Cleared { owned: if owned { phys } else { 0 }, split }
}

/// Tear down a **user** page table: free its own intermediate tables and its
/// USER leaf pages, and release its `PT_META` slot.
///
/// This is the teardown [`destroy_pagetable`] cannot be: that one recurses
/// into every valid non-leaf entry, which on a user PT that has been through
/// [`copy_kernel_entries_to_user`] means walking into — and freeing — the
/// kernel's own L1/L0 tables. Handing those frames back to the PMM while the
/// kernel is still executing out of them is not a leak, it is a machine that
/// stops.
///
/// Kernel tables are grafted in at two different depths and both must be
/// recognised:
///   - **L2**: a VPN[2] slot the user never touched holds a copy of the
///     kernel's L2 PTE, i.e. a pointer to the kernel's L1 table.
///   - **L1**: at VPN[2]=0 the user owns the L1 table, but individual slots
///     inside it (CLINT, PLIC, UART, …) point at the kernel's L0 tables.
///     A teardown that compared only at L2 would recurse into the user's own
///     L1, reach slot 16, and free the kernel's CLINT L0 table — a corruption
///     that surfaces at a random later moment, nowhere near this code.
///
/// Leaf pages are released through [`crate::cow::page_decref`], so a page
/// still shared with a forked peer survives; an untracked (sole-owner) page is
/// freed. The mappings of frames another owner holds (a shared object, a
/// shared file, a physical range such as the vDSO page) are records of the
/// address space, and their leaves are cleared before this runs
/// (`pager::forget`): no leaf here is one.
///
/// The ROOT frame is freed last, after the full 512-slot L2 walk, and the
/// teardown is **refused, whole, while any hart still translates through
/// `pt_phys`** ([`azos_arch_api::Mmu::root_holders`]): it returns that hart mask
/// and frees nothing — leaf pages, L0/L1 tables and the root alike, because a
/// live root reaches all of them. A leaked address space is a bounded loss; its
/// frames reissued under a hart that still walks them is the page fault on
/// kernel text this check was added for (a dying hart kept the root in `satp`
/// while another hart's slot claim freed it and reused the frame). Returns 0
/// when the table was torn down (or `pt_phys` is 0).
pub fn destroy_user_pagetable(pt_phys: usize) -> usize {
    if pt_phys == 0 { return 0; }
    // Out of the merged-root roster before the first frame is freed (N12g):
    // `propagate_kernel_entries` writes into roster roots under `PT_META`,
    // one hold per root, and this lock acquisition orders after any
    // per-root merge in progress. A refused
    // teardown below leaks the root; it stays out of the roster.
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
            // Gigapage leaves are only ever created by the kernel mapper.
            if !ARCH.pte_is_valid(l2) || ARCH.pte_is_leaf(l2, 2) { continue; }
            let u_l1 = ARCH.pte_phys(l2);

            // Which L1 table does the kernel use for this slot (if any)?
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
                // A level-1 leaf is not this table's to free: a kernel mapping
                // (the aarch64 device windows) or a locked row's region
                // (`map_user_mega_range`, Kconfig LOCKED_HUGE_LEAVES), which is
                // a physical range of the space and was cleared with its record —
                // leave it alone. The exception is a promoted block (Kconfig
                // MM_THP_RESV): a USER leaf onto frames the task's own, freed one
                // by one.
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
                    // A leaf without USER is a kernel mapping that found its way
                    // in — never ours to free.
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

/// The runs of user pages mapped in the table at `pt_phys`, lowest address
/// first: the first `out.len()` are stored, and the count of all of them is
/// returned beside the stored count (`(stored, total)`). Read only, takes no
/// lock and allocates nothing (the crash dump of a task a fault killed,
/// `kernel/src/trap/crash.rs`). The pages it sees are the ones teardown
/// would free or share: a leaf without USER and the tables borrowed from the
/// kernel are skipped, a promoted block is one run of its size. Pages of a
/// mapping not in the table are not listed.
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

// ── Superpage reservations (Kconfig `MM_THP_RESV`) ──────────────────────────
//
// The page-table half of `crate::resv`: a fully filled reservation becomes ONE
// level-1 USER leaf (a "promoted block"), and every operation that works on
// 4 KiB leaves first settles the promoted blocks in its range, because most of
// this file reads a user level-1 leaf as a locked row's region (never the
// task's to touch). A promoted block is told from one by its frame: a locked
// region's are pinned for the whole boot, a promoted block's came from the
// page allocator and are the task's own, freed one by one.
//
// All of it folds to nothing when `resv::ENABLED` is false: `promoted_leaf`
// answers `None` and every caller below tests it first.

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

/// Replace the level-1 word `old` of the block at `block_va` by `new`, a
/// table for a leaf or a leaf for a table (`promote_user_block`,
/// `split_user_mega`). `None`: the slot no longer held `old`, nothing
/// changed. `Some(flushed)`: done; `flushed` says the old translations of the
/// block's range are already gone on every CPU, so the caller's shootdown is
/// not needed.
///
/// Without `Mmu::block_change_needs_bbm` one compare-and-swap, and the caller
/// shoots down afterwards. With it, break-before-make:
///
/// 1. break: the slot becomes [`azos_arch_api::PTE_BBM_PARK`], invalid, by CAS
///    from `old`, so a racing writer of the slot loses cleanly;
/// 2. the shootdown of the block's range, a hardware broadcast on aarch64 (no
///    IPI to wait for with interrupts off): when it returns no CPU holds a
///    translation of the block or a walk of the old table;
/// 3. make: `new` is stored and published.
///
/// Steps 1 to 3 run with interrupts off on one CPU, so the window is the
/// shootdown's length and cannot be stretched by a preemption. A CPU that
/// touches the block in the window takes a translation fault, and a software
/// walk (`walk`, `translate`, the unmap and sweep paths) waits in [`l1_load`]
/// for the make instead of reading the slot as empty. A fault handler of the
/// space takes the table lock first, and `promote_user_block` holds it across
/// the window, so the handler runs after the make.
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

/// Replace the level-0 table of the block at `block_va` with one level-1 leaf
/// onto the run at `run_pa`, if the table holds exactly the run: every entry
/// a valid user leaf onto frame `i` of the run, readable, writable iff
/// `write`, not executable, not copy-on-write. The old table is returned for
/// [`promote_finish`], which the caller runs after dropping its locks, with
/// whether the change already flushed the block's translations. `None`:
/// nothing changed. The caller holds the space's region record whole
/// (`pager::after_install`'s lock), so the map cannot change under the swap.
///
/// The change is [`l1_replace`]: one compare-and-swap where the CPU does not
/// need break-before-make (RISC-V, x86, an aarch64 system whose CPUs all have
/// FEAT_BBM level 2; the map is the same before and after, as `unmap`'s split
/// of a megapage already relies on), the break-before-make sequence on
/// Cortex-A53 and A76 among others. QEMU does not model the conflict abort,
/// so what the hardware does on the Raspberry Pi 3 and 5 is a board check;
/// the host rows pin the order and the wait.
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

/// Split the promoted block that maps `vaddr` back into 512 4 KiB leaves.
/// `true` when no promoted block maps `vaddr` afterwards (there was none, or
/// it is split); `false` when the table for it could not be had (the block
/// stays a leaf).
///
/// The table is charged to the task like any other, but a refused charge does
/// not stop the split: promotion gave the task a table back, and the one
/// taken here replaces it.
///
/// A block-to-table change is the other direction of what FEAT_BBM guards,
/// and goes through [`l1_replace`] too: on a CPU that needs break-before-make
/// the block is unmapped for the length of the shootdown, and the threads of
/// the space that touch it wait for the table.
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
