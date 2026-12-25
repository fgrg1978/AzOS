// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
use super::*;

/// Does the leaf hold one of the counts of its frame? No `USER` bit is never ours, nor a frame no free takes (device, reserved, pinned).
fn user_leaf_is_counted(l0: u64, tramp_phys: usize) -> bool {
    let phys = ARCH.pte_phys(l0);
    ARCH.pte_perms(l0).user && (tramp_phys == 0 || phys != tramp_phys) && frame_is_counted(phys)
}

fn frame_is_counted(phys: usize) -> bool {
    cfg!(feature = "teardown-owns-any-canary") || pmm::is_freeable(phys)
}

/// Give up a cleared leaf's count of `phys`, and free the frame if it was the last. After the shootdown: another holder that goes meanwhile must not be the last one while a CPU still translates here.
fn drop_leaf_count(books: pmm::Books, phys: usize) -> bool {
    let last = crate::cow::page_decref(phys);
    if last {
        pmm::free_page_of(PhysAddr::new(phys), books);
    }
    last
}

pub fn unmap_user_and_free(pt_phys: usize, vaddr: usize) -> bool {
    // A page of a promoted block splits first. `false` if the block stays whole.
    if !split_user_mega(pt_phys, vaddr) {
        return false;
    }
    match take_user_leaf(pt_phys, vaddr, true) {
        None => false,
        Some((counted, _)) => {
            // Shoot down before the free: another hart must not read a frame already reissued.
            user_shootdown(pt_phys, vaddr & !(PAGE_SIZE - 1), PAGE_SIZE);
            counted != 0 && drop_leaf_count(pmm::Books::Kernel, counted)
        }
    }
}

pub const UNMAP_BATCH_PAGES: usize = 32;

pub const UNMAP_GATHER_PAGES: usize = PAGE_SIZE / core::mem::size_of::<usize>();

pub fn unmap_user_range_and_free(pt_phys: usize, start: usize, end: usize) -> u32 {
    unmap_user_range(pt_phys, start, end, Some(pmm::Books::Kernel), &mut [])
}

/// A span of an unmapped range whose written pages the sweep reports: bit `i` of `bits` is its `i`-th part, of `memobj::written_part` pages: a page each up to 64.
/// A page counts as written when the leaf it had read dirty, or the CPU keeps no dirty state ([`leaf_written`]); a page with no leaf is not.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct WrittenSpan {
    pub start: usize,
    pub end: usize,
    pub bits: u64,
}

impl WrittenSpan {
    pub const NONE: WrittenSpan = WrittenSpan { start: 0, end: 0, bits: 0 };

    fn note(&mut self, va: usize) {
        if va >= self.start && va < self.end {
            let part = crate::memobj::written_part((self.end - self.start).div_ceil(PAGE_SIZE));
            self.bits |= 1u64 << ((va - self.start) / PAGE_SIZE / part);
        }
    }
}

/// [`unmap_user_range_and_free`] for the program of `books`, and the pages of each `spans` entry the cleared leaves had written.
pub fn unmap_user_range_and_free_tracking(pt_phys: usize, start: usize, end: usize, spans: &mut [WrittenSpan], books: pmm::Books) -> u32 {
    unmap_user_range(pt_phys, start, end, Some(books), spans)
}

/// No frame is freed. A level-1 leaf in the range goes too.
pub fn unmap_user_range_keep(pt_phys: usize, start: usize, end: usize) {
    unmap_user_range(pt_phys, start, end, None, &mut []);
}

/// [`unmap_user_range_keep`], and which of the pages were written, as [`WrittenSpan`] tells it.
pub fn unmap_user_range_written(pt_phys: usize, va: usize, pages: usize) -> u64 {
    let end = va.saturating_add(pages.saturating_mul(PAGE_SIZE));
    let mut span = [WrittenSpan { start: va & !(PAGE_SIZE - 1), end, bits: 0 }];
    unmap_user_range(pt_phys, va, end, None, &mut span);
    span[0].bits
}

/// Could a store have gone through the leaf `old`, now cleared? `true` for a CPU that keeps no dirty state and for a leaf with none: what cannot be told is taken as written.
/// A TLB that cached the leaf dirty stores until the shootdown, and the leaf read dirty then, so a store after the clear is in the bits.
#[inline]
pub fn leaf_written(old: u64) -> bool {
    !ARCH.store_marks_dirty() || ARCH.pte_hw_dirty(old) != Some(false)
}

/// On aarch64 without FEAT_BBM level 2 the run split's shootdown is a broadcast with no IPI.
pub fn clear_user_leaf_unflushed(pt_phys: usize, va: usize) -> LeafClear {
    let va = va & !(PAGE_SIZE - 1);
    match take_leaf0(pt_phys, va, false, true) {
        Took::Absent => LeafClear::Absent,
        Took::Refused => LeafClear::Refused,
        Took::Cleared { split: Some((first, pages)), written, .. } => {
            LeafClear::Cleared { va: first, pages, written: u64::from(written) << ((va - first) / PAGE_SIZE).min(63) }
        }
        Took::Cleared { split: None, written, .. } => LeafClear::Cleared { va, pages: 1, written: u64::from(written) },
    }
}

/// The dirty state of `pages` user leaves from `va`, cleared as it is read ([`Mmu::harvest_dirty`]); the caller shoots the range down before it reads the pages.
pub fn harvest_user_dirty(root: usize, va: usize, pages: usize) -> Option<u64> {
    ARCH.harvest_dirty(root, va, pages)
}

/// Then wait out the user-copy sections that may have walked the leaf.
pub fn shootdown_user_range(root: usize, va: usize, len: usize) {
    let _ = user_shootdown(root, va, len);
}

/// `free`: whose books the frames are in; none are freed without.
fn unmap_user_range(pt_phys: usize, start: usize, end: usize, free: Option<pmm::Books>, spans: &mut [WrittenSpan]) -> u32 {
    // A locked row's region is cleared whole, and never freed.
    let mut freed: u32 = 0;
    if let Some(books) = free {
        freed = release_megas(books, pt_phys, start, end);
    } else {
        clear_user_megas(pt_phys, start, end);
    }
    let mut va = start & !(PAGE_SIZE - 1);
    let span = end.saturating_sub(va).div_ceil(PAGE_SIZE);
    let ceiling = azos_limits::TLB_FLUSH_CEILING_PAGES as usize;
    // `unmap-stack-batch-canary`: never borrowed, a shootdown per 32 pages.
    let mut gather = if span > UNMAP_BATCH_PAGES && !cfg!(feature = "unmap-stack-batch-canary") {
        pmm::NewFrames::one().ok()
    } else {
        None
    };
    let mut on_stack = [0usize; UNMAP_BATCH_PAGES];
    // A word is written before it is read: the page need not be zeroed.
    let frames: &mut [usize] = match gather.as_mut() {
        Some(p) => &mut p.words()[..UNMAP_GATHER_PAGES],
        None => &mut on_stack,
    };
    while va < end {
        let batch_start = va;
        let mut n = 0;
        let mut cleared = false;
        let mut i = 0;
        while i < frames.len() && va < end {
            if let Some((counted, written)) = take_user_leaf(pt_phys, va, free.is_some()) {
                cleared = true;
                if written {
                    spans.iter_mut().for_each(|s| s.note(va));
                }
                if counted != 0 { frames[n] = counted; n += 1; }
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
            freed = freed.saturating_add(u32::from(free.is_some_and(|books| drop_leaf_count(books, f))));
        }
    }
    freed
}

/// Take the leaf table `word` names out of entry `vpn1` of the level-1 table `l1`, if no word of it is in use.
/// `PT_META` for the look and the swap: a device window recorded meanwhile is merged into every root under that lock, into this table before the look or, after the swap, as a link to the kernel's own.
/// Mutant `fork-prune-unlocked`: no lock.
#[cfg(any(test, feature = "ktest", feature = "personality-linux", feature = "personality-foreign"))]
pub(crate) fn unhook_blank_table(l1: usize, vpn1: usize, word: u64) -> bool {
    let _merges = PT_META.lock();
    let blank = next_present(ARCH.pte_phys(word), 0, entries_per_table()) >= entries_per_table();
    if blank {
        prune_hook();
    }
    blank && crate::pt::pt_cas(pt_word(l1, vpn1), word, ARCH.pte_empty()).is_ok()
}

/// Host suites only: run between the look of [`unhook_blank_table`] and its swap.
#[cfg(not(target_os = "none"))]
static PRUNE_HOOK: SpinLock<Option<fn()>> = SpinLock::new(None);

#[cfg(not(target_os = "none"))]
pub fn shim_set_prune_hook(hook: Option<fn()>) {
    *PRUNE_HOOK.lock() = hook;
}

#[cfg(all(
    not(target_os = "none"),
    any(test, feature = "ktest", feature = "personality-linux", feature = "personality-foreign")
))]
fn prune_hook() {
    let h = PRUNE_HOOK.lock().take();
    if let Some(h) = h {
        h();
    }
}

#[cfg(all(target_os = "none", any(feature = "ktest", feature = "personality-linux", feature = "personality-foreign")))]
#[inline(always)]
fn prune_hook() {}

/// After the caller's shootdown of that root.
#[cfg(any(test, feature = "ktest", feature = "personality-linux", feature = "personality-foreign"))]
pub(crate) fn release_pruned_tables(root: usize, tables: &[usize]) {
    for &t in tables {
        pmm::free_page(PhysAddr::new(t));
        let _ = table_charge(root, TableCharge::Return);
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum UserPage {
    /// Nothing there, or a page the reclaimer has taken out.
    Missing,
    Leaf { exec: bool },
    Other,
}

/// Every address space maps the same frames. Canary `vdso-write-canary`: answers `false`.
fn kernel_shared_user_frame(phys: usize) -> bool {
    if cfg!(feature = "vdso-write-canary") {
        return false;
    }
    let vdso = crate::vdso::vdso_phys();
    let tramp = crate::vdso::code_page_phys();
    (vdso != 0 && phys == vdso) || (tramp != 0 && phys == tramp) || crate::sealed::contains(phys)
}

pub fn user_leaf_is_kernel_shared(pt_phys: usize, vaddr: usize) -> bool {
    user_leaf(pt_phys, vaddr).is_some_and(|(pte, _)| ARCH.pte_perms(pte).user && kernel_shared_user_frame(ARCH.pte_phys(pte)))
}

pub fn user_page(pt_phys: usize, vaddr: usize) -> UserPage {
    if write_would_enter_kernel_table(pt_phys, vaddr) {
        return UserPage::Other;
    }
    match settled(pt_phys, vaddr) {
        Ok(l) => {
            let f = ARCH.pte_perms(l.pte);
            // A promoted block is one user leaf too.
            let block = crate::resv::ENABLED && l.level == 1 && block_leaf(l.pte).is_some();
            if f.user && (block || ARCH.pte_is_leaf(l.pte, 0)) { UserPage::Leaf { exec: f.exec } } else { UserPage::Other }
        }
        Err(w) if w == ARCH.pte_empty() => UserPage::Missing,
        Err(_) => UserPage::Other,
    }
}

/// Execute is never combined with write. A read-only leaf another space maps becomes COW.
pub fn protect_user_range(pt_phys: usize, start: usize, end: usize, write: bool) -> usize {
    change_user_write(pt_phys, start, end, write, ProtectCount::Changed)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ProtectCount {
    Changed,
    Dense,
    Sparse,
}

/// Count each page covered by a downgrade, including already read-only leaves.
/// An empty slot in a sparse object takes its permissions from the holder on fault.
pub fn protect_memobj_mapping(root: usize, va: usize, pages: usize, write: bool, sparse: bool) -> usize {
    if va & (PAGE_SIZE - 1) != 0 { return 0; }
    let Some(end) = pages.checked_mul(PAGE_SIZE).and_then(|bytes| va.checked_add(bytes)) else { return 0 };
    let count = if sparse { ProtectCount::Sparse } else { ProtectCount::Dense };
    change_user_write(root, va, end, write, count)
}

fn change_user_write(pt_phys: usize, start: usize, end: usize, write: bool, count: ProtectCount) -> usize {
    if start >= end { return 0; }
    let first = start & !(PAGE_SIZE - 1);
    let mut va = first;
    let mut covered = 0;
    while va < end {
        if crate::resv::ENABLED && (va == first || va & (MEGA_SIZE - 1) == 0) {
            if let Some((next, pages)) = protect_mega(pt_phys, va, start, end, write, count) {
                covered += pages;
                va = next;
                continue;
            }
        }
        if !write_would_enter_kernel_table(pt_phys, va) {
            match walk_level(pt_phys, va, false, false) {
                Ok((ptr, 0)) => {
                    break_contig_run(pt_phys, va, ptr, false);
                    covered += usize::from(rewrite_leaf_write(ptr, write, count));
                }
                Err(KernelError::NotMapped) if !write && count == ProtectCount::Sparse => covered += 1,
                _ => {}
            }
        }
        va = va.saturating_add(PAGE_SIZE);
    }
    // A verified sparse hole can still have a reclaim shootdown in flight.
    if covered != 0 {
        user_shootdown(pt_phys, first, va - first);
    }
    covered
}

/// The leaf stays as it is: not a user page, execute or a kernel-shared frame never gains write, a COW leaf keeps its sharing, or it already says `write`.
fn protect_keeps(pte: u64, write: bool) -> bool {
    let f = ARCH.pte_perms(pte);
    let cow = ARCH.pte_is_cow(pte);
    !f.user
        || (write && (f.exec || kernel_shared_user_frame(ARCH.pte_phys(pte))))
        || (write && cow)
        || (f.write == write && !cow)
}

/// A fresh arm64 descriptor sets AF. A permission rewrite must keep the sampled bit.
fn write_leaf_word(w: u64, write: bool, level: usize) -> Option<u64> {
    let f = ARCH.pte_perms(w);
    let perms = PagePerms { write, dirty: f.dirty || (level == 1 && write), ..f };
    let word = ARCH.pte_make_leaf(ARCH.pte_phys(w), perms, level).ok()?;
    let accessed = ARCH.pte_accessed_bit();
    Some((word & !accessed) | (w & accessed) | keep_global(w))
}

/// Rewrites the level-0 leaf at `ptr` to `write` if its permissions allow it. Every attempt starts from the word the entry holds then, so what the MMU (accessed, dirty), a COW break or reclaim did meanwhile is kept or judged again, never overwritten.
fn rewrite_leaf_write(ptr: *mut u64, write: bool, count: ProtectCount) -> bool {
    let slot = pt_slot(ptr);
    // Canary `mprotect-shared-canary`: the bit is set whatever the count.
    let checked = write && !cfg!(feature = "mprotect-shared-canary");
    let first = slot.load(Ordering::Acquire);
    let next = |w: u64| {
        if !ARCH.pte_is_valid(w) || !ARCH.pte_is_leaf(w, 0) || protect_keeps(w, write)
            || (write && ARCH.pte_phys(w) != ARCH.pte_phys(first))
        {
            return None;
        }
        let phys = ARCH.pte_phys(w);
        let word = write_leaf_word(w, write, 0)?;
        // Adding write to a frame another space maps is a COW grant.
        Some(if checked && crate::cow_table::page_is_shared(phys) { ARCH.pte_share_cow(word) } else { word })
    };
    // Canary `rewrite-leaf-store-canary`: the word of the first load is stored whatever the entry holds by then.
    let replaced = if cfg!(feature = "rewrite-leaf-store-canary") {
        next(first).map(|n| {
            pt_put(ptr, n);
            first
        })
    } else {
        crate::pt::pt_replace_from(slot, first, next)
    };
    let Some(old) = replaced else {
        if write || count == ProtectCount::Changed { return false; }
        let w = slot.load(Ordering::Acquire);
        let f = ARCH.pte_perms(w);
        return (w == ARCH.pte_empty() && count == ProtectCount::Sparse)
            || (ARCH.pte_is_valid(w) && ARCH.pte_is_leaf(w, 0) && f.user && !f.write && !ARCH.pte_is_cow(w));
    };
    if checked {
        // A fork that addrefs between the first count and the install is caught by this second one.
        let phys = ARCH.pte_phys(old);
        crate::pt::pt_update(
            slot,
            |w| ARCH.pte_is_valid(w) && ARCH.pte_is_leaf(w, 0) && ARCH.pte_phys(w) == phys
                && ARCH.pte_perms(w).write && !ARCH.pte_is_cow(w) && crate::cow_table::page_is_shared(phys),
            |w| ARCH.pte_share_cow(w),
        );
    }
    true
}

/// The removal's shootdown is what makes the loss of write a guarantee.
pub fn set_user_range_write(pt_phys: usize, start: usize, end: usize, write: bool) -> usize {
    protect_user_range(pt_phys, start, end, write)
}

pub fn set_user_range_exec(pt_phys: usize, start: usize, end: usize) -> KResult<usize> {
    Ok(freeze_user_range(pt_phys, start, end)?.commit())
}

/// The reclaimer stays off until [`ExecFreeze::commit`] or [`ExecFreeze::abort`].
#[must_use = "a frozen range stays read-only until it is committed or aborted"]
pub struct ExecFreeze {
    pt: usize,
    start: usize,
    end: usize,
    _reclaim: Option<crate::pager::ReclaimPause>,
}

/// The only path that turns ring-3 data into code. `Err` changes nothing.
pub fn freeze_user_range(pt_phys: usize, start: usize, end: usize) -> KResult<ExecFreeze> {
    if start & (PAGE_SIZE - 1) != 0 || end <= start || end & (PAGE_SIZE - 1) != 0 {
        return Err(KernelError::InvalidArg);
    }
    // The checks below read level-0 leaves only. A block that cannot be split refuses.
    if crate::resv::ENABLED {
        let mut b = start & !(MEGA_SIZE - 1);
        while b < end {
            if !split_user_mega(pt_phys, b) { return Err(KernelError::OutOfMemory); }
            b = match b.checked_add(MEGA_SIZE) { Some(v) => v, None => break };
        }
    }
    // A marker swapped in between the read and the store would land on a frame being freed.
    // Gate canary `exec-reclaim-canary`: not held.
    let space = crate::aspace::current_with_root(pt_phys);
    // Nothing says which pages are another owner's. Canary `exec-no-space-canary`: they are.
    if space.is_none() && !cfg!(feature = "exec-no-space-canary") {
        return Err(KernelError::InvalidArg);
    }
    let reclaim = if cfg!(feature = "exec-reclaim-canary") {
        None
    } else {
        space.and_then(crate::pager::reclaim_pause)
    };
    // Canary `exec-flip-unlocked-canary`: the lock is dropped after the look.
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
        let pte: u64 = pt_peek(l0_ptr);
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
            let pte: u64 = pt_peek(l0_ptr);
            let f = ARCH.pte_perms(pte);
            // Host canary `exec-freeze-executable-canary`: executable already.
            let ro = PagePerms { write: false, exec: cfg!(feature = "exec-freeze-executable-canary"), ..f };
            let word = ARCH.pte_make_leaf(ARCH.pte_phys(pte), ro, 0).map_err(mmu_error_to_kernel_error)?;
            pt_put(l0_ptr, word);
        }
        va += PAGE_SIZE;
    }
    drop(records);
    user_shootdown(pt_phys, start, end - start);
    Ok(ExecFreeze { pt: pt_phys, start, end, _reclaim: reclaim })
}

impl ExecFreeze {
    /// Instruction-cache synchronisation is the caller's.
    pub fn commit(self) -> usize {
        let mut changed = 0usize;
        let mut va = self.start;
        while va < self.end {
            if let Some(l0_ptr) = user_l0_leaf(self.pt, va) {
                let pte: u64 = pt_peek(l0_ptr);
                let f = ARCH.pte_perms(pte);
                // Gate canary only (`lx-wx-canary`): leave the page writable too.
                let rx = PagePerms { write: cfg!(feature = "lx-wx-canary"), exec: true, ..f };
                if let Ok(word) = ARCH.pte_make_leaf(ARCH.pte_phys(pte), rx, 0) {
                    pt_put(l0_ptr, word);
                    changed += 1;
                }
            }
            va += PAGE_SIZE;
        }
        user_shootdown(self.pt, self.start, self.end - self.start);
        changed
    }

    /// The freeze proved the frames are the caller's own, so `books` are the caller's too.
    pub fn abort(self, books: pmm::Books) {
        let (pt, start, end) = (self.pt, self.start, self.end);
        drop(self);
        unmap_user_range_and_free_tracking(pt, start, end, &mut [], books);
    }
}


#[cfg(not(target_os = "none"))]
static EXEC_HOOK: SpinLock<Option<fn()>> = SpinLock::new(None);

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

fn user_l0_leaf(pt_phys: usize, vaddr: usize) -> Option<*mut u64> {
    if write_would_enter_kernel_table(pt_phys, vaddr) { return None; }
    let l2t = l2_table(pt_phys, vaddr);
    if no_l2(l2t) { return None; }
    let vpn2 = ARCH.vpn(vaddr, 2);
    let l2: u64 = pt_read(l2t, vpn2);
    if !ARCH.pte_is_valid(l2) || ARCH.pte_is_leaf(l2, 2) { return None; }
    let vpn1 = ARCH.vpn(vaddr, 1);
    let l1 = l1_read(crate::addr::phys_to_virt(ARCH.pte_phys(l2) + vpn1 * 8) as *const u64);
    if !ARCH.pte_is_valid(l1) || ARCH.pte_is_leaf(l1, 1) { return None; }
    let vpn0 = ARCH.vpn(vaddr, 0);
    let l0_ptr = (crate::addr::phys_to_virt(ARCH.pte_phys(l1) + vpn0 * 8)) as *mut u64;
    // A member of a contiguous run is handed out as a plain leaf.
    break_contig_run(pt_phys, vaddr, l0_ptr, false);
    let l0: u64 = pt_peek(l0_ptr);
    if !ARCH.pte_is_valid(l0) || !ARCH.pte_is_leaf(l0, 0) { return None; }
    Some(l0_ptr)
}

/// The frame whose count the caller gives up once it has shot the address down (0: none), and whether the leaf read as written.
fn take_user_leaf(pt_phys: usize, vaddr: usize, free: bool) -> Option<(usize, bool)> {
    match take_leaf0(pt_phys, vaddr, free, false) {
        Took::Cleared { counted, written, .. } => Some((counted, written)),
        Took::Absent | Took::Refused => None,
    }
}

enum Took {
    Absent,
    Refused,
    /// `counted`: the frame whose count the leaf held, 0 when none. `split`: the run was split in place and not yet shot down. `written`: the leaf read as written when it went ([`leaf_written`]); a split with no leaf of its own says `true`.
    Cleared { counted: usize, split: Option<(usize, usize)>, written: bool },
}

fn take_leaf0(pt_phys: usize, vaddr: usize, free: bool, defer: bool) -> Took {
    if write_would_enter_kernel_table(pt_phys, vaddr) { return Took::Refused; }

    // `walk` returns a superpage leaf. Treating that as 4 KiB would decref a 2 MiB base.
    let l2t = l2_table(pt_phys, vaddr);
    if no_l2(l2t) { return Took::Absent; }
    let vpn2 = ARCH.vpn(vaddr, 2);
    let l2: u64 = pt_read(l2t, vpn2);
    if !ARCH.pte_is_valid(l2) { return Took::Absent; }
    if ARCH.pte_is_leaf(l2, 2) { return Took::Refused; }

    let vpn1 = ARCH.vpn(vaddr, 1);
    let l1 = l1_read(crate::addr::phys_to_virt(ARCH.pte_phys(l2) + vpn1 * 8) as *const u64);
    if !ARCH.pte_is_valid(l1) { return Took::Absent; }
    if ARCH.pte_is_leaf(l1, 1) { return Took::Refused; }

    let vpn0 = ARCH.vpn(vaddr, 0);
    let l0_ptr = (crate::addr::phys_to_virt(ARCH.pte_phys(l1) + vpn0 * 8)) as *mut u64;
    // Cleared alone, the rest of the run would keep translating it.
    let split = break_contig_run(pt_phys, vaddr, l0_ptr, defer);
    let l0: u64 = pt_peek(l0_ptr);
    if !ARCH.pte_is_valid(l0) || !ARCH.pte_is_leaf(l0, 0) {
        return if split.is_some() { Took::Cleared { counted: 0, split, written: true } } else { Took::Absent };
    }
    if !user_may_modify(l0, vaddr, 0) { return Took::Refused; }
    // The code page stays.
    if crate::vdso::code_frame_pinned(ARCH.pte_phys(l0)) {
        return Took::Refused;
    }

    let slot = pt_slot(l0_ptr);
    // The word replaced is the last one: a store the walker recorded since `l0` was read is in it, or the copy a break swapped in, whose frame is then the leaf's.
    let old = crate::pt::pt_replace_from(slot, l0, |_| Some(ARCH.pte_empty())).unwrap_or(l0);

    let counted = free && user_leaf_is_counted(old, crate::vdso::code_page_phys());
    Took::Cleared { counted: if counted { ARCH.pte_phys(old) } else { 0 }, split, written: leaf_written(old) }
}

/// [`destroy_user_pagetable_of`] for tables no program ran on: a refused free is the kernel's.
pub fn destroy_user_pagetable(pt_phys: usize) -> CpuMask {
    destroy_user_pagetable_of(pt_phys, pmm::Books::Kernel)
}

/// `books`: whose frames the leaves name; the tables are the kernel's.
/// Refused whole while any hart still translates through it: a reissued frame faults in kernel text.
pub fn destroy_user_pagetable_of(pt_phys: usize, books: pmm::Books) -> CpuMask {
    if pt_phys == 0 { return CpuMask::EMPTY; }
    // Out of the roster before the first frame is freed. A refused teardown leaks the root.
    meta_set_merged(pt_phys, false);

    let holders = ARCH.root_holders(pt_phys);
    if !holders.is_empty() {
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
            let l2: u64 = pt_read(u_l2, vpn2);
            if !ARCH.pte_is_valid(l2) || ARCH.pte_is_leaf(l2, 2) { continue; }
            let u_l1 = ARCH.pte_phys(l2);

            let k_l1 = if k_l2 != 0 {
                let kpte: u64 = pt_read(k_l2, vpn2);
                if ARCH.pte_is_valid(kpte) && !ARCH.pte_is_leaf(kpte, 2) { ARCH.pte_phys(kpte) } else { 0 }
            } else { 0 };

            if k_l1 != 0 && k_l1 == u_l1 {
                continue;
            }
            // canary `kernel-l1-copy`'s copy, leaked rather than walked.
            if base == 0 && kernel_only_slot(vpn2) {
                continue;
            }

            let mut vpn1_next = 0usize;
            loop {
                let vpn1 = crate::vmm::next_valid(u_l1, vpn1_next, entries_per_table());
                if vpn1 >= entries_per_table() { break; }
                vpn1_next = vpn1 + 1;
                let l1: u64 = pt_read(u_l1, vpn1);
                // A promoted block is the task's own frames. A locked region's are not.
                if !ARCH.pte_is_valid(l1) { continue; }
                if ARCH.pte_is_leaf(l1, 1) {
                    if crate::resv::ENABLED && ARCH.pte_perms(l1).user
                        && !locked_region_frame(ARCH.pte_phys(l1))
                    {
                        let _ = free_mega_frames(books, ARCH.pte_phys(l1));
                    }
                    continue;
                }
                let u_l0 = ARCH.pte_phys(l1);

                if k_l1 != 0 {
                    let kl1: u64 = pt_read(k_l1, vpn1);
                    if ARCH.pte_is_valid(kl1) && !ARCH.pte_is_leaf(kl1, 1) && ARCH.pte_phys(kl1) == u_l0 {
                        continue;
                    }
                }

                let mut vpn0_next = 0usize;
                loop {
                    let vpn0 = crate::vmm::next_valid(u_l0, vpn0_next, entries_per_table());
                    if vpn0 >= entries_per_table() { break; }
                    vpn0_next = vpn0 + 1;
                    let l0: u64 = pt_read(u_l0, vpn0);
                    if !ARCH.pte_is_valid(l0) || !ARCH.pte_is_leaf(l0, 0) { continue; }
                    // A run's words may all name its base (riscv64): each member frees its own frame.
                    let l0 = if ARCH.pte_is_contig(l0) && !cfg!(feature = "teardown-run-base-canary") {
                        ARCH.pte_contig_member(l0, vpn0 % ARCH.contig_run_pages().max(1))
                    } else {
                        l0
                    };
                    // No CPU is on this root: `root_holders` above.
                    if user_leaf_is_counted(l0, tramp_phys) {
                        let _ = drop_leaf_count(books, ARCH.pte_phys(l0));
                    }
                }
                pmm::free_page(PhysAddr::new(u_l0));
            }
            pmm::free_page(PhysAddr::new(u_l1));
        }

        Ok(())
    });
    free_user_upper_tables(pt_phys, kpt);

    meta_remove(pt_phys);
    pmm::free_page(PhysAddr::new(pt_phys));
    CpuMask::EMPTY
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UserRun {
    pub start: usize,
    pub end: usize,
    pub read: bool,
    /// A copy-on-write page counts as writable: the task's next store succeeds.
    pub write: bool,
    pub exec: bool,
}

/// No lock and no allocation: a fault-killed task's crash dump. A promoted block is one run.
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
            let mut vpn1 = 0usize;
            while vpn1 < entries_per_table() {
                let slot = pt_word(u_l1, vpn1);
                let l1_va = base | (vpn2 << L2_SHIFT) | (vpn1 << L1_SHIFT);
                vpn1 += 1;
                let l1 = l1_load(slot);
                if !ARCH.pte_is_valid(l1) { continue; }
                if ARCH.pte_is_leaf(l1, 1) {
                    if ARCH.pte_perms(l1).user { acc.page(l1_va, MEGA_SIZE, l1); }
                    continue;
                }
                let u_l0 = ARCH.pte_phys(l1);
                if k_l1 != 0 {
                    let kl1 = l1_load(pt_word(k_l1, vpn1 - 1));
                    if ARCH.pte_is_valid(kl1) && !ARCH.pte_is_leaf(kl1, 1) && ARCH.pte_phys(kl1) == u_l0 { continue; }
                }
                let scanned = crate::uaccess::walking(|| {
                    if l1_peek(slot) != l1 { return false; }
                    for (vpn0, e) in table_words(u_l0).iter().enumerate() {
                        let l0 = e.load(Ordering::Relaxed);
                        if !ARCH.pte_is_valid(l0) || !ARCH.pte_is_leaf(l0, 0) || !ARCH.pte_perms(l0).user { continue; }
                        acc.page(l1_va | (vpn0 << PAGE_SHIFT), PAGE_SIZE, l0);
                    }
                    true
                });
                // A sibling promoted the block since the first read: the slot is looked at again.
                if !scanned { vpn1 -= 1; }
            }
        }
        Ok(())
    });
    acc.flush();
    (acc.stored, acc.total)
}

// A user level-1 leaf is otherwise a locked row's region. A promoted block's frames are the task's.

const _: () = assert!(crate::resv::BLOCK_SIZE == MEGA_SIZE);

/// Pinned for the whole boot (`pmm::F_PINNED`), which no promoted block's frame is.
fn locked_region_frame(pa: usize) -> bool {
    pmm::frame_state(pa).is_some_and(|f| f & crate::frame::F_PINNED != 0)
}

/// No frame is freed: the row keeps its region.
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

pub(super) fn user_l1_slot(pt_phys: usize, vaddr: usize) -> Option<&'static core::sync::atomic::AtomicU64> {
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

fn promoted_leaf(pt_phys: usize, vaddr: usize) -> Option<(&'static core::sync::atomic::AtomicU64, u64)> {
    if !crate::resv::ENABLED {
        return None;
    }
    let slot = user_l1_slot(pt_phys, vaddr)?;
    let w = l1_load(slot);
    block_leaf(w).map(|_| (slot, w))
}

/// The permissions of `w` when it is a promoted user block of this space.
fn block_leaf(w: u64) -> Option<PagePerms> {
    let f = ARCH.pte_perms(w);
    let ours = ARCH.pte_is_valid(w) && ARCH.pte_is_leaf(w, 1) && f.user && !locked_region_frame(ARCH.pte_phys(w));
    ours.then_some(f)
}

/// A reservation is made only where no level-1 entry exists yet.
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

/// With break-before-make: park (`PTE_BBM_PARK`), shoot down, then store, interrupts off.
/// A walker waits in [`l1_load`] rather than reading the park as empty.
fn l1_replace(pt_phys: usize, block_va: usize, slot: &core::sync::atomic::AtomicU64, old: u64, new: u64) -> Option<bool> {
    if !ARCH.block_change_needs_bbm() {
        return crate::pt::pt_cas(slot, old, new).ok().map(|_| false);
    }
    use azos_arch_api::Interrupts;
    let irq = ARCH.disable_all();
    let broke = crate::pt::pt_cas(slot, old, azos_arch_api::PTE_BBM_PARK).is_ok();
    if broke {
        PARK.hold();
        user_shootdown(pt_phys, block_va, MEGA_SIZE);
        crate::pt::pt_store(slot, new, Ordering::Release);
        PARK.leave();
        // The walker sees the word.
        ARCH.flush_tlb_page(block_va);
    }
    ARCH.restore(irq);
    broke.then_some(true)
}

/// One CAS, or the break-before-make sequence on Cortex-A53 and A76. QEMU does not model the conflict abort.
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

/// Outside every lock. `flushed` means the break already reached the walk caches.
pub(crate) fn promote_finish(pt_phys: usize, block_va: usize, old_l0: usize, flushed: bool) {
    if !flushed {
        // On RISC-V an `sfence.vma` that names an address reaches leaf entries only.
        // `promote-ranged-flush-canary`: the block's range only.
        if cfg!(feature = "promote-ranged-flush-canary") {
            user_shootdown(pt_phys, block_va, MEGA_SIZE);
        } else {
            user_shootdown(pt_phys, 0, azos_arch_api::TLB_ALL);
        }
    }
    pmm::free_page(PhysAddr::new(old_l0));
    let _ = table_charge(pt_phys, TableCharge::Return);
}

/// A refused table charge does not stop the split: promotion gave a table back.
pub(crate) fn split_user_mega(pt_phys: usize, vaddr: usize) -> bool {
    let Some((slot, w)) = promoted_leaf(pt_phys, vaddr) else { return true };
    let base = ARCH.pte_phys(w);
    let perms = ARCH.pte_perms(w);
    // The pages of a block two spaces share are shared.
    let cow = ARCH.pte_is_cow(w);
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
        let word = ARCH.pte_make_leaf(base + i * PAGE_SIZE, perms, 0).expect("re-encoding a decoded leaf");
        crate::pt::pt_store(pt_word(l0, i), if cow { ARCH.pte_share_cow(word) } else { word }, Ordering::Relaxed);
    }
    let block = vaddr & !(MEGA_SIZE - 1);
    let Some(flushed) = l1_replace(pt_phys, block, slot, w, ARCH.pte_make_table(l0)) else {
        pmm::free_page(PhysAddr::new(l0));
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

/// The first frame of the promoted block at `block_va`.
pub(crate) fn user_block(pt_phys: usize, block_va: usize) -> Option<usize> {
    promoted_leaf(pt_phys, block_va).map(|(_, w)| ARCH.pte_phys(w))
}

/// Map the promoted block at `block_va` of `proot`, over the run at `pa`, in `croot` too: read-only in both, and copy-on-write when
/// `write` (the mapping's own access) says a store has to be served. A reference of the child's is held on each frame. `Ok(false)`:
/// the block is no longer there. Whatever the answer, the parent's leaf may have lost write: the caller shoots the parent down.
pub(crate) fn share_user_block(proot: usize, croot: usize, block_va: usize, pa: usize, write: bool) -> KResult<bool> {
    let Some((slot, first)) = promoted_leaf(proot, block_va) else { return Ok(false) };
    let ours = |w: u64| block_leaf(w).is_some() && ARCH.pte_phys(w) == pa;
    // Accessed, Dirty or a sibling's protect may change the word: taken again as it now is.
    let mut cur = first;
    while ours(cur) && ARCH.pte_perms(cur).write {
        match crate::pt::pt_cas(slot, cur, ARCH.pte_share_cow(cur)) {
            Ok(_) => cur = ARCH.pte_share_cow(cur),
            Err(now) => cur = now,
        }
    }
    if !ours(cur) {
        return Ok(false);
    }
    map_mega(croot, block_va, pa, PagePerms { write: false, ..ARCH.pte_perms(cur) })?;
    if write {
        let leaf = promoted_leaf(croot, block_va).filter(|&(slot, w)| crate::pt::pt_cas(slot, w, ARCH.pte_share_cow(w)).is_ok());
        // No CPU runs on the child yet, so nobody else writes its tables.
        leaf.ok_or(KernelError::AlreadyMapped)?;
    }
    Ok(true)
}

/// Is a frame of the block at `pa` held by another space too?
fn block_is_shared(pa: usize) -> bool {
    (0..crate::resv::BLOCK_PAGES).any(|i| !crate::cow_table::page_is_sole(pa + i * PAGE_SIZE))
}

/// A store to a block that is copy-on-write. When this space is the last to hold every page of it, the block may be written again,
/// whole; else it goes back to pages, and the caller breaks the one stored to. `Some(Ok(false))`: look again. `None`: no such
/// block, the caller looks at the page.
///
/// Canary `mega-cow-no-split-canary`: the block is made writable under the other space.
pub(crate) fn break_shared_block(pt_phys: usize, vaddr: usize) -> Option<KResult<bool>> {
    let (slot, w) = promoted_leaf(pt_phys, vaddr)?;
    let block = vaddr & !(MEGA_SIZE - 1);
    if !ARCH.pte_is_cow(w) {
        // A sibling's store got it back first, and this one faulted through the old translation.
        return ARCH.pte_perms(w).write.then(|| {
            ARCH.flush_tlb_page(vaddr);
            Ok(true)
        });
    }
    let pa = ARCH.pte_phys(w);
    if block_is_shared(pa) && !cfg!(feature = "mega-cow-no-split-canary") {
        return Some(if split_user_mega(pt_phys, vaddr) { Ok(false) } else { Err(KernelError::OutOfMemory) });
    }
    let Ok(whole) = ARCH.pte_make_leaf(pa, ARCH.pte_perms(ARCH.pte_break_cow(w)), 1) else {
        return Some(Err(KernelError::EncodeFailed));
    };
    if crate::pt::pt_cas(slot, w, whole).is_err() {
        return Some(Ok(false));
    }
    // A fork that counted a frame between the look and the swap loses nothing: the block is copy-on-write again before anybody is told.
    let sole = (0..crate::resv::BLOCK_PAGES).all(|i| crate::cow_table::page_forget_if_sole(pa + i * PAGE_SIZE));
    if !sole && !cfg!(feature = "mega-cow-no-split-canary") {
        let _ = crate::pt::pt_cas(slot, whole, w);
    }
    user_shootdown(pt_phys, block, MEGA_SIZE);
    Some(Ok(sole || cfg!(feature = "mega-cow-no-split-canary")))
}

/// Split every promoted block of a root.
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

fn free_mega_frames(books: pmm::Books, base: usize) -> u32 {
    let mut n = 0u32;
    for i in 0..entries_per_table() {
        let pa = base + i * PAGE_SIZE;
        n += u32::from(frame_is_counted(pa) && drop_leaf_count(books, pa));
    }
    n
}

fn free_user_mega(books: pmm::Books, pt_phys: usize, block_va: usize) -> u32 {
    let Some((slot, w)) = promoted_leaf(pt_phys, block_va) else { return 0 };
    if crate::pt::pt_cas(slot, w, ARCH.pte_empty()).is_err() {
        return 0;
    }
    user_shootdown(pt_phys, block_va, MEGA_SIZE);
    free_mega_frames(books, ARCH.pte_phys(w))
}

/// A block that cannot be split stays mapped.
fn release_megas(books: pmm::Books, pt_phys: usize, start: usize, end: usize) -> u32 {
    if !crate::resv::ENABLED {
        return 0;
    }
    let mut freed = 0u32;
    let mut b = start & !(MEGA_SIZE - 1);
    while b < end {
        if promoted_leaf(pt_phys, b).is_some() {
            if b >= start && b + MEGA_SIZE <= end {
                freed = freed.saturating_add(free_user_mega(books, pt_phys, b));
            } else {
                let _ = split_user_mega(pt_phys, b);
            }
        }
        b = match b.checked_add(MEGA_SIZE) { Some(v) => v, None => break };
    }
    freed
}

/// A block that cannot be split is restricted whole when write is taken away.
fn protect_mega(pt_phys: usize, va: usize, start: usize, end: usize, write: bool, count: ProtectCount) -> Option<(usize, usize)> {
    let (slot, first) = promoted_leaf(pt_phys, va)?;
    let base = va & !(MEGA_SIZE - 1);
    let limit = base.checked_add(MEGA_SIZE)?;
    let whole = start <= base && limit <= end;
    if !whole && split_user_mega(pt_phys, va) {
        return None;
    }
    let next_va = limit.min(end);
    let pages = (next_va - va).div_ceil(PAGE_SIZE);
    if !whole && write {
        return Some((next_va, 0));
    }
    let next = |w: u64| {
        block_leaf(w)?;
        if ARCH.pte_phys(w) != ARCH.pte_phys(first) || protect_keeps(w, write) {
            return None;
        }
        let word = write_leaf_word(w, write, 1)?;
        // A read-only block another space maps gains no write: a store breaks it.
        Some(if write && block_is_shared(ARCH.pte_phys(w)) { ARCH.pte_share_cow(word) } else { word })
    };
    let replaced = if cfg!(feature = "protect-mega-single-cas-canary") {
        next(first).is_some_and(|word| crate::pt::pt_cas(slot, first, word).is_ok())
    } else {
        crate::pt::pt_replace_from(slot, first, next).is_some()
    };
    if replaced {
        return Some((next_va, pages));
    }
    let w = l1_load(slot);
    let f = block_leaf(w)?; // A demotion leaves level-0 entries for the caller to visit.
    let covered = !write && count != ProtectCount::Changed && ARCH.pte_phys(w) == ARCH.pte_phys(first)
        && !f.write && !ARCH.pte_is_cow(w);
    Some((next_va, if covered { pages } else { 0 }))
}
