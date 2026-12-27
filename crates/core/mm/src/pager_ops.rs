// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
use super::*;
use crate::cow::page_decref_kept;

/// One pass. A wider range is cut in passes, so the stack stays this size.
const MAX_PIECES: usize = 8;
/// Past this, leftover chunks stay with the object until it ends.
const CHUNKS_FREED: usize = MAX_MAP_BYTES / (anon_obj::PER_CHUNK * PAGE_SIZE) + 2;

/// Before the sweep: once this returns, no fault can commit a page in the range. `Full` leaves the set untouched.
/// Never sleeps: a file's last unpin waits for [`memobj::memobj_paged_unpins_due`].
pub fn release_range(r: SpaceRef, s: usize, e: usize) -> Result<usize, MapError> {
    release_range_tracking(r, s, e, 0, &mut [])
}

/// As `release_range`, reading the dirty state of shared file leaves as they are removed.
/// Each tracked file window stays in flight until the caller finishes its unmap.
pub fn release_range_tracking(r: SpaceRef, s: usize, e: usize, tid: u32, spans: &mut [vmm::WrittenSpan]) -> Result<usize, MapError> {
    unsealed(r, s, e)?;
    // File and shared-object mappings go whole or not at all, or the page cache's mapping count is wrong. Asked of the whole range first.
    if !r.lock().filter(|sp| sp.recorded).is_none_or(|sp| sp.set.whole_cut_ok(s, e)) {
        return Err(MapError::Invalid);
    }
    // Wider than one pass, cut at record ends. Only a record that holds the whole range needs a free record, and then it is the only one.
    let (mut from, mut owed) = (s, 0);
    loop {
        let cut = pass_end(r, from, e);
        owed += release_pass(r, from, cut, tid, spans)?;
        if cut >= e {
            return Ok(owed);
        }
        from = cut;
    }
}

/// Where the pass over `[s, e)` ends: `e`, or the end of the last record that fits [`MAX_PIECES`].
fn pass_end(r: SpaceRef, s: usize, e: usize) -> usize {
    // Canary `release-one-pass-canary`: one pass whatever the count.
    if cfg!(feature = "release-one-pass-canary") {
        return e;
    }
    let Some(sp) = r.lock().filter(|sp| sp.recorded) else { return e };
    if sp.set.overlapping(s, e) <= MAX_PIECES {
        return e;
    }
    let mut end = e;
    let mut k = 0;
    sp.set.for_each_overlap(s, e, |_, b, _| {
        k += 1;
        if k == MAX_PIECES {
            end = b;
        }
    });
    end
}

/// After the leaves that may name it are gone on every hart.
fn free_scratch(root: usize, backing: Backing) {
    if let Backing::Obj { scratch: page @ 1.., .. } = backing {
        anon_obj::free_page(root, page);
    }
}

/// The sweep of a shared range found no leaf where a page was just taken from its object: the taker's shootdown may be still to come.
fn shoot_owed(root: usize, a: usize, b: usize) {
    if memobj::memobj_shots_owed() {
        vmm::shootdown_user_range(root, a, b - a);
    }
}

fn release_pass(r: SpaceRef, s: usize, e: usize, tid: u32, spans: &mut [vmm::WrittenSpan]) -> Result<usize, MapError> {
    let root = r.root();
    let mut pieces = [(0usize, 0usize, false, Backing::Anon { obj: 0 }, 0usize); MAX_PIECES];
    let mut np = 0;
    // The objects no mapping names after the cut.
    let mut dead: [Option<anon_obj::Owned>; MAX_PIECES] = [const { None }; MAX_PIECES];
    {
        let Some(mut sp) = r.lock().filter(|sp| sp.recorded) else { return Ok(0) };
        let cut = sp.cut(s, e, &mut dead, |a, b, m| {
            pieces[np] = (a, b, m.charged(), m.backing, m.page_index(a));
            np += 1;
        })?;
        if cut == 0 {
            return Ok(0);
        }
    }
    // The cut breaks every reservation it touches: the fault path needs the block whole.
    break_range(root, s, e);
    // SAFETY: every cut of a space that runs is made under its group's `mm_lock`; the others are of a space no task runs.
    let held = unsafe { MmHeld::assume() };
    // Outside the lock, and a piece is up to 64 MiB, so interrupts stay on. `paid` is reserved pages the task paid for; committed ones are the sweep's.
    let mut paid = 0usize;
    let mut committed = 0usize;
    let mut paid_committed = 0usize;
    for &(a, b, pays, backing, off) in &pieces[..np] {
        let n = (b - a) / PAGE_SIZE;
        let (here, out) = match backing {
            Backing::Anon { obj } => {
                // The pages of the pool in the piece are gone with it.
                zpool_discard(r.key(), a, b);
                // SAFETY: destroyed below, or still named by a mapping that `held` keeps from being cut. No mapping names these pages, so nothing else reaches their slots.
                let o = unsafe { anon_obj::get(&held, obj) };
                let (mut here, mut out) = (0usize, 0usize);
                let lifted = committed;
                o.for_each(off, off + n, |_, slot| match slot::decode(slot.swap(slot::EMPTY, Ordering::AcqRel)) {
                    Some(slot::Slot::Frame(_)) => here += 1,
                    // In transit: still charged, and its store fails now, so the sweep never sees this committed page.
                    Some(slot::Slot::Marker(PageMarker::InTransit, _)) => committed += 1,
                    // In the pool or swap: the reclaimer already gave the charge back.
                    Some(slot::Slot::Marker(..)) => out += 1,
                    _ => {}
                });
                // Whoever lifted the page shoots it down with no lock held, and the caller gives the address to another mapping.
                // Mutant `unmap-lifted-unshot`: left to them.
                if committed != lifted {
                    vmm::shootdown_user_range(root, a, b - a);
                }
                (here, out)
            }
            Backing::File { shared, obj } => {
                let mut here = 0usize;
                let mut va = a;
                while va < b {
                    here += matches!(vmm::user_page(root, va), vmm::UserPage::Leaf { .. }) as usize;
                    va += PAGE_SIZE;
                }
                if shared {
                    if let Some(span) = spans.iter_mut().find(|span| span.start == a && span.end == b) {
                        let _ = memobj::memobj_unmap_hold_ref(tid, obj, a);
                        if !cfg!(feature = "mm-rmap-missing-canary") {
                            span.bits = vmm::unmap_user_range_written(root, a, n);
                        }
                    } else {
                        unmap_shared(root, a, b);
                    }
                    shoot_owed(root, a, b);
                }
                (here, 0)
            }
            Backing::Obj { .. } | Backing::Phys { .. } => {
                unmap_shared(root, a, b);
                shoot_owed(root, a, b);
                free_scratch(root, backing);
                (0, 0)
            }
        };
        committed += here;
        if pays {
            paid += n;
            paid_committed += here + out;
        }
    }
    // Slot chunks no remaining mapping covers, unhooked under the lock and freed after it.
    let mut chunks: [Option<crate::pmm::WordPage>; CHUNKS_FREED] = [const { None }; CHUNKS_FREED];
    let mut nc = 0;
    if let Some(mut sp) = r.lock().filter(|sp| sp.recorded) {
        sp.committed = sp.committed.saturating_sub(committed);
        if !cfg!(feature = "slot-chunk-kept-canary") {
            for &(a, b, _, backing, _) in &pieces[..np] {
                let Backing::Anon { obj } = backing else { continue };
                // None: it is dead.
                let Some(at) = sp.set.as_slice().iter().find(|m| m.anon_obj() == Some(obj)).map(|m| m.start) else { continue };
                let span = anon_obj::PER_CHUNK * PAGE_SIZE;
                let mut c = a / span;
                while c * span < b && nc < CHUNKS_FREED {
                    let (lo, hi) = (c * span, (c + 1) * span);
                    let covered = sp.set.as_slice().iter().any(|m| m.anon_obj() == Some(obj) && m.start < hi && lo < m.end);
                    if !covered {
                        if let Some(chunk) = anon_obj::take_chunk(&held, &mut sp, at, c) {
                            chunks[nc] = Some(chunk);
                            nc += 1;
                        }
                    }
                    c += 1;
                }
            }
        }
        if sp.set.is_empty() {
            sp.close_unused();
        }
    }
    for chunk in chunks[..nc].iter_mut().filter_map(Option::take) {
        anon_obj::free_chunk(root, chunk);
    }
    for o in dead.into_iter().flatten() {
        o.destroy(root);
    }
    // The file mappings are gone: their users in the page cache with them.
    for &(_, _, _, backing, _) in &pieces[..np] {
        if let Backing::File { obj, .. } = backing {
            memobj::memobj_paged_region_drop_later_ref(obj);
        }
    }
    Ok(paid - paid_committed)
}

/// Committed pages are the caller's to re-protect. `Full` leaves the set untouched.
pub fn protect_range(r: SpaceRef, s: usize, e: usize, write: bool) -> Result<(), MapError> {
    unsealed(r, s, e)?;
    let res = match r.lock().filter(|sp| sp.recorded) {
        // A file or shared-object mapping keeps the permission it was mapped with: the page cache's dirty record is made from it.
        Some(sp) if sp.set.has_whole(s, e) => Err(MapError::Invalid),
        Some(mut sp) => sp.set.protect_range(s, e, write),
        None => Ok(()),
    };
    // Frames not handed out yet go back. What is installed is the sweep's.
    if res.is_ok() {
        break_range(r.root(), s, e);
    }
    res
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Swap {
    Swapped,
    /// The leaf is not the old word any more: nothing changed.
    Lost,
    /// A fork holds the space: nothing changed. The break waits on the counter read before the look.
    Held(u32),
}

/// Not while a fork holds the space: a sibling may still store through a writable translation of the old frame. The break waits and the store faults again.
/// Canary `cow-break-during-fork-canary`: it goes through.
/// Canary `cow-slot-canary`: the slot stays on the old frame.
/// `leaf` is where the break found `old`: under the lock it must still be the page's entry, or its table was promoted away and freed.
pub(crate) fn cow_swap(root: usize, va: usize, leaf: vmm::PtSlot, old: u64, new: u64) -> Swap {
    let seq = MARKER_SEQ.load(Ordering::Acquire);
    before_install();
    let guard = crate::aspace::with_root(root).and_then(|r| r.lock());
    if guard.as_ref().is_some_and(|sp| sp.forking != 0) && !cfg!(feature = "cow-break-during-fork-canary") {
        drop(guard);
        held_hook();
        return Swap::Held(seq);
    }
    let slot = guard.as_ref().and_then(|sp| anon_slot(sp, va));
    let Some(leaf) = vmm::leaf0_again(root, va, leaf) else { return Swap::Lost };
    if crate::pt::pt_cas(leaf, old, new).is_err() {
        return Swap::Lost;
    }
    if let Some(s) = slot.filter(|_| !cfg!(feature = "cow-slot-canary")) {
        let _ = s.compare_exchange(
            slot::frame(ARCH.pte_phys(old)),
            slot::frame(ARCH.pte_phys(new)),
            Ordering::AcqRel,
            Ordering::Acquire,
        );
    }
    Swap::Swapped
}

/// Write the `len` bytes at `va` in place again: `leaf` goes from `old`, copy-on-write, to `new`, if this space alone holds the
/// frames (`sole`). `false`: a fork held the space and is over, so look again. `true`: done, or the entry or the count is not
/// what the break saw, and the store faults again.
///
/// Only a fork of this space can count a frame it holds alone. The clone counts the pages of anonymous mappings under this lock:
/// either `sole` sees the count, or the clone finds the leaf writable, takes write away and shoots it down. The walk counts all
/// other pages without the lock, so for those the fork's hold is waited out.
///
/// Canary `cow-reuse-unlocked-canary`: the lock is not taken, and a store can land in a frame a child has.
pub(crate) fn cow_reuse<'a>(
    root: usize,
    va: usize,
    len: usize,
    (old, new): (u64, u64),
    leaf: impl FnOnce() -> Option<&'a AtomicU64>,
    sole: impl FnOnce() -> bool,
) -> bool {
    let seq = MARKER_SEQ.load(Ordering::Acquire);
    let space = crate::aspace::with_root(root).filter(|_| !cfg!(feature = "cow-reuse-unlocked-canary"));
    let guard = space.and_then(|r| r.lock());
    if guard.as_ref().is_some_and(|sp| sp.forking != 0 && sp.anon_at(va).is_none()) {
        drop(guard);
        held_hook();
        wait_fork_end(seq);
        return false;
    }
    if !sole() {
        return true;
    }
    reuse_hook(false);
    let written = leaf().is_some_and(|l| crate::pt::pt_cas(l, old, new).is_ok());
    reuse_hook(true);
    drop(guard);
    if written {
        // Drop the stale read-only translation, or the next store faults again.
        vmm::user_shootdown(root, va, len);
    }
    true
}

/// Host suites only: run in a break in place, with `false` once it has decided and `true` once it has written the entry.
#[cfg(not(target_os = "none"))]
static REUSE_HOOK: SpinLock<Option<fn(bool)>> = SpinLock::new(None);

#[cfg(not(target_os = "none"))]
pub fn shim_set_reuse_hook(hook: Option<fn(bool)>) {
    *REUSE_HOOK.lock() = hook;
}

#[cfg(not(target_os = "none"))]
fn reuse_hook(written: bool) {
    let h = *REUSE_HOOK.lock();
    if let Some(h) = h {
        h(written);
    }
}

#[cfg(target_os = "none")]
#[inline(always)]
fn reuse_hook(_: bool) {}

/// Sleep until the fork that held the space at marker counter `seq` has ended.
pub(crate) fn wait_fork_end(seq: u32) {
    MARKER_WAIT.wait_if_for(azos_sync::waitstat::Site::PagerStore, || MARKER_SEQ.load(Ordering::Acquire) == seq);
}

/// Host suites only: run when a fault or a break finds its space held by a fork and waits.
#[cfg(not(target_os = "none"))]
static HELD_HOOK: SpinLock<Option<fn()>> = SpinLock::new(None);

#[cfg(not(target_os = "none"))]
pub fn shim_set_held_hook(hook: Option<fn()>) {
    *HELD_HOOK.lock() = hook;
}

#[cfg(not(target_os = "none"))]
pub(super) fn held_hook() {
    let h = *HELD_HOOK.lock();
    if let Some(h) = h {
        h();
    }
}

#[cfg(target_os = "none")]
#[inline(always)]
pub(super) fn held_hook() {}

/// One read of each parent slot, so a sibling's commit is shared or a zero page of the child's own. Returns the child's uncommitted reserved pages.
/// The caller holds `mm_lock`. The child's tables are charged by `take_current_pt_build`, not built under the running task's root.
pub fn fork_clone(mm: &impl MmLock, parent: SpaceRef, child: SpaceRef) -> Result<usize, MapError> {
    let held = MmHeld::of(mm);
    let r = fork_clone_twinned(&held, parent, child);
    if r.is_ok() {
        inherit_seals(parent, child);
    }
    // The twins served this fork only.
    let mut buf = [Mapping::anon(0, 0, false, 0, 0); FORK_BATCH];
    let mut at = 0;
    loop {
        let n = mappings_from(parent, at, &mut buf);
        if n == 0 {
            break;
        }
        let Some(sp) = parent.lock().filter(|sp| sp.recorded) else { break };
        for (_, o) in buf[..n].iter().filter_map(|m| sp.anon_at(m.start)) {
            o.set_twin(0);
        }
        at += n;
    }
    r
}

fn fork_clone_twinned(held: &MmHeld<'_>, parent: SpaceRef, child: SpaceRef) -> Result<usize, MapError> {
    // Batches move under one space's lock at a time, so no path holds two. `held`: the parent's objects live.
    let mut buf = [Mapping::anon(0, 0, false, 0, 0); FORK_BATCH];
    let mut reserved = 0;
    let mut copied_any = false;
    let mut at = 0;
    loop {
        let n = {
            let Some(sp) = parent.lock().filter(|sp| sp.recorded) else { break };
            if at == 0 {
                reserved = sp.set.charged_pages();
            }
            let rs = &sp.set.as_slice()[at.min(sp.set.len())..];
            let n = rs.len().min(FORK_BATCH);
            buf[..n].copy_from_slice(&rs[..n]);
            n
        };
        if n == 0 {
            break;
        }
        // A shared file's pages stay in the cache. A physical range is inherited when its record says so.
        for m in buf[..n].iter().filter(|m| m.inherited()) {
            let mut cm = *m;
            if cfg!(feature = "file-lease-child-unshared-canary") {
                cm.lease = crate::mapping::NO_LEASE;
            }
            let mut made = None;
            if let Backing::Anon { obj } = m.backing {
                // SAFETY: the name in a record of the parent, whose group's `mm_lock` `held` stands for.
                let o = unsafe { anon_obj::get(held, obj) };
                if o.twin() == 0 {
                    let Some(t) = anon_obj::create_twin(o) else {
                        drop_records(child);
                        return Err(MapError::Full);
                    };
                    o.set_twin(t.id());
                    made = Some(t);
                }
                cm.backing = Backing::Anon { obj: o.twin() };
            }
            let res = match child.lock() {
                Some(mut c) => {
                    if !copied_any {
                        c.open();
                        c.committed = 0;
                        copied_any = true;
                    }
                    // In order and never joining: the parent's set is already folded.
                    c.set.insert(cm)
                }
                None => Err(MapError::Full),
            };
            if let Err(e) = res {
                // Named by no mapping. `fork_clone` clears the parent's twins.
                if let Some(t) = made {
                    t.destroy(child.root());
                }
                // No page-cache count was taken for the child's records yet.
                drop_records(child);
                return Err(e);
            }
            // The child's record names it now.
            let _ = made.map(anon_obj::Owned::hand_over);
            // Leaves after the record, so a refusal's `drop_records` clears what was copied.
            if matches!(m.backing, Backing::Phys { .. }) {
                if let Err(e) = crate::cow::fork_share_range(parent.root(), child.root(), m.start, m.pages(), false) {
                    drop_records(child);
                    return Err(if matches!(e, KernelError::OutOfMemory | KernelError::Quota) { MapError::Full } else { MapError::Invalid });
                }
            }
        }
        at += n;
    }
    if !copied_any {
        return Ok(0);
    }
    // Every private file count is taken before anything below can refuse, so `forget` gives back exactly what was taken.
    if !LATE_FILE_COUNTS {
        count_files(child, &mut buf);
    }
    // Compressed pages are a share of the pool entries the copied markers name.
    if injected(Inject::PoolShare) || zpool_dup(parent.key(), child.key()).is_err() {
        forget(child);
        return Err(MapError::Full);
    }
    let mut c = Cloned { frames: 0, marked: 0, downgraded: false };
    let r = clone_objects(held, parent, child, &mut buf, &mut c);
    // No hart may keep a writable translation of a frame the child now shares, including a clone that is about to be refused.
    if c.downgraded {
        vmm::user_shootdown(parent.root(), 0, azos_arch_api::TLB_ALL);
    }
    if let Err(e) = r {
        forget(child);
        return Err(e);
    }
    if let Some(mut sp) = child.lock().filter(|sp| sp.recorded) {
        sp.committed = c.frames;
    }
    // A page behind a marker is not charged: the reclaimer already gave the charge back.
    Ok(reserved.saturating_sub(c.frames).saturating_sub(c.marked))
}

/// Canary `fork-file-count-late-canary`: file counts are taken per record, after the pool's share, so a refusal's `forget` gives back counts never taken.
const LATE_FILE_COUNTS: bool = cfg!(feature = "fork-file-count-late-canary");

/// One page-cache count for every private file mapping of `child`.
fn count_files(child: SpaceRef, buf: &mut [Mapping; FORK_BATCH]) {
    let mut at = 0;
    loop {
        let n = mappings_from(child, at, buf);
        if n == 0 {
            return;
        }
        for m in &buf[..n] {
            if let Backing::File { .. } = m.backing {
                count_file(m);
            }
        }
        at += n;
    }
}

/// The child's copy of a file record holds the page cache's object and, for a private mapping, the lease it reads under.
fn count_file(m: &Mapping) {
    if let Backing::File { obj, .. } = m.backing {
        memobj::memobj_paged_region_add_ref(obj);
        lease_hold(m.lease, LeaseOp::Take);
    }
}

/// A refusal the host suites inject into the clone.
#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Inject {
    /// The pool refuses to share the parent's entries.
    PoolShare = 1,
    /// The first batch of an anonymous mapping's slots is refused.
    Slots = 2,
}

#[cfg(not(target_os = "none"))]
static INJECT: AtomicU32 = AtomicU32::new(0);

/// Host suites only: refuse the clone at `at` (none: never).
#[cfg(not(target_os = "none"))]
pub fn shim_inject(at: Option<Inject>) {
    INJECT.store(at.map_or(0, |a| a as u32), Ordering::SeqCst);
}

#[cfg(not(target_os = "none"))]
fn injected(at: Inject) -> bool {
    INJECT.load(Ordering::SeqCst) == at as u32
}

#[cfg(target_os = "none")]
#[inline(always)]
fn injected(_: Inject) -> bool {
    false
}

/// What [`clone_objects`] gave the child.
struct Cloned {
    /// Pages the child holds in a frame (shared with the parent).
    frames: usize,
    /// Pages the child holds behind a pool marker.
    marked: usize,
    /// A writable leaf of the parent became read-only: it needs a shootdown.
    downgraded: bool,
}

/// Charged mappings into the child's twins. Anonymous slots via [`clone_slots`]. Private file pages are leaves the walk already shared.
fn clone_objects(held: &MmHeld<'_>, parent: SpaceRef, child: SpaceRef, buf: &mut [Mapping; FORK_BATCH], c: &mut Cloned) -> Result<(), MapError> {
    let mut at = 0;
    loop {
        let n = mappings_from(parent, at, buf);
        if n == 0 {
            return Ok(());
        }
        for m in buf[..n].iter().filter(|m| m.charged()) {
            match m.backing {
                Backing::Anon { obj } => {
                    // SAFETY: the name in a record of the parent, whose group's `mm_lock` `held` stands for, and its twin, which
                    // a record of the child names and the child has not run.
                    let (po, co) = unsafe {
                        let po = anon_obj::get(held, obj);
                        (po, anon_obj::get(held, po.twin()))
                    };
                    clone_slots(parent, child, m, po, co, c)?;
                }
                Backing::File { .. } => {
                    vmm::for_each_leaf_in(child.root(), m.start, m.end, |_, _| c.frames += 1);
                    if LATE_FILE_COUNTS {
                        count_file(m);
                    }
                }
                Backing::Obj { .. } | Backing::Phys { .. } => {}
            }
        }
        at += n;
    }
}

/// Canary `cow-shared-write-canary`: a shared frame stays writable in the parent and is mapped writable in the child.
const SHARE_READ_ONLY: bool = !cfg!(feature = "cow-shared-write-canary");

/// Slots [`clone_slots`] reads under the parent's lock at a time.
const CLONE_BATCH: usize = 64;

/// The extra reference is taken before either leaf names the frame shared. Read under the parent's lock a batch at a time, so a sibling's break has not freed it.
/// The parent leaf goes read-only only while it still names that frame. [`ForkHold`] keeps reclaim off the parent. On refusal, references already in the child's leaves are its teardown's.
fn clone_slots(
    parent: SpaceRef,
    child: SpaceRef,
    m: &Mapping,
    po: &anon_obj::AnonObj,
    co: &anon_obj::AnonObj,
    c: &mut Cloned,
) -> Result<(), MapError> {
    let (proot, croot) = (parent.root(), child.root());
    let span = PAGE_SIZE * ARCH.entries_per_table();
    let mut words = [slot::EMPTY; CLONE_BATCH];
    let mut va = m.start;
    while va < m.end {
        let end = (va | (span - 1)).saturating_add(1).min(m.end);
        if crate::resv::ENABLED {
            if end - va == vmm::MEGA_SIZE && clone_block(parent, child, m, po, co, va, c)? {
                va = end;
                continue;
            }
            // A block the mapping holds in part, or one whose slots say otherwise, goes page by page.
            if !vmm::split_user_mega(proot, va) {
                return Err(MapError::Full);
            }
        }
        // The two leaf tables of this span, looked up at its first frame.
        let mut tables: Option<(Option<vmm::PtSlot>, vmm::PtSlot)> = None;
        let mut at = va;
        while at < end {
            let n = ((end - at) / PAGE_SIZE).min(CLONE_BATCH);
            let first = m.page_index(at);
            if !read_batch(parent, po, first, &mut words[..n])? {
                at += n * PAGE_SIZE;
                continue;
            }
            let r = if injected(Inject::Slots) {
                Err((0, MapError::Full))
            } else {
                clone_batch(proot, croot, m, co, at, first, &words[..n], &mut tables, c)
            };
            if r.is_ok() && zpool::ENABLED && ZSTORED.load(Ordering::Relaxed) != 0 {
                drop_stale_shares(child.key(), at, &words[..n]);
            }
            if let Err((k, e)) = r {
                // The pages of the batch not given to the child.
                give_back(&words[k..n]);
                return Err(e);
            }
            at += n * PAGE_SIZE;
        }
        va = end;
    }
    Ok(())
}

/// The promoted block of the parent at `va`, whole, as one leaf of the child's: a reference on each frame, both leaves read-only, and
/// a store of either side splits its own ([`vmm::break_shared_block`]). `false`: no such block, nothing was given.
fn clone_block(
    parent: SpaceRef,
    child: SpaceRef,
    m: &Mapping,
    po: &anon_obj::AnonObj,
    co: &anon_obj::AnonObj,
    va: usize,
    c: &mut Cloned,
) -> Result<bool, MapError> {
    let (proot, croot) = (parent.root(), child.root());
    let Some(pa) = vmm::user_block(proot, va) else { return Ok(false) };
    let first = m.page_index(va);
    // As [`give_back`]: the first `n` frames of the block.
    let give_block_back = |n: usize| (0..n).for_each(|i| page_decref_kept(pa + i * PAGE_SIZE));
    let mut words = [slot::EMPTY; CLONE_BATCH];
    let mut taken = 0;
    while taken < crate::resv::BLOCK_PAGES {
        let n = CLONE_BATCH.min(crate::resv::BLOCK_PAGES - taken);
        let any = read_batch(parent, po, first + taken, &mut words[..n]).inspect_err(|_| give_block_back(taken))?;
        if !any || words[..n].iter().enumerate().any(|(k, &w)| slot::frame_of(w) != Some(pa + (taken + k) * PAGE_SIZE)) {
            give_back(&words[..n]);
            give_block_back(taken);
            return Ok(false);
        }
        taken += n;
    }
    // The child's slot chunks before its leaf, so that nothing can refuse once the leaf is there.
    let slots = (0..taken).try_for_each(|i| child_slot(croot, co, first + i).map(|_| ()));
    c.downgraded = true;
    let shared = slots.and_then(|()| vmm::share_user_block(proot, croot, va, pa, m.write).map_err(|_| MapError::Full));
    if shared != Ok(true) {
        give_block_back(taken);
        return shared;
    }
    for i in 0..taken {
        give_slot(child_slot(croot, co, first + i)?, slot::frame(pa + i * PAGE_SIZE));
    }
    if zpool::ENABLED && ZSTORED.load(Ordering::Relaxed) != 0 {
        zpool_discard(child.key(), va, va + vmm::MEGA_SIZE);
    }
    c.frames += taken;
    Ok(true)
}

/// A sibling's restore installed the page before the hold and dropped the parent's pool entry only after the share, so no child slot names it.
fn drop_stale_shares(ckey: usize, at: usize, words: &[u64]) {
    if !words.iter().any(|&w| matches!(slot::decode(w), Some(slot::Slot::Marker(..)))) {
        zpool_discard(ckey, at, at + words.len() * PAGE_SIZE);
        return;
    }
    for (k, &w) in words.iter().enumerate() {
        if slot::frame_of(w).is_some() {
            let va = at + k * PAGE_SIZE;
            zpool_discard(ckey, va, va + PAGE_SIZE);
        }
    }
}

/// Parent slot words of pages `first..` into `out`, each frame's reference taken, under the parent's lock. `false`: every one is empty.
#[inline(never)]
fn read_batch(parent: SpaceRef, po: &anon_obj::AnonObj, first: usize, out: &mut [u64]) -> Result<bool, MapError> {
    let Some(_sp) = parent.lock().filter(|sp| sp.recorded) else { return Err(MapError::Invalid) };
    let run = po.run(first, out.len());
    let mut any = slot::EMPTY;
    for k in 0..out.len() {
        let w = match run {
            Some(r) => r[k].load(Ordering::Relaxed),
            None => po.slot(first + k).map_or(slot::EMPTY, |s| s.load(Ordering::Relaxed)),
        };
        if let Some(f) = slot::frame_of(w) {
            if crate::cow::page_addref(f).is_err() {
                give_back(&out[..k]);
                return Err(MapError::Invalid);
            }
        }
        out[k] = w;
        any |= w;
    }
    Ok(any != slot::EMPTY)
}

/// The references [`read_batch`] took on the frames of `words`. The parent's slot holds each frame until the clone ends: an unmap waits
/// for `mm_lock`, and a break, reclaim and compaction for the fork's hold.
fn give_back(words: &[u64]) {
    words.iter().filter_map(|&w| slot::frame_of(w)).for_each(page_decref_kept);
}

/// Parent slot words into the child. `Err((k, _))`: pages `k..` were not given, and their references are the caller's.
#[allow(clippy::too_many_arguments, reason = "one parameter per input of a clone batch")]
#[inline(never)]
fn clone_batch(
    proot: usize,
    croot: usize,
    m: &Mapping,
    co: &anon_obj::AnonObj,
    at: usize,
    first: usize,
    words: &[u64],
    tables: &mut Option<(Option<vmm::PtSlot>, vmm::PtSlot)>,
    c: &mut Cloned,
) -> Result<(), (usize, MapError)> {
    let n = words.len();
    let base = leaf_index(at);
    // The child's slots of the batch, their chunk taken now if it has none.
    let run = match co.run(first, n) {
        Some(r) => Some(r),
        None => {
            let k = words.iter().position(|&w| w != slot::EMPTY).unwrap_or(0);
            child_slot(croot, co, first + k).map_err(|e| (k, e))?;
            co.run(first, n)
        }
    };
    for (k, &word) in words.iter().enumerate() {
        let f = match slot::decode(word) {
            Some(slot::Slot::Empty) => continue,
            Some(slot::Slot::Frame(f)) => f,
            // Canary `fork-marker-canary`: the child's slot stays empty.
            Some(slot::Slot::Marker(PageMarker::Compressed | PageMarker::Swapped, _)) if cfg!(feature = "fork-marker-canary") => continue,
            Some(slot::Slot::Marker(PageMarker::Compressed | PageMarker::Swapped, _)) => {
                let cs = match run {
                    Some(r) => &r[k],
                    None => child_slot(croot, co, first + k).map_err(|e| (k, e))?,
                };
                give_slot(cs, word);
                c.marked += 1;
                continue;
            }
            // In transit: the hold waited every store out, and starts none.
            _ => return Err((k, MapError::Invalid)),
        };
        let (pl, cl) = match *tables {
            Some(t) => t,
            None => *tables.insert(leaf_tables(proot, croot, at).map_err(|e| (k, e))?),
        };
        let cs = match run {
            Some(r) => &r[k],
            None => child_slot(croot, co, first + k).map_err(|e| (k, e))?,
        };
        let idx = base.wrapping_add(k);
        // Entry `idx` of each leaf table for this span.
        let parent_entry = pl.map(|p| p.add(idx));
        // A shared leaf is written one page at a time: the run it may belong to is split first.
        if let Some(a) = parent_entry.filter(|_| !cfg!(feature = "fork-run-kept-canary")) {
            vmm::split_contig_leaf(proot, at + k * PAGE_SIZE, a);
        }
        let parent_leaf = parent_entry.map(vmm::pt_slot);
        let leaf = share_leaf(parent_leaf, f, m.write, c).map_err(|e| (k, e))?;
        let cw = vmm::pt_slot(cl.add(idx));
        // From the empty word only: the child's root is in the merged roster, and a word there is nobody's to replace.
        if crate::pte_install::install(cw, ARCH.pte_empty(), leaf).is_err() {
            return Err((k, MapError::Invalid));
        }
        give_slot(cs, slot::frame(f));
        c.frames += 1;
    }
    Ok(())
}

/// The child's slot word of a page the clone gives it.
fn give_slot(slot: &AtomicU64, word: u64) {
    slot.store(word, Ordering::Release);
}

fn child_slot<'o>(croot: usize, co: &'o anon_obj::AnonObj, i: usize) -> Result<&'o AtomicU64, MapError> {
    if let Some(s) = co.slot(i) {
        return Ok(s);
    }
    let mut spare = Spare::take(croot, co.missing(i)).map_err(|_| MapError::Full)?;
    co.slot_fill(i, &mut spare).ok_or(MapError::Full)
}

#[inline(always)]
fn leaf_index(va: usize) -> usize {
    (va / PAGE_SIZE) % ARCH.entries_per_table()
}

/// Parent leaf table (none if absent) and the child's, built now. A block leaf in the parent is refused: [`clone_slots`] passed it whole or split it.
fn leaf_tables(proot: usize, croot: usize, va: usize) -> Result<(Option<vmm::PtSlot>, vmm::PtSlot), MapError> {
    let k = leaf_index(va);
    let pl = match vmm::walk_level(proot, va, false, false) {
        // Entry `k` of a leaf table: back to its first one.
        Ok((p, 0)) => Some(p.sub(k)),
        Ok(_) => return Err(MapError::Invalid),
        Err(_) => None,
    };
    match vmm::walk_level(croot, va, true, false) {
        Ok((p, 0)) => Ok((pl, p.sub(k))),
        _ => Err(MapError::Full),
    }
}

/// Under the fork's hold a `Frame(f)` slot's leaf names `f`. A leaf naming another frame is `Invalid`: the next fault would install `f` writable under a child that maps it.
fn share_leaf(leaf: Option<&AtomicU64>, f: usize, write: bool, c: &mut Cloned) -> Result<u64, MapError> {
    if let Some(a) = leaf {
        let mut cur = a.load(Ordering::Acquire);
        while ARCH.pte_is_valid(cur) && ARCH.pte_is_leaf(cur, 0) && ARCH.pte_phys(cur) == f {
            if !SHARE_READ_ONLY {
                return Ok(cur);
            }
            if !ARCH.pte_perms(cur).write {
                return Ok(if write { ARCH.pte_share_cow(cur) } else { cur });
            }
            let shared = ARCH.pte_share_cow(cur);
            // Accessed, Dirty, or a sibling may change the word: taken again as it now is.
            match crate::pt::pt_cas(a, cur, shared) {
                Ok(_) => {
                    c.downgraded = true;
                    return Ok(shared);
                }
                Err(now) => cur = now,
            }
        }
    }
    // Canary `fork-leafless-frame-canary`: the child's word is made from the mapping, and the parent keeps a slot it may install writable.
    if cfg!(feature = "fork-leafless-frame-canary") {
        let perms = PagePerms { user: true, read: true, write, exec: false, accessed: true, dirty: write, ..PagePerms::USER_RW };
        let w = ARCH.pte_make_leaf(f, perms, 0).map_err(|_| MapError::Invalid)?;
        return Ok(if write { ARCH.pte_share_cow(w) } else { w });
    }
    Err(MapError::Invalid)
}

/// Host suites only: run once just before a fault's install or a break's swap takes the space's lock.
#[cfg(not(target_os = "none"))]
static INSTALL_HOOK: SpinLock<Option<fn()>> = SpinLock::new(None);

#[cfg(not(target_os = "none"))]
pub fn shim_set_install_hook(hook: Option<fn()>) {
    *INSTALL_HOOK.lock() = hook;
}

#[cfg(not(target_os = "none"))]
pub(super) fn before_install() {
    let h = INSTALL_HOOK.lock().take();
    if let Some(h) = h {
        h();
    }
}

#[cfg(target_os = "none")]
#[inline(always)]
pub(super) fn before_install() {}

/// Host suites only: run once a fault's leaf is published, before its flush.
#[cfg(not(target_os = "none"))]
static PUBLISHED_HOOK: SpinLock<Option<fn()>> = SpinLock::new(None);

#[cfg(not(target_os = "none"))]
pub fn shim_set_published_hook(hook: Option<fn()>) {
    *PUBLISHED_HOOK.lock() = hook;
}

#[cfg(not(target_os = "none"))]
pub(super) fn leaf_published() {
    let hook = *PUBLISHED_HOOK.lock();
    if let Some(h) = hook {
        h();
    }
}

#[cfg(target_os = "none")]
#[inline(always)]
pub(super) fn leaf_published() {}

/// Ranges the fork walk leaves alone, in address order. Anonymous and inherited physical ranges are [`fork_clone`]'s (`true` builds the child's leaf table). Shared frames stay with their owner.
#[cfg(any(test, feature = "ktest", feature = "personality-linux", feature = "personality-foreign"))]
pub(crate) fn passed_ranges(r: SpaceRef) -> Result<alloc::vec::Vec<crate::cow::PassedRange>, MapError> {
    let mut out = alloc::vec::Vec::new();
    // The caller holds the group's layout lock: the set is the same twice.
    // Canary `fork-passes-nothing-canary`: the walk passes no mapping.
    let Some(n) = r.lock().filter(|sp| sp.recorded && !cfg!(feature = "fork-passes-nothing-canary")).map(|sp| sp.set.len()) else {
        return Ok(out);
    };
    out.try_reserve_exact(n).map_err(|_| MapError::Full)?;
    if let Some(sp) = r.lock().filter(|sp| sp.recorded) {
        out.extend(
            sp.set.as_slice().iter().filter(|m| m.anon_obj().is_some() || m.maps_shared_frames()).map(|m| (m.start, m.end, m.inherited(), m.maps_shared_frames())),
        );
    }
    Ok(out)
}

/// Calls `f` with the lease group of each private file record of `r`. `false` from `f` stops the walk and is returned.
pub fn lease_groups(r: SpaceRef, mut f: impl FnMut(u32) -> bool) -> bool {
    let mut buf = [Mapping::anon(0, 0, false, 0, 0); FORK_BATCH];
    let mut at = 0;
    loop {
        let n = mappings_from(r, at, &mut buf);
        if n == 0 {
            return true;
        }
        if !buf[..n].iter().filter(|m| m.lease != NO_LEASE).all(|m| f(m.lease)) {
            return false;
        }
        at += n;
    }
}

/// Records [`fork_clone`] copies at a time.
pub(super) const FORK_BATCH: usize = 8;

/// Mappings of `r` from index `at` into `out`. 0 when there are no more.
pub(super) fn mappings_from(r: SpaceRef, at: usize, out: &mut [Mapping]) -> usize {
    let Some(sp) = r.lock().filter(|sp| sp.recorded) else { return 0 };
    let rs = &sp.set.as_slice()[at.min(sp.set.len())..];
    let n = rs.len().min(out.len());
    out[..n].copy_from_slice(&rs[..n]);
    n
}

/// Drop every mapping of `r` and the anonymous objects they name. The page table is being destroyed, or a fork that copied them is refused.
pub fn forget(r: SpaceRef) {
    close_records(r, true);
}

/// [`forget`] of a fork's child whose file mappings took no page-cache count yet.
fn drop_records(r: SpaceRef) {
    close_records(r, false);
}

fn close_records(r: SpaceRef, files_counted: bool) {
    // One record at a time, the last first, so the stack holds none of them.
    loop {
        let (m, orphan) = {
            let Some(mut sp) = r.lock() else { break };
            if !sp.recorded {
                break;
            }
            let Some(taken) = sp.pop_record() else {
                sp.close();
                break;
            };
            taken
        };
        match m.backing {
            Backing::Anon { .. } => {
                if let Some(o) = orphan {
                    o.destroy(r.root());
                }
            }
            // Shared leaves go before the sweep can free the frames they name.
            Backing::File { obj, shared } => {
                if shared {
                    unmap_shared(r.root(), m.start, m.end);
                }
                if files_counted {
                    memobj::memobj_paged_region_drop_ref(obj);
                    lease_hold(m.lease, LeaseOp::Drop);
                }
            }
            Backing::Obj { .. } | Backing::Phys { .. } => {
                unmap_shared(r.root(), m.start, m.end);
                free_scratch(r.root(), m.backing);
            }
        }
    }
    break_root(r.root());
    zpool_forget(r.key());
}

/// `(reserved, committed)` mapped pages of `r`.
pub fn space_pages(r: SpaceRef) -> (usize, usize) {
    r.lock().filter(|sp| sp.recorded).map_or((0, 0), |sp| (sp.set.reserved_pages(), sp.committed))
}

/// Pages of `r` its Domain is charged for that no touch took yet. The pages of the compressed pool and of swap are neither
/// charged nor counted here.
pub fn untouched_pages(r: SpaceRef) -> usize {
    let (mut empty, mut taken, mut files, mut at) = (0usize, 0usize, 0usize, 0usize);
    loop {
        // One chunk of slots per hold: interrupts are off under the space's lock.
        let Some(sp) = r.lock().filter(|sp| sp.recorded) else { return empty };
        let maps = sp.set.as_slice();
        let Some(m) = maps.get(maps.partition_point(|m| m.end <= at)) else {
            return empty + files.saturating_sub(sp.committed.saturating_sub(taken));
        };
        let from = m.start.max(at);
        at = m.end;
        if let Some((m, o)) = sp.anon_at(from) {
            at = at.min(from + anon_obj::PER_CHUNK * PAGE_SIZE);
            for i in m.page_index(from)..m.page_index(at) {
                match slot::decode(o.look(i).0) {
                    Some(slot::Slot::Empty) => empty += 1,
                    Some(slot::Slot::Frame(_) | slot::Slot::Marker(PageMarker::InTransit, _)) => taken += 1,
                    _ => {}
                }
            }
        } else if m.charged() {
            files += (at - from) / PAGE_SIZE;
        }
    }
}

/// User pages of `[lo, hi)` with a frame in `r`, a leaf table per hold of the space's lock: a space that ended has none.
pub fn user_leaves(r: SpaceRef, lo: usize, hi: usize) -> usize {
    let (mut n, mut at) = (0, lo);
    while at < hi {
        let end = (at | (vmm::MEGA_SIZE - 1)).saturating_add(1).min(hi);
        let Some(_sp) = r.lock() else { return n };
        for va in (at..end).step_by(PAGE_SIZE) {
            let leaf = crate::uaccess::walking(|| vmm::look(r.root(), va));
            n += usize::from(leaf.is_ok_and(|l| ARCH.pte_perms(l.pte).user));
        }
        at = end;
    }
    n
}

#[cfg(not(target_os = "none"))]
pub fn shim_mappings(r: SpaceRef) -> usize {
    r.lock().filter(|sp| sp.recorded).map_or(0, |sp| sp.set.len())
}

/// The anonymous object the record of `va` in `r` names.
#[cfg(not(target_os = "none"))]
pub fn shim_object_at(r: SpaceRef, va: usize) -> Option<usize> {
    r.lock().filter(|sp| sp.recorded).and_then(|sp| sp.set.find(va).and_then(|m| m.anon_obj()))
}
