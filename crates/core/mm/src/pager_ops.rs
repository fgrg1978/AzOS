// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
use super::*;

/// Most sub-ranges one removal can produce: one per record.
/// Records one pass of [`release_range`] cuts out; a range over more is cut in
/// passes, so the stack holds a few records, not a Kconfig's worth.
const MAX_PIECES: usize = 8;
/// Most slot chunks one removal frees: those of the largest `munmap`
/// (`MAX_MAP_BYTES`) and one at each end; any past that stay with
/// their object until it ends.
const CHUNKS_FREED: usize = MAX_MAP_BYTES / (anon_obj::PER_CHUNK * PAGE_SIZE) + 2;

/// Take `[s, e)` out of every mapping of the space `r`, for `munmap` and
/// `mprotect(PROT_NONE)`. Returns the reserved pages in the range that were
/// never committed: the caller discharges those itself, and its sweep frees
/// (and discharges) the committed ones. Call it **before** the sweep: once
/// it returns, no fault can commit a page in the range.
///
/// The slots of the anonymous pieces are emptied (their frames are the
/// sweep's to free, their pool pages go here), and an object no mapping names
/// any more goes with them.
///
/// `Full` (nothing changed) when cutting a mapping in two needs a record the
/// space does not have.
pub fn release_range(r: SpaceRef, s: usize, e: usize) -> Result<usize, MapError> {
    // A file or shared-object mapping goes whole or not at all, or the page
    // cache's count of mappings would be wrong (`MapSet::whole_cut_ok`): asked
    // of the whole range first, so no pass leaves a half-done cut.
    if !r.lock().filter(|sp| sp.recorded).is_none_or(|sp| sp.set.whole_cut_ok(s, e)) {
        return Err(MapError::Invalid);
    }
    // A range over more records than one pass holds is cut in passes, each
    // ending at a record's end, with one frame of the stack for all of them.
    // Only a record that holds the whole range needs a free record, and then it
    // is the only one: no later pass is refused.
    let (mut from, mut owed) = (s, 0);
    loop {
        let cut = pass_end(r, from, e);
        owed += release_pass(r, from, cut)?;
        if cut >= e {
            return Ok(owed);
        }
        from = cut;
    }
}

/// Where the pass over `[s, e)` ends: `e`, or the end of the last record that
/// fits [`MAX_PIECES`].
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

/// One pass of [`release_range`]: at most [`MAX_PIECES`] records of `[s, e)`.
fn release_pass(r: SpaceRef, s: usize, e: usize) -> Result<usize, MapError> {
    let root = r.root();
    // `(start, end, pays, backing, first object page)` of each piece.
    let mut pieces = [(0usize, 0usize, false, Backing::Anon { obj: 0 }, 0usize); MAX_PIECES];
    let mut np = 0;
    // The objects no mapping names after the cut.
    let mut dead = [0usize; MAX_PIECES];
    let mut nd = 0;
    {
        let Some(mut sp) = r.lock().filter(|sp| sp.recorded) else { return Ok(0) };
        sp.set.for_each_overlap(s, e, |a, b, m| {
            pieces[np] = (a, b, m.charged(), m.backing, m.page_index(a));
            np += 1;
        });
        if np == 0 {
            return Ok(0);
        }
        sp.set.remove_range(s, e)?;
        for &(_, _, _, backing, _) in &pieces[..np] {
            if let Backing::Anon { obj } = backing {
                if sp.set.naming(obj) == 0 && !dead[..nd].contains(&obj) {
                    dead[nd] = obj;
                    nd += 1;
                }
            }
        }
    }
    // The cut breaks every reservation it touches (no new frame comes out of
    // one for the removed part: the fault path needs the block whole).
    break_range(root, s, e);
    // Outside the lock: nothing can commit in these pieces any more, and a
    // piece is up to 16,384 pages (64 MiB) — not with interrupts off.
    // `paid`: reserved pages of the pieces the task paid for; the committed
    // ones of them are the sweep's to discharge, the rest are returned.
    let mut paid = 0usize;
    let mut committed = 0usize;
    let mut paid_committed = 0usize;
    for &(a, b, pays, backing, off) in &pieces[..np] {
        let n = (b - a) / PAGE_SIZE;
        let (here, out) = match backing {
            Backing::Anon { obj } => {
                // The pages of the pool in the piece are gone with it.
                zpool_discard(r.key(), a, b);
                // SAFETY: the object is destroyed below, after this; no
                // mapping names these pages any more, so nothing else reaches
                // their slots (`anon_obj` module doc).
                let o = unsafe { anon_obj::get(obj) };
                let (mut here, mut out) = (0usize, 0usize);
                o.for_each(off, off + n, |_, slot| match slot::decode(slot.swap(slot::EMPTY, Ordering::AcqRel)) {
                    Some(slot::Slot::Frame(_)) => here += 1,
                    // In transit: it was resident and has not given its charge
                    // back, and its store, which fails now, never will; it is a
                    // committed page of the space that the sweep does not see.
                    Some(slot::Slot::Marker(PageMarker::InTransit, _)) => committed += 1,
                    // In the pool (or swap): it gave its charge back when the
                    // reclaimer took it out, so nothing to return for it.
                    Some(slot::Slot::Marker(..)) => out += 1,
                    _ => {}
                });
                (here, out)
            }
            Backing::File { shared, .. } => {
                let mut here = 0usize;
                let mut va = a;
                while va < b {
                    here += matches!(vmm::user_page(root, va), vmm::UserPage::Leaf { .. }) as usize;
                    va += PAGE_SIZE;
                }
                if shared {
                    unmap_shared(root, a, b);
                }
                (here, 0)
            }
            Backing::Obj { .. } | Backing::Phys { .. } => {
                unmap_shared(root, a, b);
                (0, 0)
            }
        };
        committed += here;
        if pays {
            paid += n;
            paid_committed += here + out;
        }
    }
    // The slot chunks of the pieces no mapping of their object covers any
    // more, unhooked under the lock and freed after it.
    let mut chunks = [0usize; CHUNKS_FREED];
    let mut nc = 0;
    if let Some(mut sp) = r.lock().filter(|sp| sp.recorded) {
        sp.committed = sp.committed.saturating_sub(committed);
        if !cfg!(feature = "slot-chunk-kept-canary") {
            for &(a, b, _, backing, _) in &pieces[..np] {
                let Backing::Anon { obj } = backing else { continue };
                if dead[..nd].contains(&obj) {
                    continue;
                }
                let span = anon_obj::PER_CHUNK * PAGE_SIZE;
                let mut c = a / span;
                while c * span < b && nc < CHUNKS_FREED {
                    let (lo, hi) = (c * span, (c + 1) * span);
                    let covered = sp.set.as_slice().iter().any(|m| m.anon_obj() == Some(obj) && m.start < hi && lo < m.end);
                    if !covered {
                        // SAFETY: a mapping of the set named it before the cut
                        // and it is not dead: another mapping still names it.
                        if let Some(p) = unsafe { anon_obj::get(obj) }.take_chunk(c) {
                            chunks[nc] = p;
                            nc += 1;
                        }
                    }
                    c += 1;
                }
            }
        }
        if sp.set.is_empty() {
            sp.close();
        }
    }
    for &p in &chunks[..nc] {
        anon_obj::free_chunk(root, p);
    }
    for &obj in &dead[..nd] {
        // SAFETY: no mapping names it (above).
        unsafe { anon_obj::destroy(obj, root) };
    }
    // The file mappings are gone: their users in the page cache with them.
    for &(_, _, _, backing, _) in &pieces[..np] {
        if let Backing::File { obj, .. } = backing {
            memobj::memobj_paged_region_drop_ref(obj);
        }
    }
    Ok(paid - paid_committed)
}

/// Set the write permission of every mapped page in `[s, e)` (`mprotect` to
/// `PROT_READ` or read-write). Pages already committed are the caller's to
/// re-protect (`vmm::protect_user_range`). `Full`, nothing changed, when a
/// cut needs records the space does not have.
pub fn protect_range(r: SpaceRef, s: usize, e: usize, write: bool) -> Result<(), MapError> {
    let res = match r.lock().filter(|sp| sp.recorded) {
        // A file or shared-object mapping keeps the permission it was mapped
        // with: a shared file's dirty record in the page cache is made from it.
        Some(sp) if sp.set.has_whole(s, e) => Err(MapError::Invalid),
        Some(mut sp) => sp.set.protect_range(s, e, write),
        None => Ok(()),
    };
    // New permissions on part of a block, or the whole of one: the frames not
    // handed out yet go back, and what is installed is the sweep's.
    if res.is_ok() {
        break_range(r.root(), s, e);
    }
    res
}

/// How [`cow_swap`] ended.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Swap {
    /// The leaf (and the slot) name the new frame.
    Swapped,
    /// The leaf is not the old word any more: nothing changed.
    Lost,
    /// A fork holds the space: nothing changed, and the break waits for the
    /// fork's end with [`wait_fork_end`] (the counter read before the look).
    Held(u32),
}

/// A copy-on-write break of the page at `va` under `root` swaps its leaf
/// (`leaf`) from `old` to `new`, a leaf on another frame: the leaf and, for a
/// page of an anonymous mapping of the space whose root it is (the running
/// task's, or another task's a kernel write reaches), its slot move together,
/// under the space's lock.
///
/// Not while a fork holds the space: a sibling of the forking thread may still
/// store through a writable translation of the old frame that the fork's
/// shootdown has not reached, and that frame is the child's from the fork on;
/// a break then would leave the store in the child and not in the parent's new
/// frame. The break waits for the fork's end and the store faults again.
/// Canary `cow-break-during-fork-canary`: it goes through.
///
/// Canary `cow-slot-canary`: the slot stays on the old frame.
pub(crate) fn cow_swap(root: usize, va: usize, leaf: &AtomicU64, old: u64, new: u64) -> Swap {
    let seq = MARKER_SEQ.load(Ordering::Acquire);
    let guard = crate::aspace::with_root(root).and_then(|r| r.lock());
    if guard.as_ref().is_some_and(|sp| sp.recorded && sp.forking != 0) && !cfg!(feature = "cow-break-during-fork-canary") {
        drop(guard);
        held_hook();
        return Swap::Held(seq);
    }
    let slot = guard.as_ref().and_then(|sp| anon_slot(sp, va));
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

/// Sleep until the fork that held a space when the marker counter read `seq`
/// has ended (its end bumps the counter and wakes the queue).
pub(crate) fn wait_fork_end(seq: u32) {
    MARKER_WAIT.wait_if_for(azos_sync::waitstat::Site::PagerStore, || MARKER_SEQ.load(Ordering::Acquire) == seq);
}

/// Host suites only: run when a fault or a copy-on-write break finds its space
/// held by a fork and waits (a row tells "it waited" from "it was not looked at").
#[cfg(not(target_os = "none"))]
static HELD_HOOK: SpinLock<Option<fn()>> = SpinLock::new(None);

/// Host suites only: install or remove [`HELD_HOOK`].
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

/// The fork of the parent's (`parent`) mappings into its child (`child`): the
/// same records, each anonymous object of the parent cloned into one of the
/// child's ([`clone_slots`]: its slot words, every resident frame shared
/// copy-on-write and every compressed page a share of the pool's entry), and
/// the private file pages the fork's walk shared counted. Returns the reserved
/// pages the child holds uncommitted, for the caller to charge to the child.
///
/// The child's slots and leaves come from one read of each parent slot, so a
/// page a sibling thread commits during the fork is either the child's (read
/// after the commit, shared and counted) or a zero page of its own (read
/// before). The mapping set itself cannot change meanwhile (the caller holds
/// the group's `mm_lock`), and nothing runs on the child's table yet. The
/// child's leaf tables and slot chunks are built under a root that is not the
/// running task's, so the caller charges them (`take_current_pt_build`).
pub fn fork_clone(parent: SpaceRef, child: SpaceRef) -> Result<usize, MapError> {
    let r = fork_clone_twinned(parent, child);
    // The twins served this fork only.
    let mut buf = [Mapping::anon(0, 0, false, 0, 0); FORK_BATCH];
    let mut at = 0;
    loop {
        let n = mappings_from(parent, at, &mut buf);
        if n == 0 {
            break;
        }
        for h in buf[..n].iter().filter_map(Mapping::anon_obj) {
            // SAFETY: the parent's mappings cannot change (the caller holds
            // the group's `mm_lock`), so the object lives.
            unsafe { anon_obj::get(h) }.set_twin(0);
        }
        at += n;
    }
    r
}

fn fork_clone_twinned(parent: SpaceRef, child: SpaceRef) -> Result<usize, MapError> {
    // The records go a few at a time, each batch copied out under one space's
    // lock and in under the other's: no path holds two spaces' locks, and the
    // stack holds a batch, not a set. The parent's set cannot change
    // meanwhile (the caller holds the group's `mm_lock`), so its objects live.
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
        // A shared file mapping is not inherited: its pages are the cache's
        // frames, which the fork walk leaves out of the child, as it does every
        // shared mapping. A physical range is, when its record says so.
        for m in buf[..n].iter().filter(|m| m.inherited()) {
            let mut cm = *m;
            let mut made = None;
            if let Backing::Anon { obj } = m.backing {
                // SAFETY: a mapping of the parent names it (above).
                let o = unsafe { anon_obj::get(obj) };
                if o.twin() == 0 {
                    let Some(t) = anon_obj::create_twin(o) else {
                        drop_records(child);
                        return Err(MapError::Full);
                    };
                    o.set_twin(t);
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
                    // In order and never joining (the parent's set is folded):
                    // no record more than the parent's.
                    c.set.insert(cm)
                }
                None => Err(MapError::Full),
            };
            if let Err(e) = res {
                if let Some(t) = made {
                    // SAFETY: just made, named by no mapping (`fork_clone`
                    // clears the parent's twins).
                    unsafe { anon_obj::destroy(t, child.root()) };
                }
                // No page-cache count was taken for the child's records yet.
                drop_records(child);
                return Err(e);
            }
            // The range's leaves, after its record: a refusal's `drop_records`
            // clears what was copied.
            if matches!(m.backing, Backing::Phys { .. }) {
                if let Err(e) = crate::cow::fork_share_range(parent.root(), child.root(), m.start, m.pages(), false) {
                    drop_records(child);
                    return Err(if e == KernelError::OutOfMemory { MapError::Full } else { MapError::Invalid });
                }
            }
        }
        at += n;
    }
    if !copied_any {
        return Ok(0);
    }
    // The private file mappings the child now holds, for the page cache's
    // count: every one before anything below can refuse, so that the
    // `forget` of a refusal gives back exactly what was taken.
    if !LATE_FILE_COUNTS {
        count_files(child, &mut buf);
    }
    // The pages the parent has compressed are the child's too: a share of the
    // pool's entries, whose generations the copied markers name.
    if injected(Inject::PoolShare) || zpool_dup(parent.key(), child.key()).is_err() {
        forget(child);
        return Err(MapError::Full);
    }
    let mut c = Cloned { frames: 0, marked: 0, downgraded: false };
    let r = clone_objects(parent, child, &mut buf, &mut c);
    // The parent's write bits went: no hart may keep a writable translation of
    // a frame the child now shares. Also when the clone is refused, for the
    // leaves it had already downgraded.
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
    // A page behind a marker is not charged (the reclaimer gave the charge
    // back), in the child as in the parent.
    Ok(reserved.saturating_sub(c.frames).saturating_sub(c.marked))
}

/// Canary `fork-file-count-late-canary`: the file counts are taken as the
/// clone reaches each record, after the pool's share, and a refusal's `forget`
/// gives back counts that were never taken.
const LATE_FILE_COUNTS: bool = cfg!(feature = "fork-file-count-late-canary");

/// One page-cache count for every private file mapping of `child` (a fork's
/// copy of the parent's records).
fn count_files(child: SpaceRef, buf: &mut [Mapping; FORK_BATCH]) {
    let mut at = 0;
    loop {
        let n = mappings_from(child, at, buf);
        if n == 0 {
            return;
        }
        for m in &buf[..n] {
            if let Backing::File { obj, .. } = m.backing {
                memobj::memobj_paged_region_add_ref(obj);
            }
        }
        at += n;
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

/// Every charged mapping of `parent` into the child's twin objects (the
/// records are copied already, and each parent object names its twin). An
/// anonymous object is cloned slot by slot ([`clone_slots`]); a private file
/// mapping's pages are leaves the fork's walk shared, counted from the child's
/// table.
fn clone_objects(parent: SpaceRef, child: SpaceRef, buf: &mut [Mapping; FORK_BATCH], c: &mut Cloned) -> Result<(), MapError> {
    let mut at = 0;
    loop {
        let n = mappings_from(parent, at, buf);
        if n == 0 {
            return Ok(());
        }
        for m in buf[..n].iter().filter(|m| m.charged()) {
            match m.backing {
                Backing::Anon { obj } => {
                    // SAFETY: the parent's mappings cannot change (the caller
                    // holds the group's `mm_lock`), so the object lives; its
                    // twin is the child's, which has not run.
                    let (po, co) = unsafe { (anon_obj::get(obj), anon_obj::get(anon_obj::get(obj).twin())) };
                    clone_slots(parent, child, m, po, co, c)?;
                }
                Backing::File { obj, .. } => {
                    vmm::for_each_leaf_in(child.root(), m.start, m.end, |_, _| c.frames += 1);
                    if LATE_FILE_COUNTS {
                        memobj::memobj_paged_region_add_ref(obj);
                    }
                }
                // Shared mappings are not charged and not copied (the filter).
                Backing::Obj { .. } | Backing::Phys { .. } => {}
            }
        }
        at += n;
    }
}

/// Canary `cow-shared-write-canary`: a frame the clone shares keeps its write
/// permission in the parent and is mapped writable in the child, so a store by
/// either reaches the other.
const SHARE_READ_ONLY: bool = !cfg!(feature = "cow-shared-write-canary");

/// Slots [`clone_slots`] reads under the parent's lock at a time.
const CLONE_BATCH: usize = 64;

/// The fork of one anonymous mapping `m`: the child's object `co` gets the
/// parent's (`po`) slot words, and every page the parent holds in a frame is
/// shared with it copy-on-write: one more reference on the frame (taken before
/// either side's leaf names it as shared), the parent's leaf read-only and the
/// child's the same word. A compressed or swapped page is the marker word, its
/// pool entry the child's share ([`zpool_dup`]); nothing is restored.
///
/// The parent's slots are read, and their frames' references taken, under its
/// lock, a batch at a time: a sibling thread's copy-on-write break swaps the
/// slot under that lock and drops its reference on the old frame only after,
/// so a frame read here is never one the break has freed. The rest runs without
/// the lock. The child gets the frame its slot word named at the read, and the
/// parent's leaf is made read-only only while it still names that frame: a
/// sibling's break since then gave the parent a private frame of its own, and a
/// reuse that raced the reference takes it back (`cow::handle_cow_fault`). The
/// fork's hold ([`ForkHold`]) keeps the reclaimer and restores off the parent,
/// so no marker changes, and none is in transit. On a refusal the references
/// given to the child's leaves are its teardown's to give back; the others go
/// back here.
///
/// A batch lies in one leaf table, so in one chunk of slots: both objects'
/// words are read as runs ([`anon_obj::AnonObj::run`]) and both tables
/// indexed in place; only a batch across the inline slots' end takes the slots
/// one by one.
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
        // The two leaf tables of this span, looked up at its first frame.
        let mut tables: Option<(Option<*mut u64>, *mut u64)> = None;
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
                // The references of the batch's pages not given to the child.
                for &w in &words[k..n] {
                    if let Some(f) = slot::frame_of(w) {
                        let _ = crate::cow::page_decref(f);
                    }
                }
                return Err(e);
            }
            at += n * PAGE_SIZE;
        }
        va = end;
    }
    Ok(())
}

/// The child's share of a pool entry for a page the clone gave it as a frame
/// (`words`, the batch at `at`): a sibling's restore installed the page before
/// the fork's hold and dropped the parent's entry only after the pool was
/// shared, so no slot of the child names the entry; it goes now, not at the
/// child's end.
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

/// The parent's slot words of pages `first..` of `po` into `out`, each frame's
/// reference taken, under the parent's lock. `false`: every one is empty.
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
                for &t in &out[..k] {
                    if let Some(g) = slot::frame_of(t) {
                        let _ = crate::cow::page_decref(g);
                    }
                }
                return Err(MapError::Invalid);
            }
        }
        out[k] = w;
        any |= w;
    }
    Ok(any != slot::EMPTY)
}

/// The batch of `words` (the parent's slot words of pages `first..`, at `at`,
/// each frame's reference taken) into the child: its slot words, and for a
/// frame both leaves. `tables` caches the span's leaf tables. `Err((k, _))`:
/// pages `k..` were not given to the child, and their references are the
/// caller's to give back.
#[allow(clippy::too_many_arguments)]
#[inline(never)]
fn clone_batch(
    proot: usize,
    croot: usize,
    m: &Mapping,
    co: &anon_obj::AnonObj,
    at: usize,
    first: usize,
    words: &[u64],
    tables: &mut Option<(Option<*mut u64>, *mut u64)>,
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
                cs.store(word, Ordering::Release);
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
        // SAFETY: entry `idx` of the parent's leaf table for this span.
        let leaf = share_leaf(pl.map(|p| unsafe { &*(p.add(idx) as *const AtomicU64) }), f, m.write, c).map_err(|e| (k, e))?;
        // SAFETY: entry `idx` of the child's leaf table for this span, a table
        // of a root no CPU runs on yet.
        let cw = unsafe { &*(cl.add(idx) as *const AtomicU64) };
        // From the empty word only (`crate::pte_install`): the child's
        // root is in the merged roster, and a word there is nobody's to replace.
        if crate::pte_install::install(cw, ARCH.pte_empty(), leaf).is_err() {
            return Err((k, MapError::Invalid));
        }
        cs.store(slot::frame(f), Ordering::Release);
        c.frames += 1;
    }
    Ok(())
}

/// Page `i`'s slot in the child's object, its storage taken now if it has none.
fn child_slot<'o>(croot: usize, co: &'o anon_obj::AnonObj, i: usize) -> Result<&'o AtomicU64, MapError> {
    if let Some(s) = co.slot(i) {
        return Ok(s);
    }
    let mut spare = Spare::take(croot, co.missing(i)).map_err(|_| MapError::Full)?;
    co.slot_fill(i, &mut spare).ok_or(MapError::Full)
}

/// The entry of `va` in its leaf table (a page's index in the table that maps it).
#[inline(always)]
fn leaf_index(va: usize) -> usize {
    (va / PAGE_SIZE) % ARCH.entries_per_table()
}

/// The leaf tables (their first entry) that map `va` in the parent's table
/// (none when it has none there) and in the child's (built now). A block leaf
/// in the parent is refused: the fork split every block first and none is
/// promoted while it runs.
fn leaf_tables(proot: usize, croot: usize, va: usize) -> Result<(Option<*mut u64>, *mut u64), MapError> {
    let k = leaf_index(va);
    let pl = match vmm::walk_level(proot, va, false, false) {
        // SAFETY: entry `k` of a leaf table; its first entry is in the same page.
        Ok((p, 0)) => Some(unsafe { p.sub(k) }),
        Ok(_) => return Err(MapError::Invalid),
        Err(_) => None,
    };
    match vmm::walk_level(croot, va, true, false) {
        // SAFETY: as above.
        Ok((p, 0)) => Ok((pl, unsafe { p.sub(k) })),
        _ => Err(MapError::Full),
    }
}

/// The parent's leaf `leaf` of a page whose frame `f` the child now shares,
/// made read-only (copy-on-write in a writable mapping); the word the child's
/// leaf gets.
///
/// Under the fork's hold the leaf of a `Frame(f)` slot names `f`: a sibling's
/// break waits for the fork ([`cow_swap`]), a reuse keeps the frame, and the
/// reclaimer is held off. A leaf that names another frame or none is refused
/// (`Invalid`): left as it is, the parent's next fault would install `f`
/// writable from its slot under a child that maps it.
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
            // The hardware's Accessed or Dirty bit, or a sibling, may change
            // the word meanwhile: taken again as it now is.
            match crate::pt::pt_cas(a, cur, shared) {
                Ok(_) => {
                    c.downgraded = true;
                    return Ok(shared);
                }
                Err(now) => cur = now,
            }
        }
    }
    // Canary `fork-leafless-frame-canary`: the child's word is made from the
    // mapping, and the parent keeps a slot it may install writable.
    if cfg!(feature = "fork-leafless-frame-canary") {
        let perms = PagePerms { user: true, read: true, write, exec: false, accessed: true, dirty: write, ..PagePerms::USER_RW };
        let w = ARCH.pte_make_leaf(f, perms, 0).map_err(|_| MapError::Invalid)?;
        return Ok(if write { ARCH.pte_share_cow(w) } else { w });
    }
    Err(MapError::Invalid)
}

/// Host suites only: run once just before a fault's install takes the
/// space's lock (`pte_truth.rs` starts a fork there).
#[cfg(not(target_os = "none"))]
pub(super) static INSTALL_HOOK: SpinLock<Option<fn()>> = SpinLock::new(None);

/// Host suites only: install or remove [`INSTALL_HOOK`].
#[cfg(not(target_os = "none"))]
pub fn shim_set_install_hook(hook: Option<fn()>) {
    *INSTALL_HOOK.lock() = hook;
}

/// The ranges of the mappings of `r` whose pages a fork's walk leaves alone,
/// in address order, into `out`; how many (none for a space without records).
/// An anonymous mapping's pages and an inherited physical range's are
/// [`fork_clone`]'s (`true`: the walk builds the child's leaf table for them); a
/// shared mapping's frames are another owner's, and the child does not inherit
/// them with the walk.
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

/// Records [`fork_clone`] copies at a time.
pub(super) const FORK_BATCH: usize = 8;

/// Copy the mappings of `r` from index `at` on into `out`; how many (0 when
/// there are no more, or no records).
pub(super) fn mappings_from(r: SpaceRef, at: usize, out: &mut [Mapping]) -> usize {
    let Some(sp) = r.lock().filter(|sp| sp.recorded) else { return 0 };
    let rs = &sp.set.as_slice()[at.min(sp.set.len())..];
    let n = rs.len().min(out.len());
    out[..n].copy_from_slice(&rs[..n]);
    n
}

/// Forget every mapping of the space `r` and the anonymous objects they name
/// (its page table is being destroyed, or a fork that copied the mappings in
/// is refused).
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
        let (m, last_of_object) = {
            let Some(mut sp) = r.lock() else { break };
            if !sp.recorded {
                break;
            }
            let Some(m) = sp.set.pop_last() else {
                sp.close();
                break;
            };
            let last = m.anon_obj().is_some_and(|o| sp.set.naming(o) == 0);
            (m, last)
        };
        match m.backing {
            Backing::Anon { obj } if last_of_object => {
                // SAFETY: no record names it any more.
                unsafe { anon_obj::destroy(obj, r.root()) };
            }
            Backing::Anon { .. } => {}
            // The shared mappings' leaves go before the table's sweep can free
            // the frames they name; the cache's users with them.
            Backing::File { obj, shared } => {
                if shared {
                    unmap_shared(r.root(), m.start, m.end);
                }
                if files_counted {
                    memobj::memobj_paged_region_drop_ref(obj);
                }
            }
            Backing::Obj { .. } | Backing::Phys { .. } => unmap_shared(r.root(), m.start, m.end),
        }
    }
    break_root(r.root());
    zpool_forget(r.key());
}

/// `(reserved, committed)` mapped pages of the space `r`, for tests and reports.
pub fn space_pages(r: SpaceRef) -> (usize, usize) {
    r.lock().filter(|sp| sp.recorded).map_or((0, 0), |sp| (sp.set.reserved_pages(), sp.committed))
}

/// Host suites: the mapping records of `r`.
#[cfg(not(target_os = "none"))]
pub fn shim_mappings(r: SpaceRef) -> usize {
    r.lock().filter(|sp| sp.recorded).map_or(0, |sp| sp.set.len())
}
