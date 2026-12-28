// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// * `a_fork_shares_each_anonymous_frame_read_only_on_both_sides`: one more
//   reference per frame, no writable leaf left on either side, and a store by
//   either breaks the share. Canary `cow-shared-write-canary` (the clone keeps
//   the write permission): the parent's store reaches the child.
// * `a_child_that_exits_gives_its_share_back_and_the_parent_keeps_its_frames`
//   (fork, exit, wait): every frame the fork took comes back, and the parent's
//   next store takes its frame back with no copy (the share is down to one).
//   Canary `cow-reuse-canary`: the store copies.
// * `a_large_heap_fork_copies_no_frame`: a 64 MiB heap touched whole is
//   forked with no frame copied and no page shared twice (the walk passes the
//   anonymous mapping, the clone shares it). Same canary as the first row.
// * `a_sparse_mapping_is_cloned_page_by_page_across_its_leaf_tables`: pages
//   touched in three leaf tables of one mapping, each the parent's frame in the
//   child at its own address. Same canary.
// * `a_heap_page_is_the_childs_own_after_the_fork`: the `brk` heap is an
//   anonymous mapping and is cloned with it. Same canary.
// * `a_compressed_page_is_shared_with_the_child_not_restored`: the clone copies
//   the marker and the pool's entry is shared; neither side's restore touches
//   the other's page. Canary `fork-marker-canary` (the marker is not copied):
//   the child reads zeros. Needs the compressed pool (Kconfig MM_RECLAIM_COMPRESS).
//
// * `a_copy_on_write_break_waits_for_the_fork_to_end`: a sibling's break of a
//   page the clone shared waits while the fork holds the space, so a store
//   through a writable translation the shootdown has not reached yet stays in
//   the parent's frame. Canary `cow-break-during-clone-canary`: it breaks at once.
// * `image_break_waits_for_fork`, `anon_reuse_skips_fork_hold`: the last holder of
//   a page takes it back in place. The fork's walk counts an image page without the
//   space's lock, so that break waits for the fork's end, also in a space with no
//   records; the clone counts an anonymous page under the lock, so that one does not
//   wait. Mutants `cow-reuse-ignores-fork`, `fork-hold-needs-records`,
//   `cow-reuse-waits-always`.
// * `missing_parent_leaf_refuses_fork`: the clone does
//   not share a frame the parent's leaf does not map (the parent's next fault
//   would install it writable). Canary `fork-leafless-frame-canary`; the
//   refusal is reported as an invariant breach, not as memory pressure
//   (canary `clone-invariant-silent-canary`).
// * `grown_parent_still_forks`: the child starts from the
//   row's base limit, and the tables and slot chunks of its clone ride the
//   reservation's request, which may grow it. Canary
//   `clone-chunks-within-base-canary`: they must fit the base, and the fork is
//   refused.
// * `fork_keeps_held_frame`: a ring holds the frame of a memory object by
//   address; after a fork the parent's store still lands in that frame. Canary
//   `fork-passes-nothing-canary`: the walk makes it copy-on-write, and the
//   store goes to a frame the ring does not see.
//
// The host has no TLB: no row here sees the parent's shootdown after the
// clone; the QEMU fork rows run it.
//
// Included into `mod handlers` (see `lib.rs`), so `sys_*` resolve directly.

use super::harness::serial;
use azos_arch::mmu::PAGE_SIZE;
use azos_mm::pager::{Ages, DomainReclaim, Victim};
use azos_mm::zpool::Reclaimee;

const ANON: u64 = u64::MAX;
const RW: u64 = 3;
const BRK: u64 = 0x10_0000;
/// A byte of the compressed row's page that differs from the others.
const MARK: usize = 2000;

fn space() -> usize {
    let old = azos_sched::current_user_pt();
    if old != 0 {
        azos_sched::shim_forget_space(old);
    }
    let pt = azos_mm::pmm::alloc_page().expect("arena exhausted").as_usize();
    azos_sched::shim_forget_space(pt);
    azos_sched::set_current_user_pt(pt);
    azos_sched::set_current_task_tid(1);
    azos_sched::shim_set_page_limit(0);
    azos_sched::shim_set_mem_locked(false);
    azos_sched::shim_set_sched_class(3);
    azos_sched::shim_set_brk(BRK);
    pt
}

fn map(pages: usize) -> usize {
    let r = sys_mmap(0, (pages * PAGE_SIZE) as u64, RW, 0, ANON, 0);
    assert!(r > 0, "mmap failed: {r}");
    r as usize
}

fn bytes<'a>(frame: usize) -> &'a mut [u8] {
    // SAFETY: a frame of the host arena, which the shim identity-maps.
    unsafe { core::slice::from_raw_parts_mut(azos_mm::addr::phys_to_virt(frame) as *mut u8, PAGE_SIZE) }
}

/// The frame of the page at `va` of `pt` as an access finds it: a first touch
/// faults it in through the space's pager (the kernel's copy does that for the
/// running task's root only), a store breaks copy-on-write.
fn touch(pt: usize, va: usize, write: bool) -> usize {
    if azos_mm::vmm::translate(pt, va).is_none() {
        assert!(azos_mm::vmm::handle_demand_fault(azos_sched::shim_space(pt), va).is_ok(), "the first touch");
    }
    azos_mm::vmm::translate_user(pt, va, write).expect("an allowed access") & !(PAGE_SIZE - 1)
}

/// Write `b` over the page at `va` of `pt` the way a store does; the frame written.
fn write(pt: usize, va: usize, b: u8) -> usize {
    let f = touch(pt, va, true);
    bytes(f).fill(b);
    f
}

/// What a load from `va` of `pt` reads (its first byte).
fn read(pt: usize, va: usize) -> u8 {
    bytes(touch(pt, va, false))[0]
}

/// The fork of the current space, as `sys_fork` runs it: the walk, then the
/// clone of the mappings into task 2's root. The child's root.
#[cfg(any(feature = "personality-linux", feature = "personality-foreign"))]
fn fork(pt: usize) -> usize {
    let (child, hold) =
        azos_mm::vmm::fork_cow_shared_held(azos_sched::shim_space(pt), false).expect("fork");
    azos_sched::shim_forget_space(child);
    azos_sched::shim_set_other_task(2, child, 0);
    assert!(fork_regions_to_child(&azos_sched::group::mm_lock(), 2), "the clone was refused");
    drop(hold);
    child
}

/// The child ends as a task's space does: its records, then its tables.
fn exit(child: usize) {
    azos_sched::shim_end_space(child);
}

fn done(pt: usize) {
    azos_sched::shim_forget_space(pt);
    azos_sched::set_current_user_pt(0);
}

#[test]
#[cfg(any(feature = "personality-linux", feature = "personality-foreign"))]
fn a_fork_shares_each_anonymous_frame_read_only_on_both_sides() {
    let _g = serial();
    let pt = space();
    let base = map(8);
    let f0 = write(pt, base, 0xA0);
    let f1 = write(pt, base + PAGE_SIZE, 0xA1);
    let child = fork(pt);
    for (va, f) in [(base, f0), (base + PAGE_SIZE, f1)] {
        assert_eq!(azos_mm::vmm::translate(child, va), Some(f), "the child maps the parent's frame");
        assert_eq!(azos_mm::cow::page_getref(f), 2, "one reference more, taken once");
        assert!(azos_mm::vmm::translate_user_writable_nofault(pt, va).is_none(), "the parent's leaf is read-only");
        assert!(azos_mm::vmm::translate_user_writable_nofault(child, va).is_none(), "the child's leaf is read-only");
    }
    assert_eq!(azos_mm::pager::space_pages(azos_sched::shim_space(child)), (8, 2));
    assert_eq!(azos_sched::shim_other_pages(), 6, "charged for the six it may still commit");
    // A store by either side breaks the share for it alone.
    let mine = write(pt, base, 0xB0);
    assert_ne!(mine, f0, "the parent's store took a frame of its own");
    assert_eq!(read(child, base), 0xA0, "the parent's store reached the child");
    let theirs = write(child, base + PAGE_SIZE, 0xC1);
    assert_ne!(theirs, f1);
    assert_eq!(read(pt, base + PAGE_SIZE), 0xA1, "the child's store reached the parent");
    // An untouched page is a zero page of each side's own.
    assert_eq!(read(child, base + 2 * PAGE_SIZE), 0);
    assert_ne!(azos_mm::vmm::translate(child, base + 2 * PAGE_SIZE), azos_mm::vmm::translate(pt, base + 2 * PAGE_SIZE));
    exit(child);
    done(pt);
}

/// A fork after the first child is gone names a twin of its own, not the one the exit freed.
/// Mutant `fork-twin-kept`: the twin stays set after the first fork.
#[test]
#[cfg(any(feature = "personality-linux", feature = "personality-foreign"))]
fn second_fork_gets_fresh_twin() {
    use azos_mm::{anon_obj, pager};
    let _g = serial();
    let pt = space();
    let base = map(4);
    write(pt, base, 0x5A);
    let first = fork(pt);
    assert!(pager::shim_object_at(azos_sched::shim_space(first), base).is_some(), "the first child's object");
    exit(first);
    let second = fork(pt);
    let twin = pager::shim_object_at(azos_sched::shim_space(second), base).expect("the second child's object");
    let fresh = anon_obj::create(pt, 1, 1).expect("object");
    assert_ne!(fresh.id(), twin, "the second child names an object the first one's exit freed");
    assert_eq!(read(second, base), 0x5A, "the second child reads the parent's page");
    drop(fresh);
    exit(second);
    done(pt);
}

#[test]
#[cfg(any(feature = "personality-linux", feature = "personality-foreign"))]
fn split_child_shares_one_twin() {
    use azos_mm::pager;
    let _g = serial();
    let pt = space();
    let base = map(4);
    let r = azos_sched::shim_space(pt);
    let mid = base + 2 * PAGE_SIZE;
    pager::protect_range(r, base, mid, false).unwrap();
    let child = fork(pt);
    let cr = azos_sched::shim_space(child);
    let left = pager::shim_object_at(cr, base).expect("first child record");
    assert_eq!(pager::shim_object_at(cr, mid), Some(left));
    assert_ne!(pager::shim_object_at(r, base), Some(left));
    exit(child);
    done(pt);
}

/// A cut across two records returns the set's reference once. A walk can still hold another.
#[test]
fn split_object_freed_once() {
    use azos_mm::{anon_obj, pager};
    let _g = serial();
    let pt = space();
    let base = map(4);
    let r = azos_sched::shim_space(pt);
    pager::protect_range(r, base, base + 2 * PAGE_SIZE, false).expect("two records");
    assert_eq!(pager::shim_mappings(r), 2);
    let pin = pager::shim_pin_anon(r, base).expect("walk");
    let id = pin.id();
    pager::release_range(r, base, base + 4 * PAGE_SIZE).expect("one pass");
    assert!(pager::shim_pin_anon(r, base).is_none());
    let a = anon_obj::create(pt, 1, 1).expect("object");
    assert_ne!(a.id(), id, "the set dropped a walk's reference");
    drop(pin);
    let b = anon_obj::create(pt, 1, 1).expect("object");
    assert_eq!(b.id(), id, "the shim cache reuses the last object returned");
    assert_ne!(a.id(), b.id(), "one object was handed out twice");
    done(pt);
}

#[test]
fn pinned_chunk_survives_cut() {
    use azos_mm::{anon_obj, pager};
    let _g = serial();
    let pt = space();
    let chunk = anon_obj::PER_CHUNK * PAGE_SIZE;
    let base = map(3 * anon_obj::PER_CHUNK);
    let cut = (base / chunk + 1) * chunk;
    let va = cut + chunk - PAGE_SIZE;
    write(pt, va, 0x5a);
    let r = azos_sched::shim_space(pt);
    let pin = pager::shim_pin_anon(r, va).expect("walk");
    assert_eq!(sys_munmap(cut as u64, chunk as u64), 0);
    assert!(pin.slot(va / PAGE_SIZE).is_some(), "a walk still holds the slot page");
    assert!(pager::shim_object_at(r, base).is_some());
    pager::forget(r);
    let pages = azos_mm::shim_pages_in_use();
    drop(pin);
    assert!(azos_mm::shim_pages_in_use() < pages, "the final walk releases the slot page");
    done(pt);
}

#[test]
fn partial_chunk_keeps_slots() {
    use azos_mm::{anon_obj, pager, slot};
    let _g = serial();
    let pt = space();
    let chunk = anon_obj::PER_CHUNK * PAGE_SIZE;
    let base = map(3 * anon_obj::PER_CHUNK);
    let kept = (base / chunk + 2) * chunk - PAGE_SIZE;
    let frame = write(pt, kept, 0x62);
    assert_eq!(sys_munmap((kept - PAGE_SIZE) as u64, PAGE_SIZE as u64), 0);
    let r = azos_sched::shim_space(pt);
    let pin = pager::shim_pin_anon(r, kept).expect("remaining record");
    let word = pin.slot(kept / PAGE_SIZE).expect("remaining slot").load(core::sync::atomic::Ordering::Relaxed);
    assert_eq!(slot::frame_of(word), Some(frame));
    drop(pin);
    done(pt);
}

#[test]
fn wrapped_object_is_refused() {
    let _g = serial();
    let pt = space();
    assert!(azos_mm::anon_obj::create(pt, usize::MAX - 1, 2).is_none());
    done(pt);
}

/// A slot run that reaches the inline window from below is refused: the chunk words there are not those pages' slots.
#[test]
fn a_slot_run_reaching_the_inline_window_from_below_is_refused() {
    use azos_mm::anon_obj::{self, Spare, PER_CHUNK, SLOTS_INLINE};
    let _g = serial();
    let pt = space();
    let first = PER_CHUNK + 8;
    let after = first + SLOTS_INLINE;
    let o = anon_obj::create(pt, first, SLOTS_INLINE).expect("object");
    let mut spare = Spare::take(pt, o.missing(after + 4)).expect("a chunk");
    assert!(o.slot_fill(after + 4, &mut spare).is_some(), "the chunk past the window is there");
    drop(spare);

    assert!(o.run(PER_CHUNK, 64).is_none(), "a run from below over the window answered the chunk's words");
    assert!(o.run(after, 8).is_some(), "a run wholly past the window is the chunk's");
    let inside = o.run(first, SLOTS_INLINE).expect("a run wholly inside the window");
    assert!(core::ptr::eq(&inside[0], o.slot(first).unwrap()), "and it is the inline slots");
    drop(o);
    done(pt);
}

/// A fork whose first slot batch starts below the object's inline window gives the child the window's pages.
#[test]
#[cfg(any(feature = "personality-linux", feature = "personality-foreign"))]
fn a_fork_batch_from_below_the_inline_window_clones_the_window_pages() {
    use azos_mm::anon_obj::{PER_CHUNK, SLOTS_INLINE};
    let _g = serial();
    let pt = space();
    let low = 0x100 * PER_CHUNK * PAGE_SIZE;
    let base = low + 8 * PAGE_SIZE;
    let r = azos_sched::shim_space(pt);
    azos_mm::pager::reserve(r, base, base + 64 * PAGE_SIZE, true).expect("the object's mapping");
    let records = azos_mm::pager::shim_mappings(r);
    azos_mm::pager::reserve(r, low, base, true).expect("the mapping below");
    assert_eq!(azos_mm::pager::shim_mappings(r), records, "the mapping below joins the object");
    let pages = [0, SLOTS_INLINE - 1, SLOTS_INLINE + 4];
    let frames: Vec<usize> = pages.iter().map(|&p| write(pt, base + p * PAGE_SIZE, 0x60 + p as u8)).collect();

    let child = fork(pt);
    for (&p, &f) in pages.iter().zip(&frames) {
        let va = base + p * PAGE_SIZE;
        assert_eq!(azos_mm::vmm::translate(child, va), Some(f), "page {p}: the child maps the parent's frame");
    }
    exit(child);
    done(pt);
}

#[test]
#[cfg(any(feature = "personality-linux", feature = "personality-foreign"))]
fn a_child_that_exits_gives_its_share_back_and_the_parent_keeps_its_frames() {
    let _g = serial();
    let pt = space();
    let base = map(16);
    let frames: Vec<usize> = (0..16).map(|i| write(pt, base + i * PAGE_SIZE, i as u8)).collect();
    let before = azos_mm::shim_pages_in_use();
    let child = fork(pt);
    assert!(azos_mm::shim_pages_in_use() > before, "the child's tables");
    exit(child);
    assert_eq!(azos_mm::shim_pages_in_use(), before, "every frame and table of the child is back");
    for &f in &frames {
        assert!(azos_mm::cow::page_getref(f) <= 1, "the parent holds its frames alone again");
    }
    // The parent's store finds the share down to one: its frame, no copy.
    for (i, &f) in frames.iter().enumerate() {
        assert_eq!(write(pt, base + i * PAGE_SIZE, 0xEE), f, "page {i} was copied");
    }
    assert_eq!(azos_mm::shim_pages_in_use(), before, "no frame taken by the stores");
    done(pt);
}

#[test]
#[cfg(any(feature = "personality-linux", feature = "personality-foreign"))]
fn a_large_heap_fork_copies_no_frame() {
    let _g = serial();
    let pt = space();
    let pages = azos_mm::pager::MAX_MAP_BYTES / PAGE_SIZE;
    // Not block-aligned here: the clone's spans start inside a leaf table.
    let base = map(pages);
    for i in 0..pages {
        assert!(azos_mm::vmm::translate_user(pt, base + i * PAGE_SIZE, true).is_some(), "page {i}");
    }
    let (first, last) = (base, base + (pages - 1) * PAGE_SIZE);
    let ff = write(pt, first, 0x5F);
    write(pt, last, 0x5E);
    let before = azos_mm::shim_pages_in_use();
    let child = fork(pt);
    // Tables and slot chunks only: the child's leaf table and slot chunk per
    // 2 MiB of heap, the parent's leaf table for a promoted block it splits
    // (Kconfig MM_THP_RESV), and the upper levels.
    let built = azos_mm::shim_pages_in_use() - before;
    assert!(built <= 3 * pages / 512 + 8, "the fork took {built} pages");
    assert_eq!(azos_mm::pager::space_pages(azos_sched::shim_space(child)), (pages, pages));
    assert_eq!(azos_sched::shim_other_pages(), 0, "every page is committed in the child");
    let mut shared = 0;
    azos_mm::vmm::for_each_leaf_in(child, base, base + pages * PAGE_SIZE, |va, f| {
        assert_eq!(azos_mm::vmm::translate(pt, va), Some(f));
        assert_eq!(azos_mm::cow::page_getref(f), 2, "shared once, not by the walk too");
        shared += 1;
    });
    assert_eq!(shared, pages);
    assert_ne!(write(pt, first, 0x60), ff, "the parent's store broke the share");
    assert_eq!(read(child, first), 0x5F, "the parent's store reached the child");
    write(child, last, 0x61);
    assert_eq!(read(pt, last), 0x5E, "the child's store reached the parent");
    exit(child);
    done(pt);
}

/// An entry a walk names moves only inside its table, whose address is page-aligned. Mutants `pt-slot-add-unbounded`,
/// `pt-slot-unaligned-table`.
#[test]
fn a_table_entry_never_leaves_its_table() {
    let words = PAGE_SIZE / 8;
    let t = 4 * PAGE_SIZE;
    let moved = |i, add, sub| std::panic::catch_unwind(|| azos_mm::vmm::host_slot_moved(t, i, add, sub)).ok();
    assert_eq!(moved(0, words - 1, 0), Some((t, words - 1)));
    assert_eq!(moved(words - 1, 0, words - 1), Some((t, 0)));
    assert_eq!(moved(3, 2, 5), Some((t, 0)));
    assert_eq!(moved(0, words, 0), None, "past the table's end");
    assert_eq!(moved(1, 0, 2), None, "before its start");
    assert_eq!(moved(words, 0, 0), None, "an index past the table");
    assert!(std::panic::catch_unwind(|| azos_mm::vmm::host_slot_moved(t + 8, 0, 0, 0)).is_err(), "an unaligned table");
}

#[test]
#[cfg(any(feature = "personality-linux", feature = "personality-foreign"))]
fn a_sparse_mapping_is_cloned_page_by_page_across_its_leaf_tables() {
    let _g = serial();
    let pt = space();
    let base = map(1100);
    let touched = [0usize, 600, 1099];
    let frames: Vec<usize> = touched.iter().map(|&i| write(pt, base + i * PAGE_SIZE, i as u8)).collect();
    let child = fork(pt);
    assert_eq!(azos_mm::pager::space_pages(azos_sched::shim_space(child)), (1100, 3));
    let mut seen = Vec::new();
    azos_mm::vmm::for_each_leaf_in(child, base, base + 1100 * PAGE_SIZE, |va, f| seen.push(((va - base) / PAGE_SIZE, f)));
    let want: Vec<(usize, usize)> = touched.iter().copied().zip(frames.iter().copied()).collect();
    assert_eq!(seen, want, "the child's leaves are the touched pages, each on the parent's frame");
    for &i in &touched {
        write(pt, base + i * PAGE_SIZE, 0xFF);
        assert_eq!(read(child, base + i * PAGE_SIZE), i as u8, "page {i}: the parent's store reached the child");
    }
    exit(child);
    done(pt);
}

#[test]
#[cfg(any(feature = "personality-linux", feature = "personality-foreign"))]
fn a_heap_page_is_the_childs_own_after_the_fork() {
    let _g = serial();
    let pt = space();
    let pg = PAGE_SIZE as u64;
    assert_eq!(sys_brk(BRK + 4 * pg), (BRK + 4 * pg) as i64);
    let heap = BRK as usize;
    let hf = write(pt, heap, 0x48);
    let child = fork(pt);
    assert_eq!(azos_mm::vmm::translate(child, heap), Some(hf), "the heap page is shared");
    write(pt, heap, 0x49);
    assert_eq!(read(child, heap), 0x48, "the parent's heap store reached the child");
    write(child, heap + PAGE_SIZE, 0x4A);
    assert_eq!(read(pt, heap + PAGE_SIZE), 0, "the child's heap page is its own");
    exit(child);
    done(pt);
}

#[test]
#[cfg(any(feature = "personality-linux", feature = "personality-foreign"))]
fn a_compressed_page_is_shared_with_the_child_not_restored() {
    host_needs!(azos_mm::zpool::ENABLED, "CONFIG_MM_RECLAIM_COMPRESS=y");
    let _g = serial();
    azos_crypto::entropy::mix(&[0x5d; 64], 512);
    let pt = space();
    let base = map(2);
    // Not one byte repeated: a blob of the pool's, not a same-filled entry.
    let f = write(pt, base, 0x5D);
    bytes(f)[MARK] = 0x01;
    let roots = [Some(azos_sched::shim_space(pt))];
    let mut ages = Ages::new();
    let mut reclaim = DomainReclaim::new(&roots, 0, 0, &mut ages);
    let victim = Victim::Anon { space: pt, va: base };
    assert!(reclaim.unmap(victim));
    assert!(reclaim.store(victim).is_ok(), "the page is in the pool");
    reclaim.free(victim);
    let held = azos_mm::pager::zpool_stats();
    let child = fork(pt);
    assert!(azos_mm::vmm::translate(pt, base).is_none(), "the fork restored the parent's page");
    assert!(azos_mm::vmm::translate(child, base).is_none(), "the fork restored the child's page");
    let now = azos_mm::pager::zpool_stats();
    assert_eq!((now.entries, now.blobs), (held.entries + 1, held.blobs), "the pool's copy is shared, not stored again");
    assert_eq!(azos_mm::pager::space_pages(azos_sched::shim_space(child)), (2, 0));
    assert_eq!(azos_sched::shim_other_pages(), 1, "the compressed page is not charged");
    write(pt, base, 0x6D);
    assert_eq!(read(child, base), 0x5D, "the child reads the parent's page as it was");
    let cf = azos_mm::vmm::translate(child, base).expect("restored in the child");
    assert_eq!(bytes(cf)[MARK], 0x01, "the child's copy is whole");
    write(child, base, 0x7D);
    assert_eq!(read(pt, base), 0x6D);
    exit(child);
    done(pt);
}

/// Set when a break finds its space held by a fork.
static BREAK_HELD: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

fn break_held() {
    BREAK_HELD.store(true, std::sync::atomic::Ordering::SeqCst);
}

#[test]
#[cfg(any(feature = "personality-linux", feature = "personality-foreign"))]
fn a_copy_on_write_break_waits_for_the_fork_to_end() {
    let _g = serial();
    let pt = space();
    let base = map(2);
    let f = write(pt, base, 0x31);
    let (child, hold) =
        azos_mm::vmm::fork_cow_shared_held(azos_sched::shim_space(pt), false).expect("fork");
    azos_sched::shim_forget_space(child);
    azos_sched::shim_set_other_task(2, child, 0);
    assert!(fork_regions_to_child(&azos_sched::group::mm_lock(), 2));
    BREAK_HELD.store(false, std::sync::atomic::Ordering::SeqCst);
    azos_mm::pager::shim_set_held_hook(Some(break_held));
    azos_sched::shim_serial_share(true);
    let (held, during, broke) = std::thread::scope(|sc| {
        let sibling = sc.spawn(|| azos_mm::cow::handle_cow_fault(pt, base).is_ok());
        while !BREAK_HELD.load(std::sync::atomic::Ordering::SeqCst) && !sibling.is_finished() {
            std::thread::yield_now();
        }
        let held = BREAK_HELD.load(std::sync::atomic::Ordering::SeqCst);
        let during = azos_mm::vmm::translate(pt, base);
        drop(hold);
        (held, during, sibling.join().unwrap())
    });
    azos_sched::shim_serial_share(false);
    azos_mm::pager::shim_set_held_hook(None);
    assert!(held, "the break went through while the fork held the space");
    assert_eq!(during, Some(f), "the parent left the frame the child keeps during the fork");
    assert!(broke, "the break after the fork's end");
    assert_ne!(azos_mm::vmm::translate(pt, base), Some(f), "the parent has a frame of its own after the fork");
    assert_eq!(azos_mm::vmm::translate(child, base), Some(f));
    exit(child);
    done(pt);
}

/// Break the page at `va` from another thread while the space is held as a fork holds it. Did the break wait, and was the page
/// writable before the hold ended?
fn break_under_hold(pt: usize, va: usize) -> (bool, bool) {
    use std::sync::atomic::Ordering::SeqCst;
    let space = azos_sched::shim_space(pt);
    BREAK_HELD.store(false, SeqCst);
    azos_mm::pager::shim_set_held_hook(Some(break_held));
    azos_sched::shim_serial_share(true);
    assert!(azos_mm::pager::fork_begin(space));
    let (seen, broke) = std::thread::scope(|sc| {
        let sibling = sc.spawn(|| {
            azos_mm::uaccess::shim_set_cpu(1);
            azos_mm::cow::handle_cow_fault(pt, va).is_ok()
        });
        while !BREAK_HELD.load(SeqCst) && !sibling.is_finished() {
            std::thread::yield_now();
        }
        let seen = (BREAK_HELD.load(SeqCst), azos_mm::vmm::user_page_writable(pt, va));
        azos_mm::pager::fork_end(space);
        (seen, sibling.join().unwrap())
    });
    azos_sched::shim_serial_share(false);
    azos_mm::pager::shim_set_held_hook(None);
    assert!(broke && azos_mm::vmm::user_page_writable(pt, va), "the break after the hold");
    seen
}

#[test]
#[cfg(any(feature = "personality-linux", feature = "personality-foreign"))]
fn image_break_waits_for_fork() {
    const DATA: usize = 0x2_0000;
    let _g = serial();
    for records in [true, false] {
        let pt = space();
        if records {
            map(1);
        }
        let f = azos_mm::pmm::alloc_page().expect("arena").as_usize();
        let rw = azos_arch_api::PagePerms { accessed: true, dirty: true, ..azos_arch_api::PagePerms::USER_RW };
        azos_mm::vmm::map(pt, DATA, f, rw).expect("an image page");
        let (child, hold) =
            azos_mm::vmm::fork_cow_shared_held(azos_sched::shim_space(pt), false).expect("fork");
        drop(hold);
        azos_mm::vmm::destroy_user_pagetable(child);
        assert_eq!(break_under_hold(pt, DATA), (true, false), "records: {records}");
        assert_eq!(azos_mm::vmm::translate(pt, DATA), Some(f), "in place");
        assert!(azos_mm::vmm::unmap_user_and_free(pt, DATA));
        done(pt);
    }
}

#[test]
#[cfg(any(feature = "personality-linux", feature = "personality-foreign"))]
fn anon_reuse_skips_fork_hold() {
    let _g = serial();
    let pt = space();
    let base = map(1);
    let f = write(pt, base, 0x31);
    exit(fork(pt));
    assert_eq!(break_under_hold(pt, base), (false, true));
    assert_eq!(azos_mm::vmm::translate(pt, base), Some(f), "in place");
    done(pt);
}

#[test]
#[cfg(any(feature = "personality-linux", feature = "personality-foreign"))]
fn missing_parent_leaf_refuses_fork() {
    let _g = serial();
    let pt = space();
    let base = map(2);
    let f = write(pt, base, 0x41);
    // The leaf goes, the slot keeps the frame.
    azos_mm::vmm::unmap(pt, base);
    let (child, hold) =
        azos_mm::vmm::fork_cow_shared_held(azos_sched::shim_space(pt), false).expect("fork");
    azos_sched::shim_forget_space(child);
    azos_sched::shim_set_other_task(2, child, 0);
    let reported = azos_sched::shim_clone_invariants();
    let cloned = fork_regions_to_child(&azos_sched::group::mm_lock(), 2);
    drop(hold);
    assert!(!cloned, "the clone shared a frame its parent leaf does not map");
    assert_eq!(azos_sched::shim_clone_invariants(), reported + 1, "the refusal was taken for memory pressure, not reported");
    assert!(azos_mm::cow::page_getref(f) <= 1, "the refusal kept a reference");
    azos_sched::shim_forget_space(child);
    azos_mm::vmm::destroy_user_pagetable(child);
    done(pt);
}

#[test]
#[cfg(any(feature = "personality-linux", feature = "personality-foreign"))]
fn grown_parent_still_forks() {
    let _g = serial();
    let pt = space();
    // Pages touched in three chunks' reach: the clone builds a slot chunk for
    // each of the last two, more than the base below.
    let pages = 1100;
    let base = map(pages);
    write(pt, base, 0x51);
    write(pt, base + 520 * PAGE_SIZE, 0x52);
    write(pt, base + 1040 * PAGE_SIZE, 0x53);
    azos_sched::shim_charge_tables(true);
    let (child, hold) =
        azos_mm::vmm::fork_cow_shared_held(azos_sched::shim_space(pt), false).expect("fork");
    // The walk's tables are the sched layer's own check, as `sys_fork` does.
    let _ = azos_sched::take_current_pt_build();
    azos_sched::shim_forget_space(child);
    azos_sched::shim_set_other_task(2, child, 1);
    azos_mm::budget::set_growth_pool(1 << 20);
    azos_sched::shim_set_other_ceiling(4096);
    let cloned = fork_regions_to_child(&azos_sched::group::mm_lock(), 2);
    drop(hold);
    azos_sched::shim_charge_tables(false);
    assert!(cloned, "the fork was refused: its tables and chunks did not fit the base limit");
    let (limit, grown) = azos_sched::shim_other_limit_grown();
    assert!(grown > 0 && limit > 1, "the child's limit did not grow: {limit} {grown}");
    assert!(azos_sched::shim_other_pages() as usize > pages - 3, "the child was not charged its reservation");
    exit(child);
    done(pt);
}

/// Only a memory object's frame can be held by address (tools/lint/leaf_reads_lint.py, `FRAME`), and a fork never moves one.
#[test]
#[cfg(any(feature = "personality-linux", feature = "personality-foreign"))]
fn fork_keeps_held_frame() {
    use azos_ipc::memobj;
    const VA: usize = 0x4000_0000;
    let _g = serial();
    let pt = space();
    let space = azos_sched::shim_space(pt);
    let r = memobj::memobj_create_ref(1, 1, memobj::MemPerms::ReadWrite).expect("an object");
    let frame = memobj::memobj_page_phys_ref(r, 0).expect("live").expect("a frame");
    azos_mm::pager::reserve_obj(space, VA, VA + PAGE_SIZE, r).expect("the record");
    azos_mm::vmm::map(pt, VA, frame, azos_arch_api::PagePerms::USER_RW).expect("the leaf");
    assert_eq!(memobj::memobj_note_mapping_ref(1, r, space, VA, 1, memobj::MapAccess::RW), Ok(true));
    let mut held = [0usize; 1];
    let key = memobj::memobj_buffer_pin(1, r, 0, &mut held).expect("the ring's hold");

    let child = fork(pt);
    assert_eq!(write(pt, VA, 0x5A), frame, "the parent's store left the frame the ring holds");
    // SAFETY: the held page of the object, which the test alone writes.
    assert_eq!(unsafe { (held[0] as *const u8).read_volatile() }, 0x5A, "the ring reads other bytes than the program wrote");

    exit(child);
    memobj::memobj_buffer_unpin(r, key);
    azos_mm::pager::release_range(space, VA, VA + PAGE_SIZE).expect("the record goes");
    let _ = memobj::memobj_take_mapping_ref(1, r);
    memobj::memobj_release_all(1);
    done(pt);
}
