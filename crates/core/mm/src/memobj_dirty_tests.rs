// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// Included in `memobj::tests`: the write-back of a Paged object reads the dirty state of its writable mappings.

/// What the dirty hook answers once; it answers `Some(0)` after.
static SEEN: StdMutex<Option<u64>> = StdMutex::new(None);
static READS: AtomicUsize = AtomicUsize::new(0);

fn seen(root: usize, va: usize, pages: usize) -> Option<u64> {
    READS.fetch_add(1, Ordering::SeqCst);
    assert_eq!((root, va, pages), (ROOT_A, VA, 3));
    let mut g = SEEN.lock().unwrap();
    let v = *g;
    if v.is_some() {
        *g = Some(0);
    }
    v
}

/// A writable window of three pages, all resident, and the dirty hook installed answering `bits`.
fn dirty_window(bits: Option<u64>) -> (&'static FileBacking, u32) {
    let (f, r, _) = mapped_writable();
    for i in [0, 2] {
        memobj_paged_frame_ref(r, i, false).expect("fill");
    }
    take_hooks();
    READS.store(0, Ordering::SeqCst);
    *SEEN.lock().unwrap() = bits;
    set_dirty_hook(seen);
    (f, r)
}

/// **Canary** `hw-dirty-ignored-canary`: every leaf reads as unwritten, so the touched page is not written.
#[test]
fn msync_writes_touched_pages() {
    let _g = setup();
    let _h = Hooks::install();
    let (f, r) = dirty_window(Some(0b010));
    assert_eq!(memobj_paged_writeback_ref(r), Ok(1), "one page was touched");
    assert_eq!(f.writes.lock().unwrap().as_slice(), [(6 * PAGE as u64, PAGE)], "the touched page, and only it");
    assert_eq!(memobj_paged_writeback_ref(r), Ok(0), "its state was cleared by the first pass");
    assert_eq!(READS.load(Ordering::SeqCst), 2);
}

/// The leaves are cleared before the shootdown and the shootdown returns before any page is copied.
/// **Canary** `clean-no-shootdown-canary`: no shootdown, so the copy sees none.
#[test]
fn clean_waits_for_shootdown() {
    fn shot_before_copy(_: u32) {
        assert_eq!(SHOT.lock().unwrap().as_slice(), [(ROOT_A, VA, 3, true)], "no shootdown before the copy");
    }
    let _g = setup();
    let _h = Hooks::install();
    let (f, r) = dirty_window(Some(0b010));
    *f.in_write.lock().unwrap() = Some(shot_before_copy);
    assert_eq!(memobj_paged_writeback_ref(r), Ok(1));
    *f.in_write.lock().unwrap() = None;
}

#[test]
fn no_dirty_state_writes_all() {
    let _g = setup();
    let _h = Hooks::install();
    let (_, r) = dirty_window(None);
    assert_eq!(memobj_paged_writeback_ref(r), Ok(3), "a mapping with no state to read is taken as written");
    assert!(SHOT.lock().unwrap().is_empty(), "nothing was cleared, nothing to shoot down");
}

#[test]
fn installing_page_is_dirty() {
    let _g = setup();
    let _h = Hooks::install();
    let (f, r) = dirty_window(Some(0));
    memobj_paged_frame_mapped_ref(r, ROOT_A, 1, VA + PAGE, true).expect("a leaf in flight");
    assert_eq!(memobj_paged_writeback_ref(r), Ok(1), "only the page being installed is conservatively dirty");
    assert_eq!(READS.load(Ordering::SeqCst), 1, "the recorded mapping is scanned once");
    assert_eq!(f.writes.lock().unwrap().as_slice(), [(6 * PAGE as u64, PAGE)]);
    memobj_install_done_ref(r, 1);
}

/// A store that lands while the page is copied sets the state again, and the next pass writes the page again.
/// **Canary** `hw-dirty-ignored-canary`: the first row is already red.
#[test]
fn store_during_copy_is_kept() {
    fn store_now(_: u32) {
        *SEEN.lock().unwrap() = Some(0b010);
    }
    let _g = setup();
    let _h = Hooks::install();
    let (f, r) = dirty_window(Some(0b010));
    *f.in_write.lock().unwrap() = Some(store_now);
    assert_eq!(memobj_paged_writeback_ref(r), Ok(1));
    *f.in_write.lock().unwrap() = None;
    assert_eq!(memobj_paged_writeback_ref(r), Ok(1), "the store during the copy is written by the next pass");
    assert_eq!(f.writes.lock().unwrap().len(), 2);
}

static GAP_OBJ: AtomicU32 = AtomicU32::new(0);
static GAP_SEEN: StdMutex<Vec<(u64, Result<usize, ()>)>> = StdMutex::new(Vec::new());

/// A second write-back that runs while the first is between the leaf and the object: the page the first cleared is still in flight.
fn other_msync() {
    let r = GAP_OBJ.load(Ordering::SeqCst);
    let flushing = memobj_paged_info_ref(r).expect("info").in_flight;
    let second = memobj_paged_writeback_ref(r).map_err(|_| ());
    GAP_SEEN.lock().unwrap().push((flushing, second));
    GAP_SEEN.lock().unwrap().push((memobj_paged_info_ref(r).expect("info").in_flight, Ok(0)));
}

/// **Two msync at once: the second does not answer before the first has written.** The first clears the leaf and drops the lock for the shootdown;
/// the second then finds the leaf clean and nothing in `dirty`, and must still see the page in flight, so a caller that waits for `flushing` waits.
/// **Canary** `scan-unmarked-canary`: nothing is in flight in the gap, so the second sees none.
/// **Canary** `scan-early-clear-canary`: the second's own end lets go of the first's page.
#[test]
fn second_msync_not_early() {
    let _g = setup();
    let _h = Hooks::install();
    let (f, r) = dirty_window(Some(0b010));
    GAP_OBJ.store(r, Ordering::SeqCst);
    GAP_SEEN.lock().unwrap().clear();
    *IN_SHOOT.lock().unwrap() = Some(other_msync);
    assert_eq!(memobj_paged_writeback_ref(r), Ok(1));
    *IN_SHOOT.lock().unwrap() = None;
    let seen = GAP_SEEN.lock().unwrap().clone();
    assert_eq!(seen[0], (0b010, Ok(0)), "the second found nothing to write and the page in flight");
    assert_eq!(seen[1].0, 0b010, "and still does after its own pass ended");
    assert_eq!(f.writes.lock().unwrap().len(), 1, "the page was written once, by the first");
    assert_eq!(memobj_paged_info_ref(r).expect("info").in_flight, 0, "nothing in flight at the end");
}

/// **A futex word written by the kernel in a file page is written back.** The kernel stores through its own map, so no leaf says so (the hook
/// answers "nothing written"); the object marks the page when it hands out the word for a write.
/// **Canary** `kernel-word-unmarked-canary`: the page is not marked, and the write-back finds nothing.
#[test]
fn kernel_word_write_is_written() {
    let _g = setup();
    let _h = Hooks::install();
    let (f, r) = dirty_window(Some(0));
    assert!(word_write(), "the word is writable");
    assert_eq!(memobj_paged_writeback_ref(r), Ok(1), "the page the kernel stored into");
    assert_eq!(f.writes.lock().unwrap().as_slice(), [(6 * PAGE as u64, PAGE)], "that page, and only it");
}

/// **The page a kernel store dirtied is charged as a write's, once.** The file layer counts dirty pages per file and Domain; a clean page made dirty
/// by a futex word is told to the backing, and a second store into the same page is not told again.
/// **Canary** `kernel-word-uncharged-canary`: the backing is never told.
#[test]
fn kernel_word_write_is_charged() {
    let _g = setup();
    let _h = Hooks::install();
    let (f, _) = dirty_window(Some(0));
    assert_eq!(f.noted.load(Ordering::SeqCst), 0, "nothing before the store");
    assert!(word_write());
    assert_eq!(f.noted.load(Ordering::SeqCst), 1, "the clean page is charged");
    assert!(word_write());
    assert_eq!(f.noted.load(Ordering::SeqCst), 1, "a dirty page is not charged again");
}

/// **No kernel pin or span hands out a file page.** A device that writes by DMA, or the kernel through a pinned address, leaves no leaf state and
/// no mark, and a file page is written back from the cache's own record: every pin refuses it, so there is nothing to mark when one ends.
/// **Canary** `span-file-page-canary`: the span is handed out.
#[test]
fn kernel_pins_refuse_files() {
    let _g = setup();
    let _h = Hooks::install();
    let (_, r) = dirty_window(None);
    let mut out = [0usize; 4];
    assert_eq!(memobj_frames_pin(r, &mut out), Err(MemObjError::BadArg), "pipe and ring frames");
    assert_eq!(memobj_dma_pin(r), Err(MemObjError::BadArg), "a device's frames");
    assert_eq!(memobj_write_pin(r, PAGE, &mut out), Ok(None), "a copy outside the lock");
    assert_eq!(memobj_with_span_ref(r, PAGE, |_| ()), Ok(None), "a ring in a region");
    assert_eq!(memobj_pin_for_map(r), Ok(false), "no kernel reference taken");
}

/// What the leaves read when the mapping's unmap clears them.
static ENDS: StdMutex<u64> = StdMutex::new(0);

fn read_at_end(root: usize, va: usize, pages: usize) -> u64 {
    UNMAPS.lock().unwrap().push((root, va, pages));
    *ENDS.lock().unwrap()
}

/// A writable window of three pages, all resident, whose unmap reports `bits` as written; `None` installs no such hook.
fn ending_window(bits: Option<u64>) -> u32 {
    let (_, r, _) = mapped_writable();
    for i in [0, 2] {
        memobj_paged_frame_ref(r, i, false).expect("fill");
    }
    if let Some(b) = bits {
        *ENDS.lock().unwrap() = b;
        set_unmap_written_hook(read_at_end);
    }
    r
}

/// **A mapping that ends marks the pages its leaves read as written, and no others.** A 100 MiB file with one byte stored is one page to write, not all.
/// **Canary** `unmap-dirty-ignored-canary`: no page is marked. **Canary** `unmap-all-dirty-canary`: every resident page is.
#[test]
fn revoke_marks_only_touched() {
    let _g = setup();
    let _h = Hooks::install();
    let r = ending_window(Some(0b100));
    memobj_revoke_holder_ref(holder_key(A).unwrap(), r).expect("revoke");
    assert_eq!(unmaps(), vec![(ROOT_A, VA, 3)], "the window went in the same section");
    assert_eq!(memobj_paged_info_ref(r).unwrap().dirty, 0b100, "the one page the leaves read as written");
}

/// The containment pass reads the leaves it clears and marks those pages after the shootdown.
#[test]
fn contain_marks_only_touched() {
    let _g = setup();
    let _h = Hooks::install();
    let (_, r) = dirty_window(Some(0));
    take_hooks();
    OBJ.store(r, Ordering::SeqCst);
    LEAF_WRITTEN.store(0b100, Ordering::SeqCst);
    memobj_contain_writable_shared(true);
    LEAF_WRITTEN.store(u64::MAX, Ordering::SeqCst);
    assert_eq!(memobj_paged_info_ref(r).unwrap().dirty, 0b100, "the page whose leaf read as written, and no other");
    memobj_contain_writable_shared(false);
}

/// A CPU that keeps no state, or a build with no read of it, reads every leaf as written: the whole resident window is marked, as before.
/// **Canary** `unmap-dirty-ignored-canary`: nothing is marked.
#[test]
fn no_state_marks_whole_window() {
    let _g = setup();
    let _h = Hooks::install();
    let r = ending_window(None);
    memobj_revoke_holder_ref(holder_key(A).unwrap(), r).expect("revoke");
    assert_eq!(memobj_paged_info_ref(r).unwrap().dirty, 0b111);
    let r2 = ending_window(Some(u64::MAX));
    memobj_revoke_holder_ref(holder_key(A).unwrap(), r2).expect("revoke");
    assert_eq!(memobj_paged_info_ref(r2).unwrap().dirty, 0b111, "all bits set is the same answer");
}

/// A fault installing a writable leaf marks its page before publishing the leaf. The mark survives a revoke even when the cleared leaves read clean.
#[test]
fn installing_page_survives_revoke() {
    let _g = setup();
    let _h = Hooks::install();
    let r = ending_window(Some(0));
    memobj_paged_frame_mapped_ref(r, ROOT_A, 1, VA + PAGE, true).expect("a leaf in flight");
    memobj_revoke_holder_ref(holder_key(A).unwrap(), r).expect("revoke");
    assert_eq!(memobj_paged_info_ref(r).unwrap().dirty, 0b010);
    memobj_install_done_ref(r, 1);
}

/// A write-back that cleared a leaf and has not merged its page yet holds that page in flight: the mapping that ends then reads the leaf clean,
/// and the page is still the flush's to write. The bits are neither lost with the leaf nor taken for written to the file.
/// **Canary** `scan-unmarked-canary`: the page is in no bitmap in the gap.
#[test]
fn pending_scan_keeps_its_bits() {
    static IN_GAP: StdMutex<Vec<u64>> = StdMutex::new(Vec::new());
    fn end_in_gap() {
        let r = GAP_OBJ.load(Ordering::SeqCst);
        memobj_revoke_holder_ref(holder_key(A).unwrap(), r).expect("revoke");
        IN_GAP.lock().unwrap().push(memobj_paged_info_ref(r).expect("info").in_flight);
    }
    let _g = setup();
    let _h = Hooks::install();
    let (f, r) = dirty_window(Some(0b010));
    *ENDS.lock().unwrap() = 0;
    set_unmap_written_hook(read_at_end);
    GAP_OBJ.store(r, Ordering::SeqCst);
    IN_GAP.lock().unwrap().clear();
    *IN_SHOOT.lock().unwrap() = Some(end_in_gap);
    assert_eq!(memobj_paged_writeback_ref(r), Ok(1), "the flush still writes the page it cleared");
    *IN_SHOOT.lock().unwrap() = None;
    assert_eq!(IN_GAP.lock().unwrap().as_slice(), [0b010], "the page was owed while the mapping ended");
    assert_eq!(f.writes.lock().unwrap().as_slice(), [(6 * PAGE as u64, PAGE)]);
}

/// **A munmap marks the pages its leaves read as written, and the hold ends with the take.** The window counts as in flight from the hold to the take,
/// and a new map of the object is refused only while it does.
#[test]
fn munmap_marks_only_touched() {
    let _g = setup();
    let _h = Hooks::install();
    let r = ending_window(None);
    memobj_unmap_hold_ref(A, r, VA).expect("hold");
    assert_eq!(memobj_map_begin_ref(A, r, false, &mut [0usize; 3]), Err(MemObjError::Busy), "held");
    assert_eq!(memobj_take_mapping_written_ref(A, r, VA, 0b100), Ok(Some((VA, 3))));
    assert_eq!(memobj_paged_info_ref(r).unwrap().dirty, 0b100, "the one page the leaves read as written");
    assert_eq!(memobj_map_begin_ref(A, r, false, &mut [0usize; 3]), Ok(()), "the hold ended with the take");
}

/// Between the hold and the take the leaves are gone and the record is not: a write-back must not read them as clean.
/// **Mutation** `memobj_unmap_hold_ref` setting nothing: the write-back finds no page to write.
#[test]
fn held_window_is_all_dirty() {
    let _g = setup();
    let _h = Hooks::install();
    let (_, r) = dirty_window(Some(0));
    memobj_unmap_hold_ref(A, r, VA).expect("hold");
    assert_eq!(memobj_paged_writeback_ref(r), Ok(3), "a window whose leaves are going is written whole");
}
