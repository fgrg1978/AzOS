// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// Included in `memobj::tests`: a shared file mapping that ends while a flush is in flight, the holder as the only
// thing that lets a leaf be published, and containment of writable shared file mappings.

/// `A` maps pages 0..3 of the window writable and page 1 is resident.
fn mapped_writable() -> (&'static FileBacking, u32, usize) {
    let (f, r, base) = window();
    memobj_acquire_ref(A, r).expect("acquire");
    assert_eq!(memobj_note_mapping_ref(A, r, sp(ROOT_A), VA, 3, MapAccess::RW), Ok(true));
    memobj_paged_frame_ref(r, 1, false).expect("fill");
    (f, r, base)
}

/// A store through the mapping after the flusher copied the page, then the mapping ends in `end`
/// before the flush returns. The store was never copied: it must stay to be flushed.
fn the_store_after_the_copy_survives(end: fn(u32)) {
    static END: StdMutex<Option<fn(u32)>> = StdMutex::new(None);
    fn store_then_end(r: u32) {
        cached(r, 1)[0] = 0xEE;
        let end = END.lock().unwrap().expect("an end");
        end(r);
    }
    let _g = setup();
    let _h = Hooks::install();
    let (f, r, base) = mapped_writable();
    let at = base + PAGE;
    *END.lock().unwrap() = Some(end);
    *f.after_write.lock().unwrap() = Some(store_then_end);
    assert_eq!(memobj_paged_writeback_ref(r), Ok(1));
    *f.after_write.lock().unwrap() = None;
    assert_ne!(f.data.lock().unwrap()[at], 0xEE, "the copy was made before the store");
    assert_eq!(memobj_paged_drop_clean(8), 0, "the page carries a store no flush has seen, and was dropped");
    assert_eq!(memobj_paged_writeback_ref(r), Ok(1), "the store is flushed on the next pass");
    assert_eq!(f.data.lock().unwrap()[at], 0xEE, "the store did not reach the file");
    assert_eq!(memobj_paged_drop_clean(8), 1, "clean once flushed");
}

/// **Canary** `file-holder-end-no-dirty-canary`: `end_write_mapping_locked` returning at once: every row below is red,
/// `drop_clean` drops the page (1, not 0).
#[test]
fn flush_store_survives_munmap() {
    the_store_after_the_copy_survives(|r| {
        assert!(memobj_take_mapping_ref(A, r).unwrap().is_some());
        memobj_release_ref(A, r).expect("release");
    });
}

#[test]
fn flush_store_survives_revoke() {
    the_store_after_the_copy_survives(|r| {
        memobj_revoke_holder_ref(holder_key(A).unwrap(), r).expect("revoke");
        assert_eq!(unmaps(), vec![(ROOT_A, VA, 3)], "the revoke unmapped the window in the same section");
    });
}

#[test]
fn flush_store_survives_exec() {
    the_store_after_the_copy_survives(|_| {
        memobj_exec(A, ROOT_A);
        assert_eq!(unmaps(), vec![(ROOT_A, VA, 3)], "the leaves went with the record");
    });
}

#[test]
fn flush_store_survives_last_exit() {
    the_store_after_the_copy_survives(|_| memobj_release_all(A));
}

/// **Canary (by hand)**: `fill_page` taking an error as 0 bytes: the page is resident, zeros, and the write dirties it.
#[test]
fn failed_fill_is_never_dirty() {
    let _g = setup();
    let _h = Hooks::install();
    let (f, r, _) = window();
    let before = f.data.lock().unwrap().clone();
    f.fail_reads.store(true, Ordering::SeqCst);
    for write in [false, true] {
        assert_eq!(memobj_paged_frame_ref(r, 1, write), Err(PagedError::Io(PageIoError::Io)), "write {write}");
    }
    assert_eq!(memobj_paged_write_ref(r, PAGE + 3, b"new").err(), Some(PagedError::Io(PageIoError::Io)));
    let info = memobj_paged_info_ref(r).unwrap();
    assert_eq!((info.resident, info.dirty), (0, 0), "a page that did not load is not in the cache");
    f.fail_reads.store(false, Ordering::SeqCst);
    assert_eq!(memobj_paged_writeback_ref(r), Ok(0));
    assert!(f.writes.lock().unwrap().is_empty() && *f.data.lock().unwrap() == before, "the file was written");
}

/// A read-only mapping stores nothing: ending it marks nothing dirty.
#[test]
fn ending_ro_mapping_dirties_none() {
    let _g = setup();
    let _h = Hooks::install();
    let (_f, r, _) = window();
    memobj_acquire_ref(A, r).expect("acquire");
    assert_eq!(memobj_note_mapping_ref(A, r, sp(ROOT_A), VA, 3, MapAccess::RO), Ok(true));
    memobj_paged_frame_ref(r, 1, false).expect("fill");
    assert_eq!(memobj_take_mapping_ref(A, r).unwrap(), Some((VA, 3)));
    assert_eq!(memobj_paged_info_ref(r).unwrap().dirty, 0);
    assert_eq!(memobj_paged_drop_clean(8), 1);
}

/// **Canary** `file-leaf-unlocked-canary`: `publish` run after the lock is dropped, the closure sees the table free.
/// **Canary** `file-leaf-holder-ignored-canary`: a leaf published with no holder, the rows after the first are red.
/// **Canary** `file-fill-unmapped-canary`: a page read in for a space no holder maps, the last row is red.
#[test]
fn leaf_published_under_table_lock() {
    static UNLOCKED: AtomicBool = AtomicBool::new(true);
    static RAN: AtomicUsize = AtomicUsize::new(0);
    fn publish() -> bool {
        UNLOCKED.store(__memobj_table_unlocked_for_tests(), Ordering::SeqCst);
        RAN.fetch_add(1, Ordering::SeqCst);
        true
    }
    let _g = setup();
    let _h = Hooks::install();
    let (_f, r, _) = mapped_writable();
    let p1 = memobj_page_phys_ref(r, 1).unwrap().expect("resident");
    assert_eq!(memobj_publish_leaf_ref(r, ROOT_A, 1, VA + PAGE, p1, true, true, publish), Some(true));
    assert!(!UNLOCKED.load(Ordering::SeqCst), "the leaf was published outside the table's lock");
    assert_eq!(RAN.load(Ordering::SeqCst), 1);

    assert_eq!(memobj_publish_leaf_ref(r, ROOT_A, 1, VA + PAGE, p1 + PAGE, true, true, publish), Some(false), "another frame");
    assert_eq!(memobj_publish_leaf_ref(r, ROOT_A + 0x1000, 1, VA + PAGE, p1, true, true, publish), None, "another space");
    assert_eq!(memobj_publish_leaf_ref(r, ROOT_A, 3, VA + 3 * PAGE, p1, true, true, publish), None, "past the window");
    assert_eq!(RAN.load(Ordering::SeqCst), 1, "a refused leaf ran its publish");

    assert_eq!(memobj_take_mapping_ref(A, r).unwrap(), Some((VA, 3)));
    assert_eq!(memobj_publish_leaf_ref(r, ROOT_A, 1, VA + PAGE, p1, true, false, publish), None, "no record, no leaf, though the frame is resident");
    assert_eq!(RAN.load(Ordering::SeqCst), 1);
    assert_eq!(memobj_paged_frame_mapped_ref(r, ROOT_A, 1, VA + PAGE, false), Err(PagedError::Obj(MemObjError::Closed)));
}

/// A write leaf needs a record that writes: a read-only record gets a read leaf.
#[test]
fn write_leaf_needs_writable_record() {
    let _g = setup();
    let _h = Hooks::install();
    let (_f, r, _) = window();
    memobj_acquire_ref(A, r).expect("acquire");
    assert_eq!(memobj_note_mapping_ref(A, r, sp(ROOT_A), VA, 3, MapAccess::RO), Ok(true));
    let p = memobj_paged_frame_ref(r, 1, false).expect("fill");
    assert_eq!(memobj_publish_leaf_ref(r, ROOT_A, 1, VA + PAGE, p, true, true, || true), Some(false));
    assert_eq!(memobj_publish_leaf_ref(r, ROOT_A, 1, VA + PAGE, p, true, false, || true), Some(true));
    assert_eq!(memobj_paged_frame_mapped_ref(r, ROOT_A, 1, VA + PAGE, true), Ok((p, false)), "a write fault of a read-only record gets a read leaf");
    memobj_install_done_ref(r, 1);
    assert_eq!(memobj_paged_frame_mapped_ref(r, ROOT_A, 1, VA + PAGE, false), Ok((p, false)));
    memobj_install_done_ref(r, 1);
}

/// What the containment pass cleared and shot, and whether the table was free for each shootdown.
static TAKEN: StdMutex<Vec<(usize, usize)>> = StdMutex::new(Vec::new());
static SHOT: StdMutex<Vec<(usize, usize, usize, bool)>> = StdMutex::new(Vec::new());
static IN_SHOOT: StdMutex<Option<fn()>> = StdMutex::new(None);
static OBJ: AtomicU32 = AtomicU32::new(0);

/// Bit `k`: the leaf of the window's page `k` reads as written when the take clears it. Every page, unless a test says.
static LEAF_WRITTEN: AtomicU64 = AtomicU64::new(u64::MAX);

fn take_clear(root: usize, va: usize) -> LeafClear {
    TAKEN.lock().unwrap().push((root, va));
    let k = ((va - VA) / PAGE) as u32;
    LeafClear::Cleared { va, pages: 1, written: (LEAF_WRITTEN.load(Ordering::SeqCst) >> k) & 1 }
}

fn take_shoot(root: usize, va: usize, pages: usize) {
    SHOT.lock().unwrap().push((root, va, pages, __memobj_table_unlocked_for_tests()));
    let hook = *IN_SHOOT.lock().unwrap();
    if let Some(f) = hook {
        f();
    }
}

fn take_hooks() {
    TAKEN.lock().unwrap().clear();
    SHOT.lock().unwrap().clear();
    *IN_SHOOT.lock().unwrap() = None;
    set_take_hooks(take_clear, take_shoot);
}

fn word_write() -> bool {
    memobj_with_mapped_word(A, VA + PAGE, true, |_, _, w| w.store(1, Ordering::SeqCst)).unwrap().is_some()
}

/// **Containment marks the dirty pages after the shootdown, not before.** A flusher that runs while the
/// shootdown is in flight copies the page, and a CPU that still has the old leaf stores after the copy.
/// **Canary** `contain-dirty-before-shootdown-canary`: `drop_write_locked` in the first hold (and not the second): the page is clean at the end
/// (`drop_clean` takes it) and the store never reaches the file.
/// **Canary** `contain-shootdown-skipped-canary`: the pass shoots nothing down: the shootdown row is red.
#[test]
fn contain_dirty_after_shootdown() {
    fn flush_then_store() {
        let r = OBJ.load(Ordering::SeqCst);
        assert_eq!(memobj_paged_writeback_ref(r), Ok(1));
        cached(r, 1)[0] = 0xEE;
    }
    let _g = setup();
    let _h = Hooks::install();
    take_hooks();
    let (f, r, base) = mapped_writable();
    OBJ.store(r, Ordering::SeqCst);
    *IN_SHOOT.lock().unwrap() = Some(flush_then_store);
    memobj_contain_writable_shared(true);
    assert_eq!(SHOT.lock().unwrap().as_slice(), [(ROOT_A, VA + PAGE, 1, true)], "one shootdown for the resident leaf, with the table free");
    assert_eq!(memobj_paged_info_ref(r).unwrap().dirty, 0b10, "the store the flusher missed is marked");
    assert_eq!(memobj_paged_drop_clean(8), 0);
    assert_eq!(memobj_paged_writeback_ref(r), Ok(1));
    assert_eq!(f.data.lock().unwrap()[base + PAGE], 0xEE);
    assert_eq!(memobj_paged_drop_clean(8), 1);
}

/// **No write leaf is published while the shootdown runs.** The record still writes until the second hold,
/// and a fault that comes in the gap gets a read leaf, or a retry if it had looked before the flag.
/// **Canary** `contain-store-allowed-canary`: `contained` left out of `may_store`: both rows are red.
#[test]
fn no_write_leaf_during_shootdown() {
    static GRANT: StdMutex<Option<(Result<(usize, bool), PagedError>, Option<bool>)>> = StdMutex::new(None);
    fn fault_in_the_gap() {
        let r = OBJ.load(Ordering::SeqCst);
        let p = memobj_page_phys_ref(r, 1).unwrap().expect("resident");
        let asked = memobj_paged_frame_mapped_ref(r, ROOT_A, 1, VA + PAGE, true);
        if asked.is_ok() {
            memobj_install_done_ref(r, 1);
        }
        *GRANT.lock().unwrap() = Some((asked, memobj_publish_leaf_ref(r, ROOT_A, 1, VA + PAGE, p, true, true, || true)));
    }
    let _g = setup();
    let _h = Hooks::install();
    take_hooks();
    let (_f, r, _) = mapped_writable();
    OBJ.store(r, Ordering::SeqCst);
    let p1 = memobj_page_phys_ref(r, 1).unwrap().expect("resident");
    *IN_SHOOT.lock().unwrap() = Some(fault_in_the_gap);
    memobj_contain_writable_shared(true);
    let (asked, published) = GRANT.lock().unwrap().take().expect("the shootdown ran");
    assert_eq!(asked, Ok((p1, false)), "a read leaf");
    assert_eq!(published, Some(false), "a write leaf that looked before the flag is retried");
}

/// **A contained shared file mapping stores nothing and leaving restores it.** The leaves of the window go in
/// both directions; the record stops allowing a write leaf and a kernel word write; a read goes on.
/// **Canary** `contain-holder-skipped-canary`: the pass skipping the holder (no `map_write` change): every write row is red.
#[test]
fn contain_refuses_writes_leave_restores() {
    let _g = setup();
    let _h = Hooks::install();
    take_hooks();
    let (_f, r, _) = mapped_writable();
    let p1 = memobj_page_phys_ref(r, 1).unwrap().expect("resident");
    assert!(word_write());
    memobj_contain_writable_shared(true);
    let window = vec![(ROOT_A, VA + PAGE)];
    assert_eq!(*TAKEN.lock().unwrap(), window, "every leaf of the window went: a page has one only while it is resident");
    assert_eq!(memobj_publish_leaf_ref(r, ROOT_A, 1, VA + PAGE, p1, true, true, || true), Some(false), "no write leaf");
    assert_eq!(memobj_publish_leaf_ref(r, ROOT_A, 1, VA + PAGE, p1, true, false, || true), Some(true), "a read leaf");
    assert_eq!(memobj_paged_frame_mapped_ref(r, ROOT_A, 1, VA + PAGE, true), Ok((p1, false)));
    memobj_install_done_ref(r, 1);
    assert!(!word_write(), "a futex word write through the holder is refused");
    assert!(memobj_with_mapped_word(A, VA + PAGE, false, |_, _, w| w.load(Ordering::SeqCst)).unwrap().is_some());
    TAKEN.lock().unwrap().clear();
    memobj_contain_writable_shared(true);
    assert!(TAKEN.lock().unwrap().is_empty(), "a second pass finds nothing writable");

    memobj_contain_writable_shared(false);
    assert_eq!(*TAKEN.lock().unwrap(), window, "the read leaves go so the next fault installs write leaves");
    assert_eq!(memobj_paged_frame_mapped_ref(r, ROOT_A, 1, VA + PAGE, true), Ok((p1, true)));
    memobj_install_done_ref(r, 1);
    assert!(word_write());
}

/// **A mapping booked while contained is read-only, and leaving gives back what the capability allowed.**
/// A mapping that was never writable stays so.
/// **Canary** `contain-booked-as-given-canary`: `note_mapping_at` booking `access` as given: the first row is red.
#[test]
fn booking_while_contained_is_capped() {
    let _g = setup();
    let _h = Hooks::install();
    take_hooks();
    let (_f, r, _) = window();
    memobj_acquire_ref(A, r).expect("acquire");
    memobj_contain_writable_shared(true);
    assert_eq!(memobj_note_mapping_ref(A, r, sp(ROOT_A), VA, 3, MapAccess::RW), Ok(true));
    let p1 = memobj_paged_frame_ref(r, 1, false).expect("fill");
    assert_eq!(memobj_paged_frame_mapped_ref(r, ROOT_A, 1, VA + PAGE, true), Ok((p1, false)));
    memobj_install_done_ref(r, 1);
    assert!(!word_write(), "the record itself was booked read-only");
    memobj_contain_writable_shared(false);
    assert_eq!(memobj_paged_frame_mapped_ref(r, ROOT_A, 1, VA + PAGE, true), Ok((p1, true)));
    memobj_install_done_ref(r, 1);
    assert!(word_write());

    assert_eq!(memobj_take_mapping_ref(A, r).unwrap(), Some((VA, 3)));
    assert_eq!(memobj_note_mapping_ref(A, r, sp(ROOT_A), VA, 3, MapAccess::RO), Ok(true));
    TAKEN.lock().unwrap().clear();
    memobj_contain_writable_shared(true);
    memobj_contain_writable_shared(false);
    assert!(TAKEN.lock().unwrap().is_empty(), "a read-only mapping is not touched");
    assert_eq!(memobj_paged_frame_mapped_ref(r, ROOT_A, 1, VA + PAGE, true), Ok((p1, false)));
    memobj_install_done_ref(r, 1);
}

/// **A read leaf granted while contained is not published once the mapping may store again.** The grant is read
/// before the page is filled, which can sleep on the file; a leaving pass in that gap clears the read leaves,
/// and a read leaf published after it would refuse every later store of a writable mapping.
/// **Canary** `contain-asked-ignored-canary`: `asked` left out of the publish check: the first row is red.
#[test]
fn read_leaf_retried_after_contain() {
    let _g = setup();
    let _h = Hooks::install();
    take_hooks();
    let (_f, r, _) = mapped_writable();
    let p1 = memobj_page_phys_ref(r, 1).unwrap().expect("resident");
    memobj_contain_writable_shared(true);
    assert_eq!(memobj_paged_frame_mapped_ref(r, ROOT_A, 1, VA + PAGE, true), Ok((p1, false)));
    memobj_contain_writable_shared(false);
    assert_eq!(memobj_publish_leaf_ref(r, ROOT_A, 1, VA + PAGE, p1, true, false, || true), Some(false), "the fault looks again");
    assert_eq!(memobj_publish_leaf_ref(r, ROOT_A, 1, VA + PAGE, p1, false, false, || true), Some(true), "a fault that only reads keeps its read leaf");
    assert_eq!(memobj_paged_frame_mapped_ref(r, ROOT_A, 1, VA + PAGE, true), Ok((p1, true)));
    memobj_install_done_ref(r, 1);
    memobj_install_done_ref(r, 1);
}

/// A mapping of a file is written by its record alone: a protect through a capability is refused,
/// so no write-to-read change can skip the dirty marks and containment's difference stays its own.
/// **Canary** `file-protect-reaches-canary`: the refusal removed: the first row is red.
#[test]
fn protect_not_reaching_file_map() {
    let _g = setup();
    let _h = Hooks::install();
    let (_f, r, _) = mapped_writable();
    assert_eq!(memobj_protect_ref(A, r, false), Err(MemObjError::BadArg));
    assert!(PROTECTS.lock().unwrap().is_empty());
    let p = memobj_page_phys_ref(r, 1).unwrap().expect("resident");
    assert_eq!(memobj_publish_leaf_ref(r, ROOT_A, 1, VA + PAGE, p, true, true, || true), Some(true), "the record still writes");
}

/// An exit that ends the space clears the record through `forget_space`, with the dirty marks.
/// **Canary** `file-forget-space-no-dirty-canary`: the call removed from `forget_space` alone: this row is red, the ones above stay green.
#[test]
fn flush_store_survives_space_exit() {
    the_store_after_the_copy_survives(|_| {
        in_space(A, ROOT_A, || memobj_release_all(A));
        assert_eq!(unmaps(), vec![(ROOT_A, VA, 3)], "the leaves went with the record");
    });
}
