// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A walk over the pages of a large object lets the table go after each run of them.

use super::super::share::{LET_GO, SHARED};
use super::*;

/// Three holds.
const PAGES: usize = 2 * RUN + 1;

static OBJECT: AtomicU32 = AtomicU32::new(0);
/// What each gap found.
static SEEN: StdMutex<Vec<u32>> = StdMutex::new(Vec::new());

/// `gap` runs between two holds; one that asks for it again runs in each, until this is dropped.
struct Gaps;
impl Gaps {
    fn of(r: u32, gap: fn()) -> Gaps {
        OBJECT.store(r, Ordering::Relaxed);
        SEEN.lock().unwrap().clear();
        *LET_GO.lock() = Some(gap);
        Gaps
    }
    fn seen(self) -> Vec<u32> {
        core::mem::take(&mut *SEEN.lock().unwrap())
    }
}
impl Drop for Gaps {
    fn drop(&mut self) {
        *LET_GO.lock() = None;
    }
}

fn saw(what: u32, again: fn()) {
    SEEN.lock().unwrap().push(what);
    *LET_GO.lock() = Some(again);
}

fn marks() {
    saw(memobj_describe_ref(OBJECT.load(Ordering::Relaxed)).unwrap().cow_shared, marks);
}

/// Another thread gives the object frames of its own and maps it for write, if it is let.
fn break_and_write() {
    let r = OBJECT.load(Ordering::Relaxed);
    let writes = memobj_cow_break_all(r).is_ok() && memobj_map_begin_ref(A, r, true, &mut [0; 1]).is_ok();
    saw(writes.into(), break_and_write);
}

/// Mutant `memobj-clone-one-hold`: nobody gets the table before the last page.
/// Mutant `memobj-clone-half-written`: the object is mapped for write half way, and the clone shares pages that change.
#[test]
fn half_cloned_object_unwritten() {
    let _g = setup();
    azos_sched::shim_set_current(A, 0x1000);
    let before = azos_mm::shim_pages_in_use();
    let src = memobj_create_ref(A, PAGES, MemPerms::ReadWrite).expect("create");
    let gaps = Gaps::of(src, break_and_write);
    let clone = memobj_clone(A, src, A, MemPerms::ReadOnly).expect("clone");
    assert_eq!(gaps.seen(), [0, 0], "two gaps, and a writer in none");
    for r in [src, clone] {
        assert_eq!(memobj_describe_ref(r).unwrap().cow_shared, PAGES as u32);
    }
    assert!((0..PAGES).all(|k| memobj_page_phys_ref(src, k) == memobj_page_phys_ref(clone, k)));
    assert_eq!(memobj_cow_break(src, 0), Ok(()), "the clone is whole");
    for r in [src, clone] {
        assert_eq!(memobj_release_ref(A, r), Ok(()));
    }
    assert_eq!(azos_mm::shim_pages_in_use(), before);
}

#[test]
fn large_written_source_is_copied() {
    let _g = setup();
    azos_sched::shim_set_current(A, 0x1000);
    let src = memobj_create_ref(A, PAGES, MemPerms::ReadWrite).expect("create");
    let word = |r, page| crate::addr::phys_to_virt(memobj_page_phys_ref(r, page).unwrap().unwrap()) as *mut usize;
    for page in 0..PAGES {
        // SAFETY: a frame of the object, which only this test reaches.
        unsafe { word(src, page).write(page + 1) };
    }
    assert_eq!(memobj_note_mapping_ref(A, src, sp(ROOT_A), VA, PAGES, MapAccess::RW), Ok(true));
    let gaps = Gaps::of(src, marks);
    let clone = memobj_clone(A, src, A, MemPerms::ReadOnly).expect("clone");
    assert_eq!(gaps.seen(), [0, 0], "two gaps, and nothing shared");
    for page in 0..PAGES {
        assert_ne!(word(src, page), word(clone, page));
        // SAFETY: a frame of the clone.
        assert_eq!(unsafe { word(clone, page).read() }, page + 1);
    }
}

/// The Domain ends after its clone counted the first run: the clone is refused and each frame is freed once.
/// Mutant `memobj-ended-source-leaks`: the first run is nobody's.
#[test]
fn source_ends_half_cloned() {
    let _g = setup();
    azos_sched::shim_set_current(A, 0x1000);
    let before = azos_mm::shim_pages_in_use();
    let src = memobj_create_ref(A, PAGES, MemPerms::ReadWrite).expect("create");
    let frames: Vec<usize> = (0..PAGES).map(|k| memobj_page_phys_ref(src, k).unwrap().unwrap()).collect();
    let gaps = Gaps::of(src, || memobj_release_all(A));
    assert_eq!(memobj_clone(A, src, A, MemPerms::ReadOnly), Err(STALE));
    drop(gaps);
    assert!(frames.iter().all(|&f| azos_mm::shim_free_count(f) == 1));
    assert_eq!((azos_mm::shim_pages_in_use(), azos_sched::shim_charged(A)), (before, 0));
}

/// Whoever asks an object whose clone is gone gets the answer of an object that never had one, after four holds.
/// Mutants `memobj-settle-one-hold`, `memobj-purge-unsettled`, `memobj-age-unsettled`.
#[test]
fn stale_marks_go_in_runs() {
    let _g = setup();
    let _h = Hooks::install();
    azos_sched::shim_set_current(A, 0x1000);
    let before = azos_mm::shim_pages_in_use();
    let key = || holder_key(A).unwrap();
    let asks: [(&str, u8, &dyn Fn(u32) -> bool); 7] = [
        ("protect", 0, &|r| memobj_protect_ref(A, r, true).is_ok()),
        ("kernel pin", 0, &|r| memobj_frames_pin(r, &mut [0; PAGES]).inspect(|_| memobj_frames_unpin(r)).is_ok()),
        ("ring buffer", 0, &|r| memobj_buffer_pin(A, r, 0, &mut [0; 1]).inspect(|&key| memobj_buffer_unpin(r, key)).is_ok()),
        ("storm look", ATTR_SWAPPABLE, &|r| memobj_swap_owned(pool_container(r), key())),
        ("aging", ATTR_SWAPPABLE, &|r| memobj_age_next(key(), 0, &|_, _, _| 0).is_some_and(|o| o.ident == r)),
        ("storm take", ATTR_SWAPPABLE, &|r| matches!(memobj_swap_take(r, 0, key()), Take::Frame(f) if memobj_swap_put_back(r, 0, f))),
        ("purge", ATTR_VOLATILE, &|_| memobj_purge_volatile(1, nobody_is_locked) == PAGES),
    ];
    for (what, attrs, ask) in asks {
        let r = memobj_create_spec(A, PAGES, &MemSpec::anon(MemPerms::ReadWrite).with_attrs(attrs)).expect(what);
        let readable = MapAccess { write: false, max_write: true };
        assert_eq!(memobj_note_mapping_ref(A, r, sp(ROOT_A), VA, PAGES, readable), Ok(true));
        if attrs == ATTR_VOLATILE {
            assert_eq!(memobj_set_volatile_ref(A, r, true), Ok(false));
        }
        let clone = memobj_clone(A, r, A, MemPerms::ReadOnly).expect(what);
        assert_eq!(memobj_release_ref(A, clone), Ok(()));
        assert_eq!(memobj_describe_ref(r).unwrap().cow_shared, PAGES as u32, "{what}: the marks outlive the clone");
        let gaps = Gaps::of(r, marks);
        assert!(ask(r), "{what}: refused for a clone that is gone");
        assert_eq!(gaps.seen(), [RUN as u32 + 1, 1, 0], "{what}: marks left at each gap");
        assert!(memobj_take_mapping_ref(A, r).is_ok());
        assert_eq!(memobj_release_ref(A, r), Ok(()), "{what}");
    }
    assert_eq!(azos_mm::shim_pages_in_use(), before);
}

/// What another thread asks of the object in each gap.
static ASK: StdMutex<Option<fn(u32) -> bool>> = StdMutex::new(None);

fn asked() {
    let ask = ASK.lock().unwrap().expect("a question");
    saw(ask(OBJECT.load(Ordering::Relaxed)).into(), asked);
}

/// Each asker of `stale_marks_go_in_runs` that would take a frame away or let it be written is refused while a clone has counted some of
/// the pages and not yet all, and the clone is whole.
/// Mutants `memobj-purge-half-shared`, `memobj-storm-half-shared`, `memobj-pin-half-shared`, `memobj-protect-half-shared`.
#[test]
fn half_shared_object_stays() {
    let _g = setup();
    let _h = Hooks::install();
    azos_sched::shim_set_current(A, 0x1000);
    let before = azos_mm::shim_pages_in_use();
    let refused: [(&str, u8, fn(u32) -> bool); 5] = [
        ("purge", ATTR_VOLATILE, |_| memobj_purge_volatile(1, nobody_is_locked) == 0),
        ("storm take", ATTR_SWAPPABLE, |r| matches!(memobj_swap_take(r, PAGES - 1, holder_key(A).unwrap()), Take::Not)),
        ("kernel pin", 0, |r| memobj_frames_pin(r, &mut [0; PAGES]) == Err(MemObjError::Busy)),
        ("ring buffer", 0, |r| memobj_buffer_pin(A, r, PAGES - 1, &mut [0; 1]) == Err(MemObjError::Busy)),
        ("protect", 0, |r| memobj_protect_ref(A, r, true) == Err(MemObjError::Busy)),
    ];
    for (what, attrs, ask) in refused {
        let r = memobj_create_spec(A, PAGES, &MemSpec::anon(MemPerms::ReadWrite).with_attrs(attrs)).expect(what);
        let readable = MapAccess { write: false, max_write: true };
        assert_eq!(memobj_note_mapping_ref(A, r, sp(ROOT_A), VA, PAGES, readable), Ok(true));
        if attrs == ATTR_VOLATILE {
            assert_eq!(memobj_set_volatile_ref(A, r, true), Ok(false));
        }
        *ASK.lock().unwrap() = Some(ask);
        let gaps = Gaps::of(r, asked);
        let clone = memobj_clone(A, r, A, MemPerms::ReadOnly).expect(what);
        assert_eq!(gaps.seen(), [1, 1], "{what}: refused in each gap");
        assert!((0..PAGES).all(|k| memobj_page_phys_ref(r, k).unwrap().is_some() && memobj_page_phys_ref(r, k) == memobj_page_phys_ref(clone, k)), "{what}");
        assert!(memobj_take_mapping_ref(A, r).is_ok());
        for o in [r, clone] {
            assert_eq!(memobj_release_ref(A, o), Ok(()), "{what}");
        }
    }
    assert_eq!(azos_mm::shim_pages_in_use(), before);
}

/// The references in A's row, and how many of them are kept.
fn row_of_a() -> Option<(u32, u32)> {
    let regions = MEMOBJS.lock();
    let o = &regions[live_index(&regions, OBJECT.load(Ordering::Relaxed)).expect("B holds it")];
    holder_index(o, holder_key(A).unwrap()).map(|hi| (o.holders[hi].refs, o.holders[hi].kept))
}

/// How often the first frame of the mapping [`let_go_and_back`] made had been freed by then: the pool counts since the start of the test,
/// and hands a frame out again.
static FREED: AtomicU32 = AtomicU32::new(0);

/// How often the first frame of `r` was freed.
fn first_frame_freed(r: u32) -> u32 {
    azos_mm::shim_free_count(memobj_page_phys_ref(r, 0).unwrap().expect("the mapping's frame"))
}

/// A second thread of A let go of the object. What its clone keeps is no reference to give back or to map by; then the thread takes the
/// object again and maps it for write.
fn let_go_and_back(let_go: impl FnOnce(u32), left: Option<(u32, u32)>) {
    let r = OBJECT.load(Ordering::Relaxed);
    let pages = memobj_describe_ref(r).unwrap().page_count;
    let_go(r);
    assert_eq!(row_of_a(), left);
    assert_eq!(memobj_release_ref(A, r), Err(MemObjError::Closed), "it has none to give back");
    assert_eq!(memobj_map_begin_ref(A, r, false, &mut [0; 1]), Err(MemObjError::Closed), "nor one to map by");
    assert!(memobj_acquire_ref(A, r).is_ok());
    assert_eq!(memobj_cow_break_all(r), Ok(()));
    assert_eq!(memobj_map_begin_ref(A, r, true, &mut [0; 1]), Ok(()));
    assert_eq!(memobj_map_commit_ref(A, r, sp(ROOT_A), VA, pages, MapAccess::RW), Ok(true));
    FREED.store(first_frame_freed(r), Ordering::Relaxed);
}

fn unmap_and_release(r: u32) {
    assert!(memobj_take_mapping_ref(A, r).is_ok_and(|m| m.is_some()));
    assert_eq!(memobj_release_ref(A, r), Ok(()));
}

/// Whatever a second thread does to the Domain's references while the first one clones, the clone gives back its own and no other: the
/// mapping the second made meanwhile keeps the reference and the frame it has. A source mapped for write is copied, and let go of
/// while its frames are read.
/// Mutants `memobj-clone-ref-not-kept`, `memobj-kept-of-another-row`, `memobj-release-takes-kept`, `memobj-end-leaves-kept`,
/// `memobj-map-by-kept`.
#[test]
fn clone_gives_back_its_own() {
    let _g = setup();
    let _h = Hooks::install();
    azos_sched::shim_set_current(A, 0x1000);
    let before = azos_mm::shim_pages_in_use();
    const KEPT: Option<(u32, u32)> = Some((1, 1));
    let ways: [(&str, usize, fn()); 6] = [
        ("copied", PAGES, || let_go_and_back(unmap_and_release, KEPT)),
        ("release", 1, || let_go_and_back(|r| assert_eq!(memobj_release_ref(A, r), Ok(())), KEPT)),
        ("handle closed", 1, || let_go_and_back(|r| assert_eq!(memobj_release_holder_ref(A, r), Ok(())), KEPT)),
        ("move", 1, || let_go_and_back(|r| assert!(memobj_move(A, C, r).is_ok_and(|m| m.transferred)), KEPT)),
        ("revoke", 1, || let_go_and_back(|r| memobj_warrant_swept(r, holder_key(A).unwrap()), KEPT)),
        ("end", 1, || let_go_and_back(|_| memobj_release_all(A), None)),
    ];
    for (what, pages, way) in ways {
        let r = memobj_create_ref(A, pages, MemPerms::ReadWrite).expect(what);
        assert!(memobj_acquire_ref(B, r).is_ok());
        OBJECT.store(r, Ordering::Relaxed);
        if pages == 1 {
            *SHARED.lock() = Some(way);
        } else {
            assert_eq!(memobj_note_mapping_ref(A, r, sp(ROOT_A), VA, pages, MapAccess::RW), Ok(true));
            *LET_GO.lock() = Some(way);
        }
        let clone = memobj_clone(A, r, A, MemPerms::ReadOnly).expect(what);
        assert_eq!(row_of_a(), Some((1, 0)), "{what}: the mapping's reference");
        assert_eq!(memobj_mapping_of_ref(A, r), Ok(Some((VA, pages))), "{what}");
        assert_ne!(memobj_page_phys_ref(r, 0), memobj_page_phys_ref(clone, 0), "{what}");
        release_all_holders(&[B, C], r);
        assert_eq!((refs(LAYOUT.idx(r)), first_frame_freed(r)), (Some(1), FREED.load(Ordering::Relaxed)), "{what}: freed under a mapping");
        release_all_holders(&[A], r);
        assert_eq!(memobj_release_ref(A, clone), Ok(()), "{what}");
    }
    assert_eq!(azos_mm::shim_pages_in_use(), before);
}

/// Three mappings of two files, the first file twice.
static MAPPED: StdMutex<Vec<(u32, usize)>> = StdMutex::new(Vec::new());

/// A mapping is recorded and takes a late fault's leaf, or its leaves went and the fault installs nothing.
fn ended_or_whole() {
    let gone = unmaps();
    for &(r, va) in MAPPED.lock().unwrap().iter() {
        let ended = gone.contains(&(ROOT_A, va, 3));
        assert_eq!(memobj_books_ref(r, ROOT_A, va), !ended, "{va:#x}");
        let frame = memobj_page_phys_ref(r, 1).unwrap().expect("resident");
        let late = memobj_publish_leaf_ref(r, ROOT_A, 1, va + PAGE, frame, false, false, || true);
        assert_eq!(late, if ended { None } else { Some(true) }, "{va:#x}: a late fault");
    }
    saw(gone.len() as u32, ended_or_whole);
}

/// An exit and an exec end one file mapping in each hold of the table, and each is whole until its own.
/// Mutant `exit-forgets-in-one-hold`: every mapping of a file goes in one.
#[test]
fn ending_space_lets_table_go() {
    let _g = setup();
    let _h = Hooks::install();
    let (first, second) = (window().1, window().1);
    *MAPPED.lock().unwrap() = vec![(first, VA), (first, VA_B), (second, VA_C)];
    for r in [first, second] {
        memobj_paged_frame_ref(r, 1, false).expect("fill");
    }
    for exec in [false, true] {
        for &(r, va) in MAPPED.lock().unwrap().iter() {
            memobj_acquire_ref(A, r).expect("acquire");
            assert_eq!(memobj_note_mapping_ref(A, r, sp(ROOT_A), va, 3, MapAccess::RW), Ok(true));
        }
        UNMAPS.lock().unwrap().clear();
        let gaps = Gaps::of(first, ended_or_whole);
        if exec {
            memobj_exec(A, ROOT_A);
        } else {
            in_space(A, ROOT_A, || memobj_release_all(A));
        }
        assert_eq!(gaps.seen(), [1, 2, 3], "exec {exec}: mappings ended at each gap");
        for r in [first, second] {
            assert_eq!(memobj_paged_info_ref(r).unwrap().dirty, 0b010, "exec {exec}: its stores are lost");
            assert_eq!(refs(LAYOUT.idx(r)), Some(1), "exec {exec}: only the cache's own reference");
            assert_eq!(memobj_paged_writeback_ref(r), Ok(1));
        }
    }
}

#[test]
fn exit_times_full_window() {
    let _g = setup();
    let _h = Hooks::install();
    static TICKS: AtomicU64 = AtomicU64::new(0);
    set_unmap_written_hook(|_, _, pages| {
        TICKS.fetch_add(pages as u64, Ordering::Relaxed);
        0
    });
    let pages = MAX_MEMOBJ_PAGES;
    let r = memobj_create_paged(file(0), FKEY, 0, pages, (pages * PAGE) as u64, MemPerms::ReadWrite).expect("window");
    // Run once with only a partial window, then with both sizes. Time outside the lock exceeds either hold.
    for full in [false, true] {
        for (va, n) in [(VA, 1), (VA + pages * PAGE, pages)].into_iter().take(if full { 2 } else { 1 }) {
            memobj_acquire_ref(A, r).expect("reference");
            assert_eq!(memobj_note_mapping_ref(A, r, sp(ROOT_A), va, n, MapAccess::RW), Ok(true));
        }
        *LET_GO.lock() = Some(|| { TICKS.fetch_add(MAX_MEMOBJ_PAGES as u64 + 1, Ordering::Relaxed); });
        in_space(A, ROOT_A, || {
            let measured = memobj_exit_holds(A, || {
                assert!(MEMOBJS.try_lock().is_none(), "each timestamp belongs inside its hold");
                TICKS.load(Ordering::Relaxed)
            });
            assert_eq!(measured, (usize::from(full), if full { pages as u64 } else { 1 }));
        });
    }
    memobj_paged_close_ref(r).expect("close");
}
