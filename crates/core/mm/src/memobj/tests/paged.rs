// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The page cache of a file.

use super::*;

/// **Canary.** The pager taking its region users with
/// `memobj_paged_users_add_ref`: no pin, and the file can be destroyed
/// under a mapping.
#[test]
fn file_regions_pin_the_file_and_transient_users_do_not() {
    let _g = setup();
    let (f, r, _) = window();
    let pins = || (f.pins.load(Ordering::SeqCst), f.unpins.load(Ordering::SeqCst));
    memobj_paged_users_add_ref(r);
    memobj_paged_users_drop_ref(r);
    assert_eq!(pins(), (0, 0), "a cache read or write is not a mapping");
    memobj_paged_region_add_ref(r);
    memobj_paged_region_add_ref(r);
    assert_eq!(pins(), (1, 0), "two regions, one pin");
    assert_eq!(memobj_paged_users_ref(r), 2);
    memobj_paged_region_drop_ref(r);
    assert_eq!(pins(), (1, 0), "one region left");
    memobj_paged_region_drop_ref(r);
    assert_eq!(pins(), (1, 1), "the last region's end lets the file go");
    assert_eq!(memobj_paged_users_ref(r), 0);
}

/// `release_range` runs under a group's mm_lock and an unpin may sleep in
/// the filesystem, so the last region's unpin waits for the drain.
#[test]
fn locked_region_drop_defers_unpin() {
    let _g = setup();
    let (f, r, _) = window();
    let pins = || (f.pins.load(Ordering::SeqCst), f.unpins.load(Ordering::SeqCst));
    memobj_paged_region_add_ref(r);
    memobj_paged_region_drop_later_ref(r);
    assert_eq!(pins(), (1, 0), "no unpin under the lock");
    assert_eq!(memobj_paged_users_ref(r), 0);
    assert_eq!(memobj_paged_close_ref(r), Err(PagedError::Obj(MemObjError::Busy)), "a due unpin keeps the object");
    memobj_paged_region_add_ref(r);
    assert_eq!(pins(), (1, 0), "a region made before the drain keeps the pin it finds");
    memobj_paged_region_drop_later_ref(r);
    memobj_paged_unpins_due();
    assert_eq!(pins(), (1, 1), "the drain lets the file go once");
    memobj_paged_unpins_due();
    assert_eq!(pins(), (1, 1));
    assert_eq!(memobj_paged_close_ref(r), Ok(()));
}

/// **Canary (by hand).** `paged_page_in` filling without the
/// resident-slot early return: "a hit read the file again" red.
#[test]
fn a_paged_object_reads_through_the_cache_and_fills_each_page_once() {
    let _g = setup();
    let page = azos_arch::PAGE_SIZE;
    let (f, r, base) = window();
    assert_eq!(memobj_paged_info_ref(r).unwrap().resident, 0, "no frame before the first use");
    assert_eq!(azos_mm::shim_pages_in_use(), 0);

    let len = 2 * page + 100;
    let mut buf = vec![0u8; len];
    assert_eq!(memobj_paged_read_ref(r, 0, &mut buf), Ok(len));
    assert!(buf.iter().enumerate().all(|(p, &b)| b == fbyte(base + p)), "the window's bytes are the file's");
    assert_eq!(f.reads.load(Ordering::SeqCst), 3, "one backing call per page");
    assert_eq!(memobj_paged_info_ref(r).unwrap().resident, 0b111);
    assert_eq!(azos_mm::shim_pages_in_use(), 3);
    assert!(cached(r, 2)[100..].iter().all(|&b| b == 0), "zeros after the file's end");
    assert_eq!(cached(r, 2)[99], fbyte(base + 2 * page + 99));

    assert_eq!(memobj_paged_read_ref(r, 10, &mut buf[..20]), Ok(20));
    memobj_paged_frame_ref(r, 1, false).expect("a hit");
    assert_eq!(f.reads.load(Ordering::SeqCst), 3, "a hit read the file again");

    let mut tail = [0u8; 50];
    assert_eq!(memobj_paged_read_ref(r, 2 * page + 90, &mut tail), Ok(10), "the file ends there");
    assert_eq!(memobj_paged_read_ref(r, 3 * page, &mut tail), Ok(0), "past the window");
    assert_eq!(memobj_page_phys_ref(r, 3), Ok(None));

    assert_eq!(memobj_paged_drop_clean(8), 3);
    assert_eq!(azos_mm::shim_pages_in_use(), 0);
    f.fail_reads.store(true, Ordering::SeqCst);
    assert_eq!(memobj_paged_read_ref(r, 0, &mut tail), Err(PagedError::Io(PageIoError::Io)));
    assert_eq!(azos_mm::shim_pages_in_use(), 0, "a failed fill leaked its frame");
    assert_eq!(memobj_page_phys_ref(r, 0), Ok(None));
    f.fail_reads.store(false, Ordering::SeqCst);
    assert_eq!(memobj_paged_read_ref(r, 0, &mut tail), Ok(50));

    assert_eq!(memobj_paged_close_ref(r), Ok(()));
    assert_eq!(azos_mm::shim_pages_in_use(), 0);
    assert_eq!(memobj_paged_info_ref(r), Err(STALE), "the object ended with its last reference");
}

/// **Canary (by hand).** `write_back_page` writing all of
/// `src`: the fake file's "lengthened the file" assert fires.
#[test]
fn a_dirty_page_is_written_back_once_and_only_its_valid_part() {
    let _g = setup();
    let page = azos_arch::PAGE_SIZE;
    let (f, r, base) = window();

    assert_eq!(memobj_paged_write_ref(r, 2 * page + 90, &[0xEE; 50]), Ok((10, 1)), "stops at the end of the file");
    assert_eq!(memobj_paged_info_ref(r).unwrap().dirty, 0b100);
    assert_eq!(f.data.lock().unwrap()[base + 2 * page + 90], fbyte(base + 2 * page + 90), "not in the file yet");
    assert_eq!(memobj_paged_writeback_ref(r), Ok(1));
    assert_eq!(f.writes.lock().unwrap().as_slice(), &[((base + 2 * page) as u64, 100)], "the valid part only");
    let d = f.data.lock().unwrap();
    assert_eq!(d.len(), base + 2 * page + 100, "the file did not grow");
    assert!(d[base + 2 * page + 90..].iter().all(|&b| b == 0xEE));
    drop(d);
    assert_eq!(memobj_paged_info_ref(r).unwrap().dirty, 0);
    assert_eq!(memobj_paged_writeback_ref(r), Ok(0), "nothing to write twice");

    assert_eq!(memobj_paged_write_ref(r, 3, &[0xAB]), Ok((1, 1)));
    f.fail_writes.store(true, Ordering::SeqCst);
    assert_eq!(memobj_paged_writeback_ref(r), Err(PagedError::Io(PageIoError::Io)));
    assert_eq!(memobj_paged_info_ref(r).unwrap().dirty, 0b001, "still dirty");
    f.fail_writes.store(false, Ordering::SeqCst);
    assert_eq!(memobj_paged_writeback_ref(r), Ok(1));
    assert_eq!(f.data.lock().unwrap()[base + 3], 0xAB);

    assert_eq!(memobj_paged_write_ref(r, page + 1, &[0xCD]), Ok((1, 1)));
    assert_eq!(memobj_paged_close_ref(r), Ok(()));
    assert_eq!(f.data.lock().unwrap()[base + page + 1], 0xCD, "close wrote the dirty page");
    assert_eq!(azos_mm::shim_pages_in_use(), 0);

    let ro = memobj_create_paged(f, FKEY, 5, 1, 6 * page as u64, MemPerms::ReadOnly).unwrap();
    let denied = PagedError::Obj(MemObjError::Cap(CapError::MissingPerms));
    assert_eq!(memobj_paged_write_ref(ro, 0, &[1]), Err(denied));
    assert_eq!(memobj_paged_frame_ref(ro, 0, true), Err(denied));
    assert_eq!(memobj_paged_close_ref(ro), Ok(()));
}

/// **Canary (by hand).** `memobj_paged_drop_clean` without the
/// `must_flush` test: "dropped a dirty page" red.
#[test]
fn a_clean_page_is_dropped_under_pressure_and_a_dirty_one_is_not() {
    let _g = setup();
    let page = azos_arch::PAGE_SIZE;
    let (f, r, base) = window();
    let mut b = [0u8; 4];
    assert_eq!(memobj_paged_read_ref(r, 0, &mut b), Ok(4));
    assert_eq!(memobj_paged_read_ref(r, page, &mut b), Ok(4));
    assert_eq!(memobj_paged_write_ref(r, page + 8, &[0x55]), Ok((1, 1)));
    assert_eq!(azos_mm::shim_pages_in_use(), 2);

    assert_eq!(memobj_paged_drop_clean(8), 1, "dropped a dirty page");
    assert_eq!(azos_mm::shim_pages_in_use(), 1, "the clean frame went back to the allocator");
    assert_eq!(memobj_paged_info_ref(r).unwrap().resident, 0b010);
    assert_eq!(memobj_paged_drop_clean(8), 0, "the dirty page stays");

    let reads = f.reads.load(Ordering::SeqCst);
    assert_eq!(memobj_paged_read_ref(r, 0, &mut b), Ok(4));
    assert_eq!(f.reads.load(Ordering::SeqCst), reads + 1);
    assert_eq!(b, [fbyte(base), fbyte(base + 1), fbyte(base + 2), fbyte(base + 3)]);
    assert_eq!(memobj_paged_writeback_ref(r), Ok(1));
    assert_eq!(memobj_paged_drop_clean(1), 1, "bounded by the budget");
    assert_eq!(memobj_paged_drop_clean(8), 1);
    assert_eq!(azos_mm::shim_pages_in_use(), 0);
    assert_eq!(memobj_paged_close_ref(r), Ok(()));
}

/// **Canary (by hand).** `memobj_paged_reclaim` dropping before
/// it writes back: "the dirty page was not dropped in the same pass" red.
#[test]
fn the_reclaim_pass_writes_back_before_it_drops() {
    let _g = setup();
    let page = azos_arch::PAGE_SIZE;
    let (f, r, _base) = window();
    let mut b = [0u8; 4];
    assert_eq!(memobj_paged_read_ref(r, 0, &mut b), Ok(4));
    assert_eq!(memobj_paged_write_ref(r, page + 8, &[0x55]), Ok((1, 1)));
    assert_eq!(azos_mm::shim_pages_in_use(), 2);

    let got = memobj_paged_reclaim(8);
    assert_eq!(got, PagedReclaim { written: 1, dropped: 2, failed: 0 }, "the dirty page was not dropped in the same pass");
    assert_eq!(azos_mm::shim_pages_in_use(), 0);

    assert_eq!(memobj_paged_read_ref(r, 0, &mut b), Ok(4));
    assert_eq!(memobj_paged_write_ref(r, page + 8, &[0x66]), Ok((1, 1)));
    f.fail_writes.store(true, Ordering::SeqCst);
    let got = memobj_paged_reclaim(8);
    assert_eq!(got, PagedReclaim { written: 0, dropped: 1, failed: 1 });
    assert_eq!(memobj_paged_info_ref(r).unwrap().resident, 0b010, "only the dirty page is left");
    f.fail_writes.store(false, Ordering::SeqCst);
    assert_eq!(memobj_paged_close_ref(r), Ok(()));
    assert_eq!(azos_mm::shim_pages_in_use(), 0);
}

/// **Canary (by hand).** `writable_mapped` returning false:
/// "dropped a page under a writable mapping" red.
#[test]
fn a_mapping_shares_the_cache_frame_and_a_drop_unmaps_it() {
    let _g = setup();
    let _h = Hooks::install();
    let page = azos_arch::PAGE_SIZE;
    let (f, r, base) = window();
    memobj_acquire_ref(A, r).expect("acquire");
    assert_eq!(memobj_note_mapping_ref(A, r, sp(ROOT_A), VA, 3, MapAccess::RO), Ok(true));

    let p1 = memobj_paged_frame_ref(r, 1, false).expect("fill");
    assert_eq!(memobj_page_phys_ref(r, 1), Ok(Some(p1)), "the object's page is the frame the mapper got");
    assert_eq!(memobj_resolve_mapped(A, VA + page + 16), Some((r, page + 16)));
    assert_eq!(
        memobj_with_mapped_word(A, VA + page + 16, false, |_, _, w| w as *const AtomicU32 as usize),
        Ok(Some(azos_mm::addr::phys_to_virt(p1 + 16))),
        "the mapping resolves to the same frame"
    );
    assert!(cached(r, 1).iter().enumerate().all(|(p, &b)| b == fbyte(base + page + p)));
    assert_eq!(memobj_paged_write_ref(r, page, &[0x77]), Ok((1, 1)));
    assert_eq!(cached(r, 1)[0], 0x77, "a kernel write shows through the mapped frame");
    assert_eq!(memobj_paged_frame_ref(r, 1, false), Ok(p1), "a second ask is the same frame");

    assert_eq!(memobj_paged_drop_clean(8), 0, "dirty");
    assert_eq!(memobj_paged_writeback_ref(r), Ok(1));
    assert!(UNMAPS.lock().unwrap().is_empty());
    assert_eq!(memobj_paged_drop_clean(8), 1);
    assert_eq!(unmaps(), vec![(ROOT_A, VA + page, 1)], "the rmap unmapped the page from the holder's space");
    assert_eq!(memobj_page_phys_ref(r, 1), Ok(None));
    assert_eq!(memobj_resolve_mapped(A, VA + page), None, "the mapping names no word of a page that is out");
    assert_eq!(f.data.lock().unwrap()[base + page], 0x77, "and the file has the write");

    let again = memobj_paged_frame_ref(r, 1, false).unwrap();
    assert_eq!(cached(r, 1)[0], 0x77);
    assert_eq!(memobj_page_phys_ref(r, 1), Ok(Some(again)));

    assert_eq!(memobj_take_mapping_ref(A, r), Ok(Some((VA, 3))));
    assert_eq!(memobj_note_mapping_ref(A, r, sp(ROOT_A), VA, 3, MapAccess::RW), Ok(true));
    memobj_paged_frame_ref(r, 2, true).unwrap();
    UNMAPS.lock().unwrap().clear();
    assert_eq!(memobj_paged_info_ref(r).unwrap().dirty, 0b110, "resident pages under a writable mapping");
    assert_eq!(memobj_paged_drop_clean(8), 0, "dropped a page under a writable mapping");
    assert_eq!(memobj_paged_writeback_ref(r), Ok(2));
    assert_eq!(memobj_paged_writeback_ref(r), Ok(2), "a writable mapping is written again on every pass");
    assert_eq!(memobj_paged_drop_clean(8), 0);
    assert!(UNMAPS.lock().unwrap().is_empty());
    assert_eq!(memobj_take_mapping_ref(A, r), Ok(Some((VA, 3))));
    assert_eq!(memobj_paged_drop_clean(8), 0, "the ended writable mapping leaves its pages to one more flush");
    assert_eq!(memobj_paged_writeback_ref(r), Ok(2));
    assert_eq!(memobj_paged_drop_clean(8), 2, "clean once flushed");
    assert_eq!(azos_mm::shim_pages_in_use(), 0);

    // The holder's reference keeps the object, so the kernel's close waits.
    assert_eq!(memobj_paged_close_ref(r), Err(PagedError::Obj(MemObjError::Busy)));
    assert_eq!(memobj_release_ref(A, r), Ok(()));
    assert_eq!(memobj_paged_close_ref(r), Ok(()));
}

/// **Canary (by hand).** Take the `installing` test out of
/// `memobj_paged_drop_clean`: the first `drop_clean` takes the pinned page.
#[test]
fn a_pinned_install_is_not_dropped_until_it_ends() {
    let _g = setup();
    let _h = Hooks::install();
    let (_f, r, _base) = window();
    let p = memobj_paged_frame_pinned_ref(r, 1, false).expect("fill");
    assert_eq!(memobj_paged_drop_clean(8), 0, "dropped a frame whose install was in flight");
    assert_eq!(memobj_paged_forget_ref(r, 0), Err(PagedError::Obj(MemObjError::Busy)), "a truncate waits for the install");
    assert_eq!(memobj_page_phys_ref(r, 1), Ok(Some(p)), "the frame is still the cache's");
    memobj_install_done_ref(r, 1);
    assert_eq!(memobj_paged_drop_clean(8), 1, "dropped once the install ended");
    assert_eq!(memobj_page_phys_ref(r, 1), Ok(None));
    assert_eq!(memobj_paged_close_ref(r), Ok(()));
}

#[test]
fn generic_operations_refuse_a_paged_object() {
    let _g = setup();
    let page = azos_arch::PAGE_SIZE;
    let (_f, r, _) = window();
    let mut b = [0u8; 1];
    for i in 0..3 {
        memobj_paged_read_ref(r, i * page, &mut b).unwrap();
    }
    let anon = memobj_create_ref(A, 2, MemPerms::ReadWrite).unwrap();

    memobj_acquire_ref(A, r).unwrap();
    assert_eq!(memobj_clone(A, r, B, MemPerms::ReadWrite), Err(MemObjError::BadArg));
    assert_eq!(memobj_move(A, B, r), Err(MemObjError::BadArg));
    assert_eq!(memobj_create_spec(A, 1, &MemSpec { kind: MemKind::Paged, ..MemSpec::anon(MemPerms::ReadWrite) }), Err(MemObjError::BadArg));
    assert_eq!(memobj_paged_info_ref(anon), Err(MemObjError::BadArg), "an Anon object is not a cache");
    assert_eq!(memobj_paged_read_ref(anon, 0, &mut b), Err(PagedError::Obj(MemObjError::BadArg)));
    assert_eq!(memobj_release_ref(A, r), Ok(()));
    assert_eq!(memobj_paged_close_ref(r), Ok(()));
    assert!(memobj_release_ref(A, anon).is_ok());
    assert_eq!(azos_mm::shim_pages_in_use(), 0);
}

/// The file gets another name while a page of it is read under the old one, which may be another file's by then: those bytes are not
/// kept, and the page is read again under the new name. A name that moves under every read ends in `Busy`.
///
/// Mutant: `memobj-fill-of-the-old-name`.
#[test]
fn old_name_fill_dropped() {
    const RENAMED: PageKey = PageKey([8; PAGE_KEY_LEN]);
    static MOVES: AtomicU32 = AtomicU32::new(0);
    fn rename(r: u32) {
        memobj_paged_rekey_ref(r, RENAMED);
    }
    fn rename_again(r: u32) {
        memobj_paged_rekey_ref(r, PageKey([100 + MOVES.fetch_add(1, Ordering::SeqCst) as u8; PAGE_KEY_LEN]));
    }
    let _g = setup();
    MOVES.store(0, Ordering::SeqCst);
    let (f, r, base) = window();
    *f.in_read.lock().unwrap() = Some(rename);
    let mut buf = [0u8; 8];
    assert_eq!(memobj_paged_read_ref(r, 0, &mut buf), Ok(8));
    assert_eq!(buf[0], fbyte(base));
    assert_eq!(*f.read_keys.lock().unwrap(), [FKEY, RENAMED], "the page was read under the old name only");

    *f.in_read.lock().unwrap() = Some(rename_again);
    assert_eq!(memobj_paged_read_ref(r, PAGE, &mut buf), Err(PagedError::Obj(MemObjError::Busy)));
    assert_eq!(memobj_paged_frame_ref(r, 1, true), Err(PagedError::Obj(MemObjError::Busy)), "a fault, the same");
    *f.in_read.lock().unwrap() = None;
    assert_eq!((memobj_page_phys_ref(r, 1), azos_mm::shim_pages_in_use()), (Ok(None), 1), "a frame was kept or lost");
    assert_eq!(memobj_paged_read_ref(r, PAGE, &mut buf), Ok(8));
    assert_eq!(memobj_paged_close_ref(r), Ok(()));
}

/// **Canary (by hand).** `memobj_paged_drop_clean` without its
/// `flushing` test: "dropped a page that is being written back" red.
#[test]
fn a_page_being_written_back_is_neither_dropped_nor_written() {
    static DROPPED: AtomicUsize = AtomicUsize::new(usize::MAX);
    static WRITE: StdMutex<Option<Result<(usize, usize), PagedError>>> = StdMutex::new(None);
    static LOCK_FREE: AtomicBool = AtomicBool::new(false);
    fn inside(r: u32) {
        LOCK_FREE.store(__memobj_table_unlocked_for_tests(), Ordering::SeqCst);
        DROPPED.store(memobj_paged_drop_clean(8), Ordering::SeqCst);
        *WRITE.lock().unwrap() = Some(memobj_paged_write_ref(r, 0, &[1]));
    }
    let _g = setup();
    let (f, r, _) = window();
    assert_eq!(memobj_paged_write_ref(r, 0, &[0x42]), Ok((1, 1)));
    *f.in_write.lock().unwrap() = Some(inside);
    assert_eq!(memobj_paged_writeback_ref(r), Ok(1));
    *f.in_write.lock().unwrap() = None;
    assert!(LOCK_FREE.load(Ordering::SeqCst), "the backing was called with the table locked");
    assert_eq!(DROPPED.load(Ordering::SeqCst), 0, "dropped a page that is being written back");
    assert_eq!(WRITE.lock().unwrap().take(), Some(Err(PagedError::Obj(MemObjError::Busy))));
    assert_eq!(memobj_paged_write_ref(r, 0, &[1]), Ok((1, 1)), "writable again");
    assert_eq!(memobj_paged_close_ref(r), Ok(()));
}

/// **Canaries (by hand).** `memobj_paged_set_size_ref` keeping
/// the old-end page: the "zeros that are bytes now" read red. Dropping
/// every page on growth: "a growth refilled the whole file" red. Skipping
/// the write-back: "dirty bytes reached the file" red. Not clearing on
/// shrink: the shrink row red.
#[test]
fn a_longer_file_keeps_its_pages_but_the_old_end_and_a_shorter_one_loses_them() {
    let _g = setup();
    let page = azos_arch::PAGE_SIZE;
    let (f, r, base) = window();
    let old = 7 * page + 100;
    let mut all = vec![0u8; 2 * page + 100];
    assert_eq!(memobj_paged_read_ref(r, 0, &mut all), Ok(2 * page + 100));
    assert_eq!(memobj_paged_info_ref(r).unwrap().resident, 0b111);
    assert_eq!(f.reads.load(Ordering::SeqCst), 3);

    assert_eq!(memobj_paged_write_ref(r, 5, &[0xDD; 4]), Ok((4, 1)));
    grow_file(f, 200);
    assert_eq!(memobj_paged_set_size_ref(r, old as u64 + 200), Ok(()));
    assert_eq!(f.data.lock().unwrap()[base + 5], 0xDD, "dirty bytes reached the file");
    assert_eq!(f.writes.lock().unwrap().as_slice(), &[(base as u64, page)], "page 0 at the old size, whole page");
    let info = memobj_paged_info_ref(r).unwrap();
    assert_eq!((info.size, info.resident, info.dirty), (old as u64 + 200, 0b011, 0), "all but the old-end page");
    assert_eq!(f.reads.load(Ordering::SeqCst), 3, "a growth refilled the whole file");
    let mut tail = vec![0u8; 300];
    assert_eq!(memobj_paged_read_ref(r, 2 * page, &mut tail), Ok(300));
    assert!(tail.iter().enumerate().all(|(p, &b)| b == fbyte(base + 2 * page + p)), "the zeros are bytes now");
    assert_eq!(f.reads.load(Ordering::SeqCst), 4, "the old-end page alone was filled again");

    // The same size: nothing, not even a write-back.
    f.writes.lock().unwrap().clear();
    assert_eq!(memobj_paged_write_ref(r, page, &[1]), Ok((1, 1)));
    assert_eq!(memobj_paged_set_size_ref(r, old as u64 + 200), Ok(()));
    assert!(f.writes.lock().unwrap().is_empty(), "the same size wrote back");
    assert_eq!(memobj_paged_info_ref(r).unwrap().dirty, 0b010);

    // A shorter file is another object: dirt written at the old size, then nothing is left.
    assert_eq!(memobj_paged_set_size_ref(r, 3 * page as u64), Ok(()));
    assert_eq!(f.data.lock().unwrap()[base + page], 1, "dirty bytes reached the file before the cut");
    let info = memobj_paged_info_ref(r).unwrap();
    assert_eq!((info.size, info.resident, info.dirty), (3 * page as u64, 0, 0));
    assert_eq!(azos_mm::shim_pages_in_use(), 0, "the frames went back");
    let mut b = [0u8; 8];
    assert_eq!(memobj_paged_read_ref(r, 2 * page - 4, &mut b), Ok(0), "the cache serves nothing past the new end");
    assert_eq!(memobj_paged_close_ref(r), Ok(()));
}

#[test]
fn a_page_aligned_old_end_drops_the_page_after_it_and_a_failed_write_back_changes_nothing() {
    let _g = setup();
    let page = azos_arch::PAGE_SIZE;
    let size = 7 * page;
    let f = file(size);
    let r = memobj_create_paged(f, FKEY, 5, 3, size as u64, MemPerms::ReadWrite).unwrap();
    memobj_paged_frame_ref(r, 1, false).unwrap();
    memobj_paged_frame_ref(r, 2, false).unwrap();
    assert_eq!(memobj_paged_info_ref(r).unwrap().resident, 0b110, "page 2 is past the end: zeros");
    grow_file(f, 10);
    assert_eq!(memobj_paged_set_size_ref(r, size as u64 + 10), Ok(()));
    assert_eq!(memobj_paged_info_ref(r).unwrap().resident, 0b010, "only the page past the old end went");

    assert_eq!(memobj_paged_write_ref(r, page + 3, &[0xEE]), Ok((1, 1)));
    f.fail_writes.store(true, Ordering::SeqCst);
    grow_file(f, 10);
    assert_eq!(memobj_paged_set_size_ref(r, size as u64 + 20), Err(PagedError::Io(PageIoError::Io)));
    let info = memobj_paged_info_ref(r).unwrap();
    assert_eq!((info.size, info.resident, info.dirty), (size as u64 + 10, 0b010, 0b010), "nothing changed");
    f.fail_writes.store(false, Ordering::SeqCst);
    assert_eq!(memobj_paged_set_size_ref(r, size as u64 + 20), Ok(()));
    assert_eq!(memobj_paged_close_ref(r), Ok(()));
    assert_eq!(azos_mm::shim_pages_in_use(), 0);
}

/// **Canary (by hand).** `memobj_paged_forget_ref` writing back
/// first: "a forgotten page was written" red. Not clearing the dirty bit:
/// the info row red.
#[test]
fn forgetting_drops_dirty_pages_unwritten_and_unmaps_them() {
    let _g = setup();
    let _h = Hooks::install();
    let page = azos_arch::PAGE_SIZE;
    let (f, r, base) = window();
    let mut all = vec![0u8; 2 * page + 100];
    assert_eq!(memobj_paged_read_ref(r, 0, &mut all), Ok(2 * page + 100));
    assert_eq!(memobj_paged_write_ref(r, 3, &[0x11]), Ok((1, 1)));
    assert_eq!(memobj_paged_write_ref(r, page + 3, &[0x22]), Ok((1, 1)));
    assert_eq!(memobj_paged_write_ref(r, 2 * page + 3, &[0x33]), Ok((1, 1)));
    assert_eq!(memobj_paged_info_ref(r).unwrap().dirty, 0b111);

    assert_eq!(memobj_paged_forget_ref(r, (5 + 1) as u64 * page as u64 + 17), Ok(()));
    let info = memobj_paged_info_ref(r).unwrap();
    assert_eq!((info.resident, info.dirty), (0b001, 0b001));
    assert!(f.writes.lock().unwrap().is_empty(), "a forgotten page was written");
    assert_ne!(f.data.lock().unwrap()[base + page + 3], 0x22);
    assert_eq!(memobj_paged_forget_ref(r, 100 * page as u64), Ok(()));
    assert_eq!(memobj_paged_info_ref(r).unwrap().resident, 0b001);
    assert_eq!(memobj_paged_forget_ref(r, 0), Ok(()));
    assert_eq!(memobj_paged_info_ref(r).unwrap().resident, 0);
    assert_eq!(azos_mm::shim_pages_in_use(), 0);
    assert_eq!(memobj_paged_close_ref(r), Ok(()));
    assert!(f.writes.lock().unwrap().is_empty(), "the dirt was gone: close wrote nothing");

    let (_f2, r2, _) = window();
    memobj_acquire_ref(A, r2).expect("acquire");
    assert_eq!(memobj_note_mapping_ref(A, r2, sp(ROOT_A), VA, 3, MapAccess::RO), Ok(true));
    memobj_paged_frame_ref(r2, 1, false).unwrap();
    UNMAPS.lock().unwrap().clear();
    assert_eq!(memobj_paged_forget_ref(r2, 6 * page as u64), Ok(()));
    assert_eq!(unmaps(), vec![(ROOT_A, VA + page, 1)], "the mapper lost the page before the frame went");
    assert_eq!(memobj_paged_info_ref(r2).unwrap().resident, 0);
    memobj_paged_frame_ref(r2, 1, false).unwrap();
    assert_eq!(memobj_pin_ref(A, r2), Ok(true));
    assert_eq!(memobj_paged_forget_ref(r2, 0), Err(PagedError::Obj(MemObjError::Busy)));
    assert_eq!(memobj_paged_info_ref(r2).unwrap().resident, 0b010, "a refused forget dropped nothing");
    memobj_release_all(A);
    UNMAPS.lock().unwrap().clear();
    assert_eq!(memobj_paged_close_ref(r2), Ok(()));
}

#[test]
fn a_page_being_written_back_refuses_a_forget_and_a_set_size() {
    use std::sync::Mutex as M;
    static SEEN: M<Vec<Result<(), PagedError>>> = M::new(Vec::new());
    fn inside(r: u32) {
        let mut seen = SEEN.lock().unwrap();
        seen.push(memobj_paged_forget_ref(r, 0));
        seen.push(memobj_paged_set_size_ref(r, 1));
    }
    let _g = setup();
    let (f, r, _) = window();
    assert_eq!(memobj_paged_write_ref(r, 0, &[0x42]), Ok((1, 1)));
    *f.in_write.lock().unwrap() = Some(inside);
    assert_eq!(memobj_paged_writeback_ref(r), Ok(1));
    *f.in_write.lock().unwrap() = None;
    let seen = SEEN.lock().unwrap();
    let busy = Err(PagedError::Obj(MemObjError::Busy));
    assert_eq!(seen[0], busy, "forgot the page that is being written");
    assert_eq!(seen[1], busy, "cut the file under the write");
    drop(seen);
    assert_eq!(memobj_paged_info_ref(r).unwrap().resident, 0b001);
    assert_eq!(memobj_paged_close_ref(r), Ok(()));
}

/// **Canary (by hand).** Counting every page a write touches:
/// the second and third asserts red.
#[test]
fn a_write_counts_the_pages_it_made_dirty() {
    let _g = setup();
    let page = azos_arch::PAGE_SIZE;
    let (_f, r, _) = window();
    assert_eq!(memobj_paged_write_ref(r, 1, &[1; 8]), Ok((8, 1)));
    assert_eq!(memobj_paged_write_ref(r, 9, &[1; 8]), Ok((8, 0)), "the page was already dirty");
    assert_eq!(memobj_paged_write_ref(r, page - 4, &[1; 8]), Ok((8, 1)), "page 0 dirty, page 1 clean");
    assert_eq!(memobj_paged_writeback_ref(r), Ok(2));
    assert_eq!(memobj_paged_write_ref(r, 1, &[1; 8]), Ok((8, 1)), "clean again after the write-back");
    assert_eq!(memobj_paged_close_ref(r), Ok(()));
}

/// A munmap of a window wider than 64 pages tells what was written by parts: the pages of a part it names are dirty, no other.
#[test]
fn wide_unmap_marks_its_parts() {
    let _g = setup();
    let _h = Hooks::install();
    const PAGES: usize = 200;
    let r = memobj_create_paged(file(PAGES * PAGE), FKEY, 0, PAGES, (PAGES * PAGE) as u64, MemPerms::ReadWrite).expect("create");
    memobj_acquire_ref(A, r).expect("acquire");
    assert_eq!(memobj_note_mapping_ref(A, r, sp(ROOT_A), VA, PAGES, MapAccess::RW), Ok(true));
    for idx in [3, 100, 150] {
        memobj_paged_frame_ref(r, idx, false).expect("fill");
    }
    assert_eq!((written_part(64), written_part(65), written_part(PAGES)), (1, 2, 4));
    memobj_unmap_hold_ref(A, r, VA).expect("hold");
    assert_eq!(memobj_take_mapping_written_ref(A, r, VA, 1 << (150 / written_part(PAGES))), Ok(Some((VA, PAGES))));
    let dirty = |idx| MEMOBJS.lock()[LAYOUT.idx(r) as usize].pages.has(Mark::Dirty, idx);
    assert_eq!((dirty(3), dirty(100), dirty(150)), (false, false, true));
    memobj_release_ref(A, r).expect("release");
    assert_eq!(memobj_paged_close_ref(r), Ok(()));
    assert_eq!(azos_mm::shim_pages_in_use(), 0);
}

/// Cached pages of Domains that ended hold every row: the next reader gets one all the same, so its share still binds it, and a
/// live Domain keeps what it brought.
/// Mutants `cache-dead-rows-kept`, `cache-live-row-swept`.
#[test]
fn dead_readers_free_their_rows() {
    let _g = setup();
    let (a, c) = (holder_key(A).unwrap(), holder_key(C).unwrap());
    // No task answers these keys: a generation of its own for every index.
    let ended = (0..cache_share::ROWS as u32 - 1).map(|i| 0x7ABC_0000 | i);
    let mut readers = core::iter::once(a).chain(ended).peekable();
    let f = file(RUN * PAGE);
    let object = |n: u8| memobj_create_paged(f, PageKey([n; PAGE_KEY_LEN]), 0, RUN, (RUN * PAGE) as u64, MemPerms::ReadWrite).expect("create");
    let mut n = 10;
    while readers.peek().is_some() {
        let r = object(n);
        n += 1;
        let mut regions = MEMOBJS.lock();
        let i = live_index(&regions, r).unwrap();
        for (k, key) in readers.by_ref().take(RUN).enumerate() {
            regions[i].pages.set_payer(k, cache_share::add(key));
        }
    }
    assert!(cache_share::no_row(c), "every row is somebody's");
    let r = object(9);
    assert!(super::super::paged::fill(r, 0, 1, Some(c)).is_ok());
    assert_eq!(cache_pages_of(c), 1, "the reader has a share");
    assert_eq!(cache_pages_of(a), 1, "and the live one keeps its own");
    assert_eq!(cache_pages_of(0x7ABC_0000), 0);
}
