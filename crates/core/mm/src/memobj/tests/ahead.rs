// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Readahead: what one call to the file brings, for each way of reading it.

use super::*;

const PAGES: usize = 200;

/// A cached file of [`PAGES`] pages, with windows of up to 32 and nobody to take what the worker is asked for.
fn long_file() -> (&'static FileBacking, u32) {
    set_readahead(32, || {});
    let f = file(PAGES * PAGE);
    let r = memobj_create_paged(f, FKEY, 0, PAGES, (PAGES * PAGE) as u64, MemPerms::ReadWrite).expect("create");
    f.cur.store(r, Ordering::SeqCst);
    (f, r)
}

fn touch(r: u32, page: usize) {
    let mut b = [0u8; 1];
    assert_eq!(memobj_paged_read_ref(r, page * PAGE, &mut b), Ok(1));
    assert_eq!(b[0], fbyte(page * PAGE), "page {page}");
}

/// Pages of each call to the file since the last look.
fn calls(f: &FileBacking) -> Vec<usize> {
    f.read_lens.lock().unwrap().drain(..).map(|n| n / PAGE).collect()
}

/// A reader in order takes windows twice what is behind it, up to the largest, in one run of the page map and inside the file.
/// With the worker at its side it waits for the first one only.
///
/// **Canary** `readahead-off-canary`: a call a page.
#[test]
fn windows_double_in_order() {
    let _g = setup();
    let (f, r) = long_file();
    (0..PAGES).for_each(|p| touch(r, p));
    assert_eq!(calls(f), [4, 8, 24, 28, 32, 32, 32, 32, 8]);
    assert_eq!(memobj_paged_close_ref(r), Ok(()));

    while memobj_paged_ahead_run() {}
    let (f, r) = long_file();
    let mut waited = Vec::new();
    for p in 0..PAGES {
        touch(r, p);
        if !calls(f).is_empty() {
            waited.push(p);
        }
        while memobj_paged_ahead_run() {}
        calls(f);
    }
    assert_eq!(waited, [0], "the reader read a page itself");
    assert_eq!(memobj_paged_close_ref(r), Ok(()));
    assert_eq!(azos_mm::shim_pages_in_use(), 0);
}

#[test]
fn random_reads_take_one_page() {
    let _g = setup();
    let (f, r) = long_file();
    [50, 3, 120, 77, 9, 199].iter().for_each(|&p| touch(r, p));
    assert_eq!(calls(f), [1; 6]);
    // Two readers of one file, each in order, each with its own windows.
    [51, 121, 52, 122, 55, 125].iter().for_each(|&p| touch(r, p));
    assert_eq!(calls(f), [4, 4, 9, 3], "at 51 and at 121, then at 55 up to the end of its run, and at 125 the same");
    assert_eq!(memobj_paged_close_ref(r), Ok(()));
}

/// **Canary** `readahead-waste-ignored-canary`: the window after the waste is as large as before.
#[test]
fn waste_shrinks_the_windows() {
    let _g = setup();
    let (f, r) = long_file();
    let mut round = || {
        (0..=12).for_each(|p| touch(r, p));
        memobj_paged_drop_clean(PAGES);
        calls(f)
    };
    assert_eq!(round(), [4, 8, 24]);
    assert_eq!(round(), [4, 8, 24]);
    assert_eq!(round(), [4, 8, 16], "46 pages were read and never used");
    assert_eq!(memobj_paged_close_ref(r), Ok(()));
}

/// The file is cut while a page is being read: the bytes that were past its new end are not cached.
///
/// **Canary** `fill-after-cut-canary`: they are.
#[test]
fn cut_discards_old_bytes() {
    static CUT: AtomicBool = AtomicBool::new(false);
    fn cut(r: u32) {
        if !CUT.swap(true, Ordering::SeqCst) {
            assert_eq!(memobj_paged_set_size_ref(r, 5 * PAGE as u64 + 10), Ok(()));
        }
    }
    let _g = setup();
    CUT.store(false, Ordering::SeqCst);
    let (f, r, _) = window();
    *f.in_read.lock().unwrap() = Some(cut);
    memobj_paged_frame_ref(r, 1, false).expect("read again after the cut");
    *f.in_read.lock().unwrap() = None;
    assert!(cached(r, 1).iter().all(|&b| b == 0), "bytes from before the cut");
    assert_eq!(memobj_paged_close_ref(r), Ok(()));
}

#[test]
fn readahead_stays_in_the_mapping() {
    let _g = setup();
    let _h = Hooks::install();
    let (_f, r) = long_file();
    (0..5).for_each(|p| touch(r, p));
    let last = || MEMOBJS.lock()[LAYOUT.idx(r) as usize].pages.last(Mark::Resident);
    assert_eq!(last(), Some(11), "precondition: the pages before the mapping are cached");
    memobj_acquire_ref(A, r).expect("acquire");
    assert_eq!(memobj_note_mapping_at_ref(A, r, sp(ROOT_A), VA, 12, 4, MapAccess::RO), Ok(true));
    assert!(memobj_paged_frame_mapped_ref(r, ROOT_A, 12, VA, false).is_ok());
    memobj_install_done_ref(r, 12);
    assert_eq!(last(), Some(15), "the pages the holder maps and no more");
    memobj_release_all(A);
    assert_eq!(memobj_paged_close_ref(r), Ok(()));
}
