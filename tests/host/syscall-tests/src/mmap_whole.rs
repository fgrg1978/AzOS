// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// Included in `mmap_file.rs`: a file cached in one object, as the kernel does it.

/// The kernel's own size of a cache object, until `clean`.
fn whole_files() {
    crate::file_map::__WINDOW_PAGES.store(azos_ipc::memobj::MAX_MEMOBJ_PAGES, std::sync::atomic::Ordering::SeqCst);
}

fn read_cached(idx: usize, size: usize, off: usize, dst: &mut [u8]) -> Option<usize> {
    crate::file_map::cache_read(&BACKING, &key_of(idx), size as u64, off as u64, dst)
}

/// **Canary** `cache-window-split-canary`: a file has an object per 64 pages again.
#[test]
fn large_file_is_one_object() {
    let _g = serial();
    clean();
    whole_files();
    let size = (16 * WINDOW + 3) * PAGE_SIZE + 77;
    fill_file(0, size);
    let mut all = vec![0u8; size];
    assert_eq!(read_cached(0, size, 0, &mut all), Some(size));
    assert!(all.iter().enumerate().all(|(i, &b)| b == pattern(i)), "the file as it is");
    assert_eq!(crate::file_map::__entries_for_tests(), 1);
    let at = 9 * WINDOW * PAGE_SIZE + 5;
    assert_eq!(crate::file_map::cache_write(&BACKING, &key_of(0), size as u64, at as u64, &[0]), Some((1, 1)));
    assert_eq!(crate::file_map::cache_writeback(&BACKING, Some(&key_of(0))), Ok(()));
    assert_eq!(writes_of(0), vec![((9 * WINDOW * PAGE_SIZE) as u64, PAGE_SIZE)], "the written page and no other");
    // What is past a cut goes, whole runs of it, and what is before stays.
    FILES[0].reads.lock().unwrap().clear();
    assert!(crate::file_map::cache_forget(&BACKING, Some(&key_of(0)), (3 * WINDOW * PAGE_SIZE) as u64));
    let mut one = [0u8; 1];
    assert_eq!(read_cached(0, size, (3 * WINDOW - 1) * PAGE_SIZE, &mut one), Some(1));
    assert!(FILES[0].reads.lock().unwrap().is_empty(), "a page before the cut was dropped");
    assert_eq!(read_cached(0, size, 12 * WINDOW * PAGE_SIZE, &mut one), Some(1));
    assert_eq!(FILES[0].reads.lock().unwrap().len(), 1, "a page after the cut was kept");
    clean();
}

/// One process maps two ranges of a file, with different access and a page in common, and gives them back one at a time.
#[test]
fn two_ranges_of_a_file() {
    let _g = serial();
    clean();
    whole_files();
    let far = 5 * WINDOW * PAGE_SIZE;
    fill_file(0, far + 2 * PAGE_SIZE);
    let a = task(7321, 51);
    let _h = hooked(&a);
    let fa = open_as(&a, b'A', READ_WRITE);
    let rw = mmap_ok(&a, fa, 2 * PAGE_SIZE, 0, RW, SHARED);
    let ro = mmap_ok(&a, fa, PAGE_SIZE, PAGE_SIZE, RO, SHARED);
    let end = mmap_ok(&a, fa, 2 * PAGE_SIZE, far, RW, SHARED);
    let obj = touch(&a, rw);
    assert_eq!((touch(&a, ro), touch(&a, end)), (obj, obj), "one object");
    fault(&a, rw + PAGE_SIZE);
    assert_eq!(frame(&a, rw + PAGE_SIZE), frame(&a, ro), "the page they share is one frame");
    assert!(azos_mm::vmm::translate_user(a.pt, rw + PAGE_SIZE, true).is_some());
    assert!(azos_mm::vmm::translate_user(a.pt, ro, true).is_none(), "each mapping has its own access");

    assert_eq!(munmap_as(&a, rw, 2 * PAGE_SIZE), 0);
    assert!(!mapped(&a, rw) && mapped(&a, ro) && mapped(&a, end), "only the range asked for");
    assert_eq!(crate::file_lease::__live_for_tests(), 1);
    page_bytes(frame(&a, end))[9] = 0xE9;
    revoke_cap(&a, fa);
    assert!(!mapped(&a, ro) && !mapped(&a, end) && !booked(&a, obj), "a revoke ends every range the lease lists");
    for (va, len) in [(ro, PAGE_SIZE), (end, 2 * PAGE_SIZE)] {
        assert_eq!(munmap_as(&a, va, len), 0);
    }
    assert_eq!(crate::file_lease::__live_for_tests(), 0);
    assert_eq!(crate::file_map::cache_writeback(&BACKING, None), Ok(()));
    assert_eq!(bytes_of(0)[far + 9], 0xE9, "the store before the revoke is lost");
    drop(a);
    clean();
}

/// A Domain that streams a file larger than its share of the cache gives back its own pages, not another's.
///
/// **Canary** `cache-share-ignored-canary`: it fills the cache.
#[test]
fn stream_keeps_to_its_share() {
    use azos_ipc::memobj::{cache_pages_of, set_cache_limits};
    let _g = serial();
    clean();
    whole_files();
    let (few, many, share) = (10, 6 * WINDOW, 2 * WINDOW);
    fill_file(0, many * PAGE_SIZE);
    fill_file(1, few * PAGE_SIZE);
    set_cache_limits(4 * WINDOW, share);
    let (a, b) = (task(7322, 51), task(7323, 52));
    let key = |t: &Task| azos_caps::cap_store::domain_key_of(t.tid);
    let mut page = vec![0u8; PAGE_SIZE];
    enter(&b);
    for p in 0..few {
        assert_eq!(read_cached(1, few * PAGE_SIZE, p * PAGE_SIZE, &mut page), Some(PAGE_SIZE));
    }
    FILES[1].reads.lock().unwrap().clear();
    enter(&a);
    for p in 0..many {
        assert_eq!(read_cached(0, many * PAGE_SIZE, p * PAGE_SIZE, &mut page), Some(PAGE_SIZE));
        assert_eq!(page[0], pattern(p * PAGE_SIZE));
        assert!(cache_pages_of(key(&a)) <= share, "page {p}: past its share");
        assert_eq!(cache_pages_of(key(&b)), few, "page {p}: another Domain's page went");
    }
    assert!(cache_pages_of(key(&a)) >= share / 2, "it keeps what it may");
    enter(&b);
    for p in 0..few {
        assert_eq!(read_cached(1, few * PAGE_SIZE, p * PAGE_SIZE, &mut page), Some(PAGE_SIZE));
    }
    assert!(FILES[1].reads.lock().unwrap().is_empty(), "the other Domain reads its pages from the cache");
    drop((a, b));
    clean();
}
