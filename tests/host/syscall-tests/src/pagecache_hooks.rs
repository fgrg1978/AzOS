// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// The file layer's cache against the real `PageBacking`. A forgotten dirty page is dropped. A refused forget stays stale until the pin goes.

use super::harness::serial;
use azos_arch::mmu::PAGE_SIZE;
use azos_mm::pager::{PageBacking, PageIoError, PageKey, PAGE_KEY_LEN};
use core::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

/// Bytes of a cache window (64 pages).
const WIN: usize = 64 * PAGE_SIZE;

struct TFile {
    data: Mutex<Vec<u8>>,
    reads: Mutex<Vec<(u64, usize)>>,
    writes: Mutex<Vec<(u64, usize)>>,
}

const EMPTY_FILE: TFile =
    TFile { data: Mutex::new(Vec::new()), reads: Mutex::new(Vec::new()), writes: Mutex::new(Vec::new()) };

/// Files 0 and 1 of the first filesystem, file 2 of the second (the key's
/// first byte is the index, so file 2 shares no key with the others and file 3
/// shares file 0's key under the other backing).
static FILES: [TFile; 4] = [EMPTY_FILE; 4];
static FAIL_WRITES: AtomicBool = AtomicBool::new(false);
/// What happens in a page's write before its bytes land, by the page's offset.
static IN_WRITE: Mutex<Option<fn(u64) -> Result<(), PageIoError>>> = Mutex::new(None);
/// Of the write-back that fails: it is in the write of page 0, it may fail now, it has ended.
static OTHER: [AtomicBool; 3] = [const { AtomicBool::new(false) }; 3];
static FAIL_READS: AtomicBool = AtomicBool::new(false);
/// Bit `i`: file `i` is destroyed ([`PageBacking::gone`]).
static GONE: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

fn pattern(i: usize) -> u8 {
    (i % 251 + 1) as u8
}

fn fill_file(idx: usize, len: usize) {
    *FILES[idx].data.lock().unwrap() = (0..len).map(pattern).collect();
    FILES[idx].reads.lock().unwrap().clear();
    FILES[idx].writes.lock().unwrap().clear();
}

fn grow(idx: usize, by: usize) {
    let mut d = FILES[idx].data.lock().unwrap();
    let n = d.len();
    d.extend((n..n + by).map(pattern));
}

fn data(idx: usize) -> Vec<u8> {
    FILES[idx].data.lock().unwrap().clone()
}

fn reads(idx: usize) -> usize {
    FILES[idx].reads.lock().unwrap().len()
}

fn writes(idx: usize) -> Vec<(u64, usize)> {
    FILES[idx].writes.lock().unwrap().clone()
}

/// A filesystem's backing. `Backing(n)` serves the files `n..` by the key's
/// first byte; two of them are two filesystems (distinct addresses).
struct Backing(u8);

impl PageBacking for Backing {
    fn read_page(&self, key: &PageKey, off: u64, dst: &mut [u8]) -> Result<usize, PageIoError> {
        let f = &FILES[key.0[0] as usize];
        f.reads.lock().unwrap().push((off, dst.len()));
        if FAIL_READS.load(Ordering::SeqCst) {
            return Err(PageIoError::Io);
        }
        let d = f.data.lock().unwrap();
        let off = off as usize;
        let n = dst.len().min(d.len().saturating_sub(off));
        dst[..n].copy_from_slice(&d[off..off + n]);
        Ok(n)
    }

    fn write_page(&self, key: &PageKey, off: u64, src: &[u8]) -> Result<(), PageIoError> {
        let meanwhile = *IN_WRITE.lock().unwrap();
        if let Some(f) = meanwhile {
            f(off)?;
        }
        if FAIL_WRITES.load(Ordering::SeqCst) {
            return Err(PageIoError::Io);
        }
        let f = &FILES[key.0[0] as usize];
        f.writes.lock().unwrap().push((off, src.len()));
        let mut d = f.data.lock().unwrap();
        let off = off as usize;
        assert!(off + src.len() <= d.len(), "a write-back lengthened the file");
        d[off..off + src.len()].copy_from_slice(src);
        Ok(())
    }

    fn gone(&self, key: &PageKey) -> bool {
        GONE.load(Ordering::SeqCst) & (1 << key.0[0]) != 0
    }
}

static FS_A: Backing = Backing(1);
static FS_B: Backing = Backing(2);

fn key(idx: usize) -> PageKey {
    let mut k = [0u8; PAGE_KEY_LEN];
    k[0] = idx as u8;
    PageKey(k)
}

fn clean() {
    crate::file_map::__reset_for_tests();
    FAIL_WRITES.store(false, Ordering::SeqCst);
    FAIL_READS.store(false, Ordering::SeqCst);
    GONE.store(0, Ordering::SeqCst);
}

fn read(b: &'static Backing, idx: usize, size: usize, off: usize, len: usize) -> Option<Vec<u8>> {
    let mut dst = vec![0u8; len];
    crate::file_map::cache_read(b, &key(idx), size as u64, off as u64, &mut dst).map(|n| {
        dst.truncate(n);
        dst
    })
}

#[test]
fn reads_cross_windows_and_a_second_read_is_a_hit() {
    let _g = serial();
    clean();
    let size = 2 * WIN + 3 * PAGE_SIZE + 77;
    fill_file(0, size);

    let off = WIN - 100;
    let got = read(&FS_A, 0, size, off, 300).expect("served");
    assert!(got.iter().enumerate().all(|(i, &b)| b == pattern(off + i)), "the file's bytes");
    assert_eq!(reads(0), 2, "one backing call for each of the two pages");
    assert_eq!(read(&FS_A, 0, size, off, 300), Some(got), "the same bytes");
    assert_eq!(reads(0), 2, "a second read is a hit");

    // The end of the file clamps; at or past it is empty.
    assert_eq!(read(&FS_A, 0, size, size - 10, 100).map(|v| v.len()), Some(10));
    assert_eq!(read(&FS_A, 0, size, size, 100).map(|v| v.len()), Some(0));
    assert_eq!(read(&FS_A, 0, size, size + 5, 100).map(|v| v.len()), Some(0));
    // A range over three windows.
    let all = read(&FS_A, 0, size, 0, size).expect("whole file");
    assert!(all.iter().enumerate().all(|(i, &b)| b == pattern(i)));
    clean();
}

#[test]
fn writes_stay_dirty_until_written_back_and_count_their_pages() {
    let _g = serial();
    clean();
    let size = 2 * WIN + PAGE_SIZE;
    fill_file(0, size);
    let src = vec![0xA5u8; 300];
    let off = WIN - 100;

    // Over the window edge: two clean pages made dirty.
    assert_eq!(crate::file_map::cache_write(&FS_A, &key(0), size as u64, off as u64, &src), Some((300, 2)));
    assert!(writes(0).is_empty(), "in the cache, not in the file");
    assert_ne!(data(0)[off], 0xA5);
    // Again: both dirty already; one more clean page too.
    assert_eq!(crate::file_map::cache_write(&FS_A, &key(0), size as u64, off as u64, &src), Some((300, 0)));
    assert_eq!(
        crate::file_map::cache_write(&FS_A, &key(0), size as u64, (WIN + 5 * PAGE_SIZE) as u64, &src[..10]),
        Some((10, 1))
    );
    // The cache reads its own bytes.
    assert_eq!(read(&FS_A, 0, size, off, 300), Some(src.clone()));

    assert_eq!(crate::file_map::cache_writeback(&FS_A, Some(&key(0))), Ok(()));
    let mut w = writes(0);
    w.sort();
    assert_eq!(w, vec![(((WIN - PAGE_SIZE) as u64), PAGE_SIZE), (WIN as u64, PAGE_SIZE), ((WIN + 5 * PAGE_SIZE) as u64, PAGE_SIZE)]);
    assert!(data(0)[off..off + 300].iter().all(|&b| b == 0xA5), "the file has it now");
    assert_eq!(crate::file_map::cache_writeback(&FS_A, Some(&key(0))), Ok(()));
    assert_eq!(writes(0).len(), 3, "a clean cache writes nothing");
    clean();
}

// Canary: `cache_writeback` without its `gone` test: the dead file is written (and, with the medium refusing it, the sync answers `Err`).
#[test]
fn a_destroyed_files_pages_are_discarded_by_a_sync() {
    let _g = serial();
    clean();
    fill_file(0, 3 * PAGE_SIZE);
    fill_file(1, 3 * PAGE_SIZE);
    let size = 3 * PAGE_SIZE as u64;
    assert!(crate::file_map::cache_write(&FS_A, &key(0), size, 0, &[1; 8]).is_some());
    assert!(crate::file_map::cache_write(&FS_A, &key(1), size, 0, &[2; 8]).is_some());
    GONE.store(1 << 1, Ordering::SeqCst);
    assert_eq!(crate::file_map::cache_writeback(&FS_A, None), Ok(()));
    assert_eq!((writes(0).len(), writes(1).len()), (1, 0), "the live file is written, the dead one is not");
    // Nothing of the dead file is left to fail a later sync.
    FAIL_WRITES.store(true, Ordering::SeqCst);
    assert_eq!(crate::file_map::cache_writeback(&FS_A, None), Ok(()));
    assert_eq!(read(&FS_A, 1, size as usize, 0, 8).map(|v| v[0]), Some(pattern(0)), "its pages are gone from the cache");
    clean();
}

// Canary: `close_idle` without its `memobj_paged_gone_ref` forget: the close writes back, fails, and the entry stays.
#[test]
fn an_idle_object_of_a_destroyed_file_is_reaped() {
    let _g = serial();
    clean();
    fill_file(1, 3 * PAGE_SIZE);
    let size = 3 * PAGE_SIZE as u64;
    assert!(crate::file_map::cache_write(&FS_A, &key(1), size, 0, &[2; 8]).is_some());
    assert_eq!(crate::file_map::__entries_for_tests(), 1);
    GONE.store(1 << 1, Ordering::SeqCst);
    FAIL_WRITES.store(true, Ordering::SeqCst);
    crate::file_map::__reap_for_tests();
    assert_eq!(crate::file_map::__entries_for_tests(), 0, "the slot is free");
    assert!(writes(1).is_empty());
    clean();
}

#[test]
fn a_writeback_of_one_file_leaves_the_others_dirty() {
    let _g = serial();
    clean();
    fill_file(0, 3 * PAGE_SIZE);
    fill_file(1, 3 * PAGE_SIZE);
    let size = 3 * PAGE_SIZE as u64;
    assert!(crate::file_map::cache_write(&FS_A, &key(0), size, 0, &[1; 8]).is_some());
    assert!(crate::file_map::cache_write(&FS_A, &key(1), size, 0, &[2; 8]).is_some());

    assert_eq!(crate::file_map::cache_writeback(&FS_A, Some(&key(0))), Ok(()));
    assert_eq!((writes(0).len(), writes(1).len()), (1, 0), "only the file named");
    assert_eq!(data(1)[0], pattern(0), "the other file still has its old bytes");
    assert_eq!(crate::file_map::cache_writeback(&FS_A, None), Ok(()));
    assert_eq!((writes(0).len(), writes(1).len()), (1, 1), "every file of the filesystem");
    assert_eq!(data(1)[0], 2);
    clean();
}

#[test]
fn a_longer_file_keeps_its_pages_and_a_shorter_one_loses_them() {
    let _g = serial();
    clean();
    let size = 3 * PAGE_SIZE + 100;
    fill_file(0, size);
    assert_eq!(read(&FS_A, 0, size, 0, size).map(|v| v.len()), Some(size));
    assert_eq!(reads(0), 4);

    // An append behind the cache: the file layer says the new length.
    grow(0, 300);
    let longer = size + 300;
    let got = read(&FS_A, 0, longer, 0, longer).expect("served");
    assert!(got.iter().enumerate().all(|(i, &b)| b == pattern(i)), "the appended bytes are the file's, not zeros");
    assert_eq!(reads(0), 5, "the page that held the old end was read again, the others were kept");

    // Cut: another object, every page filled again.
    let shorter = PAGE_SIZE + 50;
    let got = read(&FS_A, 0, shorter, 0, longer).expect("served");
    assert_eq!(got.len(), shorter, "nothing past the new end");
    assert_eq!(reads(0), 7, "the two pages of the new length");
    // A write inside the shorter file, then the file is lengthened: dirt first, at the old length.
    assert!(crate::file_map::cache_write(&FS_A, &key(0), shorter as u64, 3, &[0x77; 4]).is_some());
    grow(0, 10);
    assert!(read(&FS_A, 0, shorter + 10, 0, 8).is_some());
    assert_eq!(data(0)[3], 0x77, "the dirty page reached the file before the file was re-attached");
    clean();
}

#[test]
fn forgetting_a_file_never_writes_its_dirty_pages() {
    let _g = serial();
    clean();
    let size = WIN + 2 * PAGE_SIZE;
    fill_file(0, size);
    let before = azos_mm::shim_pages_in_use();
    assert!(crate::file_map::cache_write(&FS_A, &key(0), size as u64, 5, &[0xEE; 4]).is_some());
    assert!(crate::file_map::cache_write(&FS_A, &key(0), size as u64, (WIN + 5) as u64, &[0xEE; 4]).is_some());

    assert!(crate::file_map::cache_forget(&FS_A, Some(&key(0)), 0));
    assert!(writes(0).is_empty(), "a forgotten dirty page was written");
    assert_eq!(data(0)[5], pattern(5));
    assert_eq!(crate::file_map::cache_writeback(&FS_A, None), Ok(()));
    assert!(writes(0).is_empty());
    assert_eq!(azos_mm::shim_pages_in_use(), before, "the frames went back with the idle objects");
    let got = read(&FS_A, 0, size, 0, 8).expect("served again");
    assert_eq!(got[5], pattern(5), "filled again from the file");
    clean();
}

/// A file that changed its name keeps its cached pages, dirty ones included, and they go to the new name. One whose name is gone
/// loses them.
///
/// Mutant: `cache-rekey-forgets-object`.
#[test]
fn renamed_pages_follow() {
    use crate::file_map::{cache_rekey, cache_write, cache_writeback};
    let _g = serial();
    clean();
    let size = 2 * PAGE_SIZE;
    fill_file(0, size);
    fill_file(1, size);
    fill_file(3, size);
    assert!(cache_write(&FS_A, &key(0), size as u64, 5, &[0xEE; 4]).is_some());
    cache_rekey(&FS_A, &|k| (*k == key(0)).then(|| key(1)));
    assert_eq!(cache_writeback(&FS_A, None), Ok(()));
    assert_eq!((writes(0).len(), data(1)[5]), (0, 0xEE));
    assert_eq!(reads(1), 0, "the page came along");

    assert!(cache_write(&FS_A, &key(1), size as u64, 5, &[0xDD; 4]).is_some());
    GONE.store(1 << 3, Ordering::SeqCst);
    cache_rekey(&FS_A, &|k| (*k == key(1)).then(|| key(3)));
    assert_eq!(cache_writeback(&FS_A, None), Ok(()));
    assert_eq!((data(1)[5], writes(3).len()), (0xEE, 0), "a gone file's page was written");
    clean();
}

#[test]
fn a_forget_from_the_middle_keeps_the_pages_before_it() {
    let _g = serial();
    clean();
    let size = 4 * PAGE_SIZE;
    fill_file(0, size);
    for p in 0..4 {
        assert!(crate::file_map::cache_write(&FS_A, &key(0), size as u64, (p * PAGE_SIZE) as u64, &[0xC3]).is_some());
    }
    assert!(crate::file_map::cache_forget(&FS_A, Some(&key(0)), (2 * PAGE_SIZE + 1) as u64));
    assert_eq!(crate::file_map::cache_writeback(&FS_A, None), Ok(()));
    let d = data(0);
    assert_eq!((d[0], d[PAGE_SIZE]), (0xC3, 0xC3), "the pages before the cut are written");
    assert_eq!((d[2 * PAGE_SIZE], d[3 * PAGE_SIZE]), (pattern(2 * PAGE_SIZE), pattern(3 * PAGE_SIZE)), "from the page holding the byte they are gone");
    clean();
}

#[test]
fn a_filesystems_files_are_forgotten_without_touching_another() {
    let _g = serial();
    clean();
    let size = 2 * PAGE_SIZE;
    fill_file(0, size);
    fill_file(3, size);
    // File 0 of filesystem A and file 3 of B: two keys, two backings.
    assert!(crate::file_map::cache_write(&FS_A, &key(0), size as u64, 0, &[1]).is_some());
    let mut kb = key(3);
    kb.0[1] = 1;
    assert!(crate::file_map::cache_write(&FS_B, &kb, size as u64, 0, &[2]).is_some());

    assert!(crate::file_map::cache_forget(&FS_A, None, 0), "an unmount of A");
    assert_eq!(crate::file_map::cache_writeback(&FS_B, None), Ok(()));
    assert_eq!(writes(3).len(), 1, "B's dirty page survived A's forget");
    assert_eq!(data(3)[0], 2);
    assert_eq!(crate::file_map::cache_writeback(&FS_A, None), Ok(()));
    assert!(writes(0).is_empty(), "A's dirty page did not");
    clean();
}

/// Canary (by hand): `fill_page` taking an error as 0 bytes: the write dirties a page of zeros and the write-back stores them.
#[test]
fn unloaded_page_is_never_written() {
    let _g = serial();
    clean();
    let size = 2 * PAGE_SIZE;
    fill_file(0, size);
    let before = data(0);
    FAIL_READS.store(true, Ordering::SeqCst);
    assert_eq!(read(&FS_A, 0, size, 0, 100), None, "no bytes for a page that did not load");
    assert_eq!(crate::file_map::cache_write(&FS_A, &key(0), size as u64, 5, &[0x77; 3]), None);
    FAIL_READS.store(false, Ordering::SeqCst);
    assert_eq!(crate::file_map::cache_writeback(&FS_A, Some(&key(0))), Ok(()));
    assert!(writes(0).is_empty() && data(0) == before, "the file was written");
    assert_eq!(read(&FS_A, 0, size, 0, 100).as_deref(), Some(&before[..100]), "it loads once the medium reads");
    clean();
}

#[test]
fn a_failed_writeback_keeps_the_page_dirty_and_is_reported() {
    let _g = serial();
    clean();
    let size = 2 * PAGE_SIZE;
    fill_file(0, size);
    assert!(crate::file_map::cache_write(&FS_A, &key(0), size as u64, 1, &[0x99]).is_some());
    FAIL_WRITES.store(true, Ordering::SeqCst);
    assert_eq!(crate::file_map::cache_writeback(&FS_A, Some(&key(0))), Err(()));
    assert_eq!(data(0)[1], pattern(1));
    FAIL_WRITES.store(false, Ordering::SeqCst);
    assert_eq!(crate::file_map::cache_writeback(&FS_A, Some(&key(0))), Ok(()), "dirty again, written on the next pass");
    assert_eq!(data(0)[1], 0x99);
    clean();
}

#[test]
fn the_cache_keeps_to_its_share_of_the_object_table_by_giving_idle_windows_back() {
    let _g = serial();
    clean();
    // Twice the windows the file layer may hold: each store is in a window of
    // its own, so the first ones have to be written back and closed for the
    // last ones to have an object.
    let windows = 2 * crate::file_map::CACHE_OBJECTS;
    let size = windows * WIN;
    fill_file(0, size);
    for w in 0..windows {
        let at = (w * WIN + 3) as u64;
        assert_eq!(
            crate::file_map::cache_write(&FS_A, &key(0), size as u64, at, &[0xD0u8.wrapping_add(w as u8)]),
            Some((1, 1)),
            "window {w} had no object"
        );
    }
    assert_eq!(crate::file_map::cache_writeback(&FS_A, None), Ok(()));
    let d = data(0);
    for w in 0..windows {
        assert_eq!(d[w * WIN + 3], 0xD0u8.wrapping_add(w as u8), "window {w}'s store was lost with its object");
    }
    // The whole file reads back through the same few objects.
    let all = read(&FS_A, 0, size, 0, size).expect("served");
    assert_eq!(all.len(), size);
    assert!(all.iter().enumerate().all(|(i, &b)| b == d[i]));
    clean();
}

#[test]
fn a_forget_that_is_refused_leaves_nothing_stale_to_serve_or_write() {
    use azos_ipc::memobj;
    let _g = serial();
    clean();
    let size = 2 * PAGE_SIZE;
    fill_file(0, size);
    assert!(crate::file_map::cache_write(&FS_A, &key(0), size as u64, 5, &[0xEE; 4]).is_some());
    let obj = crate::file_map::__object_for_tests(&FS_A, &key(0), 0).expect("the window is cached");
    // A mapper that is pinned: the forget cannot unmap the pages safely.
    assert!(memobj::memobj_acquire_ref(77, obj).is_ok());
    assert_eq!(memobj::memobj_pin_ref(77, obj), Ok(true));

    // The forget waits a while (it sleeps between tries) before it gives up.
    // A sleep passes the time it asked for (the host clock only moves when told).
    azos_sched::shim_arm_block_outcome(azos_sched::BlockOutcome::Returned);
    let clock = std::sync::atomic::AtomicU64::new(0);
    azos_sched::shim_set_block_hook(Some(Box::new(move |_| {
        azos_drv_irqchip::clint::set_time(clock.fetch_add(1 << 24, Ordering::SeqCst) + (1 << 24));
    })));
    assert!(!crate::file_map::cache_forget(&FS_A, Some(&key(0)), 0), "refused: the holder is pinned");
    // The file was replaced behind the cache.
    *FILES[0].data.lock().unwrap() = vec![0x77; size];
    assert!(read(&FS_A, 0, size, 0, 8).is_none(), "the stale page is not served");
    assert!(crate::file_map::cache_write(&FS_A, &key(0), size as u64, 0, &[1]).is_none(), "nor stored to");
    assert_eq!(crate::file_map::cache_writeback(&FS_A, Some(&key(0))), Err(()), "nor written back");
    assert_eq!(crate::file_map::cache_writeback(&FS_A, None), Err(()));
    azos_sched::shim_disarm_block_outcome();
    azos_sched::shim_set_block_hook(None);
    azos_drv_irqchip::clint::set_time(0);
    assert!(writes(0).is_empty(), "the stale dirty page reached the file");
    assert_eq!(data(0)[5], 0x77);

    // The pin goes (the holder exits, `memobj_release_all`): the next call carries the forget out.
    memobj::memobj_release_all(77);
    assert_eq!(crate::file_map::cache_writeback(&FS_A, Some(&key(0))), Ok(()));
    assert!(writes(0).is_empty(), "the stale dirty page was dropped, not written");
    let got = read(&FS_A, 0, size, 0, 8).expect("served again");
    assert_eq!(got[5], 0x77, "filled from the file that is there now");
    clean();
}

/// The other end stops in the second window: the answer is what it took, not "read the backing". A write it gives nothing for
/// dirties nothing, and is not taken for a cache that cannot serve.
///
/// Mutant: `cache-short-read-is-a-miss`.
#[test]
fn short_caller_ends_run() {
    use crate::file_map::{cache_read_with, cache_write_with};
    let _g = serial();
    clean();
    let size = 2 * WIN;
    fill_file(0, size);
    let off = WIN - 100;
    let mut got = vec![0u8; 300];
    let mut take = |at: usize, part: &mut [u8]| {
        let n = part.len().min(150usize.saturating_sub(at));
        got[at..at + n].copy_from_slice(&part[..n]);
        n
    };
    assert_eq!(cache_read_with(&FS_A, &key(0), size as u64, off as u64, 300, &mut take), Some(150));
    assert!(got[..150].iter().enumerate().all(|(i, &b)| b == pattern(off + i)));
    assert!(got[150..].iter().all(|&b| b == 0));

    let write = |limit: usize| {
        cache_write_with(&FS_A, &key(0), size as u64, off as u64, 300, &mut |at: usize, part: &mut [u8]| {
            let n = part.len().min(limit.saturating_sub(at));
            part[..n].fill(0xC3);
            n
        })
    };
    assert_eq!(write(0), Some((0, 0)));
    assert_eq!(write(150), Some((150, 2)), "both windows' pages were clean");
    let now = read(&FS_A, 0, size, off, 300).expect("served");
    assert!(now[..150].iter().all(|&b| b == 0xC3) && now[150..].iter().enumerate().all(|(i, &b)| b == pattern(off + 150 + i)));
    clean();
}

/// Pages marked old are not written back, and the next read is the file's. Another file's dirty page stays.
///
/// Mutant: `cache-expire-marks-nothing`.
#[test]
fn expired_pages_are_dropped() {
    let _g = serial();
    clean();
    for idx in [0, 1] {
        fill_file(idx, PAGE_SIZE);
        assert!(crate::file_map::cache_write(&FS_A, &key(idx), PAGE_SIZE as u64, 0, b"dirty").is_some());
    }
    FILES[0].data.lock().unwrap()[..5].copy_from_slice(b"newer");
    crate::file_map::cache_expire(&FS_A, &key(0));
    crate::file_map::cache_drop_expired(&FS_A);
    for idx in [0, 1] {
        assert_eq!(crate::file_map::cache_writeback(&FS_A, Some(&key(idx))), Ok(()));
    }
    assert_eq!((writes(0).len(), writes(1).len()), (0, 1));
    assert_eq!(read(&FS_A, 0, PAGE_SIZE, 0, 5).as_deref(), Some(&b"newer"[..]));
    clean();
}

fn wait_for(flag: &AtomicBool) {
    let t = std::time::Instant::now();
    while !flag.load(Ordering::SeqCst) {
        assert!(t.elapsed().as_secs() < 10, "waited too long");
        std::thread::yield_now();
    }
}

/// Page 0's first write fails, once page 1 is being written by another caller, who goes on when that failure is known.
fn first_page_fails_late(off: u64) -> Result<(), PageIoError> {
    let [in_page, may_fail, ended] = &OTHER;
    if off == 0 && !in_page.swap(true, Ordering::SeqCst) {
        wait_for(may_fail);
        return Err(PageIoError::Io);
    }
    if off == PAGE_SIZE as u64 {
        may_fail.store(true, Ordering::SeqCst);
        wait_for(ended);
    }
    Ok(())
}

/// A write-back that left a page to another caller does not answer `Ok` when that one's write failed: it writes the page itself.
///
/// Mutant: `settle-trusts-the-other`.
#[test]
fn settle_writes_what_failed() {
    let _g = serial();
    clean();
    let size = 2 * PAGE_SIZE;
    fill_file(0, size);
    for page in 0..2 {
        assert!(crate::file_map::cache_write(&FS_A, &key(0), size as u64, (page * PAGE_SIZE) as u64, b"dirty").is_some());
    }
    for f in &OTHER { f.store(false, Ordering::SeqCst); }
    *IN_WRITE.lock().unwrap() = Some(first_page_fails_late);
    let (other, mine) = std::thread::scope(|s| {
        let other = s.spawn(|| {
            let r = crate::file_map::cache_writeback(&FS_A, Some(&key(0)));
            OTHER[2].store(true, Ordering::SeqCst);
            r
        });
        wait_for(&OTHER[0]);
        let mine = crate::file_map::cache_writeback(&FS_A, Some(&key(0)));
        (other.join().unwrap(), mine)
    });
    *IN_WRITE.lock().unwrap() = None;
    assert_eq!((other, mine), (Err(()), Ok(())));
    assert_eq!((&data(0)[..5], &data(0)[PAGE_SIZE..PAGE_SIZE + 5]), (&b"dirty"[..], &b"dirty"[..]), "Ok for a page that is still dirty");
    clean();
}
