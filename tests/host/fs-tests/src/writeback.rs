// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use super::{bcache::{BlockCache, Dirty, Mode}, fat32, image::*, serial};
use fs_test_drivers::{blkdev, disk_events, disk_peek, disk_take_log, disk_writeback, disk_durable_image,
                      DiskEvent, LogEntry};

type C = BlockCache<{ 16 * 512 }, 16>;

fn blk(fill: u8) -> [u8; 512] { [fill; 512] }

fn dirty(c: &mut C, b: u64, fill: u8) {
    assert!(matches!(c.write_dirty(b, &blk(fill)), Dirty::Done { .. }), "block {b} must dirty");
}

/// **Contiguous dirty blocks of one epoch leave as ONE run**, lowest
/// first; a gap ends it.
///
/// **Canary.** `wb-no-coalesce-canary`: every run is one block.
#[test]
fn an_ahead_line_leaves_after_the_current_epoch_and_a_barrier_closes_both() {
    // Block 5 written ahead, then block 9 in the current
    // epoch AFTER it: the write-back takes 9 first, and 5 after a flush.
    let mut c = C::new(512, Mode::WriteBack);
    let e = c.epoch();
    assert!(matches!(c.write_dirty_ahead(5, &blk(1)), Dirty::Done { .. }));
    dirty(&mut c, 9, 2);
    assert!(matches!(c.write_dirty_ahead(5, &blk(3)), Dirty::Done { .. }), "rewritten in place");
    assert_eq!((c.epoch(), c.top_epoch(), c.dirty_epochs(), c.dirty_count()), (e, e + 1, 2, 2));
    let mut buf = vec![0u8; 8 * 512];
    let r = c.checkout_run(u64::MAX, 8, &mut buf).expect("a run");
    assert_eq!((r.block, r.epoch, r.flush_first), (9, e, false));
    c.checkin(&r, true);
    let r = c.checkout_run(u64::MAX, 8, &mut buf).expect("the ahead run");
    assert_eq!((r.block, r.epoch, r.flush_first, buf[0]), (5, e + 1, true, 3));
    c.checkin(&r, true);
    // A plain write to a line held ahead joins its epoch, never demotes it.
    assert!(matches!(c.write_dirty_ahead(6, &blk(4)), Dirty::Done { .. }));
    dirty(&mut c, 6, 5);
    assert_eq!(c.epoch(), e + 1, "the plain write joined the ahead epoch");
    assert_eq!(c.dirty_epochs(), 1);
    // The barrier closes the ahead epoch too and says so.
    assert!(matches!(c.write_dirty_ahead(7, &blk(6)), Dirty::Done { .. }));
    assert_eq!(c.barrier(), e + 2);
    assert_eq!(c.epoch(), e + 3);
}

#[test]
fn consecutive_dirty_blocks_of_one_epoch_are_one_run() {
    let mut c = C::new(512, Mode::WriteBack);
    for b in [12u64, 10, 11, 13, 20] { dirty(&mut c, b, b as u8); }
    let mut buf = vec![0u8; 8 * 512];
    let r = c.checkout_run(u64::MAX, 8, &mut buf).expect("a run");
    assert_eq!((r.block, r.blocks, r.sectors, r.flush_first), (10, 4, 4, false));
    assert_eq!(buf[512 * 3], 13, "the run's bytes, in block order");
    c.checkin(&r, true);
    let r = c.checkout_run(u64::MAX, 8, &mut buf).expect("the second run");
    assert_eq!((r.block, r.blocks), (20, 1));
    c.checkin(&r, true);
    assert_eq!(c.dirty_count(), 0);
    assert_eq!(c.dirty_count(), c.dirty_scan());
}

/// **A later epoch's run is preceded by a flush** once an older epoch
/// went out, and never coalesces with it.
///
/// **Canary.** `wb-no-ordering-flush-canary`: `flush_first` stays false.
#[test]
fn a_later_epoch_waits_for_a_flush() {
    let mut c = C::new(512, Mode::WriteBack);
    dirty(&mut c, 5, 1);
    c.barrier();
    dirty(&mut c, 6, 2);
    dirty(&mut c, 3, 3);
    let mut buf = vec![0u8; 8 * 512];
    let r = c.checkout_run(u64::MAX, 8, &mut buf).unwrap();
    assert_eq!((r.block, r.blocks, r.epoch, r.flush_first), (5, 1, 0, false), "oldest epoch first, 6 not merged");
    assert!(c.checkout_run(0, 8, &mut buf).is_some(), "still dirty until checkin");
    c.checkin(&r, true);
    assert!(c.checkout_run(0, 8, &mut buf).is_none(), "`upto` stops at the epoch");
    let r = c.checkout_run(u64::MAX, 8, &mut buf).unwrap();
    assert_eq!((r.block, r.blocks, r.epoch, r.flush_first), (3, 1, 1, true));
    c.note_ordering_flush();
    c.checkin(&r, true);
    let r = c.checkout_run(u64::MAX, 8, &mut buf).unwrap();
    assert_eq!((r.block, r.flush_first), (6, false), "same epoch after the flush: no second flush");
}

/// **A run copied block by block, the lock dropped in between, loses no
/// write** (FX5: `fat32`'s write-back no longer holds `SECTOR_CACHE`
/// across a whole run's copy). A block rewritten after the begin is
/// copied as it is then and stays dirty at the checkin, a block rewritten
/// after its own copy stays dirty too, and a first line gone before its
/// copy leaves the run empty.
#[test]
fn a_run_copied_per_block_keeps_writes_racing_it() {
    let mut c = C::new(512, Mode::WriteBack);
    for b in 10..14 {
        dirty(&mut c, b, b as u8);
    }
    let mut buf = vec![0u8; 8 * 512];
    let mut r = c.checkout_begin(u64::MAX, 8, buf.len()).expect("a run");
    assert_eq!((r.block, r.blocks), (10, 0), "the begin copies nothing");
    assert!(c.checkout_next(&mut r, &mut buf));
    dirty(&mut c, 10, 0xA0); // after its copy
    dirty(&mut c, 12, 0xC0); // before its copy
    while c.checkout_next(&mut r, &mut buf) {}
    assert_eq!(r.blocks, 4, "the run still spans 10..14");
    assert_eq!(buf[0], 10, "block 10 went out as it was copied");
    assert_eq!(buf[2 * 512], 0xC0, "block 12 went out as it is now");
    c.checkin(&r, true);
    assert_eq!(c.dirty_count(), 2, "10 and 12 were dirtied after the begin: both stay dirty");
    let r = c.checkout_run(u64::MAX, 8, &mut buf).expect("the rewritten blocks");
    assert_eq!((r.block, r.blocks, buf[0]), (10, 1, 0xA0));
    c.checkin(&r, true);
    let r = c.checkout_run(u64::MAX, 8, &mut buf).expect("block 12");
    assert_eq!((r.block, r.blocks, buf[0]), (12, 1, 0xC0));
    c.checkin(&r, true);
    assert_eq!(c.dirty_count(), 0);
    // The first line is written (by another checkin) before its copy.
    dirty(&mut c, 20, 1);
    let mut r = c.checkout_begin(u64::MAX, 8, buf.len()).unwrap();
    let w = c.checkout_run(u64::MAX, 8, &mut buf).unwrap();
    c.checkin(&w, true);
    assert!(!c.checkout_next(&mut r, &mut buf), "the first line is gone");
    assert_eq!(r.blocks, 0, "an empty run: the owner begins again");
}

/// **An older epoch's unwritten line is never overwritten in place**:
/// re-dirtying it keeps the old contents as a shadow (no I/O) that goes
/// out first, in its own epoch; with no free line in the set,
/// `write_dirty` asks for a write-back instead. A full set of dirty
/// lines asks too (it never evicts a dirty one).
///
/// **Canaries.** `wb-epoch-merge-canary`: the newer bytes replace the
/// older epoch's, which then never reach the device.
/// `wb-no-shadow-canary`: the re-dirty asks for a write-back.
#[test]
fn re_dirtying_an_older_epoch_keeps_a_shadow() {
    let mut c = C::new(512, Mode::WriteBack);
    dirty(&mut c, 7, 1);
    c.barrier();
    dirty(&mut c, 7, 2);
    assert_eq!(c.dirty_count(), 2, "the epoch-0 shadow and the epoch-1 line");
    let mut probe = [0u8; 512];
    assert!(c.peek(7, &mut probe) && probe[0] == 2, "reads see the newest bytes");
    let mut buf = vec![0u8; 512];
    let r = c.checkout_run(u64::MAX, 1, &mut buf).unwrap();
    assert_eq!((r.epoch, buf[0]), (0, 1), "the epoch-0 bytes go out first");
    c.checkin(&r, true);
    let r = c.checkout_run(u64::MAX, 1, &mut buf).unwrap();
    assert_eq!((r.epoch, buf[0], r.flush_first), (1, 2, true));
    c.checkin(&r, true);
    assert_eq!(c.dirty_count(), 0);
    assert_eq!(c.dirty_count(), c.dirty_scan());
    // One set of 8 ways (16 lines, 2 sets) full of dirty lines: a new
    // block of that set must wait for a write-back, but a re-dirty of an
    // older epoch parks its shadow in the other set.
    let mut d = C::new(512, Mode::WriteBack);
    for k in 0..8u64 { dirty(&mut d, k * 2, 9); }
    assert_eq!(d.write_dirty(16, &blk(9)), Dirty::NeedWriteback(0));
    d.barrier();
    dirty(&mut d, 0, 8);
    assert_eq!(d.dirty_count(), 9);
    assert!(d.peek(0, &mut probe) && probe[0] == 8);
    let r = d.checkout_run(u64::MAX, 1, &mut buf).unwrap();
    assert_eq!((r.block, r.epoch, buf[0]), (0, 0, 9), "the parked epoch-0 bytes go out first");
    d.checkin(&r, true);
    assert_eq!(d.dirty_count(), d.dirty_scan());
    // Every line dirty: no room anywhere.
    let mut e = C::new(512, Mode::WriteBack);
    for k in 0..16u64 { dirty(&mut e, k, 1); }
    e.barrier();
    assert_eq!(e.write_dirty(3, &blk(2)), Dirty::NeedWriteback(0), "no line for a shadow");
    assert_eq!(e.dirty_count(), e.dirty_scan());
}

/// **A line dirtied while its run is on the wire stays dirty.**
#[test]
fn a_write_racing_its_run_is_not_lost() {
    let mut c = C::new(512, Mode::WriteBack);
    dirty(&mut c, 4, 1);
    let mut buf = vec![0u8; 512];
    let r = c.checkout_run(u64::MAX, 1, &mut buf).unwrap();
    dirty(&mut c, 4, 2);
    c.checkin(&r, true);
    assert_eq!(c.dirty_count(), 1, "the newer bytes still need writing");
    let r = c.checkout_run(u64::MAX, 1, &mut buf).unwrap();
    assert_eq!(buf[0], 2);
    c.checkin(&r, false);
    assert_eq!(c.dirty_count(), 1, "a failed write keeps the line dirty");
}

const N1: [u8; 11] = *b"WB1     DAT";

fn fresh() {
    super::vfs_open_close::fresh_volume();
    let _ = disk_events();
}

fn pattern(len: usize, seed: u8) -> Vec<u8> {
    (0..len).map(|i| seed.wrapping_add((i % 251) as u8)).collect()
}

/// **A streaming write waits on nothing; fsync writes it as coalesced
/// requests, then flushes.** 12 data sectors of consecutive clusters
/// go out in at most two requests instead of twelve.
#[test]
fn a_streaming_write_is_queued_then_coalesced_at_fsync() {
    let _g = serial();
    fresh();
    let f = fat32::fat32_open(fat32::Volume::assume_mounted(), b"/WB1.DAT",
        fat32::open_flags::WRITE | fat32::open_flags::CREATE).expect("open");
    let data = pattern(12 * 512, 3);
    assert_eq!(fat32::fat32_write(f, &data), Ok(data.len()));
    let ev = disk_events();
    assert!(ev.is_empty(), "a queued write touched the device: {ev:?}");
    assert_eq!(fat32::fat32_fsync(f), Ok(()));
    let ev = disk_events();
    let g = Geom::default();
    let data_start = (g.rsvd as u64) + g.num_fats as u64 * g.fat_sz32 as u64;
    let data_writes = ev.iter().filter(|e| matches!(e, DiskEvent::Write(s) if *s >= data_start)).count();
    assert!(data_writes <= 3, "12 data sectors in {data_writes} requests: {ev:?}");
    assert_eq!(ev.last(), Some(&DiskEvent::Flush), "fsync ends in a flush: {ev:?}");
    let (cl, size) = fat32::fat32_lookup_root(&N1).expect("listed");
    assert_eq!(size as usize, data.len());
    let first = cluster_sector(&g, cl) as u64;
    assert_eq!(disk_peek(first).unwrap(), data[..512], "the bytes are on the device");
    let _ = fat32::fat32_close(f);
}

/// **A reader of the medium that is not FAT32 never reads a sector a
/// returned write left dirty**: `blkdev::read`'s observer writes it back
/// first.
///
/// **Canary.** `wb-read-observer-canary`: the raw read sees the old bytes.
#[test]
fn a_raw_reader_sees_queued_writes() {
    let _g = serial();
    fresh();
    let f = fat32::fat32_open(fat32::Volume::assume_mounted(), b"/WB1.DAT",
        fat32::open_flags::WRITE | fat32::open_flags::CREATE).expect("open");
    let data = pattern(512, 0x40);
    assert_eq!(fat32::fat32_write(f, &data), Ok(512));
    let (dirty, _) = fat32::fat32_writeback_dirty();
    assert!(dirty > 0, "the write is queued");
    // The data sector is the file's first cluster (first free: 3).
    let s = cluster_sector(&Geom::default(), 3) as u64;
    let mut raw = [0u8; 512];
    blkdev::read(s, 1, &mut raw).unwrap();
    assert_eq!(raw[..], data[..], "the raw reader must see the queued bytes");
    let _ = fat32::fat32_close(f);
}

/// **The probe an io_ring submit asks is true exactly for the range a
/// returned write left dirty**, and asking writes nothing and touches the
/// device not at all; the observer then clears it.
///
/// **Canary.** Answer `false` in `fat32_medium_read_would_wait` (or drop
/// the range overlap): the dirty range reads `false`.
#[test]
fn the_read_probe_is_true_only_for_a_range_with_a_dirty_line() {
    let _g = serial();
    fresh();
    let f = fat32::fat32_open(fat32::Volume::assume_mounted(), b"/WB1.DAT",
        fat32::open_flags::WRITE | fat32::open_flags::CREATE).expect("open");
    assert_eq!(fat32::fat32_write(f, &pattern(512, 0x40)), Ok(512));
    let s = cluster_sector(&Geom::default(), 3) as u64;
    let _ = disk_events();
    assert!(blkdev::read_would_wait(s, 1), "the dirty sector");
    assert!(blkdev::read_would_wait(s - 1, 3), "a run that covers it");
    assert!(!blkdev::read_would_wait(s + 1, 4), "past it");
    assert!(!blkdev::read_would_wait(s, 0), "an empty run");
    assert!(disk_events().is_empty(), "the probe touched the device");
    blkdev::note_external_read(s, 1);
    assert!(!blkdev::read_would_wait(s, 1), "the observer left it dirty");
    assert!(!disk_events().is_empty(), "the observer wrote nothing");
    let _ = fat32::fat32_close(f);
}

/// **A long external write drops only its own range**: the pending
/// writes of other sectors survive it and still reach the device.
///
/// **Canary.** `wb-observer-drop-canary`: the whole cache is dropped,
/// dirty lines with it, and the file's bytes never reach the device.
#[test]
fn a_long_external_write_keeps_other_pending_writes() {
    let _g = serial();
    fresh();
    let f = fat32::fat32_open(fat32::Volume::assume_mounted(), b"/WB1.DAT",
        fat32::open_flags::WRITE | fat32::open_flags::CREATE).expect("open");
    let data = pattern(512, 0x51);
    assert_eq!(fat32::fat32_write(f, &data), Ok(512));
    // 16 sectors near the end of the volume, far from the file.
    let far = Geom::default().total_sectors as u64 - 16;
    blkdev::write(far, 16, &[0xEEu8; 16 * 512]).unwrap();
    assert_eq!(fat32::fat32_fsync(f), Ok(()));
    let s = cluster_sector(&Geom::default(), 3) as u64;
    assert_eq!(disk_peek(s).unwrap(), data[..], "the queued write was dropped");
    let _ = fat32::fat32_close(f);
}

/// **A run read overlays the cache's newer lines** on what the device
/// returned: sector 1 of a 3-sector run is dirty, sector 0 is not
/// cached, so the run goes to the device and must not return sector 1's
/// old bytes.
///
/// **Canary.** `wb-run-overlay-canary`.
#[test]
fn a_run_read_returns_the_queued_bytes_not_the_devices() {
    let _g = serial();
    fresh();
    let old = pattern(3 * 512, 1);
    assert_eq!(crate::root_io::write_file(&N1, &old), Ok(()));
    let (cl, _) = fat32::fat32_lookup_root(&N1).unwrap();
    let s0 = cluster_sector(&Geom::default(), cl) as u32;
    let f = fat32::fat32_open(fat32::Volume::assume_mounted(), b"/WB1.DAT", fat32::open_flags::WRITE).unwrap();
    assert!(fat32::fat32_seek(f, fat32::SeekFrom::Start(512)).is_ok());
    let new = pattern(512, 0x90);
    assert_eq!(fat32::fat32_write(f, &new), Ok(512));
    fat32::fat32_cache_invalidate(s0); // clean: just forgotten
    let mut out = vec![0u8; 3 * 512];
    assert_eq!(fat32::fat32_read_chain(cl, &mut out), 3 * 512);
    assert_eq!(out[512..1024], new[..], "the run returned the device's stale sector");
    assert_eq!(out[..512], old[..512]);
    let _ = fat32::fat32_close(f);
}

/// **A VFS close of a FAT32 file queues; `sync` lands it.** The proxy's
/// close (`write_all`, the journaled whole-file write) touches no device;
/// the following `sync` writes it epoch by epoch with flushes between,
/// and the file is on the medium.
///
/// **Canary.** `wb-close-flushes-canary`: the close waits on the device.
#[test]
fn a_vfs_close_queues_and_sync_lands_it() {
    let _g = serial();
    fresh();
    let data = pattern(3000, 0x33);
    let mut t = super::vfs::ScratchFds::new();
    let fd = super::vfs::vfs_open(&mut t, b"/fat/WB1.DAT", super::vfs::O_WRONLY | super::vfs::O_CREAT);
    assert!(fd >= 0, "open");
    assert_eq!(super::vfs::vfs_write(&mut t, fd, data.as_ptr(), data.len()), data.len() as i32);
    let _ = disk_events();
    assert_eq!(super::vfs::vfs_close(&mut t, fd), 0);
    let ev = disk_events();
    assert!(ev.is_empty(), "the close waited on the device: {ev:?}");
    assert_eq!(fat32::fat32_sync(), Ok(()));
    let ev = disk_events();
    let flushes = ev.iter().filter(|e| **e == DiskEvent::Flush).count();
    assert!(flushes >= 2, "epochs separated by flushes: {ev:?}");
    let (cl, size) = fat32::fat32_lookup_root(&N1).expect("listed");
    assert_eq!(size as usize, data.len());
    let first = cluster_sector(&Geom::default(), cl) as u64;
    assert_eq!(disk_peek(first).unwrap(), data[..512]);
}

/// **A journal barrier is an epoch, not a device flush**: the queued
/// whole-file write issues no I/O at all.
///
/// **Canary.** `wb-barrier-flushes-canary`: every barrier flushes.
#[test]
fn journal_barriers_queue_as_epochs() {
    let _g = serial();
    fresh();
    assert_eq!(crate::root_io::write_file_queued(&N1, &pattern(700, 9)), Ok(()));
    assert_eq!(crate::root_io::write_file_queued(&N1, &pattern(900, 10)), Ok(()));
    let ev = disk_events();
    assert!(ev.is_empty(), "a queued create and overwrite touched the device: {ev:?}");
    assert_eq!(fat32::fat32_writeback_now(), Ok(()));
    let (cl, size) = fat32::fat32_lookup_root(&N1).unwrap();
    let mut out = vec![0u8; size as usize];
    assert_eq!(fat32::fat32_read_chain(cl, &mut out), 900);
    assert!(out == pattern(900, 10));
}

static IN_PASS: std::sync::Mutex<Vec<bool>> = std::sync::Mutex::new(Vec::new());
fn note_pass() { IN_PASS.lock().unwrap().push(fat32::fat32_wb_pass_here()); }

/// **The block layer's real-time class can tell a write-back pass.** A
/// device write made inside a pass (the `fs-wb` task's, an fsync's) is
/// made by a task that holds the write-back claim; outside it nothing
/// is. The kernel pairs the answer with the flight recorder's pending
/// record (`BLK_IOSCHED_RT_DEADLINE`).
///
/// **Canary.** Make `fat32_wb_pass_here` answer `false` always (every
/// write inside the pass then says no) or `true` always (the call outside
/// any pass says yes).
#[test]
fn a_device_write_inside_a_write_back_pass_is_made_under_the_claim() {
    let _g = serial();
    fresh();
    assert!(!fat32::fat32_wb_pass_here(), "no pass is running");
    assert_eq!(crate::root_io::write_file_queued(&N1, &pattern(700, 9)), Ok(()));
    IN_PASS.lock().unwrap().clear();
    fs_test_drivers::disk_before_write(Some(note_pass));
    let r = fat32::fat32_writeback_now();
    fs_test_drivers::disk_before_write(None);
    assert_eq!(r, Ok(()));
    let seen = IN_PASS.lock().unwrap().clone();
    assert!(!seen.is_empty(), "the pass wrote the queued file");
    assert!(seen.iter().all(|&in_pass| in_pass), "a pass write ran without the claim: {seen:?}");
    assert!(!fat32::fat32_wb_pass_here(), "the claim is given back");
}

/// The class of each device request of a pass, and what the pass had asked for by then. The first run is all it may lend.
static CLASSES: std::sync::Mutex<Vec<(DiskEvent, u64, bool)>> = std::sync::Mutex::new(Vec::new());
fn note_class(what: DiskEvent) {
    let class = |most| fat32::fat32_request_serves_record(most, || true, || true);
    let asked = (0..=1024).map(|sectors| sectors * 512).find(|&b| class(b)).unwrap_or(u64::MAX);
    let mut seen = CLASSES.lock().unwrap();
    let most = seen.iter().map(|&(_, b, _)| b).find(|&b| b != 0).unwrap_or(asked);
    seen.push((what, asked, class(most)));
}

/// The pass of the task that carries a waiting record, as the log flusher's own fsync runs: its first bytes go in the record's class,
/// the rest of everybody's lines do not, the flush that closes it does. The next pass starts from nothing.
///
/// Mutants `wb-pass-lends-all`, `wb-pass-lends-once`, `wb-flusher-pass-unbounded`, `wb-pass-unbounded`.
#[test]
fn pass_lends_first_bytes_only() {
    let _g = serial();
    fresh();
    let pass = |seed| {
        assert_eq!(crate::root_io::write_file_queued(&N1, &pattern(12 * 512, seed)), Ok(()));
        CLASSES.lock().unwrap().clear();
        fs_test_drivers::disk_before_write(Some(|| note_class(DiskEvent::Write(0))));
        fs_test_drivers::disk_before_flush(Some(|| note_class(DiskEvent::Flush)));
        let r = fat32::fat32_writeback_now();
        fs_test_drivers::disk_before_write(None);
        fs_test_drivers::disk_before_flush(None);
        assert_eq!(r, Ok(()));
        CLASSES.lock().unwrap().clone()
    };
    let mut firsts = Vec::new();
    for seed in [3, 4] {
        let seen = pass(seed);
        let data: Vec<_> = seen.iter().filter(|(what, ..)| *what != DiskEvent::Flush).collect();
        let &(_, first, _) = data[0];
        assert!(first >= 512 && data.len() > 1, "{seen:?}");
        assert!(data.is_sorted_by_key(|(_, asked, _)| *asked) && data.last().unwrap().1 >= 12 * 512, "{seen:?}");
        assert!(data.iter().all(|&&(_, asked, class)| class == (asked <= first)), "past the cap, or short of it: {seen:?}");
        assert_eq!(seen.last(), Some(&(DiskEvent::Flush, 0, true)), "the closing flush");
        firsts.push((first, data.last().unwrap().1));
    }
    assert!(firsts[1].0 < firsts[0].1, "it went on from the pass before: {firsts:?}");
    assert!(fat32::fat32_request_serves_record(0, || false, || true), "outside a pass the caller's own request decides");
    assert!(!fat32::fat32_request_serves_record(u64::MAX, || true, || false));

    let kernel = include_str!("../../../../kernel/src/boot/rt/mod.rs");
    let hook = kernel.split("fn block_request_serves_record(").nth(1).and_then(|s| s.split("\n}\n").next()).unwrap();
    assert!(hook.contains("fat32_request_serves_record(WRITEBACK_LENT_BYTES, durable_record_pending, rt_request_class_now)"));
    assert!(!hook.contains("||"), "another way round the cap");
}

/// **A device that cannot flush mounts write-through**: write-back's
/// order is made of flushes, so without them every write goes to the
/// device at once, and the journal fails closed.
#[test]
fn a_device_that_cannot_flush_mounts_write_through() {
    let _g = serial();
    let g = Geom::default();
    let mut img = build(&g);
    set_fat(&mut img, &g, 2, 0x0FFF_FFFF);
    super::swap_medium(img);
    fs_test_drivers::disk_flush_mode(fs_test_drivers::FlushMode::Unsupported);
    assert_eq!(fat32::fat32_mount(), Ok(()));
    let f = fat32::fat32_open(fat32::Volume::assume_mounted(), b"/WB1.DAT",
        fat32::open_flags::WRITE | fat32::open_flags::CREATE).expect("open");
    let _ = disk_events();
    assert_eq!(fat32::fat32_write(f, &pattern(512, 1)), Ok(512));
    let ev = disk_events();
    fs_test_drivers::disk_flush_mode(fs_test_drivers::FlushMode::Ok);
    let _ = fat32::fat32_close(f);
    assert!(!ev.is_empty(), "the write must reach the device at once");
    // Back to write-back for the next test's mount.
    let _ = fat32::fat32_unmount(fat32::Volume::assume_mounted());
    let _ = fat32::fat32_set_writeback(true);
}

/// **K1 flush tickets** (io_ring `OP_FSYNC`): with no `fs-wb` task to
/// wake the asker flushes inline; a ticket is done once its flush ran,
/// `Err(Io)` when that flush failed, and a later ticket's clean flush is
/// `Ok`. With no volume mounted there is nothing to flush: `Ok`, as the
/// synchronous fsync of a RAM descriptor answers.
///
/// **Canary.** Drop the `NotMounted` arm in `flush_for_tickets`: the
/// unmounted ticket reads `Err(Io)`.
#[test]
fn a_flush_ticket_is_done_after_its_flush_and_carries_its_failure() {
    let _g = serial();
    let _ = fat32::fat32_unmount(fat32::Volume::assume_mounted());
    let t = fat32::fat32_flush_request();
    assert_eq!(fat32::fat32_flush_done(t), Some(Ok(())), "unmounted: nothing to flush");
    fresh();
    let f = fat32::fat32_open(fat32::Volume::assume_mounted(), b"/K1.DAT",
        fat32::open_flags::WRITE | fat32::open_flags::CREATE).expect("open");
    assert_eq!(fat32::fat32_write(f, &pattern(512, 3)), Ok(512));
    fs_test_drivers::disk_write_fail_after(0);
    let bad = fat32::fat32_flush_request();
    fs_test_drivers::disk_write_fail_clear();
    assert_eq!(fat32::fat32_flush_done(bad), Some(Err(fat32::FsError::Io)), "the failed flush is reported");
    assert_eq!(fat32::fat32_write(f, &pattern(512, 4)), Ok(512));
    let good = fat32::fat32_flush_request();
    assert_eq!(fat32::fat32_flush_done(good), Some(Ok(())), "a later clean flush is not the old failure");
    assert_eq!(fat32::fat32_flush_done(good + 1), None, "a ticket not asked for is not done");
    let _ = fat32::fat32_close(f);
}

/// **A device failure of a queued in-place write is reported by fsync**
/// (and the close claims nothing): the fsyncgate property, moved to the
/// call that claims durability.
#[test]
fn a_failed_write_back_is_reported_by_fsync() {
    let _g = serial();
    fresh();
    let mut t = super::vfs::ScratchFds::new();
    let fd = super::vfs::vfs_open(&mut t, b"/fat/WB1.DAT", super::vfs::O_WRONLY | super::vfs::O_CREAT);
    assert!(fd >= 0);
    assert_eq!(super::vfs::vfs_write(&mut t, fd, b"payload".as_ptr(), 7), 7, "queued");
    fs_test_drivers::disk_write_fail_after(0);
    let r = super::vfs::vfs_fsync(&mut t, fd);
    fs_test_drivers::disk_write_fail_clear();
    assert!(r.is_err(), "fsync must report the lost write");
    let _ = super::vfs::vfs_close(&mut t, fd);
}

/// **An allocation starts where the last one found room** (FSInfo's
/// `nxt_free`, in RAM): with the first 2000 clusters taken (16 full FAT
/// sectors), 50 allocations look at a handful of FAT sectors each time,
/// not all 16 again — under write-back those reads evicted the clean
/// lines a busy writer needs.
///
/// **Canary.** `alloc-hint-canary`: every allocation scans from sector 0.
#[test]
fn an_allocation_starts_at_the_last_free_entry() {
    let _g = serial();
    let g = Geom { fat_sz32: 32, total_sectors: 32 + 2 * 32 + 3000, ..Geom::default() };
    let mut img = build(&g);
    for c in 2..2000u32 { set_fat(&mut img, &g, c, 0x0FFF_FFFF); }
    super::swap_medium(img);
    assert_eq!(fat32::fat32_mount(), Ok(()));
    let _ = fat32::fat32_alloc_cluster().expect("first");
    let before = fat32::fat32_cache_counters();
    for _ in 0..50 { fat32::fat32_alloc_cluster().expect("room"); }
    let after = fat32::fat32_cache_counters();
    let looks = (after.hits + after.misses) - (before.hits + before.misses);
    assert!(looks < 50 * 4, "{looks} FAT-sector lookups for 50 allocations");
}

/// xorshift64*, so a failing seed replays.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12; self.0 ^= self.0 << 25; self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: u64) -> u64 { self.next() % n.max(1) }
}

fn n83(i: usize) -> [u8; 11] {
    let mut n = *b"F00     DAT";
    n[1] = b'0' + (i / 10) as u8;
    n[2] = b'0' + (i % 10) as u8;
    n
}

/// **Power cut at a random point, dirty lines dropped: the volume stays
/// consistent.** A random mix of journaled creates and streaming writes
/// (some aged out by the `fs-wb` tick, some fsynced, some left dirty)
/// runs on a volatile-cache disk; the cut keeps everything flushed
/// before a random point of the device log plus a random subset of the
/// writes since the last flush, and loses the cache. After the remount:
/// the journal is idle, every listed file's chain is sound, and every
/// file whose durable step completed before the cut reads back exactly.
///
/// **Canary.** `wb-flush-no-writeback-canary` (a barrier/fsync flushes
/// without writing the queue back): fsynced bytes are missing, or a
/// later epoch lands without an earlier one.
#[test]
fn a_power_cut_at_a_random_point_leaves_a_consistent_volume() {
    let _g = serial();
    let mut rng = Rng(0x5EED_2026_0A09);
    let mut cuts = 0;
    for round in 0..24 {
        fresh();
        let pristine = fs_test_drivers::disk_image();
        disk_writeback();
        let _ = disk_take_log();
        // (name, bytes, log length when it became durable)
        let mut done: Vec<([u8; 11], Vec<u8>, usize)> = Vec::new();
        let mut logged = 0usize;
        let mut log: Vec<LogEntry> = Vec::new();
        let take = |log: &mut Vec<LogEntry>, logged: &mut usize| {
            log.extend(disk_take_log());
            *logged = log.len();
        };
        for i in 0..6 {
            let name = n83(round % 4 * 6 + i);
            let len = 1 + rng.below(1500) as usize;
            let data = pattern(len, rng.next() as u8);
            let kind = rng.below(3);
            if kind == 0 {
                assert_eq!(crate::root_io::write_file(&name, &data), Ok(()));
                take(&mut log, &mut logged);
                done.push((name, data, logged));
            } else if kind == 1 {
                // The VFS close's shape: queued; durable only after a sync.
                assert_eq!(crate::root_io::write_file_queued(&name, &data), Ok(()));
                if rng.below(2) == 0 {
                    assert_eq!(fat32::fat32_sync(), Ok(()));
                    take(&mut log, &mut logged);
                    done.push((name, data, logged));
                }
            } else {
                let mut path = b"/F00.DAT".to_vec();
                path[2] = name[1]; path[3] = name[2];
                let f = fat32::fat32_open(fat32::Volume::assume_mounted(), &path,
                    fat32::open_flags::WRITE | fat32::open_flags::CREATE).expect("open");
                let half = len / 2;
                assert_eq!(fat32::fat32_write(f, &data[..half]), Ok(half));
                if rng.below(2) == 0 { fat32::fat32_writeback_tick(u64::MAX / 2); }
                assert_eq!(fat32::fat32_write(f, &data[half..]), Ok(len - half));
                if rng.below(3) == 0 {
                    // Left open and dirty: the cut may take it.
                    continue;
                }
                assert_eq!(fat32::fat32_fsync(f), Ok(()));
                take(&mut log, &mut logged);
                done.push((name, data, logged));
                let _ = fat32::fat32_close(f);
            }
        }
        take(&mut log, &mut logged);
        // The cut: a random point of the log; a random subset of the
        // writes since the last flush before it survives.
        let p = rng.below(log.len() as u64 + 1) as usize;
        let last_flush = log[..p].iter().rposition(|e| *e == LogEntry::Flush).map_or(0, |k| k + 1);
        let mut img = pristine.clone();
        for (k, e) in log[..p].iter().enumerate() {
            if let LogEntry::Write(s, d) = e {
                if k < last_flush || rng.below(2) == 0 {
                    let off = *s as usize * SECTOR;
                    img[off..off + SECTOR].copy_from_slice(d);
                }
            }
        }
        let _ = disk_durable_image();
        super::swap_medium(img);
        assert_eq!(fat32::fat32_mount(), Ok(()), "round {round}: a cut image must mount");
        assert!(fat32::fat32_journal_idle(), "round {round}: journal busy after mount");
        for i in 0..24 {
            let name = n83(i);
            if let Err(why) = fat32::fat32_check_root_chain(&name) {
                panic!("round {round} cut {p}/{}: {}: {why}", log.len(), String::from_utf8_lossy(&name));
            }
        }
        for (name, data, at) in &done {
            if *at > last_flush { continue; }
            let (cl, size) = fat32::fat32_lookup_root(name)
                .unwrap_or_else(|_| panic!("round {round}: a durable file is gone"));
            assert_eq!(size as usize, data.len(), "round {round}: durable size");
            let mut out = vec![0u8; data.len()];
            assert_eq!(fat32::fat32_read_chain(cl, &mut out), data.len());
            assert!(out == *data, "round {round}: a durable file's bytes differ");
        }
        cuts += 1;
    }
    assert_eq!(cuts, 24);
}
