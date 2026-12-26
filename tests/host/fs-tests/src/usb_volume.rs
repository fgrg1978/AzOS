// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A second FAT32 volume on its own disk, so it shares no byte of state with `/fat`.

use super::{fat32, image::*, serial, usbvol, vfs, vfs_open_close::fresh_volume};
use azos_drv_api::block::FlushError;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicU8, Ordering};
use std::sync::Mutex;
use usbvol::Ejected;
use vfs::FileSystem as _;

pub(super) const AT: &[u8] = b"/usb";

pub(super) struct Stick {
    img: Mutex<Vec<u8>>,
    block_shift: AtomicU8,
    pub(super) pulled: AtomicBool,
    flushes: AtomicU32,
    pub(super) writes: AtomicU32,
    /// Requests, answered or not.
    pub(super) reads: AtomicU32,
    /// From this flush on (counted from 1) the stick answers `Unsupported`; 0: never.
    no_flush_from: AtomicU32,
    /// Every write that covers this sector fails; 0: none.
    pub(super) bad_write: AtomicU64,
}

impl Stick {
    pub(super) fn leak(img: Vec<u8>) -> &'static Stick {
        Box::leak(Box::new(Stick {
            img: Mutex::new(img),
            block_shift: AtomicU8::new(azos_drv_api::block::SECTOR_SHIFT),
            pulled: AtomicBool::new(false),
            flushes: AtomicU32::new(0),
            no_flush_from: AtomicU32::new(0),
            writes: AtomicU32::new(0),
            reads: AtomicU32::new(0),
            bad_write: AtomicU64::new(0),
        }))
    }
    pub(super) fn image(&self) -> Vec<u8> {
        self.img.lock().unwrap().clone()
    }
}

impl usbvol::Disk for Stick {
    fn sectors(&self) -> u64 {
        (self.img.lock().unwrap().len() / SECTOR) as u64
    }
    fn block_shift(&self) -> u8 {
        self.block_shift.load(Ordering::SeqCst)
    }
    fn read(&self, sector: u64, count: u32, buf: &mut [u8]) -> Result<(), ()> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        if self.pulled.load(Ordering::SeqCst) {
            return Err(());
        }
        let img = self.img.lock().unwrap();
        let (o, n) = (sector as usize * SECTOR, count as usize * SECTOR);
        buf[..n].copy_from_slice(img.get(o..o + n).ok_or(())?);
        Ok(())
    }
    fn write(&self, sector: u64, count: u32, buf: &[u8], _preflush: bool) -> Result<(), ()> {
        if self.pulled.load(Ordering::SeqCst) {
            return Err(());
        }
        self.writes.fetch_add(1, Ordering::SeqCst);
        let bad = self.bad_write.load(Ordering::SeqCst);
        if bad != 0 && (sector..sector + u64::from(count)).contains(&bad) {
            return Err(());
        }
        let mut img = self.img.lock().unwrap();
        let (o, n) = (sector as usize * SECTOR, count as usize * SECTOR);
        img.get_mut(o..o + n).ok_or(())?.copy_from_slice(&buf[..n]);
        Ok(())
    }
    fn flush(&self) -> Result<(), FlushError> {
        if self.pulled.load(Ordering::SeqCst) {
            return Err(FlushError::Io);
        }
        let n = self.flushes.fetch_add(1, Ordering::SeqCst) + 1;
        let from = self.no_flush_from.load(Ordering::SeqCst);
        if from != 0 && n >= from {
            return Err(FlushError::Unsupported);
        }
        Ok(())
    }
}

/// One FAT32 partition (type 0x0C) at LBA 2048.
fn stick_image() -> Vec<u8> {
    let g = Geom::default();
    let mut vol = build(&g);
    set_fat(&mut vol, &g, 2, 0x0FFF_FFFF);
    partitioned(&vol, (vol.len() / SECTOR) as u32)
}

/// `vol` in a partition of `sectors` sectors.
pub(super) fn partitioned(vol: &[u8], sectors: u32) -> Vec<u8> {
    const BASE: usize = 2048;
    let mut m = vec![0u8; BASE * SECTOR];
    let o = 446;
    m[o + 4] = 0x0C;
    m[o + 8..o + 12].copy_from_slice(&(BASE as u32).to_le_bytes());
    m[o + 12..o + 16].copy_from_slice(&sectors.to_le_bytes());
    m[510] = 0x55;
    m[511] = 0xAA;
    m.extend_from_slice(vol);
    m
}

/// A disk larger than the bytes the test keeps: the rest reads as zeros until it is written.
pub(super) struct Vast {
    head: Vec<u8>,
    sectors: u64,
    /// Sectors past the head, or written since.
    pub(super) far: Mutex<HashMap<u64, [u8; SECTOR]>>,
    /// What a sector holds from its second read on.
    later: Mutex<HashMap<u64, [u8; SECTOR]>>,
    pub(super) reads: AtomicU32,
}

impl Vast {
    fn leak(head: Vec<u8>, sectors: u64) -> &'static Vast {
        Box::leak(Box::new(Vast { head, sectors, far: Mutex::default(), later: Mutex::default(), reads: AtomicU32::new(0) }))
    }
}

impl usbvol::Disk for Vast {
    fn sectors(&self) -> u64 {
        self.sectors
    }
    fn block_shift(&self) -> u8 {
        SECTOR.trailing_zeros() as u8
    }
    fn read(&self, sector: u64, count: u32, buf: &mut [u8]) -> Result<(), ()> {
        let (o, n) = (sector as usize * SECTOR, count as usize * SECTOR);
        let held = self.head.get(o..).unwrap_or(&[]);
        let k = held.len().min(n);
        buf[..k].copy_from_slice(&held[..k]);
        buf[k..n].fill(0);
        let mut far = self.far.lock().unwrap();
        for (at, out) in (sector..).zip(buf[..n].as_chunks_mut::<SECTOR>().0) {
            if let Some(held) = far.get(&at) { *out = *held; }
            if let Some(then) = self.later.lock().unwrap().remove(&at) { far.insert(at, then); }
        }
        self.reads.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
    fn write(&self, sector: u64, count: u32, buf: &[u8], _preflush: bool) -> Result<(), ()> {
        let sectors = &buf.as_chunks::<SECTOR>().0[..count as usize];
        self.far.lock().unwrap().extend((sector..).zip(sectors.iter().copied()));
        Ok(())
    }
    fn flush(&self) -> Result<(), FlushError> {
        Ok(())
    }
}

/// A FAT32 entry holds 28 bits, and 0FFFFFF7h up are marks: a table with room for more clusters still cannot name them.
/// **Mutant** `fat-cluster-numbers-run-out`.
#[test]
fn unnumbered_clusters_are_refused() {
    const FAT_SECTORS: u32 = 0x20_0001;
    let _g = serial();
    fresh_volume();
    no_stick();
    let g = Geom { num_fats: 1, ..Geom::default() };
    for (clusters, mounts) in [(0x0FFF_FFF5u32, true), (0x0FFF_FFF6, false)] {
        let total = g.rsvd as u32 + FAT_SECTORS + clusters;
        let mut vol = build(&g);
        set_fat(&mut vol, &g, 2, 0x0FFF_FFFF);
        vol[OFF_TOT_SEC32..OFF_TOT_SEC32 + 4].copy_from_slice(&total.to_le_bytes());
        vol[OFF_FAT_SZ32..OFF_FAT_SZ32 + 4].copy_from_slice(&FAT_SECTORS.to_le_bytes());
        let disk = Vast::leak(partitioned(&vol, total), 2048 + total as u64);
        let r = usbvol::mount(disk, AT);
        assert_eq!(r.is_ok(), mounts, "{clusters:#x} clusters: {:?}", r.err());
        no_stick();
    }
}

pub(super) const EOC: u32 = 0x0FFF_FFFF;

/// Mounted, and the check it owes run to its end.
pub(super) fn mount_checked(disk: &'static dyn usbvol::Disk) -> fat32::MountReport {
    assert!(usbvol::mount(disk, AT).is_ok());
    usbvol::check(&|| true);
    fat32::fat32_mount_report_on(&usbvol::USB)
}

/// A disk pulled out while mounted: `clusters` of one sector, one FAT with `links` in it, and in each directory cluster of `names` a file or
/// a directory of its own at the slot given.
pub(super) fn pulled_disk(clusters: u32, links: &[(u32, u32)], names: &[(u32, usize, u32, bool)]) -> &'static Vast {
    let fat_sz32 = (clusters + 2).div_ceil(128);
    let g = Geom { num_fats: 1, ..Geom::default() };
    let total = u32::from(g.rsvd) + fat_sz32 + clusters;
    let mut vol = build(&g);
    vol[OFF_TOT_SEC32..OFF_TOT_SEC32 + 4].copy_from_slice(&total.to_le_bytes());
    vol[OFF_FAT_SZ32..OFF_FAT_SZ32 + 4].copy_from_slice(&fat_sz32.to_le_bytes());
    let mut head = partitioned(&vol, total);
    // The volume of the default geometry has its FAT where this one's data is.
    head.truncate((2048 + g.rsvd as usize) * SECTOR);
    let disk = Vast::leak(head, 2048 + u64::from(total));
    let g = Geom { fat_sz32, ..g };
    let mut far = disk.far.lock().unwrap();
    for &(c, next) in [(0, 0x0FFF_FFF8), (1, 0x07FF_FFFF)].iter().chain(links) {
        let fat = far.entry(2048 + u64::from(u32::from(g.rsvd) + c / 128)).or_insert([0; SECTOR]);
        fat[c as usize % 128 * 4..][..4].copy_from_slice(&next.to_le_bytes());
    }
    for &(dir, slot, first, is_dir) in names {
        let entry = &mut far.entry(2048 + cluster_sector(&g, dir) as u64).or_insert([0; SECTOR])[slot * 32..][..32];
        entry[..11].copy_from_slice(format!("N{first:<10}").as_bytes());
        entry[11] = if is_dir { 0x10 } else { 0x20 };
        entry[20..22].copy_from_slice(&((first >> 16) as u16).to_le_bytes());
        entry[26..28].copy_from_slice(&(first as u16).to_le_bytes());
        entry[28..32].copy_from_slice(&u32::from(!is_dir).to_le_bytes());
    }
    drop(far);
    disk
}

/// Nine million clusters, more than a megabyte of bits: the tree is walked to its far end, the cluster nobody names is found there, and the
/// disk is writable.
///
/// **Mutant** `fat-check-stops-at-large`.
#[test]
fn big_pulled_disk_is_writable() {
    const FAR: u32 = 8_999_000;
    let _g = serial();
    fresh_volume();
    no_stick();
    let links = [(2, EOC), (FAR, EOC), (FAR + 1, EOC), (FAR + 5, EOC)];
    let disk = pulled_disk(9_000_000, &links, &[(2, 0, FAR, true), (FAR, 0, FAR + 1, false)]);
    let rep = mount_checked(disk);
    assert!(rep.unclean && rep.complete && !rep.limited && !rep.read_only, "{rep:?}");
    assert_eq!((rep.lost_clusters, rep.cross_linked, rep.broken_chains), (1, 0, 0), "{rep:?}");
    write_file(b"/usb/NEW.TXT", b"on the big disk");
    assert_eq!(read_file(b"/usb/NEW.TXT").as_deref(), Some(&b"on the big disk"[..]));
    no_stick();
}

/// One file of 100,000 clusters in a row: its 782 sectors of FAT come sixteen to a request.
///
/// **Mutant** `fat-check-reads-one-by-one`.
#[test]
fn check_reads_fat_in_runs() {
    const LONG: u32 = 100_000;
    let _g = serial();
    fresh_volume();
    no_stick();
    let mut reads = [0; 2];
    for (n, long) in reads.iter_mut().zip([1, LONG]) {
        let chain = (3..3 + long).map(|c| (c, if c == 2 + long { EOC } else { c + 1 }));
        let links: Vec<_> = chain.chain([(2, EOC)]).collect();
        let disk = pulled_disk(200_000, &links, &[(2, 0, 3, false)]);
        let rep = mount_checked(disk);
        *n = disk.reads.load(Ordering::SeqCst);
        assert!(rep.complete && (rep.lost_clusters, rep.broken_chains) == (0, 0), "{rep:?}");
        no_stick();
    }
    let more = reads[1] - reads[0];
    assert!((48..60).contains(&more), "{more} requests more for the longer chain");
}

/// A pulled disk of `regions` times 32,768 clusters, with a file in each of the first `files`.
fn spread_disk(regions: u32, files: u32) -> &'static Vast {
    let first = |k: u32| 1000 + k * 32_768;
    let root = (2..7).map(|c| (c, if c == 6 { EOC } else { c + 1 }));
    let links: Vec<_> = root.chain((0..files).map(|k| (first(k), EOC))).collect();
    let names: Vec<_> = (0..files).map(|k| (2 + k / 16, k as usize % 16, first(k), false)).collect();
    pulled_disk(regions * 32_768, &links, &names)
}

/// A file in each of 50 regions of the disk, then of 70, where the check may hold bits for fewer than 62: the second one is read-only, with that reason,
/// and nothing of it is called lost.
///
/// **Mutants** `fat-check-takes-the-heap`, `fat-check-calls-unseen-lost`, `fat-check-short-is-damage`.
#[test]
fn short_memory_is_read_only() {
    let _g = serial();
    fresh_volume();
    no_stick();
    for (files, fits) in [(50u32, true), (70, false)] {
        let rep = mount_checked(spread_disk(70, files));
        assert_eq!((rep.complete, rep.limited, rep.read_only), (fits, !fits, !fits), "{files}: {rep:?}");
        assert_eq!(fat32::fat32_read_only_on(&usbvol::USB), !fits, "{files}");
        assert_eq!((rep.lost_clusters, rep.unseen_clusters, rep.cross_linked, rep.broken_chains), (0, 0, 0, 0), "{files}: {rep:?}");
        assert!(fits || fat32::ReadOnlyWhy::of(&rep).reason().contains("memory"), "{files}");
        no_stick();
    }
}

/// A file whose 400 clusters lie by turns in two places of the FAT, and a directory of 400 sectors: each needs 400 requests. With room for
/// 100 the check stops, and nothing is repaired; with room for 1000 it ends, and gives the lost cluster back.
///
/// **Mutants** `fat-check-chains-without-end`, `fat-check-directories-without-end`.
#[test]
fn check_asks_have_an_end() {
    const LONG: u32 = 400;
    let _g = serial();
    fresh_volume();
    fat32::set_removable_repair(true);
    for is_dir in [false, true] {
        let place = |k: u32| if is_dir { 10 + k } else { 10_000 + k % 2 * 50_000 + k };
        let chain = (0..LONG).map(|k| (place(k), if k + 1 == LONG { EOC } else { place(k + 1) }));
        let links: Vec<_> = chain.chain([(2, EOC), (150_000, EOC)]).collect();
        for (spare, fits) in [(100, false), (1000, true)] {
            no_stick();
            let disk = pulled_disk(200_000, &links, &[(2, 0, place(0), is_dir)]);
            if is_dir {
                let first = 2048 + 32 + 200_002u64.div_ceil(128) + u64::from(place(0)) - 2;
                let mut far = disk.far.lock().unwrap();
                for s in 0..u64::from(LONG) { far.insert(first + s, [0xE5; SECTOR]); }
            }
            fat32::set_check_asks(Some(spare));
            let rep = mount_checked(disk);
            fat32::set_check_asks(None);
            assert_eq!((rep.complete, rep.limited, rep.read_only), (fits, !fits, !fits), "{is_dir}, {spare}: {rep:?}");
            assert_eq!((rep.reclaimed, rep.failed()), (u32::from(fits), false), "{is_dir}, {spare}: {rep:?}");
        }
    }
    fat32::set_removable_repair(azos_limits::USB_VOLUME_REPAIR);
    no_stick();
}

/// A disk that answers otherwise the second time: `D` has one cluster when its chain is marked, and 900 when it is looked in. The check
/// looks at the one, and calls the disk damaged.
///
/// **Mutant** `fat-check-trusts-the-second-answer`.
#[test]
fn changed_answer_buys_no_walk() {
    const D: u32 = 3;
    const MORE: u32 = 20_000;
    let _g = serial();
    fresh_volume();
    no_stick();
    // Files all over the FAT, so that its sector with `D` is not in the cache any more.
    let files = (1..16u32).map(|k| 40_000 + k * 4096);
    let more = (MORE..MORE + 900).map(|c| (c, if c == MORE + 899 { EOC } else { c + 1 }));
    let links: Vec<_> = files.clone().map(|c| (c, EOC)).chain([(2, EOC), (D, EOC)]).chain(more).collect();
    let names: Vec<_> = [(2, 0, D, true)].into_iter().chain((1..).zip(files).map(|(slot, c)| (2, slot, c, false))).collect();
    let disk = pulled_disk(200_000, &links, &names);
    let data = 2048 + 32 + 200_002u64.div_ceil(128) - 2;
    {
        let mut far = disk.far.lock().unwrap();
        far.insert(data + u64::from(D), [0xE5; SECTOR]);
        for c in MORE..MORE + 900 { far.insert(data + u64::from(c), [0xE5; SECTOR]); }
    }
    mount_checked(disk);
    // The mount reads the FAT's first sector for its flags too, so the disk changes its answer after a first look.
    let fat = 2048 + 32;
    let mut then = disk.far.lock().unwrap()[&fat];
    then[D as usize * 4..][..4].copy_from_slice(&MORE.to_le_bytes());
    fat32::fat32_cache_invalidate_all_on(&usbvol::USB);
    disk.later.lock().unwrap().insert(fat, then);
    let before = disk.reads.load(Ordering::SeqCst);
    let rep = fat32::fat32_check_on(&usbvol::USB).expect("mounted");
    assert!(!rep.complete && !rep.limited && rep.failed(), "{rep:?}");
    let took = disk.reads.load(Ordering::SeqCst) - before;
    assert!(took < 400, "{took} requests");
    no_stick();
}

/// The heap refuses a page of bits, or says that less than a quarter of it would stay free: the check stops there, with the reason.
///
/// **Mutants** `fat-set-refusal-is-a-mark`, `fat-check-takes-the-last-quarter`.
#[test]
fn heap_refusal_stops_the_check() {
    const PAGE: usize = 4096;
    const QUARTER: usize = 128 * 1024;
    let _g = serial();
    fresh_volume();
    let cases = [
        (0, (usize::MAX, 0), true),
        (PAGE, (usize::MAX, 0), false),
        (0, (QUARTER + 3 * PAGE, 0), true),
        (0, (QUARTER + 3 * PAGE, PAGE), false),
        (0, (QUARTER + PAGE, 0), false),
    ];
    for (refused, (free, falls), fits) in cases {
        no_stick();
        let disk = spread_disk(3, 3);
        azos_mm::kheap::set_free(free, falls);
        let rep = crate::alloc_peak::refusing(refused, || mount_checked(disk));
        azos_mm::kheap::set_free(usize::MAX, 0);
        assert_eq!((rep.complete, rep.limited, rep.read_only), (fits, !fits, !fits), "{refused}, {free}, {falls}: {rep:?}");
    }
    no_stick();
}

/// A check of a disk with 2048 regions holds no more than half the heap, its indexes counted, and nothing once it ends, whole or not.
///
/// **Mutants** `fat-check-forgets-its-indexes`, `fat-check-keeps-its-memory`.
#[test]
fn check_stays_in_its_share() {
    let _g = serial();
    fresh_volume();
    for (regions, files) in [(70, 5), (2048, 70)] {
        no_stick();
        mount_checked(spread_disk(regions, files));
        let before = crate::alloc_peak::held();
        crate::alloc_peak::reset();
        let rep = fat32::fat32_check_on(&usbvol::USB).expect("mounted");
        assert_eq!(rep.limited, files == 70, "{rep:?}");
        let most = crate::alloc_peak::most_held() - before;
        assert!(most <= 257 * 1024, "{regions}: {most}");
        // The captured console grows a little.
        assert!(crate::alloc_peak::held() - before < 4096, "{regions}");
    }
    no_stick();
}

/// The FAT[1] "shut down cleanly" bit of the stick's volume (first FAT copy).
pub(super) fn clean_bit(img: &[u8]) -> bool {
    let fat = (2048 + Geom::default().rsvd as usize) * SECTOR;
    u32::from_le_bytes(img[fat + 4..fat + 8].try_into().unwrap()) & 0x0800_0000 != 0
}

pub(super) fn write_file(path: &[u8], data: &[u8]) {
    let mut t = vfs::ScratchFds::new();
    let fd = vfs::vfs_open(&mut t, path, vfs::O_WRONLY | vfs::O_CREAT | vfs::O_TRUNC);
    assert!(fd >= 0, "create {:?}", std::str::from_utf8(path));
    assert_eq!(vfs::vfs_write(&mut t, fd, data.as_ptr(), data.len()), data.len() as i32);
    assert_eq!(vfs::vfs_close(&mut t, fd), 0);
}

pub(super) fn read_file(path: &[u8]) -> Option<Vec<u8>> {
    let mut t = vfs::ScratchFds::new();
    let fd = vfs::vfs_open(&mut t, path, vfs::O_RDONLY);
    if fd < 0 {
        return None;
    }
    let mut buf = vec![0u8; 4096];
    let n = vfs::vfs_read(&mut t, fd, buf.as_mut_ptr(), buf.len());
    vfs::vfs_close(&mut t, fd);
    buf.truncate(n.max(0) as usize);
    Some(buf)
}

pub(super) fn no_stick() {
    usbvol::unplugged();
    assert!(!usbvol::mounted());
}

/// A partition a signed row uses is not the volume's to take, and the others are still looked at.
#[test]
fn taken_partition_is_left_out() {
    use azos_drv_api::partition::{Partition, Scheme, Table, MAX_PARTS};
    let part = |start| Partition { start, sectors: 8, mbr_type: 0 };
    let mut t = Table { scheme: Scheme::Gpt, parts: [part(0); MAX_PARTS], guids: [[0; 16]; MAX_PARTS], disk: [9; 16], count: 3 };
    for i in 0..3 {
        (t.parts[i], t.guids[i]) = (part(100 + i as u64), [i as u8; 16]);
    }
    let free = usbvol::free_of(t, |g| *g == [1; 16] || *g == [0; 16]);
    assert_eq!(free.count, 2, "one with no GUID has no owner");
    assert_eq!([free.parts[0].start, free.parts[1].start], [100, 102]);
}

/// Its table counts in blocks of 4 KiB.
#[test]
fn volume_of_4k_disk_mounts() {
    let _g = serial();
    fresh_volume();
    no_stick();
    let mut img = stick_image();
    img.resize(img.len().next_multiple_of(4096), 0);
    for at in [446 + 8, 446 + 12] {
        let sectors = u32::from_le_bytes(img[at..at + 4].try_into().unwrap());
        img[at..at + 4].copy_from_slice(&sectors.div_ceil(8).to_le_bytes());
    }
    let s = Stick::leak(img);
    s.block_shift.store(12, Ordering::SeqCst);
    assert_eq!(usbvol::mount(s, AT), Ok(usbvol::Mounted { base: 2048, partitions: 1 }));
    write_file(b"/usb/A.TXT", b"on the stick");
    assert_eq!(read_file(b"/usb/A.TXT").as_deref(), Some(&b"on the stick"[..]));
    no_stick();
}

/// A stick of 4 KiB blocks as another system formats it: the volume counts in 4096 bytes too.
/// Canary (by hand): `validate_bpb` taking 512 only: the stick is refused.
#[test]
fn native_4k_stick_mounts() {
    const BASE: usize = 256;
    let _g = serial();
    fresh_volume();
    no_stick();
    let mut img = vec![0u8; BASE * 4096];
    img[446 + 4] = 0x0C;
    img[446 + 8..446 + 12].copy_from_slice(&(BASE as u32).to_le_bytes());
    img[446 + 12..446 + 16].copy_from_slice(&(super::fat_4k::TOTAL as u32).to_le_bytes());
    img[510] = 0x55;
    img[511] = 0xAA;
    img.extend_from_slice(&super::fat_4k::volume(4096, 1));
    let s = Stick::leak(img);
    s.block_shift.store(12, Ordering::SeqCst);
    assert_eq!(usbvol::mount(s, AT), Ok(usbvol::Mounted { base: BASE as u64 * 8, partitions: 1 }));
    let data: Vec<u8> = (0..4000).map(|i| (i % 253) as u8).collect();
    write_file(b"/usb/A.BIN", &data);
    assert_eq!(read_file(b"/usb/A.BIN"), Some(data));
    no_stick();
}

/// **Canary.** Point `usbvol::USB_FS` at the boot volume
/// (`Fat32Fs::of(&fat32::BOOT)`): the stick's file lands on the boot disk
/// and the bytes assertions go red. **Canary.** Size `RemovableCache` from
/// `FS_BLOCK_CACHE_KB`: the cache-lines assertion goes red.
#[test]
fn a_stick_mounts_beside_fat_as_a_volume_of_its_own() {
    let _g = serial();
    fresh_volume();
    no_stick();
    let s = Stick::leak(stick_image());
    let m = usbvol::mount(s, AT).expect("the stick's FAT32 mounts");
    assert_eq!(m, usbvol::Mounted { base: 2048, partitions: 1 });
    assert!(usbvol::mounted());
    assert!(
        !core::ptr::addr_eq(
            &fat32::FAT32_FS as &dyn vfs::FileSystem as *const dyn vfs::FileSystem,
            &usbvol::USB_FS as &dyn vfs::FileSystem as *const dyn vfs::FileSystem,
        ),
        "the boot volume and the stick are one backend to the VFS"
    );
    assert_eq!(usbvol::USB_FS.fs_type(), vfs::FS_TYPE_FAT32_REMOVABLE);
    // Each volume's cache has its own Kconfig size (512-byte lines).
    assert_eq!(fat32::fat32_cache_lines_on(&usbvol::USB), azos_limits::USB_VOLUME_CACHE_KB * 2);
    assert_eq!(fat32::fat32_cache_lines_on(&fat32::BOOT), azos_limits::FS_BLOCK_CACHE_KB * 2);

    write_file(b"/fat/SAME.TXT", b"boot volume");
    let boot_with_file = fs_test_drivers::disk_image();
    write_file(b"/usb/SAME.TXT", b"on the stick");
    assert_eq!(read_file(b"/usb/SAME.TXT").as_deref(), Some(&b"on the stick"[..]));
    assert_eq!(read_file(b"/fat/SAME.TXT").as_deref(), Some(&b"boot volume"[..]));
    assert_eq!(fs_test_drivers::disk_image(), boot_with_file, "a write to /usb reached the boot disk");
    let img = s.image();
    assert!(img[2048 * SECTOR..].windows(12).any(|w| w == b"on the stick"), "the bytes are on the stick");
    assert!(!img[..2048 * SECTOR].windows(12).any(|w| w == b"on the stick"), "never before the partition");
    // The page cache and the spawn cache key by stamp: never the same.
    let k = usbvol::USB_FS.key_for(b"SAME.TXT").unwrap();
    let st = usbvol::USB_FS.content_stamp(&k).expect("a stamp");
    assert_eq!(st.fs, vfs::STAMP_FS_FAT32_REMOVABLE);
    // Only the boot volume's tickets are served (by `fs-wb`): an fsync of a stick file syncs inline.
    assert!(usbvol::USB_FS.flush_request().is_none());
    assert!(fat32::FAT32_FS.flush_request().is_some());
    no_stick();
}

/// **Canary.** In `vfs_unmount`, leave the inodes on the backend (drop the
/// `GONE_FS` hand-over): the old descriptor reads the second stick's bytes.
/// **Canary.** Drop the `is_gone` check in `vfs_read_inner`: the read
/// returns 0 (an end of file) instead of -1.
#[test]
fn a_pulled_stick_fails_its_open_files_and_the_next_stick_is_its_own() {
    let _g = serial();
    fresh_volume();
    no_stick();
    let a = Stick::leak(stick_image());
    usbvol::mount(a, AT).expect("stick A mounts");
    write_file(b"/usb/DATA.BIN", b"stick A data");
    let mut t = vfs::ScratchFds::new();
    let fd = vfs::vfs_open(&mut t, b"/usb/DATA.BIN", vfs::O_RDWR);
    assert!(fd >= 0);

    a.pulled.store(true, Ordering::SeqCst);
    usbvol::unplugged();
    assert!(!usbvol::mounted());
    let mut buf = [0u8; 64];
    assert_eq!(vfs::vfs_read(&mut t, fd, buf.as_mut_ptr(), buf.len()), -1, "a read on a pulled stick");
    assert_eq!(vfs::vfs_write(&mut t, fd, b"x".as_ptr(), 1), -1, "a write on a pulled stick");
    assert!(read_file(b"/usb/DATA.BIN").is_none(), "the path names nothing once the stick is gone");

    let b = Stick::leak(stick_image());
    usbvol::mount(b, AT).expect("stick B mounts at the same path");
    write_file(b"/usb/DATA.BIN", b"stick B data");
    vfs::vfs_lseek(&mut t, fd, 0, vfs::SEEK_SET);
    let n = vfs::vfs_read(&mut t, fd, buf.as_mut_ptr(), buf.len());
    assert_eq!(n, -1, "the descriptor of stick A read {:?}", &buf[..n.max(0) as usize]);
    vfs::vfs_close(&mut t, fd);
    assert_eq!(read_file(b"/usb/DATA.BIN").as_deref(), Some(&b"stick B data"[..]));
    no_stick();
}

/// **Canary.** In `usbvol::eject`, retire with `writeback: false` and skip the
/// unmount's sync: the clean bit stays clear and the file never reaches the
/// stick.
#[test]
fn an_eject_writes_back_marks_clean_and_flushes() {
    let _g = serial();
    fresh_volume();
    no_stick();
    let s = Stick::leak(stick_image());
    assert!(clean_bit(&s.image()), "the fixture is clean");
    usbvol::mount(s, AT).expect("mounts");
    assert!(!clean_bit(&s.image()), "a mounted volume is marked dirty");
    write_file(b"/usb/CRASH.LOG", b"panic: test record\n");
    let flushes = s.flushes.load(Ordering::SeqCst);
    assert_eq!(usbvol::eject(), Some(Ok(Ejected::Clean)));
    assert!(!usbvol::mounted());
    assert!(clean_bit(&s.image()), "an ejected volume is clean");
    assert!(s.flushes.load(Ordering::SeqCst) > flushes, "an eject flushes the stick");
    assert!(s.image().windows(19).any(|w| w == b"panic: test record\n"));
    assert_eq!(usbvol::eject(), None, "nothing is mounted any more");

    let p = Stick::leak(stick_image());
    usbvol::mount(p, AT).expect("mounts");
    p.pulled.store(true, Ordering::SeqCst);
    let writes = p.writes.load(Ordering::SeqCst);
    usbvol::unplugged();
    assert_eq!(p.writes.load(Ordering::SeqCst), writes);
    assert!(!clean_bit(&p.image()), "a pulled stick stays dirty");
}

/// **Canary.** Count `Err(FlushError::Unsupported)` as a confirmed flush in
/// `usbvol::eject` (the old answer): the first assertion goes red.
#[test]
fn an_eject_whose_last_flush_is_unsupported_is_not_safe() {
    let _g = serial();
    fresh_volume();
    no_stick();
    let probe = Stick::leak(stick_image());
    usbvol::mount(probe, AT).expect("mounts");
    let before = probe.flushes.load(Ordering::SeqCst);
    assert_eq!(usbvol::eject(), Some(Ok(Ejected::Clean)));
    let sent = probe.flushes.load(Ordering::SeqCst) - before;
    assert!(sent >= 2, "the unmount flushes, then the eject does once more");

    let s = Stick::leak(stick_image());
    usbvol::mount(s, AT).expect("mounts");
    write_file(b"/usb/CRASH.LOG", b"panic: test record\n");
    let base = s.flushes.load(Ordering::SeqCst);
    s.no_flush_from.store(base + sent, Ordering::SeqCst);
    assert_eq!(usbvol::eject(), Some(Err(())), "the last flush was not confirmed");
    assert!(clean_bit(&s.image()), "the volume was written back and marked clean all the same");
    assert!(!usbvol::mounted(), "the mount is retired");

    // A stick with no flush at all fails the unmount itself.
    let n = Stick::leak(stick_image());
    usbvol::mount(n, AT).expect("mounts");
    n.no_flush_from.store(n.flushes.load(Ordering::SeqCst) + 1, Ordering::SeqCst);
    assert_eq!(usbvol::eject(), Some(Err(())));
}

/// **Canary.** Make `vfs_mount_inner` always append (no reuse of a retired
/// slot): the mount fails after a few cycles.
#[test]
fn plug_cycles_reuse_the_mount_slot() {
    let _g = serial();
    fresh_volume();
    no_stick();
    for i in 0..2 * azos_limits::VFS_MAX_MOUNTS {
        let s = Stick::leak(stick_image());
        usbvol::mount(s, AT).unwrap_or_else(|e| panic!("cycle {i}: {e:?}"));
        write_file(b"/usb/CYCLE.TXT", format!("cycle {i}").as_bytes());
        assert_eq!(read_file(b"/usb/CYCLE.TXT"), Some(format!("cycle {i}").into_bytes()));
        usbvol::unplugged();
    }
}

#[test]
fn a_stick_without_a_fat32_volume_is_not_mounted() {
    let _g = serial();
    fresh_volume();
    no_stick();
    let blank = Stick::leak(vec![0u8; 4096 * SECTOR]);
    assert_eq!(usbvol::mount(blank, AT), Err(usbvol::Why::NoFat32));
    assert!(!usbvol::mounted());
    let mut img = stick_image();
    img[446 + 12..446 + 16].copy_from_slice(&u32::MAX.to_le_bytes());
    let bad = Stick::leak(img);
    assert!(matches!(usbvol::mount(bad, AT), Err(usbvol::Why::Table(_))));
    assert!(read_file(b"/usb/ANY.TXT").is_none());
    let good = Stick::leak(stick_image());
    assert!(usbvol::mount(good, AT).is_ok());
    no_stick();
}

pub(super) fn fat_entry(img: &[u8], cluster: usize) -> u32 {
    let at = (2048 + Geom::default().rsvd as usize) * SECTOR + cluster * 4;
    u32::from_le_bytes(img[at..at + 4].try_into().unwrap()) & 0x0FFF_FFFF
}

/// Cluster 9 is allocated and unreachable, and the clean bit is clear.
fn dirty_stick_with_a_lost_cluster() -> Vec<u8> {
    const BASE: usize = 2048;
    let g = Geom::default();
    let mut img = stick_image();
    let vol = &mut img[BASE * SECTOR..];
    let fat1 = u32::from_le_bytes(vol[g.rsvd as usize * SECTOR + 4..g.rsvd as usize * SECTOR + 8].try_into().unwrap());
    set_fat(vol, &g, 1, fat1 & !0x0800_0000);
    set_fat(vol, &g, 9, 0x0FFF_FFFF);
    img
}

/// **Canary.** `fat-removable-repair-canary`: the check repairs the stick
/// with the option off: the lost cluster is reclaimed.
#[test]
fn a_dirty_stick_is_checked_but_repaired_only_when_the_option_is_on() {
    let _g = serial();
    fresh_volume();
    no_stick();
    for repair in [false, true] {
        fat32::set_removable_repair(repair);
        let stick = Stick::leak(dirty_stick_with_a_lost_cluster());
        let rep = mount_checked(stick);
        assert!(rep.checked && rep.unclean, "the dirty stick was checked");
        assert_eq!(rep.lost_clusters, 1);
        let held = fat_entry(&stick.image(), 9) != 0;
        assert_eq!(held, !repair, "option {repair}: the lost cluster is {}", if repair { "given back" } else { "left alone" });
        assert_eq!(rep.reclaimed, u32::from(repair));
        no_stick();
    }
    fat32::set_removable_repair(azos_limits::USB_VOLUME_REPAIR);
}

/// Everything is written: the eject says so, and that the next mount has clusters to look for.
///
/// **Mutant** `fat-check-leaves-lost`: the lost cluster nobody gave back is behind a clean flag, and no later mount looks for it.
#[test]
fn unreclaimed_stick_stays_dirty() {
    let _g = serial();
    fresh_volume();
    no_stick();
    for repair in [false, true] {
        fat32::set_removable_repair(repair);
        let stick = Stick::leak(dirty_stick_with_a_lost_cluster());
        assert!(!mount_checked(stick).read_only, "a leak is no damage");
        write_file(b"/usb/KEPT.TXT", b"all of it");
        assert_eq!(usbvol::eject(), Some(Ok(if repair { Ejected::Clean } else { Ejected::Dirty })), "option {repair}");
        assert!(stick.image().windows(9).any(|w| w == b"all of it"));
        assert_eq!(clean_bit(&stick.image()), repair, "option {repair}");
    }
    fat32::set_removable_repair(azos_limits::USB_VOLUME_REPAIR);
}

/// **Mutant** `fat-lost-entry-is-only-space`: the size and chain of a write reached no entry, and the eject says everything is written.
#[test]
fn unwritten_entry_fails_the_eject() {
    let _g = serial();
    fresh_volume();
    no_stick();
    let s = Stick::leak(stick_image());
    usbvol::mount(s, AT).expect("mounts");
    write_file(b"/usb/LOG.TXT", b"first");
    let k = usbvol::USB_FS.key_for(b"LOG.TXT").unwrap();
    s.bad_write.store(2048 + cluster_sector(&Geom::default(), 2) as u64, Ordering::SeqCst);
    assert!(usbvol::USB_FS.write_at(&k, 5, &[7; 600]).is_err());
    s.bad_write.store(0, Ordering::SeqCst);
    assert_eq!(usbvol::eject(), Some(Err(())));
    assert!(!clean_bit(&s.image()));
}
