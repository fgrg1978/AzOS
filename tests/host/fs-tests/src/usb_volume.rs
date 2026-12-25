// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A second FAT32 volume on its own disk, so it shares no byte of state with `/fat`.

use super::{fat32, image::*, serial, usbvol, vfs, vfs_open_close::fresh_volume};
use azos_drv_api::block::FlushError;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicU8, Ordering};
use std::sync::Mutex;
use usbvol::Ejected;
use vfs::FileSystem as _;

const AT: &[u8] = b"/usb";

struct Stick {
    img: Mutex<Vec<u8>>,
    block_shift: AtomicU8,
    pulled: AtomicBool,
    flushes: AtomicU32,
    writes: AtomicU32,
    /// From this flush on (counted from 1) the stick answers `Unsupported`; 0: never.
    no_flush_from: AtomicU32,
    /// Every write that covers this sector fails; 0: none.
    bad_write: AtomicU64,
}

impl Stick {
    fn leak(img: Vec<u8>) -> &'static Stick {
        Box::leak(Box::new(Stick {
            img: Mutex::new(img),
            block_shift: AtomicU8::new(azos_drv_api::block::SECTOR_SHIFT),
            pulled: AtomicBool::new(false),
            flushes: AtomicU32::new(0),
            no_flush_from: AtomicU32::new(0),
            writes: AtomicU32::new(0),
            bad_write: AtomicU64::new(0),
        }))
    }
    fn image(&self) -> Vec<u8> {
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
fn partitioned(vol: &[u8], sectors: u32) -> Vec<u8> {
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

/// A disk larger than the bytes the test wrote: the rest reads as zeros, and writes there are dropped.
struct Vast {
    head: Vec<u8>,
    sectors: u64,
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
        Ok(())
    }
    fn write(&self, _sector: u64, _count: u32, _buf: &[u8], _preflush: bool) -> Result<(), ()> {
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
        let disk = Box::leak(Box::new(Vast { head: partitioned(&vol, total), sectors: 2048 + total as u64 }));
        let r = usbvol::mount(disk, AT);
        assert_eq!(r.is_ok(), mounts, "{clusters:#x} clusters: {:?}", r.err());
        no_stick();
    }
}

/// The FAT[1] "shut down cleanly" bit of the stick's volume (first FAT copy).
fn clean_bit(img: &[u8]) -> bool {
    let fat = (2048 + Geom::default().rsvd as usize) * SECTOR;
    u32::from_le_bytes(img[fat + 4..fat + 8].try_into().unwrap()) & 0x0800_0000 != 0
}

fn write_file(path: &[u8], data: &[u8]) {
    let mut t = vfs::ScratchFds::new();
    let fd = vfs::vfs_open(&mut t, path, vfs::O_WRONLY | vfs::O_CREAT | vfs::O_TRUNC);
    assert!(fd >= 0, "create {:?}", std::str::from_utf8(path));
    assert_eq!(vfs::vfs_write(&mut t, fd, data.as_ptr(), data.len()), data.len() as i32);
    assert_eq!(vfs::vfs_close(&mut t, fd), 0);
}

fn read_file(path: &[u8]) -> Option<Vec<u8>> {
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

fn no_stick() {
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

fn fat_entry(img: &[u8], cluster: usize) -> u32 {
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
        assert!(usbvol::mount(stick, AT).is_ok());
        let rep = fat32::fat32_mount_report_on(&usbvol::USB);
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
        assert!(usbvol::mount(stick, AT).is_ok());
        assert!(!fat32::fat32_read_only_on(&usbvol::USB), "a leak is no damage");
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
