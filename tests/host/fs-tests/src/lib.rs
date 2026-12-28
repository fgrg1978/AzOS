// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Host-side tests for `crates/fs/src/fat32.rs` and `crates/fs/src/vfs.rs`, driven against
//! hand-built volume images.
//!
//! Both files are the REAL ones, pulled with `#[path]` against a `fs_test_drivers` shim that
//! provides an in-memory disk, so the real parser runs, not a reimplementation of it
//! (`tests/host/regression-tests/src/sched_tests.rs` documents what a hand-copied test costs).
//!
//! **WHY.** A FAT32 volume is attacker-controlled input the moment the robot accepts an SD card or
//! an OTA image, and this kernel is `panic = "abort"` with `overflow-checks = true`: one bad field
//! is a board reset, not an error. The same class was found in `ip.rs`, where a crafted
//! `total_length < ihl` produced a reversed range.

#[cfg(test)] #[macro_use] #[path = "../../host_skip.rs"] mod host_skip;

// The pulled `crates/fs` sources name the driver class crates directly
// (`azos_drv_block::blkdev`, `azos_records::kprintln!`); both are the one
// host shim.

extern crate fs_test_drivers as azos_drv_block;
extern crate fs_test_drivers as azos_records;
extern crate fs_test_drivers as azos_time;

// `dead_code` only, and only on the pulled module: this suite exercises the
// mount and read paths, so the write/journal/iterator halves of `fat32.rs` are
// legitimately unreferenced here. Silencing it narrowly keeps the project's
// "warnings are failures" rule intact for everything else — including this
// file's own code.
#[expect(dead_code, reason = "the harness exercises FAT32 against host disk images")]
#[path = "../../../../crates/fs/src/fat32.rs"]
mod fat32;
// The boot volume's device and knobs (`fat32::BOOT`), as
// `crates/fs/src/lib.rs` gives them: the shim disk.
mod fat32_dev {
    use azos_drv_block::{blkdev, partition};
    use crate::fat32::{DiscardError, Place, VolDev};

    /// What the shim disk answers for [`VolDev::place`].
    pub(crate) static PLACE: std::sync::Mutex<Place> = std::sync::Mutex::new(Place::Search);

    /// The kernel's `boot::boot_disk`, over the shim disk.
    struct ShimDisk;

    impl VolDev for ShimDisk {
        fn capacity_sectors(&self) -> u64 { blkdev::capacity_sectors() }
        fn read_quiet(&self, sector: u64, count: u32, buf: &mut [u8]) -> Result<(), ()> {
            blkdev::read_quiet(sector, count, buf)
        }
        fn write_quiet(&self, sector: u64, count: u32, buf: &[u8]) -> Result<(), ()> {
            blkdev::write_quiet(sector, count, buf)
        }
        fn write_run(&self, sector: u64, count: u32, buf: &[u8], preflush: bool, fua: bool) -> Result<(), azos_drv_api::block::BlockError> {
            blkdev::write_run(sector, count, buf, preflush, fua)
        }
        fn refused(&self) -> bool { blkdev::refused() }
        fn flush(&self) -> Result<(), azos_drv_api::block::FlushError> { blkdev::flush() }
        fn fua_commit(&self) -> bool { blkdev::fua_commit() }
        fn discard_supported(&self) -> bool { blkdev::DISCARD }
        fn discard(&self, runs: &[(u64, u32)]) -> Result<(), DiscardError> { blkdev::discard(runs) }
        fn set_write_observer(&self, f: fn(u64, u32)) { blkdev::set_write_observer(f) }
        fn set_read_observer(&self, f: fn(u64, u32), held: fn(u64, u32) -> bool) { blkdev::set_read_observer(f, held) }
        fn partition_count(&self) -> u32 { partition::count() }
        fn partition(&self, index: u32) -> Option<(u64, u64)> { partition::partition(index) }
        fn place(&self) -> Place { *PLACE.lock().unwrap_or_else(|e| e.into_inner()) }
    }

    pub(crate) static BOOT_DISK: &dyn VolDev = &ShimDisk;
    pub(crate) const WRITEBACK: bool = azos_limits::FS_WRITEBACK;
    pub(crate) const FS_TYPE: u32 = crate::vfs::FS_TYPE_FAT32;
    pub(crate) const STAMP_FS: u32 = crate::vfs::STAMP_FS_FAT32;
    pub(crate) const TICKETED: bool = true;
}

// The shared block cache. `fat32.rs` keeps its sector cache in
// one, so the seam needs it; `bcache_tests` below drives it directly against
// a recording device. `dead_code`: the write-back half is exercised only from
// the test module, not from the pulled FAT32 code.
#[path = "../../../../crates/fs/src/bcache.rs"]
mod bcache;

// `vfs.rs` and `fat32.rs` call the `file-census` hooks (no-ops without the
// feature, which this suite never enables).
#[expect(dead_code, reason = "the harness uses the production census for storage diagnostics")]
#[path = "../../../../crates/fs/src/census.rs"]
mod census;

// The MBR/GPT parser the kernel scopes `Cap<Disk>` by (partition-scoped block endpoints). It
// lives in the driver crates (`crates/drivers/*`) (both the minter in `crates/core/ipc` and the check in
// `crates/core/syscall` reach it there) and names only `core`, so it is pulled
// here unmodified. `partition_tests` below feeds it hand-built and
// host-tool-built tables, valid and malformed.
//
// Pulled through the drivers shim, not with a second `#[path]` here: the
// FAT32 driver mounts from the table the kernel PUBLISHED, and a second copy
// of the file would be a second, separate table.
#[cfg(test)]
use azos_drv_block::partition;

// ── The `vfs` seam ───────────────────────────────────────────────
//
// `fat32.rs` ends with `impl crate::vfs::FileSystem for Fat32Fs`, its side of the interface the
// three filesystems in `crates/fs` share; the REAL `vfs.rs` is pulled below.
//
// `extern crate alloc` is the sysroot's `alloc` that `std` links, which works because this crate's
// `rust-toolchain.toml` pins stable and so skips the repository's `build-std`. Without the pin a
// second `alloc` collides with it (`E0152`, `E0464`), and renaming a shim crate to `alloc` fails
// the same way.
extern crate alloc;

// `dead_code` for the same reason as `fat32`: this suite drives the open /
// write / close path, so the descriptor-table half of `vfs.rs` (dup,
// owner quotas) is legitimately unreferenced here.
// `pub`: the OTA suite runs its store over this VFS and a tmpfs mount.
#[path = "../../../../crates/fs/src/vfs.rs"]
pub mod vfs;

// The rotation policy for `/fat/CRASH.LOG` (`kernel/src/panic.rs`'s crash
// black box). `dead_code` for the same reason as `fat32`/`vfs` above: every
// item here IS exercised, but only from the `#[cfg(test)]` module below, so
// the plain (non-test) build of this lib target sees no caller at all.
#[allow(dead_code, reason = "cfg(test) exercises the crash log through host storage")]
#[path = "../../../../crates/fs/src/crash_log.rs"]
mod crash_log;

// The panic record kept in reserved RAM across a warm reboot
// (`kernel/src/pstore.rs` owns the region; this file is the format).
#[allow(dead_code, reason = "cfg(test) exercises persistence through the host boot volume")]
#[path = "../../../../crates/fs/src/pstore.rs"]
mod pstore;
// The page cache's backing over a `FileSystem` (storage L11): the real
// `azos_fs::FsPageBacking`, over the `azos_mm::pager` shim's real callback.
#[allow(dead_code, reason = "cfg(test) exercises cache backing through the host file fixtures")]
#[path = "../../../../crates/fs/src/pagecache.rs"]
mod pagecache;
#[cfg(test)]
mod page_cache;
// Page cache seam (storage L11 part B): the FAT32 and tmpfs rows of `l11b.rs`.
#[cfg(test)]
mod l11b;
// The file layer's half of a file mmap (storage L11 part B): `mmap_file.rs` rows.
#[cfg(test)]
mod mmap_file;
// The page cache install: `pagecache_hooks.rs` rows.
#[cfg(test)]
mod pagecache_hooks;
// The swap file's filesystem side (Kconfig `MM_SWAP_BACKEND_FILE`): FAT32's resize and runs.
#[cfg(test)]
mod swap_file;

// tmpfs.rs, same pattern as fat32/vfs/crash_log above. Its only dependency
// beyond `alloc`/`core` is `azos_sync::SpinLock`, already satisfied by
// the same `cap_test_sync` shim `vfs.rs` uses — no new shim needed. Pulled
// so `TmpFs::read_at`/`write_at` run against the REAL
// `tmpfs_read_at`/`tmpfs_write_at`, not a hand-copy of them.
#[path = "../../../../crates/fs/src/tmpfs.rs"]
pub mod tmpfs;
#[cfg(test)]
mod tmpfs_h;
#[cfg(test)]
mod tmpfs_rows;

// The on-disk names of the signed topology pair (`crates/core/topology/src/
// paths.rs`), pulled the same way so `topology_paths_on_a_real_volume` below
// opens the CONSTANTS a loader will use, not literals copied from them. The
// file is self-contained for exactly this reason; `#[cfg(test)]` because
// nothing outside that module reads it.
#[cfg(test)]
#[path = "../../../../crates/core/topology/src/paths.rs"]
mod topology_paths;

// The inference service's data file (`userspace/services/infsrv/src/volume.rs`,
// constants only), for the same row: the paths the service opens, not copies of
// them.
#[cfg(test)]
#[path = "../../../../userspace/services/infsrv/src/volume.rs"]
#[expect(dead_code, reason = "the harness wires only the filesystem paths needed by infsrv")]
mod infsrv_paths;

// The test devices that think in azvol blocks.
#[cfg(any(test, fuzzing))]
#[macro_use]
mod blk_units;
#[cfg(any(test, fuzzing))]
mod azvol_sparse;
#[cfg(test)]
mod azvol_format;
#[cfg(test)]
mod block_order;
// The durability table and its consumers: `durability_table.rs` rows.
#[cfg(test)]
mod durability_table;
#[cfg(test)]
mod azvol_aead;
#[cfg(test)]
mod azvol_cow;

#[cfg(test)]
mod azvol_mount;

#[cfg(test)]
mod capdir;
// The `*_beneath` defaults of `FileSystem` for a backend that has not taken the floor.
#[cfg(test)]
mod beneath_defaults;
// Rename without replacing, exchange, times: `entry_ops.rs`.
#[cfg(test)]
mod entry_ops;
// Listings: whole batches, and cookies that hold while the directory changes: `listing.rs`.
#[cfg(test)]
mod listing;
#[cfg(test)]
mod crash_dump;
// FAT32 files below the root, through the VFS: `subdirs.rs`.
#[cfg(test)]
mod subdirs;
// Directory-changing operations of one volume are serialised: `dir_claim.rs`.
#[cfg(test)]
mod dir_claim;
// A directory or a file that goes between the look-up of its name and what is done with it: `dir_gone.rs`.
#[cfg(test)]
mod dir_gone;
// A write's hole is bounded and cleaned up on failure: `hole_write.rs`.
#[cfg(test)]
mod hole_write;
// Every device read of the volume passes the F1 probe: `pi_probe.rs`.
#[cfg(test)]
mod pi_probe;
// The bytes of a short name are validated: `name_bytes.rs`.
#[cfg(test)]
mod name_bytes;
// `truncate` takes no heap buffer of the file's length: `truncate_grow.rs`.
#[cfg(test)]
mod alloc_peak;
#[cfg(test)]
mod truncate_grow;
// A read or write in steps under one hold of the description's position: `transfer_run.rs`.
#[cfg(test)]
mod transfer_run;
// The same runs copied straight to and from the caller: `transfer_direct.rs`.
#[cfg(test)]
mod transfer_direct;
// One writer at a time per file, in the order they came: `file_writers.rs`.
#[cfg(test)]
mod file_writers;
// The page cache's write-back and a write in one sector of a file: `sector_race.rs`.
#[cfg(test)]
mod sector_race;
// An open file whose name went: `gone_name.rs`.
#[cfg(test)]
mod gone_name;
// The reference a `Cap<File>` stores: `file_refs.rs`.
#[cfg(test)]
mod file_refs;
// Low-severity hardening of the mount check, journal replay and listings: `fat_lows.rs`.
#[cfg(test)]
mod fat_lows;
// Volumes whose own sectors are larger than 512 bytes: `fat_4k.rs`.
#[cfg(test)]
mod fat_4k;
#[cfg(test)]
mod fat_losses;
// A read that fails is an error at every layer: `fat_read_errors.rs`.
#[cfg(test)]
mod fat_read_errors;
#[cfg(test)]
mod grow_claim;
#[cfg(test)]
mod late_write;
#[cfg(test)]
mod envelope_delete;
// Names the gate reserves, such as the flight recorder's files: `name_gate.rs`.
#[cfg(test)]
mod name_gate;
// Every mounted volume made durable (orderly power-off, `Power::sync`): `sync_all.rs`.
#[cfg(test)]
mod sync_all;
// The removable volume (`usbvol`): a second `fat32::Vol` over a USB stick,
// mounted beside `/fat`, run by the same FAT32 code.
#[allow(dead_code, reason = "cfg(test) exercises USB volume handling through host fixtures")]
#[path = "../../../../crates/fs/src/usbvol.rs"]
mod usbvol;

#[cfg(test)]
mod usb_volume;
// The check of an unclean stick beside its readers: `usb_check.rs`.
#[cfg(test)]
mod usb_check;

// A mount served from ring 3 (Kconfig FS_EXT4_RING3), behind the real VFS.
#[allow(dead_code, reason = "cfg(test) exercises endpoint operations through transport stubs")]
#[path = "../../../../crates/fs/src/endpoint.rs"]
mod endpoint;
#[cfg(test)]
mod endpoint_fs;

// A small-file lane on /fat, for before/after numbers (`#[ignore]`).
#[cfg(test)]
mod bench_small;

// The boot volume's root by 8.3 name, through the backend the VFS mounts
// (`Fat32Fs`): what the tests of the whole-file journal protocol write and
// remove with. `write_file` ends durable (`write_all` is queued under
// write-back, so it syncs there); `write_file_queued` is `write_all` as the
// VFS calls it.
#[cfg(test)]
mod root_io {
    use crate::fat32::FAT32_FS;
    use crate::vfs::{FileSystem as _, FsErr, InodeKey};

    fn text(name83: &[u8; 11]) -> Vec<u8> {
        let trim = |s: &[u8]| s.iter().rposition(|&b| b != b' ').map_or(0, |i| i + 1);
        let (base, ext) = (&name83[..8], &name83[8..]);
        let mut t = base[..trim(base)].to_vec();
        if trim(ext) != 0 {
            t.push(b'.');
            t.extend_from_slice(&ext[..trim(ext)]);
        }
        t
    }

    fn key(name83: &[u8; 11]) -> Option<InodeKey> {
        FAT32_FS.key_for(&text(name83))
    }

    pub(crate) fn write_file_queued(name83: &[u8; 11], data: &[u8]) -> Result<(), ()> {
        FAT32_FS.write_all(&key(name83).ok_or(())?, data).map_err(|_| ())
    }

    pub(crate) fn write_file(name83: &[u8; 11], data: &[u8]) -> Result<(), ()> {
        write_file_queued(name83, data)?;
        if crate::fat32::fat32_writeback_dirty().0 != 0 {
            crate::fat32::fat32_sync()?;
        }
        Ok(())
    }

    pub(crate) fn unlink_root(name83: &[u8; 11]) -> Result<(), ()> {
        FAT32_FS.unlink(&key(name83).ok_or(())?).map_err(|_| ())
    }

    pub(crate) fn unlink_path(name: &[u8]) -> Result<(), ()> {
        FAT32_FS.unlink(&FAT32_FS.key_for(name).ok_or(())?).map_err(|_| ())
    }

    pub(crate) fn rename(from: &[u8; 11], to: &[u8; 11]) -> Result<(), FsErr> {
        FAT32_FS.rename(&text(from), &text(to))
    }
}

#[cfg(test)]
mod image {
    pub const SECTOR: usize = 512;

    /// Offsets into the BPB, read off `Fat32Bpb` rather than counted by hand.
    /// Getting these wrong is how a conformance test ends up asserting its own
    /// arithmetic; four DNS/TCP checks in this repo failed that way first.
    pub const OFF_BYTES_PER_SEC: usize = 11;  // after jmp[3] + oem[8]
    pub const OFF_SEC_PER_CLUS:  usize = 13;
    pub const OFF_RSVD_SEC_CNT:  usize = 14;
    pub const OFF_NUM_FATS:      usize = 16;
    /// `BPB_TotSec32`. The builder used to leave this ZERO, which no
    /// test noticed because nothing read it — the cluster-walk bound came
    /// from `fat_sz32` instead, which is exactly the attacker-controlled
    /// figure the audit found. `mkfs.fat` always writes it.
    pub const OFF_TOT_SEC32:     usize = 32;
    pub const OFF_FAT_SZ32:      usize = 36;
    pub const OFF_ROOT_CLUS:     usize = 44;
    // U09-9's row: the fields `validate_bpb` added checks for. `build()`
    // leaves them zeroed (a legal FAT32 volume), so a rejection test writes
    // one nonzero and a fresh `build()` call proves the check does not
    // reject everything.
    pub const OFF_ROOT_ENT_CNT:  usize = 17;
    pub const OFF_TOT_SEC16:     usize = 19;
    pub const OFF_FAT_SZ16:      usize = 22;
    pub const OFF_EXT_FLAGS:     usize = 40;
    pub const OFF_FS_VER:        usize = 42;
    pub const OFF_FS_INFO:       usize = 48;
    pub const OFF_BK_BOOT_SEC:   usize = 50;
    pub const OFF_BOOT_SIG:      usize = 510;

    pub struct Geom {
        pub spc: u8,
        pub rsvd: u16,
        pub num_fats: u8,
        pub fat_sz32: u32,
        pub root_clus: u32,
        pub total_sectors: usize,
    }

    impl Default for Geom {
        fn default() -> Self {
            // Deliberately small but legal: 1 sector per cluster keeps cluster
            // arithmetic checkable by hand, and 2 FATs is what mkfs writes.
            Geom { spc: 1, rsvd: 32, num_fats: 2, fat_sz32: 8,
                   root_clus: 2, total_sectors: 256 }
        }
    }

    /// Write a FAT entry (little-endian u32) into the first FAT.
    ///
    /// `fat_start` is `rsvd`, so entry `n` lives at
    /// `rsvd * SECTOR + n * 4`. Written out rather than computed inline
    /// because a wrong FAT offset produces a test that reads zeros and passes
    /// for the wrong reason.
    pub fn set_fat(img: &mut [u8], g: &Geom, cluster: u32, value: u32) {
        let off = (g.rsvd as usize) * SECTOR + (cluster as usize) * 4;
        img[off..off + 4].copy_from_slice(&value.to_le_bytes());
    }

    /// First sector of `cluster` in the data region, mirroring the driver's
    /// own `cluster_first_sector`: `data_start + (cluster - 2) * spc`.
    pub fn cluster_sector(g: &Geom, cluster: u32) -> usize {
        let data_start = g.rsvd as usize + (g.num_fats as usize) * (g.fat_sz32 as usize);
        data_start + ((cluster as usize) - 2) * (g.spc as usize)
    }

    /// Fill a cluster's first sector with a repeated byte.
    pub fn fill_cluster(img: &mut [u8], g: &Geom, cluster: u32, byte: u8) {
        let off = cluster_sector(g, cluster) * SECTOR;
        for b in img[off..off + SECTOR].iter_mut() { *b = byte; }
    }

    pub fn build(g: &Geom) -> Vec<u8> {
        let mut img = vec![0u8; g.total_sectors * SECTOR];
        img[0..3].copy_from_slice(&[0xEB, 0x58, 0x90]);
        img[3..11].copy_from_slice(b"MSWIN4.1");
        img[OFF_BYTES_PER_SEC..OFF_BYTES_PER_SEC + 2]
            .copy_from_slice(&512u16.to_le_bytes());
        img[OFF_SEC_PER_CLUS] = g.spc;
        img[OFF_RSVD_SEC_CNT..OFF_RSVD_SEC_CNT + 2]
            .copy_from_slice(&g.rsvd.to_le_bytes());
        img[OFF_NUM_FATS] = g.num_fats;
        // `total_sectors` already describes the image; it was simply never
        // written into the BPB, so the kernel could not derive a trustworthy
        // cluster count from it.
        img[OFF_TOT_SEC32..OFF_TOT_SEC32 + 4]
            .copy_from_slice(&(g.total_sectors as u32).to_le_bytes());
        img[OFF_FAT_SZ32..OFF_FAT_SZ32 + 4]
            .copy_from_slice(&g.fat_sz32.to_le_bytes());
        img[OFF_ROOT_CLUS..OFF_ROOT_CLUS + 4]
            .copy_from_slice(&g.root_clus.to_le_bytes());
        img[510] = 0x55; img[511] = 0xAA;
        // What `mkfs.fat` writes into entries 0 and 1 of every FAT copy: the
        // media descriptor and the "shut down cleanly" state (FAT[1] bit 27).
        // A hand-built image that left them zero would read as an unclean
        // volume, and every mount of it would run the mount-time check over
        // the hostile chains the tests build on purpose.
        for copy in 0..g.num_fats as usize {
            let fat = (g.rsvd as usize + copy * g.fat_sz32 as usize) * SECTOR;
            img[fat..fat + 4].copy_from_slice(&0x0FFF_FFF8u32.to_le_bytes());
            img[fat + 4..fat + 8].copy_from_slice(&0x0FFF_FFFFu32.to_le_bytes());
        }
        img
    }
}

/// **One lock for the whole crate, not one per module.**
///
/// The shim disk, the mounted volume and the sector cache are all statics —
/// `fat32.rs` is a kernel singleton by design. A first version gave each test
/// module its own `SERIAL`, which serialises nothing between them: the two
/// modules then interleaved and a read-path test's image was still installed
/// when a mount test asserted a rejection. It passed anyway on the first runs,
/// which is exactly how this hides.
#[cfg(test)]
static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[cfg(test)]
fn serial() -> std::sync::MutexGuard<'static, ()> {
    SERIAL.lock().unwrap_or_else(|e| e.into_inner())
}

/// `fs` mounted at `at`, whoever held the place before.
#[cfg(test)]
pub(crate) fn mounted_anew(at: &[u8], fs: &'static dyn vfs::FileSystem) {
    let _ = vfs::vfs_unmount(at, false);
    vfs::vfs_mount_fs(at, fs).expect("the mount table has room");
}

/// `vfs::init()`, exactly once per test binary, shared by every test module that needs the RAM
/// mounts (`/`, `/tmp`).
///
/// ONE `Once` for the whole crate: `FS` is a static and `vfs::init()` `.expect()`s on adding
/// `/tmp`, so a second call panics.
#[cfg(test)]
fn vfs_root_once() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(vfs::init);
}

/// Simulate ejecting whatever medium is mounted and inserting a new one:
/// unmount first (if mounted), install `img` into the shim disk, then drop
/// every cached sector.
///
/// **The unmount matters.** `fat32_mount()` early-outs when `mounted` is already true (U09-3) and
/// every test shares ONE process-wide `FAT32` static, so without an unmount between images a
/// rejection test's bad BPB was never parsed and it passed by accident (`Ok(())` from the
/// early-out). Production has no automatic "the card changed" detection either: a real remount is
/// unmount, THEN mount.
#[cfg(test)]
fn swap_medium(img: Vec<u8>) {
    let _ = fat32::fat32_unmount(fat32::Volume::assume_mounted());
    fs_test_drivers::disk_load(img);
    // The BPB and the journal live in the first sectors; dropping more than
    // is strictly needed costs nothing and removes a source of doubt.
    for s in 0..64 { fat32::fat32_cache_invalidate(s); }
}

/// Run the rest of a test with the FAT32 cache in write-through mode, the
/// earlier behaviour (the shim builds with Kconfig `FS_WRITEBACK` on).
/// For tests whose property is write-through's: a device write per FAT32
/// write, in program order, failing where it is issued. Restored on drop.
#[must_use]
pub struct WriteThrough;
pub fn write_through() -> WriteThrough {
    // The last test may have left a volume whose flush failed. It writes nothing back.
    if fat32::fat32_read_only() { let _ = fat32::fat32_unmount(fat32::Volume::assume_mounted()); }
    fat32::fat32_set_writeback(false).expect("switch to write-through");
    WriteThrough
}
impl Drop for WriteThrough {
    fn drop(&mut self) {
        let _ = fat32::fat32_set_writeback(true);
    }
}

#[cfg(test)]
mod mount_tests {
    use super::{fat32, image::*};
    use fs_test_drivers::disk_stats;

    /// Install an image AND drop the sector cache.
    ///
    /// **Without the invalidation these tests are worthless.** `read_sector` keeps an LRU sector
    /// cache, so a later `disk_load` had its BPB ignored in favour of the cached one, and four
    /// rejection tests failed with `left: Ok(())` because they were never given the corrupt image.
    /// The cache has no notion of the medium changing: `fat32_cache_invalidate` is per-sector and
    /// nothing calls it on mount.
    use super::serial;

    fn load(img: Vec<u8>) {
        super::swap_medium(img);
    }

    #[test]
    fn mounts_a_well_formed_volume_and_reads_sector_zero() {
        let _g = serial();
        let g = Geom::default();
        load(build(&g));
        assert_eq!(fat32::fat32_mount(), Ok(()), "a legal BPB must mount");
        assert!(fat32::fat32_mounted());
        // The mount must actually have gone to the device: a mount that
        // succeeds without reading sector 0 is not parsing anything.
        let (reads, _) = disk_stats();
        assert!(reads >= 1, "mount read no sectors");
    }

    /// FAT32 fixes the logical sector at 512. `read_sector` copies into a
    /// `[u8; 512]`, so a BPB claiming 1024 would have the rest of the code
    /// deriving offsets that do not match the buffer it reads into.
    #[test]
    fn rejects_a_sector_size_other_than_512() {
        let _g = serial();
        let g = Geom::default();
        let mut img = build(&g);
        img[OFF_BYTES_PER_SEC..OFF_BYTES_PER_SEC + 2]
            .copy_from_slice(&1024u16.to_le_bytes());
        load(img);
        assert_eq!(fat32::fat32_mount(), Err(()));
    }

    /// `sec_per_clus` must be a power of two in 1..=128 (the FAT spec's own
    /// constraint). It is the multiplier in every cluster→sector conversion,
    /// so a crafted 0 divides the volume by nothing and a crafted 255 walks
    /// the arithmetic straight out of the data region.
    #[test]
    fn rejects_bogus_sectors_per_cluster() {
        let _g = serial();
        for bad in [0u8, 3, 5, 100, 255] {
            let g = Geom::default();
            let mut img = build(&g);
            img[OFF_SEC_PER_CLUS] = bad;
            load(img);
            assert_eq!(fat32::fat32_mount(), Err(()),
                       "sec_per_clus={} must be refused", bad);
        }
        // ...and every legal power of two still mounts, so the check above is
        // not passing by rejecting everything.
        for good in [1u8, 2, 4, 8, 16, 32, 64, 128] {
            let mut g = Geom::default();
            g.spc = good;
            load(build(&g));
            assert_eq!(fat32::fat32_mount(), Ok(()),
                       "sec_per_clus={} is legal and must mount", good);
        }
    }

    /// A zero FAT size means there is no allocation table to walk. Accepting
    /// it leaves `fat32_next_cluster` reading whatever sits where the FAT
    /// should be.
    #[test]
    fn rejects_a_zero_fat_size() {
        let _g = serial();
        let g = Geom::default();
        let mut img = build(&g);
        img[OFF_FAT_SZ32..OFF_FAT_SZ32 + 4].copy_from_slice(&0u32.to_le_bytes());
        load(img);
        assert_eq!(fat32::fat32_mount(), Err(()));
    }

    /// **The overflow the mount code guards with `checked_mul`.**
    /// `data_start = rsvd + num_fats * fat_sz32`, all u32. A crafted
    /// `num_fats = 255` with `fat_sz32 = 0xFFFF_FFFF` overflows, and under
    /// `overflow-checks = true` an unchecked multiply here is not a wrong
    /// number — it is a panic, and `panic = "abort"` makes that a board reset
    /// triggered by inserting a card.
    #[test]
    fn rejects_a_bpb_whose_geometry_overflows_u32() {
        let _g = serial();
        let g = Geom::default();
        let mut img = build(&g);
        img[OFF_NUM_FATS] = 255;
        img[OFF_FAT_SZ32..OFF_FAT_SZ32 + 4]
            .copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
        load(img);
        assert_eq!(fat32::fat32_mount(), Err(()));
    }

    /// **`num_fats = 0` is not a volume, it is a lever on the cycle bound.**
    ///
    /// Every other BPB check passes: with zero FAT copies `data_start == rsvd` stays small and
    /// valid, while `fat_sz32` still inflates `chain_walk_limit` (`fat_sz32 * 128`) toward
    /// `u32::MAX`. A self-cycling FAT entry then spins a chain walker about 4e9 times out of the
    /// sector cache, with no I/O and no yield: a hart wedged for minutes and a watchdog reset,
    /// reachable by writing a card.
    #[test]
    fn rejects_a_bpb_claiming_zero_fat_copies() {
        let _g = serial();
        let g = Geom::default();
        let mut img = build(&g);
        img[OFF_NUM_FATS] = 0;
        load(img);
        assert_eq!(fat32::fat32_mount(), Err(()));
    }

    /// A volume that claims no sectors has no data clusters, so every walk
    /// bound derived from it would be zero. Rejected at the mount rather than
    /// left to produce a bound that refuses every legitimate chain.
    #[test]
    fn rejects_a_bpb_claiming_zero_total_sectors() {
        let _g = serial();
        let g = Geom::default();
        let mut img = build(&g);
        img[OFF_TOT_SEC32..OFF_TOT_SEC32 + 4].copy_from_slice(&0u32.to_le_bytes());
        load(img);
        assert_eq!(fat32::fat32_mount(), Err(()));
    }

    /// **U09-9 — FAT12/16 rejection.** A genuine FAT32 volume always zeroes
    /// `root_ent_cnt`/`tot_sec16`/`fat_sz16` (the FAT spec's own "is this
    /// FAT32" test); a FAT12/16 BPB does not. Each is checked, and set
    /// separately, so one wrong offset cannot hide behind another.
    #[test]
    fn rejects_a_fat12_16_shaped_bpb() {
        let _g = serial();
        for off in [OFF_ROOT_ENT_CNT, OFF_TOT_SEC16, OFF_FAT_SZ16] {
            let g = Geom::default();
            let mut img = build(&g);
            img[off..off + 2].copy_from_slice(&1u16.to_le_bytes());
            load(img);
            assert_eq!(fat32::fat32_mount(), Err(()),
                       "a nonzero byte at offset {off} must be refused");
        }
    }

    /// **U09-9 — `fs_ver` and `ext_flags`.** This parser understands FAT32
    /// revision 0.0 only, and assumes every FAT copy mirrors every other
    /// (`ext_flags` bit 7 clear). Both fields are zero on a `build()`
    /// volume, so both checks are exercised as a positive-then-negative
    /// pair, same shape as `rejects_bogus_sectors_per_cluster`.
    #[test]
    fn rejects_an_unsupported_fs_version_or_disabled_mirroring() {
        let _g = serial();
        let g = Geom::default();
        let mut img = build(&g);
        img[OFF_FS_VER..OFF_FS_VER + 2].copy_from_slice(&1u16.to_le_bytes());
        load(img);
        assert_eq!(fat32::fat32_mount(), Err(()), "fs_ver=1 must be refused");

        let mut img = build(&g);
        img[OFF_EXT_FLAGS..OFF_EXT_FLAGS + 2].copy_from_slice(&0x0080u16.to_le_bytes());
        load(img);
        assert_eq!(fat32::fat32_mount(), Err(()), "ext_flags bit 7 (mirroring disabled) must be refused");
    }

    /// **U09-9 — the boot-sector signature.** Every field-level check above
    /// can coincidentally pass on non-FAT32 media (an all-zero sector
    /// passes `fs_ver`/`ext_flags`/`root_ent_cnt` for free); `0x55AA` at
    /// bytes 510-511 is the one whole-sector check the FAT spec itself
    /// defines.
    #[test]
    fn rejects_a_missing_boot_signature() {
        let _g = serial();
        let g = Geom::default();
        let mut img = build(&g);
        img[OFF_BOOT_SIG] = 0x00;
        load(img);
        assert_eq!(fat32::fat32_mount(), Err(()));
    }

    /// **U09-9 — `rsvd_sec_cnt` too small to hold the journal, and
    /// `fs_info`/`bk_boot_sec` colliding with it.** `mkfs.fat -F 32`'s
    /// default (`fs_info = 1`) WAS `JOURNAL_SECTOR` until the journal moved
    /// to sector 8; this pins the collision U09-9 named, at the new sector. `0xFFFF` in `fs_info` means "unused" and must
    /// still mount.
    #[test]
    fn rejects_a_reserved_region_that_collides_with_the_journal() {
        let _g = serial();
        // rsvd_sec_cnt == JOURNAL_SECTOR (8): no room for the journal at all.
        let mut g = Geom::default();
        g.rsvd = fat32::JOURNAL_SECTOR as u16;
        load(build(&g));
        assert_eq!(fat32::fat32_mount(), Err(()), "rsvd_sec_cnt=JOURNAL_SECTOR leaves no room for the journal");

        // fs_info aliases JOURNAL_SECTOR (mkfs.fat's default, 1, no longer does).
        let g = Geom::default();
        let mut img = build(&g);
        img[OFF_FS_INFO..OFF_FS_INFO + 2].copy_from_slice(&(fat32::JOURNAL_SECTOR as u16).to_le_bytes());
        load(img);
        assert_eq!(fat32::fat32_mount(), Err(()), "fs_info=JOURNAL_SECTOR collides with the journal");

        // bk_boot_sec aliases JOURNAL_SECTOR.
        let g = Geom::default();
        let mut img = build(&g);
        img[OFF_BK_BOOT_SEC..OFF_BK_BOOT_SEC + 2].copy_from_slice(&(fat32::JOURNAL_SECTOR as u16).to_le_bytes());
        load(img);
        assert_eq!(fat32::fat32_mount(), Err(()), "bk_boot_sec=JOURNAL_SECTOR collides with the journal");

        // fs_info == 0xFFFF means "unused" and must NOT be refused.
        let g = Geom::default();
        let mut img = build(&g);
        img[OFF_FS_INFO..OFF_FS_INFO + 2].copy_from_slice(&0xFFFFu16.to_le_bytes());
        load(img);
        assert_eq!(fat32::fat32_mount(), Ok(()), "fs_info=0xFFFF (unused) must still mount");
    }

    /// **U09-3 — mounting an already-mounted volume must not re-run journal recovery.** Only a
    /// PENDING `OVERWRITE` entry discriminates: a device-read count does not (`read_sector`'s cache
    /// suppresses the repeat read of sector 0 anyway) and recovery just discards any other
    /// `op_type`.
    ///
    /// Modelled: plant a PENDING `OVERWRITE` entry via `disk_poke` (bypassing this driver, standing
    /// in for a writer on ANOTHER hart). If a redundant `fat32_mount()` replays it, the entry
    /// changes and the record goes; if the early-out fires, neither does.
    #[test]
    fn a_second_mount_while_already_mounted_does_not_replay_a_concurrent_overwrite() {
        let _g = serial();
        let g = Geom::default();
        let mut img = build(&g);
        const LIVE: u32 = 3;
        const EOC: u32 = 0x0FFF_FFFF;
        for c in [2, LIVE, 4] { set_fat(&mut img, &g, c, EOC); }
        super::vfs_backend::put_dirent(&mut img, &g, 0, b"LIVE    TXT", LIVE, 1);
        load(img);
        assert_eq!(fat32::fat32_mount(), Ok(()), "the first mount must succeed on a clean volume");

        // "JRNL", PENDING, OVERWRITE: slot 0 of the root, LIVE.TXT over the chain LIVE, gets the chain 4 and 9 bytes.
        let mut j = [0u8; SECTOR];
        j[0..4].copy_from_slice(b"JRNL");
        j[4] = 0x01;
        j[5] = 5;
        j[8..12].copy_from_slice(&4u32.to_le_bytes());
        j[12..16].copy_from_slice(&LIVE.to_le_bytes());
        j[16..20].copy_from_slice(&(cluster_sector(&g, 2) as u32).to_le_bytes());
        j[22..26].copy_from_slice(&9u32.to_le_bytes());
        j[43..54].copy_from_slice(b"LIVE    TXT");
        fs_test_drivers::disk_poke(fat32::JOURNAL_SECTOR as u64, &j);
        // Drop the cache line for `JOURNAL_SECTOR` ONLY — see the
        // note on the sibling test above for why this specific line, and
        // why sector 0's is deliberately left alone.
        fat32::fat32_cache_invalidate(fat32::JOURNAL_SECTOR);

        assert_eq!(fat32::fat32_mount(), Ok(()), "a second mount while mounted must still report success");

        assert_eq!(fat32::fat32_sync(), Ok(()));
        assert_eq!(fs_test_drivers::disk_peek(fat32::JOURNAL_SECTOR as u64).map(|s| s[4]), Some(0x01), "another writer's record went");
        assert_eq!(fat32::fat32_lookup_root(b"LIVE    TXT"), Ok((LIVE, 1)), "and must not replay it");
    }

    /// **U09-6 — mount must not read sector 0 through the OLD cache after a
    /// medium swap.** Deliberately does NOT go through `swap_medium`/`load`
    /// (which manually invalidate as a test-harness safety net) — this
    /// calls `disk_load` directly with nothing invalidated by hand, so the
    /// ONLY thing that can drop the stale cache line is `fat32_mount`'s own
    /// `fat32_cache_invalidate_all`. If that call is missing, `read_sector`
    /// hits the line still holding the FIRST volume's sector 0 and never
    /// reaches the device a second time.
    #[test]
    fn mount_reads_a_swapped_medium_not_the_old_cache() {
        let _g = serial();
        let _ = fat32::fat32_unmount(fat32::Volume::assume_mounted());
        fs_test_drivers::disk_load(build(&Geom::default()));
        for s in 0..64 { fat32::fat32_cache_invalidate(s); }
        assert_eq!(fat32::fat32_mount(), Ok(()), "the first volume must mount");
        let _ = fat32::fat32_unmount(fat32::Volume::assume_mounted());

        // Swap the medium with NOTHING invalidated by hand. `disk_load`
        // installs a brand new shim `Disk` with its OWN read counter reset
        // to 0, so any nonzero count below can only come from a read
        // issued AFTER this swap — a cache hit on the line still holding
        // the first volume's sector 0 would leave it at 0 forever.
        fs_test_drivers::disk_load(build(&Geom::default()));
        assert_eq!(fat32::fat32_mount(), Ok(()), "the second volume must mount");
        let (reads_after_swap, _) = disk_stats();
        assert!(reads_after_swap > 0,
                "mount after a medium swap must read the device (sector 0 at least) — a hit \
                 on the stale cache line would leave the read count at 0");
    }

    /// **U09-10 — an OVERWRITE journal entry whose dirent does not match it
    /// must be discarded, not replayed.** `fat_value`/`cluster` name clusters
    /// and `dir_sector`/`dir_offset` name a dirent — all four come off LBA 1.
    /// This plants an entry naming a LIVE, unrelated file's cluster as the
    /// "old chain to free", but points `dir_sector`/`dir_offset` at an EMPTY
    /// dirent slot instead of that file's real one, so the dirent recovery
    /// reads shows neither `fat_value` nor `cluster` — the mismatch the fix
    /// checks for. Before the fix, recovery frees `fat_value` unconditionally.
    #[test]
    fn an_overwrite_entry_whose_dirent_does_not_match_is_discarded() {
        let _g = serial();
        let g = Geom::default();
        let mut img = build(&g);
        const LIVE: u32 = 3;
        const EOC: u32 = 0x0FFF_FFFF;
        for c in [2, LIVE, 4] { set_fat(&mut img, &g, c, EOC); }
        super::vfs_backend::put_dirent(&mut img, &g, 0, b"LIVE    TXT", LIVE, 1);

        // "JRNL", state=PENDING(1), op_type=OVERWRITE(5), cluster=4 (a sound
        // chain), fat_value=LIVE, dir_offset=64 (an EMPTY slot — NOT slot 0,
        // where LIVE's real dirent lives).
        let j = fat32::JOURNAL_SECTOR as usize * SECTOR;
        img[j..j + 4].copy_from_slice(b"JRNL");
        img[j + 4] = 0x01;
        img[j + 5] = 5;
        img[j + 8..j + 12].copy_from_slice(&4u32.to_le_bytes());
        img[j + 12..j + 16].copy_from_slice(&LIVE.to_le_bytes());
        img[j + 16..j + 20].copy_from_slice(&(cluster_sector(&g, 2) as u32).to_le_bytes());
        img[j + 20..j + 22].copy_from_slice(&64u16.to_le_bytes());
        img[j + 22..j + 26].copy_from_slice(&9u32.to_le_bytes());
        img[j + 43..j + 54].copy_from_slice(b"LIVE    TXT");
        load(img);

        assert!(fat32::fat32_mount().is_ok(), "the volume itself is well formed");

        let fat_sector = fs_test_drivers::disk_peek(g.rsvd as u64)
            .expect("the FAT sector is readable");
        let entry = u32::from_le_bytes([
            fat_sector[12], fat_sector[13], fat_sector[14], fat_sector[15],
        ]) & 0x0FFF_FFFF;
        assert_eq!(entry, EOC,
                   "a mismatched OVERWRITE entry must not free the cluster it names — LIVE's \
                    FAT entry must still read EOC");
        assert!(fs_test_drivers::disk_peek(cluster_sector(&g, 2) as u64).unwrap()[64..96].iter().all(|&b| b == 0), "the empty slot was written");
    }

    /// **A hostile journal must not move a single FAT byte.**
    ///
    /// `fat32_journal_recover` runs inside the mount and used to honour a PENDING entry with
    /// `op_type == JOURNAL_OP_ALLOC` by writing 0 over that cluster's FAT entry, in every FAT copy,
    /// before userspace exists. LBA 1 is inside the volume an adversary rewrites, so naming a
    /// cluster of a live file freed it on every boot and the next allocation crossed two chains.
    ///
    /// No production path writes `ALLOC` (the writers use `WRITE_DIR` and `UNLINK`), so this plants
    /// exactly that entry and asserts the FAT is untouched.
    #[test]
    fn a_hostile_pending_journal_entry_does_not_free_a_live_cluster() {
        let _g = serial();
        let g = Geom::default();
        let mut img = build(&g);
        // Cluster 3 belongs to a live single-cluster file: its FAT entry is
        // end-of-chain. That is what the attacker wants zeroed.
        const LIVE: u32 = 3;
        const EOC: u32 = 0x0FFF_FFFF;
        for c in [2, LIVE] { set_fat(&mut img, &g, c, EOC); }
        super::vfs_backend::put_dirent(&mut img, &g, 0, b"LIVE    TXT", LIVE, 1);
        // "JRNL", state = PENDING(1), op_type = ALLOC(1), cluster = 3.
        let j = fat32::JOURNAL_SECTOR as usize * SECTOR;
        img[j..j + 4].copy_from_slice(b"JRNL");
        img[j + 4] = 0x01;
        img[j + 5] = 1;
        img[j + 8..j + 12].copy_from_slice(&LIVE.to_le_bytes());
        load(img);

        assert!(fat32::fat32_mount().is_ok(), "the volume itself is well formed");

        // The FAT sector as the DEVICE holds it after the mount.
        let fat_sector = fs_test_drivers::disk_peek(g.rsvd as u64)
            .expect("the FAT sector is readable");
        let entry = u32::from_le_bytes([
            fat_sector[LIVE as usize * 4],
            fat_sector[LIVE as usize * 4 + 1],
            fat_sector[LIVE as usize * 4 + 2],
            fat_sector[LIVE as usize * 4 + 3],
        ]);
        assert_eq!(
            entry, EOC,
            "the mount freed a live cluster on the say-so of an attacker-written journal",
        );
    }

    /// A device that cannot be read must fail the mount, not mount an empty
    /// volume. `disk_fail_after(0)` fails the very first read.
    #[test]
    fn a_failing_device_fails_the_mount() {
        let _g = serial();
        load(build(&Geom::default()));
        fs_test_drivers::disk_fail_after(0);
        assert_eq!(fat32::fat32_mount(), Err(()));
    }
}

#[cfg(test)]
mod read_path {
    use super::{fat32, image::*};

    use super::serial;

    /// Mount an image via `swap_medium` (unmount + load + drop the sector
    /// cache) — see its doc: without the unmount, `fat32_mount`'s U09-3
    /// early-out would keep the PREVIOUS image's geometry across tests.
    fn mount(img: Vec<u8>) {
        super::swap_medium(img);
        assert_eq!(fat32::fat32_mount(), Ok(()), "the fixture must mount");
    }

    /// A two-cluster chain reads back both clusters in order. Without this the
    /// rejection tests below would all pass on a reader that returns nothing.
    #[test]
    fn a_valid_chain_reads_its_clusters_in_order() {
        let _g = serial();
        let g = Geom::default();
        let mut img = build(&g);
        // 3 -> 4 -> EOC, with distinguishable contents.
        set_fat(&mut img, &g, 3, 4);
        set_fat(&mut img, &g, 4, 0x0FFF_FFFF);
        fill_cluster(&mut img, &g, 3, 0xAA);
        fill_cluster(&mut img, &g, 4, 0xBB);
        mount(img);

        let mut out = [0u8; 1024];
        let n = fat32::fat32_read_chain(3, &mut out);
        assert_eq!(n, 1024, "two 512-byte clusters");
        assert!(out[..512].iter().all(|&b| b == 0xAA), "first cluster");
        assert!(out[512..].iter().all(|&b| b == 0xBB), "second, in order");
    }

    /// **A contiguous run of clusters is one device read.** Sector
    /// by sector, a file cost one request per 512 bytes (the 8-line cache
    /// holds none of a file being streamed), and that is what every spawn
    /// paid for its image. The run 3..=6 is read at once; the jump to 9 starts
    /// a second run; the half-sector tail goes through the cache as before.
    /// The bytes must come back the same, in chain order.
    ///
    /// **Canary.** Feature `read-chain-sector-canary`: one request per
    /// sector, and the request bound fails.
    #[test]
    fn a_contiguous_run_is_read_in_one_device_request() {
        let _g = serial();
        let g = Geom::default();
        let mut img = build(&g);
        // 3 -> 4 -> 5 -> 6 -> 9 -> 10 -> EOC
        for (c, n) in [(3, 4), (4, 5), (5, 6), (6, 9), (9, 10), (10, 0x0FFF_FFFF)] {
            set_fat(&mut img, &g, c, n);
        }
        for (k, c) in [3u32, 4, 5, 6, 9, 10].into_iter().enumerate() {
            fill_cluster(&mut img, &g, c, 0x10 + k as u8);
        }
        mount(img);

        let mut out = [0u8; 5 * 512 + 256];
        let before = fs_test_drivers::disk_stats().0;
        let n = fat32::fat32_read_chain(3, &mut out);
        let reads = fs_test_drivers::disk_stats().0 - before;
        assert_eq!(n, out.len());
        for k in 0..5 {
            assert!(out[k * 512..(k + 1) * 512].iter().all(|&b| b == 0x10 + k as u8),
                    "cluster {k} in chain order");
        }
        assert!(out[5 * 512..].iter().all(|&b| b == 0x15), "the tail, from the cluster after 9");
        // Two runs, the tail's sector and the FAT sector: per sector it was
        // six data reads plus the FAT.
        assert!(reads <= 4, "{reads} device reads for two runs and a tail");
    }

    /// **A self-referential FAT entry must terminate the walk.**
    ///
    /// `FAT[3] = 3` is the cycle `chain_walk_limit` stops. The FAT sector sits in the sector cache,
    /// so the spin does **no I/O and never yields**: a hard hang of whichever hart serviced a
    /// ring-3 `open()`, and the volume is exported over USB mass storage.
    ///
    /// **Measured:** removing the guard does *not* hang this test, because `fat32_read_chain` also
    /// stops at `out_buf.len()`. The guard is the second line, and the one that matters for
    /// `fat32_lookup_root`, which walks a directory chain with no output buffer to run out of.
    #[test]
    fn a_self_referential_cluster_does_not_loop_forever() {
        let _g = serial();
        let g = Geom::default();
        let mut img = build(&g);
        set_fat(&mut img, &g, 3, 3);          // 3 -> 3
        fill_cluster(&mut img, &g, 3, 0xCC);
        mount(img);

        let mut out = [0u8; 4096];
        let n = fat32::fat32_read_chain(3, &mut out);
        assert!(n <= out.len(), "the walk must terminate within the buffer");
    }

    /// A two-cluster cycle — 3 -> 4 -> 3 — which a naive "did the cluster
    /// number repeat?" check misses because no single step repeats.
    #[test]
    fn a_multi_cluster_cycle_does_not_loop_forever() {
        let _g = serial();
        let g = Geom::default();
        let mut img = build(&g);
        set_fat(&mut img, &g, 3, 4);
        set_fat(&mut img, &g, 4, 3);          // back to the start
        mount(img);

        let mut out = [0u8; 4096];
        let n = fat32::fat32_read_chain(3, &mut out);
        assert!(n <= out.len());
    }

    /// A table shorter than the volume's clusters is refused: past it, an entry is read out of the next FAT copy or of file data. One sector
    /// names 128 entries, clusters 2 to 127.
    /// **Mutant** `fat-short-table-mounts`.
    #[test]
    fn short_fat_is_refused() {
        let _g = serial();
        let volume = |clusters: usize| build(&Geom { fat_sz32: 1, total_sectors: 32 + 2 + clusters, ..Geom::default() });
        mount(volume(126));
        for clusters in [127, 220] {
            super::swap_medium(volume(clusters));
            assert_eq!(fat32::fat32_mount(), Err(()), "{clusters} clusters");
        }
        let spc2 = Geom { spc: 2, fat_sz32: 1, total_sectors: 32 + 2 + 2 * 127, ..Geom::default() };
        super::swap_medium(build(&spc2));
        assert_eq!(fat32::fat32_mount(), Err(()), "127 clusters of two sectors");
    }

    /// Values at or past the end-of-chain marker are terminators, not data.
    #[test]
    fn an_end_of_chain_value_reads_nothing() {
        let _g = serial();
        mount(build(&Geom::default()));
        let mut out = [0u8; 512];
        for eoc in [0x0FFF_FFF8u32, 0x0FFF_FFFF] {
            assert_eq!(fat32::fat32_read_chain(eoc, &mut out), 0,
                       "{eoc:#x} is an end-of-chain marker");
        }
    }

    /// Clusters 0 and 1 are reserved and are not data. Accepting them would
    /// have `cluster - 2` underflow, which `checked_sub` turns into a refusal
    /// rather than a wrap to the top of the address space.
    #[test]
    fn the_reserved_clusters_are_not_readable() {
        let _g = serial();
        mount(build(&Geom::default()));
        let mut out = [0u8; 512];
        assert_eq!(fat32::fat32_read_chain(0, &mut out), 0);
        assert_eq!(fat32::fat32_read_chain(1, &mut out), 0);
    }

    /// The read must stop at the caller's buffer, not at the chain's end: a
    /// chain longer than the buffer is normal for a large file read in pieces.
    #[test]
    fn the_read_stops_at_the_output_buffer() {
        let _g = serial();
        let g = Geom::default();
        let mut img = build(&g);
        set_fat(&mut img, &g, 3, 4);
        set_fat(&mut img, &g, 4, 5);
        set_fat(&mut img, &g, 5, 0x0FFF_FFFF);
        fill_cluster(&mut img, &g, 3, 0x11);
        mount(img);

        let mut small = [0u8; 100];
        let n = fat32::fat32_read_chain(3, &mut small);
        assert_eq!(n, 100, "must fill exactly the buffer");
        assert!(small.iter().all(|&b| b == 0x11));
    }

    /// Looking up a name in an empty root must fail cleanly rather than
    /// walking off the directory cluster.
    #[test]
    fn a_lookup_in_an_empty_root_fails_cleanly() {
        let _g = serial();
        let g = Geom::default();
        let mut img = build(&g);
        set_fat(&mut img, &g, 2, 0x0FFF_FFFF);   // root cluster, end of chain
        mount(img);
        assert!(fat32::fat32_lookup_root(b"NOSUCH  TXT").is_err());
    }
}

#[cfg(test)]
mod write_path {
    //! Host tests for the write-path audit: `fat32_alloc_cluster`
    //! and its callers, directory-entry allocation, and the sparse-hole gap
    //! in `fat32_write`. See `fat32.rs` for the fixes these pin.

    use super::{fat32, image::*};
    use super::serial;

    fn mount(img: Vec<u8>) {
        super::swap_medium(img);
        assert_eq!(fat32::fat32_mount(), Ok(()), "the fixture must mount");
    }

    /// **Finding A, verified CLOSED: not a bug, and now a fact.** `fat32_alloc_cluster` scans
    /// clusters in ascending order and `fat32_write_fat_entry` (called with `?`) refuses to mark
    /// any cluster `>= chain_walk_limit(fat_sz32, data_clusters)`. Every in-range cluster sorts
    /// below every out-of-range one, so "no free cluster in range" and "the first free entry found
    /// is out of range" are the same event, and both return `Err(())`.
    ///
    /// Fills every in-range cluster (2..210), leaves only the out-of-range tail (210..1024;
    /// `fat_sz32=8` gives 1024 FAT entries) free, and asserts the allocator refuses rather than
    /// handing one back.
    #[test]
    fn alloc_cluster_never_hands_out_a_cluster_past_the_data_region() {
        let _g = serial();
        let g = Geom::default(); // fat_sz32=8 -> 1024 entries; data_clusters=208
        let mut img = build(&g);
        for c in 2u32..210 { set_fat(&mut img, &g, c, 0x0FFF_FFFF); }
        mount(img);
        assert_eq!(
            fat32::fat32_alloc_cluster(),
            Err(()),
            "every in-range cluster (2..210) is used; the only free entries \
             left are past the data region and must not be handed out",
        );
    }

    /// **Finding B.** `dir_insert` — behind `fat32_open(CREATE)` and
    /// `fat32_mkdir` — used to terminate the directory only when the slot it
    /// just consumed had another slot after it in the SAME sector. With
    /// `spc=1` (one sector per cluster, as built here) every full cluster's
    /// last slot crosses into the NEXT cluster of the chain, so that case
    /// never applied and the terminator was never propagated at all. A
    /// directory chain longer than its logical content — root here: cluster
    /// 2 full of real entries, linked on disk to cluster 5 — then leaks
    /// whatever is physically on that next cluster into every later
    /// listing.
    #[test]
    fn dir_insert_terminates_across_a_cluster_boundary() {
        let _g = serial();
        let g = Geom::default();
        let mut img = build(&g);
        // Root directory chain: cluster 2 (full) -> cluster 5 (EOC).
        set_fat(&mut img, &g, 2, 5);
        set_fat(&mut img, &g, 5, 0x0FFF_FFFF);
        // Fill 15 of cluster 2's 16 slots with non-terminating, non-deleted
        // bytes, so dir_insert must reach the last slot before finding a
        // free one — slot 15 stays at the image's default zero (END),
        // which is exactly the slot the insert will consume.
        {
            let sec = cluster_sector(&g, 2) * SECTOR;
            for slot in 0..15usize {
                img[sec + slot * 32] = b'A'; // any non-0x00, non-0xE5 byte
            }
        }
        // Cluster 5 — already linked, never logically part of the
        // directory's content — carries a phantom entry that must stay
        // invisible.
        {
            let sec = cluster_sector(&g, 5) * SECTOR;
            img[sec..sec + 8].copy_from_slice(b"GHOST   ");
            img[sec + 8..sec + 11].copy_from_slice(b"GHO");
            img[sec + 11] = 0x20; // ATTR_ARCHIVE — a plausible file, not junk
        }
        mount(img);

        let vol = fat32::Volume::assume_mounted();
        fat32::fat32_open(
            vol, b"/NEWFILE.TXT",
            fat32::open_flags::CREATE | fat32::open_flags::WRITE,
        ).expect("root has a free (END) slot in cluster 2");

        let mut names: Vec<Vec<u8>> = Vec::new();
        let mut it = fat32::fat32_opendir(vol, b"/").expect("root must open");
        while let Some(ent) = it.next().expect("the directory reads") {
            names.push(ent.name[..ent.name_len as usize].to_vec());
        }
        assert!(
            !names.iter().any(|n| n.starts_with(b"GHOST")),
            "cluster 5's phantom entry must not surface in a listing: {:?}",
            names.iter().map(|n| String::from_utf8_lossy(n).into_owned())
                 .collect::<Vec<_>>(),
        );
    }

    /// **Finding B, the worse sibling.** `fat32_creat_root_dirent` — behind
    /// `write_file_at_in` — propagated nothing at all, not even within the
    /// same sector: a single free (END) slot anywhere before the logical
    /// end of the directory left every later slot's leftover bytes exposed,
    /// no cluster boundary required.
    #[test]
    fn write_file_terminates_within_the_same_sector() {
        let _g = serial();
        let g = Geom::default();
        let mut img = build(&g);
        set_fat(&mut img, &g, 2, 0x0FFF_FFFF); // root: single cluster
        let sec = cluster_sector(&g, 2) * SECTOR;
        // Slots 0..4 used, slot 5 is END (default zero), slot 6 carries a
        // phantom entry that a same-sector propagation must blank out.
        for slot in 0..5usize { img[sec + slot * 32] = b'A'; }
        img[sec + 6 * 32..sec + 6 * 32 + 8].copy_from_slice(b"GHOST   ");
        img[sec + 6 * 32 + 8..sec + 6 * 32 + 11].copy_from_slice(b"GHO");
        img[sec + 6 * 32 + 11] = 0x20;
        mount(img);

        let mut name83 = [b' '; 11];
        name83[0..3].copy_from_slice(b"NEW");
        name83[8..11].copy_from_slice(b"TXT");
        assert_eq!(crate::root_io::write_file(&name83, b"hi"), Ok(()));

        let mut names: Vec<Vec<u8>> = Vec::new();
        fat32::fat32_ls_root(|name, _size, _is_dir| names.push(name.to_vec()));
        assert!(
            !names.iter().any(|n| n.starts_with(b"GHOST")),
            "the phantom entry past the new file must not surface: {:?}",
            names.iter().map(|n| String::from_utf8_lossy(n).into_owned())
                 .collect::<Vec<_>>(),
        );
    }

    /// **Finding C — the only one reachable on a wholly legitimate volume through the public API.**
    /// An ordinary file, an unlink, a second ordinary file, and a `seek` past its own end-of-file
    /// reproduce it.
    ///
    /// File A occupies two clusters of a recognizable pattern; unlinking frees both. File B's first
    /// (whole, aligned) write zeroes its own first cluster (the "nothing to preserve" fast path,
    /// never buggy). The SECOND write seeks to offset 600 and writes one byte, landing
    /// `chain_nth_or_extend` on A's *second* cluster, still carrying A's pattern, at a
    /// **mid-sector** offset (88). The old code zeroed only the tail from offset 88 and left file
    /// bytes [512, 600), the actual hole, as A's leftover 0x5A.
    #[test]
    fn a_seek_past_eof_hole_reads_as_zero_not_the_previous_tenants_data() {
        let _g = serial();
        let g = Geom::default();
        let mut img = build(&g);
        // The root cluster's own FAT entry defaults to 0 (free) in a bare
        // image; without terminating it, `fat32_alloc_cluster` can hand
        // cluster 2 back out as if it were unused, aliasing file A's data
        // cluster onto the root directory itself.
        set_fat(&mut img, &g, 2, 0x0FFF_FFFF);
        mount(img);
        let vol = fat32::Volume::assume_mounted();

        // File A: two clusters (spc=1 => 512 bytes each), a recognizable
        // non-zero pattern throughout.
        let fa = fat32::fat32_open(
            vol, b"/A.BIN",
            fat32::open_flags::CREATE | fat32::open_flags::WRITE,
        ).unwrap();
        let pattern = [0x5A_u8; 1024];
        assert_eq!(fat32::fat32_write(fa, &pattern), Ok(1024));
        fat32::fat32_close(fa).unwrap();
        crate::root_io::unlink_path(b"A.BIN").unwrap(); // frees both clusters

        // File B: a single whole-sector write claims A's first cluster (and
        // is zeroed as a side effect of the existing fast path — not the
        // case under test). Seeking to 600 and writing one more byte reaches
        // into A's second cluster at offset 88 — mid-sector, not aligned —
        // which is exactly the shape that used to leak.
        let fb = fat32::fat32_open(
            vol, b"/B.BIN",
            fat32::open_flags::CREATE | fat32::open_flags::WRITE | fat32::open_flags::READ,
        ).unwrap();
        assert_eq!(fat32::fat32_write(fb, &[0x11u8; 512]), Ok(512));
        fat32::fat32_seek(fb, fat32::SeekFrom::Start(600)).unwrap();
        assert_eq!(fat32::fat32_write(fb, &[0x22]), Ok(1));

        // Read exactly the hole inside A's reused second cluster: file
        // offsets [512, 600) must be zero, not A's 0x5A pattern still
        // sitting on the disk it used to own.
        fat32::fat32_seek(fb, fat32::SeekFrom::Start(512)).unwrap();
        let mut hole = [0xFFu8; 88];
        assert_eq!(fat32::fat32_read(fb, &mut hole), Ok(88));
        assert!(
            hole.iter().all(|&b| b == 0),
            "the hole must read back as zero; got {:02x?} — A's leftover \
             0x5A cluster content leaking through B",
            hole,
        );
    }

    /// **The write-path audit's open finding, closed.**
    ///
    /// `write_file_at_in`'s overwrite path used to free the old chain and unlink the old dirent
    /// BEFORE journaling the overwrite. A crash in that window left an *invisible* file:
    /// `fat32_journal_recover` saw an EMPTY journal (the unlink's own PENDING/COMMITTED cycle had
    /// cleared it) and the file was simply gone.
    ///
    /// Drives the real `write_file_at_in` and injects a device-write failure at a counted point:
    /// after the new chain is written and the compound-overwrite journal entry is durable (4
    /// writes: 2 FAT copies, 1 data cluster, 1 journal sector), before the old dirent is touched or
    /// the old chain freed. After the simulated crash, remounting must recover a fully consistent
    /// NEW file: not lose it, not double-free the old chain, not leave a dangling FAT reference.
    #[test]
    fn overwrite_crash_after_journal_pending_recovers_the_new_file_instead_of_losing_it() {
        let _g = serial();
        let g = Geom::default(); // spc=1, num_fats=2, fat_sz32=8, rsvd=32
        let mut img = build(&g);
        set_fat(&mut img, &g, 2, 0x0FFF_FFFF); // root: single cluster, EOC
        mount(img);

        let mut name83 = [b' '; 11];
        name83[0..3].copy_from_slice(b"OVR");
        name83[8..11].copy_from_slice(b"TXT");

        // Original file.
        assert_eq!(crate::root_io::write_file(&name83, b"OLD-DATA"), Ok(()));
        let (old_cluster, old_size) = fat32::fat32_lookup_root(&name83)
            .expect("the original file must exist before the overwrite");
        assert_eq!(old_size, 8);

        // Crash 4 writes into the overwrite -- see the doc comment above for
        // exactly which 4. The 5th write (the dirent update) never reaches
        // the device. `disk_write_fail_after` counts writes from `disk_load`,
        // not from this call, so the threshold must be offset by whatever
        // the original create above already spent.
        let (_, writes_before_overwrite) = fs_test_drivers::disk_stats();
        fs_test_drivers::disk_write_fail_after(writes_before_overwrite + 4);
        let new_data = b"NEW-CONTENT-LONGER";
        let result = crate::root_io::write_file(&name83, new_data);
        assert!(result.is_err(), "the injected write failure must surface, not be swallowed");
        fs_test_drivers::disk_write_fail_clear();

        // "Reboot": a real reboot starts a fresh process with `mounted ==
        // false`, so `fat32_mount()`'s U09-3 early-out does not apply on
        // the very first mount after a crash. Modelled here the same way:
        // unmount (the medium itself is untouched — a crash does not
        // reformat the card) before the remount that runs
        // `fat32_journal_recover()`.
        let _ = fat32::fat32_unmount(fat32::Volume::assume_mounted());
        for s in 0..64 { fat32::fat32_cache_invalidate(s); }
        assert_eq!(fat32::fat32_mount(), Ok(()), "remount after the simulated crash");

        // **The file must still exist and be readable as the NEW content.**
        // Before the fix, this lookup fails (`Err(())`) -- the file is
        // simply gone, with no journal record to explain why. That is the
        // exact bug the audit named.
        let (final_cluster, final_size) = fat32::fat32_lookup_root(&name83)
            .expect(
                "the file must survive the crash -- losing it silently with \
                 no journal record is the audited bug this test pins",
            );
        assert_eq!(final_size, new_data.len() as u32, "recovery must finish installing the NEW size");
        assert_ne!(
            final_cluster, old_cluster,
            "the new chain was allocated (and the old one still marked used) \
             BEFORE the old chain was freed, so it can never collide with it",
        );

        let mut out = [0u8; 64];
        let n = fat32::fat32_read_chain(final_cluster, &mut out);
        assert_eq!(
            &out[..new_data.len().min(n)], new_data,
            "recovery must leave the NEW content readable, not a half-written \
             or stale cluster",
        );

        // The OLD chain must have been freed by recovery, not leaked forever
        // and not double-freed into corruption. Read the FAT entry directly
        // off the device, the way `a_hostile_pending_journal_entry_does_not_free_a_live_cluster`
        // already does.
        let fat_sector = (g.rsvd as u64) + (old_cluster as u64) / 128;
        let byte_off = ((old_cluster as usize) % 128) * 4;
        let sector = fs_test_drivers::disk_peek(fat_sector).expect("FAT sector must be readable");
        let old_entry = u32::from_le_bytes([
            sector[byte_off], sector[byte_off + 1], sector[byte_off + 2], sector[byte_off + 3],
        ]) & 0x0FFF_FFFF;
        assert_eq!(old_entry, 0, "the old chain must be freed by recovery, not leaked");

        // The journal itself must end up clean (EMPTY), not stuck PENDING --
        // otherwise the next mount would try to replay it again.
        let journal_sector = fs_test_drivers::disk_peek(fat32::JOURNAL_SECTOR as u64).expect("journal sector must be readable");
        assert_eq!(&journal_sector[0..4], b"JRNL", "journal magic must still be intact");
        assert_eq!(journal_sector[4], 0x00, "journal state must be EMPTY (cleared) after recovery");
    }

    /// **U09-13 — a crash between freeing the old chain and installing the
    /// truncated dirent must not leak (or cross-link) that chain.**
    /// `fat32_open(O_TRUNC)` used to free the chain first and update the
    /// dirent second, with no journal spanning the gap. Fixed to journal it
    /// the same way `write_file_at_in`'s overwrite path already does: PENDING
    /// -> dirent update -> COMMITTED -> clear -> free. This crashes AFTER
    /// the dirent update lands (durable: the file already reads as empty)
    /// but BEFORE the record is committed, then proves recovery
    /// finishes the free on remount.
    #[test]
    fn truncate_crash_before_the_old_chain_is_freed_still_frees_it_on_recovery() {
        let _g = serial();
        let _wt = crate::write_through();
        let g = Geom::default(); // spc=1, num_fats=2, fat_sz32=8, rsvd=32
        let mut img = build(&g);
        set_fat(&mut img, &g, 2, 0x0FFF_FFFF); // root: single cluster, EOC
        mount(img);

        let mut name83 = [b' '; 11];
        name83[0..3].copy_from_slice(b"TRN");
        name83[8..11].copy_from_slice(b"TXT");
        assert_eq!(crate::root_io::write_file(&name83, b"OLD-DATA"), Ok(()));
        let (old_cluster, old_size) = fat32::fat32_lookup_root(&name83)
            .expect("the file must exist before truncation");
        assert_eq!(old_size, 8);

        // Crash 2 writes into the truncate: journal PENDING (1) + the dirent
        // update (1) both land; the COMMITTED record (the 3rd) never reaches
        // the device.
        let (_, writes_before_trunc) = fs_test_drivers::disk_stats();
        fs_test_drivers::disk_write_fail_after(writes_before_trunc + 2);
        let vol = fat32::Volume::assume_mounted();
        let mut path = [0u8; 12];
        path[0] = b'/';
        path[1..4].copy_from_slice(b"TRN");
        path[4] = b'.';
        path[5..8].copy_from_slice(b"TXT");
        let open_result = fat32::fat32_open(
            vol, &path[..8], fat32::open_flags::WRITE | fat32::open_flags::TRUNCATE,
        );
        assert!(open_result.is_err(), "the injected write failure must surface, not be swallowed");
        fs_test_drivers::disk_write_fail_clear();

        // "Reboot": same reasoning as the overwrite-crash test above.
        let _ = fat32::fat32_unmount(fat32::Volume::assume_mounted());
        for s in 0..64 { fat32::fat32_cache_invalidate(s); }
        assert_eq!(fat32::fat32_mount(), Ok(()), "remount after the simulated crash");

        // The dirent already reads as empty (that write landed before the
        // crash) — recovery's job is only to finish freeing the old chain.
        let (cluster_after, size_after) = fat32::fat32_lookup_root(&name83)
            .expect("the dirent itself must survive — only its chain was mid-free");
        assert_eq!((cluster_after, size_after), (0, 0),
                   "the dirent must read as truncated (empty), which is what was durable \
                    before the crash");

        let fat_sector = (g.rsvd as u64) + (old_cluster as u64) / 128;
        let byte_off = ((old_cluster as usize) % 128) * 4;
        let sector = fs_test_drivers::disk_peek(fat_sector).expect("FAT sector must be readable");
        let old_entry = u32::from_le_bytes([
            sector[byte_off], sector[byte_off + 1], sector[byte_off + 2], sector[byte_off + 3],
        ]) & 0x0FFF_FFFF;
        assert_eq!(old_entry, 0,
                   "recovery must finish freeing the old chain — before the fix, a crash here \
                    left it marked used forever (a leak) with no journal record to reclaim it");
    }

    /// **`rename_at` — the OTA front's copy-verify-rename ask.** Renaming
    /// a staged file onto an EXISTING destination (the promotion shape:
    /// `STAGED.BIN` -> `KERNEL.BIN`, replacing the live image) must install
    /// the staged content at the destination's dirent, free the
    /// destination's OLD chain, and remove the source dirent — leaving
    /// exactly one file behind, under the destination name, with the
    /// staged content.
    #[test]
    fn rename_onto_an_existing_destination_replaces_it_and_removes_the_source() {
        let _g = serial();
        let _wt = crate::write_through();
        let g = Geom::default();
        mount(build(&g));

        let mut staged = [b' '; 11];
        staged[0..6].copy_from_slice(b"STAGED");
        staged[8..11].copy_from_slice(b"BIN");
        let mut kernel = [b' '; 11];
        kernel[0..6].copy_from_slice(b"KERNEL");
        kernel[8..11].copy_from_slice(b"BIN");

        assert_eq!(crate::root_io::write_file(&kernel, b"OLD-KERNEL-IMAGE"), Ok(()));
        let (old_kernel_cluster, _) = fat32::fat32_lookup_root(&kernel).unwrap();
        assert_eq!(crate::root_io::write_file(&staged, b"NEW-KERNEL"), Ok(()));
        let (staged_cluster, _) = fat32::fat32_lookup_root(&staged).unwrap();

        assert_eq!(crate::root_io::rename(&staged, &kernel), Ok(()));

        let (final_cluster, final_size) = fat32::fat32_lookup_root(&kernel)
            .expect("the destination name must exist after rename");
        assert_eq!(final_cluster, staged_cluster, "the destination must now own the staged chain");
        assert_eq!(final_size, 10, "the destination's size must be the staged file's");
        let mut out = [0u8; 16];
        let n = fat32::fat32_read_chain(final_cluster, &mut out);
        assert_eq!(&out[..n.min(10)], b"NEW-KERNEL");

        assert_eq!(fat32::fat32_lookup_root(&staged), Err(()),
                   "the source name must no longer exist after rename");

        let fat_sector = (g.rsvd as u64) + (old_kernel_cluster as u64) / 128;
        let byte_off = ((old_kernel_cluster as usize) % 128) * 4;
        let sector = fs_test_drivers::disk_peek(fat_sector).unwrap();
        let old_entry = u32::from_le_bytes([
            sector[byte_off], sector[byte_off + 1], sector[byte_off + 2], sector[byte_off + 3],
        ]) & 0x0FFF_FFFF;
        assert_eq!(old_entry, 0, "the OLD destination chain must be freed, not leaked");
    }
}

/// **The FAT32 side of `vfs::FileSystem`.**
///
/// These are the operations the VFS used to open-code against `fat32_*` with
/// an 8.3 name it built itself. The naming rules moved into `key_for` and the
/// `stat`/`read_all` pair now carries the start cluster forward as an opaque
/// cookie, which is what keeps an open at ONE directory scan. Nothing asserted
/// either property before, in this suite or anywhere else.
#[cfg(test)]
mod vfs_backend {
    use super::{fat32, image::*, serial, vfs::FileSystem};

    fn mount(img: Vec<u8>) {
        super::swap_medium(img);
        assert_eq!(fat32::fat32_mount(), Ok(()), "the fixture must mount");
    }

    /// Write a root-directory entry by hand: 8.3 name, archive attr, start
    /// cluster split across the two halves FAT32 keeps it in, and a size.
    pub(super) fn put_dirent(img: &mut [u8], g: &Geom, slot: usize, name83: &[u8; 11],
                             cluster: u32, size: u32) {
        let off = cluster_sector(g, 2) * SECTOR + slot * 32;
        img[off..off + 11].copy_from_slice(name83);
        img[off + 11] = 0x20; // ATTR_ARCHIVE
        img[off + 20..off + 22].copy_from_slice(&((cluster >> 16) as u16).to_le_bytes());
        img[off + 26..off + 28].copy_from_slice(&((cluster & 0xFFFF) as u16).to_le_bytes());
        img[off + 28..off + 32].copy_from_slice(&size.to_le_bytes());
    }

    /// The 8.3 conversion that used to live in `vfs.rs` as a byte-for-byte
    /// copy of `fat32.rs`'s own: uppercased, split at the dot; the key is the
    /// canonical path text, directories joined with `/`.
    #[test]
    fn key_for_produces_the_uppercase_8_3_path() {
        let k = fat32::FAT32_FS.key_for(b"config.ini").expect("a legal 8.3 name");
        assert_eq!(&k.bytes[..10], b"CONFIG.INI");
        assert!(k.bytes[10..].iter().all(|&b| b == 0), "the key is NUL-padded");

        let k = fat32::FAT32_FS.key_for(b"hello").expect("no extension is legal");
        assert_eq!(&k.bytes[..5], b"HELLO");
        assert!(k.bytes[5..].iter().all(|&b| b == 0), "no dot without an extension");

        let k = fat32::FAT32_FS.key_for(b"pkg/Sys_b/kern.bin").expect("a file in subdirectories");
        assert_eq!(&k.bytes[..18], b"PKG/SYS_B/KERN.BIN");
        assert!(k.bytes[18..].iter().all(|&b| b == 0));
    }

    /// **What this backend cannot name is the backend's to say, not the
    /// VFS's.** A subdirectory is nameable; an empty name, an empty
    /// component, a component that is no 8.3 name, a path deeper than the
    /// walk allows or longer than a key are not.
    #[test]
    fn key_for_refuses_what_this_backend_cannot_name() {
        assert!(fat32::FAT32_FS.key_for(b"").is_none(), "empty");
        assert!(fat32::FAT32_FS.key_for(b"sub/file.txt").is_some(), "subdirectory");
        assert!(fat32::FAT32_FS.key_for(b"/file.txt").is_none(), "leading slash");
        assert!(fat32::FAT32_FS.key_for(b"sub/").is_none(), "trailing slash");
        assert!(fat32::FAT32_FS.key_for(b"sub//file.txt").is_none(), "empty component");
        assert!(fat32::FAT32_FS.key_for(b"sub/..").is_none(), "dot-dot");
        assert!(fat32::FAT32_FS.key_for(b"TOOLONGNAME.TXT").is_none(), "base > 8");
        assert!(fat32::FAT32_FS.key_for(b"NAME.TOOLONG").is_none(), "ext > 3");
        assert!(fat32::FAT32_FS.key_for(b"sub/TOOLONGNAME.TXT").is_none(), "base > 8 below a directory");
        assert!(fat32::FAT32_FS.key_for(b"a/b/c/d/e/f/g/h/i").is_none(), "nine components");
        assert!(fat32::FAT32_FS.key_for(b"abcdefgh.abc/abcdefgh.abc/abcdefgh.abc/abcdefgh.abc/abcdefgh.abc/f").is_none(),
            "a path that does not fit the key");
    }

    /// `stat` then `read_all` returns the file's bytes, and `stat` reports the
    /// size from the directory entry rather than the cluster count.
    #[test]
    fn stat_then_read_all_returns_the_files_bytes() {
        let _g = serial();
        let g = Geom::default();
        let mut img = build(&g);
        set_fat(&mut img, &g, 2, 0x0FFF_FFFF);        // root: one cluster
        set_fat(&mut img, &g, 3, 0x0FFF_FFFF);        // data: one cluster
        fill_cluster(&mut img, &g, 3, 0xCD);
        put_dirent(&mut img, &g, 0, b"DATA    BIN", 3, 300);
        mount(img);

        let key = fat32::FAT32_FS.key_for(b"data.bin").expect("legal name");
        let st  = fat32::FAT32_FS.stat(&key).ok().expect("the entry exists");
        assert_eq!(st.size, 300, "size comes from the directory entry");
        assert!(!st.is_dir);

        let mut out = [0u8; 512];
        let n = fat32::FAT32_FS.read_all(&key, &st, &mut out).unwrap();
        assert_eq!(n, 512, "one whole cluster is read");
        assert!(out.iter().all(|&b| b == 0xCD));
    }

    /// **The cookie is the start cluster, and that is what stops the open
    /// costing two directory scans.**
    ///
    /// Asserted against a second file placed at a different cluster, so a
    /// `read_all` that ignored the cookie and re-looked-up by name would still
    /// pass — but one that carried the wrong cookie would not.
    #[test]
    fn read_all_follows_the_cookie_stat_produced() {
        let _g = serial();
        let g = Geom::default();
        let mut img = build(&g);
        set_fat(&mut img, &g, 2, 0x0FFF_FFFF);
        set_fat(&mut img, &g, 3, 0x0FFF_FFFF);
        set_fat(&mut img, &g, 4, 0x0FFF_FFFF);
        fill_cluster(&mut img, &g, 3, 0x11);
        fill_cluster(&mut img, &g, 4, 0x22);
        put_dirent(&mut img, &g, 0, b"ONE     BIN", 3, 512);
        put_dirent(&mut img, &g, 1, b"TWO     BIN", 4, 512);
        mount(img);

        let k2 = fat32::FAT32_FS.key_for(b"two.bin").expect("legal name");
        let s2 = fat32::FAT32_FS.stat(&k2).ok().expect("the entry exists");
        assert_eq!(s2.cookie, 4, "the cookie is TWO.BIN's start cluster");

        let mut out = [0u8; 512];
        fat32::FAT32_FS.read_all(&k2, &s2, &mut out).unwrap();
        assert!(out.iter().all(|&b| b == 0x22), "TWO.BIN's cluster, not ONE.BIN's");
    }

    /// A name the directory does not hold has no `stat`, which is how the VFS
    /// decides an open fails.
    #[test]
    fn stat_of_a_missing_file_is_none() {
        let _g = serial();
        let g = Geom::default();
        let mut img = build(&g);
        set_fat(&mut img, &g, 2, 0x0FFF_FFFF);
        mount(img);

        let key = fat32::FAT32_FS.key_for(b"absent.bin").expect("legal name");
        assert!(fat32::FAT32_FS.stat(&key).ok().is_none());
    }

    /// The tag the VFS mount table stores for this backend.
    #[test]
    fn fs_type_is_the_fat32_tag() {
        assert_eq!(fat32::FAT32_FS.fs_type(), super::vfs::FS_TYPE_FAT32);
    }
}

/// **The VFS open/write/close path over a mounted backend.**
///
/// The three `vfs_backend` tests above check the FAT32 side of the seam in isolation; nothing
/// checked what `vfs_open` and `vfs_close` DO with those calls. `path_lookup` returns `NO_IDX` for
/// every backend-mounted path, so `O_CREAT` always built an EMPTY proxy inode and `vfs_close` wrote
/// it over the whole file: an `O_CREAT|O_APPEND` reopen discarded everything already in the file.
/// The panic handler opens `/fat/CRASH.LOG` that way, so the log held only the most recent panic.
#[cfg(test)]
mod vfs_open_close {
    use super::{crash_log, fat32, image::*, serial, vfs};
    use vfs::FileSystem as _;
    use fs_test_drivers::{disk_write_fail_after, disk_write_fail_clear};

    /// Where the FAT32 volume is mounted, matching `kernel/src/boot/seams.rs`.
    const MOUNT: &[u8] = b"/fat";

    /// `vfs::init()` and the mount happen ONCE per test binary.
    ///
    /// Both are one-shot by construction: `init()` `.expect()`s on adding
    /// the RAM file systems and would panic the second time, and `vfs_mount`
    /// appends to the table of `MAX_MOUNTS`. The inode pool is a static, like
    /// everything else in this suite, so `serial()` still orders the tests.
    pub(super) fn vfs_once() {
        super::vfs_root_once();
        static ONCE: std::sync::Once = std::sync::Once::new();
        ONCE.call_once(|| {
            vfs::vfs_mount(MOUNT, vfs::FS_TYPE_FAT32)
                .expect("the mount table has room for one volume");
        });
    }

    /// A blank, writable volume with the root cluster terminated.
    ///
    /// Without `set_fat(.., 2, EOC)` the root's own FAT entry reads as free
    /// and `fat32_alloc_cluster` hands cluster 2 back out, aliasing a file's
    /// data onto the root directory — the fixture bug `write_path` documents.
    pub(super) fn fresh_volume() {
        let g = Geom::default();
        let mut img = build(&g);
        set_fat(&mut img, &g, 2, 0x0FFF_FFFF);
        super::swap_medium(img);
        assert_eq!(fat32::fat32_mount(), Ok(()), "the fixture must mount");
        vfs_once();
    }

    /// What the FILE holds, read through the backend rather than back through
    /// the VFS.
    ///
    /// Deliberately an independent oracle: reading through a second
    /// `vfs_open` would exercise the same proxy machinery under test, so a
    /// bug that lost the file's bytes could hide behind a proxy that still
    /// had them. This asks the directory entry for the size and walks the
    /// cluster chain.
    pub(super) fn on_disk(name: &[u8]) -> Vec<u8> {
        use vfs::FileSystem;
        let key = fat32::FAT32_FS.key_for(name).expect("a legal 8.3 name");
        let st  = fat32::FAT32_FS.stat(&key).ok().expect("the file exists on the volume");
        let mut buf = vec![0u8; (st.size as usize) + 1024];
        let n = fat32::FAT32_FS.read_all(&key, &st, &mut buf).unwrap();
        buf.truncate(n.min(st.size as usize));
        buf
    }

    /// Open, write one record, close. The flags are the panic handler's.
    fn append_record(t: &mut vfs::ScratchFds, path: &[u8], rec: &[u8]) -> i32 {
        let fd = vfs::vfs_open(t, path, vfs::O_WRONLY | vfs::O_CREAT | vfs::O_APPEND);
        assert!(fd >= 0, "the append open must succeed");
        assert_eq!(
            vfs::vfs_write(t, fd, rec.as_ptr(), rec.len()),
            rec.len() as i32,
            "the whole record must be written",
        );
        vfs::vfs_close(t, fd)
    }

    /// **The bug that matters: a second `O_CREAT|O_APPEND` open must not
    /// erase the first panic.**
    ///
    /// `kernel/src/panic.rs` opens `/fat/CRASH.LOG` with exactly these flags
    /// on every panic. The file it appends to is the one a field failure is
    /// reconstructed from, and the record that explains a cascade is the
    /// FIRST one, not the last.
    #[test]
    fn an_append_open_of_an_existing_file_keeps_what_is_already_there() {
        let _g = serial();
        fresh_volume();
        let mut t = vfs::ScratchFds::new();

        assert_eq!(append_record(&mut t, b"/fat/CRASH.LOG", b"PANIC A\n"), 0);
        assert_eq!(on_disk(b"crash.log"), b"PANIC A\n", "the first record lands");

        assert_eq!(append_record(&mut t, b"/fat/CRASH.LOG", b"PANIC B\n"), 0);
        assert_eq!(
            on_disk(b"crash.log"), b"PANIC A\nPANIC B\n",
            "the second open must APPEND; if it truncates, the panic log only \
             ever holds the most recent panic",
        );
    }

    /// The same property stated as a length, so a readback that happened to
    /// return the right bytes for the wrong reason (a short read, a stale
    /// cached sector) still fails.
    #[test]
    fn the_directory_entry_grows_by_the_appended_length() {
        let _g = serial();
        fresh_volume();
        let mut t = vfs::ScratchFds::new();
        use vfs::FileSystem;

        append_record(&mut t, b"/fat/GROW.LOG", b"0123456789");
        let key = fat32::FAT32_FS.key_for(b"grow.log").unwrap();
        assert_eq!(fat32::FAT32_FS.stat(&key).ok().unwrap().size, 10);

        append_record(&mut t, b"/fat/GROW.LOG", b"abcde");
        assert_eq!(
            fat32::FAT32_FS.stat(&key).ok().unwrap().size, 15,
            "the size on disk must be first + second, not just the second",
        );
    }

    /// `O_CREAT|O_APPEND` on a file that does not exist still CREATES it.
    /// The fix must not turn the append open into an open-only.
    #[test]
    fn an_append_open_still_creates_a_file_that_is_not_there() {
        let _g = serial();
        fresh_volume();
        let mut t = vfs::ScratchFds::new();

        assert_eq!(append_record(&mut t, b"/fat/NEW.LOG", b"first ever\n"), 0);
        assert_eq!(on_disk(b"new.log"), b"first ever\n");
    }

    /// **A truncating open must keep truncating.**
    ///
    /// `O_WRONLY|O_CREAT|O_TRUNC` is what every other caller in the tree uses
    /// (the shell's redirect, `cp`, OTA's image writer). If the
    /// append fix leaked into this path, a rewritten file would keep the tail
    /// of the longer file it replaced.
    #[test]
    fn a_truncating_open_still_truncates() {
        let _g = serial();
        fresh_volume();
        let mut t = vfs::ScratchFds::new();

        append_record(&mut t, b"/fat/CFG.INI", b"a-long-previous-content\n");
        assert_eq!(on_disk(b"cfg.ini").len(), 24);

        let fd = vfs::vfs_open(
            &mut t, b"/fat/CFG.INI",
            vfs::O_WRONLY | vfs::O_CREAT | vfs::O_TRUNC,
        );
        assert!(fd >= 0);
        assert_eq!(vfs::vfs_write(&mut t, fd, b"short\n".as_ptr(), 6), 6);
        assert_eq!(vfs::vfs_close(&mut t, fd), 0);

        assert_eq!(
            on_disk(b"cfg.ini"), b"short\n",
            "O_TRUNC must replace the file, not append to it",
        );
    }

    /// Bare `O_CREAT` — no `O_APPEND`, no `O_TRUNC` — on a backend path also
    /// truncates today, because the create branch is all there is. Nothing in
    /// the tree opens a file this way, so the two readings of "a truncating
    /// open" are indistinguishable in production; this pins the behaviour
    /// that was there before the fix so a later change has to be deliberate.
    #[test]
    fn a_bare_create_open_writes_in_place() {
        let _g = serial();
        fresh_volume();
        let mut t = vfs::ScratchFds::new();

        append_record(&mut t, b"/fat/BARE.TXT", b"original\n");

        let fd = vfs::vfs_open(&mut t, b"/fat/BARE.TXT", vfs::O_WRONLY | vfs::O_CREAT);
        assert!(fd >= 0);
        assert_eq!(vfs::vfs_write(&mut t, fd, b"new\n".as_ptr(), 4), 4);
        assert_eq!(vfs::vfs_close(&mut t, fd), 0);

        // FAT32 writes in place (POSIX): a bare O_CREAT keeps the
        // file and the write overwrites its first four bytes.
        assert_eq!(on_disk(b"bare.txt"), b"new\ninal\n");
    }

    /// **Round 48: descriptors made by `dup` share one open file
    /// description**, so one offset, as in Linux: a write through either one
    /// lands after the other's. The file reads `ab`, not `b`.
    ///
    /// **Canary.** `--features fd-private-offset-canary` (a private copy of
    /// the offset per descriptor, the old `dup`): the file reads `b`.
    #[test]
    fn dup_shares_the_offset() {
        let _g = serial();
        fresh_volume();
        let mut t = vfs::ScratchFds::new();
        let fd = vfs::vfs_open(&mut t, b"/fat/DUP.TXT", vfs::O_WRONLY | vfs::O_CREAT | vfs::O_TRUNC);
        assert!(fd >= 0);
        let d = vfs::fd_dup(&mut t, fd);
        let d2 = vfs::fd_dup(&mut t, fd);
        assert!(d >= 0 && d2 >= 0 && d != fd && d2 != fd && d != d2);
        assert_eq!(vfs::vfs_write(&mut t, fd, b"a".as_ptr(), 1), 1);
        assert_eq!(vfs::vfs_write(&mut t, d, b"b".as_ptr(), 1), 1);
        assert_eq!(vfs::vfs_write(&mut t, d2, b"c".as_ptr(), 1), 1);
        assert_eq!(t.off(fd), 3, "one offset for the three descriptors");
        // A seek through one is seen by the others.
        assert_eq!(vfs::vfs_lseek(&mut t, d, 1, vfs::SEEK_SET), 1);
        assert_eq!(t.off(d2), 1);
        assert_eq!(vfs::vfs_lseek(&mut t, d2, 0, vfs::SEEK_END), 3);
        for x in [fd, d, d2] {
            assert_eq!(vfs::vfs_close(&mut t, x), 0);
        }
        assert_eq!(on_disk(b"dup.txt"), b"abc");
    }

    /// The descriptor operations the kernel's
    /// shared table runs without its lock. An open in a private table moves
    /// into the shared one (`fd_adopt`); a lent copy writes and its offset is
    /// published (`fd_lend`/`fd_settle`), but not into a slot closed in
    /// between; a close that leaves another descriptor on the inode does not
    /// flush, and the last one hands back the flush (`fd_detach`), which
    /// writes the bytes.
    #[test]
    fn descriptor_io_without_the_table_lock() {
        let _g = serial();
        fresh_volume();
        let mut private = vfs::ScratchFds::new();
        let sfd = vfs::vfs_open(&mut private, b"/fat/LEND.TXT", vfs::O_WRONLY | vfs::O_CREAT | vfs::O_TRUNC);
        assert!(sfd >= 0);
        let mut t = vfs::ScratchFds::new();
        let fd = vfs::fd_adopt(&mut t, &mut private, sfd);
        assert_eq!(fd, 0, "adopted into the first free slot");
        assert!(!private.fds[sfd as usize].in_use, "moved, not copied");
        assert_eq!(private.desc_refs(sfd), 0);

        let (mut lone, desc) = vfs::fd_lend(&t, fd).expect("an open descriptor lends");
        assert_eq!(vfs::vfs_write(&mut lone, 0, b"hello".as_ptr(), 5), 5);
        assert_eq!(t.off(fd), 0, "nothing published before the settle");
        vfs::fd_settle(&mut t, fd, desc, &lone);
        vfs::fd_free(&mut lone, 0);
        assert_eq!(t.off(fd), 5);

        // A settle into a descriptor closed in between publishes nothing.
        let d = vfs::fd_dup(&mut t, fd);
        assert!(d >= 0);
        let (mut lone, desc) = vfs::fd_lend(&t, d).unwrap();
        assert_eq!(vfs::vfs_write(&mut lone, 0, b"!".as_ptr(), 1), 1);
        assert!(vfs::fd_detach(&mut t, d).is_none(), "fd still names the inode: no flush");
        vfs::fd_settle(&mut t, d, desc, &lone);
        vfs::fd_free(&mut lone, 0);
        assert_eq!(t.off(fd), 5, "the closed slot's offset went nowhere");
        {
            // FAT32 writes in place, so both writes are in the file
            // already, whichever descriptor closes last.
            use vfs::FileSystem;
            let key = fat32::FAT32_FS.key_for(b"lend.txt").unwrap();
            assert_eq!(fat32::FAT32_FS.stat(&key).ok().map(|st| st.size), Some(6));
        }

        let mut last = vfs::fd_detach(&mut t, fd).expect("the last descriptor hands back the flush");
        assert!(!t.fds[fd as usize].in_use);
        assert_eq!(vfs::vfs_close(&mut last, 0), 0);
        assert_eq!(on_disk(b"lend.txt"), b"hello!");
    }

    /// Two threads sharing ONE open file description (a dup)
    /// read a device-backed streaming file with the table's lock released
    /// (`fd_stream_transfer`); the description's position lock (Linux
    /// `f_pos_lock`) makes every record come out exactly once — no offset
    /// read twice, none skipped.
    ///
    /// **Canary.** `--features fd-pos-lock-canary` (no position lock): both
    /// threads lend the same offset and a record repeats.
    #[test]
    fn shared_description_never_repeats_an_offset() {
        let _g = serial();
        fresh_volume();
        const RECS: u16 = 2048;
        let data: Vec<u8> = (0..RECS).flat_map(|i| i.to_le_bytes()).collect();
        {
            let mut w = vfs::ScratchFds::new();
            let fd = vfs::vfs_open(&mut w, b"/fat/POS.BIN", vfs::O_WRONLY | vfs::O_CREAT | vfs::O_TRUNC);
            assert!(fd >= 0);
            assert_eq!(vfs::vfs_write(&mut w, fd, data.as_ptr(), data.len()), data.len() as i32);
            assert_eq!(vfs::vfs_close(&mut w, fd), 0);
        }
        let table = std::sync::Mutex::new(vfs::ScratchFds::new());
        let fd = vfs::vfs_open(&mut table.lock().unwrap(), b"/fat/POS.BIN", vfs::O_RDONLY);
        assert!(fd >= 0);
        assert!(vfs::fd_streams(&table.lock().unwrap(), fd), "a read-only FAT32 open streams");
        let d = vfs::fd_dup(&mut table.lock().unwrap(), fd);
        assert!(d >= 0);
        let with = |f: &mut dyn FnMut(&mut vfs::ScratchFds)| f(&mut table.lock().unwrap());
        let wref = &with;
        let mut all: Vec<u16> = std::thread::scope(|s| {
            let hs: Vec<_> = [fd, d].into_iter().map(|x| s.spawn(move || {
                let mut got = Vec::new();
                loop {
                    let mut b = [0u8; 2];
                    let n = vfs::fd_stream_transfer(wref, || (), x, false, b.as_mut_ptr(), 2);
                    if n <= 0 { break; }
                    assert_eq!(n, 2);
                    got.push(u16::from_le_bytes(b));
                }
                got
            })).collect();
            hs.into_iter().flat_map(|h| h.join().unwrap()).collect()
        });
        let n = all.len();
        all.sort_unstable();
        all.dedup();
        assert_eq!(all.len(), n, "a record was read twice: two transfers at one offset");
        assert_eq!(all, (0..RECS).collect::<Vec<_>>(), "every record exactly once");
        let mut t = table.lock().unwrap();
        assert_eq!(vfs::vfs_close(&mut t, d), 0);
        assert_eq!(vfs::vfs_close(&mut t, fd), 0);
    }

    /// The description is counted: each descriptor holds one reference,
    /// a close drops one, the description outlives every close but the last,
    /// and the last one frees it for reuse (a new open starts at offset 0).
    /// Opening, duplicating and closing in a loop leaks no description.
    #[test]
    fn an_open_file_description_is_reference_counted() {
        let _g = serial();
        fresh_volume();
        let mut t = vfs::ScratchFds::new();
        let fd = vfs::vfs_open(&mut t, b"/fat/REF.TXT", vfs::O_WRONLY | vfs::O_CREAT | vfs::O_TRUNC);
        assert_eq!(t.desc_refs(fd), 1);
        let d = vfs::fd_dup(&mut t, fd);
        assert_eq!((t.desc_refs(fd), t.desc_refs(d)), (2, 2));
        assert_eq!(vfs::vfs_write(&mut t, fd, b"xy".as_ptr(), 2), 2);
        assert_eq!(vfs::vfs_close(&mut t, fd), 0);
        assert_eq!(t.desc_refs(fd), 0, "the closed descriptor names nothing");
        assert_eq!(t.desc_refs(d), 1, "the other keeps the description");
        assert_eq!(t.off(d), 2, "and its offset");
        assert_eq!(vfs::vfs_write(&mut t, d, b"z".as_ptr(), 1), 1);
        assert_eq!(vfs::vfs_close(&mut t, d), 0);
        assert!(t.descs.iter().all(|x| x.refs == 0), "the last close frees it");
        assert_eq!(on_disk(b"ref.txt"), b"xyz");
        for _ in 0..64 {
            let a = vfs::vfs_open(&mut t, b"/fat/REF.TXT", vfs::O_RDONLY);
            let b = vfs::fd_dup(&mut t, a);
            assert!(a >= 0 && b >= 0, "a description leaked");
            assert_eq!(t.off(a), 0, "a reused description starts at offset 0");
            assert_eq!(vfs::vfs_close(&mut t, b), 0);
            assert_eq!(vfs::vfs_close(&mut t, a), 0);
        }
        assert!(t.descs.iter().all(|x| x.refs == 0));
    }

    /// **A flush that fails must be visible to the caller.**
    ///
    /// `vfs_close` is where a backend-backed inode is written out, and it
    /// dropped `write_all`'s `Result` with `let _ =`. A filesystem write that
    /// never reached the device was indistinguishable from one that did:
    /// `close()` returned 0 either way, so a ring-3 program that wrote a file
    /// and closed it cleanly had no way to learn its data was gone.
    ///
    /// `disk_write_fail_after(0)` fails the write at the device, which is the
    /// same shape as a dead SD card.
    #[test]
    fn a_write_whose_device_write_fails_reports_it() {
        let _g = serial();
        let _wt = crate::write_through();
        fresh_volume();
        let mut t = vfs::ScratchFds::new();

        let fd = vfs::vfs_open(
            &mut t, b"/fat/LOST.BIN",
            vfs::O_WRONLY | vfs::O_CREAT | vfs::O_TRUNC,
        );
        assert!(fd >= 0);
        // In place, write-through — the write itself meets the
        // device, so ITS answer reports the failure (a close is no longer a
        // flush; under write-back fsync reports it, `writeback` tests).
        disk_write_fail_after(0);
        let w = vfs::vfs_write(&mut t, fd, b"payload".as_ptr(), 7);
        disk_write_fail_clear();
        let _ = vfs::vfs_close(&mut t, fd);

        assert_eq!(w, -1, "a write that could not reach the device must not report success");
    }

    /// A failed flush still releases the descriptor. Reporting the error by
    /// leaking a slot out of a table of `SCRATCH_FDS` would trade data loss
    /// for a denial of service.
    #[test]
    fn a_failed_flush_still_frees_the_descriptor() {
        let _g = serial();
        fresh_volume();
        let mut t = vfs::ScratchFds::new();

        let fd = vfs::vfs_open(
            &mut t, b"/fat/LOST2.BIN",
            vfs::O_WRONLY | vfs::O_CREAT | vfs::O_TRUNC,
        );
        assert!(fd >= 0);
        assert_eq!(vfs::vfs_write(&mut t, fd, b"payload".as_ptr(), 7), 7);

        disk_write_fail_after(0);
        let _ = vfs::vfs_close(&mut t, fd);
        disk_write_fail_clear();

        assert!(vfs::fd_get(&t, fd).is_none(), "the slot must be free again");
        let again = vfs::vfs_open(&mut t, b"/fat/OK.BIN", vfs::O_WRONLY | vfs::O_CREAT);
        assert!(again >= 0, "a later open must still find a descriptor");
        assert_eq!(vfs::vfs_close(&mut t, again), 0);
    }

    /// **An append open that CANNOT load the existing file must refuse, not replace it.**
    ///
    /// `try_backend_open` answers `NO_IDX` when the file is absent, bigger than
    /// `MAX_FAT32_PROXY_BYTES`, or too big for the heap; only the first may fall through to the
    /// create path. The first cut fell through on all three, so a crash log grown past the 8 MiB
    /// proxy cap was replaced by an empty proxy and written back over.
    ///
    /// A directory entry claiming `MAX_FAT32_PROXY_BYTES + 1` reproduces it without an 8 MiB
    /// fixture: the cap is checked against that size before any allocation.
    #[test]
    fn an_append_open_of_a_large_file_opens_it_in_place_untouched() {
        let _g = serial();
        use vfs::FileSystem;

        let g = Geom::default();
        let mut img = build(&g);
        set_fat(&mut img, &g, 2, 0x0FFF_FFFF);
        set_fat(&mut img, &g, 3, 0x0FFF_FFFF);
        let huge = vfs::MAX_FAT32_PROXY_BYTES as u32 + 1;
        super::vfs_backend::put_dirent(&mut img, &g, 0, b"CRASH   LOG", 3, huge);
        super::swap_medium(img);
        assert_eq!(fat32::fat32_mount(), Ok(()), "the fixture must mount");
        vfs_once();

        let mut t = vfs::ScratchFds::new();
        let fd = vfs::vfs_open(
            &mut t, b"/fat/CRASH.LOG",
            vfs::O_WRONLY | vfs::O_CREAT | vfs::O_APPEND,
        );
        // No proxy load any more — the file opens in place,
        // whatever its size, and the open itself leaves it untouched.
        assert!(fd >= 0, "an append open of an existing file opens it in place");
        assert_eq!(vfs::vfs_close(&mut t, fd), 0);

        let key = fat32::FAT32_FS.key_for(b"crash.log").unwrap();
        assert_eq!(
            fat32::FAT32_FS.stat(&key).ok().unwrap().size, huge as u64,
            "the directory entry must be untouched by the refused open",
        );
    }

    /// A close with nothing to flush is still success.
    #[test]
    fn a_close_with_a_clean_inode_returns_zero() {
        let _g = serial();
        fresh_volume();
        let mut t = vfs::ScratchFds::new();

        append_record(&mut t, b"/fat/READ.ME", b"contents\n");
        let fd = vfs::vfs_open(&mut t, b"/fat/READ.ME", vfs::O_RDONLY);
        assert!(fd >= 0);
        assert_eq!(vfs::vfs_close(&mut t, fd), 0);
    }

    // ── `/fat/CRASH.LOG` rotation (`crates/fs/src/crash_log.rs`) ───────────
    //
    // The DECISION (`plan_rotation`) is pure and covered first. The MECHANISM
    // (`record_entry_with_cap`) runs against the real `vfs`/`fat32`, reusing
    // `fresh_volume`/`on_disk`/`serial` above and reading back through the FAT32 backend rather
    // than another `vfs_open`, so a bug that lost bytes cannot hide behind the proxy under test.
    //
    // `record_entry_with_cap` takes the cap as an argument so tests can use a few hundred bytes
    // instead of `CRASH_LOG_CAP` (64 KiB); `kernel/src/panic.rs` calls the fixed-cap
    // `record_entry`.

    /// Pure decision, no fixture: comfortably under the cap.
    #[test]
    fn plan_below_cap_appends() {
        assert_eq!(crash_log::plan_rotation(50, 10, 100), crash_log::RotationPlan::Append);
    }

    /// Pure decision, companion to the boundary test below: landing EXACTLY
    /// on the cap still fits. Without this, a `>=` vs `>` slip in
    /// `plan_rotation` would rotate one entry too early and nothing here
    /// would catch it.
    #[test]
    fn plan_entry_fits_exactly_at_cap_appends() {
        assert_eq!(crash_log::plan_rotation(90, 10, 100), crash_log::RotationPlan::Append);
    }

    /// Pure decision: the log has ALREADY reached the cap, so even a
    /// minimal entry cannot fit — the boundary between "still room" and "no
    /// room" tested at the point itself, not comfortably past it.
    #[test]
    fn plan_already_at_cap_boundary_rotates() {
        assert_eq!(crash_log::plan_rotation(100, 1, 100), crash_log::RotationPlan::Rotate);
    }

    /// Pure decision: there IS room left, just not enough for this entry —
    /// distinct from the boundary case above (`current < cap`, not `==`).
    #[test]
    fn plan_entry_longer_than_remaining_space_rotates() {
        assert_eq!(crash_log::plan_rotation(95, 10, 100), crash_log::RotationPlan::Rotate);
    }

    /// Below the cap, `record_entry_with_cap` must not rotate at all: no
    /// `/fat/CRASH.OLD` appears, and `/fat/CRASH.LOG` holds both entries in
    /// order. The regression guard for everything below it — if this ever
    /// rotates on every call, so would the panic handler on every panic.
    #[test]
    fn record_below_cap_appends_without_rotating() {
        let _g = serial();
        fresh_volume();
        let mut t = vfs::ScratchFds::new();

        let a = crash_log::record_entry_with_cap(&mut t, b"PANIC A\n", 100);
        assert_eq!(a, crash_log::RecordOutcome {
            write: crash_log::WriteResult::Written, rotated: false, old_copy_ok: true,
        });
        let b = crash_log::record_entry_with_cap(&mut t, b"PANIC B\n", 100);
        assert_eq!(b, crash_log::RecordOutcome {
            write: crash_log::WriteResult::Written, rotated: false, old_copy_ok: true,
        });

        assert_eq!(on_disk(b"crash.log"), b"PANIC A\nPANIC B\n");
        assert!(
            fat32::FAT32_FS.key_for(b"crash.old").and_then(|k| fat32::FAT32_FS.stat(&k).ok()).is_none(),
            "no rotation happened, so /fat/CRASH.OLD must not exist",
        );
    }

    /// Past the cap, `record_entry_with_cap` rotates for real: the OLD
    /// content lands whole in `/fat/CRASH.OLD`, and `/fat/CRASH.LOG` ends up
    /// holding ONLY the new entry (not old+new — a rotation that forgot to
    /// truncate would still "work" by this test's earlier assertions alone).
    #[test]
    fn record_past_cap_rotates_old_content_into_crash_old() {
        let _g = serial();
        fresh_volume();
        let mut t = vfs::ScratchFds::new();

        // Pre-seed CRASH.LOG directly through the backend — an independent
        // setup path from `record_entry_with_cap` under test, so a bug in
        // ONE cannot make the other look correct by symmetry.
        let old_content = b"OLD ENTRY ONE\nOLD ENTRY TWO\n";
        assert_eq!(
            fat32::FAT32_FS.write_all(
                &fat32::FAT32_FS.key_for(b"crash.log").unwrap(), old_content,
            ),
            Ok(()),
        );

        let new_entry = b"NEW PANIC AFTER ROTATION\n";
        // cap = old_content.len() + 1: the smallest cap that FORCES rotation
        // for any non-empty new entry, without hand-computing an unrelated
        // number.
        let cap = old_content.len() + 1;
        let outcome = crash_log::record_entry_with_cap(&mut t, new_entry, cap);

        assert_eq!(outcome, crash_log::RecordOutcome {
            write: crash_log::WriteResult::Written, rotated: true, old_copy_ok: true,
        });
        assert_eq!(
            on_disk(b"crash.log"), new_entry,
            "CRASH.LOG must hold ONLY the new entry after rotation, not old+new",
        );
        assert_eq!(
            on_disk(b"crash.old"), old_content,
            "CRASH.OLD must hold exactly what CRASH.LOG held before rotation",
        );
        assert!(
            fat32::FAT32_FS.key_for(b"azrepl.tmp").and_then(|k| fat32::FAT32_FS.stat(&k).ok()).is_none(),
            "the rotated log goes through the atomic replace, which leaves no temp file",
        );
    }

    /// **The ordering property the whole policy exists for.** The root directory is filled AND the
    /// volume left with a single free cluster, so creating `/fat/CRASH.OLD` (a NEW name) cannot
    /// succeed: its dirent needs a directory extension the volume has no cluster for.
    /// `/fat/CRASH.LOG`, an EXISTING entry rewritten in place, needs no free directory slot. A real
    /// failure mode (a full volume), not a write-failure injection that would also fail the write
    /// this test needs to succeed.
    ///
    /// A full root ALONE is not a failure: the whole-file write extends the root's chain like
    /// `dir_insert`. The one free cluster is also what the copy's failed create must hand back: the
    /// new entry's own write takes it.
    #[test]
    fn record_rotation_copy_failure_still_writes_the_new_entry() {
        let _g = serial();
        fresh_volume();
        let mut t = vfs::ScratchFds::new();

        let old_content = b"OLD CONTENT THAT MUST NOT BLOCK THE NEW ENTRY\n";
        assert_eq!(
            fat32::FAT32_FS.write_all(
                &fat32::FAT32_FS.key_for(b"crash.log").unwrap(), old_content,
            ),
            Ok(()),
        );

        // Fill the rest of the (16-entry, 1-cluster) root directory so no
        // slot remains for a brand new name like CRASH.OLD. CRASH.LOG
        // already used one of the 16 above.
        for i in 0..15u8 {
            let name83 = junk_name83(i);
            assert_eq!(
                crate::root_io::write_file(&name83, b""), Ok(()),
                "fixture setup: junk file {} must be creatable", i,
            );
        }
        assert!(
            fat32::FAT32_FS.key_for(b"crash.old").and_then(|k| fat32::FAT32_FS.stat(&k).ok()).is_none(),
            "fixture check: CRASH.OLD must not exist before the call under test",
        );
        // One free cluster left: enough for either file's data, not for the
        // copy's data AND a root extension.
        let mut taken = Vec::new();
        while let Ok(c) = fat32::fat32_alloc_cluster() { taken.push(c); }
        fat32::fat32_free_chain(taken.pop().expect("fixture: the volume had free clusters")).expect("fixture: the free lands");

        let new_entry = b"THE PANIC THAT JUST HAPPENED\n";
        let cap = old_content.len() + 1;
        let outcome = crash_log::record_entry_with_cap(&mut t, new_entry, cap);

        assert_eq!(
            outcome.write, crash_log::WriteResult::Written,
            "the new entry must be written even though the CRASH.OLD copy failed",
        );
        assert!(outcome.rotated, "a cap this small must still choose to rotate");
        assert!(
            !outcome.old_copy_ok,
            "the volume has no room for CRASH.OLD's entry, so the copy must \
             be reported as failed, not silently skipped",
        );
        assert_eq!(
            on_disk(b"crash.log"), new_entry,
            "losing CRASH.OLD must not cost the entry that explains the panic",
        );
    }

    /// 8.3 name `"JNK{i:02}   TXT"`-shaped, for filling directory slots with
    /// files whose content does not matter.
    fn junk_name83(i: u8) -> [u8; 11] {
        let mut name = [b' '; 11];
        name[0] = b'J';
        name[1] = b'N';
        name[2] = b'K';
        name[3] = b'0' + (i / 10);
        name[4] = b'0' + (i % 10);
        name[8] = b'T';
        name[9] = b'X';
        name[10] = b'T';
        name
    }

    // ── `FileSystem::read_at`/`write_at` on the REAL Fat32Fs ──
    //
    // The property that matters is not "the bytes round-trip" (`read_all`/
    // `write_all` already prove that) — it is that `read_at`/`write_at` do
    // NOT go through the whole-file proxy at all. These tests exercise
    // `fat32::Fat32Fs` directly, the same value `vfs.rs` would hold behind
    // `dyn FileSystem`, through the trait so a signature mismatch would be
    // a compile error here, not just in `vfs.rs`.

    fn created(name: &[u8]) -> vfs::InodeKey {
        use vfs::FileSystem;
        let key = fat32::FAT32_FS.key_for(name).unwrap();
        assert_eq!(fat32::FAT32_FS.create(&key), Ok(()));
        key
    }

    /// `read_at` reads back
    /// exactly what `write_at` wrote — the ordinary case, stated as a baseline
    /// before the offset/hole cases below.
    #[test]
    fn fat32fs_write_read_roundtrip() {
        let _g = serial();
        fresh_volume();
        use vfs::FileSystem;

        let key = fat32::FAT32_FS.key_for(b"stream.txt").unwrap();
        assert_eq!(fat32::FAT32_FS.write_at(&key, 0, b"hello world"), Err(vfs::FsErr::Stale));
        let key = created(b"stream.txt");
        assert_eq!(fat32::FAT32_FS.write_at(&key, 0, b"hello world"), Ok(11));

        let mut buf = [0u8; 32];
        let n = fat32::FAT32_FS.read_at(&key, 0, &mut buf).unwrap();
        assert_eq!(&buf[..n], b"hello world");
    }

    /// `read_at` at a non-zero offset returns the bytes FROM THAT OFFSET,
    /// not the first `dst.len()` bytes of the file. A `read_all`-shaped bug
    /// (ignoring the offset and always reading from 0) would pass the
    /// previous test and fail this one.
    #[test]
    fn fat32fs_read_at_offset_skips_the_leading_bytes() {
        let _g = serial();
        fresh_volume();
        use vfs::FileSystem;

        let key = created(b"seek.txt");
        assert_eq!(fat32::FAT32_FS.write_at(&key, 0, b"0123456789"), Ok(10));

        let mut buf = [0u8; 4];
        let n = fat32::FAT32_FS.read_at(&key, 6, &mut buf).unwrap();
        assert_eq!(&buf[..n], b"6789", "must start at byte 6, not byte 0");
    }

    /// `write_at` past the current end of file must not require (or
    /// silently skip) the file-level API's own hole-zeroing — the same
    /// property `write_path::a_seek_past_eof_hole_reads_as_zero_...` proves
    /// for `fat32_write` directly, checked again here at the trait seam so
    /// a future `read_at`/`write_at` reimplementation cannot regress it by
    /// bypassing `fat32_seek`/`fat32_write`.
    #[test]
    fn fat32fs_write_at_past_eof_leaves_a_zero_hole() {
        let _g = serial();
        fresh_volume();
        use vfs::FileSystem;

        let key = created(b"hole.txt");
        assert_eq!(fat32::FAT32_FS.write_at(&key, 0, b"AB"), Ok(2));
        assert_eq!(fat32::FAT32_FS.write_at(&key, 10, b"Z"), Ok(1));

        let mut buf = [0u8; 11];
        let n = fat32::FAT32_FS.read_at(&key, 0, &mut buf).unwrap();
        assert_eq!(n, 11, "size must now be offset(10) + len(1)");
        assert_eq!(&buf[..2], b"AB");
        assert_eq!(&buf[2..10], &[0u8; 8], "the hole must read as zero");
        assert_eq!(&buf[10..11], b"Z");
    }

    /// `read_at` past the end of file returns 0, not a short read of
    /// garbage — the proof that a caller can use it as an EOF test the way
    /// it already uses `fat32_read`'s `Ok(0)`.
    #[test]
    fn fat32fs_read_at_past_eof_returns_zero() {
        let _g = serial();
        fresh_volume();
        use vfs::FileSystem;

        let key = created(b"short.txt");
        assert_eq!(fat32::FAT32_FS.write_at(&key, 0, b"hi"), Ok(2));

        let mut buf = [0u8; 8];
        assert_eq!(fat32::FAT32_FS.read_at(&key, 100, &mut buf).unwrap(), 0);
    }

    /// `write_at` streams: it must not cost a whole-file-sized allocation
    /// the way `try_backend_open`/`write_all` do. Not directly measurable
    /// from a host test (no heap instrumentation here), so this instead
    /// pins the OBSERVABLE consequence — a multi-record append built out of
    /// several small `write_at` calls lands the same bytes a single
    /// `write_all` of the concatenation would — which is what a caller
    /// migrating off `write_all` needs to be true.
    #[test]
    fn fat32fs_write_at_sequential_appends_match_one_whole_file_write() {
        let _g = serial();
        fresh_volume();
        use vfs::FileSystem;

        let key = created(b"append.txt");
        let mut off = 0u64;
        for chunk in [&b"AAAA"[..], &b"BB"[..], &b"CCCCCC"[..]] {
            let n = fat32::FAT32_FS.write_at(&key, off, chunk).unwrap();
            off += n as u64;
        }

        let mut buf = [0u8; 16];
        let n = fat32::FAT32_FS.read_at(&key, 0, &mut buf).unwrap();
        assert_eq!(&buf[..n], b"AAAABBCCCCCC");
    }
}

/// io_ring `OP_FSYNC` asks the backend that holds the file for a flush
/// ticket (`kernel/src/boot/seams.rs`, `fsync_request`): FAT32 answers
/// one, since its fsync is the volume's flush; tmpfs has no ticketed flush,
/// so the seam syncs its file synchronously instead of handing out a FAT32
/// ticket that says nothing about it.
///
/// **Canary.** Make the trait's default `flush_request` answer FAT32's
/// ticket, as the old seam did for every descriptor: the tmpfs assertion
/// fails.
#[cfg(test)]
mod fsync_tickets {
    use super::{fat32, serial, tmpfs, vfs};
    use vfs::FileSystem as _;

    #[test]
    fn only_a_backend_with_a_ticketed_flush_answers_a_ticket() {
        let _g = serial();
        assert_eq!(tmpfs::TMPFS_TMP.flush_request(), None, "tmpfs has no ticketed flush");
        let t = vfs::FAT32_FS.flush_request().expect("FAT32 answers its volume flush ticket");
        assert!(t >= 1);
        // No flusher task on the host: the flush ran inline.
        assert!(fat32::fat32_flush_done(t).is_some());
    }
}

/// `FileSystem::read_at`/`write_at` for `TmpFs`.
///
/// tmpfs is already RAM-resident, so "streaming" buys it nothing in cost —
/// what these tests pin is that the SAME trait signature FAT32 streams
/// through behaves correctly for tmpfs too: offset reads/writes, holes
/// zero-filled the same way, and growth without corrupting what was there.
/// Runs against the real `tmpfs_read_at`/`tmpfs_write_at`, pulled via
/// `#[path]` like `fat32`/`vfs` above.
#[cfg(test)]
mod tmpfs_streaming {
    use super::{serial, tmpfs, tmpfs_h, vfs};
    use vfs::FileSystem as _;

    fn key(name: &[u8]) -> vfs::InodeKey {
        tmpfs_h::make(name)
    }

    #[test]
    fn write_at_then_read_at_round_trips() {
        let _g = serial();
        let k = key(b"a");
        assert_eq!(tmpfs::TMPFS_TMP.write_at(&k, 0, b"hello"), Ok(5));
        let mut buf = [0u8; 8];
        let n = tmpfs::TMPFS_TMP.read_at(&k, 0, &mut buf).unwrap();
        assert_eq!(&buf[..n], b"hello");
        let _ = tmpfs_h::unlink(b"a");
    }

    #[test]
    fn read_at_offset_skips_leading_bytes() {
        let _g = serial();
        let k = key(b"b");
        tmpfs::TMPFS_TMP.write_at(&k, 0, b"0123456789").unwrap();
        let mut buf = [0u8; 4];
        let n = tmpfs::TMPFS_TMP.read_at(&k, 6, &mut buf).unwrap();
        assert_eq!(&buf[..n], b"6789");
        let _ = tmpfs_h::unlink(b"b");
    }

    #[test]
    fn write_at_past_eof_leaves_a_zero_hole() {
        let _g = serial();
        let k = key(b"c");
        tmpfs::TMPFS_TMP.write_at(&k, 0, b"AB").unwrap();
        tmpfs::TMPFS_TMP.write_at(&k, 10, b"Z").unwrap();
        let mut buf = [0u8; 11];
        let n = tmpfs::TMPFS_TMP.read_at(&k, 0, &mut buf).unwrap();
        assert_eq!(n, 11);
        assert_eq!(&buf[..2], b"AB");
        assert_eq!(&buf[2..10], &[0u8; 8], "the hole must read as zero");
        assert_eq!(&buf[10..11], b"Z");
        let _ = tmpfs_h::unlink(b"c");
    }

    #[test]
    fn write_at_inside_existing_bounds_overwrites_without_disturbing_the_rest() {
        let _g = serial();
        let k = key(b"d");
        tmpfs::TMPFS_TMP.write_at(&k, 0, b"AAAAAAAAAA").unwrap();
        tmpfs::TMPFS_TMP.write_at(&k, 3, b"XX").unwrap();
        let mut buf = [0u8; 10];
        let n = tmpfs::TMPFS_TMP.read_at(&k, 0, &mut buf).unwrap();
        assert_eq!(&buf[..n], b"AAAXXAAAAA");
        let _ = tmpfs_h::unlink(b"d");
    }

    #[test]
    fn read_at_past_eof_returns_zero() {
        let _g = serial();
        let k = key(b"e");
        tmpfs::TMPFS_TMP.write_at(&k, 0, b"hi").unwrap();
        let mut buf = [0u8; 8];
        assert_eq!(tmpfs::TMPFS_TMP.read_at(&k, 100, &mut buf).unwrap(), 0);
        let _ = tmpfs_h::unlink(b"e");
    }
}

/// U09-1 — every `create + unlink` cycle on `/` must give its inode back.
///
/// `MAX_FILES = 128` is machine-wide (`vfs::MAX_FILES`), and ring 3 reaches
/// this path through `sys_open(O_CREAT)` on any name outside `/fat` plus
/// `sys_unlink` — so `MAX_FILES + 1` cycles of it either exhaust the pool
/// (a leak) or all succeed.
#[cfg(test)]
mod inode_leak {
    use super::vfs;

    fn unlink(path: &[u8]) -> i64 {
        match vfs::vfs_unlink(path) { Ok(()) => 0, Err(_) => -1 }
    }

    #[test]
    fn create_unlink_cycles_beyond_max_files_still_open() {
        let _g = super::serial();
        super::vfs_root_once();

        let mut t = vfs::ScratchFds::new();
        for i in 0..(vfs::MAX_FILES + 1) {
            let path = format!("/probe{i}").into_bytes();
            let fd = vfs::vfs_open(&mut t, &path, vfs::O_WRONLY | vfs::O_CREAT);
            assert!(
                fd >= 0,
                "cycle {i}: create must succeed — a leaked inode from an \
                 earlier cycle exhausted the {}-slot pool",
                vfs::MAX_FILES,
            );
            assert_eq!(vfs::vfs_close(&mut t, fd), 0, "cycle {i}: close must succeed");
            assert_eq!(unlink(&path), 0, "cycle {i}: unlink must succeed");
        }
    }

    /// The other ordering: unlink while an fd from BEFORE the unlink is still
    /// open, close it after. The inode is freed by the later `fd_free`.
    #[test]
    fn unlink_before_close_still_frees_on_close() {
        let _g = super::serial();
        super::vfs_root_once();

        let mut t = vfs::ScratchFds::new();
        for i in 0..(vfs::MAX_FILES + 1) {
            let path = format!("/probeb{i}").into_bytes();
            let fd = vfs::vfs_open(&mut t, &path, vfs::O_WRONLY | vfs::O_CREAT);
            assert!(
                fd >= 0,
                "cycle {i}: create must succeed — a leaked inode from an \
                 earlier cycle exhausted the {}-slot pool",
                vfs::MAX_FILES,
            );
            assert_eq!(unlink(&path), 0, "cycle {i}: unlink-before-close must succeed");
            assert_eq!(vfs::vfs_close(&mut t, fd), 0, "cycle {i}: close-after-unlink must succeed");
        }
    }
}

/// **The signed topology files must be reachable by the names a loader opens.**
///
/// `crates/fs/src/fat32.rs` matches short 8.3 names only. `crates/core/topology` once documented
/// its files as `CAPS.TOML(.SIG)` / `SCHED.TOML(.SIG)`: all four fail 8.3 (a four-letter extension,
/// two dots), and `mcopy` stores them under generated short names (`CAPS~1.TOM`, ...) that nothing
/// would look up, a silent "file not found" the day a real loader was wired.
///
/// The volume is built by the SAME tools and `mkfs.fat` command line as the Makefile's disk
/// recipes, not by `image::build`: the property is about what real tools write. A missing tool
/// FAILS the test rather than skipping it, since a skipped row reads as green.
#[cfg(test)]
mod topology_paths_on_a_real_volume {
    use super::{fat32, serial, topology_paths as tp, vfs};
    use std::path::PathBuf;
    use std::process::Command;

    fn tool(name: &str) -> PathBuf {
        let path = std::env::var_os("PATH").unwrap_or_default();
        for dir in std::env::split_paths(&path) {
            let p = dir.join(name);
            if p.is_file() { return p; }
        }
        panic!("`{name}` not found: this test needs real mtools/dosfstools \
                (the same ones the Makefile's disk recipes use), and does not \
                skip without them");
    }

    fn run(cmd: &mut Command) {
        let out = cmd.output().unwrap_or_else(|e| panic!("{cmd:?}: {e}"));
        assert!(out.status.success(), "{cmd:?} failed: {}",
                String::from_utf8_lossy(&out.stderr));
    }

    /// A FAT32 volume made by `mkfs.fat` with `files` written by `mcopy`
    /// under exactly the given names (the name mcopy is TOLD, i.e. what an
    /// operator or a Makefile recipe would type).
    fn mtools_volume(files: &[(&str, &[u8])]) -> Vec<u8> {
        let dir = std::env::temp_dir().join(format!(
            "azos-fs-tests-topo-{}-{:?}", std::process::id(), std::thread::current().id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let img = dir.join("vol.img");
        // Makefile: `mkfs.fat -F 32 -n "ROBTOS" $@ 32768`; `-C` creates the
        // file the recipe gets from its preceding `dd`.
        run(Command::new(tool("mkfs.fat"))
            .args(["-C", "-F", "32", "-n", "ROBTOS"]).arg(&img).arg("32768"));
        for (i, (name, bytes)) in files.iter().enumerate() {
            let src = dir.join(format!("src{i}"));
            std::fs::write(&src, bytes).unwrap();
            run(Command::new(tool("mcopy")).arg("-i").arg(&img).arg(&src)
                .arg(format!("::{name}")));
        }
        let v = std::fs::read(&img).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        v
    }

    fn mount(img: Vec<u8>) {
        super::swap_medium(img);
        assert_eq!(fat32::fat32_mount(), Ok(()),
                   "a volume made by mkfs.fat -F 32 must mount");
        super::vfs_open_close::vfs_once();
    }

    /// `vfs_open` + `vfs_read` + `vfs_close`, O_RDONLY — the sequence
    /// `kernel/src/boot/config_auth.rs` uses for `/fat/CONFIG.INI` and `/fat/CONFIG.SIG`.
    /// `None` when the open fails.
    fn load(path: &[u8]) -> Option<Vec<u8>> {
        let mut t = vfs::ScratchFds::new();
        let fd = vfs::vfs_open(&mut t, path, vfs::O_RDONLY);
        if fd < 0 { return None; }
        let mut buf = vec![0u8; 4096];
        let n = vfs::vfs_read(&mut t, fd, buf.as_mut_ptr(), buf.len());
        vfs::vfs_close(&mut t, fd);
        assert!(n >= 0, "read of an opened file failed: {}", String::from_utf8_lossy(path));
        buf.truncate(n as usize);
        Some(buf)
    }

    /// The name mcopy must be told for a VFS path: the part after `/fat/`.
    fn on_volume(path: &'static [u8]) -> &'static str {
        core::str::from_utf8(path.strip_prefix(b"/fat/").expect("a /fat/ path")).unwrap()
    }

    fn short_names() -> Vec<String> {
        let mut v = Vec::new();
        fat32::fat32_ls_root(|n, _, _| v.push(String::from_utf8_lossy(n).into_owned()));
        v
    }

    /// Every constant opens and reads back the bytes mcopy wrote — distinct
    /// payloads, so a lookup that resolved to the wrong entry cannot pass.
    #[test]
    fn every_topology_path_opens_on_a_volume_mtools_wrote() {
        let _g = serial();
        let caps: &[u8]      = b"[[task]]\nname = \"autorun\"\n";
        let caps_sig: &[u8]  = &[0xC5; 64];
        let sched: &[u8]     = b"[[class]]\nname = \"best_effort\"\n";
        let sched_sig: &[u8] = &[0x5E; 64];
        mount(mtools_volume(&[
            (on_volume(tp::CAPS_TOML_PATH), caps),
            (on_volume(tp::CAPS_SIG_PATH), caps_sig),
            (on_volume(tp::SCHED_TOML_PATH), sched),
            (on_volume(tp::SCHED_SIG_PATH), sched_sig),
        ]));
        for (path, want) in [(tp::CAPS_TOML_PATH, caps), (tp::CAPS_SIG_PATH, caps_sig),
                             (tp::SCHED_TOML_PATH, sched), (tp::SCHED_SIG_PATH, sched_sig)] {
            let got = load(path).unwrap_or_else(|| panic!(
                "{} is not reachable on a volume mtools wrote it to; the root \
                 holds {:?}", String::from_utf8_lossy(path), short_names()));
            assert_eq!(got, want, "{} read back other bytes", String::from_utf8_lossy(path));
        }
    }

    /// **Control: the old names really are unreachable, and not because the
    /// files are missing.** The files ARE on the volume — the root listing
    /// shows the short names mtools generated for them — yet the names a
    /// human wrote do not open. Without the listing, a failed open could not
    /// tell "unreachable name" from "absent file", and this control would
    /// pass on an empty volume.
    #[test]
    fn the_two_dot_and_four_letter_names_are_on_disk_but_unreachable() {
        let _g = serial();
        let old = ["CAPS.TOML", "CAPS.TOML.SIG", "SCHED.TOML", "SCHED.TOML.SIG"];
        let files: Vec<(&str, &[u8])> = old.iter().map(|n| (*n, &b"x"[..])).collect();
        mount(mtools_volume(&files));

        let listed = short_names();
        assert_eq!(listed.len(), old.len(), "all four files are on the volume: {listed:?}");
        for n in &old {
            assert!(!listed.iter().any(|l| l == n),
                    "{n} was stored under its own name — the premise of this row changed \
                     (mtools no longer mangles it, or the driver learned LFN): {listed:?}");
            let path = format!("/fat/{n}");
            assert!(load(path.as_bytes()).is_none(),
                    "{path} opened; the FAT32 driver resolved a non-8.3 name");
        }
    }

    /// The inference service's files open by the names it uses, on a volume the
    /// Makefile's tools wrote: the policy file by the constant it passes to the
    /// open syscall (minus the NUL), and the behavior loop's bundle by the name
    /// `mk/images.mk` copies it under (the service finds bundles by their
    /// extension, so the name is the recipe's, and an 8.3 one).
    #[test]
    fn inference_service_files_open_by_their_names() {
        let _g = serial();
        let bundle: &[u8] = &[0x57; 884];
        let policy: &[u8] = b"GGUF-policy-bytes";
        let strip = |p: &'static [u8]| p.strip_suffix(b"\0").expect("a NUL-terminated path");
        let pp = strip(super::infsrv_paths::POLICY_PATH);
        let bp: &[u8] = b"/fat/BEHAVIOR.MBL";
        mount(mtools_volume(&[(on_volume(pp), policy), (on_volume(bp), bundle)]));
        for (path, want) in [(pp, policy), (bp, bundle)] {
            let got = load(path).unwrap_or_else(|| panic!(
                "{} is not reachable on a volume mtools wrote it to; the root \
                 holds {:?}", String::from_utf8_lossy(path), short_names()));
            assert_eq!(got, want, "{} read back other bytes", String::from_utf8_lossy(path));
        }
    }
}

/// Durability under a volatile device write cache.
///
/// The shim's `disk_writeback()` makes a write durable only once a
/// successful `blkdev::flush` follows it, and `disk_durable_image()` is what
/// a power cut leaves. Each test "reboots" onto that image and reads back
/// through a fresh mount, so what is asserted is the medium, not the
/// in-memory state of the volume that wrote it.
#[cfg(test)]
mod durability {
    use super::{fat32, image::*, serial, swap_medium};
    use fs_test_drivers::{
        disk_durable_image, disk_events, disk_flush_mode, disk_writeback,
        DiskEvent, FlushMode,
    };

    const PATH: &[u8] = b"/REC.LOG";
    const RECORD: &[u8] = b"SAFETY_ESTOP action=2 detail=0 .";

    fn fresh() {
        let g = Geom::default();
        let mut img = build(&g);
        set_fat(&mut img, &g, 2, 0x0FFF_FFFF);
        swap_medium(img);
        assert_eq!(fat32::fat32_mount(), Ok(()), "the fixture must mount");
    }

    fn create() -> fat32::Fat32File {
        fat32::fat32_open(
            fat32::Volume::assume_mounted(), PATH,
            fat32::open_flags::CREATE | fat32::open_flags::WRITE,
        ).expect("the root has room for one file")
    }

    /// Cut the power, boot onto what was durable, and read `path` back.
    /// `None` when the file does not exist on that medium.
    fn after_power_cut(path: &[u8]) -> Option<Vec<u8>> {
        swap_medium(disk_durable_image());
        assert_eq!(fat32::fat32_mount(), Ok(()), "the durable image must mount");
        let f = fat32::fat32_open(
            fat32::Volume::assume_mounted(), path, fat32::open_flags::READ,
        ).ok()?;
        let (_, size) = fat32::fat32_file_stat(f).expect("an open handle has a size");
        let mut buf = vec![0u8; size as usize];
        let n = if size == 0 { 0 } else { fat32::fat32_read(f, &mut buf).expect("read") };
        let _ = fat32::fat32_close(f);
        buf.truncate(n);
        Some(buf)
    }

    /// The control: without an fsync the cut loses the file, so the model
    /// really does drop unflushed writes and the tests below can fail.
    #[test]
    fn an_append_without_fsync_does_not_survive_a_power_cut() {
        let _g = serial();
        fresh();
        disk_writeback();
        let f = create();
        assert_eq!(fat32::fat32_write(f, RECORD), Ok(RECORD.len()));
        assert_eq!(after_power_cut(PATH), None);
    }

    #[test]
    fn an_fsynced_append_survives_a_power_cut() {
        let _g = serial();
        fresh();
        disk_writeback();
        let f = create();
        assert_eq!(fat32::fat32_write(f, RECORD), Ok(RECORD.len()));
        assert_eq!(fat32::fat32_fsync(f), Ok(()));
        assert_eq!(after_power_cut(PATH).as_deref(), Some(RECORD));
    }

    /// The order inside `fsync`: a flush BEFORE the directory entry (so the
    /// entry never exposes data the medium does not hold yet) and one after
    /// it (the durability point). A power-cut test cannot see the first one
    /// under this model, which never reorders writes, so the sequence is
    /// asserted directly.
    #[test]
    fn fsync_flushes_before_the_directory_entry_and_after_it() {
        let _g = serial();
        let _wt = crate::write_through();
        fresh();
        let f = create();
        assert_eq!(fat32::fat32_write(f, RECORD), Ok(RECORD.len()));
        let _ = disk_events();
        assert_eq!(fat32::fat32_fsync(f), Ok(()));
        let root = cluster_sector(&Geom::default(), 2) as u64;
        assert_eq!(
            disk_events(),
            vec![DiskEvent::Flush, DiskEvent::Write(root), DiskEvent::Flush],
        );
    }

    /// A device that cannot flush: the entry is still written (on a
    /// write-through medium that is all there is), `fsync` says so, and the
    /// handle stays dirty so the next `fsync` does not answer `Ok`.
    #[test]
    fn fsync_on_a_device_that_cannot_flush_writes_the_entry_and_says_so() {
        let _g = serial();
        fresh();
        disk_flush_mode(FlushMode::Unsupported);
        let f = create();
        assert_eq!(fat32::fat32_write(f, RECORD), Ok(RECORD.len()));
        assert_eq!(fat32::fat32_fsync(f), Err(fat32::FsError::Unsupported));
        assert_eq!(fat32::fat32_fsync(f), Err(fat32::FsError::Unsupported));
        assert_eq!(after_power_cut(PATH).as_deref(), Some(RECORD));
    }

    /// The device may have lost what the failed flush was for, so one that passes later claims nothing.
    #[test]
    fn failed_flush_outlives_the_retry() {
        let _g = serial();
        fresh();
        disk_writeback();
        disk_flush_mode(FlushMode::Io);
        let f = create();
        assert_eq!(fat32::fat32_write(f, RECORD), Ok(RECORD.len()));
        assert_eq!(fat32::fat32_fsync(f), Err(fat32::FsError::Io));
        disk_flush_mode(FlushMode::Ok);
        assert_eq!(fat32::fat32_fsync(f), Err(fat32::FsError::Io));
        assert_eq!(after_power_cut(PATH), None);
    }

    #[test]
    fn sync_returns_the_device_answer() {
        let _g = serial();
        fresh();
        disk_flush_mode(FlushMode::Unsupported);
        assert_eq!(fat32::fat32_sync_checked(), Err(fat32::FsError::Unsupported));
        disk_flush_mode(FlushMode::Io);
        assert_eq!(fat32::fat32_sync_checked(), Err(fat32::FsError::Io));
        assert_eq!(fat32::fat32_sync(), Err(()));
        fresh();
        let _ = disk_events();
        assert_eq!(fat32::fat32_sync_checked(), Ok(()));
        assert_eq!(disk_events().last(), Some(&DiskEvent::Flush));
    }

    /// `write_file_at_in` is what `vfs_close` (CRASH.LOG, BOOTMETA) reports.
    #[test]
    fn a_whole_file_write_is_durable_when_it_returns() {
        let _g = serial();
        fresh();
        disk_writeback();
        let mut name83 = [b' '; 11];
        name83[0..3].copy_from_slice(b"REC");
        name83[8..11].copy_from_slice(b"LOG");
        assert_eq!(crate::root_io::write_file(&name83, RECORD), Ok(()));
        assert_eq!(after_power_cut(PATH).as_deref(), Some(RECORD));
    }
}

/// Power cuts INSIDE the journaled operations, against a device cache that
/// may persist its pending writes in any order.
///
/// `durability` above cuts only at "everything up to the last flush", which
/// never reorders, so it cannot see a missing ordering barrier. Here each operation's write/flush log (the shim's
/// `disk_take_log`) is replayed onto the pre-operation image as EVERY state
/// a cut may leave: all writes before flush `k`, plus every subset of the
/// writes between flush `k` and flush `k + 1`. Each state is mounted — which
/// runs the real `fat32_journal_recover` — and must then hold one of the
/// operation's legal outcomes, with a structurally sound chain behind every
/// dirent and no journal record left behind.
///
/// Files span several one-sector clusters, so a read follows FAT links and
/// a chain the FAT calls free cannot pass by reading its first cluster.
#[cfg(test)]
mod power_cut {
    use super::{fat32, image::*, serial, swap_medium};
    use fs_test_drivers::{disk_durable_image, disk_events, disk_take_log, DiskEvent, LogEntry};

    const OLD: usize = 1400; // 3 clusters
    const NEW: usize = 900;  // 2 clusters
    const EOC_MIN: u32 = 0x0FFF_FFF8;

    fn pattern(len: usize, seed: u8) -> Vec<u8> {
        (0..len).map(|i| seed.wrapping_add((i % 251) as u8)).collect()
    }

    fn name(base: &[u8], ext: &[u8]) -> [u8; 11] {
        let mut n = [b' '; 11];
        n[..base.len()].copy_from_slice(base);
        n[8..8 + ext.len()].copy_from_slice(ext);
        n
    }

    fn remount(img: Vec<u8>) {
        swap_medium(img);
        for s in 0..Geom::default().total_sectors as u32 { fat32::fat32_cache_invalidate(s); }
        assert_eq!(fat32::fat32_mount(), Ok(()), "a power-cut image must mount");
    }

    fn fresh_image() -> Vec<u8> {
        let g = Geom::default();
        let mut img = build(&g);
        set_fat(&mut img, &g, 2, 0x0FFF_FFFF);
        img
    }

    fn fat(img: &[u8], c: u32) -> u32 {
        let off = Geom::default().rsvd as usize * SECTOR + c as usize * 4;
        u32::from_le_bytes(img[off..off + 4].try_into().unwrap())
    }

    /// `(first_cluster, size)` of `n83` in the root directory, read off the
    /// medium itself, not through the driver under test.
    /// Follows the root's FAT chain, so an entry in a cluster a directory
    /// extension added is found too.
    fn dirent(img: &[u8], n83: &[u8; 11]) -> Option<(u32, u32)> {
        let mut c = 2u32;
        for _ in 0..200 {
            if !(2..200).contains(&c) { return None; }
            let root = cluster_sector(&Geom::default(), c) * SECTOR;
            for e in 0..16 {
                let d = &img[root + e * 32..root + e * 32 + 32];
                if d[0] == 0 { return None; }
                if d[0] == 0xE5 || &d[..11] != n83 { continue; }
                let hi = u16::from_le_bytes([d[20], d[21]]) as u32;
                let lo = u16::from_le_bytes([d[26], d[27]]) as u32;
                return Some(((hi << 16) | lo, u32::from_le_bytes(d[28..32].try_into().unwrap())));
            }
            c = fat(img, c);
        }
        None
    }

    /// The clusters `n83`'s dirent names, or why the chain is unsound:
    /// a link to a free (0) or out-of-range cluster, a chain that does not
    /// end, or a length that does not match the size. Strict: only a
    /// write-back between writes of one open file can leave a tail past the
    /// size, and the tests that run one use [`chain_and_tail`].
    fn chain(img: &[u8], n83: &[u8; 11]) -> Result<Vec<u32>, String> {
        let (c, tail) = chain_and_tail(img, n83)?;
        if tail > 0 {
            return Err(format!("chain of {} clusters for size {:?}", c.len() + tail, dirent(img, n83).map(|d| d.1)));
        }
        Ok(c)
    }

    /// [`chain`], tolerating a sound tail past the size (it ends in EOC),
    /// as `fat32_check_root_chain` does (FW2): what a cut between an
    /// extension and the entry naming it leaves. Returns the tail's length.
    fn chain_and_tail(img: &[u8], n83: &[u8; 11]) -> Result<(Vec<u32>, usize), String> {
        let Some((first, size)) = dirent(img, n83) else { return Ok((Vec::new(), 0)) };
        let want = (size as usize).div_ceil(SECTOR);
        let mut out = Vec::new();
        let mut c = first;
        while want > 0 {
            if !(2..200).contains(&c) { return Err(format!("link to cluster {c:#x}")); }
            if out.len() >= 200 { return Err("chain does not end".into()); }
            out.push(c);
            let v = fat(img, c);
            if v == 0 { return Err(format!("cluster {c} of a live chain is FREE in the FAT")); }
            if v >= EOC_MIN { break; }
            c = v;
        }
        if out.len() < want { return Err(format!("chain of {} clusters for size {size}", out.len())); }
        let tail = out.len() - want;
        out.truncate(want);
        Ok((out, tail))
    }

    fn read_back(path: &[u8]) -> Option<Vec<u8>> {
        let f = fat32::fat32_open(fat32::Volume::assume_mounted(), path, fat32::open_flags::READ).ok()?;
        let (_, size) = fat32::fat32_file_stat(f).expect("stat");
        let mut buf = vec![0u8; size as usize];
        let n = if size == 0 { 0 } else { fat32::fat32_read(f, &mut buf).unwrap_or(usize::MAX) };
        let _ = fat32::fat32_close(f);
        if n == usize::MAX { return Some(b"<read error>".to_vec()); }
        buf.truncate(n);
        Some(buf)
    }

    /// Every state a cut may leave: `(epoch, subset mask, image)`.
    fn crash_states(pristine: &[u8], log: &[LogEntry]) -> Vec<(usize, u32, Vec<u8>)> {
        let mut epochs: Vec<Vec<(u64, Vec<u8>)>> = vec![Vec::new()];
        for e in log {
            match e {
                LogEntry::Write(s, d) => epochs.last_mut().unwrap().push((*s, d.clone())),
                LogEntry::Flush | LogEntry::Fua => epochs.push(Vec::new()),
            }
        }
        let mut out = Vec::new();
        let mut base = pristine.to_vec();
        for (k, ep) in epochs.iter().enumerate() {
            assert!(ep.len() <= 16, "epoch {k} has {} writes; subsets would not be enumerable", ep.len());
            for mask in 0u32..(1u32 << ep.len()) {
                let mut img = base.clone();
                for (i, (s, d)) in ep.iter().enumerate() {
                    if mask & (1 << i) != 0 {
                        let off = *s as usize * SECTOR;
                        img[off..off + SECTOR].copy_from_slice(d);
                    }
                }
                out.push((k, mask, img));
            }
            for (s, d) in ep {
                let off = *s as usize * SECTOR;
                base[off..off + SECTOR].copy_from_slice(d);
            }
        }
        out
    }

    /// Run `op` on `pristine`, then check every cut state with `judge`,
    /// which sees the mounted, recovered volume and returns `Err` for an
    /// illegal outcome. Returns the number of flushes `op` issued.
    fn cut_everywhere(
        pristine: Vec<u8>,
        op: impl FnOnce(),
        judge: impl Fn(&[u8]) -> Result<(), String>,
    ) -> usize {
        remount(pristine.clone());
        // The mount marked the volume dirty: every cut state below starts
        // from the dirty volume (the mount's own writes are not part of the
        // operation), so each remount runs the mount-time check.
        let pristine = disk_durable_image();
        let _ = disk_take_log();
        let _ = disk_events();
        op();
        // Write-back: what the operation queued goes out now, epoch by epoch
        // with a flush between (a no-op write-through, where it already did).
        // Until clean: a flush frees the chains held for it (`defer_free`)
        // into a new epoch, which the next pass writes, so those cuts are
        // checked too.
        for _ in 0..4 {
            if fat32::fat32_writeback_dirty().0 == 0 { break; }
            assert_eq!(fat32::fat32_writeback_now(), Ok(()));
        }
        assert_eq!(fat32::fat32_writeback_dirty().0, 0, "write-back did not settle");
        let log = disk_take_log();
        let flushes = log.iter().filter(|e| **e == LogEntry::Flush).count();
        let states = crash_states(&pristine, &log);
        let writes = log.len() - flushes;
        println!("power_cut: {writes} writes, {flushes} flushes, {} cut states", states.len());
        assert!(states.len() > flushes + 1, "no subset beyond the prefix cuts was checked");
        for (k, mask, img) in states {
            remount(img);
            let after = disk_durable_image();
            let j = &after[fat32::JOURNAL_SECTOR as usize * SECTOR..][..SECTOR];
            if j[0..4] == *b"JRNL" && j[4] != 0 {
                panic!("cut in epoch {k} subset {mask:#b}: journal state {} left after mount", j[4]);
            }
            // The mount's check ran on this (dirty) image: what the cut leaked
            // is free again, and the tree is sound.
            match leaked(&after) {
                Ok(l) if l.is_empty() => {}
                Ok(l) => panic!("cut in epoch {k} subset {mask:#b}: {} clusters still leaked after the mount: {l:?}", l.len()),
                Err(why) => panic!("cut in epoch {k} subset {mask:#b}: the tree is unsound after the mount: {why}"),
            }
            if let Err(why) = judge(&after) {
                panic!("cut in epoch {k} subset {mask:#b} of {flushes} flushes: {why}");
            }
        }
        flushes
    }

    fn one_of(n83: &[u8; 11], path: &[u8], img: &[u8], legal: &[Option<&[u8]>]) -> Result<(), String> {
        chain(img, n83)?;
        one_of_content(path, legal)
    }

    /// The content half of [`one_of`], for a judge that checked the chain
    /// itself.
    fn one_of_content(path: &[u8], legal: &[Option<&[u8]>]) -> Result<(), String> {
        let got = read_back(path);
        if legal.iter().any(|l| l.map(|v| v.to_vec()) == got) { return Ok(()); }
        Err(format!("{} holds {:?} bytes, not a legal outcome",
            String::from_utf8_lossy(path), got.map(|v| v.len())))
    }

    fn with_file(n83: &[u8; 11], data: &[u8]) -> Vec<u8> {
        remount(fresh_image());
        assert_eq!(crate::root_io::write_file(n83, data), Ok(()));
        disk_durable_image()
    }

    /// Take `clusters` out of the free pool as ONE file, `FILLER.BIN`: linked
    /// into a chain and named by a root entry. A fixture that only marked
    /// them allocated would leak them, and a dirty remount (every cut state
    /// is one) rightly gives leaked clusters back.
    fn add_filler(img: &mut Vec<u8>, clusters: &[u32]) {
        let g = Geom::default();
        for w in clusters.windows(2) { set_fat(img, &g, w[0], w[1]); }
        set_fat(img, &g, *clusters.last().unwrap(), 0x0FFF_FFFF);
        let root = cluster_sector(&g, g.root_clus) * SECTOR;
        let slot = (0..16).map(|e| root + e * 32).find(|&o| img[o] == 0).expect("a free root slot");
        let d = &mut img[slot..slot + 32];
        d[..11].copy_from_slice(&name(b"FILLER", b"BIN"));
        d[11] = 0x20;
        d[20..22].copy_from_slice(&((clusters[0] >> 16) as u16).to_le_bytes());
        d[26..28].copy_from_slice(&(clusters[0] as u16).to_le_bytes());
        d[28..32].copy_from_slice(&((clusters.len() * SECTOR) as u32).to_le_bytes());
    }

    /// The root's entry names, walked off the medium along the root's FAT
    /// chain (not through the driver): every live short-name slot up to the
    /// terminator. `Err` for a chain that leaves the data region.
    fn root_names(img: &[u8]) -> Result<Vec<[u8; 11]>, String> {
        let g = Geom::default();
        let mut out = Vec::new();
        let mut c = g.root_clus;
        for _ in 0..200 {
            if !(2..200).contains(&c) { return Err(format!("root chain links to {c:#x}")); }
            let base = cluster_sector(&g, c) * SECTOR;
            for e in 0..16 {
                let d = &img[base + e * 32..base + e * 32 + 32];
                if d[0] == 0 { return Ok(out); }
                if d[0] == 0xE5 || d[11] == 0x0F { continue; }
                out.push(d[..11].try_into().unwrap());
            }
            let v = fat(img, c);
            if v >= EOC_MIN { return Ok(out); }
            c = v;
        }
        Err("root chain does not end".into())
    }

    /// **Gate 192's create, cut everywhere.** Root full (16 live entries in
    /// its one cluster), every free data cluster holding stale non-zero
    /// bytes, and a new root file written: the root must be extended, and
    /// no cut may leave the directory listing anything but the 16 old names
    /// or those plus the WHOLE new file. The extension cluster used to be
    /// linked into the root before it was zeroed: a cut between the two
    /// listed the stale bytes as sixteen phantom entries.
    #[test]
    fn a_create_that_extends_a_full_root_cut_anywhere_lists_no_phantoms() {
        let _g = serial();
        let g = Geom::default();
        let mut img = fresh_image();
        let root = cluster_sector(&g, 2) * SECTOR;
        let mut old_names = Vec::new();
        for e in 0..16usize {
            let n = name(&[b'O', b'L', b'D', b'0' + (e / 10) as u8, b'0' + (e % 10) as u8], b"TXT");
            img[root + e * 32..root + e * 32 + 11].copy_from_slice(&n);
            img[root + e * 32 + 11] = 0x20;
            old_names.push(n);
        }
        for c in 3u32..200 { fill_cluster(&mut img, &g, c, b'Q'); }
        let n = name(b"BOOTMETA", b"B");
        let data = pattern(300, 0x21);
        let f = cut_everywhere(img,
            || assert_eq!(crate::root_io::write_file(&n, &data), Ok(())),
            |img| {
                let names = root_names(img)?;
                if names[..] == old_names[..] { return Ok(()); }
                let mut with_new = old_names.clone();
                with_new.push(n);
                if names != with_new {
                    return Err(format!("root lists {} entries: {:?}", names.len(),
                        names.iter().map(|x| String::from_utf8_lossy(x).into_owned()).collect::<Vec<_>>()));
                }
                if chain(img, &n)?.is_empty() { return Err("listed, but no sound chain".into()); }
                one_of(&n, b"/BOOTMETA.B", img, &[Some(&data[..])])
            });
        assert_eq!(f, 4, "create: journal barrier, data barrier, extension barrier, final flush");
    }

    #[test]
    fn a_create_cut_anywhere_leaves_nothing_or_the_whole_file() {
        let _g = serial();
        let n = name(b"REC", b"DAT");
        let old = pattern(OLD, 0x11);
        let f = cut_everywhere(fresh_image(),
            || assert_eq!(crate::root_io::write_file(&n, &old), Ok(())),
            |img| one_of(&n, b"/REC.DAT", img, &[None, Some(&old[..])]));
        assert_eq!(f, 3, "create: journal barrier, data barrier, final flush");
    }

    #[test]
    fn an_overwrite_cut_anywhere_leaves_the_old_or_the_new_file() {
        let _g = serial();
        let n = name(b"REC", b"DAT");
        let old = pattern(OLD, 0x11);
        let new = pattern(NEW, 0x77);
        let f = cut_everywhere(with_file(&n, &old),
            || assert_eq!(crate::root_io::write_file(&n, &new), Ok(())),
            |img| one_of(&n, b"/REC.DAT", img, &[Some(&old[..]), Some(&new[..])]));
        // + the write-back of the old chain's free, held until the final
        // flush made the cleared record durable (`defer_free`).
        assert_eq!(f, 5, "overwrite: chain, record and mutation barriers + final flush + the free");
    }

    #[test]
    fn an_unlink_cut_anywhere_leaves_the_file_or_nothing() {
        let _g = serial();
        let n = name(b"REC", b"DAT");
        let old = pattern(OLD, 0x11);
        let f = cut_everywhere(with_file(&n, &old),
            || assert_eq!(crate::root_io::unlink_path(b"REC.DAT"), Ok(())),
            |img| one_of(&n, b"/REC.DAT", img, &[Some(&old[..]), None]));
        // Write-back: the journal clear left queued goes out in a third
        // epoch, after the mutation's flush, with the write-back's own flush.
        assert_eq!(f, 3, "unlink: record barrier + mutation barrier + the clear's write-back");
    }

    #[test]
    fn a_truncating_open_cut_anywhere_leaves_the_old_or_an_empty_file() {
        let _g = serial();
        let n = name(b"REC", b"DAT");
        let old = pattern(OLD, 0x11);
        let f = cut_everywhere(with_file(&n, &old),
            || {
                let h = fat32::fat32_open(fat32::Volume::assume_mounted(), b"/REC.DAT",
                    fat32::open_flags::WRITE | fat32::open_flags::TRUNCATE).expect("open");
                assert_eq!(fat32::fat32_close(h), Ok(()));
            },
            |img| one_of(&n, b"/REC.DAT", img, &[Some(&old[..]), Some(&b""[..])]));
        assert_eq!(f, 5, "truncate: 2 barriers, close's fsync (2 flushes), the held chain's free");
    }

    #[test]
    fn a_rename_over_a_file_cut_anywhere_never_loses_the_source() {
        let _g = serial();
        let a = name(b"LIVE", b"BIN");
        let b = name(b"STAGE", b"BIN");
        let old = pattern(OLD, 0x11);
        let new = pattern(NEW, 0x77);
        let _ = with_file(&a, &old);
        assert_eq!(crate::root_io::write_file(&b, &new), Ok(()));
        let pristine = disk_durable_image();
        let f = cut_everywhere(pristine,
            || assert_eq!(crate::root_io::rename(&b, &a), Ok(())),
            |img| {
                let live = read_back(b"/LIVE.BIN");
                let stage = read_back(b"/STAGE.BIN");
                one_of(&a, b"/LIVE.BIN", img, &[Some(&old[..]), Some(&new[..])])?;
                one_of(&b, b"/STAGE.BIN", img, &[Some(&new[..]), None])?;
                if live.as_deref() == Some(&old[..]) && stage.is_none() {
                    return Err("both names lost the new image".into());
                }
                // One RENAME record — never both names on the new
                // image's chain (two names on one chain cross-link it the
                // moment either is freed).
                if live.as_deref() == Some(&new[..]) && stage.is_some() {
                    return Err("both names on one chain".into());
                }
                Ok(())
            });
        println!("rename over a file: {f} flushes");
    }

    /// An in-place rewrite through the VFS (O_TRUNC, write,
    /// fsync), cut anywhere**: the old file, an empty one, or the whole new
    /// one — never a size over bytes the device does not hold, never a live
    /// chain through a free cluster. (No atomic replace: that is a temp file
    /// and a rename, `a_rename_over_a_file_cut_anywhere_never_loses_the_source`.)
    #[test]
    fn an_in_place_rewrite_cut_anywhere_leaves_old_empty_or_new() {
        let _g = serial();
        let n = name(b"REC", b"DAT");
        let old = pattern(OLD, 0x11);
        let new = pattern(NEW, 0x77);
        let f = cut_everywhere(with_file(&n, &old),
            || {
                super::vfs_open_close::vfs_once();
                let mut t = super::vfs::ScratchFds::new();
                let fd = super::vfs::vfs_open(&mut t, b"/fat/REC.DAT",
                    super::vfs::O_WRONLY | super::vfs::O_TRUNC);
                assert!(fd >= 0);
                assert_eq!(super::vfs::vfs_write(&mut t, fd, new.as_ptr(), new.len()), new.len() as i32);
                assert_eq!(super::vfs::vfs_fsync(&mut t, fd), Ok(()));
                assert_eq!(super::vfs::vfs_close(&mut t, fd), 0);
            },
            |img| one_of(&n, b"/REC.DAT", img, &[Some(&old[..]), Some(&b""[..]), Some(&new[..])]));
        println!("in-place rewrite: {f} flushes");
    }

    /// Open `/fat/REC.DAT` with `O_TRUNC`, write `data`, fsync, close.
    /// Returns the device flushes before the fsync and those of the fsync.
    fn rewrite_in_place(data: &[u8]) -> (usize, usize) {
        let _ = disk_take_log();
        rewrite_in_place_counting(data, &|| disk_take_log().iter().filter(|e| **e == LogEntry::Flush).count())
    }

    /// [`rewrite_in_place`] with the flush counter given (`cut_everywhere`
    /// needs the log left alone).
    fn rewrite_in_place_counting(data: &[u8], flushes: &dyn Fn() -> usize) -> (usize, usize) {
        super::vfs_open_close::vfs_once();
        let mut t = super::vfs::ScratchFds::new();
        let fd = super::vfs::vfs_open(&mut t, b"/fat/REC.DAT", super::vfs::O_WRONLY | super::vfs::O_TRUNC);
        assert!(fd >= 0);
        assert_eq!(super::vfs::vfs_write(&mut t, fd, data.as_ptr(), data.len()), data.len() as i32);
        let before = flushes();
        assert_eq!(super::vfs::vfs_fsync(&mut t, fd), Ok(()));
        let fsync = flushes();
        assert_eq!(super::vfs::vfs_close(&mut t, fd), 0);
        assert_eq!(flushes(), 0, "close does no I/O");
        (before, fsync)
    }

    /// The fsync of an in-place rewrite is two device
    /// flushes** (it was three): the truncated chain is held, not freed one
    /// epoch after the entry, so the entry, the new chain and the data
    /// share one epoch and the new entry is the second. The held chain is
    /// freed by the fsync's flush into the next epoch, which the NEXT
    /// rewrite's fsync carries: two again, no flush of its own.
    #[test]
    fn an_in_place_rewrite_fsync_issues_two_flushes() {
        let _g = serial();
        let n = name(b"REC", b"DAT");
        let old = pattern(OLD, 0x11);
        let new = pattern(NEW, 0x77);
        let newer = pattern(OLD, 0x33);
        remount(with_file(&n, &old));
        let free0 = super::vfs::vfs_statfs(b"/fat").expect("statfs").blocks_free;
        assert_eq!(rewrite_in_place(&new), (0, 2), "first rewrite: (before fsync, fsync) flushes");
        assert_eq!(fat32::fat32_held_clusters(), 0, "the fsync's flush freed the held chain");
        assert_eq!(rewrite_in_place(&newer), (0, 2), "second rewrite carries the first one's free");
        assert_eq!(read_back(b"/REC.DAT").as_deref(), Some(&newer[..]));
        assert_eq!(fat32::fat32_writeback_now(), Ok(()));
        let free1 = super::vfs::vfs_statfs(b"/fat").expect("statfs").blocks_free;
        assert_eq!(free1, free0, "every chain the rewrites took away is free again");
    }

    /// Open `/fat/REC.DAT` with `O_TRUNC` and write `data` in `n` `write`
    /// calls, then fsync and close. Returns the cache epochs the writes
    /// opened, the distinct epochs among the dirty lines before the fsync,
    /// and the device flushes of the fsync (0 unless `count`:
    /// `cut_everywhere` needs the log left alone).
    fn n_writes_then_fsync(data: &[u8], n: usize, count: bool) -> (u64, usize, usize) {
        super::vfs_open_close::vfs_once();
        let mut t = super::vfs::ScratchFds::new();
        let fd = super::vfs::vfs_open(&mut t, b"/fat/REC.DAT", super::vfs::O_WRONLY | super::vfs::O_TRUNC);
        assert!(fd >= 0);
        let e0 = fat32::fat32_cache_epoch();
        let step = data.len().div_ceil(n);
        for c in data.chunks(step) {
            assert_eq!(super::vfs::vfs_write(&mut t, fd, c.as_ptr(), c.len()), c.len() as i32);
        }
        let opened = fat32::fat32_cache_epoch() - e0;
        let dirty = fat32::fat32_dirty_epochs();
        if count { let _ = disk_take_log(); }
        assert_eq!(super::vfs::vfs_fsync(&mut t, fd), Ok(()));
        let fsync = if count { disk_take_log().iter().filter(|e| **e == LogEntry::Flush).count() } else { 0 };
        assert_eq!(super::vfs::vfs_close(&mut t, fd), 0);
        (opened, dirty, fsync)
    }

    /// Consecutive writes to one open file share one
    /// epoch.** Eight `write` calls open no epoch; the dirty lines before
    /// the fsync are two epochs (the data, the chain and the truncating
    /// entry; then the entry naming the new size, written once), and the
    /// fsync is two device flushes, as for one write. Before FW every write
    /// closed an epoch for its own entry update: 8, 9 and 9.
    #[test]
    fn eight_writes_share_one_epoch_and_one_entry_update() {
        let _g = serial();
        let n = name(b"REC", b"DAT");
        let old = pattern(OLD, 0x11);
        let new = pattern(800, 0x77);
        remount(with_file(&n, &old));
        let (opened, dirty, fsync) = n_writes_then_fsync(&new, 8, true);
        println!("8 writes: {opened} epochs opened, {dirty} dirty epochs, {fsync} fsync flushes");
        assert_eq!((opened, dirty, fsync), (0, 2, 2), "(epochs opened, dirty epochs, fsync flushes)");
        assert_eq!(read_back(b"/REC.DAT").as_deref(), Some(&new[..]));
    }

    /// **Eight writes, cut anywhere: the old file or a prefix of the new
    /// one the entry names whole** — never an entry over clusters the
    /// device does not have (`one_of` checks the chain against the size).
    #[test]
    fn eight_writes_cut_anywhere_leave_old_empty_or_new() {
        let _g = serial();
        let n = name(b"REC", b"DAT");
        let old = pattern(OLD, 0x11);
        let new = pattern(800, 0x77);
        let f = cut_everywhere(with_file(&n, &old),
            || { let _ = n_writes_then_fsync(&new, 8, false); },
            |img| {
                // A write is not atomic: any prefix the entry names whole is
                // legal (since FW only the empty file or the whole one occur).
                let prefixes: Vec<Vec<u8>> = (0..=8).map(|k| new[..k * 100].to_vec()).collect();
                let mut legal: Vec<Option<&[u8]>> = vec![Some(&old[..])];
                legal.extend(prefixes.iter().map(|p| Some(&p[..])));
                one_of(&n, b"/REC.DAT", img, &legal)
            });
        println!("eight writes: {f} flushes");
    }

    /// **Eight appends to a new file without fsync, cut anywhere** (the
    /// write-back writes them): nothing, or a prefix the entry names whole
    /// — never an entry over clusters the device does not have.
    #[test]
    fn eight_appends_to_a_new_file_cut_anywhere_leave_nothing_empty_or_all() {
        let _g = serial();
        let n = name(b"NEW", b"DAT");
        let new = pattern(800, 0x5A);
        let mut pristine = fresh_image();
        {
            remount(pristine.clone());
            pristine = disk_durable_image();
        }
        let f = cut_everywhere(pristine,
            || {
                super::vfs_open_close::vfs_once();
                let mut t = super::vfs::ScratchFds::new();
                let fd = super::vfs::vfs_open(&mut t, b"/fat/NEW.DAT",
                    super::vfs::O_WRONLY | super::vfs::O_CREAT);
                assert!(fd >= 0);
                for c in new.chunks(100) {
                    assert_eq!(super::vfs::vfs_write(&mut t, fd, c.as_ptr(), c.len()), c.len() as i32);
                }
                assert_eq!(super::vfs::vfs_close(&mut t, fd), 0);
            },
            |img| {
                let prefixes: Vec<Vec<u8>> = (0..=8).map(|k| new[..k * 100].to_vec()).collect();
                let mut legal: Vec<Option<&[u8]>> = vec![None];
                legal.extend(prefixes.iter().map(|p| Some(&p[..])));
                one_of(&n, b"/NEW.DAT", img, &legal)
            });
        println!("eight appends: {f} flushes");
    }

    /// Create `/fat/NEW.DAT`, write `chunks`, and run a write-back (the
    /// `fs-wb` pass's `device_flush`) after the first `wb_after` of them;
    /// close, no fsync.
    fn writes_with_a_write_back_between(chunks: &[&[u8]], wb_after: usize) {
        super::vfs_open_close::vfs_once();
        let mut t = super::vfs::ScratchFds::new();
        let fd = super::vfs::vfs_open(&mut t, b"/fat/NEW.DAT",
            super::vfs::O_WRONLY | super::vfs::O_CREAT);
        assert!(fd >= 0);
        for (i, c) in chunks.iter().enumerate() {
            if i == wb_after { assert_eq!(fat32::fat32_writeback_now(), Ok(())); }
            assert_eq!(super::vfs::vfs_write(&mut t, fd, c.as_ptr(), c.len()), c.len() as i32);
        }
        assert_eq!(super::vfs::vfs_close(&mut t, fd), 0);
    }

    /// The judge of a `writes_with_a_write_back_between` run: nothing, or a
    /// prefix of `new` ending at a write boundary (`step` bytes per write),
    /// over a sound chain. Counts in `tails` the cut states whose chain runs
    /// past the size (the window FW2 is about).
    fn prefix_over_a_sound_chain(img: &[u8], new: &[u8], step: usize, tails: &core::cell::Cell<usize>)
        -> Result<(), String>
    {
        let n = name(b"NEW", b"DAT");
        let (_, tail) = chain_and_tail(img, &n)?;
        if tail > 0 { tails.set(tails.get() + 1); }
        let prefixes: Vec<Vec<u8>> = (0..=new.len() / step).map(|k| new[..k * step].to_vec()).collect();
        let mut legal: Vec<Option<&[u8]>> = vec![None];
        legal.extend(prefixes.iter().map(|p| Some(&p[..])));
        one_of_content(b"/NEW.DAT", &legal)
    }

    /// **FW2: a write-back in the middle of a write sequence, cut
    /// anywhere.** Two writes, the `fs-wb` pass (it writes their chain, then
    /// the entry naming 800 bytes), two writes that extend the chain, the
    /// pass again. A cut after the second pass wrote the extension and
    /// before it wrote the entry leaves the old size over a longer chain:
    /// sound (it ends in EOC), and `fat32_check_root_chain` passes on it.
    /// The test asserts that cut state is reached (`tails > 0`).
    ///
    /// **Canary.** `fat-check-exact-chain-canary`: the checker refuses the
    /// tail again.
    #[test]
    fn a_write_back_mid_sequence_cut_anywhere_leaves_a_sound_chain() {
        let _g = serial();
        let n = name(b"NEW", b"DAT");
        let new = pattern(1600, 0x5A); // four 512-byte clusters
        let chunks: Vec<&[u8]> = new.chunks(400).collect();
        let pristine = { remount(fresh_image()); disk_durable_image() };
        let tails = core::cell::Cell::new(0usize);
        let f = cut_everywhere(pristine,
            || writes_with_a_write_back_between(&chunks, 2),
            |img| {
                prefix_over_a_sound_chain(img, &new, 400, &tails)?;
                // The driver's own checker, on the mounted cut image.
                match fat32::fat32_check_root_chain(&n) {
                    Ok(_) => Ok(()),
                    Err(why) => Err(format!("fat32_check_root_chain: {why}")),
                }
            });
        println!("mid-sequence write-back: {f} flushes, {} cut states with a tail", tails.get());
        assert!(tails.get() > 0, "no cut state left the chain longer than the size: the window was not reached");
        // Reclaimed: the next write past the size reuses the tail (no new
        // cluster), so a cut leaks it only until the file grows again.
        assert_eq!(read_back(b"/NEW.DAT").as_deref(), Some(&new[..]));
    }

    /// **FW2: the tail is reused by the file's next extension.** A cut
    /// image whose entry names 800 bytes over a four-cluster chain: an
    /// append of 800 bytes allocates nothing, and the chain is exact again.
    #[test]
    fn a_tail_past_the_size_is_reused_by_the_next_write() {
        let _g = serial();
        let g = Geom::default();
        let n = name(b"NEW", b"DAT");
        let new = pattern(1600, 0x5A);
        let mut img = { remount(fresh_image()); assert_eq!(crate::root_io::write_file(&n, &new), Ok(())); disk_durable_image() };
        let clusters = chain(&img, &n).expect("sound");
        assert_eq!(clusters.len(), 4);
        // The entry's size back to 800: what the cut leaves.
        let root = cluster_sector(&g, 2) * SECTOR;
        let e = (0..16).find(|e| img[root + e * 32..root + e * 32 + 11] == n).expect("listed");
        img[root + e * 32 + 28..root + e * 32 + 32].copy_from_slice(&800u32.to_le_bytes());
        assert_eq!(chain_and_tail(&img, &n), Ok((clusters[..2].to_vec(), 2)), "premise: a two-cluster tail");
        remount(img);
        assert!(fat32::fat32_check_root_chain(&n).is_ok());
        super::vfs_open_close::vfs_once();
        let free0 = super::vfs::vfs_statfs(b"/fat").expect("statfs").blocks_free;
        let mut t = super::vfs::ScratchFds::new();
        let fd = super::vfs::vfs_open(&mut t, b"/fat/NEW.DAT", super::vfs::O_WRONLY | super::vfs::O_APPEND);
        assert!(fd >= 0);
        assert_eq!(super::vfs::vfs_write(&mut t, fd, new[800..].as_ptr(), 800), 800);
        assert_eq!(super::vfs::vfs_close(&mut t, fd), 0);
        assert_eq!(fat32::fat32_sync(), Ok(()));
        assert_eq!(super::vfs::vfs_statfs(b"/fat").expect("statfs").blocks_free, free0, "the append allocated");
        let after = disk_durable_image();
        assert_eq!(chain_and_tail(&after, &n), Ok((clusters, 0)));
        assert_eq!(read_back(b"/NEW.DAT").as_deref(), Some(&new[..]));
    }

    /// **FW2: an extension across a FAT sector, cut anywhere.** Clusters
    /// 3..=126 taken, so the file's first cluster is 127 (the last entry of
    /// FAT sector 0) and its extension 128 (the first of sector 1): the
    /// link and the new cluster's end-of-chain mark are two sector writes.
    /// No cut may leave the link without the mark (a chain through a FREE
    /// cluster, which the allocator would hand out again).
    ///
    /// **Canary.** `fw-tail-link-unordered-canary`: no barrier between them.
    #[test]
    fn an_extension_across_a_fat_sector_cut_anywhere_never_links_a_free_cluster() {
        let _g = serial();
        let new = pattern(800, 0x3C); // clusters 127 and 128
        let chunks: Vec<&[u8]> = new.chunks(400).collect();
        let mut img = fresh_image();
        add_filler(&mut img, &(3u32..127).collect::<Vec<_>>());
        let pristine = { remount(img); disk_durable_image() };
        let tails = core::cell::Cell::new(0usize);
        let f = cut_everywhere(pristine,
            || writes_with_a_write_back_between(&chunks, 1),
            |img| prefix_over_a_sound_chain(img, &new, 400, &tails));
        let n = name(b"NEW", b"DAT");
        assert_eq!(chain(&disk_durable_image(), &n), Ok(vec![127, 128]), "premise: the chain crosses FAT sectors");
        println!("extension across a FAT sector: {f} flushes, {} cut states with a tail", tails.get());
        assert!(tails.get() > 0, "the window was not reached");
    }

    /// The vsbench `file-write 4K` lane on the host: `iters` times create
    /// or truncate, write 4 KiB, close, no fsync; then the write-back.
    /// Returns (epochs opened, device writes, device flushes) of the whole
    /// run, the write-back included.
    fn lane_file_write(iters: usize) -> (u64, usize, usize) {
        super::vfs_open_close::vfs_once();
        let data = [0xA5u8; 4096];
        let _ = disk_take_log();
        let e0 = fat32::fat32_cache_epoch();
        for _ in 0..iters {
            let mut t = super::vfs::ScratchFds::new();
            let fd = super::vfs::vfs_open(&mut t, b"/fat/VSBW.DAT",
                super::vfs::O_WRONLY | super::vfs::O_CREAT | super::vfs::O_TRUNC);
            assert!(fd >= 0);
            assert_eq!(super::vfs::vfs_write(&mut t, fd, data.as_ptr(), data.len()), 4096);
            assert_eq!(super::vfs::vfs_close(&mut t, fd), 0);
        }
        let opened = fat32::fat32_cache_epoch() - e0;
        for _ in 0..4 {
            if fat32::fat32_writeback_dirty().0 == 0 { break; }
            assert_eq!(fat32::fat32_writeback_now(), Ok(()));
        }
        let log = disk_take_log();
        let flushes = log.iter().filter(|e| **e == LogEntry::Flush).count();
        (opened, log.len() - flushes, flushes)
    }

    /// **The lane's I/O shape** (`--nocapture` prints it): 40 iterations on
    /// the 256-sector test volume (512-byte clusters: 8 per iteration).
    /// Before FW: 71 epochs opened, 444 device writes, 73 flushes (a
    /// barrier per write for its entry, and one per truncate once the
    /// `FS_DEFERRED_FREE_SLOTS` holds were taken). Now the truncate's entry
    /// and the write's go ahead, and a full hold table is emptied by one
    /// barrier: two epochs per `FS_DEFERRED_FREE_SLOTS + 1` iterations.
    #[test]
    fn the_file_write_lane_io_shape() {
        let _g = serial();
        remount(fresh_image());
        let (opened, writes, flushes) = lane_file_write(40);
        println!("file-write lane x40: {opened} epochs opened, {writes} device writes, {flushes} flushes");
        let bound = 2 * 40u64.div_ceil(azos_limits::FS_DEFERRED_FREE_SLOTS as u64 + 1);
        assert!(opened <= bound, "{opened} epochs opened for 40 rewrites, bound {bound}");
        assert!(flushes as u64 <= bound + 3, "{flushes} flushes for 40 rewrites");
    }

    /// **A full hold table closes epochs, no device I/O** (FW2): two more
    /// truncate + write + close of one file than `FS_DEFERRED_FREE_SLOTS`,
    /// no fsync. The first past the table takes the full-table path (one
    /// barrier, then every held chain freed into the next epoch), and none
    /// of it reaches the device before the write-back.
    ///
    /// **Canary.** `wb-barrier-flushes-canary`: every barrier FAT32 puts
    /// between its own writes flushes, the full-table one included.
    #[test]
    fn a_full_hold_table_frees_without_device_io() {
        let _g = serial();
        let n = name(b"REC", b"DAT");
        remount(with_file(&n, &pattern(OLD, 0x11)));
        super::vfs_open_close::vfs_once();
        let v = pattern(400, 0x42); // one 512-byte cluster per version
        let _ = disk_events();
        for _ in 0..azos_limits::FS_DEFERRED_FREE_SLOTS + 2 {
            let mut t = super::vfs::ScratchFds::new();
            let fd = super::vfs::vfs_open(&mut t, b"/fat/REC.DAT",
                super::vfs::O_WRONLY | super::vfs::O_TRUNC);
            assert!(fd >= 0);
            assert_eq!(super::vfs::vfs_write(&mut t, fd, v.as_ptr(), v.len()), v.len() as i32);
            assert_eq!(super::vfs::vfs_close(&mut t, fd), 0);
        }
        let ev = disk_events();
        // The full-table path ran: it emptied the table, and only the last
        // truncate's one-cluster chain is held now.
        assert_eq!(fat32::fat32_held_clusters(), 1, "the full-table path did not run");
        assert!(ev.is_empty(), "past the hold table the truncates touched the device: {ev:?}");
        assert_eq!(fat32::fat32_sync(), Ok(()));
        assert_eq!(read_back(b"/REC.DAT").as_deref(), Some(&v[..]));
    }

    /// **A write of n clusters reads the chain once** (FW): one
    /// 8 KiB `write` to a new file (16 clusters of 512 B) looks up O(n)
    /// sectors in the cache. Walking the chain from its first cluster
    /// for every one (16 * 15 / 2 = 120 FAT reads) made it more. Canary:
    /// `fw-chain-walk-canary`.
    #[test]
    fn a_write_of_n_clusters_reads_the_chain_once() {
        let _g = serial();
        remount(fresh_image());
        super::vfs_open_close::vfs_once();
        let data = pattern(16 * 512, 0x21);
        let mut t = super::vfs::ScratchFds::new();
        let fd = super::vfs::vfs_open(&mut t, b"/fat/BIG.DAT", super::vfs::O_WRONLY | super::vfs::O_CREAT);
        assert!(fd >= 0);
        let c0 = fat32::fat32_cache_counters();
        assert_eq!(super::vfs::vfs_write(&mut t, fd, data.as_ptr(), data.len()), data.len() as i32);
        let c1 = fat32::fat32_cache_counters();
        assert_eq!(super::vfs::vfs_close(&mut t, fd), 0);
        let lookups = (c1.hits + c1.misses) - (c0.hits + c0.misses);
        println!("16-cluster write: {lookups} cache lookups");
        assert!(lookups <= 100, "{lookups} cache lookups for a 16-cluster write");
        assert_eq!(read_back(b"/BIG.DAT").as_deref(), Some(&data[..]));
    }

    /// **The lane's loop, cut anywhere**: twelve truncate + write + close
    /// of one file, no fsync, past the hold table (8 slots), then the
    /// write-back. A cut leaves the old file, an empty one, or one of the
    /// versions written, whole — never an entry over a chain that was
    /// freed or not written.
    #[test]
    fn a_truncate_rewrite_loop_cut_anywhere_leaves_a_whole_version() {
        let _g = serial();
        let n = name(b"REC", b"DAT");
        let old = pattern(OLD, 0x11);
        let versions: Vec<Vec<u8>> = (0..12u8).map(|i| pattern(400, 0x40 + i)).collect();
        let f = cut_everywhere(with_file(&n, &old),
            || {
                super::vfs_open_close::vfs_once();
                for v in &versions {
                    let mut t = super::vfs::ScratchFds::new();
                    let fd = super::vfs::vfs_open(&mut t, b"/fat/REC.DAT",
                        super::vfs::O_WRONLY | super::vfs::O_TRUNC);
                    assert!(fd >= 0);
                    assert_eq!(super::vfs::vfs_write(&mut t, fd, v.as_ptr(), v.len()), v.len() as i32);
                    assert_eq!(super::vfs::vfs_close(&mut t, fd), 0);
                }
            },
            |img| {
                let mut legal: Vec<Option<&[u8]>> = vec![Some(&old[..]), Some(&b""[..])];
                legal.extend(versions.iter().map(|v| Some(&v[..])));
                one_of(&n, b"/REC.DAT", img, &legal)
            });
        println!("truncate-rewrite loop: {f} flushes");
    }

    /// **A held chain is not reused, and statfs counts it free.** After the
    /// truncate statfs reports the old chain's clusters as free; the write
    /// that follows (before any flush) allocates around them; the fsync's
    /// flush frees them, and the write-back after it puts the frees on the
    /// medium.
    #[test]
    fn a_held_chain_is_not_reused_and_statfs_counts_it_free() {
        let _g = serial();
        let n = name(b"REC", b"DAT");
        let old = pattern(OLD, 0x11);
        let new = pattern(NEW, 0x77);
        let img = with_file(&n, &old);
        let old_chain = chain(&img, &n).expect("sound");
        remount(img);
        super::vfs_open_close::vfs_once();
        let free0 = super::vfs::vfs_statfs(b"/fat").expect("statfs").blocks_free;
        let mut t = super::vfs::ScratchFds::new();
        let fd = super::vfs::vfs_open(&mut t, b"/fat/REC.DAT", super::vfs::O_WRONLY | super::vfs::O_TRUNC);
        assert!(fd >= 0);
        assert_eq!(fat32::fat32_held_clusters() as usize, old_chain.len());
        assert_eq!(super::vfs::vfs_statfs(b"/fat").expect("statfs").blocks_free,
            free0 + old_chain.len() as u64, "held clusters count as free");
        assert_eq!(super::vfs::vfs_write(&mut t, fd, new.as_ptr(), new.len()), new.len() as i32);
        assert_eq!(super::vfs::vfs_fsync(&mut t, fd), Ok(()));
        assert_eq!(super::vfs::vfs_close(&mut t, fd), 0);
        assert_eq!(fat32::fat32_held_clusters(), 0, "the fsync's flush freed it");
        let after = disk_durable_image();
        let new_chain = chain(&after, &n).expect("sound");
        assert!(new_chain.iter().all(|c| !old_chain.contains(c)),
            "the write reused a held cluster: old {old_chain:?}, new {new_chain:?}");
        assert!(old_chain.iter().all(|&c| fat(&after, c) != 0), "premise: frees not written yet");
        assert_eq!(fat32::fat32_writeback_now(), Ok(()));
        let after = disk_durable_image();
        assert!(old_chain.iter().all(|&c| fat(&after, c) == 0), "the held chain's free reached the medium");
    }

    /// The `REC.DAT` image with every free data cluster taken (leaked
    /// single-cluster chains): the only room is the file's own chain.
    fn full_volume_with_file(n83: &[u8; 11], data: &[u8]) -> Vec<u8> {
        let g = Geom::default();
        let mut img = with_file(n83, data);
        let data_start = g.rsvd as usize + g.num_fats as usize * g.fat_sz32 as usize;
        let clusters = (g.total_sectors - data_start) / g.spc as usize;
        let free: Vec<u32> = (2..(2 + clusters) as u32).filter(|&c| fat(&img, c) == 0).collect();
        add_filler(&mut img, &free);
        img
    }

    /// **Disk full while a chain is held: the allocation flushes once,
    /// frees it and goes on** (never NoSpace for space statfs reported), and
    /// every cut is the old file, an empty one or the new one, whole.
    #[test]
    fn an_in_place_rewrite_of_a_full_volume_flushes_once_more_instead_of_enospc() {
        let _g = serial();
        let n = name(b"REC", b"DAT");
        let old = pattern(OLD, 0x11);
        let new = pattern(NEW, 0x77);
        let img = full_volume_with_file(&n, &old);
        remount(img.clone());
        super::vfs_open_close::vfs_once();
        assert_eq!(super::vfs::vfs_statfs(b"/fat").expect("statfs").blocks_free, 0, "premise: full");
        assert_eq!(rewrite_in_place(&new), (1, 2), "one forced flush, then the fsync's two");
        assert_eq!(read_back(b"/REC.DAT").as_deref(), Some(&new[..]));
        let f = cut_everywhere(img,
            || { let _ = rewrite_in_place_counting(&new, &|| 0); },
            |img| one_of(&n, b"/REC.DAT", img, &[Some(&old[..]), Some(&b""[..]), Some(&new[..])]));
        println!("full-volume in-place rewrite: {f} flushes");
    }

    #[test]
    fn a_rename_to_a_new_name_cut_anywhere_keeps_at_least_one_name() {
        let _g = serial();
        let a = name(b"LIVE", b"BIN");
        let b = name(b"STAGE", b"BIN");
        let new = pattern(NEW, 0x77);
        let f = cut_everywhere(with_file(&b, &new),
            || assert_eq!(crate::root_io::rename(&b, &a), Ok(())),
            |img| {
                one_of(&a, b"/LIVE.BIN", img, &[Some(&new[..]), None])?;
                one_of(&b, b"/STAGE.BIN", img, &[Some(&new[..]), None])?;
                let (l, s) = (read_back(b"/LIVE.BIN"), read_back(b"/STAGE.BIN"));
                if l.is_none() && s.is_none() {
                    return Err("neither name survived".into());
                }
                // An in-place rename of the dirent — exactly one.
                if l.is_some() && s.is_some() {
                    return Err("both names on one chain".into());
                }
                Ok(())
            });
        assert_eq!(f, 1, "rename to a new name: one dirent sector, then the write-back's flush");
    }

    /// The gate row's probe (`fat32_check_root_chain`) must itself see a
    /// dirent over a freed cluster, which reads back fine until reuse.
    #[test]
    fn the_chain_probe_sees_a_live_chain_through_a_free_cluster() {
        let _g = serial();
        let n = name(b"REC", b"DAT");
        let old = pattern(OLD, 0x11);
        let img = with_file(&n, &old);
        remount(img.clone());
        let (first, size) = fat32::fat32_check_root_chain(&n).expect("sound").expect("present");
        assert_eq!(size as usize, OLD);
        assert!(fat32::fat32_journal_idle());
        // Free the LAST cluster (its FAT entry EOC -> 0): every byte of the
        // file still reads back through the chain, which never follows that
        // entry, so only the structural probe can see it.
        let last = fat(&img, fat(&img, first));
        let mut bad = img.clone();
        let off = Geom::default().rsvd as usize * SECTOR + last as usize * 4;
        bad[off..off + 4].copy_from_slice(&0u32.to_le_bytes());
        remount(bad);
        let mut buf = vec![0u8; OLD];
        assert_eq!(fat32::fat32_read_chain(first, &mut buf), OLD);
        assert_eq!(buf, old, "premise: the content check alone passes");
        assert_eq!(fat32::fat32_check_root_chain(&n), Err("a live chain runs through a FREE cluster"));
        assert_eq!(fat32::fat32_check_root_chain(&name(b"NONE", b"")), Ok(None));
        // FW2: a tail past the size is sound only if it ends. The last
        // cluster linked back to the first: refused, not walked forever.
        let mut cyc = img.clone();
        cyc[off..off + 4].copy_from_slice(&first.to_le_bytes());
        remount(cyc);
        assert_eq!(fat32::fat32_check_root_chain(&n), Err("chain does not end (a cycle)"));
    }

    /// A device that cannot flush (`Unsupported`) gives no ordering, so a
    /// journaled operation refuses at its first barrier:
    /// nothing it would have ordered is written.
    #[test]
    fn a_barrier_over_a_device_that_cannot_flush_refuses() {
        let _g = serial();
        let _wt = crate::write_through();
        let n = name(b"REC", b"DAT");
        let old = pattern(OLD, 0x11);
        let before = with_file(&n, &old);
        remount(before.clone());
        fs_test_drivers::disk_flush_mode(fs_test_drivers::FlushMode::Unsupported);
        let _ = disk_events();
        let journal = DiskEvent::Write(fat32::JOURNAL_SECTOR as u64);

        // Overwrite: refused before its PENDING record.
        assert_eq!(crate::root_io::write_file(&n, &pattern(NEW, 0x77)), Err(()));
        assert!(!disk_events().contains(&journal), "overwrite wrote its record past the barrier");
        // Create: the PENDING record is written, nothing after it.
        let m = name(b"NEW", b"DAT");
        assert_eq!(crate::root_io::write_file(&m, &pattern(NEW, 0x77)), Err(()));
        let ev = disk_events();
        // Write-back writes the barrier's epoch in block order, so the
        // record need not be last; what must hold is that nothing of the
        // next step (a directory or data sector) went out: only the record
        // and the FAT sectors the allocation before it dirtied.
        let g = Geom::default();
        let fat_end = (g.rsvd as u64) + g.num_fats as u64 * g.fat_sz32 as u64;
        assert!(ev.contains(&journal), "create never wrote its record: {ev:?}");
        assert!(ev.iter().all(|e| *e == journal
            || matches!(e, DiskEvent::Write(s) if (g.rsvd as u64..fat_end).contains(s))),
            "create wrote past its first barrier: {ev:?}");
        // Unlink: the dirent survives.
        assert_eq!(crate::root_io::unlink_path(b"REC.DAT"), Err(()));

        fs_test_drivers::disk_flush_mode(fs_test_drivers::FlushMode::Ok);
        remount(disk_durable_image());
        assert_eq!(read_back(b"/REC.DAT").as_deref(), Some(&old[..]));
        assert_eq!(read_back(b"/NEW.DAT"), None);
        assert_eq!(dirent(&disk_durable_image(), &n), dirent(&before, &n));
    }

    /// A barrier that cannot confirm fails the operation closed: nothing
    /// after it reaches the device.
    #[test]
    fn a_failed_barrier_stops_the_overwrite_before_the_old_file_is_touched() {
        let _g = serial();
        let n = name(b"REC", b"DAT");
        let old = pattern(OLD, 0x11);
        remount(with_file(&n, &old));
        let before = disk_durable_image();
        let _ = disk_events();
        fs_test_drivers::disk_flush_mode(fs_test_drivers::FlushMode::Io);
        assert_eq!(crate::root_io::write_file(&n, &pattern(NEW, 0x77)), Err(()));
        let ev = disk_events();
        assert!(!ev.contains(&DiskEvent::Write(fat32::JOURNAL_SECTOR as u64)),
            "the journal record was written past a failed barrier: {ev:?}");
        fs_test_drivers::disk_flush_mode(fs_test_drivers::FlushMode::Ok);
        remount(disk_durable_image());
        assert_eq!(dirent(&disk_durable_image(), &n), dirent(&before, &n));
        assert_eq!(read_back(b"/REC.DAT").as_deref(), Some(&old[..]));
    }

    // ── S3: power-loss safety of the volume itself ───────────────────────
    //
    // The tests above cut ONE operation at every write and flush. These add
    // what a cut leaves BETWEEN operations: the volume's dirty flag, the
    // mount-time check that gives leaked space back, and the atomic replace.
    //
    // Canaries (each must turn at least one test below red; see
    // `crates/fs/Cargo.toml`): `fat-dirty-bit-canary`,
    // `fat-dirty-unordered-canary`, `fat-clean-early-canary`,
    // `fat-no-repair-canary`, `fat-check-no-mark-canary`,
    // `mkdir-unordered-canary`, `replace-in-place-canary`,
    // `replace-no-fsync-canary`.

    const CLEAN_BIT: u32 = 0x0800_0000;

    /// `FAT[1]` of FAT copy `copy`, read off the image.
    fn fat1(img: &[u8], copy: usize) -> u32 {
        let g = Geom::default();
        let off = (g.rsvd as usize + copy * g.fat_sz32 as usize) * SECTOR + 4;
        u32::from_le_bytes(img[off..off + 4].try_into().unwrap())
    }

    /// The medium says "not shut down cleanly": FAT[1] bit 27 clear in either
    /// copy, or the boot sector's dirty bit set. Read off the image, not
    /// through the driver.
    fn is_dirty(img: &[u8]) -> bool {
        img[0x41] & 1 != 0 || fat1(img, 0) & CLEAN_BIT == 0 || fat1(img, 1) & CLEAN_BIT == 0
    }

    /// `set_fat` in every FAT copy.
    fn set_fat_all(img: &mut [u8], c: u32, v: u32) {
        let g = Geom::default();
        for copy in 0..g.num_fats as usize {
            let off = (g.rsvd as usize + copy * g.fat_sz32 as usize) * SECTOR + c as usize * 4;
            img[off..off + 4].copy_from_slice(&v.to_le_bytes());
        }
    }

    fn data_clusters() -> u32 {
        let g = Geom::default();
        let data_start = g.rsvd as usize + g.num_fats as usize * g.fat_sz32 as usize;
        ((g.total_sectors - data_start) / g.spc as usize) as u32
    }

    /// Which clusters the directory tree reaches, walked off the image
    /// (root, then every subdirectory). `Err` for a chain that leaves the
    /// data region, runs through a free cluster, or does not end.
    fn reached(img: &[u8]) -> Result<Vec<bool>, String> {
        let g = Geom::default();
        let n = data_clusters();
        let mut seen = vec![false; 2 + n as usize];
        let walk = |first: u32, seen: &mut Vec<bool>| -> Result<Vec<u32>, String> {
            let mut out = Vec::new();
            let mut c = first;
            loop {
                if c < 2 || c >= 2 + n { return Err(format!("link to cluster {c:#x}")); }
                if out.len() > n as usize { return Err("chain does not end".into()); }
                if seen[c as usize] { return Err(format!("cluster {c} claimed twice")); }
                seen[c as usize] = true;
                out.push(c);
                let v = fat(img, c) & 0x0FFF_FFFF;
                if v == 0 { return Err(format!("cluster {c} of a live chain is FREE")); }
                if v >= EOC_MIN { return Ok(out); }
                c = v;
            }
        };
        let mut dirs = vec![g.root_clus];
        let mut first = true;
        while let Some(d) = dirs.pop() {
            let chain = if first { first = false; walk(d, &mut seen)? } else { walk(d, &mut seen)? };
            for c in chain {
                let base = cluster_sector(&g, c) * SECTOR;
                for e in 0..16 {
                    let ent = &img[base + e * 32..base + e * 32 + 32];
                    if ent[0] == 0 { break; }
                    if ent[0] == 0xE5 || ent[11] == 0x0F || ent[11] & 0x08 != 0 { continue; }
                    let is_dir = ent[11] & 0x10 != 0;
                    if is_dir && ent[0] == b'.' { continue; }
                    let cl = ((u16::from_le_bytes([ent[20], ent[21]]) as u32) << 16)
                        | u16::from_le_bytes([ent[26], ent[27]]) as u32;
                    if cl == 0 { continue; }
                    if is_dir { dirs.push(cl); } else { walk(cl, &mut seen)?; }
                }
            }
        }
        Ok(seen)
    }

    /// Allocated clusters nothing reaches, but for those marked bad. `Err` when the tree is unsound.
    fn leaked(img: &[u8]) -> Result<Vec<u32>, String> {
        let seen = reached(img)?;
        Ok((2..2 + data_clusters())
            .filter(|&c| !matches!(fat(img, c) & 0x0FFF_FFFF, 0 | 0x0FFF_FFF7) && !seen[c as usize])
            .collect())
    }

    fn mount_report() -> fat32::MountReport { fat32::fat32_mount_report() }

    // Power cuts in a subdirectory: `power_cut/subdirs_cut.rs`.
    mod subdirs_cut;
    // Power cuts while a file grows by runs of clusters: `power_cut/growth_cut.rs`.
    mod growth_cut;
    // One failed write or flush at each step, then a cut at each step: `power_cut/repair_cut.rs`.
    mod repair_cut;
    // A bad sector's cluster on its way to a new place: `power_cut/remap_cut.rs`.
    mod remap_cut;

    #[test]
    fn s3_a_mount_marks_the_volume_dirty_and_an_unmount_clears_it() {
        let _g = serial();
        let pristine = fresh_image();
        assert!(!is_dirty(&pristine), "premise: the fixture is a clean volume");
        remount(pristine.clone());
        let r = mount_report();
        assert!(r.marked_dirty && !r.unclean && !r.checked, "{r:?}");
        let mounted = disk_durable_image();
        assert!(is_dirty(&mounted), "a mounted volume is dirty on the medium");
        assert!(mounted[0x41] & 1 != 0 && fat1(&mounted, 0) & CLEAN_BIT == 0 && fat1(&mounted, 1) & CLEAN_BIT == 0);
        // Only the flag moved: the rest of entry 1, the media descriptor and
        // the other boot sector bits are as they were.
        assert_eq!(fat1(&mounted, 0) | CLEAN_BIT, fat1(&pristine, 0));
        assert_eq!(fat(&mounted, 0), fat(&pristine, 0));
        assert_eq!(mounted[0x41] & !1, pristine[0x41]);
        assert_eq!(fat32::fat32_unmount(fat32::Volume::assume_mounted()), Ok(()));
        let unmounted = disk_durable_image();
        assert!(!is_dirty(&unmounted), "an unmount leaves the volume clean");
        // The flag write mirrors FAT sector 0 of copy 0 into the other copy
        // (the fixture set FAT[2] in copy 0 only); nothing else changed.
        let mut expected = pristine.clone();
        set_fat_all(&mut expected, 2, 0x0FFF_FFFF);
        assert_eq!(unmounted, expected, "nothing else changed");
    }

    #[test]
    fn s3_only_an_unclean_volume_is_checked() {
        let _g = serial();
        remount(fresh_image());
        let after_cut = disk_durable_image();
        remount(after_cut);
        let r = mount_report();
        assert!(r.unclean && r.checked && r.complete, "a cut volume is checked: {r:?}");
        assert_eq!(fat32::fat32_unmount(fat32::Volume::assume_mounted()), Ok(()));
        let clean = disk_durable_image();
        remount(clean);
        let r = mount_report();
        assert!(!r.unclean && !r.checked, "a cleanly unmounted volume is not: {r:?}");
        // A journal record left behind is a cut whatever the flag says.
        let mut img = fresh_image();
        let sec = fat32::JOURNAL_SECTOR as usize * SECTOR;
        img[sec..sec + 4].copy_from_slice(b"JRNL");
        img[sec + 4] = 1; // PENDING
        img[sec + 5] = 3; // WRITE_DIR: discarded at mount
        remount(img);
        let r = mount_report();
        assert!(!r.unclean && r.checked, "{r:?}");
    }

    /// Replay `op` on a clean `pristine` volume, the MOUNT's own writes in
    /// the log, and return every state a cut may leave.
    fn cut_states_of_mount_and(pristine: &[u8], op: impl FnOnce()) -> Vec<(usize, u32, Vec<u8>)> {
        swap_medium(pristine.to_vec());
        for s in 0..Geom::default().total_sectors as u32 { fat32::fat32_cache_invalidate(s); }
        let _ = disk_take_log();
        assert_eq!(fat32::fat32_mount(), Ok(()));
        op();
        for _ in 0..4 {
            if fat32::fat32_writeback_dirty().0 == 0 { break; }
            assert_eq!(fat32::fat32_writeback_now(), Ok(()));
        }
        crash_states(pristine, &disk_take_log())
    }

    /// **The flag lands before anything else of the mount does.** Cut
    /// anywhere through a mount and a journaled create, a directory and an
    /// in-place write: a state in which any sector but the flag's differs
    /// from the clean volume must read dirty, or the next mount would trust
    /// a volume that was being written.
    ///
    /// **Canaries.** `fat-dirty-bit-canary` (never set),
    /// `fat-dirty-unordered-canary` (set, not flushed ahead of the rest).
    #[test]
    fn s3_the_dirty_flag_is_durable_before_the_first_other_write() {
        let _g = serial();
        let pristine = fresh_image();
        let new = pattern(900, 0x21);
        let states = cut_states_of_mount_and(&pristine, || {
            assert_eq!(crate::root_io::write_file(&name(b"A", b"DAT"), &new), Ok(()));
            assert_eq!(fat32::fat32_mkdir(fat32::Volume::assume_mounted(), b"/D1"), Ok(()));
            super::vfs_open_close::vfs_once();
            let mut t = super::vfs::ScratchFds::new();
            let fd = super::vfs::vfs_open(&mut t, b"/fat/B.DAT", super::vfs::O_WRONLY | super::vfs::O_CREAT);
            assert!(fd >= 0);
            assert_eq!(super::vfs::vfs_write(&mut t, fd, new.as_ptr(), new.len()), new.len() as i32);
            assert_eq!(super::vfs::vfs_close(&mut t, fd), 0);
        });
        let g = Geom::default();
        let mut unflagged_changes = 0usize;
        for (k, mask, img) in &states {
            // Put the flag bytes back; whatever still differs is real work.
            let mut masked = img.clone();
            masked[0x41] = pristine[0x41];
            for copy in 0..2 {
                let off = (g.rsvd as usize + copy * g.fat_sz32 as usize) * SECTOR + 4;
                masked[off..off + 4].copy_from_slice(&pristine[off..off + 4]);
            }
            if masked != pristine {
                unflagged_changes += 1;
                assert!(is_dirty(img), "cut in epoch {k} subset {mask:#b}: the volume changed and reads clean");
            }
        }
        assert!(unflagged_changes > 0, "no state held real work: the window was not reached");
        assert!(states.iter().any(|(_, _, i)| is_dirty(i)), "no state ever held the flag");
    }

    /// **A clean flag means nothing leaked.** Cut anywhere through an
    /// unmount that has a create, a directory and a queued in-place write to
    /// finish: a state that reads clean must already hold a volume the tree
    /// accounts for, cluster by cluster.
    ///
    /// **Canary.** `fat-clean-early-canary`: the flag goes out ahead of the
    /// flush that makes the rest durable.
    #[test]
    fn s3_a_clean_flag_cut_anywhere_through_an_unmount_means_nothing_leaked() {
        let _g = serial();
        let pristine = fresh_image();
        let new = pattern(900, 0x55);
        swap_medium(pristine.clone());
        for s in 0..Geom::default().total_sectors as u32 { fat32::fat32_cache_invalidate(s); }
        assert_eq!(fat32::fat32_mount(), Ok(()));
        let base = disk_durable_image();
        let _ = disk_take_log();
        assert_eq!(crate::root_io::write_file(&name(b"A", b"DAT"), &new), Ok(()));
        assert_eq!(fat32::fat32_mkdir(fat32::Volume::assume_mounted(), b"/D1"), Ok(()));
        super::vfs_open_close::vfs_once();
        let mut t = super::vfs::ScratchFds::new();
        let fd = super::vfs::vfs_open(&mut t, b"/fat/B.DAT", super::vfs::O_WRONLY | super::vfs::O_CREAT);
        assert!(fd >= 0);
        assert_eq!(super::vfs::vfs_write(&mut t, fd, new.as_ptr(), new.len()), new.len() as i32);
        assert_eq!(super::vfs::vfs_close(&mut t, fd), 0);
        assert_eq!(fat32::fat32_unmount(fat32::Volume::assume_mounted()), Ok(()));
        let log = disk_take_log();
        let states = crash_states(&base, &log);
        let mut clean_states = 0usize;
        for (k, mask, img) in &states {
            if is_dirty(img) { continue; }
            clean_states += 1;
            match leaked(img) {
                Ok(l) if l.is_empty() => {}
                Ok(l) => panic!("cut in epoch {k} subset {mask:#b}: reads clean, leaks {} clusters", l.len()),
                Err(why) => panic!("cut in epoch {k} subset {mask:#b}: reads clean, tree unsound: {why}"),
            }
        }
        assert!(clean_states > 0, "no state ever read clean: the unmount's flag was not exercised");
        assert!(states.iter().any(|(_, _, i)| is_dirty(i)), "no state read dirty");
    }

    /// A dirty volume with a file, a subdirectory holding a file, and three
    /// leaked clusters (a two-cluster chain and a single). Returns the image
    /// and the files' contents.
    fn dirty_volume_with_leaks() -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        let a = pattern(1400, 0x10);
        let f = pattern(700, 0x70);
        remount(fresh_image());
        assert_eq!(crate::root_io::write_file(&name(b"A", b"DAT"), &a), Ok(()));
        assert_eq!(fat32::fat32_mkdir(fat32::Volume::assume_mounted(), b"/D1"), Ok(()));
        let h = fat32::fat32_open(fat32::Volume::assume_mounted(), b"/D1/F.DAT",
            fat32::open_flags::WRITE | fat32::open_flags::CREATE).expect("create in a subdirectory");
        assert_eq!(fat32::fat32_write(h, &f), Ok(f.len()));
        assert_eq!(fat32::fat32_close(h), Ok(()));
        assert_eq!(fat32::fat32_sync(), Ok(()));
        let mut img = disk_durable_image();
        assert!(is_dirty(&img));
        assert_eq!(leaked(&img), Ok(vec![]), "premise: nothing leaks yet");
        set_fat_all(&mut img, 150, 151);
        set_fat_all(&mut img, 151, 0x0FFF_FFFF);
        set_fat_all(&mut img, 170, 0x0FFF_FFFF);
        assert_eq!(leaked(&img), Ok(vec![150, 151, 170]));
        (img, a, f)
    }

    /// **The mount gives leaked clusters back and keeps every live one.**
    ///
    /// **Canaries.** `fat-no-repair-canary`: nothing is reclaimed.
    /// `fat-check-no-mark-canary`: a file's chain is not claimed, so the
    /// check frees live data.
    #[test]
    fn s3_the_mount_check_reclaims_leaked_clusters_and_keeps_live_data() {
        let _g = serial();
        let (img, a, f) = dirty_volume_with_leaks();
        remount(img);
        let r = mount_report();
        assert!(r.unclean && r.checked && r.complete, "{r:?}");
        assert_eq!((r.lost_clusters, r.reclaimed, r.cross_linked, r.broken_chains), (3, 3, 0, 0), "{r:?}");
        let after = disk_durable_image();
        assert_eq!(leaked(&after), Ok(vec![]), "the leaks are free on the medium");
        assert_eq!((fat(&after, 150), fat(&after, 151), fat(&after, 170)), (0, 0, 0));
        // Live data is untouched: same bytes through the driver, same chains.
        assert_eq!(read_back(b"/A.DAT").as_deref(), Some(&a[..]));
        let h = fat32::fat32_open(fat32::Volume::assume_mounted(), b"/D1/F.DAT", fat32::open_flags::READ).expect("open");
        let mut got = vec![0u8; f.len()];
        assert_eq!(fat32::fat32_read(h, &mut got), Ok(f.len()));
        assert_eq!(got, f);
        let _ = fat32::fat32_close(h);
        assert_eq!(chain(&after, &name(b"A", b"DAT")).map(|c| c.len()), Ok(3));
        // The free count the volume reports follows (no stale cached count).
        super::vfs_open_close::vfs_once();
        let free = super::vfs::vfs_statfs(b"/fat").expect("statfs").blocks_free;
        let in_fat = (2..2 + data_clusters()).filter(|&c| fat(&after, c) == 0).count() as u64;
        assert_eq!(free, in_fat);
    }

    /// The check runs on a cut volume only: leaks on a volume that says it
    /// was shut down cleanly are left alone (the contract the flag makes).
    #[test]
    fn s3_a_volume_that_reads_clean_is_not_scanned() {
        let _g = serial();
        let (mut img, _, _) = dirty_volume_with_leaks();
        img[0x41] &= !1;
        for copy in 0..2 {
            let g = Geom::default();
            let off = (g.rsvd as usize + copy * g.fat_sz32 as usize) * SECTOR + 4;
            let v = fat1(&img, copy) | CLEAN_BIT;
            img[off..off + 4].copy_from_slice(&v.to_le_bytes());
        }
        assert!(!is_dirty(&img));
        remount(img);
        let r = mount_report();
        assert!(!r.checked && r.reclaimed == 0, "{r:?}");
        assert_eq!(leaked(&disk_durable_image()), Ok(vec![150, 151, 170]));
    }

    /// FAT copies that disagree: copy 0 wins, the others are overwritten.
    ///
    /// **Canary.** `fat-no-repair-canary`.
    #[test]
    fn s3_the_mount_check_makes_the_fat_copies_agree_on_copy_0() {
        let _g = serial();
        let g = Geom::default();
        let (mut img, _, _) = dirty_volume_with_leaks();
        // FAT sector 1 (entries 128..255): not the sector the flag lives in.
        let c0 = (g.rsvd as usize + 1) * SECTOR;
        let c1 = (g.rsvd as usize + g.fat_sz32 as usize + 1) * SECTOR;
        let live = img[c0..c0 + SECTOR].to_vec();
        for b in img[c1..c1 + SECTOR].iter_mut() { *b ^= 0x5A; }
        // And a second differing sector, copy 0 newer in one, older in the other.
        let s2 = (g.rsvd as usize + 2) * SECTOR;
        let s2b = (g.rsvd as usize + g.fat_sz32 as usize + 2) * SECTOR;
        img[s2b + 8] = 0x07;
        remount(img);
        let r = mount_report();
        assert_eq!(r.fat_mismatch, 2, "{r:?}");
        let after = disk_durable_image();
        // Copy 0's sector, less the three leaked clusters the same check
        // gave back (150, 151, 170 live in FAT sector 1).
        let mut want = live.clone();
        for c in [150usize, 151, 170] { want[(c - 128) * 4..(c - 128) * 4 + 4].fill(0); }
        assert_eq!(&after[c0..c0 + SECTOR], &want[..], "copy 0 won");
        assert_eq!(&after[c1..c1 + SECTOR], &want[..], "copy 1 now holds copy 0's sector");
        assert_eq!(&after[s2b..s2b + SECTOR], &after[s2..s2 + SECTOR]);
    }

    /// Damage the scan cannot judge reclaims NOTHING: a directory sector the
    /// device cannot read, and a directory two entries name (cross-linked).
    #[test]
    fn s3_a_scan_that_cannot_finish_reclaims_nothing() {
        let _g = serial();
        let g = Geom::default();
        // (a) an unreadable directory sector.
        let (img, _, _) = dirty_volume_with_leaks();
        let d1 = dirent(&img, &name(b"D1", b"")).expect("D1").0;
        swap_medium(img.clone());
        fs_test_drivers::disk_bad_sector(cluster_sector(&g, d1) as u64);
        for s in 0..g.total_sectors as u32 { fat32::fat32_cache_invalidate(s); }
        assert_eq!(fat32::fat32_mount(), Ok(()));
        let r = mount_report();
        assert!(r.checked && !r.complete && r.reclaimed == 0 && r.lost_clusters == 0 && r.unseen_clusters > 0, "{r:?}");
        // (b) two entries naming one directory: which tree owns the children?
        let (mut img, _, _) = dirty_volume_with_leaks();
        let root = cluster_sector(&g, g.root_clus) * SECTOR;
        let slot = (0..16).map(|e| root + e * 32).find(|&o| img[o] == 0).expect("free slot");
        let src = (0..16).map(|e| root + e * 32).find(|&o| &img[o..o + 11] == &name(b"D1", b"")).expect("D1 slot");
        let ent: Vec<u8> = img[src..src + 32].to_vec();
        img[slot..slot + 32].copy_from_slice(&ent);
        img[slot] = b'E';
        remount(img);
        let r = mount_report();
        assert!(r.checked && !r.complete && r.cross_linked >= 1 && r.reclaimed == 0, "{r:?}");
        // (c) a directory that names itself terminates.
        let (mut img, _, _) = dirty_volume_with_leaks();
        let d1 = dirent(&img, &name(b"D1", b"")).expect("D1").0;
        let base = cluster_sector(&g, d1) * SECTOR;
        // slot 2 of D1: an entry for a directory whose cluster is D1 itself.
        let ent = &mut img[base + 64..base + 96];
        ent[..11].copy_from_slice(&name(b"LOOP", b""));
        ent[11] = 0x10;
        ent[26..28].copy_from_slice(&(d1 as u16).to_le_bytes());
        remount(img);
        let r = mount_report();
        assert!(r.checked && !r.complete && r.reclaimed == 0, "{r:?}");
    }

    /// A medium that refuses writes still mounts; it owes no clear.
    #[test]
    fn s3_a_write_protected_medium_still_mounts() {
        let _g = serial();
        swap_medium(fresh_image());
        fs_test_drivers::disk_write_fail_after(0);
        for s in 0..Geom::default().total_sectors as u32 { fat32::fat32_cache_invalidate(s); }
        assert_eq!(fat32::fat32_mount(), Ok(()));
        let r = mount_report();
        assert!(!r.marked_dirty, "{r:?}");
        assert_eq!(read_back(b"/NOPE.DAT"), None);
        fs_test_drivers::disk_write_fail_clear();
        assert_eq!(fat32::fat32_unmount(fat32::Volume::assume_mounted()), Ok(()));
        assert!(!is_dirty(&disk_durable_image()), "the flag was never written, so nothing to clear");
    }

    // ── The check's verdict (fs-check-mount) ─────────────────────────────
    //
    // Canaries: `fat-check-never-fails-canary` (damage passes, the volume is
    // served read-write), `fat-hard-error-ignored-canary` (a recorded hard
    // error asks for no check).

    const HARD_ERROR_CLEAR: u32 = 0x0400_0000;

    /// `FAT[1]` of every copy with `bits` cleared.
    fn clear_fat1_bits(img: &mut [u8], bits: u32) {
        let g = Geom::default();
        for copy in 0..g.num_fats as usize {
            let off = (g.rsvd as usize + copy * g.fat_sz32 as usize) * SECTOR + 4;
            let v = fat1(img, copy) & !bits;
            img[off..off + 4].copy_from_slice(&v.to_le_bytes());
        }
    }

    /// **A recorded hard error asks for the check**, whatever the clean bit
    /// says, and the clean unmount after a check that passed answers it.
    ///
    /// **Canary.** `fat-hard-error-ignored-canary`.
    #[test]
    fn s3_a_clear_hard_error_bit_asks_for_the_check_and_a_clean_unmount_answers_it() {
        let _g = serial();
        let mut img = fresh_image();
        clear_fat1_bits(&mut img, HARD_ERROR_CLEAR);
        assert!(!is_dirty(&img), "premise: the clean bit is set, only the hard-error bit is clear");
        remount(img);
        let r = mount_report();
        assert!(r.hard_error && !r.unclean && r.checked && r.complete && !r.read_only, "{r:?}");
        assert_eq!(fat32::fat32_unmount(fat32::Volume::assume_mounted()), Ok(()));
        let after = disk_durable_image();
        assert!(fat1(&after, 0) & HARD_ERROR_CLEAR != 0 && fat1(&after, 1) & HARD_ERROR_CLEAR != 0,
            "the clean mark sets the hard-error bit again: {:#x}", fat1(&after, 0));
        remount(after);
        assert!(!mount_report().checked, "{:?}", mount_report());
    }

    /// A dirty volume whose file `A.DAT` has its chain cut: its second
    /// cluster is FREE in the FAT, so the chain runs through a free cluster
    /// and its third cluster is reached by nothing.
    fn dirty_volume_with_a_broken_chain() -> Vec<u8> {
        let (mut img, _, _) = dirty_volume_with_leaks();
        let a = chain(&img, &name(b"A", b"DAT")).expect("premise: A.DAT is sound");
        assert_eq!(a.len(), 3);
        set_fat_all(&mut img, a[1], 0);
        img
    }

    /// **Damage makes the volume read-only** (Kconfig `FS_CHECK_FAILED`'s
    /// default): a broken chain fails the check, the mount still serves the
    /// volume's other files, every write is refused before it reaches the
    /// medium, and the volume stays dirty for the next mount to check again.
    /// The lost clusters are counted.
    ///
    /// **Canary.** `fat-check-never-fails-canary`.
    #[test]
    fn s3_a_broken_chain_fails_the_check_and_the_volume_is_served_read_only() {
        let _g = serial();
        remount(dirty_volume_with_a_broken_chain());
        let r = mount_report();
        assert!(r.checked && r.broken_chains >= 1 && r.failed(), "{r:?}");
        assert!(r.lost_clusters >= 4 && r.reclaimed == 0, "the three leaks and A.DAT's cut-off tail, counted: {r:?}");
        assert!(r.read_only && !r.refused && !r.marked_dirty && fat32::fat32_read_only(), "{r:?}");
        let before = disk_durable_image();
        let h = fat32::fat32_open(fat32::Volume::assume_mounted(), b"/D1/F.DAT", fat32::open_flags::READ).expect("open");
        let mut got = vec![0u8; 700];
        assert_eq!(fat32::fat32_read(h, &mut got), Ok(700), "a sound file still reads");
        let _ = fat32::fat32_close(h);
        assert!(crate::root_io::write_file(&name(b"NEW", b"DAT"), &pattern(600, 3)).is_err(), "a write is refused");
        assert!(fat32::fat32_mkdir(fat32::Volume::assume_mounted(), b"/D2").is_err());
        // Through the VFS: refused at the open, so no page-cached write is
        // ever told it landed.
        super::vfs_open_close::vfs_once();
        let mut t = super::vfs::ScratchFds::new();
        for flags in [super::vfs::O_WRONLY, super::vfs::O_RDWR, super::vfs::O_WRONLY | super::vfs::O_CREAT] {
            let fd = super::vfs::vfs_open(&mut t, b"/fat/D1/F.DAT", flags);
            assert!(fd < 0, "a write-intent open of a read-only volume is refused ({flags:#x}): fd {fd}");
        }
        let fd = super::vfs::vfs_open(&mut t, b"/fat/D1/F.DAT", super::vfs::O_RDONLY);
        assert!(fd >= 0, "a read-only open still works");
        assert_eq!(super::vfs::vfs_close(&mut t, fd), 0);
        assert_eq!(fat32::fat32_unmount(fat32::Volume::assume_mounted()), Ok(()));
        let after = disk_durable_image();
        assert!(after == before, "nothing reached the medium after the verdict");
        assert!(is_dirty(&after), "the volume stays unclean for the next mount");
        remount(after);
        let r = mount_report();
        assert!(r.checked && r.read_only, "checked again: {r:?}");
        assert_eq!(fat32::fat32_unmount(fat32::Volume::assume_mounted()), Ok(()));
    }

    /// The root directory's own chain is the first one walked: a root whose
    /// cluster the FAT calls free fails the check.
    #[test]
    fn s3_a_root_chain_through_a_free_cluster_fails_the_check() {
        let _g = serial();
        let (mut img, _, _) = dirty_volume_with_leaks();
        set_fat_all(&mut img, Geom::default().root_clus, 0);
        remount(img);
        let r = mount_report();
        assert!(r.checked && r.broken_chains >= 1 && r.failed() && r.read_only, "{r:?}");
        assert_eq!((r.lost_clusters, r.reclaimed), (3, 0), "a damaged volume's leaks are counted, not given back: {r:?}");
        assert_eq!(fat32::fat32_unmount(fat32::Volume::assume_mounted()), Ok(()));
    }

    /// What a failed check leads to under either member of the policy, and
    /// what is not a failure: leaked clusters, FAT copies that differ, and a
    /// scan stopped at the check's own limit.
    #[test]
    fn the_check_verdict_follows_the_policy() {
        use fat32::{check_verdict, CheckVerdict};
        let _g = serial();
        remount(dirty_volume_with_a_broken_chain());
        let broken = mount_report();
        assert_eq!(fat32::fat32_unmount(fat32::Volume::assume_mounted()), Ok(()));
        assert_eq!(check_verdict(&broken, false, false), CheckVerdict::ReadOnly);
        assert_eq!(check_verdict(&broken, true, false), CheckVerdict::Refuse);
        let (img, _, _) = dirty_volume_with_leaks();
        remount(img);
        let leaky = mount_report();
        assert_eq!(fat32::fat32_unmount(fat32::Volume::assume_mounted()), Ok(()));
        assert!(leaky.lost_clusters == 3 && !leaky.failed(), "{leaky:?}");
        assert_eq!(check_verdict(&leaky, true, false), CheckVerdict::Serve);
        let limited = fat32::MountReport { complete: false, limited: true, ..leaky };
        assert_eq!(check_verdict(&limited, true, false), CheckVerdict::Serve,
            "the internal volume is served after a limited scan: a writer must not be able to make it read-only");
        assert_eq!(check_verdict(&limited, false, false), CheckVerdict::Serve);
        assert_eq!(check_verdict(&limited, true, true), CheckVerdict::ReadOnly,
            "a removable volume that was not vouched for is read-only, never refused");
        assert_eq!(check_verdict(&limited, false, true), CheckVerdict::ReadOnly);
        let stopped = fat32::MountReport { complete: false, limited: false, ..leaky };
        assert_eq!(check_verdict(&stopped, true, false), CheckVerdict::Refuse, "a scan stopped by a read error is");
        let unchecked = fat32::MountReport { checked: false, ..broken };
        assert_eq!(check_verdict(&unchecked, true, false), CheckVerdict::Serve);
    }

    /// **The check by hand counts and writes nothing** (the toolbox `fsck`,
    /// through `vfs_check`): on a mounted volume that read clean, so its
    /// leaks were left alone, it finds them and a FAT copy that differs, and
    /// the medium is byte for byte what it was.
    #[test]
    fn the_check_by_hand_counts_lost_clusters_and_writes_nothing() {
        let _g = serial();
        let g = Geom::default();
        let (mut img, _, _) = dirty_volume_with_leaks();
        img[0x41] &= !1;
        for copy in 0..2 {
            let off = (g.rsvd as usize + copy * g.fat_sz32 as usize) * SECTOR + 4;
            let v = fat1(&img, copy) | CLEAN_BIT;
            img[off..off + 4].copy_from_slice(&v.to_le_bytes());
        }
        // FAT sector 3 of copy 1 differs from copy 0's.
        img[(g.rsvd as usize + g.fat_sz32 as usize + 3) * SECTOR + 8] ^= 0x01;
        remount(img);
        assert!(!mount_report().checked, "premise: a clean volume is not checked at mount");
        super::vfs_open_close::vfs_once();
        assert_eq!(fat32::fat32_writeback_now(), Ok(()));
        let before = disk_durable_image();
        let r = fat32::fat32_check().expect("mounted");
        assert_eq!((r.lost_clusters, r.reclaimed, r.fat_mismatch, r.broken_chains, r.cross_linked), (3, 0, 1, 0, 0), "{r:?}");
        assert!(r.complete && !r.failed(), "{r:?}");
        let c = super::vfs::vfs_check(b"/fat", false).expect("the mount point");
        assert_eq!((c.problems, c.leaked, c.mismatched, c.complete, c.read_only), (0, 3, 1, true, false), "{c:?}");
        assert_eq!(super::vfs::vfs_check(b"/fat/A.DAT", false).err(), Some(super::vfs::FsErr::NotFound),
            "a path inside the volume is not a volume");
        assert_eq!(fat32::fat32_writeback_now(), Ok(()));
        assert!(disk_durable_image() == before, "the check by hand wrote to the medium");
    }

    /// The directory entry follows the new directory's cluster. A cut that
    /// keeps the entry but not the cluster lists a directory over whatever
    /// the cluster held.
    ///
    /// **Canary.** `mkdir-unordered-canary`.
    #[test]
    fn s3_a_mkdir_cut_anywhere_never_lists_a_directory_without_its_cluster() {
        let _g = serial();
        let g = Geom::default();
        let f = cut_everywhere(fresh_image(),
            || {
                assert_eq!(fat32::fat32_mkdir(fat32::Volume::assume_mounted(), b"/D1"), Ok(()));
                assert_eq!(fat32::fat32_mkdir(fat32::Volume::assume_mounted(), b"/D1/D2"), Ok(()));
            },
            |img| {
                reached(img)?;
                // A directory is listed only over a cluster that holds its '.'.
                let holds_dot = |what: &str, c: u32| {
                    let base = cluster_sector(&g, c) * SECTOR;
                    let dot = &img[base..base + 32];
                    let dot_c = ((u16::from_le_bytes([dot[20], dot[21]]) as u32) << 16)
                        | u16::from_le_bytes([dot[26], dot[27]]) as u32;
                    if dot[0] == b'.' && dot_c == c { Ok(()) } else {
                        Err(format!("{what} is listed over cluster {c} that does not hold its '.' entry"))
                    }
                };
                let Some((d1, _)) = dirent(img, &name(b"D1", b"")) else { return Ok(()) };
                holds_dot("D1", d1)?;
                // D2 is D1's first child: the entry after "." and "..".
                let e = cluster_sector(&g, d1) * SECTOR + 64;
                if &img[e..e + 11] == &name(b"D2", b"") {
                    let d2 = ((u16::from_le_bytes([img[e + 20], img[e + 21]]) as u32) << 16)
                        | u16::from_le_bytes([img[e + 26], img[e + 27]]) as u32;
                    holds_dot("D1/D2", d2)?;
                }
                Ok(())
            });
        println!("mkdir: {f} flushes");
    }

    /// Every cut state of every operation above, after its mount's check:
    /// nothing leaked, the tree sound. (`cut_everywhere` itself runs
    /// `leaked` on each state; this one proves the check is what makes it so
    /// by cutting a create whose allocation can outlive the cut.)
    ///
    /// **Canary.** `fat-no-repair-canary`.
    #[test]
    fn s3_a_cut_create_leaks_nothing_after_the_next_mount() {
        let _g = serial();
        let new = pattern(900, 0x2B);
        cut_everywhere(fresh_image(),
            || assert_eq!(crate::root_io::write_file(&name(b"A", b"DAT"), &new), Ok(())),
            |img| match leaked(img) {
                Ok(l) if l.is_empty() => Ok(()),
                Ok(l) => Err(format!("{} clusters leaked: {l:?}", l.len())),
                Err(why) => Err(why),
            });
    }

    // ── The atomic replace ───────────────────────────────────────────────

    fn replace(path: &[u8], data: &[u8]) -> Result<(), super::vfs::FsErr> {
        super::vfs_open_close::vfs_once();
        super::vfs::vfs_replace_file(path, data)
    }

    #[test]
    fn s3_replace_swaps_the_contents_and_leaves_no_temp() {
        let _g = serial();
        let n = name(b"CFG", b"BIN");
        let (old, new) = (pattern(OLD, 0x11), pattern(NEW, 0x77));
        remount(with_file(&n, &old));
        assert_eq!(replace(b"/fat/CFG.BIN", &new), Ok(()));
        assert_eq!(read_back(b"/CFG.BIN").as_deref(), Some(&new[..]));
        assert_eq!(read_back(b"/AZREPL.TMP"), None, "no temp left");
        // Absent target: created. Empty contents: an empty file.
        assert_eq!(replace(b"/fat/NEW.BIN", &old), Ok(()));
        assert_eq!(read_back(b"/NEW.BIN").as_deref(), Some(&old[..]));
        assert_eq!(replace(b"/fat/CFG.BIN", b""), Ok(()));
        assert_eq!(read_back(b"/CFG.BIN").as_deref(), Some(&b""[..]));
        assert_eq!(fat32::fat32_sync(), Ok(()));
        let img = disk_durable_image();
        assert_eq!(chain(&img, &n), Ok(vec![]));
        assert_eq!(leaked(&img), Ok(vec![]), "the replaced chains are free");
    }

    #[test]
    fn s3_replace_refuses_the_reserved_name_and_a_directory_and_clears_a_stale_temp() {
        use super::vfs::FsErr;
        let _g = serial();
        remount(with_file(&name(b"CFG", b"BIN"), &pattern(100, 1)));
        assert_eq!(replace(b"/fat/AZREPL.TMP", b"x"), Err(FsErr::Invalid));
        assert_eq!(fat32::fat32_mkdir(fat32::Volume::assume_mounted(), b"/SUB"), Ok(()));
        assert_eq!(replace(b"/fat/SUB", b"x"), Err(FsErr::IsDir));
        // A temp left by an earlier cut is replaced, not appended to.
        assert_eq!(crate::root_io::write_file(&name(b"AZREPL", b"TMP"), &pattern(300, 9)), Ok(()));
        assert_eq!(replace(b"/fat/CFG.BIN", &pattern(50, 2)), Ok(()));
        assert_eq!(read_back(b"/CFG.BIN"), Some(pattern(50, 2)));
        assert_eq!(read_back(b"/AZREPL.TMP"), None);
    }

    /// **The replace, cut anywhere**: the old file or the new one, whole,
    /// and a chain behind it; never an empty or half-written file in
    /// between. A temp file may be left; nothing else. Write-back and
    /// write-through, which order their writes differently.
    ///
    /// **Canaries.** `replace-in-place-canary` (truncate + write in place:
    /// write-through leaves an empty file as a cut state; write-back's
    /// ahead-written entry hides that, so only the write-through run is
    /// red), `replace-no-fsync-canary`.
    fn replace_existing_cut_anywhere() {
        let n = name(b"CFG", b"BIN");
        let (old, new) = (pattern(OLD, 0x11), pattern(NEW, 0x77));
        let f = cut_everywhere(with_file(&n, &old),
            || assert_eq!(replace(b"/fat/CFG.BIN", &new), Ok(())),
            |img| {
                if let Some(l) = leaked(img)?.first() { return Err(format!("cluster {l} leaked")); }
                one_of(&n, b"/CFG.BIN", img, &[Some(&old[..]), Some(&new[..])])
            });
        println!("replace over an existing file: {f} flushes");
    }

    /// The same for a name that does not exist yet: nothing, or the new file
    /// whole. This is the rename-to-a-new-name arm (one directory-entry
    /// rewrite), which a replace may not let outrun the temp file's data.
    fn replace_creating_cut_anywhere() {
        let n = name(b"CFG", b"BIN");
        let new = pattern(NEW, 0x77);
        let f = cut_everywhere(fresh_image(),
            || assert_eq!(replace(b"/fat/CFG.BIN", &new), Ok(())),
            |img| {
                if let Some(l) = leaked(img)?.first() { return Err(format!("cluster {l} leaked")); }
                one_of(&n, b"/CFG.BIN", img, &[None, Some(&new[..])])
            });
        println!("replace creating the name: {f} flushes");
    }

    /// The temp file is made durable BEFORE the rename. A cut test cannot see
    /// it on FAT32 (its write order already keeps the entry behind the data,
    /// so dropping the flush loses nothing a cut can observe); it is the
    /// portable recipe for a backend whose rename carries no such order. So
    /// the order is pinned in the device log, write-through, where every
    /// write is visible: the directory-entry sector is written twice at the
    /// end (the temp's entry, then the rename's), and a flush separates them.
    ///
    /// **Canary.** `replace-no-fsync-canary`: no flush between the two.
    #[test]
    fn s3_a_replace_flushes_the_temp_before_it_renames_it() {
        let _g = serial();
        let _wt = super::write_through();
        remount(fresh_image());
        super::vfs_open_close::vfs_once();
        let _ = disk_take_log();
        assert_eq!(replace(b"/fat/CFG.BIN", &pattern(NEW, 0x77)), Ok(()));
        let ev = disk_take_log();
        let root = cluster_sector(&Geom::default(), 2) as u64;
        let at: Vec<usize> = ev.iter().enumerate()
            .filter(|(_, e)| matches!(e, LogEntry::Write(s, _) if *s == root))
            .map(|(i, _)| i).collect();
        assert!(at.len() >= 2, "the entry sector is written for the temp and for the rename");
        let (a, b) = (at[at.len() - 2], at[at.len() - 1]);
        assert!(ev[a..b].contains(&LogEntry::Flush), "the rename's entry write follows a flush of the temp's");
    }

    #[test]
    fn s3_a_replace_of_an_existing_file_cut_anywhere_leaves_the_old_or_the_new() {
        let _g = serial();
        replace_existing_cut_anywhere();
    }

    #[test]
    fn s3_a_replace_that_creates_the_name_cut_anywhere_leaves_nothing_or_the_new_file() {
        let _g = serial();
        replace_creating_cut_anywhere();
    }

    #[test]
    fn s3_write_through_a_replace_of_an_existing_file_cut_anywhere_leaves_the_old_or_the_new() {
        let _g = serial();
        let _wt = super::write_through();
        replace_existing_cut_anywhere();
    }

    #[test]
    fn s3_write_through_a_replace_that_creates_the_name_cut_anywhere_leaves_nothing_or_the_new_file() {
        let _g = serial();
        let _wt = super::write_through();
        replace_creating_cut_anywhere();
    }

    /// **The crash log's rotation, cut anywhere**: `CRASH.LOG` is the
    /// previous full log or the one new entry, never empty in between (the
    /// black box is the one file a cut must not blank). Write-through, where
    /// a truncate-then-write shows its empty state.
    ///
    /// **Canary.** Replacing `replace_log`'s `vfs_replace_file` with the plain
    /// truncate-and-write turns this row red.
    #[test]
    fn s3_a_rotated_crash_log_cut_anywhere_is_the_old_log_or_the_new_entry() {
        let _g = serial();
        let _wt = super::write_through();
        let n = name(b"CRASH", b"LOG");
        let old = pattern(OLD, 0x11);
        let entry = pattern(60, 0x5A);
        let f = cut_everywhere(with_file(&n, &old),
            || {
                let mut t = super::vfs::ScratchFds::new();
                super::vfs_open_close::vfs_once();
                let o = super::crash_log::record_entry_with_cap(&mut t, &entry, OLD);
                assert!(o.rotated && o.write == super::crash_log::WriteResult::Written);
            },
            |img| {
                if let Some(l) = leaked(img)?.first() { return Err(format!("cluster {l} leaked")); }
                one_of(&n, b"/CRASH.LOG", img, &[Some(&old[..]), Some(&entry[..])])
            });
        println!("rotated crash log: {f} flushes");
    }

    // ── Discard and FUA (Kconfig `BLK_DISCARD`, `BLK_FUA`) ──────────────────

    /// A released chain is discarded when its unlinking write is durable and
    /// while it is still allocated.
    mod discard_fua {
        use super::*;
        use fs_test_drivers::{
            disk_discard, disk_discard_calls, disk_flushes, disk_fua, disk_image, disk_on_discard, disk_take_discards,
            disk_writeback,
        };

        /// The sectors of `clusters`, as the device sees them.
        fn sectors_of(clusters: &[u32]) -> Vec<u64> {
            let g = Geom::default();
            let mut v = Vec::new();
            for &c in clusters {
                let first = cluster_sector(&g, c) as u64;
                v.extend(first..first + g.spc as u64);
            }
            v.sort();
            v
        }

        fn covered(d: &[fs_test_drivers::DiscardEntry]) -> Vec<u64> {
            let mut v: Vec<u64> = d.iter().flat_map(|e| e.sector..e.sector + e.count as u64).collect();
            v.sort();
            v
        }

        /// **The discard comes after the flush that makes the unlink durable
        /// and before the free.** The old chain of an in-place rewrite is held
        /// until the fsync's flush; then its runs are discarded and only then
        /// are its FAT entries freed. At the fsync's return the durable image
        /// shows all three: the name no longer reaches the old chain, its
        /// sectors read zero, and its FAT entries are not yet free (the frees
        /// are the next epoch's).
        ///
        /// **Canary.** Discarding the held chain when it is taken away, before
        /// the flush (`defer_free`), turns the `flushes_before` bound red;
        /// freeing before the discard (`release_held`) turns the statfs check
        /// red: the chain is already free while it is being discarded.
        #[test]
        fn a_released_chain_is_discarded_after_its_unlink_is_durable_and_before_it_is_freed() {
            host_needs!(fs_test_drivers::blkdev::DISCARD, "CONFIG_BLK_DISCARD_OFF=n");
            let _g = serial();
            let n = name(b"REC", b"DAT");
            let old = pattern(OLD, 0x11);
            let new = pattern(NEW, 0x77);
            let img = with_file(&n, &old);
            let old_chain = chain(&img, &n).expect("sound");
            remount(img);
            disk_writeback();
            disk_discard(true);
            super::super::vfs_open_close::vfs_once();
            let _ = disk_take_discards();
            let flushes0 = disk_flushes();
            // What statfs says while the chain is being discarded: it is no
            // longer held, and must not be free yet.
            static FREE_AT_DISCARD: std::sync::Mutex<Vec<u64>> = std::sync::Mutex::new(Vec::new());
            FREE_AT_DISCARD.lock().unwrap().clear();
            disk_on_discard(Some(|_| {
                let free = super::super::vfs::vfs_statfs(b"/fat").expect("statfs").blocks_free;
                FREE_AT_DISCARD.lock().unwrap().push(free);
            }));
            let _ = rewrite_in_place(&new);
            disk_on_discard(None);
            let free_after = super::super::vfs::vfs_statfs(b"/fat").expect("statfs").blocks_free;
            let at = FREE_AT_DISCARD.lock().unwrap().clone();
            assert!(!at.is_empty(), "premise: the hook saw the discard");
            assert!(at.iter().all(|&f| f + old_chain.len() as u64 <= free_after),
                "the chain was already free when it was discarded: free {at:?} at the discard, {free_after} after");
            let d = disk_take_discards();
            assert_eq!(covered(&d), sectors_of(&old_chain), "exactly the old chain's sectors");
            assert!(d.iter().all(|e| e.flushes_before > flushes0),
                "a discard before the flush that makes the unlink durable: {d:?}");
            let durable = disk_durable_image();
            let named = chain(&durable, &n).expect("sound");
            assert!(named.iter().all(|c| !old_chain.contains(c)), "the durable name still reaches the old chain");
            for s in sectors_of(&old_chain) {
                let off = s as usize * SECTOR;
                assert!(durable[off..off + SECTOR].iter().all(|&b| b == 0), "sector {s} was not discarded");
            }
            assert!(old_chain.iter().all(|&c| fat(&durable, c) != 0), "the chain was freed before its discard was durable");
            assert_eq!(fat32::fat32_writeback_now(), Ok(()));
            let durable = disk_durable_image();
            assert!(old_chain.iter().all(|&c| fat(&durable, c) == 0), "the free reached the medium");
            assert_eq!(read_back(b"/REC.DAT").as_deref(), Some(&new[..]), "the new file is intact");
        }

        /// **Batched gathers, online goes chain by chain.** Two chains are held
        /// (two truncating rewrites, no fsync between) and released by one
        /// flush: `batched` discards the runs of both in one call, `online`
        /// makes one call for each.
        #[test]
        fn batched_discards_the_chains_of_one_flush_together() {
            host_needs!(fs_test_drivers::blkdev::DISCARD, "CONFIG_BLK_DISCARD_OFF=n");
            let _g = serial();
            let n = name(b"REC", b"DAT");
            let img = with_file(&n, &pattern(OLD, 0x11));
            let old_chain = chain(&img, &n).expect("sound");
            remount(img);
            disk_writeback();
            disk_discard(true);
            super::super::vfs_open_close::vfs_once();
            let mut t = super::super::vfs::ScratchFds::new();
            let v = pattern(NEW, 0x42);
            for _ in 0..2 {
                let fd = super::super::vfs::vfs_open(&mut t, b"/fat/REC.DAT",
                    super::super::vfs::O_WRONLY | super::super::vfs::O_TRUNC);
                assert!(fd >= 0);
                assert_eq!(super::super::vfs::vfs_write(&mut t, fd, v.as_ptr(), v.len()), v.len() as i32);
                assert_eq!(super::super::vfs::vfs_close(&mut t, fd), 0);
            }
            assert!(fat32::fat32_held_clusters() as usize > old_chain.len(), "premise: two chains held");
            let calls0 = disk_discard_calls();
            assert_eq!(fat32::fat32_sync(), Ok(()));
            let calls = disk_discard_calls() - calls0;
            let d = disk_take_discards();
            let got = covered(&d);
            for s in sectors_of(&old_chain) {
                assert!(got.contains(&s), "sector {s} of the first chain was not discarded");
            }
            let want = if azos_limits::BLK_DISCARD_BATCHED { 1 } else { 2 };
            assert_eq!(calls, want, "device discard calls for two chains: {d:?}");
        }

        /// **A device that has no discard is asked once**, then left alone
        /// until the next mount; the frees go on.
        #[test]
        fn a_refusal_switches_discard_off_until_the_next_mount() {
            host_needs!(fs_test_drivers::blkdev::DISCARD, "CONFIG_BLK_DISCARD_OFF=n");
            let _g = serial();
            let n = name(b"REC", b"DAT");
            let img = with_file(&n, &pattern(OLD, 0x11));
            let old_chain = chain(&img, &n).expect("sound");
            remount(img);
            disk_writeback();
            disk_discard(false);
            super::super::vfs_open_close::vfs_once();
            let _ = rewrite_in_place(&pattern(NEW, 0x77));
            assert_eq!(disk_discard_calls(), 1, "the first release asked");
            let _ = rewrite_in_place(&pattern(OLD, 0x33));
            let _ = rewrite_in_place(&pattern(NEW, 0x55));
            assert_eq!(disk_discard_calls(), 1, "and nobody asked again");
            assert_eq!(fat32::fat32_writeback_now(), Ok(()));
            let durable = disk_durable_image();
            assert!(old_chain.iter().all(|&c| fat(&durable, c) == 0), "the frees did not wait for a discard");
            // A new mount asks again.
            let again = disk_image();
            remount(again);
            disk_discard(true);
            super::super::vfs_open_close::vfs_once();
            let _ = rewrite_in_place(&pattern(OLD, 0x44));
            assert_eq!(disk_discard_calls(), 1, "the next mount asked afresh");
        }

        /// **A commit run is the flush.** With a native FUA the fsync of an
        /// in-place rewrite ends with a run that is PREFLUSH | FUA, and the
        /// explicit flush that followed is gone: two flushes become one.
        /// Without (`BLK_FUA` off, or a device with no FUA) it is two, as ever.
        /// Either way the file is durable when the fsync returns.
        ///
        /// **Canary.** Making every run of the pass a commit run (dropping the
        /// `dirty_count` test in `wb_write_back`) puts a flush behind each
        /// epoch's run: four flushes, and this row goes red.
        #[test]
        fn a_fua_commit_run_replaces_the_flush_behind_the_fsync() {
            let _g = serial();
            let n = name(b"REC", b"DAT");
            let old = pattern(OLD, 0x11);
            let new = pattern(NEW, 0x77);
            remount(with_file(&n, &old));
            disk_writeback();
            disk_fua(true);
            super::super::vfs_open_close::vfs_once();
            let want = if azos_limits::BLK_FUA { 1 } else { 2 };
            assert_eq!(rewrite_in_place(&new), (0, want), "(before fsync, fsync) flushes");
            // A power cut now: the durable image is the new file.
            remount(disk_durable_image());
            let durable = disk_durable_image();
            one_of(&n, b"/REC.DAT", &durable, &[Some(&new[..])]).expect("durable at the fsync's return");
        }

        /// **The same cut test as the plain rewrite's, on a device with FUA**:
        /// the model keeps a FUA run among the writes a cut may lose, which
        /// includes the states a real FUA leaves.
        #[test]
        fn a_fua_commit_run_cut_anywhere_leaves_old_empty_or_new() {
            let _g = serial();
            let n = name(b"REC", b"DAT");
            let old = pattern(OLD, 0x11);
            let new = pattern(NEW, 0x77);
            let f = cut_everywhere(with_file(&n, &old),
                || {
                    disk_fua(true);
                    super::super::vfs_open_close::vfs_once();
                    let mut t = super::super::vfs::ScratchFds::new();
                    let fd = super::super::vfs::vfs_open(&mut t, b"/fat/REC.DAT",
                        super::super::vfs::O_WRONLY | super::super::vfs::O_TRUNC);
                    assert!(fd >= 0);
                    assert_eq!(super::super::vfs::vfs_write(&mut t, fd, new.as_ptr(), new.len()), new.len() as i32);
                    assert_eq!(super::super::vfs::vfs_fsync(&mut t, fd), Ok(()));
                    assert_eq!(super::super::vfs::vfs_close(&mut t, fd), 0);
                },
                |img| one_of(&n, b"/REC.DAT", img, &[Some(&old[..]), Some(&b""[..]), Some(&new[..])]));
            println!("fua rewrite: {f} flushes");
        }
    }
}

// ── The shared block cache ─────────────────────────────────────
//
// `bcache.rs` driven directly against a recording device: every read, write
// and flush the cache issues is logged in order, so LRU choice, dirty
// tracking and the epoch ordering rule are asserted on the device's view,
// not on the cache's own bookkeeping.
#[cfg(test)]
mod bcache_tests {
    use super::bcache::{BlockCache, BlockDev, BlockError, CacheStats, ConfigError, IoError, Mode};
    use azos_drv_api::block::{BlockData, BlockOp, BlockReq, Geometry, FLAG_PREFLUSH, SECTOR};

    #[derive(Clone, Debug, PartialEq, Eq)]
    enum Ev { R(u64, u32), W(u64, u32, u8), F }

    struct Dev {
        data: Vec<u8>,
        log: Vec<Ev>,
        fail_writes: bool,
        fail_flush: bool,
        /// A device with no volatile cache: its flush is `Unsupported`.
        flush_unsupported: bool,
    }

    impl Dev {
        fn new(sectors: usize) -> Self {
            let data = (0..sectors * 512).map(|i| (i / 512) as u8).collect();
            Dev { data, log: Vec::new(), fail_writes: false, fail_flush: false, flush_unsupported: false }
        }
        fn take(&mut self) -> Vec<Ev> { core::mem::take(&mut self.log) }
    }

    impl BlockDev for Dev {
        fn geometry(&self) -> Geometry {
            Geometry { sectors: (self.data.len() / SECTOR) as u64, fua: false }
        }
        fn submit(&mut self, req: BlockReq<'_>) -> Result<(), BlockError> {
            let off = req.sector as usize * SECTOR;
            let len = req.count as usize * SECTOR;
            match (req.op, req.data) {
                (BlockOp::Read, BlockData::Read(buf)) => {
                    if buf.len() != len || off + len > self.data.len() { return Err(BlockError::Io); }
                    buf.copy_from_slice(&self.data[off..off + len]);
                    self.log.push(Ev::R(req.sector, req.count));
                    Ok(())
                }
                (BlockOp::Write, BlockData::Write(buf)) => {
                    if req.flags & FLAG_PREFLUSH != 0 {
                        match self.flush() {
                            Ok(()) | Err(BlockError::Unsupported) => {}
                            Err(_) => return Err(BlockError::PreFlush),
                        }
                    }
                    if self.fail_writes { return Err(BlockError::Io); }
                    if buf.len() != len || off + len > self.data.len() { return Err(BlockError::Io); }
                    self.data[off..off + len].copy_from_slice(buf);
                    self.log.push(Ev::W(req.sector, req.count, buf[0]));
                    Ok(())
                }
                (BlockOp::Flush, _) => {
                    if self.flush_unsupported { return Err(BlockError::Unsupported); }
                    if self.fail_flush { return Err(BlockError::Io); }
                    self.log.push(Ev::F);
                    Ok(())
                }
                _ => Err(BlockError::Invalid),
            }
        }
    }

    fn blk(size: usize, fill: u8) -> Vec<u8> { vec![fill; size] }

    /// **LRU, counted.** Four 512 B lines; after 0..3 are read and 0 is
    /// touched again, reading 4 must evict 1 (the least recently used), not
    /// 0. Hits and misses are counted on the way.
    ///
    /// **Canary.** Pick the MOST recently used clean line in `pick_victim`
    /// (`t.last_use > b`): block 0 is evicted and its re-read goes to the
    /// device, so the event assertion fails.
    #[test]
    fn lru_evicts_the_least_recently_used_line_and_counts() {
        let mut dev = Dev::new(64);
        let mut c: BlockCache<2048, 4> = BlockCache::new(512, Mode::WriteThrough);
        let mut b = blk(512, 0);
        for n in 0..4 { c.read(&mut dev, n, &mut b).unwrap(); }
        c.read(&mut dev, 0, &mut b).unwrap();
        assert_eq!(b[0], 0);
        dev.take();
        c.read(&mut dev, 4, &mut b).unwrap();
        c.read(&mut dev, 0, &mut b).unwrap();
        c.read(&mut dev, 1, &mut b).unwrap();
        assert_eq!(dev.take(), vec![Ev::R(4, 1), Ev::R(1, 1)], "block 0 was evicted instead of 1");
        assert_eq!(c.stats(), CacheStats { hits: 2, misses: 6, writebacks: 0, ordering_flushes: 0 });
    }

    /// **1 KiB and 4 KiB blocks address the right sectors**, from a base LBA
    /// (a partition start), and a block size that does not tile the storage
    /// is refused.
    ///
    /// **Canary.** Drop `base_lba` from `lba_of`: the 4 KiB read lands at
    /// LBA 16, not 116.
    #[test]
    fn one_and_four_kib_blocks_map_to_the_right_lbas() {
        let mut dev = Dev::new(256);
        let mut c: BlockCache<8192, 8> = BlockCache::new(1024, Mode::WriteBack);
        assert_eq!(c.line_count(), 8);
        let mut b = blk(1024, 0);
        c.read(&mut dev, 3, &mut b).unwrap();
        assert_eq!((b[0], b[512]), (6, 7), "1 KiB block 3 is sectors 6 and 7");
        c.configure(4096, Mode::WriteBack, 100).unwrap();
        assert_eq!(c.line_count(), 2);
        let mut b4 = blk(4096, 0);
        c.read(&mut dev, 2, &mut b4).unwrap();
        assert_eq!(dev.take(), vec![Ev::R(6, 2), Ev::R(116, 8)]);
        assert_eq!(b4[0], 116);
        assert_eq!(c.configure(3000, Mode::WriteBack, 0), Err(ConfigError::BadBlockSize));
        assert_eq!(c.configure(512, Mode::WriteBack, 0), Err(ConfigError::BadBlockSize),
                   "16 lines of 512 B do not fit 8 tags");
        assert_eq!(c.configure(8192, Mode::WriteBack, 0), Err(ConfigError::BadBlockSize));
        assert_eq!(c.read(&mut dev, 0, &mut blk(1024, 0)), Err(IoError::Range),
                   "a buffer of the wrong block size");
        assert_eq!(c.read(&mut dev, u64::MAX, &mut b4), Err(IoError::Range), "LBA overflow");
    }

    /// **Write-through (FAT32's mode)**: the device sees the write before the
    /// call returns, no line is ever dirty, a present line is updated and a
    /// write miss installs nothing.
    #[test]
    fn write_through_writes_at_once_and_never_dirties() {
        let mut dev = Dev::new(64);
        let mut c: BlockCache<2048, 4> = BlockCache::new(512, Mode::WriteThrough);
        let mut b = blk(512, 0);
        c.read(&mut dev, 1, &mut b).unwrap();
        dev.take();
        c.write(&mut dev, 1, &blk(512, 0xA1)).unwrap();
        c.write(&mut dev, 9, &blk(512, 0xA9)).unwrap();
        assert_eq!(dev.take(), vec![Ev::W(1, 1, 0xA1), Ev::W(9, 1, 0xA9)]);
        assert_eq!(c.dirty_count(), 0);
        c.read(&mut dev, 1, &mut b).unwrap();
        assert_eq!(b[0], 0xA1, "the present line was not updated");
        c.read(&mut dev, 9, &mut b).unwrap();
        assert_eq!(dev.take(), vec![Ev::R(9, 1)], "a write miss installed a line");
        c.sync(&mut dev).unwrap();
        assert_eq!(dev.take(), vec![Ev::F], "write-through sync is the flush alone");
    }

    /// **Write-back defers, and `sync` writes then flushes.**
    #[test]
    fn write_back_defers_until_sync_and_the_flush_comes_last() {
        let mut dev = Dev::new(64);
        let mut c: BlockCache<2048, 4> = BlockCache::new(512, Mode::WriteBack);
        c.write(&mut dev, 7, &blk(512, 0x77)).unwrap();
        c.write(&mut dev, 3, &blk(512, 0x33)).unwrap();
        assert!(dev.take().is_empty(), "write-back touched the device before sync");
        assert_eq!(c.dirty_count(), 2);
        let mut b = blk(512, 0);
        c.read(&mut dev, 7, &mut b).unwrap();
        assert_eq!(b[0], 0x77, "a dirty line must be readable before it is written");
        c.sync(&mut dev).unwrap();
        assert_eq!(dev.take(), vec![Ev::W(3, 1, 0x33), Ev::W(7, 1, 0x77), Ev::F]);
        assert_eq!(c.dirty_count(), 0);
        assert_eq!(c.stats().writebacks, 2);
    }

    /// **A barrier orders epochs, with a flush between them.** Blocks 5 and
    /// 6 are written before the barrier, block 1 after: block 1 must reach
    /// the device after a flush that follows 5 and 6, although it sorts
    /// first by number.
    ///
    /// **Canary.** Delete the ordering flush in `write_line` (the
    /// `if lo < t.epoch` arm): the sequence reads W5, W6, W1, F.
    #[test]
    fn a_barrier_orders_epochs_with_a_flush_between_them() {
        let mut dev = Dev::new(64);
        let mut c: BlockCache<2048, 4> = BlockCache::new(512, Mode::WriteBack);
        c.write(&mut dev, 5, &blk(512, 5)).unwrap();
        c.write(&mut dev, 6, &blk(512, 6)).unwrap();
        c.barrier();
        c.write(&mut dev, 1, &blk(512, 1)).unwrap();
        c.sync(&mut dev).unwrap();
        assert_eq!(dev.take(), vec![Ev::W(5, 1, 5), Ev::W(6, 1, 6), Ev::F, Ev::W(1, 1, 1), Ev::F]);
        assert_eq!(c.stats().ordering_flushes, 1);
    }

    /// **Eviction keeps the order too.** Two lines. Block 0 is dirtied in
    /// epoch 0, blocks 1 and 2 in epoch 1: writing 2 evicts 0 (oldest epoch,
    /// no flush needed), writing 3 then evicts 1, which may only follow a
    /// flush of block 0.
    ///
    /// **Canary.** Same deletion as above: the sequence reads W0, W1.
    #[test]
    fn evicting_a_later_epoch_is_preceded_by_a_flush() {
        let mut dev = Dev::new(64);
        let mut c: BlockCache<1024, 2> = BlockCache::new(512, Mode::WriteBack);
        c.write(&mut dev, 0, &blk(512, 0xA0)).unwrap();
        c.barrier();
        c.write(&mut dev, 1, &blk(512, 0xA1)).unwrap();
        c.write(&mut dev, 2, &blk(512, 0xA2)).unwrap();
        assert_eq!(dev.take(), vec![Ev::W(0, 1, 0xA0)]);
        c.write(&mut dev, 3, &blk(512, 0xA3)).unwrap();
        assert_eq!(dev.take(), vec![Ev::F, Ev::W(1, 1, 0xA1)]);
    }

    /// **Re-dirtying a block of an older, unwritten epoch writes its old
    /// contents first**, so the older epoch is complete on the device before
    /// the block moves forward.
    #[test]
    fn re_dirtying_an_older_epoch_writes_the_old_contents_first() {
        let mut dev = Dev::new(64);
        let mut c: BlockCache<2048, 4> = BlockCache::new(512, Mode::WriteBack);
        c.write(&mut dev, 4, &blk(512, 0x0A)).unwrap();
        c.barrier();
        c.write(&mut dev, 4, &blk(512, 0x0B)).unwrap();
        c.sync(&mut dev).unwrap();
        assert_eq!(dev.take(), vec![Ev::W(4, 1, 0x0A), Ev::F, Ev::W(4, 1, 0x0B), Ev::F]);
    }

    /// **A device with no volatile cache** (its flush is `Unsupported`) takes
    /// the write that asked for a flush ahead of it: the contract of
    /// `FLAG_PREFLUSH`.
    ///
    /// **Canary.** The mock fails the preflush write on `Unsupported`: the
    /// write-back errors and block 3 never reaches the device.
    #[test]
    fn a_device_without_a_cache_takes_the_ordered_write() {
        let mut dev = Dev::new(64);
        dev.flush_unsupported = true;
        let mut c: BlockCache<2048, 4> = BlockCache::new(512, Mode::WriteBack);
        c.write(&mut dev, 2, &blk(512, 2)).unwrap();
        c.barrier();
        c.write(&mut dev, 3, &blk(512, 3)).unwrap();
        c.write_back_all(&mut dev).unwrap();
        assert_eq!(dev.take(), vec![Ev::W(2, 1, 2), Ev::W(3, 1, 3)]);
    }

    /// **A failed write-back keeps the line dirty and stops**: no flush and
    /// nothing of a later epoch follows it.
    #[test]
    fn a_failed_write_back_keeps_the_line_dirty_and_stops() {
        let mut dev = Dev::new(64);
        let mut c: BlockCache<2048, 4> = BlockCache::new(512, Mode::WriteBack);
        c.write(&mut dev, 2, &blk(512, 2)).unwrap();
        c.barrier();
        c.write(&mut dev, 3, &blk(512, 3)).unwrap();
        dev.fail_writes = true;
        assert_eq!(c.sync(&mut dev), Err(IoError::Io));
        assert!(dev.take().is_empty());
        assert_eq!(c.dirty_count(), 2);
        dev.fail_writes = false;
        dev.fail_flush = true;
        assert_eq!(c.sync(&mut dev), Err(IoError::Flush(BlockError::PreFlush)),
                   "a failed ordering flush comes back as PreFlush, the write not made");
        assert_eq!(dev.take(), vec![Ev::W(2, 1, 2)], "epoch 1 was written past a failed ordering flush");
        dev.fail_flush = false;
        c.sync(&mut dev).unwrap();
        assert_eq!(dev.take(), vec![Ev::F, Ev::W(3, 1, 3), Ev::F]);
    }

    /// **Dirty data is never dropped silently.** `configure` refuses while a
    /// line is dirty; `invalidate`/`invalidate_all` say how much they drop.
    #[test]
    fn dirty_lines_are_not_dropped_silently() {
        let mut dev = Dev::new(64);
        let mut c: BlockCache<2048, 4> = BlockCache::new(512, Mode::WriteBack);
        c.write(&mut dev, 1, &blk(512, 1)).unwrap();
        c.write(&mut dev, 2, &blk(512, 2)).unwrap();
        assert_eq!(c.configure(1024, Mode::WriteBack, 0), Err(ConfigError::Dirty));
        assert!(c.invalidate(1));
        assert_eq!(c.invalidate_all(), 1);
        assert_eq!(c.configure(1024, Mode::WriteBack, 0), Ok(()));
    }

    /// **The split path does not cache a read that a write overtook.** A
    /// reader that missed, released the lock and read the device must not
    /// install its (stale) data if the block was written meanwhile.
    ///
    /// **Canary.** Remove `token != self.wseq` from `install`: the stale
    /// bytes are installed and the final lookup hits with them.
    #[test]
    fn install_with_a_stale_token_caches_nothing() {
        let mut c: BlockCache<2048, 4> = BlockCache::new(512, Mode::WriteThrough);
        let mut b = blk(512, 0);
        assert!(!c.lookup(8, &mut b));
        let token = c.lookup_miss_token();
        c.update_if_present(8, &blk(512, 0xEE));
        assert!(!c.install(8, &blk(512, 0x08), token), "stale data was installed");
        assert!(!c.lookup(8, &mut b));
        let token = c.lookup_miss_token();
        assert!(c.install(8, &blk(512, 0x08), token));
        assert!(c.lookup(8, &mut b));
        assert_eq!(b[0], 0x08);
        assert_eq!(c.stats().misses, 2);
    }
}

// ── Partition tables ───────────────────────────────────────────
//
// Three fixtures made by tools other than this parser, so its reading is
// checked against an implementation it did not write:
//   * `mkfs_fat32_lba0.bin` — LBA 0 of `mkfs.fat -C -F 32 -n ROBTOS x 32768`,
//     the Makefile's recipe for every QEMU disk: a superfloppy, no table.
//   * `hdiutil_mbr_lba0.bin` — LBA 0 of `hdiutil create -size 8m -layout
//     MBRSPUD -fs MS-DOS`: one FAT32 (0x0B) partition, LBA 1 + 16383.
//   * `hdiutil_gpt_head.bin` — LBAs 0..33 of the same with `-layout GPTSPUD`:
//     protective MBR, GPT header, 128 x 128 B entries, one partition
//     2048..=14335. The medium is 16384 sectors.
// Everything malformed is derived from these by flipping named fields, with
// the CRCs recomputed when the test is about a field and not about a CRC.
#[cfg(test)]
mod partition_tests {
    use super::partition::{self, crc32_update, parse, PartError, Partition, Scheme, SECTOR};
    use azos_drv_api::block::SECTOR_SHIFT;

    const MKFS_LBA0: &[u8] = include_bytes!("../fixtures/mkfs_fat32_lba0.bin");
    const MBR_LBA0: &[u8] = include_bytes!("../fixtures/hdiutil_mbr_lba0.bin");
    const GPT_HEAD: &[u8] = include_bytes!("../fixtures/hdiutil_gpt_head.bin");
    const HDIUTIL_CAP: u64 = 16384;

    /// A medium of `cap` sectors holding `head` at LBA 0, and a read count.
    struct Medium { img: Vec<u8>, reads: u32 }

    impl Medium {
        fn new(head: &[u8], cap: u64) -> Self {
            let mut img = vec![0u8; cap as usize * SECTOR];
            img[..head.len()].copy_from_slice(head);
            Medium { img, reads: 0 }
        }
        fn parse(&mut self, cap: u64) -> Result<partition::Table, PartError> {
            let img = &self.img;
            let reads = &mut self.reads;
            parse(cap, SECTOR_SHIFT, &mut |lba, buf: &mut [u8; SECTOR]| {
                *reads += 1;
                let o = lba as usize * SECTOR;
                if o + SECTOR > img.len() { return Err(()); }
                buf.copy_from_slice(&img[o..o + SECTOR]);
                Ok(())
            })
        }
    }

    fn le32_put(b: &mut [u8], o: usize, v: u32) { b[o..o + 4].copy_from_slice(&v.to_le_bytes()); }
    fn le64_put(b: &mut [u8], o: usize, v: u64) { b[o..o + 8].copy_from_slice(&v.to_le_bytes()); }

    /// Recompute the GPT entry-array CRC and then the header CRC.
    fn fix_gpt_crcs(img: &mut [u8]) {
        let h = 512;
        let n = u32::from_le_bytes(img[h + 80..h + 84].try_into().unwrap()) as usize;
        let es = u32::from_le_bytes(img[h + 84..h + 88].try_into().unwrap()) as usize;
        let lba = u64::from_le_bytes(img[h + 72..h + 80].try_into().unwrap()) as usize;
        // The helper must survive the fields the tests corrupt: an array
        // that lies outside the image keeps its old CRC.
        let arr = lba.checked_mul(512).and_then(|o| Some((o, o.checked_add(n.checked_mul(es)?)?)));
        if let Some((o, e)) = arr.filter(|&(_, e)| e <= img.len()) {
            let crc = crc32_update(0, &img[o..e]);
            le32_put(img, h + 88, crc);
        }
        le32_put(img, h + 16, 0);
        let hs = (u32::from_le_bytes(img[h + 12..h + 16].try_into().unwrap()) as usize).min(512);
        let hc = crc32_update(0, &img[h..h + hs]);
        le32_put(img, h + 16, hc);
    }

    fn mbr_entry(img: &mut [u8], i: usize, status: u8, ty: u8, start: u32, len: u32) {
        let o = 446 + 16 * i;
        img[o] = status;
        img[o + 4] = ty;
        le32_put(img, o + 8, start);
        le32_put(img, o + 12, len);
    }

    #[test]
    fn crc32_is_the_ieee_one() {
        assert_eq!(crc32_update(0, b"123456789"), 0xCBF4_3926);
        assert_eq!(crc32_update(crc32_update(0, b"1234"), b"56789"), 0xCBF4_3926,
                   "incremental and one-shot must agree");
    }

    /// **The gate image is not a table.** LBA 0 of every QEMU disk is a FAT32
    /// boot sector with `0x55AA`; it must parse as "no partitions", so no
    /// existing image gains a mintable partition. A FAT boot sector whose
    /// entry area holds bytes that WOULD be a valid entry is still a boot
    /// sector.
    ///
    /// **Canary.** Drop `is_fat_boot_sector` from `parse`'s first test: the
    /// crafted sector publishes one MBR partition.
    #[test]
    fn a_mkfs_fat_superfloppy_has_no_partitions() {
        let mut m = Medium::new(MKFS_LBA0, 65536);
        let t = m.parse(65536).unwrap();
        assert_eq!((t.scheme, t.count), (Scheme::None, 0));
        let mut crafted = MKFS_LBA0.to_vec();
        mbr_entry(&mut crafted, 0, 0x80, 0x0C, 2048, 4096);
        let t = Medium::new(&crafted, 65536).parse(65536).unwrap();
        assert_eq!((t.scheme, t.count), (Scheme::None, 0), "a FAT boot sector was read as a table");
        let mut blank = vec![0u8; 512];
        blank[510] = 0x55;
        blank[511] = 0xAA;
        blank[446] = 0x17; // boot code in the entry area, not a status byte
        let t = Medium::new(&blank, 64).parse(64).unwrap();
        assert_eq!(t.scheme, Scheme::None);
        let t = Medium::new(&[0u8; 512], 64).parse(64).unwrap();
        assert_eq!(t.scheme, Scheme::None, "no signature, no table");
    }

    #[test]
    fn an_hdiutil_mbr_reads_as_one_fat32_partition() {
        let t = Medium::new(MBR_LBA0, HDIUTIL_CAP).parse(HDIUTIL_CAP).unwrap();
        assert_eq!(t.scheme, Scheme::Mbr);
        assert_eq!(t.count, 1);
        assert_eq!(t.parts[0], Partition { start: 1, sectors: 16383, mbr_type: 0x0B });
    }

    /// **An hdiutil GPT reads as its one partition**, both CRCs checked.
    #[test]
    fn an_hdiutil_gpt_reads_as_one_partition() {
        let mut m = Medium::new(GPT_HEAD, HDIUTIL_CAP);
        let t = m.parse(HDIUTIL_CAP).unwrap();
        assert_eq!(t.scheme, Scheme::Gpt);
        assert_eq!(t.count, 1);
        assert_eq!(t.parts[0], Partition { start: 2048, sectors: 12288, mbr_type: 0 });
        assert!(m.reads <= 2 + 32 + 32, "reads are bounded by the entry array: {}", m.reads);
    }

    /// **Every malformed MBR is refused whole** — nothing is published from a
    /// table that is wrong somewhere.
    ///
    /// **Canary.** Remove the overlap loop in `accept`: the overlapping
    /// table parses with two partitions.
    #[test]
    fn malformed_mbrs_are_refused() {
        let cap = 10_000u64;
        let base = || { let mut b = vec![0u8; 512]; b[510] = 0x55; b[511] = 0xAA; b };
        let cases: &[(&str, &[(u8, u8, u32, u32)], PartError)] = &[
            ("past the end",   &[(0, 0x83, 9_000, 1_001)], PartError::OutOfRange),
            ("at LBA 0",       &[(0, 0x83, 0, 100)], PartError::OutOfRange),
            ("empty range",    &[(0, 0x83, 100, 0)], PartError::OutOfRange),
            ("type 0, a range",&[(0, 0x00, 100, 10)], PartError::OutOfRange),
            ("u32 wrap",       &[(0, 0x83, u32::MAX, u32::MAX)], PartError::OutOfRange),
            ("overlap",        &[(0, 0x83, 100, 100), (0x80, 0x83, 150, 10)], PartError::Overlap),
            ("same start",     &[(0, 0x83, 100, 1), (0, 0x0C, 100, 1)], PartError::Overlap),
        ];
        for (what, ents, want) in cases {
            let mut b = base();
            for (i, &(st, ty, s, l)) in ents.iter().enumerate() { mbr_entry(&mut b, i, st, ty, s, l); }
            assert_eq!(Medium::new(&b, cap).parse(cap).map(|t| t.count), Err(*want), "{what}");
        }
        // Adjacent is not overlapping; an extended container is kept as is.
        let mut b = base();
        mbr_entry(&mut b, 0, 0x80, 0x0C, 1, 99);
        mbr_entry(&mut b, 1, 0x00, 0x05, 100, 900);
        let t = Medium::new(&b, cap).parse(cap).unwrap();
        assert_eq!(t.count, 2);
        assert_eq!(t.get(1), Some(Partition { start: 100, sectors: 900, mbr_type: 0x05 }));
        assert_eq!(t.get(2), None);
    }

    /// **GPT fields are checked before they are used**, each case changing one
    /// field of the hdiutil table (CRCs recomputed unless the CRC is the
    /// case).
    ///
    /// **Canary.** Delete the `n_entries > GPT_MAX_ENTRIES` test: the
    /// `entries 129` case is read instead of refused (and 129 x 128 B still
    /// fits the medium, so nothing else catches it).
    ///
    /// **Canary.** `let sectors = (last - first) + 1;` in `parse_gpt`: the
    /// `0..=u64::MAX` case panics on overflow (this crate builds with
    /// `overflow-checks`, as the kernel does).
    #[test]
    fn malformed_gpts_are_refused() {
        type Edit = fn(&mut Vec<u8>);
        let cases: &[(&str, Edit, bool, PartError)] = &[
            ("bad signature",  |i| i[512] = b'X', true, PartError::BadGptHeader),
            ("header crc",     |i| i[512 + 16] ^= 1, false, PartError::BadHeaderCrc),
            ("entries crc",    |i| i[1024 + 200] ^= 1, false, PartError::BadEntriesCrc),
            ("header size 91", |i| le32_put(i, 512 + 12, 91), true, PartError::BadGptHeader),
            ("header size 513",|i| le32_put(i, 512 + 12, 513), true, PartError::BadGptHeader),
            ("my_lba 2",       |i| le64_put(i, 512 + 24, 2), true, PartError::BadGptHeader),
            ("last usable past end", |i| le64_put(i, 512 + 48, HDIUTIL_CAP), true, PartError::BadGptHeader),
            ("first > last usable",  |i| le64_put(i, 512 + 40, 0x4000), true, PartError::BadGptHeader),
            ("entries at LBA 1",     |i| le64_put(i, 512 + 72, 1), true, PartError::BadGptHeader),
            ("entries past end",     |i| le64_put(i, 512 + 72, u64::MAX - 3), true, PartError::BadGptHeader),
            ("entries 129",          |i| le32_put(i, 512 + 80, 129), true, PartError::BadGptHeader),
            ("entry size 64",        |i| le32_put(i, 512 + 84, 64), true, PartError::BadGptHeader),
            ("entry size 130",       |i| le32_put(i, 512 + 84, 130), true, PartError::BadGptHeader),
            ("last < first",   |i| le64_put(i, 1024 + 40, 0x7FF), true, PartError::OutOfRange),
            ("below usable",   |i| le64_put(i, 1024 + 32, 1), true, PartError::OutOfRange),
            ("past usable",    |i| le64_put(i, 1024 + 40, 0x3FDF), true, PartError::OutOfRange),
            ("last u64::MAX",  |i| le64_put(i, 1024 + 40, u64::MAX), true, PartError::OutOfRange),
            ("0..=u64::MAX",   |i| { le64_put(i, 1024 + 32, 0); le64_put(i, 1024 + 40, u64::MAX); }, true, PartError::OutOfRange),
            ("overlap",        |i| { let e: Vec<u8> = i[1024..1152].to_vec(); i[1152..1280].copy_from_slice(&e); }, true, PartError::Overlap),
        ];
        for (what, edit, fix, want) in cases {
            let mut img = vec![0u8; HDIUTIL_CAP as usize * SECTOR];
            img[..GPT_HEAD.len()].copy_from_slice(GPT_HEAD);
            edit(&mut img);
            if *fix { fix_gpt_crcs(&mut img); }
            let mut m = Medium { img, reads: 0 };
            assert_eq!(m.parse(HDIUTIL_CAP).map(|t| t.count), Err(*want), "{what}");
        }
    }

    /// **Seventeen used entries are refused, not truncated to sixteen.**
    #[test]
    fn more_partitions_than_the_table_holds_are_refused() {
        let mut img = vec![0u8; HDIUTIL_CAP as usize * SECTOR];
        img[..GPT_HEAD.len()].copy_from_slice(GPT_HEAD);
        let e: Vec<u8> = img[1024..1152].to_vec();
        for k in 0..17u64 {
            let o = 1024 + 128 * k as usize;
            img[o..o + 128].copy_from_slice(&e);
            le64_put(&mut img, o + 32, 2048 + k * 10);
            le64_put(&mut img, o + 40, 2048 + k * 10 + 9);
        }
        fix_gpt_crcs(&mut img);
        assert_eq!(Medium { img: img.clone(), reads: 0 }.parse(HDIUTIL_CAP).map(|t| t.count),
                   Err(PartError::TooMany));
        // Sixteen fit.
        let o = 1024 + 128 * 16;
        img[o..o + 128].fill(0);
        fix_gpt_crcs(&mut img);
        assert_eq!(Medium { img, reads: 0 }.parse(HDIUTIL_CAP).map(|t| t.count), Ok(16));
    }

    /// **Fuzz-ish: no input panics.** Random single-byte and random-field
    /// corruptions of all three fixtures, with and without CRC repair, under
    /// `overflow-checks`; every result must be a table whose partitions lie
    /// inside the medium, or an error. Deterministic (xorshift), 20 000
    /// cases.
    #[test]
    fn corrupted_tables_never_panic_and_never_publish_outside_the_medium() {
        let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
        let mut rnd = move || { x ^= x << 13; x ^= x >> 7; x ^= x << 17; x };
        let fixtures: [&[u8]; 3] = [MKFS_LBA0, MBR_LBA0, GPT_HEAD];
        for n in 0..20_000u32 {
            let f = fixtures[(n % 3) as usize];
            let cap = [64u64, 2048, HDIUTIL_CAP][(rnd() % 3) as usize];
            let mut img = vec![0u8; HDIUTIL_CAP as usize * SECTOR];
            img[..f.len()].copy_from_slice(f);
            for _ in 0..(1 + rnd() % 4) {
                let region = rnd() % 3;
                let off = match region { 0 => 446 + (rnd() % 66) as usize, 1 => 512 + (rnd() % 96) as usize, _ => 1024 + (rnd() % 256) as usize };
                img[off] = rnd() as u8;
            }
            if f.len() > 512 && rnd() % 2 == 0 { fix_gpt_crcs(&mut img); }
            let mut m = Medium { img, reads: 0 };
            if let Ok(t) = m.parse(cap) {
                assert!(t.count <= partition::MAX_PARTS);
                for p in &t.parts[..t.count] {
                    assert!(p.sectors > 0 && p.start > 0 && p.start + p.sectors <= cap,
                            "case {n}: {p:?} outside a {cap}-sector medium");
                }
            }
            assert!(m.reads <= 2 + 2 * 128, "case {n}: {} reads", m.reads);
        }
    }

    /// **The published table**: first publish wins, `contains` is exact at
    /// both edges, a zero count is one sector, overflow is outside.
    ///
    /// **Canary.** Make `contains` test `end <= start + len + 1`: the
    /// one-past-the-end write is admitted.
    #[test]
    fn the_published_table_bounds_exactly() {
        let _g = super::serial();
        partition::reset_for_tests();
        let t = Medium::new(GPT_HEAD, HDIUTIL_CAP).parse(HDIUTIL_CAP).unwrap();
        assert!(partition::publish(&t));
        let other = Medium::new(MBR_LBA0, HDIUTIL_CAP).parse(HDIUTIL_CAP).unwrap();
        assert!(!partition::publish(&other), "a second publish changed the table");
        assert_eq!(partition::partition(0), Some((2048, 12288)));
        assert_eq!(partition::partition(1), None);
        assert!(partition::contains(0, 2048, 1));
        assert!(partition::contains(0, 14335, 1));
        assert!(partition::contains(0, 2048, 12288));
        assert!(!partition::contains(0, 14335, 2), "one sector past the end");
        assert!(!partition::contains(0, 2047, 1), "one sector before the start");
        assert!(!partition::contains(0, 14336, 0), "a zero count is still a sector");
        assert!(!partition::contains(0, u64::MAX, 2));
        assert!(!partition::contains(1, 2048, 1), "no partition 1");
        partition::reset_for_tests();
        assert_eq!(partition::partition(0), None);
    }
}

// ── The AzOS records partition (GPT) ──────────────────────────────
//
// A whole GPT medium built here the way `tools/image/make_parted_disk.py --gpt`
// builds the gate's: protective MBR, primary header and 128 x 128 B array,
// a FAT partition at 2048 + 100, the records partition (8 sectors) right
// after it, the backup array and header in the last 33 sectors.
#[cfg(test)]
mod records_partition_tests {
    use super::partition::{self, crc32_update, parse, verify_backup, PartError, Partition, SECTOR,
                           GPT_RECORDS_GUID, MBR_RECORDS};
    use azos_drv_api::block::SECTOR_SHIFT;

    const FAT_GUID: [u8; 16] =
        [0xA2, 0xA0, 0xD0, 0xEB, 0xE5, 0xB9, 0x33, 0x44, 0x87, 0xC0, 0x68, 0xB6, 0xB7, 0x26, 0x99, 0xC7];
    const REC: u64 = 2148;
    const LAST_USABLE: u64 = REC + 7;
    const CAP: u64 = LAST_USABLE + 1 + 32 + 1;
    const BACKUP_ARRAY: u64 = CAP - 33;

    fn put32(b: &mut [u8], o: usize, v: u32) { b[o..o + 4].copy_from_slice(&v.to_le_bytes()); }
    fn put64(b: &mut [u8], o: usize, v: u64) { b[o..o + 8].copy_from_slice(&v.to_le_bytes()); }
    fn at(lba: u64) -> usize { lba as usize * SECTOR }

    /// Write the header at `lba` (pointing at `alt` and its array at
    /// `entries`), CRCs computed over the array that is there.
    fn header(img: &mut [u8], lba: u64, alt: u64, entries: u64) {
        let o = at(lba);
        let h = &mut img[o..o + SECTOR];
        h.fill(0);
        h[0..8].copy_from_slice(b"EFI PART");
        put32(h, 8, 0x0001_0000);
        put32(h, 12, 92);
        put64(h, 24, lba);
        put64(h, 32, alt);
        put64(h, 40, 34);
        put64(h, 48, LAST_USABLE);
        h[56..72].copy_from_slice(&[0x5A; 16]);
        put64(h, 72, entries);
        put32(h, 80, 128);
        put32(h, 84, 128);
        recrc(img, lba);
    }

    /// Recompute the array CRC and then the header CRC of the header at `lba`.
    fn recrc(img: &mut [u8], lba: u64) {
        let o = at(lba);
        let entries = u64::from_le_bytes(img[o + 72..o + 80].try_into().unwrap());
        let crc = crc32_update(0, &img[at(entries)..at(entries) + 128 * 128]);
        put32(img, o + 88, crc);
        put32(img, o + 16, 0);
        let hc = crc32_update(0, &img[o..o + 92]);
        put32(img, o + 16, hc);
    }

    fn entry(img: &mut [u8], array: u64, i: usize, ty: &[u8; 16], first: u64, last: u64) {
        let o = at(array) + 128 * i;
        img[o..o + 16].copy_from_slice(ty);
        img[o + 16..o + 32].copy_from_slice(&[i as u8 + 1; 16]);
        put64(img, o + 32, first);
        put64(img, o + 40, last);
    }

    /// The medium, with `records` as the second entry's type GUID in both
    /// arrays.
    fn medium(records: &[u8; 16]) -> Vec<u8> {
        let mut img = vec![0u8; CAP as usize * SECTOR];
        let mbr = &mut img[..SECTOR];
        mbr[446 + 4] = 0xEE;
        mbr[446 + 8..446 + 12].copy_from_slice(&1u32.to_le_bytes());
        mbr[446 + 12..446 + 16].copy_from_slice(&((CAP - 1) as u32).to_le_bytes());
        mbr[510] = 0x55;
        mbr[511] = 0xAA;
        for array in [2, BACKUP_ARRAY] {
            entry(&mut img, array, 0, &FAT_GUID, 2048, REC - 1);
            entry(&mut img, array, 1, records, REC, LAST_USABLE);
        }
        header(&mut img, 1, CAP - 1, 2);
        header(&mut img, CAP - 1, 1, BACKUP_ARRAY);
        img
    }

    fn reader(img: &[u8]) -> impl FnMut(u64, &mut [u8; SECTOR]) -> Result<(), ()> + '_ {
        move |lba, buf| {
            let o = lba as usize * SECTOR;
            if o + SECTOR > img.len() { return Err(()); }
            buf.copy_from_slice(&img[o..o + SECTOR]);
            Ok(())
        }
    }

    fn parse_img(img: &[u8]) -> Result<partition::Table, PartError> { parse(CAP, SECTOR_SHIFT, &mut reader(img)) }
    fn verify(img: &[u8]) -> Result<(), PartError> { verify_backup(CAP, SECTOR_SHIFT, &mut reader(img)) }

    /// A disk of 4 KiB logical blocks: every table LBA is a block of eight
    /// sectors, the header is on block 1 and the backup on the last block.
    /// The 512-byte table of [`medium`] stays on it, as a hybrid image has.
    fn medium_4kn(first: u64, last: u64) -> Vec<u8> {
        const BLOCKS: u64 = 600;
        const B: usize = 8 * SECTOR;
        let mut img = medium(&GPT_RECORDS_GUID);
        assert!(img.len() < BLOCKS as usize * B);
        img.resize(BLOCKS as usize * B, 0);
        // Block 1 lies in the 512-byte table's array: that table gets a copy of it out of the way.
        img.copy_within(at(2)..at(34), at(4000));
        header(&mut img, 1, CAP - 1, 4000);
        for (lba, alt, array) in [(1, BLOCKS - 1, 10u64), (BLOCKS - 1, 1, BLOCKS - 2)] {
            let a = array as usize * B;
            img[a..a + B].fill(0);
            img[a..a + 16].copy_from_slice(&FAT_GUID);
            img[a + 16..a + 32].copy_from_slice(&[9; 16]);
            put64(&mut img, a + 32, first);
            put64(&mut img, a + 40, last);
            let crc = crc32_update(0, &img[a..a + 32 * 128]);
            let o = lba as usize * B;
            let h = &mut img[o..o + SECTOR];
            h.fill(0);
            h[0..8].copy_from_slice(b"EFI PART");
            put32(h, 8, 0x0001_0000);
            put32(h, 12, 92);
            put64(h, 24, lba);
            put64(h, 32, alt);
            put64(h, 40, 11);
            put64(h, 48, BLOCKS - 3);
            h[56..72].copy_from_slice(&[0x77; 16]);
            put64(h, 72, array);
            put32(h, 80, 32);
            put32(h, 84, 128);
            put32(h, 88, crc);
            let hc = crc32_update(0, &h[..92]);
            put32(h, 16, hc);
        }
        img
    }

    /// The table of a 4 KiB disk is read in its blocks, never in the 512-byte
    /// units of another table on the same medium.
    ///
    /// **Canary.** `gpt-512-on-4kn-canary`: the parser counts in sectors.
    #[test]
    fn a_4kn_disk_has_the_partitions_of_its_own_table() {
        let img = medium_4kn(20, 119);
        let cap = (img.len() / SECTOR) as u64;
        assert_eq!(parse(cap, SECTOR_SHIFT, &mut reader(&img)).unwrap().count, 2, "both tables are whole");
        let t = parse(cap, 12, &mut reader(&img)).unwrap();
        assert_eq!(t.count, 1, "the 512-byte table was read");
        assert_eq!(t.get(0), Some(Partition { start: 160, sectors: 800, mbr_type: 0 }));
        assert_eq!((t.find(&[9; 16]), t.find(&[1; 16]), t.find(&[0; 16])), (Some(0), None, None), "by the entry's own GUID");
        let mut twins = parse(cap, SECTOR_SHIFT, &mut reader(&img)).unwrap();
        assert_eq!((twins.find(&[1; 16]), twins.find(&[2; 16])), (Some(0), Some(1)));
        twins.guids[1] = [1; 16];
        assert_eq!(twins.find(&[1; 16]), None, "two entries carry it");
        assert_eq!(verify_backup(cap, 12, &mut reader(&img)), Ok(()));

        // An extent past the usable blocks, and one whose sector number overflows.
        for (first, last) in [(20, 598), (1 << 61, 1 << 61), (20, u64::MAX)] {
            let img = medium_4kn(first, last);
            assert_eq!(parse(cap, 12, &mut reader(&img)).map(|t| t.count), Err(PartError::OutOfRange), "{first}..={last}");
        }

        // MBR extents are logical blocks too.
        let mut mbr = vec![0u8; 100 * 8 * SECTOR];
        mbr[446 + 4] = 0x0C;
        put32(&mut mbr, 446 + 8, 2);
        put32(&mut mbr, 446 + 12, 98);
        mbr[510] = 0x55;
        mbr[511] = 0xAA;
        let t = parse(800, 12, &mut reader(&mbr)).unwrap();
        assert_eq!(t.get(0), Some(Partition { start: 16, sectors: 784, mbr_type: 0x0C }));
        put32(&mut mbr, 446 + 12, 99);
        assert_eq!(parse(800, 12, &mut reader(&mbr)).map(|t| t.count), Err(PartError::OutOfRange));

        for shift in [0, 8, 13, 64, 255] {
            assert_eq!(parse(cap, shift, &mut reader(&img)).map(|t| t.count), Err(PartError::OutOfRange), "shift {shift}");
        }
    }

    /// **The type GUID is the documented one, in entry byte order.** The
    /// first three fields of 653ED7AA-51CA-43D8-9AF7-54775962C612 are
    /// little-endian on disk; `tools/image/azos_records.py`, which the image build
    /// and the provisioning tools use, names the same text.
    #[test]
    fn the_records_guid_is_653ed7aa_in_entry_byte_order() {
        let text = "653ED7AA-51CA-43D8-9AF7-54775962C612";
        let hex: Vec<u8> = text.split('-').flat_map(|g| {
            (0..g.len()).step_by(2).map(move |i| u8::from_str_radix(&g[i..i + 2], 16).unwrap())
        }).collect();
        let mut le = [0u8; 16];
        le[0..4].copy_from_slice(&[hex[3], hex[2], hex[1], hex[0]]);
        le[4..6].copy_from_slice(&[hex[5], hex[4]]);
        le[6..8].copy_from_slice(&[hex[7], hex[6]]);
        le[8..16].copy_from_slice(&hex[8..16]);
        assert_eq!(GPT_RECORDS_GUID, le);
        let tool = include_str!("../../../../tools/image/azos_records.py");
        assert!(tool.contains(&format!("RECORDS_GUID_TEXT = \"{text}\"")),
                "tools/image/azos_records.py names another records GUID");
    }

    /// **The records partition is found, verified, and never handed out.**
    /// The table publishes it (the FAT partition keeps index 0), `records`
    /// names it, the backup checks out, and `partition` (the view of the
    /// capability minter, the disk syscalls and the FAT scan) answers `None`
    /// for it while `extent` still accounts for it.
    ///
    /// **Canary.** Drop the `RECORDS_AT` test in `partition()`: the records
    /// partition becomes mintable and `partition(1)` is `Some`.
    #[test]
    fn a_gpt_records_partition_is_the_kernels_alone() {
        let _g = super::serial();
        let img = medium(&GPT_RECORDS_GUID);
        let t = parse_img(&img).unwrap();
        assert_eq!(t.count, 2);
        assert_eq!(t.parts[0], Partition { start: 2048, sectors: 100, mbr_type: 0 });
        assert_eq!(t.parts[1], Partition { start: REC, sectors: 8, mbr_type: MBR_RECORDS });
        assert_eq!(t.records_index(), Some(1));
        assert_eq!(verify(&img), Ok(()));
        partition::reset_for_tests();
        assert!(partition::publish(&t));
        assert_eq!(partition::records(), Some((1, REC, 8)));
        assert_eq!(partition::partition(0), Some((2048, 100)));
        assert_eq!(partition::partition(1), None, "the records partition was handed out");
        assert!(!partition::contains(1, REC, 1));
        assert_eq!(partition::resolve(1, 0, 1), None);
        assert_eq!(partition::extent(1), Some((REC, 8)));
        assert_eq!(partition::partition(u32::MAX), None);
        partition::reset_for_tests();
        assert_eq!(partition::records(), None);
    }

    /// **A wrong GUID is not the records partition**, and a GPT without one
    /// publishes its partitions with none: the GUID in canonical text byte
    /// order (the classic endianness slip), its last byte changed, and the
    /// swap GUID. The kernel then keeps the tail rules for that medium
    /// (`GptBackupReaches` on a GPT laid out to its end).
    ///
    /// **Canary.** Compare only the first 8 GUID bytes in `parse_gpt`: the
    /// `last byte` case is taken for the records partition.
    #[test]
    fn a_wrong_or_missing_guid_is_no_records_partition() {
        let _g = super::serial();
        let mut text_order = GPT_RECORDS_GUID;
        text_order[0..4].reverse();
        text_order[4..6].reverse();
        text_order[6..8].reverse();
        let mut last_byte = GPT_RECORDS_GUID;
        last_byte[15] ^= 1;
        for (what, g) in [("text byte order", text_order), ("last byte", last_byte), ("basic data", FAT_GUID)] {
            let img = medium(&g);
            let t = parse_img(&img).unwrap_or_else(|e| panic!("{what}: {e:?}"));
            assert_eq!(t.records_index(), None, "{what}");
            assert!(t.parts[..t.count].iter().all(|p| p.mbr_type == 0), "{what}");
            partition::reset_for_tests();
            assert!(partition::publish(&t));
            assert_eq!(partition::records(), None, "{what}");
            assert_eq!(partition::partition(1), Some((REC, 8)), "{what}: an ordinary partition");
        }
        partition::reset_for_tests();
    }

    /// **Two records partitions refuse the whole table**: which one holds the
    /// key must not depend on entry order, and the second one must not be
    /// handed out either.
    ///
    /// **Canary.** Drop the `TwoRecords` return in `parse_gpt`: the table
    /// parses, with partition 0 (the FAT one, retyped) as the records one.
    #[test]
    fn two_records_partitions_refuse_the_table() {
        let mut img = medium(&GPT_RECORDS_GUID);
        for array in [2, BACKUP_ARRAY] {
            entry(&mut img, array, 0, &GPT_RECORDS_GUID, 2048, REC - 1);
        }
        recrc(&mut img, 1);
        recrc(&mut img, CAP - 1);
        assert_eq!(parse_img(&img).map(|t| t.count), Err(PartError::TwoRecords));
    }

    /// **A corrupt GPT refuses the records**: the backup is checked whole
    /// against the primary one. Each case changes one thing, CRCs recomputed
    /// unless the CRC is the case. The table itself still parses from the
    /// primary copy (a stale backup costs the records, not the partitions),
    /// except when the primary array is the one corrupted.
    ///
    /// **Canary.** Drop the `entries_crc` comparison from `verify_backup`:
    /// the `backup moves the records` case verifies.
    ///
    /// **Canary.** Drop `p.alternate_lba != last`: `primary points elsewhere`
    /// verifies off the copy on the last sector anyway.
    #[test]
    fn a_corrupt_gpt_refuses_the_records() {
        type Edit = fn(&mut Vec<u8>);
        let cases: &[(&str, Edit, Result<(), PartError>, bool)] = &[
            ("backup header crc", |i| i[at(CAP - 1) + 16] ^= 1, Err(PartError::BadHeaderCrc), true),
            ("backup array byte", |i| i[at(BACKUP_ARRAY) + 128 + 40] ^= 1, Err(PartError::BadEntriesCrc), true),
            ("backup signature", |i| i[at(CAP - 1)] = b'X', Err(PartError::BadGptHeader), true),
            ("backup missing", |i| { let o = at(CAP - 1); i[o..o + SECTOR].fill(0); }, Err(PartError::BadGptHeader), true),
            ("backup moves the records", |i| {
                put64(i, at(BACKUP_ARRAY) + 128 + 32, REC + 1);
                recrc(i, CAP - 1);
            }, Err(PartError::BadBackup), true),
            ("backup other disk", |i| { i[at(CAP - 1) + 56] ^= 1; recrc(i, CAP - 1); }, Err(PartError::BadBackup), true),
            ("backup last usable", |i| { put64(i, at(CAP - 1) + 48, LAST_USABLE - 1); recrc(i, CAP - 1); },
             Err(PartError::BadBackup), true),
            ("backup alternate not 1", |i| { put64(i, at(CAP - 1) + 32, 2); recrc(i, CAP - 1); },
             Err(PartError::BadBackup), true),
            ("backup array inside the usable range", |i| {
                let src = at(BACKUP_ARRAY);
                let arr = i[src..src + 128 * 128].to_vec();
                i[at(100)..at(100) + 128 * 128].copy_from_slice(&arr);
                put64(i, at(CAP - 1) + 72, 100);
                recrc(i, CAP - 1);
            }, Err(PartError::BadBackup), true),
            ("primary points elsewhere", |i| { put64(i, at(1) + 32, CAP - 2); recrc(i, 1); },
             Err(PartError::BadBackup), true),
            ("primary array byte", |i| i[at(2) + 40] ^= 1, Err(PartError::BadEntriesCrc), false),
        ];
        for (what, edit, want, parses) in cases {
            let mut img = medium(&GPT_RECORDS_GUID);
            assert_eq!(verify(&img), Ok(()), "{what}: the base medium");
            edit(&mut img);
            assert_eq!(verify(&img), *want, "{what}");
            assert_eq!(parse_img(&img).is_ok(), *parses, "{what}: the table");
        }
    }
}

// ── The P2 trait and VFS surface ──────────────────────────────────
//
// tmpfs mounted at `/tmp` is the streaming backend; FAT32 at `/fat` stays a
// proxy. Both mounts and `vfs::init` happen once per binary (`FS` is one
// static); `serial()` orders the tests.
#[cfg(test)]
mod vfs_p2 {
    use super::{fat32, serial, tmpfs, tmpfs_h, vfs};
    use vfs::{DirEnt, FileSystem as _, FsErr, O_APPEND, O_CREAT, O_RDONLY, O_RDWR, O_TRUNC,
              O_WRONLY, SEEK_CUR, SEEK_END, SEEK_SET};

    pub(super) fn tmp_once() {
        super::vfs_open_close::vfs_once();
    }

    pub(super) fn clear_tmpfs() {
        tmpfs_h::clear();
    }

    fn read_fd(t: &mut vfs::ScratchFds, fd: i32, n: usize) -> Vec<u8> {
        let mut b = vec![0u8; n];
        let r = vfs::vfs_read(t, fd, b.as_mut_ptr(), n);
        assert!(r >= 0, "read failed");
        b.truncate(r as usize);
        b
    }

    /// **A streaming open loads nothing and a streaming close rewrites
    /// nothing.** Bytes changed in the backend after the open are what the
    /// descriptor reads; bytes written through the descriptor are in the
    /// backend before the close.
    ///
    /// **Canary.** Make `TmpFs::streaming` answer `false`: the open takes the
    /// proxy path, the read returns the snapshot `"old!"`, and the direct
    /// read before close finds `"old!"` too.
    #[test]
    fn a_streaming_open_reads_and_writes_the_backend_in_place() {
        let _g = serial();
        tmp_once();
        clear_tmpfs();
        tmpfs_h::write(b"live", b"old!").unwrap();
        let mut t = vfs::ScratchFds::new();
        let fd = vfs::vfs_open(&mut t, b"/tmp/live", O_RDWR);
        assert!(fd >= 0);
        tmpfs_h::write_at(b"live", 0, b"new!").unwrap();
        assert_eq!(read_fd(&mut t, fd, 16), b"new!", "the open took a snapshot");
        assert_eq!(vfs::vfs_write(&mut t, fd, b"++".as_ptr(), 2), 2);
        let mut direct = [0u8; 8];
        let n = tmpfs_h::read(b"live", &mut direct).unwrap();
        assert_eq!(&direct[..n], b"new!++", "the write waited for the close");
        assert_eq!(vfs::vfs_close(&mut t, fd), 0);
        assert_eq!(tmpfs_h::size(b"live"), Some(6));
    }

    /// **`O_CREAT`, `O_TRUNC` and `O_APPEND` are the backend's**: create
    /// makes an empty file, truncate empties an existing one, append lands at
    /// the size the backend reports at write time (another writer grew it).
    #[test]
    fn open_flags_on_a_streaming_backend() {
        let _g = serial();
        tmp_once();
        clear_tmpfs();
        let mut t = vfs::ScratchFds::new();
        assert_eq!(vfs::vfs_open(&mut t, b"/tmp/nofile", O_RDONLY), -1, "opened a missing file");
        let fd = vfs::vfs_open(&mut t, b"/tmp/made", O_WRONLY | O_CREAT);
        assert!(fd >= 0);
        assert_eq!(tmpfs_h::size(b"made"), Some(0), "O_CREAT made nothing");
        vfs::vfs_close(&mut t, fd);

        tmpfs_h::write(b"trunc", b"0123456789").unwrap();
        let fd = vfs::vfs_open(&mut t, b"/tmp/trunc", O_WRONLY | O_TRUNC);
        assert_eq!(tmpfs_h::size(b"trunc"), Some(0), "O_TRUNC left the bytes");
        vfs::vfs_close(&mut t, fd);

        tmpfs_h::write(b"log", b"a").unwrap();
        let fd = vfs::vfs_open(&mut t, b"/tmp/log", O_WRONLY | O_APPEND);
        tmpfs_h::write_at(b"log", 1, b"b").unwrap();
        assert_eq!(vfs::vfs_write(&mut t, fd, b"c".as_ptr(), 1), 1);
        vfs::vfs_close(&mut t, fd);
        let mut b = [0u8; 4];
        let n = tmpfs_h::read(b"log", &mut b).unwrap();
        assert_eq!(&b[..n], b"abc", "the append overwrote another writer's byte");
    }

    /// **Offsets are 64-bit.** A streaming file can be seeked past 4 GiB (the
    /// backend then refuses the write: tmpfs holds 2 MiB); negative and
    /// overflowing seeks are refused.
    ///
    /// **Canary.** Truncate the offset to `u32` in `vfs_lseek`
    /// (`new_offset as u32 as u64`): the 5 GiB seek answers 1 GiB.
    #[test]
    fn offsets_are_64_bit() {
        let _g = serial();
        tmp_once();
        clear_tmpfs();
        tmpfs_h::write(b"big", b"xyz").unwrap();
        let mut t = vfs::ScratchFds::new();
        let fd = vfs::vfs_open(&mut t, b"/tmp/big", O_RDWR);
        let five_gib = 5i64 << 30;
        assert_eq!(vfs::vfs_lseek(&mut t, fd, five_gib, SEEK_SET), five_gib);
        assert_eq!(vfs::vfs_lseek(&mut t, fd, 1, SEEK_CUR), five_gib + 1);
        assert_eq!(vfs::vfs_write(&mut t, fd, b"!".as_ptr(), 1), -1, "tmpfs cannot hold it");
        assert_eq!(vfs::vfs_lseek(&mut t, fd, -1, SEEK_SET), -1);
        assert_eq!(vfs::vfs_lseek(&mut t, fd, i64::MAX, SEEK_CUR), -1, "overflow");
        assert_eq!(vfs::vfs_lseek(&mut t, fd, -1, SEEK_END), 2);
        assert_eq!(read_fd(&mut t, fd, 8), b"z");
        vfs::vfs_close(&mut t, fd);

        let fd = vfs::vfs_open(&mut t, b"/rootfile", O_RDWR | O_CREAT);
        assert!(fd >= 0);
        assert_eq!(vfs::vfs_write(&mut t, fd, b"12".as_ptr(), 2), 2);
        assert_eq!(vfs::vfs_lseek(&mut t, fd, 3, SEEK_SET), 3, "a streamed file seeks past its end");
        vfs::vfs_close(&mut t, fd);
        vfs::vfs_unlink(b"/rootfile").unwrap();
    }

    /// **stat reports type, size and mode** for the root file system, a
    /// proxy backend and a mount root; there is no `/dev`.
    #[test]
    fn stat_reports_type_size_and_mode() {
        let _g = serial();
        tmp_once();
        clear_tmpfs();
        assert!(vfs::vfs_stat(b"/dev").is_none(), "no /dev");
        assert!(vfs::vfs_stat(b"/dev/stdout").is_none(), "no /dev/stdout");
        tmpfs_h::write(b"sz", &[7u8; 300]).unwrap();
        let st = vfs::vfs_stat(b"/tmp/sz").expect("/tmp/sz");
        assert_eq!((st.size, st.is_dir, st.mode, st.nlink), (300, false, vfs::S_IFREG | 0o644, 1));
        assert!(vfs::vfs_stat(b"/tmp").expect("mount root").is_dir);
        assert!(vfs::vfs_stat(b"/tmp/none").is_none());
        assert!(vfs::vfs_stat(b"/nowhere").is_none());
    }

    /// **DOS stamps become Unix seconds**, leap years included; a zero date
    /// is "no stamp"; out-of-range fields are clamped, never used as indices.
    ///
    /// **Canary.** Drop the `leap && month > 2` day: 2000-02-29 and
    /// 2026-09-28 are unaffected, 2024-03-01 reads one day early.
    #[test]
    fn dos_stamps_become_unix_seconds() {
        // 2026-09-28 12:34:56 and 2000-02-29 23:59:58, from Python's calendar.timegm.
        assert_eq!(fat32::dos_to_unix(23868, 25692), 1_790_598_896);
        // Backwards, over every day of the years a stamp has, at an hour that moves.
        for day in 3652u64..54055 {
            let s = day * 86_400 + day * 7919 % 86_400 / 2 * 2;
            let (date, time) = fat32::unix_to_dos(s);
            let want = s.min(4_354_819_198);
            assert_eq!(fat32::dos_to_unix(date, time), want, "{s}");
        }
        assert_eq!(fat32::unix_to_dos(0), (33, 0), "before the first stamp");
        assert_eq!(fat32::dos_to_unix(10333, 49021), 951_868_798);
        // 2024-03-01 00:00:00: the leap day before it must count.
        assert_eq!(fat32::dos_to_unix(22625, 0), 1_709_251_200);
        assert_eq!(fat32::dos_to_unix((0 << 9) | (1 << 5) | 1, 0), 315_532_800);
        assert_eq!(fat32::dos_to_unix(0, 0xFFFF), 0);
        let _ = fat32::dos_to_unix(0xFFFF, 0xFFFF); // month 15, day 31, hour 31: no panic
        let _ = fat32::dos_to_unix(0x01E0, 0); // month 15 -> clamped
    }

    /// **readdir with a cookie** walks each kind of directory once, in
    /// order, and ends with `None`.
    ///
    /// **Canary.** Hand on `i as u64` instead of `i as u64 + 1` in
    /// `TmpFs::readdir_each`: the walk never ends (bounded here) and repeats `a`.
    #[test]
    fn readdir_walks_with_a_cookie() {
        let _g = serial();
        tmp_once();
        clear_tmpfs();
        fn walk(path: &[u8]) -> Vec<(String, bool, u64)> {
            let mut out = Vec::new();
            let mut cookie = 0u64;
            let mut e = DirEnt::new();
            for _ in 0..100 {
                match vfs::vfs_readdir(path, cookie, &mut e).expect("readdir") {
                    Some(next) => {
                        out.push((String::from_utf8_lossy(e.name()).into_owned(), e.is_dir, e.size));
                        cookie = next;
                    }
                    None => return out,
                }
            }
            panic!("readdir of {:?} did not end", String::from_utf8_lossy(path));
        }
        tmpfs_h::write(b"a", b"1").unwrap();
        tmpfs_h::write(b"bb", b"22").unwrap();
        let tmp = walk(b"/tmp");
        assert_eq!(tmp, vec![("a".into(), false, 1), ("bb".into(), false, 2)]);
        let mut e = DirEnt::new();
        assert_eq!(vfs::vfs_readdir(b"/tmp/a", 0, &mut e), Err(FsErr::NotDir));
        assert_eq!(vfs::vfs_readdir(b"/dev", 0, &mut e), Err(FsErr::NotFound), "no /dev");
        assert_eq!(vfs::vfs_readdir(b"/tmp/sub", 0, &mut e), Err(FsErr::NotFound));
    }

    /// **The FAT32 half**: mkdir, readdir (root and the new directory),
    /// rename, truncate to 0, statfs, fsync, and `Unsupported` where FAT32
    /// has no code (rmdir, a non-zero truncate).
    #[test]
    fn fat32_through_the_new_surface() {
        let _g = serial();
        super::vfs_open_close::fresh_volume();
        tmp_once();
        let mut t = vfs::ScratchFds::new();
        let fd = vfs::vfs_open(&mut t, b"/fat/ONE.TXT", O_WRONLY | O_CREAT | O_TRUNC);
        assert_eq!(vfs::vfs_write(&mut t, fd, b"hello".as_ptr(), 5), 5);
        assert_eq!(vfs::vfs_fsync(&mut t, fd), Ok(()), "fsync must write the dirty proxy");
        let key = fat32::FAT32_FS.key_for(b"ONE.TXT").unwrap();
        assert_eq!(fat32::FAT32_FS.stat(&key).ok().unwrap().size, 5, "fsync did not reach the volume");
        vfs::vfs_close(&mut t, fd);

        assert_eq!(vfs::vfs_mkdir(b"/fat/SUB"), Ok(()));
        let mut names = Vec::new();
        let mut e = DirEnt::new();
        let mut c = 0;
        while let Some(n) = vfs::vfs_readdir(b"/fat", c, &mut e).unwrap() {
            names.push((String::from_utf8_lossy(e.name()).into_owned(), e.is_dir));
            c = n;
        }
        assert!(names.contains(&("ONE.TXT".into(), false)), "{names:?}");
        assert!(names.contains(&("SUB".into(), true)), "{names:?}");
        assert!(vfs::vfs_readdir(b"/fat/SUB", 0, &mut e).is_ok(), "a subdirectory lists");

        assert_eq!(vfs::vfs_rename(b"/fat/ONE.TXT", b"/fat/TWO.TXT"), Ok(()));
        assert!(vfs::vfs_stat(b"/fat/ONE.TXT").is_none());
        assert_eq!(vfs::vfs_stat(b"/fat/TWO.TXT").unwrap().size, 5);
        // A non-zero truncate and rmdir are implemented now;
        // this line asserted `Unsupported` for both.
        assert_eq!(vfs::vfs_truncate(b"/fat/TWO.TXT", 3), Ok(()));
        assert_eq!(vfs::vfs_stat(b"/fat/TWO.TXT").unwrap().size, 3);
        assert_eq!(vfs::vfs_truncate(b"/fat/TWO.TXT", 3), Ok(()));
        assert_eq!(vfs::vfs_truncate(b"/fat/TWO.TXT", 0), Ok(()));
        assert_eq!(vfs::vfs_stat(b"/fat/TWO.TXT").unwrap().size, 0);
        assert_eq!(vfs::vfs_rmdir(b"/fat/SUB"), Ok(()));
        assert!(vfs::vfs_stat(b"/fat/SUB").is_none(), "rmdir left the directory listed");
        assert_eq!(vfs::vfs_rename(b"/fat/TWO.TXT", b"/tmp/two"), Err(FsErr::CrossDevice),
                   "a rename across mounts");

        let sf = vfs::vfs_statfs(b"/fat").unwrap();
        assert_eq!(sf.fs_type, vfs::FS_TYPE_FAT32);
        assert!(sf.blocks > 0 && sf.blocks_free > 0 && sf.blocks_free < sf.blocks, "{sf:?}");
        let fd = vfs::vfs_open(&mut t, b"/fat/BIG.DAT", O_WRONLY | O_CREAT | O_TRUNC);
        let blob = vec![0x5Au8; 4 * sf.block_size as usize];
        assert_eq!(vfs::vfs_write(&mut t, fd, blob.as_ptr(), blob.len()), blob.len() as i32);
        vfs::vfs_close(&mut t, fd);
        let after = vfs::vfs_statfs(b"/fat").unwrap();
        assert_eq!(after.blocks_free, sf.blocks_free - 4, "four clusters were allocated");
    }

    /// **tmpfs rename, truncate and statfs**, through the VFS.
    #[test]
    fn tmpfs_rename_truncate_statfs() {
        let _g = serial();
        tmp_once();
        clear_tmpfs();
        tmpfs_h::write(b"src", b"payload").unwrap();
        tmpfs_h::write(b"dst", b"old").unwrap();
        assert_eq!(vfs::vfs_rename(b"/tmp/src", b"/tmp/dst"), Ok(()));
        assert_eq!(tmpfs_h::size(b"src"), None);
        assert_eq!(tmpfs_h::size(b"dst"), Some(7), "rename did not replace");
        assert_eq!(vfs::vfs_truncate(b"/tmp/dst", 3), Ok(()));
        assert_eq!(vfs::vfs_truncate(b"/tmp/dst", 6), Ok(()));
        let mut b = [0xFFu8; 8];
        let n = tmpfs_h::read(b"dst", &mut b).unwrap();
        assert_eq!(&b[..n], b"pay\0\0\0", "grow must zero-fill");
        let sf = vfs::vfs_statfs(b"/tmp").unwrap();
        assert_eq!((sf.blocks - sf.blocks_free, sf.files - sf.files_free), (6, 1));
        assert_eq!(vfs::vfs_rename(b"/tmp/none", b"/tmp/x"), Err(FsErr::NotFound));
        assert_eq!(vfs::vfs_mkdir(b"/tmp/d"), Ok(()));
        assert_eq!(vfs::vfs_rename(b"/tmp/dst", b"/tmp/d/dst"), Ok(()), "a file moves into a directory");
        assert_eq!(vfs::vfs_stat(b"/tmp/d/dst").map(|s| s.size), Some(6));
    }

    /// **A mount path is not truncated into another, and not mounted twice.**
    #[test]
    fn mount_paths_are_refused_not_truncated() {
        let _g = serial();
        tmp_once();
        assert!(vfs::vfs_mount_fs(b"/tmp", &tmpfs::TMPFS_TMP).is_err(), "mounted /tmp twice");
        let long = [b'a'; 70];
        let mut p = vec![b'/'];
        p.extend_from_slice(&long);
        assert!(vfs::vfs_mount_fs(&p, &tmpfs::TMPFS_TMP).is_err(), "a 71-byte mount path");
    }
}

// ── Creating a root file when the root directory's chain is full (gate 192) ──
//
// Gate 192's `secure boot falls to R` row halted with "recovery steer did not
// persist": the root directory of `$AZOS_OUT/build/disk-recovery.img` had every slot of
// its cluster chain in use, and `/fat/BOOTMETA.B` is a NEW root file. The
// whole-file write (`write_file_at_in`, behind every FAT32 proxy close) placed
// its dirent with a slot finder that stopped at the end of the chain instead of
// extending it — while `dir_insert` (open-with-CREATE, mkdir, rename) did
// extend. These rows pin the extension on the whole-file path, through the
// same `vfs_open(O_WRONLY|O_CREAT|O_TRUNC)` + write + close the OTA writer uses.
#[cfg(test)]
mod full_root_create {
    use super::{fat32, image::*, serial, vfs};
    use vfs::FileSystem as _;

    const EOC: u32 = 0x0FFF_FFFF;

    /// A volume whose root directory is cluster 2 alone (spc=1: 16 slots),
    /// with EVERY slot holding a live short entry, mounted at `/fat`.
    fn full_root_volume() -> Geom {
        let g = Geom::default();
        let mut img = build(&g);
        set_fat(&mut img, &g, 2, EOC);
        let sec = cluster_sector(&g, 2) * SECTOR;
        for slot in 0..16usize {
            let off = sec + slot * 32;
            img[off..off + 11].copy_from_slice(&junk(slot as u8));
            img[off + 11] = 0x20; // ARCHIVE; cluster 0, size 0: empty files
        }
        super::swap_medium(img);
        assert_eq!(fat32::fat32_mount(), Ok(()), "the fixture must mount");
        super::vfs_open_close::vfs_once();
        g
    }

    fn junk(i: u8) -> [u8; 11] {
        let mut n = *b"FULL00  TXT";
        n[4] = b'0' + i / 10;
        n[5] = b'0' + i % 10;
        n
    }

    fn fat_entry(g: &Geom, cluster: u32) -> u32 {
        let byte = cluster as usize * 4;
        let sec = fs_test_drivers::disk_peek(g.rsvd as u64 + (byte / SECTOR) as u64)
            .expect("FAT sector in the image");
        let o = byte % SECTOR;
        u32::from_le_bytes([sec[o], sec[o + 1], sec[o + 2], sec[o + 3]]) & 0x0FFF_FFFF
    }

    /// The whole medium as the device holds it, remounted from scratch: the
    /// assertions after this read what a NEXT boot reads, not the cache.
    fn remount_from_device(g: &Geom) {
        let mut img = Vec::with_capacity(g.total_sectors * SECTOR);
        for s in 0..g.total_sectors as u64 {
            img.extend_from_slice(&fs_test_drivers::disk_peek(s).expect("sector"));
        }
        super::swap_medium(img);
        assert_eq!(fat32::fat32_mount(), Ok(()), "the written volume must remount");
    }

    fn free_clusters() -> u64 {
        fat32::FAT32_FS.statfs().ok().expect("statfs on a mounted volume").blocks_free
    }

    /// The root chain grew by exactly one cluster, which holds the new entry
    /// in slot 0 and a terminator in slot 1; the old 16 entries are intact.
    fn assert_root_extended(g: &Geom, name83: &[u8; 11]) {
        let next = fat_entry(g, 2);
        assert!(
            (3..EOC).contains(&next),
            "the root chain must now continue past cluster 2 (FAT[2] = {:#x})", next,
        );
        assert_eq!(fat_entry(g, next), EOC, "the extension must end the chain");
        let sec = fs_test_drivers::disk_peek(cluster_sector(g, next) as u64).unwrap();
        assert_eq!(&sec[0..11], name83, "the new entry sits in the extension's slot 0");
        assert_eq!(sec[32], 0x00, "the slot after it must terminate the directory");
        for i in 0..16u8 {
            assert!(fat32::fat32_lookup_root(&junk(i)).is_ok(), "old entry {} lost", i);
        }
    }

    /// **The mechanism, at the function the proxy close calls.**
    #[test]
    fn write_file_extends_a_full_root_directory() {
        let _g = serial();
        let g = full_root_volume();
        let name = *b"BOOTMETAB  ";
        let data = b"seq=2\nactive_slot=r\n";
        assert_eq!(
            crate::root_io::write_file(&name, data), Ok(()),
            "a new root file must be creatable when the root chain is full: \
             the directory is extended, as dir_insert already does",
        );
        assert_root_extended(&g, &name);
        remount_from_device(&g);
        let (clus, size) = fat32::fat32_lookup_root(&name).expect("found after a remount");
        assert_eq!(size as usize, data.len());
        let mut buf = [0u8; 512];
        let n = fat32::fat32_read_chain(clus, &mut buf);
        assert_eq!(&buf[..n.min(data.len())], &data[..], "the contents after a remount");
        assert!(fat32::fat32_journal_idle(), "the create committed and cleared its record");
    }

    /// **The OTA writer's exact shape**: `vfs_open(O_WRONLY|O_CREAT|O_TRUNC)`
    /// + `vfs_write` + `vfs_close` of a new `/fat/BOOTMETA.B`. Before the
    /// fix the close answered -1 and `fs_write_meta_record` dropped it.
    #[test]
    fn vfs_create_of_a_new_root_file_lands_on_a_full_root() {
        let _g = serial();
        let _wt = crate::write_through();
        let g = full_root_volume();
        let mut t = vfs::ScratchFds::new();
        let rec = b"seq=2\nactive_slot=r\ncrc=00000000\n";
        let fd = vfs::vfs_open(&mut t, b"/fat/BOOTMETA.B", vfs::O_WRONLY | vfs::O_CREAT | vfs::O_TRUNC);
        assert!(fd >= 0, "the proxy open does not touch the directory");
        assert_eq!(vfs::vfs_write(&mut t, fd, rec.as_ptr(), rec.len()), rec.len() as i32);
        assert_eq!(vfs::vfs_close(&mut t, fd), 0, "the close's whole-file write must land");
        assert_root_extended(&g, b"BOOTMETAB  ");
        remount_from_device(&g);
        let mut buf = [0u8; 64];
        let fd = vfs::vfs_open(&mut t, b"/fat/BOOTMETA.B", vfs::O_RDONLY);
        assert!(fd >= 0, "BOOTMETA.B must open after a remount");
        let n = vfs::vfs_read(&mut t, fd, buf.as_mut_ptr(), buf.len());
        vfs::vfs_close(&mut t, fd);
        assert_eq!(&buf[..n as usize], &rec[..]);
    }

    /// An EMPTY new file (no data chain: `Fat32Fs::create`, `truncate` to 0
    /// of a missing name) takes the same dirent path.
    #[test]
    fn empty_create_extends_a_full_root_directory() {
        let _g = serial();
        let _wt = crate::write_through();
        let g = full_root_volume();
        let key = fat32::FAT32_FS.key_for(b"empty.bin").unwrap();
        assert_eq!(fat32::FAT32_FS.create(&key), Ok(()));
        assert_root_extended(&g, b"EMPTY   BIN");
        assert_eq!(fat32::fat32_lookup_root(b"EMPTY   BIN"), Ok((0, 0)));
    }

    /// **A create that cannot extend costs nothing.** Root full AND no free
    /// cluster left after the file's data: the dirent cannot be placed, the
    /// write fails — and the data cluster it allocated is handed back and
    /// the journal record cleared, instead of leaking a cluster per failed
    /// attempt (which would make the NEXT write fail for lack of space).
    #[test]
    fn a_create_that_cannot_extend_the_root_leaks_nothing() {
        let _g = serial();
        let _geom = full_root_volume();
        // Leave exactly one free cluster: enough for the data, none for the
        // directory extension.
        let mut taken = Vec::new();
        while let Ok(c) = fat32::fat32_alloc_cluster() { taken.push(c); }
        fat32::fat32_free_chain(taken.pop().expect("the volume had free clusters")).expect("the free lands");
        assert_eq!(free_clusters(), 1, "fixture: one free cluster");

        assert_eq!(crate::root_io::write_file(b"BOOTMETAB  ", b"x"), Err(()));
        assert!(fat32::fat32_lookup_root(b"BOOTMETAB  ").is_err());
        assert_eq!(free_clusters(), 1, "the failed create must return its data cluster");
        assert!(fat32::fat32_journal_idle(), "and must not leave a PENDING record");
        // The one cluster is still usable: an overwrite of an existing name.
        assert_eq!(crate::root_io::write_file(&junk(0), b"still writable"), Ok(()));
    }

    // ── One transient I/O error must not leak a cluster ───────────
    //
    // `disk_write_fail_nth(n)` fails exactly one write and lets the rest
    // through, so the code that runs after the failure (the rollback, the
    // undo) reaches the device. Each test pins the ordinal it fails from the
    // events of the same operation, so a change in the write sequence fails
    // the precondition instead of silently failing a different write.

    use fs_test_drivers::{disk_events, disk_write_fail_nth, DiskEvent};

    /// A volume with the root at cluster 2 (end of chain) and every other
    /// cluster free, mounted at `/fat`.
    fn plain_volume() -> Geom {
        let g = Geom::default();
        let mut img = build(&g);
        set_fat(&mut img, &g, 2, EOC);
        super::swap_medium(img);
        assert_eq!(fat32::fat32_mount(), Ok(()), "the fixture must mount");
        super::vfs_open_close::vfs_once();
        g
    }

    fn fat_entry_copy(g: &Geom, copy: u32, cluster: u32) -> u32 {
        let byte = cluster as usize * 4;
        let lba = g.rsvd as u64 + (copy * g.fat_sz32) as u64 + (byte / SECTOR) as u64;
        let sec = fs_test_drivers::disk_peek(lba).expect("FAT sector in the image");
        let o = byte % SECTOR;
        u32::from_le_bytes([sec[o], sec[o + 1], sec[o + 2], sec[o + 3]]) & 0x0FFF_FFFF
    }

    /// The sectors `op` wrote, in order (one entry per one-sector write).
    fn writes_of(op: impl FnOnce()) -> Vec<u64> {
        let _ = disk_events();
        op();
        disk_events().into_iter().filter_map(|e| match e {
            DiskEvent::Write(s) => Some(s),
            DiskEvent::Flush => None,
        }).collect()
    }

    /// **The allocator's mirror write fails.** Copy 0 is marked end-of-chain,
    /// copy 1 is not, the allocation reports failure — and the cluster used
    /// to stay marked in copy 0, the copy every scan reads: allocated, in no
    /// chain, one cluster per failed allocation. Now the entry is put back.
    ///
    /// **Canary.** Drop the rollback in `fat32_alloc_cluster_locked`: copy 0
    /// reads end-of-chain at the cluster and the free count is one short.
    #[test]
    fn a_failed_fat_mirror_write_in_the_allocator_leaks_no_cluster() {
        let _g = serial();
        let _wt = crate::write_through();
        let g = plain_volume();
        let free = free_clusters();
        let mirror = g.rsvd as u64 + g.fat_sz32 as u64;
        let w = writes_of(|| {
            disk_write_fail_nth(1);
            assert_eq!(fat32::fat32_alloc_cluster(), Err(()), "the failed mark must be reported");
        });
        // Precondition: write 0 (copy 0's mark) landed, write 1 (the mirror)
        // is the one that failed, and what followed is the rollback.
        assert_eq!(w, [g.rsvd as u64, g.rsvd as u64, mirror],
                   "the write sequence changed; re-pin the failing ordinal");
        assert_eq!(fat_entry_copy(&g, 0, 3), 0, "copy 0 must read cluster 3 free again");
        assert_eq!(fat_entry_copy(&g, 1, 3), 0);
        assert_eq!(free_clusters(), free, "no cluster may leak");
        assert_eq!(fat32::fat32_alloc_cluster(), Ok(3), "and the next allocation gets it");
    }

    /// Where `dir_insert`'s final link lands in a create that extends a full
    /// root: the ordinal (from the drain point) of the write of copy 0's FAT
    /// sector holding entry 2 that comes after the new cluster's fill.
    fn link_ordinal(g: &Geom) -> usize {
        let name = *b"LINKORD BIN";
        let w = writes_of(|| assert_eq!(crate::root_io::write_file(&name, b"x"), Ok(())));
        let new = fat_entry(g, 2);
        assert!((3..EOC).contains(&new), "the dry run must extend the root");
        let fill = w.iter().position(|&s| s == cluster_sector(g, new) as u64).expect("fill write");
        fill + w[fill..].iter().position(|&s| s == g.rsvd as u64).expect("link write")
    }

    /// **`dir_insert`'s final link fails** — on copy 0, or on the mirror
    /// after copy 0 landed. The extension cluster was allocated and filled;
    /// it used to stay allocated and unreferenced (copy 0 failure), or be
    /// referenced by copy 0 alone (mirror failure). Now the link is undone
    /// (entry 2 end-of-chain in both copies) and the cluster given back.
    ///
    /// **Canary.** Restore `fat32_write_fat_entry(last_cluster, new_clus)?`
    /// without the undo: the free count is one short (both cases), and in
    /// the mirror case copy 0 still names the extension.
    #[test]
    fn a_failed_final_link_in_dir_insert_leaks_no_cluster() {
        let _g = serial();
        let _wt = crate::write_through();
        let g = full_root_volume();
        let at = link_ordinal(&g);
        for (case, nth) in [("copy 0", at), ("mirror", at + 1)] {
            let g = full_root_volume();
            let free = free_clusters();
            let w = writes_of(|| {
                disk_write_fail_nth(nth as u32);
                assert_eq!(crate::root_io::write_file(b"BOOTMETAB  ", b"x"), Err(()), "{case}");
            });
            // Precondition: the writes before the failure match the dry run's
            // shape — the one before the link wrote the extension's fill.
            assert!(w.len() > at, "{case}: the create stopped before the link");
            assert_eq!(fat_entry_copy(&g, 0, 2), EOC, "{case}: copy 0 must end the root at 2");
            assert_eq!(fat_entry_copy(&g, 1, 2), EOC, "{case}: and so must the mirror");
            assert_eq!(free_clusters(), free, "{case}: no cluster may leak");
            assert!(fat32::fat32_lookup_root(b"BOOTMETAB  ").is_err(), "{case}");
            for i in 0..16u8 {
                assert!(fat32::fat32_lookup_root(&junk(i)).is_ok(), "{case}: old entry {i} lost");
            }
        }
    }

    fn open_new(path: &[u8]) -> fat32::Fat32File {
        fat32::fat32_open(
            fat32::Volume::assume_mounted(), path,
            fat32::open_flags::CREATE | fat32::open_flags::WRITE,
        ).expect("room for one file")
    }

    /// The ordinals of the data-region writes `fat32_write(buf)` makes on a
    /// fresh file, from a dry run on its own fixture.
    fn data_write_ordinals(volume: fn() -> Geom, buf: &[u8]) -> Vec<usize> {
        let g = volume();
        let f = open_new(b"/DRY.BIN");
        let w = writes_of(|| assert_eq!(fat32::fat32_write(f, buf), Ok(buf.len())));
        let _ = fat32::fat32_close(f);
        let data0 = cluster_sector(&g, 2) as u64;
        w.iter().enumerate().filter(|(_, &s)| s >= data0).map(|(i, _)| i).collect()
    }

    /// [`plain_volume`] with cluster 4 taken: a file's first two clusters are not neighbours, so they are two runs.
    fn split_volume() -> Geom {
        let g = plain_volume();
        let first = fat32::fat32_alloc_cluster().expect("room");
        assert_eq!(fat32::fat32_alloc_cluster(), Ok(first + 1));
        fat32::fat32_free_chain(first).expect("the free lands");
        g
    }

    /// **A write that fails between two runs is a short write.** Three
    /// sectors in clusters 3, 5 and 6; the second run's write
    /// fails. The call answers `Ok(512)`, the handle's size
    /// and position advance by 512, and those bytes become the file — they
    /// used to be lost behind `Err(Io)` with the handle unmoved, though they
    /// were on the device and their clusters linked.
    ///
    /// **Canary.** Return the loop's error unconditionally from `fat32_write`
    /// (the old `?`): `Err(Io)`, red.
    #[test]
    fn a_multi_sector_write_that_fails_part_way_returns_the_bytes_written() {
        let _g = serial();
        let _wt = crate::write_through();
        let buf: Vec<u8> = (0..3 * SECTOR).map(|i| (i % 251) as u8).collect();
        let data = data_write_ordinals(split_volume, &buf);
        assert_eq!(data.len(), 2, "precondition: two runs");
        let _geom = split_volume();
        let f = open_new(b"/SHORT.BIN");
        disk_write_fail_nth(data[1] as u32);
        assert_eq!(fat32::fat32_write(f, &buf), Ok(SECTOR), "the bytes that landed");
        assert_eq!(fat32::fat32_file_stat(f), Ok((SECTOR as u32, SECTOR as u32)),
                   "size and position advance by what landed");
        // The rest goes through on the next call, from where the first stopped.
        assert_eq!(fat32::fat32_write(f, &buf[SECTOR..]), Ok(2 * SECTOR));
        assert_eq!(fat32::fat32_close(f), Ok(()));
        let (clus, size) = fat32::fat32_lookup_root(b"SHORT   BIN").expect("the file");
        assert_eq!(size as usize, buf.len());
        let mut back = vec![0u8; buf.len()];
        assert_eq!(fat32::fat32_read_chain(clus, &mut back), buf.len());
        assert_eq!(back, buf, "the file reads back whole");
    }

    /// **A write that places no byte on an empty file frees the cluster it
    /// started the chain with**, and the handle stays empty: the cluster used
    /// to be recorded nowhere until a later write or close happened to name
    /// it. Also the class: the chain extension's link (`chain_nth_or_extend`)
    /// failing on copy 0 gives back the cluster it allocated.
    ///
    /// **Canaries.** Drop the `free_chain(fresh)` in `fat32_write`: the free
    /// count is one short after the first failure. Drop the undo in
    /// `chain_nth_or_extend`: one short after the second.
    #[test]
    fn a_write_that_places_nothing_keeps_no_cluster() {
        let _g = serial();
        let _wt = crate::write_through();
        let buf = [0x5Au8; SECTOR];
        let data = data_write_ordinals(plain_volume, &buf);
        assert_eq!(data.len(), 1, "precondition: one data sector");
        let _geom = plain_volume();
        let free = free_clusters();
        let f = open_new(b"/EMPTY.BIN");
        disk_write_fail_nth(data[0] as u32);
        assert_eq!(fat32::fat32_write(f, &buf), Err(fat32::FsError::Io));
        assert_eq!(fat32::fat32_file_stat(f), Ok((0, 0)));
        assert_eq!(free_clusters(), free, "the fresh first cluster must be given back");

        // One sector lands; the second sector's chain extension fails at its
        // link (copy 0): the writes are the allocation's two, then the link.
        assert_eq!(fat32::fat32_write(f, &buf), Ok(SECTOR));
        let free = free_clusters();
        let w = writes_of(|| {
            disk_write_fail_nth(2);
            assert_eq!(fat32::fat32_write(f, &buf), Err(fat32::FsError::Io));
        });
        assert!(w.len() >= 2, "precondition: the allocation's two writes landed");
        assert_eq!(free_clusters(), free, "the extension's cluster must be given back");
        assert_eq!(fat32::fat32_file_stat(f), Ok((SECTOR as u32, SECTOR as u32)));
        assert_eq!(fat32::fat32_close(f), Ok(()));
    }
}

// ── Concurrent FAT mutators with no lock across I/O (FM) ────────────
//
// Owner rule F1: no mutex is held across a device wait, so two FAT updaters
// can be inside their device I/O at once. What keeps them correct is the
// FAT-sector claim (`fat_sector_claim` in fat32.rs). Each test parks thread A
// inside its FAT write (the shim's before-write hook, before the bytes land)
// and runs thread B's update on the SAME FAT sector meanwhile. With the claim,
// B waits for A's publish; A's park is bounded, so a correct build finishes in
// well under a second and a broken one fails instead of hanging.
//
// Canary: `--features fat-sector-claim-canary` (the claim excludes nothing):
// both tests fail.
#[cfg(test)]
mod concurrent_fat_mutators {
    use super::{fat32, image::*, serial};
    use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
    use std::time::{Duration, Instant};

    const EOC: u32 = 0x0FFF_FFFF;

    static ARMED: AtomicBool = AtomicBool::new(false);
    static PARKED: AtomicBool = AtomicBool::new(false);
    static B_DONE: AtomicBool = AtomicBool::new(false);
    /// `fat32_claims_held_by` for A's task while A was parked (the host's
    /// `caller_tid` is `u32::MAX` on every thread).
    static A_CLAIMS: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    /// `fat32_locks_available` while A was parked inside its claim.
    static A_LOCKS_FREE: AtomicBool = AtomicBool::new(true);
    std::thread_local!(static IS_A: core::cell::Cell<bool> = const { core::cell::Cell::new(false) });

    /// Thread A's first device write parks until B is done (broken build:
    /// B ran its whole update in A's window) or 300 ms passed (correct build:
    /// B is waiting on A's claim and cannot finish until A publishes).
    fn park_a() {
        if !IS_A.with(|a| a.get()) || !ARMED.swap(false, SeqCst) { return; }
        A_CLAIMS.store(fat32::fat32_claims_held_by(u32::MAX), SeqCst);
        A_LOCKS_FREE.store(fat32::fat32_locks_available(), SeqCst);
        PARKED.store(true, SeqCst);
        let t0 = Instant::now();
        while !B_DONE.load(SeqCst) && t0.elapsed() < Duration::from_millis(300) {
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    fn plain_volume() -> Geom {
        let g = Geom::default();
        let mut img = build(&g);
        set_fat(&mut img, &g, 2, EOC);
        super::swap_medium(img);
        assert_eq!(fat32::fat32_mount(), Ok(()), "the fixture must mount");
        g
    }

    fn fat_entry_copy(g: &Geom, copy: u32, cluster: u32) -> u32 {
        let byte = cluster as usize * 4;
        let lba = g.rsvd as u64 + (copy * g.fat_sz32) as u64 + (byte / SECTOR) as u64;
        let sec = fs_test_drivers::disk_peek(lba).expect("FAT sector in the image");
        let o = byte % SECTOR;
        u32::from_le_bytes([sec[o], sec[o + 1], sec[o + 2], sec[o + 3]]) & 0x0FFF_FFFF
    }

    /// Run `a` on thread A (parked inside its first FAT write) and, once A is
    /// parked, `b` on thread B. Returns both results.
    fn race<RA: Send + 'static, RB: Send + 'static>(
        a: fn() -> RA,
        b: fn() -> RB,
    ) -> (RA, RB) {
        PARKED.store(false, SeqCst);
        B_DONE.store(false, SeqCst);
        ARMED.store(true, SeqCst);
        fs_test_drivers::disk_before_write(Some(park_a));
        let ta = std::thread::spawn(move || { IS_A.with(|x| x.set(true)); a() });
        let t0 = Instant::now();
        while !PARKED.load(SeqCst) {
            assert!(t0.elapsed() < Duration::from_secs(5), "precondition: A never reached its FAT write");
            std::thread::sleep(Duration::from_millis(1));
        }
        let tb = std::thread::spawn(move || { let r = b(); B_DONE.store(true, SeqCst); r });
        let rb = tb.join().expect("thread B");
        let ra = ta.join().expect("thread A");
        fs_test_drivers::disk_before_write(None);
        ARMED.store(false, SeqCst);
        (ra, rb)
    }

    /// **Two allocators, one FAT sector.** A scanned, found cluster 3 free and
    /// is writing its mark; B scans the same sector meanwhile. Unclaimed, B
    /// sees 3 free too and both files would own cluster 3.
    #[test]
    fn two_allocators_in_one_fat_sector_get_distinct_clusters() {
        let _g = serial();
        let _wt = crate::write_through();
        let g = plain_volume();
        let (a, b) = race(fat32::fat32_alloc_cluster, fat32::fat32_alloc_cluster);
        let (a, b) = (a.expect("A allocates"), b.expect("B allocates"));
        assert_ne!(a, b, "two allocations handed out the same cluster");
        assert_eq!(A_CLAIMS.load(SeqCst), 1,
                   "inside its FAT write A must read as holding one claim (the panic policy's check)");
        assert!(!A_LOCKS_FREE.load(SeqCst),
                "with a claim out, the panic path must not see the FAT32 locks as free");
        for copy in 0..2 {
            assert_eq!(fat_entry_copy(&g, copy, a), EOC, "A's cluster {a} must read allocated (copy {copy})");
            assert_eq!(fat_entry_copy(&g, copy, b), EOC, "B's cluster {b} must read allocated (copy {copy})");
        }
    }

    /// **An allocator and a freer, one FAT sector.** Cluster 5 is allocated;
    /// A is mid-way through marking cluster 3 (it read the sector, its write
    /// is in flight) when B frees cluster 5. Unclaimed, A's sector write
    /// carries the old "5 = allocated" bytes over B's free: cluster 5 leaks.
    #[test]
    fn a_free_during_an_allocation_in_the_same_fat_sector_is_not_lost() {
        let _g = serial();
        let _wt = crate::write_through();
        let g = Geom::default();
        let mut img = build(&g);
        set_fat(&mut img, &g, 2, EOC);
        set_fat(&mut img, &g, 4, EOC);
        set_fat(&mut img, &g, 5, EOC);
        super::swap_medium(img);
        assert_eq!(fat32::fat32_mount(), Ok(()), "the fixture must mount");
        let (a, freed) = race(fat32::fat32_alloc_cluster, || fat32::fat32_free_chain(5));
        assert_eq!(freed, Ok(()), "B frees its chain");
        assert_eq!(a, Ok(3), "A allocates the first free cluster");
        for copy in 0..2 {
            assert_eq!(fat_entry_copy(&g, copy, 3), EOC, "A's mark must land (copy {copy})");
            assert_eq!(fat_entry_copy(&g, copy, 5), 0, "B's free must survive A's write (copy {copy})");
            assert_eq!(fat_entry_copy(&g, copy, 4), EOC, "an untouched entry stays (copy {copy})");
        }
    }
}

// ── FAT32 inside a partition ───────────────────────────────────
//
// A medium with an MBR at LBA 0 and the FAT32 volume at LBA 2048: the driver
// mounts at the start of the first PUBLISHED partition whose first sector is a
// valid FAT32 boot sector no larger than the partition, and every sector it
// touches is volume-relative plus that start.
#[cfg(test)]
mod partitioned_volume {
    use super::{fat32, image::*, partition, serial};

    pub(super) const BASE: u64 = 2048;

    /// MBR + 2047 blank sectors + the default fixture volume + an 8-sector
    /// tail, with partition 0 = the volume, `part_len` sectors long.
    pub(super) fn medium(part_len: u32) -> (Vec<u8>, usize) {
        let g = Geom::default();
        let mut vol = build(&g);
        set_fat(&mut vol, &g, 2, 0x0FFF_FFFF);
        let vol_sectors = vol.len() / SECTOR;
        let mut m = vec![0u8; BASE as usize * SECTOR];
        let o = 446;
        m[o + 4] = 0x0C;
        m[o + 8..o + 12].copy_from_slice(&(BASE as u32).to_le_bytes());
        m[o + 12..o + 16].copy_from_slice(&part_len.to_le_bytes());
        m[510] = 0x55;
        m[511] = 0xAA;
        m.extend_from_slice(&vol);
        m.extend_from_slice(&[0u8; 8 * SECTOR]);
        (m, vol_sectors)
    }

    pub(super) fn publish(m: &[u8]) {
        partition::reset_for_tests();
        let cap = (m.len() / SECTOR) as u64;
        let mut rd = |lba: u64, buf: &mut [u8; SECTOR]| -> Result<(), ()> {
            let o = lba as usize * SECTOR;
            buf.copy_from_slice(m.get(o..o + SECTOR).ok_or(())?);
            Ok(())
        };
        let t = partition::parse(cap, azos_drv_api::block::SECTOR_SHIFT, &mut rd).expect("the MBR parses");
        assert_eq!(t.count, 1);
        assert!(partition::publish(&t));
    }

    /// **The volume is found at its partition and written there.** The mount
    /// reports base 2048; a file written through the driver lands past LBA
    /// 2048, LBA 0 (the MBR) is byte-for-byte unchanged, and the file reads
    /// back.
    ///
    /// **Canary.** Make `select_volume` return `(0, 0)`: the mount reads the
    /// MBR as a boot sector and refuses (`Err(())`). **Canary.** Drop the
    /// base in `dev_lba`: same refusal.
    #[test]
    fn a_fat32_volume_in_a_partition_mounts_at_its_start() {
        let _g = serial();
        let (mut m, vol_sectors) = medium(0);
        // `part_len` exactly the volume: `tot_sec32 <= len` holds at equality.
        let o = 446 + 12;
        m[o..o + 4].copy_from_slice(&(vol_sectors as u32).to_le_bytes());
        let mbr = m[..SECTOR].to_vec();
        publish(&m);
        super::swap_medium(m);
        assert_eq!(fat32::fat32_mount(), Ok(()), "the partitioned volume did not mount");
        assert_eq!(fat32::fat32_volume_base(), BASE);

        let name = *b"PARTED  TXT";
        let body = b"written through a partition-relative volume";
        assert_eq!(crate::root_io::write_file(&name, body), Ok(()));
        let (cl, size) = fat32::fat32_lookup_root(&name).expect("the new file is listed");
        assert_eq!(size as usize, body.len());
        let mut back = vec![0u8; 512];
        let n = fat32::fat32_read_chain(cl, &mut back);
        assert!(n >= body.len() && &back[..body.len()] == body, "read back {:?}", &back[..16]);

        assert_eq!(fs_test_drivers::disk_peek(0).unwrap(), mbr, "LBA 0 (the MBR) was written");
        let mut hit = None;
        for lba in 0..(BASE + vol_sectors as u64) {
            let sec = fs_test_drivers::disk_peek(lba).unwrap();
            if sec.windows(body.len()).any(|w| w == body) { hit = Some(lba); break; }
        }
        let hit = hit.expect("the file's bytes are nowhere on the medium");
        assert!(hit >= BASE, "the file's data landed at LBA {hit}, below the partition");
        let _ = fat32::fat32_unmount(fat32::Volume::assume_mounted());
        partition::reset_for_tests();
    }

    /// A device that names the volume's partition gets that one or nothing:
    /// neither the first FAT32 partition nor a bare volume stands in for it.
    /// Mutation: fall back to `(0, 0)` whatever the place, or search anyway.
    #[test]
    fn a_volume_of_a_named_partition_is_mounted_from_no_other() {
        use super::fat32_dev::PLACE;
        use fat32::Place;
        struct Restore;
        impl Drop for Restore {
            fn drop(&mut self) {
                *PLACE.lock().unwrap_or_else(|e| e.into_inner()) = Place::Search;
                partition::reset_for_tests();
            }
        }
        let _g = serial();
        let _r = Restore;
        let (mut m, vol_sectors) = medium(0);
        m[446 + 12..446 + 16].copy_from_slice(&(vol_sectors as u32).to_le_bytes());
        publish(&m);
        let bare = m[BASE as usize * SECTOR..].to_vec();
        super::swap_medium(m);
        for place in [Place::Absent, Place::Only(1), Place::Only(u32::MAX)] {
            *PLACE.lock().unwrap() = place;
            assert_eq!(fat32::fat32_mount(), Err(()), "{place:?}: partition 0 was mounted");
        }
        *PLACE.lock().unwrap() = Place::Only(0);
        assert_eq!(fat32::fat32_mount(), Ok(()));
        assert_eq!(fat32::fat32_volume_base(), BASE);
        let _ = fat32::fat32_unmount(fat32::Volume::assume_mounted());

        partition::reset_for_tests();
        super::swap_medium(bare);
        *PLACE.lock().unwrap() = Place::Absent;
        assert_eq!(fat32::fat32_mount(), Err(()), "a bare volume was mounted");
    }

    /// **A partition smaller than the volume it holds is not mounted from.**
    /// Its first sector is a valid boot sector, but `tot_sec32` (256) exceeds
    /// the partition (255): the volume could address sectors past it. The
    /// driver skips it, falls back to LBA 0, finds the MBR there, and refuses.
    ///
    /// **Canary.** Delete BOTH the `tot_sec32 <= len` condition in
    /// `select_volume` and the re-check after the BPB is read in
    /// `fat32_mount`: the mount succeeds at base 2048. Either one alone keeps
    /// this green — the second re-reads the bytes actually mounted.
    #[test]
    fn a_volume_larger_than_its_partition_is_refused() {
        let _g = serial();
        let (mut m, vol_sectors) = medium(0);
        let o = 446 + 12;
        m[o..o + 4].copy_from_slice(&(vol_sectors as u32 - 1).to_le_bytes());
        publish(&m);
        super::swap_medium(m);
        assert_eq!(fat32::fat32_mount(), Err(()), "mounted a volume larger than its partition");
        partition::reset_for_tests();
    }
}

// ── FAT32 rmdir, non-zero truncate, statfs's cached free count ─
#[cfg(test)]
mod fat32_round23 {
    use super::{fat32, serial, vfs};
    use std::sync::atomic::Ordering;
    use vfs::{FileSystem, FsErr};

    fn fresh() {
        super::vfs_open_close::fresh_volume();
    }

    fn free() -> u64 {
        fat32::FAT32_FS.statfs().expect("statfs on a mounted volume").blocks_free
    }

    fn read(name: &[u8]) -> Vec<u8> {
        let key = fat32::FAT32_FS.key_for(name).unwrap();
        let st = fat32::FAT32_FS.stat(&key).ok().expect("the file exists");
        let mut b = vec![0u8; st.size as usize + 1024];
        let n = fat32::FAT32_FS.read_all(&key, &st, &mut b).unwrap();
        b.truncate(n.min(st.size as usize));
        b
    }

    /// **rmdir removes an empty directory and gives its cluster back**, and
    /// refuses a directory that holds a file (`NotEmpty`), a file
    /// (`NotDir`) and a missing name (`NotFound`).
    ///
    /// **Canary.** Make `fat32_dir_is_empty` return `Ok(true)` at once: the
    /// non-empty directory is removed (`Ok(())` instead of `NotEmpty`).
    #[test]
    fn rmdir_removes_only_an_empty_directory() {
        let _g = serial();
        fresh();
        let before = free();
        assert_eq!(fat32::FAT32_FS.mkdir(b"EMPTY"), Ok(()));
        assert_eq!(free(), before - 1, "mkdir took one cluster");
        assert_eq!(fat32::FAT32_FS.rmdir(b"EMPTY"), Ok(()));
        assert_eq!(free(), before, "rmdir did not give the cluster back");
        assert_eq!(fat32::fat32_lookup_root(b"EMPTY      "), Err(()), "still listed");

        assert_eq!(fat32::FAT32_FS.mkdir(b"FULL"), Ok(()));
        let f = fat32::fat32_open(fat32::Volume::assume_mounted(), b"/FULL/IN.TXT",
                                  fat32::open_flags::WRITE | fat32::open_flags::CREATE)
            .expect("create a file inside the directory");
        assert_eq!(fat32::fat32_write(f, b"x"), Ok(1));
        let _ = fat32::fat32_close(f);
        assert_eq!(fat32::FAT32_FS.rmdir(b"FULL"), Err(FsErr::NotEmpty));
        assert!(fat32::fat32_lookup_root(b"FULL       ").is_ok(), "a refused rmdir removed it");

        assert_eq!(crate::root_io::write_file(b"PLAIN   TXT", b"data"), Ok(()));
        assert_eq!(fat32::FAT32_FS.rmdir(b"PLAIN.TXT"), Err(FsErr::NotDir));
        assert_eq!(fat32::FAT32_FS.rmdir(b"NOSUCH"), Err(FsErr::NotFound));
    }

    /// **truncate to any length**: shorter keeps the prefix, longer
    /// zero-fills, and a directory is refused. Each goes through the
    /// journaled whole-file write, so the old cluster chain is released.
    ///
    /// **Canary.** Put back `if len != 0 { return Err(Unsupported) }`: the
    /// first truncate answers `Unsupported`.
    #[test]
    fn truncate_keeps_the_prefix_and_zero_fills() {
        let _g = serial();
        fresh();
        let key = fat32::FAT32_FS.key_for(b"T.TXT").unwrap();
        assert_eq!(crate::root_io::write_file(b"T       TXT", b"abcdef"), Ok(()));
        let before = free();
        assert_eq!(fat32::FAT32_FS.truncate(&key, 3), Ok(()));
        assert_eq!(read(b"T.TXT"), b"abc");
        assert_eq!(fat32::FAT32_FS.truncate(&key, 700), Ok(()));
        let long = read(b"T.TXT");
        assert_eq!(long.len(), 700);
        assert_eq!(&long[..3], b"abc");
        assert!(long[3..].iter().all(|&b| b == 0), "the extension is not zero-filled");
        assert_eq!(free(), before - 1, "700 bytes on 512-byte clusters is one more cluster");
        assert_eq!(fat32::FAT32_FS.truncate(&key, 0), Ok(()));
        assert_eq!(read(b"T.TXT"), b"");
        assert_eq!(fat32::FAT32_FS.mkdir(b"ADIR"), Ok(()));
        let dkey = fat32::FAT32_FS.key_for(b"ADIR").unwrap();
        assert_eq!(fat32::FAT32_FS.truncate(&dkey, 1), Err(FsErr::Invalid));
        assert_eq!(fat32::FAT32_FS.truncate(&key, 1 << 32), Err(FsErr::NoSpace));
    }

    /// **statfs scans the FAT once, and never answers stale.** A second
    /// statfs with no FAT change makes no scan; a file write changes the
    /// FAT and the next statfs scans again and sees the clusters it took.
    ///
    /// **Canary.** Delete the `free_count_invalidate()` in
    /// `fat32_write_fat_entry`: after the write the free count is the old one.
    #[test]
    fn statfs_caches_the_free_count_and_a_fat_write_invalidates_it() {
        let _g = serial();
        fresh();
        let a = free();
        let scans = fat32::FREE_SCANS.load(Ordering::SeqCst);
        assert_eq!(free(), a);
        assert_eq!(fat32::FREE_SCANS.load(Ordering::SeqCst), scans, "the second statfs scanned");
        assert_eq!(crate::root_io::write_file(b"TWO     BIN", &[7u8; 1000]), Ok(()));
        assert_eq!(free(), a - 2, "the count did not see the two clusters the write took");
        assert_eq!(fat32::FREE_SCANS.load(Ordering::SeqCst), scans + 1);
    }
}

/// `INODE_KEY_LEN` 11 -> 64. The generic key now
/// holds every tmpfs name and FAT32 still uses its first 11 bytes.
#[cfg(test)]
mod inode_key_64 {
    use super::{fat32, serial, tmpfs, tmpfs_h, vfs};
    use vfs::FileSystem as _;

    /// **A tmpfs name longer than 11 bytes is reachable through the key.**
    /// `TmpFs::key_for` used to answer `None` for any name past 11
    /// bytes. A 40-byte name round-trips through `write_at`/`read_at`, and
    /// two names that share their first 11 bytes stay two files.
    ///
    /// **Canary.** `INODE_KEY_LEN = 11`: `key_for` answers `None` and the
    /// first `expect` fails.
    #[test]
    fn a_long_tmpfs_name_round_trips_and_does_not_alias_its_prefix() {
        let _g = serial();
        let a: &[u8] = b"a-forty-byte-tmpfs-name-0000000000000001";
        let b: &[u8] = b"a-forty-byte-tmpfs-name-0000000000000002";
        assert_eq!(a.len(), 40);
        let ka = tmpfs_h::make(a);
        let kb = tmpfs_h::make(b);
        assert!(ka != kb, "two names sharing a prefix made one key");
        assert_eq!(tmpfs::TMPFS_TMP.write_at(&ka, 0, b"AAAA"), Ok(4));
        assert_eq!(tmpfs::TMPFS_TMP.write_at(&kb, 0, b"BB"), Ok(2));
        let mut out = [0u8; 8];
        assert_eq!(tmpfs::TMPFS_TMP.read_at(&ka, 0, &mut out).unwrap(), 4);
        assert_eq!(&out[..4], b"AAAA");
        assert_eq!(tmpfs::TMPFS_TMP.read_at(&kb, 0, &mut out).unwrap(), 2);
        assert_eq!(&out[..2], b"BB");
        let _ = tmpfs::TMPFS_TMP.unlink(&ka);
        let _ = tmpfs::TMPFS_TMP.unlink(&kb);
        // A name over the limit is refused, not truncated into another.
        assert!(tmpfs::TMPFS_TMP.key_for(&[b'x'; tmpfs::TMPFS_NAME_LEN]).is_none());
    }

    /// **FAT32's key is the canonical path**: the bytes of `NAME.EXT`, the
    /// rest of the key zero, and a name that is not a legal 8.3 name is still
    /// refused.
    #[test]
    fn the_fat_key_is_the_canonical_path_and_zero_fills_the_rest() {
        let k = fat32::FAT32_FS.key_for(b"crash.log").expect("legal 8.3 name");
        assert_eq!(&k.bytes[..9], b"CRASH.LOG");
        assert!(k.bytes[9..].iter().all(|&b| b == 0));
        assert!(fat32::FAT32_FS.key_for(b"a-long-name-that-is-not-8.3.txt").is_none());
    }
}

/// Real errnos from `rename_at`, `mkdir`/`unlink` that
/// reach FAT32 through the VFS, and `fsync`/`close` that do not hide a failed
/// write (fsyncgate).**
#[cfg(test)]
mod herm_wave11 {
    use super::{fat32, image::*, serial, swap_medium, vfs, vfs_open_close::fresh_volume};
    use fat32::FsError;
    use fs_test_drivers::{
        disk_durable_image, disk_events, disk_stats, disk_write_fail_after,
        disk_write_fail_clear, disk_writeback, DiskEvent,
    };
    use vfs::FsErr;

    fn n83(base: &[u8], ext: &[u8]) -> [u8; 11] {
        let mut n = [b' '; 11];
        n[..base.len()].copy_from_slice(base);
        n[8..8 + ext.len()].copy_from_slice(ext);
        n
    }

    fn put(name: &[u8; 11], body: &[u8]) {
        assert_eq!(crate::root_io::write_file(name, body), Ok(()));
    }

    /// Fail every device write from now on.
    fn fail_writes_now() {
        disk_write_fail_after(disk_stats().1);
    }

    // ── fat32_unmount: a volume that could not be left clean says so ────────

    /// An unmount reports `Ok` only when the medium holds the volume clean:
    /// with every device write failing from the unmount on, the clean flag
    /// cannot land and the answer is `Err(Io)`; the volume is unmounted
    /// either way. **Canary.** Return `Ok(())` unconditionally at the end of
    /// `fat32_unmount_on` (the old answer): the first assertion goes red.
    #[test]
    fn an_unmount_that_could_not_leave_the_volume_clean_says_so() {
        let _g = serial();
        fresh_volume();
        put(&n83(b"A", b"TXT"), b"data");
        fail_writes_now();
        assert_eq!(fat32::fat32_unmount(fat32::Volume::assume_mounted()), Err(FsError::Io));
        assert!(!fat32::fat32_mounted(), "the volume is unmounted all the same");
        disk_write_fail_clear();
        fresh_volume();
        assert_eq!(fat32::fat32_unmount(fat32::Volume::assume_mounted()), Ok(()), "a healthy one is clean");
        assert_eq!(fat32::fat32_unmount(fat32::Volume::assume_mounted()), Ok(()), "nothing mounted loses nothing");
    }

    // ── rename_at: the real answer ──────────────────────────────────────

    #[test]
    fn rename_of_a_missing_source_is_not_found() {
        let _g = serial();
        fresh_volume();
        assert_eq!(
            crate::root_io::rename(&n83(b"NOPE", b"TXT"), &n83(b"NEW", b"TXT")),
            Err(FsErr::NotFound));
        // Through the VFS entry point the syscall layer uses.
        assert_eq!(vfs::vfs_rename(b"/fat/NOPE.TXT", b"/fat/NEW.TXT"), Err(FsErr::NotFound));
    }

    #[test]
    fn rename_of_a_file_onto_a_directory_is_is_dir_and_the_directory_survives() {
        let _g = serial();
        fresh_volume();
        let sub = n83(b"SUB", b"");
        let f = n83(b"F", b"TXT");
        assert_eq!(fat32::fat32_mkdir(fat32::Volume::assume_mounted(), b"/SUB"), Ok(()));
        put(&f, b"payload");
        let before = fat32::fat32_lookup_root_entry(&sub).unwrap();
        assert_eq!(crate::root_io::rename(&f, &sub), Err(FsErr::IsDir));
        let after = fat32::fat32_lookup_root_entry(&sub).unwrap();
        assert_eq!((before.cluster, before.attr), (after.cluster, after.attr),
                   "the refused rename must not have touched the directory");
        assert!(fat32::fat32_lookup_root(&f).is_ok(), "nor the source");
    }

    #[test]
    fn rename_of_a_directory_onto_an_existing_name_is_exists() {
        let _g = serial();
        fresh_volume();
        let sub = n83(b"SUB", b"");
        let f = n83(b"F", b"TXT");
        assert_eq!(fat32::fat32_mkdir(fat32::Volume::assume_mounted(), b"/SUB"), Ok(()));
        put(&f, b"payload");
        assert_eq!(crate::root_io::rename(&sub, &f), Err(FsErr::Exists));
        assert!(fat32::fat32_lookup_root(&sub).is_ok());
        assert_eq!(fat32::fat32_lookup_root(&f).map(|(_, s)| s), Ok(7));
    }

    /// The success control for the two above: a directory renamed to a free
    /// name is still a directory (the insert used to hard-code the file
    /// attribute, turning it into a file whose "data" was its entries).
    #[test]
    fn a_directory_renamed_to_a_free_name_stays_a_directory() {
        let _g = serial();
        fresh_volume();
        let sub = n83(b"SUB", b"");
        let moved = n83(b"MOVED", b"");
        assert_eq!(fat32::fat32_mkdir(fat32::Volume::assume_mounted(), b"/SUB"), Ok(()));
        assert_eq!(crate::root_io::rename(&sub, &moved), Ok(()));
        assert!(fat32::fat32_lookup_root(&sub).is_err());
        let e = fat32::fat32_lookup_root_entry(&moved).unwrap();
        assert_ne!(e.attr & 0x10, 0, "the renamed entry must still be a directory");
    }

    /// A rename that needs a new directory entry and cannot get one is
    /// `NoSpace`, not `Io`: the root is full (16 entries in its one cluster)
    /// and every cluster is taken, so the directory cannot grow.
    #[test]
    fn rename_with_no_room_for_a_new_entry_reuses_the_slot() {
        let _g = serial();
        let g = Geom::default();
        let mut img = build(&g);
        set_fat(&mut img, &g, 2, 0x0FFF_FFFF);
        // Cluster 3 stays free for the source file; 4..=209 are all taken.
        for c in 4..210u32 { set_fat(&mut img, &g, c, 0x0FFF_FFFF); }
        // Fifteen zero-length files fill 15 of the root's 16 slots.
        let root = cluster_sector(&g, 2) * SECTOR;
        for i in 0..15usize {
            let off = root + i * 32;
            let name = format!("FILL{:02}  TXT", i);
            img[off..off + 11].copy_from_slice(name.as_bytes());
            img[off + 11] = 0x20;
        }
        swap_medium(img);
        assert_eq!(fat32::fat32_mount(), Ok(()));
        let src = n83(b"SRC", b"BIN");
        put(&src, b"x");
        // A rename to a new name reuses the source's own slot, so a
        // full directory no longer refuses it.
        assert_eq!(crate::root_io::rename(&src, &n83(b"DST", b"BIN")), Ok(()));
        assert!(fat32::fat32_lookup_root(&src).is_err(), "the old name is gone");
        assert!(fat32::fat32_lookup_root(&n83(b"DST", b"BIN")).is_ok(), "the new name holds it");
    }

    /// A device that fails the write is `Io`, and the source is still there.
    #[test]
    fn rename_on_a_failing_device_is_io_and_keeps_the_source() {
        let _g = serial();
        let _wt = crate::write_through();
        fresh_volume();
        let src = n83(b"SRC", b"BIN");
        put(&src, b"keep me");
        fail_writes_now();
        let r = crate::root_io::rename(&src, &n83(b"DST", b"BIN"));
        disk_write_fail_clear();
        assert_eq!(r, Err(FsErr::Io));
        assert_eq!(fat32::fat32_lookup_root(&src).map(|(_, s)| s), Ok(7));
    }

    // ── mkdir / unlink under a mount ──────────────────────────────────────

    #[test]
    fn mkdir_and_unlink_reach_fat32_under_the_mount() {
        let _g = serial();
        fresh_volume();

        // mkdir: created, listed as a directory, then Exists, then NotFound for
        // a missing parent.
        assert_eq!(vfs::vfs_mkdir(b"/fat/SUB"), Ok(()));
        assert!(vfs::vfs_stat(b"/fat/SUB").unwrap().is_dir);
        assert_eq!(vfs::vfs_mkdir(b"/fat/SUB"), Err(FsErr::Exists));
        assert_eq!(vfs::vfs_mkdir(b"/fat"), Err(FsErr::Exists), "the mount point itself");
        assert_eq!(vfs::vfs_mkdir(b"/fat/NOPE/DEEP"), Err(FsErr::NotFound));

        // unlink: a file goes, its clusters come back, a second unlink is
        // NotFound, a directory is IsDir and survives.
        let free_before = vfs::FileSystem::statfs(&fat32::FAT32_FS).unwrap().blocks_free;
        let mut t = vfs::ScratchFds::new();
        let fd = vfs::vfs_open(&mut t, b"/fat/F.TXT", vfs::O_WRONLY | vfs::O_CREAT);
        assert!(fd >= 0);
        assert_eq!(vfs::vfs_write(&mut t, fd, b"hello".as_ptr(), 5), 5);
        assert_eq!(vfs::vfs_close(&mut t, fd), 0);
        assert!(vfs::vfs_stat(b"/fat/F.TXT").is_some());
        assert!(vfs::FileSystem::statfs(&fat32::FAT32_FS).unwrap().blocks_free < free_before);
        assert_eq!(vfs::vfs_unlink(b"/fat/F.TXT"), Ok(()));
        assert!(vfs::vfs_stat(b"/fat/F.TXT").is_none());
        assert_eq!(vfs::FileSystem::statfs(&fat32::FAT32_FS).unwrap().blocks_free, free_before,
                   "unlink must give the file's clusters back");
        assert_eq!(vfs::vfs_unlink(b"/fat/F.TXT"), Err(FsErr::NotFound));
        assert_eq!(vfs::vfs_unlink(b"/fat/SUB"), Err(FsErr::IsDir));
        assert!(vfs::vfs_stat(b"/fat/SUB").unwrap().is_dir, "EISDIR must not have removed it");
        assert_eq!(vfs::vfs_rmdir(b"/fat/SUB"), Ok(()));
        // Off every mount: nothing for the backend path to do.
        assert_eq!(vfs::vfs_unlink(b"/nomount/X"), Err(FsErr::NotFound));
    }

    /// What the recovery shell (`crash clear`) and the OTA receiver (the
    /// staged `.TMP` after a refusal or a promotion) remove: a file named by
    /// its `/fat` path. The retired root-name call refused such a path (a
    /// slash is no 8.3 byte), so those removals did nothing; through the VFS
    /// the name goes and its clusters come back.
    /// **Canary:** `fat-unlink-no-free-canary`: the free count stays short.
    #[test]
    fn crash_log_and_staged_ota_files_leave_by_their_fat_path() {
        let _g = serial();
        fresh_volume();
        let free_before = vfs::FileSystem::statfs(&fat32::FAT32_FS).unwrap().blocks_free;
        for (path, len) in [(&b"/fat/CRASH.LOG"[..], 700usize), (&b"/fat/KERN_A.TMP"[..], 3000)] {
            let mut t = vfs::ScratchFds::new();
            let fd = vfs::vfs_open(&mut t, path, vfs::O_WRONLY | vfs::O_CREAT | vfs::O_TRUNC);
            assert!(fd >= 0);
            let data = vec![0xA7u8; len];
            assert_eq!(vfs::vfs_write(&mut t, fd, data.as_ptr(), len), len as i32);
            assert_eq!(vfs::vfs_close(&mut t, fd), 0);
            assert_eq!(vfs::vfs_stat(path).map(|st| st.size), Some(len as u64));
            assert_eq!(vfs::vfs_unlink(path), Ok(()));
            assert!(vfs::vfs_stat(path).is_none(), "{}: still listed", String::from_utf8_lossy(path));
            assert!(crate::root_io::unlink_path(b"/fat/X").is_err(), "a mount path is no root name");
        }
        assert_eq!(vfs::FileSystem::statfs(&fat32::FAT32_FS).unwrap().blocks_free, free_before,
                   "the removed files' clusters must come back");
    }

    // ── fsyncgate ─────────────────────────────────────────────────────────

    const REC: &[u8] = b"flight record, must not be lost silently";

    fn open_new(path: &[u8]) -> fat32::Fat32File {
        fat32::fat32_open(
            fat32::Volume::assume_mounted(), path,
            fat32::open_flags::CREATE | fat32::open_flags::WRITE,
        ).expect("room for one file")
    }

    /// The directory entry's size as the MEDIUM holds it.
    fn size_on_medium(name: &[u8; 11]) -> Option<u32> {
        fat32::fat32_lookup_root(name).ok().map(|(_, s)| s)
    }

    /// A write the device refused is reported by the write, leaves the handle
    /// exactly as it was, and a later `fsync` does not claim the bytes that
    /// never landed.
    #[test]
    fn a_refused_write_is_reported_and_fsync_does_not_claim_the_lost_bytes() {
        let _g = serial();
        let _wt = crate::write_through();
        fresh_volume();
        let f = open_new(b"/REC.LOG");
        assert_eq!(fat32::fat32_write(f, b"first"), Ok(5));
        assert_eq!(fat32::fat32_fsync(f), Ok(()));
        assert_eq!(size_on_medium(&n83(b"REC", b"LOG")), Some(5));
        fail_writes_now();
        assert_eq!(fat32::fat32_write(f, REC), Err(FsError::Io), "the write must say so");
        assert_eq!(fat32::fat32_file_stat(f), Ok((5, 5)), "the handle must not advance");
        disk_write_fail_clear();
        assert_eq!(fat32::fat32_fsync(f), Ok(()));
        assert_eq!(size_on_medium(&n83(b"REC", b"LOG")), Some(5),
                   "fsync must not publish a size that includes the refused write");
        let _ = fat32::fat32_close(f);
    }

    /// The fsyncgate shape: the data is written, the entry write fails.
    /// `fsync` says Io, a second `fsync` on the same failing device says Io
    /// again (NOT Ok: the first error does not "clear" the dirty state), and
    /// `close` reports it too. Once the device works, the same handle's
    /// `fsync` succeeds and the bytes are durable.
    #[test]
    fn a_failed_fsync_is_not_forgotten_by_the_next_fsync_or_by_close() {
        let _g = serial();
        fresh_volume();
        disk_writeback();
        let f = open_new(b"/REC.LOG");
        assert_eq!(fat32::fat32_write(f, REC), Ok(REC.len()));
        fail_writes_now();
        assert_eq!(fat32::fat32_fsync(f), Err(FsError::Io));
        assert_eq!(fat32::fat32_fsync(f), Err(FsError::Io),
                   "a retry on a still-failing device must not report success");
        disk_write_fail_clear();
        assert_eq!(fat32::fat32_fsync(f), Ok(()), "the handle kept its data, so the retry lands it");
        swap_medium(disk_durable_image());
        assert_eq!(fat32::fat32_mount(), Ok(()));
        assert_eq!(size_on_medium(&n83(b"REC", b"LOG")), Some(REC.len() as u32),
                   "after the successful retry the entry is durable");
    }

    /// `close` is the other place the error used to vanish: it fsynced with
    /// `let _ =` and returned `Ok`.
    #[test]
    fn close_reports_a_failed_implicit_fsync() {
        let _g = serial();
        fresh_volume();
        let f = open_new(b"/REC.LOG");
        assert_eq!(fat32::fat32_write(f, REC), Ok(REC.len()));
        fail_writes_now();
        assert_eq!(fat32::fat32_close(f), Err(FsError::Io),
                   "close must carry the failed fsync's verdict");
        disk_write_fail_clear();
        // The handle is gone either way (POSIX close), so it cannot be reused.
        assert_eq!(fat32::fat32_fsync(f), Err(FsError::BadHandle));
    }

    /// A clean close still returns Ok: the control that keeps the test above
    /// from passing on a `close` that always fails.
    #[test]
    fn close_of_a_clean_handle_is_ok() {
        let _g = serial();
        fresh_volume();
        let f = open_new(b"/REC.LOG");
        assert_eq!(fat32::fat32_write(f, REC), Ok(REC.len()));
        assert_eq!(fat32::fat32_close(f), Ok(()));
        assert_eq!(size_on_medium(&n83(b"REC", b"LOG")), Some(REC.len() as u32));
    }

    /// The same shape one layer up, through descriptors: a proxy file's
    /// dirty buffer is written by `vfs_fsync`; a failure leaves it dirty, a
    /// retry on the still-failing device fails again, and once the device
    /// works the retry writes the buffer — nothing was thrown away.
    #[test]
    fn vfs_fsync_keeps_a_failed_buffer_dirty_until_it_lands() {
        let _g = serial();
        fresh_volume();
        let mut t = vfs::ScratchFds::new();
        let fd = vfs::vfs_open(&mut t, b"/fat/REC.LOG", vfs::O_WRONLY | vfs::O_CREAT);
        assert!(fd >= 0);
        assert_eq!(vfs::vfs_write(&mut t, fd, REC.as_ptr(), REC.len()), REC.len() as i32);
        fail_writes_now();
        assert_eq!(vfs::vfs_fsync(&mut t, fd), Err(FsErr::Io));
        assert_eq!(vfs::vfs_fsync(&mut t, fd), Err(FsErr::Io), "the second fsync must not be Ok");
        disk_write_fail_clear();
        assert_eq!(vfs::vfs_fsync(&mut t, fd), Ok(()));
        let key = vfs::FileSystem::key_for(&fat32::FAT32_FS, b"REC.LOG").unwrap();
        let st = vfs::FileSystem::stat(&fat32::FAT32_FS, &key).unwrap();
        assert_eq!(st.size as usize, REC.len(), "the buffer reached the volume");
        assert_eq!(vfs::vfs_close(&mut t, fd), 0);
    }

    /// And `vfs_close` on a failing device returns -1 (it was already so;
    /// kept here so the three layers are asserted together).
    #[test]
    fn vfs_write_reports_a_failed_device_write() {
        let _g = serial();
        let _wt = crate::write_through();
        fresh_volume();
        let mut t = vfs::ScratchFds::new();
        let fd = vfs::vfs_open(&mut t, b"/fat/REC.LOG", vfs::O_WRONLY | vfs::O_CREAT);
        assert!(fd >= 0);
        // The device failure surfaces where the bytes meet it —
        // the write, under write-through (see `a_close_whose_flush_fails_reports_it`).
        fail_writes_now();
        assert_eq!(vfs::vfs_write(&mut t, fd, REC.as_ptr(), REC.len()), -1);
        disk_write_fail_clear();
        let _ = vfs::vfs_close(&mut t, fd);
    }

    // ── Journal wear: how often the journal sector is written ─────────────

    const JOURNAL_LBA: u64 = fat32::JOURNAL_SECTOR as u64;

    fn journal_writes_of(op: impl FnOnce()) -> usize {
        let _ = disk_events();
        op();
        disk_events().iter().filter(|e| **e == DiskEvent::Write(JOURNAL_LBA)).count()
    }

    /// Measured, and pinned so a change that adds journal writes to an
    /// operation is a visible diff. Every journaled operation writes the
    /// journal sector three times (PENDING, COMMITTED, clear). A create, an
    /// overwrite, an unlink and a rename onto a free name are one record
    /// each; a rename onto an existing name is an OVERWRITE record plus an
    /// UNLINK record (6). `mkdir`, an append and an `fsync` do not journal.
    #[test]
    fn journal_sector_writes_per_operation() {
        let _g = serial();
        let _wt = crate::write_through();
        fresh_volume();
        let a = n83(b"A", b"BIN");
        let b = n83(b"B", b"BIN");
        let create = journal_writes_of(|| put(&a, b"one"));
        let overwrite = journal_writes_of(|| put(&a, b"two-two"));
        let rename_new = journal_writes_of(|| {
            assert_eq!(crate::root_io::rename(&a, &b), Ok(()));
        });
        put(&a, b"third");
        let rename_over = journal_writes_of(|| {
            assert_eq!(crate::root_io::rename(&a, &b), Ok(()));
        });
        let unlink = journal_writes_of(|| {
            assert_eq!(crate::root_io::unlink_root(&b), Ok(()));
        });
        let mkdir = journal_writes_of(|| {
            assert_eq!(fat32::fat32_mkdir(fat32::Volume::assume_mounted(), b"/D"), Ok(()));
        });
        let f = open_new(b"/REC.LOG");
        let append_fsync = journal_writes_of(|| {
            assert_eq!(fat32::fat32_write(f, REC), Ok(REC.len()));
            assert_eq!(fat32::fat32_fsync(f), Ok(()));
        });
        let _ = fat32::fat32_close(f);
        println!("JOURNAL-WRITES create={create} overwrite={overwrite} rename_new={rename_new} \
                  rename_over={rename_over} unlink={unlink} mkdir={mkdir} append_fsync={append_fsync}");
        assert_eq!(
            (create, overwrite, rename_new, rename_over, unlink, mkdir, append_fsync),
            // A rename to a new name rewrites the dirent in place (no
            // record); over a file it is ONE record (pending, committed, clear).
            (3, 3, 0, 3, 3, 0, 0));
    }
}

/// Entry point for `tests/fuzz/fs-fuzz` (cargo-fuzz). Compiled only under the
/// `--cfg fuzzing` cargo-fuzz passes to every crate it builds, so `cargo
/// test` never sees it; it lives here to reuse this crate's shim disk and the
/// real `fat32.rs` it already pulls in, instead of a second copy of both.
#[cfg(fuzzing)]
pub mod fuzz_entry {
    pub use super::azvol_sparse::azvol_image;
    use super::fat32;
    use super::vfs::FileSystem as _;

    const SECTOR: usize = 512;
    /// Smallest image handed to the driver: `image::build`'s default geometry
    /// (256 sectors). The input overlays its start, where every structure the
    /// driver parses lives; a longer input is the whole image (capped).
    const MIN_SECTORS: usize = 256;
    const MAX_BYTES: usize = 1 << 20;

    /// A name no seed uses, so the leak check below starts from "absent".
    const NEW: [u8; 11] = *b"FUZZNEW BIN";
    const MOVED: [u8; 11] = *b"FUZZMOV BIN";

    /// Harness-side precondition for the read-back check: every cluster of
    /// the root directory's chain is allocated in the first FAT. A FAT that
    /// calls a root-directory cluster free (fuzzer input, or a torn write
    /// from another implementation) lets the next allocation hand that
    /// cluster to file data, and the new dirent then lands inside the file it
    /// describes. The driver trusts the FAT there, as Linux's `vfat` does;
    /// that is an inconsistent volume, not a driver defect, so the check
    /// below only runs on volumes where it cannot happen.
    fn root_chain_allocated() -> bool { root_chain_len().is_some() }

    /// Harness-side precondition for the leak check: the volume the BPB
    /// describes (`BPB_TotSec32` from its base) fits on the medium. Since
    /// The mount refuses a larger claim on a bare medium too
    /// (it reads the device's capacity), so every volume that mounts here
    /// fits; the check stays as the statement of what the leak check needs.
    /// Before, a larger claim mounted and every write past the end failed
    /// with an I/O error — and an allocation whose FAT-mirror write fails
    /// keeps its first-FAT mark (a leak that needs an I/O error).
    fn volume_fits(medium_sectors: u64) -> bool {
        let base = fat32::fat32_volume_base();
        let Some(s0) = fs_test_drivers::disk_peek(base) else { return false };
        let tot = u32::from_le_bytes([s0[32], s0[33], s0[34], s0[35]]) as u64;
        base + tot <= medium_sectors
    }

    /// Clusters in the root directory's chain, walking the first FAT on the
    /// medium; `None` if the chain meets a free entry, leaves the cluster
    /// range, or does not end within 4096 steps.
    fn root_chain_len() -> Option<u32> {
        root_chain().map(|c| c.len() as u32)
    }

    /// The root directory's clusters, in chain order; `None` as for
    /// [`root_chain_len`].
    fn root_chain() -> Option<Vec<u32>> {
        let base = fat32::fat32_volume_base();
        let s0 = fs_test_drivers::disk_peek(base)?;
        let mut c = u32::from_le_bytes([s0[44], s0[45], s0[46], s0[47]]) & 0x0FFF_FFFF;
        let mut chain = Vec::new();
        for _ in 1..=4096 {
            if c < 2 { return None; }
            chain.push(c);
            let v = fat_entry(c)?;
            if v == 0 { return None; }
            if v >= 0x0FFF_FFF8 { return Some(chain); }
            c = v;
        }
        None
    }

    /// The first FAT's bytes as the medium holds them (`BPB_FATSz32`
    /// sectors, cut where the medium ends).
    fn first_fat() -> Vec<u8> {
        let base = fat32::fat32_volume_base();
        let Some(s0) = fs_test_drivers::disk_peek(base) else { return Vec::new() };
        let rsvd = u16::from_le_bytes([s0[14], s0[15]]) as u64;
        let fsz = u32::from_le_bytes([s0[36], s0[37], s0[38], s0[39]]) as u64;
        let mut out = Vec::new();
        for i in 0..fsz.min(64) {
            match fs_test_drivers::disk_peek(base + rsvd + i) {
                Some(sec) => out.extend_from_slice(&sec[..]),
                None => break,
            }
        }
        out
    }

    /// Cluster `c`'s entry in the first FAT on the medium.
    fn fat_entry(c: u32) -> Option<u32> {
        let base = fat32::fat32_volume_base();
        let s0 = fs_test_drivers::disk_peek(base)?;
        let rsvd = u16::from_le_bytes([s0[14], s0[15]]) as u64;
        let byte = c as u64 * 4;
        let sec = fs_test_drivers::disk_peek(base + rsvd + byte / SECTOR as u64)?;
        let o = (byte % SECTOR as u64) as usize;
        Some(u32::from_le_bytes([sec[o], sec[o + 1], sec[o + 2], sec[o + 3]]) & 0x0FFF_FFFF)
    }

    /// How many clusters the root directory took out of the free count
    /// between `before` (cluster -> its first-FAT entry, read before the
    /// create) and now: the clusters of its chain now that were FREE (entry
    /// 0) then. A cluster the root already owned is not one, and neither is
    /// one whose entry was some other non-free value — the fuzzer's volume
    /// `regressions/fat32_image/root-fat-entry-reserved` gives the root's
    /// first cluster the reserved value 1: not counted free, ended the walk,
    /// and the extension relinked it; only the new cluster left the count.
    fn root_took(before: &dyn Fn(u32) -> Option<u32>) -> u64 {
        match root_chain() {
            Some(chain) => chain.iter().filter(|&&c| before(c) == Some(0)).count() as u64,
            None => 0,
        }
    }

    /// `FS_FUZZ_TRACE=1`: print each write-path step (triage of a finding).
    fn trace(msg: core::fmt::Arguments) {
        if std::env::var_os("FS_FUZZ_TRACE").is_some() { eprintln!("[fs-fuzz] {msg}"); }
    }

    fn free_clusters() -> Option<u64> {
        fat32::FAT32_FS.statfs().ok().map(|s| s.blocks_free)
    }

    /// Mount `data` as a FAT32 medium and drive the read and write paths over
    /// it. Panics (the fuzzer's crash signal) on any property violation; a
    /// refusal (`Err`) is always fine.
    pub fn fat32_image(data: &[u8]) {
        let data = &data[..data.len().min(MAX_BYTES)];
        let len = (data.len().max(MIN_SECTORS * SECTOR) + SECTOR - 1) / SECTOR * SECTOR;
        let mut img = vec![0u8; len];
        img[..data.len()].copy_from_slice(data);

        // `swap_medium`, for an image of any size.
        let _ = fat32::fat32_unmount(fat32::Volume::assume_mounted());
        fs_test_drivers::disk_load(img);
        for s in 0..(len / SECTOR) as u32 { fat32::fat32_cache_invalidate(s); }

        let Ok(vol) = fat32::fat32_mount_volume() else { return };

        // ── Read path ────────────────────────────────────────────────────
        let mut names: Vec<[u8; 11]> = Vec::new();
        fat32::fat32_ls_root(|name, _size, _dir| {
            if names.len() < 16 && name.len() <= 11 {
                let mut n = [b' '; 11];
                n[..name.len()].copy_from_slice(name);
                names.push(n);
            }
        });
        let mut buf = vec![0u8; 64 * 1024];
        for n in &names {
            if let Ok((first, _size)) = fat32::fat32_lookup_root(n) {
                let got = fat32::fat32_read_chain(first, &mut buf);
                assert!(got <= buf.len());
            }
            let _ = fat32::fat32_lookup_root_entry(n);
            let _ = fat32::fat32_check_root_chain(n);
        }
        if let Ok(mut it) = fat32::fat32_opendir(vol, b"/") {
            let mut k = 0;
            while let Ok(Some(e)) = it.next() {
                assert!((e.name_len as usize) <= e.name.len());
                // Open whatever the listing names, as a path, and read it.
                let mut path = vec![b'/'];
                path.extend_from_slice(&e.name[..e.name_len as usize]);
                if e.is_dir {
                    if let Ok(mut sub) = fat32::fat32_opendir(vol, &path) {
                        let mut j = 0;
                        while matches!(sub.next(), Ok(Some(_))) && j < 64 { j += 1; }
                    }
                } else if let Ok(f) = fat32::fat32_open(vol, &path, fat32::open_flags::READ) {
                    let mut chunk = [0u8; 4096];
                    let mut total = 0usize;
                    while let Ok(n) = fat32::fat32_read(f, &mut chunk) {
                        if n == 0 || total > 256 * 1024 { break; }
                        total += n;
                    }
                    let _ = fat32::fat32_file_stat(f);
                    let _ = fat32::fat32_close(f);
                }
                k += 1;
                if k >= 64 { break; }
            }
        }

        // ── Write path: no cluster may leak, what was written reads back ──
        if fat32::fat32_lookup_root(&NEW).is_err() && fat32::fat32_lookup_root(&MOVED).is_err() {
            if let Some(free0) = free_clusters() {
                // The medium is read directly below (`first_fat`, the root's
                // chain): with the write-back cache (Kconfig FS_WRITEBACK) it
                // holds the driver's state only after a sync.
                let synced0 = fat32::fat32_sync().is_ok();
                let root_ok = root_chain_allocated();
                let fits = volume_fits((len / SECTOR) as u64);
                // The first FAT before the create, for `root_took`.
                let fat0 = first_fat();
                let payload: Vec<u8> =
                    data.iter().take(3000).enumerate().map(|(i, b)| b ^ i as u8).collect();
                let _ = fs_test_drivers::disk_take_log();
                let wrote = crate::root_io::write_file(&NEW, &payload).is_ok();
                if std::env::var_os("FS_FUZZ_TRACE").is_some() {
                    for e in fs_test_drivers::disk_take_log() {
                        if let fs_test_drivers::LogEntry::Write(sec, b) = e {
                            trace(format_args!("  wrote sector {sec}: {:02x?}", &b[..16]));
                        }
                    }
                }
                trace(format_args!("free0={free0} root_ok={root_ok} write={wrote} free={:?} chain={:?}",
                    free_clusters(), fat32::fat32_check_root_chain(&NEW)));
                if wrote && root_ok {
                    // What `write_file_at_in` reported written is a sound chain
                    // holding exactly those bytes.
                    match fat32::fat32_check_root_chain(&NEW) {
                        Ok(Some((first, size))) => {
                            assert_eq!(size as usize, payload.len(), "written size");
                            if !payload.is_empty() {
                                let got = fat32::fat32_read_chain(first, &mut buf);
                                assert!(got >= payload.len(), "short read-back");
                                assert!(buf[..payload.len()] == payload[..], "read-back differs");
                            }
                        }
                        other => panic!("written file fails the chain check: {other:?}"),
                    }
                }
                // `Fat32Fs::unlink` is the unlink callers use; it frees the
                // chain (`unlink_at` only retires the dirent).
                if wrote && crate::root_io::rename(&NEW, &MOVED).is_ok() {
                    trace(format_args!("rename ok free={:?} chain={:?}", free_clusters(),
                        fat32::fat32_check_root_chain(&MOVED)));
                    let r = crate::root_io::unlink_path(b"FUZZMOV.BIN");
                    trace(format_args!("unlink {r:?} free={:?}", free_clusters()));
                } else {
                    let r = crate::root_io::unlink_path(b"FUZZNEW.BIN");
                    trace(format_args!("unlink {r:?} free={:?}", free_clusters()));
                }
                let synced = synced0 && fat32::fat32_sync().is_ok();
                // On a volume inside the medium nothing makes a sync fail.
                assert!(synced || !fits, "a sync failed on a volume that fits the medium");
                if fat32::fat32_lookup_root(&NEW).is_err() && fat32::fat32_lookup_root(&MOVED).is_err() {
                    // A full root directory grows by a cluster for the new
                    // dirent and keeps it after the unlink (directories do
                    // not shrink): that cluster is in use, not leaked. A
                    // root whose first cluster the FAT marked free has no
                    // chain until an extension links one, and then that
                    // cluster left the free count too. Counted as what was
                    // FREE before: a root cluster whose entry held another
                    // value (1, reserved) was never in the count.
                    let grew = root_took(&|c| {
                        let o = c as usize * 4;
                        fat0.get(o..o + 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]) & 0x0FFF_FFFF)
                    });
                    if let (Some(free1), true) = (free_clusters(), fits) {
                        assert_eq!(free1 + grew, free0, "create+unlink changed the free-cluster count");
                    }
                }
            }
        }
        let _ = fat32::fat32_mkdir(vol, b"/FZDIR");
        let _ = fat32::fat32_sync();
        let _ = fat32::fat32_unmount(vol);
    }
}

/// Regressions found by `tests/fuzz/fs-fuzz`. Each failed with the
/// free-cluster count lower after the call than before it: a create or
/// overwrite that FAILED had already allocated (part of) its new chain, and
/// nothing gave it back. Mount-time recovery does not either — it discards a
/// PENDING `WRITE_DIR` record without touching the FAT — so every failed
/// write shrank the volume for good. Disk full is the everyday trigger.
#[cfg(test)]
mod fuzz_regressions {
    use super::vfs::FileSystem as _;
    use super::{fat32, image::*, serial};

    const EOC: u32 = 0x0FFF_FFFF;

    /// Mark a fuzzer's volume shut down cleanly (FAT[1] clean and hard-error
    /// bits set in every copy, the boot sector's dirty bit clear), so the
    /// mount runs no check. These volumes pin the WRITE paths over a hostile
    /// root chain; dirty, their chain fails the mount-time check and they are
    /// served read-only (`s3_a_root_chain_through_a_free_cluster_fails_the_check`).
    fn mark_clean(v: &mut [u8]) {
        let rsvd = u16::from_le_bytes([v[14], v[15]]) as usize;
        let fats = v[16] as usize;
        let fsz = u32::from_le_bytes([v[36], v[37], v[38], v[39]]) as usize;
        v[0x41] &= !1;
        for k in 0..fats {
            let o = (rsvd + k * fsz) * SECTOR + 4;
            let e = u32::from_le_bytes([v[o], v[o + 1], v[o + 2], v[o + 3]]) | 0x0C00_0000;
            v[o..o + 4].copy_from_slice(&e.to_le_bytes());
        }
    }

    fn free() -> u64 {
        fat32::FAT32_FS.statfs().expect("statfs on a mounted volume").blocks_free
    }

    fn mounted_default() -> Geom {
        let g = Geom::default();
        let mut img = build(&g);
        set_fat(&mut img, &g, 0, 0x0FFF_FFF8);
        set_fat(&mut img, &g, 1, 0xFFFF_FFFF);
        set_fat(&mut img, &g, 2, EOC); // root directory
        super::swap_medium(img);
        assert_eq!(fat32::fat32_mount(), Ok(()), "the fixture must mount");
        g
    }

    /// **The root's first cluster is never allocated**, even on a volume
    /// whose FAT marks it free (fs-fuzz: the input in
    /// `regressions/fat32_image/root-cluster-free-self-link`). It used to be
    /// the first free entry the allocator found, and a directory extension
    /// then linked the root to itself: a one-cluster cycle every later walk
    /// of the root refuses. **Canary:** drop the `root_cluster` skip in
    /// `fat32_alloc_cluster_locked`: the first allocation returns 2.
    #[test]
    fn the_root_cluster_is_never_allocated_even_when_marked_free() {
        let _g = serial();
        let g = Geom::default();
        let mut img = build(&g);
        set_fat(&mut img, &g, 0, 0x0FFF_FFF8);
        set_fat(&mut img, &g, 1, 0xFFFF_FFFF);
        // FAT[root] left 0: the root is marked free.
        super::swap_medium(img);
        assert_eq!(fat32::fat32_mount(), Ok(()), "the fixture must mount");
        let root = g.root_clus;
        for _ in 0..4 {
            let c = fat32::fat32_alloc_cluster().expect("free clusters");
            assert_ne!(c, root, "the root's cluster was handed out");
        }
    }

    /// A create larger than the free space fails — and must hand back every
    /// cluster it took on the way. **Canary:** without the fix this reports
    /// `left: 0, right: 207` (the chain filled the volume and stayed).
    #[test]
    fn a_create_that_runs_out_of_space_leaks_no_cluster() {
        let _g = serial();
        mounted_default();
        let before = free();
        let big = vec![0xA5u8; (before as usize + 4) * SECTOR];
        assert_eq!(crate::root_io::write_file(b"BIG     BIN", &big), Err(()));
        assert_eq!(free(), before, "a failed create kept clusters");
        assert!(fat32::fat32_lookup_root(b"BIG     BIN").is_err(), "no dirent for a failed create");
        assert!(fat32::fat32_journal_idle(), "the failed create left its journal record");
    }

    /// The overwrite half: replacing a one-cluster file with one too large
    /// for the volume fails, the old file stays, and nothing leaks.
    #[test]
    fn an_overwrite_that_runs_out_of_space_leaks_no_cluster() {
        let _g = serial();
        mounted_default();
        assert_eq!(crate::root_io::write_file(b"OLD     BIN", b"old contents"), Ok(()));
        let before = free();
        let big = vec![0x5Au8; (before as usize + 4) * SECTOR];
        assert_eq!(crate::root_io::write_file(b"OLD     BIN", &big), Err(()));
        assert_eq!(free(), before, "a failed overwrite kept clusters");
        let (first, size) = fat32::fat32_lookup_root(b"OLD     BIN").expect("old file survives");
        assert_eq!(size, 12);
        let mut buf = vec![0u8; SECTOR];
        assert!(fat32::fat32_read_chain(first, &mut buf) >= 12);
        assert_eq!(&buf[..12], b"old contents");
    }

    /// The fuzzer's input (`tests/fuzz/fs-fuzz/regressions/fat32_image/
    /// create-dirent-fails`): a root directory the new dirent cannot be
    /// inserted into, so `dir_insert` fails AFTER the data chain was written.
    /// **Canary:** without the fix, `left: 57, right: 63`.
    #[test]
    fn a_create_whose_dirent_insert_fails_leaks_no_cluster() {
        let _g = serial();
        let img = include_bytes!("../../../fuzz/fs-fuzz/regressions/fat32_image/create-dirent-fails");
        let mut v = img.to_vec();
        v.resize(256 * SECTOR, 0);
        super::swap_medium(v);
        assert_eq!(fat32::fat32_mount(), Ok(()), "the fuzzer's volume mounts");
        let before = free();
        let payload = vec![0x3Cu8; 3000];
        assert_eq!(crate::root_io::write_file(b"FUZZNEW BIN", &payload), Err(()));
        assert_eq!(free(), before, "a failed create kept clusters");
    }

    /// The fuzzer's volume (`regressions/fat32_image/root-fat-entry-reserved`): the root
    /// directory's first FAT entry holds the reserved value 1. That is not a free entry, so it is
    /// not in the free count, and it ends the root's chain; the rename's dirent extends the root by
    /// ONE fresh cluster, relinking the first. Create, rename and unlink therefore cost exactly
    /// that one cluster. `root_took` counts what was free before.
    /// **Canary:** skip `fat32_free_chain` in `Fat32Fs::unlink`: `left` is six clusters short.
    #[test]
    fn a_root_whose_fat_entry_is_reserved_grows_by_one_cluster_and_leaks_none() {
        let _g = serial();
        let img = include_bytes!("../../../fuzz/fs-fuzz/regressions/fat32_image/root-fat-entry-reserved");
        let mut v = img.to_vec();
        v.resize(256 * SECTOR, 0);
        mark_clean(&mut v);
        super::swap_medium(v);
        assert_eq!(fat32::fat32_mount(), Ok(()), "the fuzzer's volume mounts");
        let before = free();
        let payload = vec![0x5Au8; 3000];
        assert_eq!(crate::root_io::write_file(b"FUZZNEW BIN", &payload), Ok(()));
        assert!(crate::root_io::rename(b"FUZZNEW BIN", b"FUZZMOV BIN").is_ok());
        assert_eq!(crate::root_io::unlink_path(b"FUZZMOV.BIN"), Ok(()));
        assert!(fat32::fat32_lookup_root(b"FUZZMOV BIN").is_err());
        // The rename rewrites the dirent in place, so the root no
        // longer grows for it: the three operations cost nothing.
        assert_eq!(free(), before, "create+rename+unlink must leave the free count as it was");
    }

    /// The fuzzer's volume (`regressions/fat32_image/root-chain-through-free-entry`). The root's
    /// chain is 2 -> 5 and FAT[5] is 0, so the create's chain (3..=8) takes cluster 5 and, while
    /// the file lives, the root's chain runs through it. The driver's count is right; the harness
    /// must sync before it reads the FAT from the medium, because the write-back cache (Kconfig
    /// `FS_WRITEBACK`) still holds the unlink's freed entries and the root would read as 2 -> 5 ->
    /// 6 -> 7 -> 8. Pinned: the driver's count, and the medium agreeing with it after a sync.
    /// **Canary:** skip `fat32_free_chain` in `Fat32Fs::unlink`: the count is six clusters short.
    #[test]
    fn a_root_chain_through_a_free_entry_leaks_none_and_the_medium_agrees_after_sync() {
        let _g = serial();
        let img = include_bytes!("../../../fuzz/fs-fuzz/regressions/fat32_image/root-chain-through-free-entry");
        let mut v = img.to_vec();
        v.resize(256 * SECTOR, 0);
        mark_clean(&mut v);
        super::swap_medium(v);
        for s in 0..256 { fat32::fat32_cache_invalidate(s); }
        assert_eq!(fat32::fat32_mount(), Ok(()), "the fuzzer's volume mounts");
        let before = free();
        let payload: Vec<u8> = (0..3000).map(|i| i as u8).collect();
        assert_eq!(crate::root_io::write_file(b"FUZZNEW BIN", &payload), Ok(()));
        assert!(crate::root_io::rename(b"FUZZNEW BIN", b"FUZZMOV BIN").is_ok());
        assert_eq!(crate::root_io::unlink_path(b"FUZZMOV.BIN"), Ok(()));
        assert_eq!(free(), before, "create+rename+unlink must leave the free count as it was");
        assert_eq!(fat32::fat32_sync(), Ok(()));
        // The first FAT (sector 32 of this volume) on the medium: the root's
        // link 2 -> 5 untouched, every cluster the file had (3..=8) free.
        let fat = fs_test_drivers::disk_peek(32).expect("the first FAT sector");
        let e = |c: usize| u32::from_le_bytes([fat[4 * c], fat[4 * c + 1], fat[4 * c + 2], fat[4 * c + 3]]);
        assert_eq!(e(2), 5, "the root's link");
        assert_eq!((3..=8).map(e).collect::<Vec<_>>(), [0; 6], "the medium after sync");
    }

    /// `BPB_RootClus` outside the data region is refused at mount. The
    /// fuzzer's volume (`regressions/fat32_image/root-cluster-past-eoc`)
    /// carried `0xFFFF_FFFF` and mounted; each create then lost a cluster.
    /// The default geometry has 208 data clusters: 2..=209 are valid.
    /// **Canary:** drop the check and the first assertion fails with
    /// `root_clus=4294967295 mounted`.
    #[test]
    fn a_root_cluster_outside_the_data_region_is_refused() {
        let _g = serial();
        for (root, ok) in [(0xFFFF_FFFFu32, false), (0x0FFF_FFFF, false), (0, false), (1, false),
                           (210, false), (209, true), (2, true)] {
            let g = Geom { root_clus: root, ..Geom::default() };
            let mut img = build(&g);
            if ok { set_fat(&mut img, &g, root, EOC); }
            super::swap_medium(img);
            assert_eq!(fat32::fat32_mount().is_ok(), ok, "root_clus={root} mounted={}", !ok);
        }
    }
}

// ── pstore: the RAM panic record (`crates/fs/src/pstore.rs`) ─────────────
//
// The format is pure, so most tests are plain slices. The last two take the
// recovery line through the real `crash_log::record_entry` onto a volume, the
// same call `kernel/src/pstore.rs::recover` makes at boot.
#[cfg(test)]
mod pstore_record {
    use super::{crash_log, pstore, serial, vfs};
    use super::vfs_open_close::{fresh_volume, on_disk};
    use pstore::{Record, Reject, Slot};

    const ENTRY: &[u8] = b"[t=42] hart=0 task=init at kernel/src/x.rs:7 boom\n";

    fn written(len: usize, payload: &[u8]) -> Vec<u8> {
        let mut r = vec![0u8; len];
        assert_eq!(pstore::encode(&mut r, payload), payload.len().min(pstore::capacity(len)));
        r
    }

    /// The CRC is IEEE CRC-32: the standard check value.
    #[test]
    fn crc32_matches_the_ieee_check_value() {
        assert_eq!(pstore::crc32(0, b"123456789"), 0xCBF4_3926);
        assert_eq!(pstore::crc32(pstore::crc32(0, b"1234"), b"56789"), 0xCBF4_3926,
            "feeding the result back continues the same CRC");
    }

    #[test]
    fn a_written_record_reads_back_whole() {
        let r = written(4096, ENTRY);
        assert_eq!(&r[..8], &pstore::PSTORE_MAGIC);
        assert_eq!(pstore::decode(&r), Record::Valid(ENTRY));
    }

    /// Zeroed RAM (QEMU's first boot) and RAM without the magic (a board's
    /// power-on contents) are both "no record", never a rejection.
    #[test]
    fn ram_without_the_magic_is_empty() {
        assert_eq!(pstore::decode(&[0u8; 4096]), Record::Empty);
        let noise: Vec<u8> = (0..4096u32).map(|i| (i.wrapping_mul(2654435761) >> 13) as u8).collect();
        assert_eq!(pstore::decode(&noise), Record::Empty);
        assert_eq!(pstore::decode(&[0u8; 8]), Record::Empty, "shorter than a header");
        let mut out = [0u8; 64];
        assert_eq!(pstore::recovery_line(&Record::Empty, &mut out), 0);
    }

    /// The canary the gate row repeats in QEMU: one payload bit flipped
    /// after the CRC was taken.
    #[test]
    fn a_flipped_payload_bit_is_rejected_with_both_crcs() {
        let mut r = written(4096, ENTRY);
        r[pstore::PSTORE_HEADER_LEN + 5] ^= 0x01;
        match pstore::decode(&r) {
            Record::Rejected(Reject::Checksum { stored, computed }) => assert_ne!(stored, computed),
            other => panic!("want a checksum rejection, got {other:?}"),
        }
    }

    /// The CRC covers the length and the version too, not only the payload:
    /// a shorter length still inside the region must not pass as a valid,
    /// shorter record.
    #[test]
    fn a_damaged_header_is_rejected() {
        let mut r = written(4096, ENTRY);
        r[12] = r[12].wrapping_sub(1);
        assert!(matches!(pstore::decode(&r), Record::Rejected(Reject::Checksum { .. })),
            "length shortened in place: {:?}", pstore::decode(&r));

        let mut r = written(4096, ENTRY);
        r[12..16].copy_from_slice(&5000u32.to_le_bytes());
        assert_eq!(pstore::decode(&r), Record::Rejected(Reject::Length { len: 5000, cap: 4096 - 24 }));

        let mut r = written(4096, ENTRY);
        r[8..12].copy_from_slice(&2u32.to_le_bytes());
        assert_eq!(pstore::decode(&r), Record::Rejected(Reject::Version(2)));
    }

    #[test]
    fn a_payload_longer_than_the_region_is_truncated_not_overrun() {
        let long = vec![b'x'; 100];
        let r = written(64, &long);
        assert_eq!(pstore::decode(&r), Record::Valid(&long[..64 - pstore::PSTORE_HEADER_LEN]));
        let mut tiny = [0u8; 16];
        assert_eq!(pstore::encode(&mut tiny, ENTRY), 0, "no room for a header: nothing written");
        assert_eq!(tiny, [0u8; 16]);
    }

    /// A new record replaces an old one completely, and `clear` leaves
    /// nothing a later decode would accept.
    #[test]
    fn rewrite_and_clear() {
        let mut r = written(4096, b"an older, longer entry that came first\n");
        pstore::encode(&mut r, ENTRY);
        assert_eq!(pstore::decode(&r), Record::Valid(ENTRY));
        pstore::clear(&mut r);
        assert_eq!(pstore::decode(&r), Record::Empty);
        assert_eq!(&r[..pstore::PSTORE_HEADER_LEN], &[0u8; 24]);
    }

    #[test]
    fn recovery_lines() {
        let mut out = [0u8; 640];
        let n = pstore::recovery_line(&Record::Valid(ENTRY), &mut out);
        assert_eq!(&out[..n], [b"[pstore] ".as_slice(), ENTRY].concat().as_slice());

        let n = pstore::recovery_line(&Record::Valid(b"no newline"), &mut out);
        assert_eq!(&out[..n], b"[pstore] no newline\n");

        let rej = Record::Rejected(Reject::Checksum { stored: 0xDEAD_BEEF, computed: 0x0000_00A1 });
        let n = pstore::recovery_line(&rej, &mut out);
        assert_eq!(&out[..n],
            b"[pstore] corrupt record discarded: checksum stored 0xdeadbeef computed 0x000000a1\n");

        let mut small = [0u8; 12];
        let n = pstore::recovery_line(&Record::Valid(ENTRY), &mut small);
        assert_eq!(n, 12);
        assert_eq!(small[11], b'\n', "a truncated line still ends the CRASH.LOG entry");
    }

    /// End to end on a real volume: the record a panic left goes into
    /// `/fat/CRASH.LOG` with its prefix, exactly once.
    #[test]
    fn a_recovered_record_lands_in_crash_log() {
        let _g = serial();
        fresh_volume();
        let mut t = vfs::ScratchFds::new();
        let r = written(4096, ENTRY);
        let mut line = [0u8; 640];
        let n = pstore::recovery_line(&pstore::decode(&r), &mut line);
        let out = crash_log::record_entry(&mut t, &line[..n]);
        assert_eq!(out.write, crash_log::WriteResult::Written);
        assert_eq!(on_disk(b"crash.log"), [b"[pstore] ".as_slice(), ENTRY].concat());
    }

    #[test]
    fn a_rejected_record_leaves_a_note_not_its_text() {
        let _g = serial();
        fresh_volume();
        let mut t = vfs::ScratchFds::new();
        let mut r = written(4096, ENTRY);
        r[pstore::PSTORE_HEADER_LEN] ^= 0x01;
        let mut line = [0u8; 640];
        let n = pstore::recovery_line(&pstore::decode(&r), &mut line);
        assert_eq!(crash_log::record_entry(&mut t, &line[..n]).write, crash_log::WriteResult::Written);
        let log = on_disk(b"crash.log");
        assert!(log.starts_with(b"[pstore] corrupt record discarded: checksum stored 0x"),
            "{}", String::from_utf8_lossy(&log));
        assert!(!log.windows(4).any(|w| w == b"boom"), "the damaged text must not be copied");
    }

    /// A contained fault that never reached the file, then a halt. Mutant `pstore-one-half`.
    #[test]
    fn first_fault_survives_halt() {
        const FIRST: &[u8] = b"[t=40] hart=1 task=camera [CONTAINED] at drivers/x.rs:3 cause\n";
        let _g = serial();
        for size in [1024, 4096, 1 << 20] {
            fresh_volume();
            let mut t = vfs::ScratchFds::new();
            let mut region = vec![0xA5u8; size];
            pstore::encode(&mut region[Slot::Contained.range(size)], FIRST);
            pstore::encode(&mut region[Slot::Ended.range(size)], ENTRY);
            for slot in Slot::ALL {
                let mut line = [0u8; 640];
                let n = pstore::recovery_line(&pstore::decode(&region[slot.range(size)]), &mut line);
                assert_eq!(crash_log::record_entry(&mut t, &line[..n]).write, crash_log::WriteResult::Written);
            }
            assert_eq!(on_disk(b"crash.log"), [b"[pstore] ".as_slice(), FIRST, b"[pstore] ", ENTRY].concat());

            pstore::clear(&mut region[Slot::Ended.range(size)]);
            assert_eq!(pstore::decode(&region[Slot::Contained.range(size)]), Record::Valid(FIRST));
        }
    }

    /// Mutants `halt-takes-first-fault`, `reset-clears-first-fault`, `boot-tells-the-end-only`.
    #[test]
    fn kernel_keeps_both_records() {
        let src = include_str!("../../../../kernel/src/pstore.rs");
        let body = |name: &str| {
            let at = src.find(&format!("fn {name}(")).unwrap_or_else(|| panic!("fn {name} not found"));
            src[at..].split("\n}\n").next().unwrap()
        };
        for (name, slot) in [
            ("panic_record", "half(Slot::Ended)"),
            ("panic_record_persisted", "half(Slot::Ended)"),
            ("contained_record", "half(Slot::Contained)"),
            ("contained_record_persisted", "half(Slot::Contained)"),
        ] {
            let b = body(name);
            assert!(b.contains(slot) && b.matches("half(").count() == 1, "{name}");
        }
        let recover = body("recover");
        assert!(recover.contains("for which in Slot::ALL {") && recover.contains("recover_half(r)"));
        assert!(body("recover_half").contains("return true;\n"), "a record the file did not take must stay");
    }
}

// The FAT32 sector cache at a real size (Kconfig
// `FS_BLOCK_CACHE_KB`; the limits shim says 64 KiB, embedded's default) —
// file data served from RAM on a repeat, and one test per coherence path:
// FAT32's own writes, writes through the block layer (reserved-tail
// records), a writer that reports itself
// (`SYS_DISK_WRITE`), a long external write, writes outside the volume, and
// a write racing a fill. Each names the canary feature that turns it red.
#[cfg(test)]
mod fatcache {
    use super::{fat32, image::*, serial, vfs};
    use super::vfs_open_close::fresh_volume;
    use fs_test_drivers::{blkdev, disk_peek, disk_poke, disk_stats, disk_write_during_read_of};

    const NAME: [u8; 11] = *b"VSB     ELF";
    const PATH: &[u8] = b"/fat/VSB.ELF";
    /// 41 sectors: the size of the 20.5 KB image `spawn+wait` and
    /// `file-ord` read.
    const LEN: usize = 41 * 512;

    fn body(seed: u8) -> Vec<u8> {
        (0..LEN).map(|i| (i as u32).wrapping_mul(7).wrapping_add(seed as u32) as u8).collect()
    }

    /// `file-ord`'s shape: open read-only, read `n` bytes, close.
    fn open_read_close(n: usize) -> Vec<u8> {
        let mut t = vfs::ScratchFds::new();
        let fd = vfs::vfs_open(&mut t, PATH, vfs::O_RDONLY);
        assert!(fd >= 0, "the open must succeed");
        let mut buf = vec![0u8; n];
        let got = vfs::vfs_read(&mut t, fd, buf.as_mut_ptr(), n);
        assert_eq!(vfs::vfs_close(&mut t, fd), 0);
        assert!(got >= 0, "the read must succeed");
        buf.truncate(got as usize);
        buf
    }

    /// Fresh volume, the image written through the driver, read once so the
    /// cache holds it. Returns the volume sector of its first data cluster.
    fn warm(seed: u8) -> usize {
        fresh_volume();
        assert_eq!(crate::root_io::write_file(&NAME, &body(seed)), Ok(()));
        assert_eq!(open_read_close(LEN), body(seed), "the image reads back");
        let (cl, size) = fat32::fat32_lookup_root(&NAME).expect("the image is listed");
        assert_eq!(size as usize, LEN);
        cluster_sector(&Geom::default(), cl)
    }

    fn reads() -> u32 { disk_stats().0 }

    /// **A repeated open/read/close is served from RAM.** After one warm
    /// read, ten `file-ord` iterations and ten whole-image reads (the spawn
    /// read's shape, `read_all`) issue no device read at all: the directory
    /// sector, the FAT sector and all 41 data sectors hit.
    ///
    /// **Canary.** `fatcache-run-bypass-canary` (run reads go to the device
    /// every time): every iteration reads the device again.
    #[test]
    fn a_repeated_open_read_close_is_served_from_ram() {
        let _g = serial();
        warm(1);
        let before = reads();
        // The counters run from the start of the process, through every test before this one.
        let (hits, misses) = fat32::fat32_cache_stats();
        for _ in 0..10 {
            assert_eq!(open_read_close(64), body(1)[..64]);
        }
        for _ in 0..10 {
            assert_eq!(super::vfs_open_close::on_disk(b"vsb.elf"), body(1));
        }
        assert_eq!(reads() - before, 0, "a warm image must not touch the device");
        let (h, m) = fat32::fat32_cache_stats();
        assert!(h > hits && m == misses, "{} hits, {} misses", h - hits, m - misses);
    }

    /// **FAT32's own writes update the cached lines (write-through).** The
    /// image is rewritten with other contents and another length; the
    /// directory and FAT sectors the cache holds are written in place, so the
    /// next open must see the new entry and the new chain.
    ///
    /// **Canary.** `fatcache-writethrough-canary` (`write_sector` skips
    /// `update_if_present`): the cached directory sector still names the old
    /// size and chain, and the old bytes come back.
    #[test]
    fn fat32_own_writes_update_the_cached_lines() {
        let _g = serial();
        warm(2);
        let new: Vec<u8> = body(3)[..3000].to_vec();
        assert_eq!(crate::root_io::write_file(&NAME, &new), Ok(()));
        assert_eq!(open_read_close(LEN), new, "the rewrite must be what is read");
    }

    /// **A write through the block layer drops the cached sector** — the
    /// reserved-tail records go through `blkdev::write`, which reports to the
    /// observer. Another writer rewriting the image's first data sector, and then its directory entry
    /// (size 100), must be seen by the next open.
    ///
    /// **Canary.** `fatcache-observer-canary`: the cached sectors answer and
    /// the old bytes / old size come back.
    #[test]
    fn a_block_layer_write_drops_the_cached_sector() {
        let _g = serial();
        let s = warm(4) as u64;
        let host = [0x5Au8; 512];
        blkdev::write(s, 1, &host).expect("the block-layer write");
        assert_eq!(open_read_close(512), host.to_vec(), "the data sector the writer wrote");

        // The directory entry: the root directory is cluster 2.
        let root = cluster_sector(&Geom::default(), 2) as u64;
        let mut dir = disk_peek(root).expect("the root directory sector");
        let at = dir.chunks(32).position(|e| e[..11] == NAME).expect("the entry") * 32;
        dir[at + 28..at + 32].copy_from_slice(&100u32.to_le_bytes());
        blkdev::write(root, 1, &dir).expect("the block-layer write");
        assert_eq!(fat32::fat32_lookup_root(&NAME).map(|e| e.1), Ok(100), "the size the writer wrote");
        assert_eq!(open_read_close(LEN).len(), 100);
    }

    /// **A writer that reports itself is coherent too** — ring-3
    /// `SYS_DISK_WRITE` writes `virtio::blk` directly and then calls
    /// `blkdev::note_external_write`. Modelled as a write that bypasses the
    /// driver (`disk_poke`) followed by that report.
    ///
    /// **Canary.** `fatcache-observer-canary`.
    #[test]
    fn a_reported_raw_write_drops_the_cached_sector() {
        let _g = serial();
        let s = warm(5) as u64;
        let raw = [0xC3u8; 512];
        disk_poke(s + 1, &raw);
        blkdev::note_external_write(s + 1, 1);
        assert_eq!(open_read_close(1024)[512..], raw[..], "the sector written past the driver");
    }

    /// **A long external write drops the whole cache**, in O(1): more than a
    /// set's worth of sectors (16 here) is a generation bump, not 16 probes.
    /// The written sectors read back new, and a sector the write did not
    /// touch is read from the device again (it was dropped too).
    ///
    /// **Canary.** `fatcache-observer-canary`.
    #[test]
    fn a_long_external_write_drops_the_whole_cache() {
        let _g = serial();
        let s = warm(6) as u64;
        let long = vec![0x77u8; 16 * 512];
        blkdev::write(s, 16, &long).expect("a 16-sector write");
        let before = reads();
        let got = open_read_close(LEN);
        assert_eq!(got[..16 * 512], long[..], "the 16 sectors written");
        assert_eq!(got[16 * 512..], body(6)[16 * 512..], "the rest of the image");
        assert!(reads() > before, "the cache was not dropped");
    }

    /// **A write outside the volume keeps the cache; one inside maps through
    /// the partition base.** The volume sits at LBA 2048. Writes to the MBR,
    /// to medium LBA = the image's VOLUME-relative sector (in the gap before
    /// the partition) and to the tail past the volume drop nothing: the next
    /// read issues no device read. A write at base + that sector is the
    /// image's sector and must be seen.
    ///
    /// **Canary.** Drop `- base` in `fat32_on_medium_write`: the gap write
    /// drops the image's sector (a device read) and the in-volume write
    /// drops the wrong one (stale bytes). `fatcache-observer-canary` also
    /// fails the last assertion.
    #[test]
    fn writes_outside_the_volume_keep_the_cache() {
        let _g = serial();
        use super::partitioned_volume::{medium, publish, BASE};
        let (mut m, vol_sectors) = medium(0);
        let o = 446 + 12;
        m[o..o + 4].copy_from_slice(&(vol_sectors as u32).to_le_bytes());
        publish(&m);
        let mbr = m[..512].to_vec();
        super::swap_medium(m);
        assert_eq!(fat32::fat32_mount(), Ok(()));
        super::vfs_open_close::vfs_once();
        assert_eq!(fat32::fat32_volume_base(), BASE);
        assert_eq!(crate::root_io::write_file(&NAME, &body(7)), Ok(()));
        assert_eq!(open_read_close(LEN), body(7));
        let (cl, _) = fat32::fat32_lookup_root(&NAME).unwrap();
        let s = cluster_sector(&Geom::default(), cl) as u64;

        let before = reads();
        blkdev::write(0, 1, &mbr).expect("the MBR");
        blkdev::write(s, 1, &[0xEEu8; 512]).expect("the gap");
        let tail = BASE + vol_sectors as u64;
        blkdev::write(tail, 8, &[0u8; 8 * 512]).expect("the tail");
        assert_eq!(open_read_close(LEN), body(7), "writes outside the volume change nothing");
        assert_eq!(reads() - before, 0, "and drop nothing");

        blkdev::write(BASE + s, 1, &[0x99u8; 512]).expect("in the volume");
        assert_eq!(open_read_close(512), vec![0x99u8; 512], "the image's own sector");

        super::partition::reset_for_tests();
        super::swap_medium(super::image::build(&Geom::default()));
    }

    /// **A write racing a fill is not installed.** The first read of the
    /// image misses; while its device read is in flight (after the device
    /// returned the old bytes, before they are installed) another writer
    /// rewrites the first data sector through the block layer. The read in
    /// flight may return the old bytes — it raced — but the cache must not
    /// keep them: the next read sees the new ones.
    ///
    /// **Canary.** `fatcache-token-canary` (the install token taken after
    /// the device read instead of before): the old bytes are installed and
    /// answer the second read.
    #[test]
    fn a_write_racing_a_fill_is_not_installed() {
        let _g = serial();
        let _wt = crate::write_through();
        fresh_volume();
        assert_eq!(crate::root_io::write_file(&NAME, &body(8)), Ok(()));
        let (cl, _) = fat32::fat32_lookup_root(&NAME).unwrap();
        let s = cluster_sector(&Geom::default(), cl) as u64;
        let new = [0x3Cu8; 512];
        disk_write_during_read_of(s, s, &new);
        let mut out = vec![0u8; LEN];
        assert_eq!(fat32::fat32_read_chain(cl, &mut out), LEN);
        assert_eq!(out[..512], body(8)[..512], "the racing read saw the old bytes (the race happened)");
        assert_eq!(fat32::fat32_read_chain(cl, &mut out), LEN);
        assert_eq!(out[..512], new[..], "the second read must not be served the stale fill");
        assert_eq!(out[512..], body(8)[512..]);
    }

    /// **Every writer of the medium is accounted for** (a source inventory,
    /// so a new writer cannot be added without deciding how the cache learns
    /// of it):
    /// * `blkdev::write` is coherent by construction (it notifies) — any
    ///   number of callers;
    /// * `blkdev::write_quiet` (no notification) only in
    ///   `kernel/src/boot/boot_disk.rs`, FAT32's device, whose write path
    ///   updates the cache itself;
    /// * `Medium::quiet(` (a disk that does not notify, its writes and its
    ///   discards) only in `kernel/src/boot/swap.rs`,
    ///   whose partition the cache never holds and which writes with the swap
    ///   mutex held: the observer takes the cache's lock, and a task holding
    ///   that lock may be faulting on a swapped page, waiting for the mutex;
    /// * `blkdev::discard(` (no notification: it moves no bytes anyone holds)
    ///   only in `boot_disk.rs`, for FAT32, which discards chains still allocated and
    ///   unreachable by name (azvol's freed blocks discard through
    ///   `Blocks::discard_blocks` on a `Part<Boot>`, called only by
    ///   `azvol/volume.rs`; it does not notify either: it moves no bytes);
    /// * `Boot::quiet()` (the device that does not notify) only in
    ///   `blkdev.rs`, behind `write_quiet` and `write_run`;
    /// * no direct `virtio::blk::write(`: virtio-blk is a hardware queue now,
    ///   written only through the request layer, and the block entry
    ///   (`block_host.rs`'s `block_io`) goes through `blkdev::write_raw`,
    ///   which must then call `note_external_write`;
    /// * `mmc_write(` only in `blkdev.rs` (the backend) and the QEMU-only MMC
    ///   flush smoke, which writes a second, `sdhci-pci` card, never the
    ///   medium FAT32 mounts.
    ///
    /// **Canary.** Delete the `note_external_write` call in
    /// `block_io`, or call `write_quiet` from `reserved_tail.rs`: red.
    #[test]
    fn every_medium_writer_is_accounted_for() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
        let mut files = Vec::new();
        for d in ["crates", "kernel", "domains", "userspace"] {
            walk(&root.join(d), &mut files);
        }
        let mut quiet = Vec::new();
        let mut medium_quiet = Vec::new();
        let mut discard = Vec::new();
        let mut boot_quiet = Vec::new();
        let mut azvol_discard = Vec::new();
        let mut virtio = Vec::new();
        let mut mmc = Vec::new();
        for f in &files {
            let src = std::fs::read_to_string(f).unwrap_or_default();
            let rel = f.strip_prefix(&root).unwrap().to_string_lossy().replace('\\', "/");
            for line in src.lines() {
                let l = line.trim_start();
                if l.starts_with("//") || l.contains("fn ") { continue; }
                if l.contains("blkdev::write_quiet(") { quiet.push(rel.clone()); }
                if l.contains("Medium::quiet(") { medium_quiet.push(rel.clone()); }
                if l.contains("blkdev::discard(") { discard.push(rel.clone()); }
                if l.contains(".discard_blocks(") { azvol_discard.push(rel.clone()); }
                if l.contains("Boot::quiet()") { boot_quiet.push(rel.clone()); }
                if l.contains("virtio::blk::write(") { virtio.push(rel.clone()); }
                if l.contains("mmc_write(") { mmc.push(rel.clone()); }
            }
        }
        quiet.dedup();
        medium_quiet.dedup();
        discard.dedup();
        boot_quiet.dedup();
        azvol_discard.dedup();
        virtio.dedup();
        mmc.dedup();
        assert_eq!(quiet, ["kernel/src/boot/boot_disk.rs"], "write_quiet outside FAT32's write path");
        assert_eq!(medium_quiet, ["kernel/src/boot/swap.rs"], "a disk that does not notify outside the swap area");
        assert_eq!(discard, ["kernel/src/boot/boot_disk.rs"], "a discard outside FAT32's released chains");
        assert_eq!(azvol_discard, ["crates/fs/src/azvol/swap.rs", "crates/fs/src/azvol/volume.rs"],
                   "azvol's freed blocks and its swap area are discarded through the volume's partition device alone");
        assert_eq!(boot_quiet, ["crates/drivers/block/src/blkdev.rs"], "a quiet boot device outside blkdev.rs");
        // Both queued devices are driven through the request layer; nothing
        // writes virtio-blk directly any more.
        assert!(virtio.is_empty(), "a direct virtio-blk writer: {virtio:?}");
        assert_eq!(mmc, ["crates/drivers/block/src/blkdev.rs", "kernel/src/smokes/storage.rs"],
                   "a new direct MMC writer");
        let h = std::fs::read_to_string(root.join("crates/core/devhost/src/block_host.rs")).unwrap();
        let body = &h[h.find("pub fn block_io(").expect("block_io")..];
        let body = &body[..body.find("\n}\n").expect("its end")];
        let w = body.find("blkdev::write_raw(").expect("its device write");
        let n = body.find("blkdev::note_external_write(lba, count)")
            .expect("block_io must report its write to the block cache");
        assert!(n > w, "the report must follow the write");
    }

    fn walk(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
        let Ok(rd) = std::fs::read_dir(dir) else { return };
        let mut v: Vec<_> = rd.filter_map(|e| e.ok()).map(|e| e.path()).collect();
        v.sort();
        for p in v {
            if p.is_dir() {
                if p.file_name().map_or(false, |n| n == "target") { continue; }
                walk(&p, out);
            } else if p.extension().map_or(false, |e| e == "rs") {
                out.push(p);
            }
        }
    }
}

// `bcache.rs`'s sets and generations, against a
// recording device.
#[cfg(test)]
mod bcache_sets {
    use super::bcache::{BlockCache, BlockDev, BlockError, IoError, Mode, MAX_WAYS};
    use azos_drv_api::block::{BlockData, BlockOp, BlockReq, Geometry, SECTOR};

    struct Dev { data: Vec<u8>, reads: Vec<u64> }

    impl Dev {
        fn new(sectors: usize) -> Self {
            Dev { data: (0..sectors * 512).map(|i| (i / 512) as u8).collect(), reads: Vec::new() }
        }
    }

    impl BlockDev for Dev {
        fn geometry(&self) -> Geometry {
            Geometry { sectors: (self.data.len() / SECTOR) as u64, fua: false }
        }
        fn submit(&mut self, req: BlockReq<'_>) -> Result<(), BlockError> {
            let o = req.sector as usize * SECTOR;
            let n = req.count as usize * SECTOR;
            match (req.op, req.data) {
                (BlockOp::Read, BlockData::Read(buf)) => {
                    buf.copy_from_slice(&self.data[o..o + n]);
                    self.reads.push(req.sector);
                    Ok(())
                }
                (BlockOp::Write, BlockData::Write(buf)) => {
                    self.data[o..o + n].copy_from_slice(buf);
                    Ok(())
                }
                (BlockOp::Flush, _) => Ok(()),
                _ => Err(BlockError::Invalid),
            }
        }
    }

    type Big = BlockCache<{ 64 * 512 }, 64>;

    fn rd(c: &mut Big, d: &mut Dev, b: u64) -> u8 {
        let mut buf = [0u8; 512];
        c.read(d, b, &mut buf).unwrap();
        buf[0]
    }

    /// **Past 8 lines a write-through cache is 8-way set-associative, LRU per
    /// set.** 64 lines = 8 sets. Blocks 0..64 fill every set; block 64 maps
    /// to set 0 and evicts that set's least recently used line (block 0), not
    /// block 1 (set 1, untouched). A write-back cache of the same size stays
    /// one fully associative set.
    ///
    /// **Canary.** `set_mask` 0 (one 64-way set): block 0 is still the LRU,
    /// but `ways()` is 64 and the assertion on it fails; with LRU taken
    /// across sets instead of within one, block 1 would be evicted instead.
    #[test]
    fn a_large_write_through_cache_is_eight_way_set_associative() {
        let mut d = Dev::new(256);
        let mut c = Big::new(512, Mode::WriteThrough);
        assert_eq!((c.line_count(), c.ways()), (64, MAX_WAYS));
        for b in 0..64 { assert_eq!(rd(&mut c, &mut d, b), b as u8); }
        assert_eq!(d.reads.len(), 64);
        for b in 1..64 { rd(&mut c, &mut d, b); }     // every line but 0 used again
        assert_eq!(d.reads.len(), 64, "all 64 resident");
        rd(&mut c, &mut d, 64);
        rd(&mut c, &mut d, 1);
        rd(&mut c, &mut d, 8);
        assert_eq!(d.reads.len(), 65, "64 evicted block 0 of its set, nothing else");
        rd(&mut c, &mut d, 0);
        assert_eq!(d.reads.len(), 66, "block 0 was the victim");

        // Write-back is set-associative too (evicting a dirty line
        // writes every older epoch first, so the choice need not be global).
        let wb = Big::new(512, Mode::WriteBack);
        assert_eq!((wb.line_count(), wb.ways()), (64, MAX_WAYS));
        // 12 lines: one set of 8, the remainder unused.
        let odd: BlockCache<{ 12 * 512 }, 12> = BlockCache::new(512, Mode::WriteThrough);
        assert_eq!((odd.line_count(), odd.ways()), (8, 8));
    }

    /// **`invalidate_all` is a generation bump, and the wrap cannot revive a
    /// line.** After a drop every block misses; a line stamped long ago
    /// stays dead when the generation wraps past it.
    ///
    /// **Canary.** On wrap, set the generation to 1 without wiping the
    /// stamps (`if self.gen == 0 { self.gen = 1 }`): block 5, stamped 1,
    /// answers again.
    #[test]
    fn invalidate_all_is_o1_and_survives_the_wrap() {
        let mut d = Dev::new(64);
        let mut c = Big::new(512, Mode::WriteThrough);
        rd(&mut c, &mut d, 5);
        c.invalidate_all();
        let n = d.reads.len();
        rd(&mut c, &mut d, 5);
        assert_eq!(d.reads.len(), n + 1, "dropped");

        let mut c = Big::new(512, Mode::WriteThrough);   // generation 1
        rd(&mut c, &mut d, 5);                            // stamped 1
        c.force_generation(u32::MAX);
        c.invalidate_all();                               // wraps
        let n = d.reads.len();
        rd(&mut c, &mut d, 5);
        assert_eq!(d.reads.len(), n + 1, "a pre-wrap stamp revived");
    }

    /// **`invalidate_range` drops exactly its blocks up to a set's worth, and
    /// everything beyond.** 8 blocks: only those miss afterwards. 9 blocks:
    /// the whole cache.
    #[test]
    fn invalidate_range_is_exact_up_to_a_set_and_total_beyond() {
        let mut d = Dev::new(128);
        let mut c = Big::new(512, Mode::WriteThrough);
        for b in 0..32 { rd(&mut c, &mut d, b); }
        c.invalidate_range(4, 8);
        let n = d.reads.len();
        for b in 0..32 { rd(&mut c, &mut d, b); }
        assert_eq!(d.reads[n..], (4..12).collect::<Vec<u64>>()[..]);
        c.invalidate_range(100, 9);
        let n = d.reads.len();
        for b in 0..32 { rd(&mut c, &mut d, b); }
        assert_eq!(d.reads.len() - n, 32, "more than a set: everything dropped");
    }

    /// **`lookup_bytes` copies a slice of a cached line, and nothing else.**
    /// The FAT walk reads 4 bytes of a cached FAT sector this way. A miss,
    /// and a range that runs past the line, copy nothing.
    #[test]
    fn lookup_bytes_copies_a_slice_of_a_cached_line() {
        let mut d = Dev::new(64);
        d.data[9 * 512 + 100..9 * 512 + 104].copy_from_slice(&[1, 2, 3, 4]);
        let mut c = Big::new(512, Mode::WriteThrough);
        let mut w = [0u8; 4];
        assert!(!c.lookup_bytes(9, 100, &mut w), "not cached yet");
        rd(&mut c, &mut d, 9);
        assert!(c.lookup_bytes(9, 100, &mut w));
        assert_eq!(w, [1, 2, 3, 4]);
        assert!(!c.lookup_bytes(9, 509, &mut w), "past the line");
        assert!(!c.lookup_bytes(10, 100, &mut w), "another block");
        assert_eq!(d.reads, [9]);
    }

    /// **An unconfigured cache keeps nothing and refuses whole-block calls;
    /// `configure` makes it a cache.** The FAT32 static starts this way so
    /// its storage is `.bss`.
    #[test]
    fn an_unconfigured_cache_keeps_nothing_until_configured() {
        let mut d = Dev::new(64);
        let mut c = Big::unconfigured();
        let mut buf = [0u8; 512];
        assert!(!c.lookup(3, &mut buf));
        assert!(!c.install(3, &buf, c.lookup_miss_token()));
        assert!(!c.lookup(3, &mut buf));
        assert_eq!(c.read(&mut d, 3, &mut buf), Err(IoError::Range));
        c.invalidate(3);
        c.invalidate_all();
        c.configure(512, Mode::WriteThrough, 0).unwrap();
        assert_eq!(rd(&mut c, &mut d, 3), 3);
        assert_eq!(rd(&mut c, &mut d, 3), 3);
        assert_eq!(d.reads, [3], "configured: the second read hits");
    }
}

// Read-only opens of a FAT32 file stream
// (`vfs.rs` `try_backend_ro_stream_open`, `fat32.rs` `fat32_read_range`)
// instead of loading the whole file into a heap proxy.
#[cfg(test)]
mod ro_stream {
    use super::{fat32, image::*, serial, vfs};

    /// A volume with `spc` sectors per cluster and one file, `FRAG.BIN`, whose
    /// chain is `chain` (clusters in order, deliberately fragmented) and whose
    /// byte `i` is `pat(i)`. Mounted, and `/fat` registered.
    fn volume(spc: u8, chain: &[u32], size: usize) {
        let clusters = (*chain.iter().max().unwrap() as usize + 1).max(64);
        let g = Geom { spc, total_sectors: 32 + 16 + clusters * spc as usize, ..Geom::default() };
        let mut img = build(&g);
        set_fat(&mut img, &g, 2, 0x0FFF_FFFF);
        for w in chain.windows(2) { set_fat(&mut img, &g, w[0], w[1]); }
        set_fat(&mut img, &g, *chain.last().unwrap(), 0x0FFF_FFFF);
        let bpc = spc as usize * SECTOR;
        for (k, &c) in chain.iter().enumerate() {
            let o = cluster_sector(&g, c) * SECTOR;
            for j in 0..bpc { img[o + j] = pat(k * bpc + j); }
        }
        let root = cluster_sector(&g, 2) * SECTOR;
        let e = &mut img[root..root + 32];
        e[..11].copy_from_slice(b"FRAG    BIN");
        e[11] = 0x20;
        e[20..22].copy_from_slice(&((chain[0] >> 16) as u16).to_le_bytes());
        e[26..28].copy_from_slice(&(chain[0] as u16).to_le_bytes());
        e[28..32].copy_from_slice(&(size as u32).to_le_bytes());
        super::swap_medium(img);
        assert_eq!(fat32::fat32_mount(), Ok(()));
        super::vfs_open_close::vfs_once();
    }

    fn pat(i: usize) -> u8 { (i as u32).wrapping_mul(31).wrapping_add(i as u32 >> 9) as u8 }

    const PATH: &[u8] = b"/fat/FRAG.BIN";

    fn cache_ops() -> u32 { let (h, m) = fat32::fat32_cache_stats(); h + m }

    /// **Any offset, any chunk size, across fragments, reads the file's
    /// bytes and stops at its size.** One sector per cluster and four, a
    /// chain with three fragments, a size that ends mid-sector; reads of 1 to
    /// 4096 bytes from offsets that straddle sector and cluster edges.
    ///
    /// **Canary.** Off-by-one the cluster base after a run
    /// (`cl_base += advanced * bpc` → `(advanced + 1) * bpc`): the bytes
    /// after the first fragment come from the wrong cluster.
    #[test]
    fn reads_at_any_offset_match_the_file() {
        let _g = serial();
        for (spc, chain) in [(1u8, vec![3u32, 4, 5, 9, 10, 20, 21, 22, 23, 30]),
                             (4u8, vec![3u32, 4, 7, 8, 9, 15])] {
            let size = chain.len() * spc as usize * 512 - 300;
            volume(spc, &chain, size);
            let want: Vec<u8> = (0..size).map(pat).collect();
            let mut t = vfs::ScratchFds::new();
            for chunk in [1usize, 7, 511, 512, 513, 777, 1536, 4096] {
                for start in [0usize, 1, 511, 512, 1000, 2047, 2048, 3333] {
                    let fd = vfs::vfs_open(&mut t, PATH, vfs::O_RDONLY);
                    assert!(fd >= 0);
                    assert_eq!(vfs::vfs_lseek(&mut t, fd, start as i64, vfs::SEEK_SET), start as i64);
                    let mut got = Vec::new();
                    let mut buf = vec![0u8; chunk];
                    loop {
                        let n = vfs::vfs_read(&mut t, fd, buf.as_mut_ptr(), chunk);
                        assert!(n >= 0);
                        if n == 0 { break; }
                        got.extend_from_slice(&buf[..n as usize]);
                    }
                    assert_eq!(vfs::vfs_close(&mut t, fd), 0);
                    assert!(got == want[start.min(size)..], "spc {spc} chunk {chunk} from {start}");
                }
            }
        }
    }

    /// **A read-only open + 64-byte read touches the directory and one
    /// sector, not the file.** A 40-sector file: open, read 64 B, close costs
    /// a handful of cache operations; the whole-file proxy cost two per
    /// sector (the data and the FAT step).
    ///
    /// **Canary.** `ro-stream-off-canary` (read-only opens take the proxy).
    #[test]
    fn a_read_only_open_does_not_load_the_file() {
        let _g = serial();
        let chain: Vec<u32> = (3..43).collect();
        volume(1, &chain, 40 * 512);
        let mut t = vfs::ScratchFds::new();
        let before = cache_ops();
        let fd = vfs::vfs_open(&mut t, PATH, vfs::O_RDONLY);
        let mut buf = [0u8; 64];
        assert_eq!(vfs::vfs_read(&mut t, fd, buf.as_mut_ptr(), 64), 64);
        assert_eq!(vfs::vfs_close(&mut t, fd), 0);
        assert_eq!(buf[..], (0..64).map(pat).collect::<Vec<u8>>()[..]);
        let ops = cache_ops() - before;
        assert!(ops <= 6, "{ops} cache operations for open + 64 B + close");
    }

    /// **The page cache's fill (`FileSystem::read_at`) reads a long file by
    /// pages in time linear in its length.** A 256-cluster file of 512 B
    /// clusters (the shipped 32 MiB volumes' geometry), read as the page
    /// cache fills it, a 4 KiB page at a time: the bytes are the file's, and
    /// the cache operations (data sectors and FAT lookups) stay near the
    /// count of the data sectors. Looking the chain up again from the first
    /// cluster for every sector (`chain_nth` per sector, what `read_at` did)
    /// costs about N*N/2 lookups: 256 clusters took ~33,000 operations and an
    /// 850 KB service image millions, seconds of spawn time under which the
    /// component manager held back the console program.
    ///
    /// **Canary.** `read_at` through `open_at` + `fat32_seek` +
    /// `fat32_read_with` (the old body): the operation count is ~20x the
    /// bound.
    #[test]
    fn the_page_cache_fill_of_a_long_file_is_linear_in_its_length() {
        let _g = serial();
        use vfs::FileSystem;
        let chain: Vec<u32> = (3..259).collect();
        let size = 256 * 512 - 100;
        volume(1, &chain, size);
        let key = fat32::FAT32_FS.key_for(b"FRAG.BIN").expect("key");
        let want: Vec<u8> = (0..size).map(pat).collect();
        let before = cache_ops();
        let mut got = Vec::new();
        let mut page = [0u8; 4096];
        let mut off = 0u64;
        loop {
            let n = fat32::FAT32_FS.read_at(&key, off, &mut page).unwrap();
            if n == 0 { break; }
            got.extend_from_slice(&page[..n]);
            off += n as u64;
        }
        let ops = cache_ops() - before;
        assert!(got == want, "the pages are the file");
        // 256 data sectors, a FAT window per page (2 sectors of FAT here)
        // and the directory: well under 2 operations per data sector.
        assert!(ops <= 3 * 256, "{ops} cache operations to fill 256 sectors by pages");
        // An offset in the middle, a short read, the end of the file.
        let mut b = [0u8; 700];
        assert_eq!(fat32::FAT32_FS.read_at(&key, 40_000, &mut b).unwrap(), 700);
        assert!(b[..] == want[40_000..40_700]);
        assert_eq!(fat32::FAT32_FS.read_at(&key, size as u64 - 10, &mut b).unwrap(), 10);
        assert_eq!(fat32::FAT32_FS.read_at(&key, size as u64, &mut b).unwrap(), 0);
    }

    /// **The handle API reads a long file in time linear in its length too.**
    /// `fat32_read` (the proxy loads, the OTA and driver images) on the same
    /// 256-cluster file: the bytes are the file's and the cache operations
    /// stay near the data sectors. Looking the chain up from the first
    /// cluster for every sector (`chain_nth` per sector) costs ~33,000.
    ///
    /// **Canary.** `fat32_read_with` calling `chain_nth` for every sector (the
    /// old loop).
    #[test]
    fn a_handle_read_of_a_long_file_is_linear_in_its_length() {
        let _g = serial();
        let chain: Vec<u32> = (3..259).collect();
        let size = 256 * 512 - 100;
        volume(1, &chain, size);
        let vol = fat32::Volume::assume_mounted();
        let f = fat32::fat32_open(vol, b"/FRAG.BIN", fat32::open_flags::READ).expect("open");
        let want: Vec<u8> = (0..size).map(pat).collect();
        let before = cache_ops();
        let mut got = vec![0u8; size + 64];
        let n = fat32::fat32_read(f, &mut got).expect("read");
        let ops = cache_ops() - before;
        fat32::fat32_close(f).unwrap();
        assert_eq!(n, size);
        assert!(got[..n] == want[..], "the bytes are the file's");
        assert!(ops <= 3 * 256, "{ops} cache operations to read 256 sectors");
    }

    /// **A stream follows a rewrite.** Open, read; the file is then
    /// rewritten through the driver (a new, shorter chain; the old one is
    /// freed but still holds the old bytes) and, separately, its directory
    /// entry is rewritten through the block layer (as another writer would).
    /// The same descriptor must read what the directory says now — never the
    /// freed chain, never past the new size.
    ///
    /// **Canary.** `write-gen-canary` (writes do not move the generation):
    /// the descriptor keeps reading the old chain at the old size.
    #[test]
    fn a_stream_follows_a_rewrite_of_its_file() {
        let _g = serial();
        let chain: Vec<u32> = (3..13).collect();
        volume(1, &chain, 10 * 512);
        let mut t = vfs::ScratchFds::new();
        let fd = vfs::vfs_open(&mut t, PATH, vfs::O_RDONLY);
        let mut buf = vec![0u8; 8192];
        assert_eq!(vfs::vfs_read(&mut t, fd, buf.as_mut_ptr(), 64), 64);

        let new = vec![0xA5u8; 100];
        assert_eq!(crate::root_io::write_file(b"FRAG    BIN", &new), Ok(()));
        assert_eq!(vfs::vfs_lseek(&mut t, fd, 0, vfs::SEEK_SET), 0);
        let n = vfs::vfs_read(&mut t, fd, buf.as_mut_ptr(), 8192);
        assert_eq!(&buf[..n.max(0) as usize], &new[..], "the rewrite, at its size");

        // The block-layer write points the entry back at cluster 3 with 500 bytes: the freed chain ends there.
        let g = Geom::default();
        let root = cluster_sector(&g, 2) as u64;
        let mut dir = fs_test_drivers::disk_peek(root).unwrap();
        let at = dir.chunks(32).position(|e| &e[..11] == b"FRAG    BIN").unwrap() * 32;
        dir[at + 20..at + 22].copy_from_slice(&0u16.to_le_bytes());
        dir[at + 26..at + 28].copy_from_slice(&3u16.to_le_bytes());
        dir[at + 28..at + 32].copy_from_slice(&500u32.to_le_bytes());
        // Cluster 3 still holds the original bytes (only FAT links changed).
        fs_test_drivers::blkdev::write(root, 1, &dir).unwrap();
        assert_eq!(vfs::vfs_lseek(&mut t, fd, 0, vfs::SEEK_SET), 0);
        let n = vfs::vfs_read(&mut t, fd, buf.as_mut_ptr(), 8192);
        assert_eq!(n, 500, "after the block-layer rewrite");
        assert_eq!(buf[..64], (0..64).map(pat).collect::<Vec<u8>>()[..]);
        assert_eq!(vfs::vfs_close(&mut t, fd), 0);
    }

    /// **A read-only stream refuses writes; a writable open is still the
    /// proxy.** `vfs_write` on the stream answers -1 and the file is
    /// unchanged; an `O_RDWR` open writes through the proxy as before.
    #[test]
    fn a_read_only_stream_refuses_writes() {
        let _g = serial();
        volume(1, &[3, 4], 1024);
        let mut t = vfs::ScratchFds::new();
        let fd = vfs::vfs_open(&mut t, PATH, vfs::O_RDONLY);
        assert_eq!(vfs::vfs_write(&mut t, fd, b"xx".as_ptr(), 2), -1);
        assert_eq!(vfs::vfs_close(&mut t, fd), 0);
        assert_eq!(super::vfs_open_close::on_disk(b"frag.bin")[..2], [pat(0), pat(1)]);
        let fd = vfs::vfs_open(&mut t, PATH, vfs::O_RDWR);
        assert_eq!(vfs::vfs_write(&mut t, fd, b"xx".as_ptr(), 2), 2);
        assert_eq!(vfs::vfs_close(&mut t, fd), 0);
        assert_eq!(super::vfs_open_close::on_disk(b"frag.bin")[..2], *b"xx");
    }

    /// **`dos_to_unix`'s closed form agrees with counting the years**, for
    /// every DOS year (1980-2107), month and a day/time per month.
    #[test]
    fn dos_to_unix_matches_a_year_by_year_count() {
        for yy in 0u16..128 {
            for m in 1u16..=12 {
                let date = (yy << 9) | (m << 5) | 28;
                let time = (13 << 11) | (37 << 5) | 21;
                let year = 1980 + yy as u64;
                let mut days = 0u64;
                for y in 1970..year {
                    days += if (y % 4 == 0 && y % 100 != 0) || y % 400 == 0 { 366 } else { 365 };
                }
                const CUM: [u64; 12] = [0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334];
                days += CUM[(m - 1) as usize];
                if ((year % 4 == 0 && year % 100 != 0) || year % 400 == 0) && m > 2 { days += 1; }
                days += 27;
                let want = ((days * 24 + 13) * 60 + 37) * 60 + 42;
                assert_eq!(fat32::dos_to_unix(date, time), want, "{year}-{m}");
            }
        }
    }

    /// **The spawn read (`read_whole`'s loop) of a warm image touches no
    /// device and copies once.** Ten whole reads of a 41-sector file: zero
    /// device reads after the first.
    #[test]
    fn a_warm_whole_read_touches_no_device() {
        let _g = serial();
        let chain: Vec<u32> = (3..44).collect();
        volume(1, &chain, 41 * 512 - 77);
        let want: Vec<u8> = (0..41 * 512 - 77).map(pat).collect();
        let mut t = vfs::ScratchFds::new();
        let mut buf = vec![0u8; 32 * 1024];
        let mut whole = |t: &mut vfs::ScratchFds| {
            let fd = vfs::vfs_open(t, PATH, vfs::O_RDONLY);
            let mut total = 0usize;
            loop {
                let n = vfs::vfs_read(t, fd, buf[total..].as_mut_ptr(), buf.len() - total);
                if n <= 0 { break; }
                total += n as usize;
            }
            assert_eq!(vfs::vfs_close(t, fd), 0);
            assert!(buf[..total] == want[..]);
        };
        whole(&mut t);
        let before = fs_test_drivers::disk_stats().0;
        for _ in 0..10 { whole(&mut t); }
        assert_eq!(fs_test_drivers::disk_stats().0 - before, 0);
    }
}

/// The content stamp the verified-image cache keys by.
/// Equal stamps must mean equal bytes: every way the volume's bytes change
/// moves it, and the epoch it carries is never one a reader could have read
/// while the bytes it reports were still landing.
#[cfg(test)]
mod content_stamp {
    use super::{fat32, image::*, serial, vfs};
    use std::sync::Mutex;

    const PATH: &[u8] = b"/fat/FRAG.BIN";

    /// `FRAG.BIN`, 3 clusters of 512 B from cluster 3, mounted at `/fat`.
    fn volume() -> Geom {
        let g = Geom { spc: 1, total_sectors: 32 + 16 + 64, ..Geom::default() };
        let mut img = build(&g);
        set_fat(&mut img, &g, 2, 0x0FFF_FFFF);
        set_fat(&mut img, &g, 3, 4);
        set_fat(&mut img, &g, 4, 5);
        set_fat(&mut img, &g, 5, 0x0FFF_FFFF);
        for c in 3..6u32 {
            let o = cluster_sector(&g, c) * SECTOR;
            for j in 0..SECTOR { img[o + j] = (c as usize * 7 + j) as u8; }
        }
        let root = cluster_sector(&g, 2) * SECTOR;
        let e = &mut img[root..root + 32];
        e[..11].copy_from_slice(b"FRAG    BIN");
        e[11] = 0x20;
        e[26..28].copy_from_slice(&3u16.to_le_bytes());
        e[28..32].copy_from_slice(&1400u32.to_le_bytes());
        super::swap_medium(img);
        assert_eq!(fat32::fat32_mount(), Ok(()));
        super::vfs_open_close::vfs_once();
        g
    }

    fn stamp() -> vfs::ContentStamp {
        vfs::vfs_content_stamp(PATH).expect("a FAT32 file has a stamp")
    }

    /// **A stamp holds while nothing writes, and names the file.** Two
    /// lookups agree; the stamp carries the start cluster and the size; a
    /// tmpfs path and a missing name have none.
    ///
    /// **Canary.** `content-stamp-off-canary`: no stamp at all (red here;
    /// in the kernel nothing would then be cached).
    #[test]
    fn a_stamp_holds_while_nothing_writes() {
        let _g = serial();
        volume();
        let a = stamp();
        assert_eq!(a, stamp());
        assert_eq!((a.fs, a.id, a.size), (vfs::STAMP_FS_FAT32, 3, 1400));
        assert_eq!(vfs::vfs_content_stamp(b"/fat/NOPE.BIN"), None);
        assert_eq!(vfs::vfs_content_stamp(b"/tmp-not-mounted/X"), None);
    }

    /// **Every way the volume changes moves the stamp, including a rewrite
    /// that keeps the cluster and the size.** FAT32's own write of another
    /// file; a write of the file's own data sector through
    /// the block layer (same chain, same size, new bytes); a
    /// `SYS_DISK_WRITE`-style external note; a cache drop; a remount.
    ///
    /// **Canary.** `write-epoch-canary` (the epoch never moves): every
    /// stamp below equals the one before it.
    #[test]
    fn every_write_path_moves_the_stamp() {
        let _g = serial();
        let g = volume();
        let s0 = stamp();
        assert_eq!(crate::root_io::write_file(b"OTHER   BIN", &[1, 2, 3]), Ok(()));
        let s1 = stamp();
        assert_ne!(s1, s0, "FAT32's own write of another file");

        let data = cluster_sector(&g, 3) as u64;
        let mut sec = fs_test_drivers::disk_peek(data).unwrap();
        sec[0] ^= 0xFF;
        fs_test_drivers::blkdev::write(data, 1, &sec).unwrap();
        let s2 = stamp();
        assert_eq!((s2.id, s2.size), (s1.id, s1.size), "same chain, same size");
        assert_ne!(s2, s1, "a block-layer write rewrote the file's bytes in place");

        fs_test_drivers::blkdev::note_external_write(data, 1);
        let s3 = stamp();
        assert_ne!(s3, s2, "an external write the block layer was told of");

        fat32::fat32_cache_invalidate_all();
        let s4 = stamp();
        assert_ne!(s4, s3, "a whole-cache drop");

        let v = fat32::fat32_mount_volume().expect("mounted");
        assert_eq!(fat32::fat32_unmount(v), Ok(()));
        assert_eq!(vfs::vfs_content_stamp(PATH), None, "no stamp while unmounted");
        assert_eq!(fat32::fat32_mount(), Ok(()));
        let s5 = stamp();
        assert_ne!(s5, s4, "an unmount and a mount");
    }

    static SEEN: Mutex<Vec<u64>> = Mutex::new(Vec::new());
    fn record_epoch() { SEEN.lock().unwrap().push(fat32::fat32_write_epoch()); }

    /// **No epoch a reader can load while a write's bytes are landing is
    /// the epoch after that write.** The block shim records the epoch at the
    /// start of every device write, before the bytes land; once FAT32's
    /// write returns, the epoch must have moved past the last one recorded.
    /// A reader that stamped what it read with the recorded value would
    /// otherwise keep old bytes under the current epoch for good.
    ///
    /// **Canary.** `write-gen-early-canary` (FAT32 bumps before the device
    /// write): the last recorded epoch is the final one.
    #[test]
    fn every_epoch_bump_follows_the_bytes_it_reports() {
        let _g = serial();
        let _wt = crate::write_through();
        volume();
        SEEN.lock().unwrap().clear();
        fs_test_drivers::disk_before_write(Some(record_epoch));
        let r = crate::root_io::write_file(b"FRAG    BIN", &[9u8; 300]);
        fs_test_drivers::disk_before_write(None);
        assert_eq!(r, Ok(()));
        let seen = SEEN.lock().unwrap().clone();
        assert!(!seen.is_empty(), "the rewrite wrote sectors");
        let last = *seen.last().unwrap();
        assert!(fat32::fat32_write_epoch() > last,
            "epoch {} after the write, {} while its last sector was landing",
            fat32::fat32_write_epoch(), last);
    }
}

/// The FAT32 cache in `Mode::WriteBack` (Kconfig
/// `FS_WRITEBACK`). The cache's split write-back API first, against a
/// recording device; then FAT32 on the shim disk: coalescing, coherence
/// with other readers and writers of the medium, and power cuts at random
/// points with the dirty lines dropped.
#[cfg(test)]
mod writeback {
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
}




/// Every FAT32 chain walker ends — on a volume that claims
/// more than its medium, on a sector it cannot read, and on a cyclic chain.
/// One test per guard, each red under its own canary feature
/// (`fat-medium-bound-canary`, `fat-walk-read-error-canary`,
/// `fat-walk-cycle-canary`), plus the fuzzer's input under a time bound.
#[cfg(test)]
mod chain_walk_guards {
    use super::{fat32, image::*, serial, swap_medium, vfs_backend::put_dirent};

    fn mount(img: Vec<u8>) {
        swap_medium(img);
        assert_eq!(fat32::fat32_mount(), Ok(()), "the fixture must mount");
    }

    fn names() -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        fat32::fat32_ls_root(|n, _, _| out.push(n.to_vec()));
        out
    }

    /// The bound every walk runs under comes from `tot_sec32`; on a bare
    /// medium it may not claim a sector the device does not have.
    #[test]
    fn a_volume_claiming_more_sectors_than_its_medium_is_refused() {
        let _g = serial();
        let g = Geom::default();
        let mut img = build(&g);
        img[OFF_TOT_SEC32..OFF_TOT_SEC32 + 4]
            .copy_from_slice(&(g.total_sectors as u32 + 1).to_le_bytes());
        swap_medium(img);
        assert_eq!(fat32::fat32_mount(), Err(()), "one sector past the medium must not mount");
        // Control: exactly the medium mounts.
        mount(build(&g));
    }

    /// A data sector that fails to read ends the listing, the lookup and the
    /// read: none of them walks on to the next cluster. Root = 2 -> 3, the
    /// only name lives in cluster 3, cluster 2's sector is a bad block.
    #[test]
    fn a_read_error_ends_the_walk() {
        let _g = serial();
        let g = Geom::default();
        let mut img = build(&g);
        set_fat(&mut img, &g, 2, 3);
        set_fat(&mut img, &g, 3, 0x0FFF_FFFF);
        // `put_dirent` writes into cluster 2; move that entry into cluster 3.
        put_dirent(&mut img, &g, 0, b"LATE    BIN", 4, 100);
        let (c2, c3) = (cluster_sector(&g, 2) * SECTOR, cluster_sector(&g, 3) * SECTOR);
        let ent: Vec<u8> = img[c2..c2 + 32].to_vec();
        img[c3..c3 + 32].copy_from_slice(&ent);
        set_fat(&mut img, &g, 4, 0x0FFF_FFFF);
        fill_cluster(&mut img, &g, 4, 0xCC);
        mount(img);
        fs_test_drivers::disk_bad_sector(cluster_sector(&g, 2) as u64);

        assert!(names().is_empty(), "the listing walked past an unreadable sector");
        assert!(crate::root_io::unlink_root(b"LATE    BIN").is_err(),
            "unlink walked past an unreadable sector and found the name");
        // A chain read through the bad block (2 -> 3 is the root's chain;
        // read it as a file) stops there: a 100-byte buffer takes the
        // per-sector path.
        let mut out = [0u8; 100];
        assert_eq!(fat32::fat32_read_chain(2, &mut out), 0,
            "the read walked past an unreadable sector");
    }

    /// A self-linked directory is walked once: Brent's check stops it at the
    /// first repeat, not after `chain_walk_limit` steps (here ~200, on a real
    /// volume millions). Its one sector is full of live names, so every
    /// extra lap shows as 16 more.
    #[test]
    fn a_self_linked_directory_is_walked_once() {
        let _g = serial();
        let g = Geom::default();
        let mut img = build(&g);
        set_fat(&mut img, &g, 2, 2);
        for slot in 0..16 {
            let mut n = *b"F00     BIN";
            n[1] = b'0' + (slot / 10) as u8;
            n[2] = b'0' + (slot % 10) as u8;
            put_dirent(&mut img, &g, slot, &n, 0, 0);
        }
        mount(img);

        assert_eq!(names().len(), 16, "the listing went round the cycle");
        let vol = fat32::Volume::assume_mounted();
        let mut it = fat32::fat32_opendir(vol, b"/").expect("opendir");
        let mut k = 0;
        while matches!(it.next(), Ok(Some(_))) && k < 100_000 { k += 1; }
        assert_eq!(k, 16, "the directory iterator went round the cycle");
        assert!(matches!(it.next(), Err(fat32::FsError::Io)), "a chain that does not end is not the end of the directory");
        let mut out = vec![0u8; 64 * 1024];
        assert_eq!(fat32::fat32_read_chain(2, &mut out), SECTOR,
            "the chain read went round the cycle");
        assert!(fat32::fat32_lookup_root(b"NOPE    BIN").is_err());
    }

    /// The fuzzer's input (`tests/fuzz/fs-fuzz/regressions/fat32_image/
    /// root-self-link-volume-past-medium`): `FAT[2] = 2`, `tot_sec32 =
    /// 0xFFFF_FFFF` on a 23 KiB medium. It spun `fat32_ls_root` ~2^31 steps.
    /// The harness's read path (`fuzz_entry`, built only under cargo-fuzz)
    /// replayed under a time bound; a hang aborts the test binary (the
    /// spinning thread holds the driver's singleton locks, so nothing after
    /// it could run anyway). With every guard in, the mount refuses it; the
    /// walks below run if a canary lets it mount.
    #[test]
    fn the_fuzzers_self_linked_root_past_the_medium_finishes() {
        let _g = serial();
        let data: &'static [u8] = include_bytes!(
            "../../../fuzz/fs-fuzz/regressions/fat32_image/root-self-link-volume-past-medium");
        // The harness's medium: the input over at least 256 sectors.
        let len = (data.len().max(256 * SECTOR) + SECTOR - 1) / SECTOR * SECTOR;
        let mut img = vec![0u8; len];
        img[..data.len()].copy_from_slice(data);
        swap_medium(img);
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mounted = fat32::fat32_mount().is_ok();
            if mounted {
                let n = names();
                let mut out = vec![0u8; 64 * 1024];
                let _ = fat32::fat32_read_chain(2, &mut out);
                for name in &n {
                    let mut n83 = [b' '; 11];
                    let k = name.len().min(11);
                    n83[..k].copy_from_slice(&name[..k]);
                    let _ = fat32::fat32_lookup_root(&n83);
                }
                if let Ok(mut it) = fat32::fat32_opendir(fat32::Volume::assume_mounted(), b"/") {
                    let mut k = 0;
                    while matches!(it.next(), Ok(Some(_))) && k < 64 { k += 1; }
                }
            }
            let _ = tx.send(mounted);
        });
        match rx.recv_timeout(std::time::Duration::from_secs(10)) {
            Ok(mounted) => assert!(!mounted || cfg!(feature = "fat-medium-bound-canary"),
                "a volume claiming 2^32 sectors on a 128 KiB medium mounted"),
            Err(_) => {
                eprintln!("the self-linked root did not finish in 10 s: a walker spins");
                std::process::abort();
            }
        }
    }
}

/// The root overlay (`vfs_set_root_overlay`): a whole-system set's files under
/// their root names, so the boot, a spawn and a shell read the set's.
///
/// The set directory here is `/tmp`: the FAT32 backend names root-directory
/// files only (`Fat32Fs::key_for`), so it cannot hold a set directory yet, and
/// what is under test is the redirection, which does not care what backend
/// serves the target.
#[cfg(test)]
mod root_overlay {
    use super::{serial, tmpfs_h, vfs, vfs_open_close::fresh_volume, vfs_p2::{clear_tmpfs, tmp_once}};

    fn put(t: &mut vfs::ScratchFds, path: &[u8], bytes: &[u8]) {
        let fd = vfs::vfs_open(t, path, vfs::O_WRONLY | vfs::O_CREAT | vfs::O_TRUNC);
        assert!(fd >= 0, "create {}", String::from_utf8_lossy(path));
        assert_eq!(vfs::vfs_write(t, fd, bytes.as_ptr(), bytes.len()), bytes.len() as i32);
        assert_eq!(vfs::vfs_close(t, fd), 0);
    }

    fn get(t: &mut vfs::ScratchFds, path: &[u8]) -> Option<Vec<u8>> {
        let fd = vfs::vfs_open(t, path, vfs::O_RDONLY);
        if fd < 0 {
            return None;
        }
        let mut out = vec![0u8; 256];
        let n = vfs::vfs_read(t, fd, out.as_mut_ptr(), out.len());
        vfs::vfs_close(t, fd);
        out.truncate(n.max(0) as usize);
        Some(out)
    }

    /// Two systems on one machine: the volume's root holds the previous system's
    /// files and the set directory the new one's. With the overlay, a root name
    /// reads the set's file for every name the set carries, whatever the case of
    /// the path, and the previous system's file for everything else. Switched off
    /// (no names), nothing changes.
    #[test]
    fn the_root_names_of_a_set_read_the_sets_files() {
        let _g = serial();
        fresh_volume();
        tmp_once();
        clear_tmpfs();
        let mut t = vfs::ScratchFds::new();
        put(&mut t, b"/fat/CONFIG.INI", b"old config");
        put(&mut t, b"/fat/SH.ELF", b"old shell");
        put(&mut t, b"/fat/KEEP.DAT", b"not in a set");
        tmpfs_h::write(b"CONFIG.INI", b"new config").unwrap();
        tmpfs_h::write(b"SH.ELF", b"new shell!").unwrap();

        assert_eq!(get(&mut t, b"/fat/CONFIG.INI").as_deref(), Some(&b"old config"[..]), "no overlay yet");

        let names: [&[u8]; 2] = [b"CONFIG.INI", b"SH.ELF"];
        assert!(vfs::vfs_set_root_overlay(b"/tmp", names.into_iter()));
        assert_eq!(get(&mut t, b"/fat/CONFIG.INI").as_deref(), Some(&b"new config"[..]));
        assert_eq!(get(&mut t, b"/fat/CONFIG.INI\0").as_deref(), Some(&b"new config"[..]), "a NUL-terminated path too");
        assert_eq!(get(&mut t, b"/fat/SH.ELF").as_deref(), Some(&b"new shell!"[..]));
        assert_eq!(get(&mut t, b"/fat/KEEP.DAT").as_deref(), Some(&b"not in a set"[..]), "a name the set lacks is the volume's");
        // Stat must name what open reads, or an image would be sized by one file
        // and loaded from another.
        assert_eq!(vfs::vfs_stat(b"/fat/SH.ELF").map(|s| s.size), Some(10));
        assert_eq!(vfs::vfs_stat(b"/fat/KEEP.DAT").map(|s| s.size), Some(12));
        // A path deeper than the root is not renamed.
        assert!(get(&mut t, b"/fat/PKG/SH.ELF").is_none());
        // A write to a root name lands at the root: it cannot rewrite what the
        // set signed, and the read still returns the set's bytes.
        put(&mut t, b"/fat/CONFIG.INI", b"saved at the root");
        assert_eq!(get(&mut t, b"/fat/CONFIG.INI").as_deref(), Some(&b"new config"[..]));
        let mut b = [0u8; 32];
        let n = tmpfs_h::read(b"CONFIG.INI", &mut b).unwrap();
        assert_eq!(&b[..n], b"new config", "the set's file is untouched");
        assert_eq!(super::vfs_open_close::on_disk(b"config.ini"), b"saved at the root");

        assert!(vfs::vfs_set_root_overlay(b"", core::iter::empty()), "no names switches it off");
        assert_eq!(get(&mut t, b"/fat/CONFIG.INI").as_deref(), Some(&b"saved at the root"[..]));
        assert_eq!(vfs::vfs_stat(b"/fat/SH.ELF").map(|s| s.size), Some(9));
    }

    /// **Two spellings of one FAT name are one file.** The set carries `CONFIG`
    /// (no extension); `/fat/CONFIG.` is the same 8.3 entry, and so is a path
    /// with a doubled slash. Both must read the set's file, not the root copy
    /// the set replaces.
    #[test]
    fn an_alias_of_a_set_name_reads_the_sets_file() {
        let _g = serial();
        fresh_volume();
        tmp_once();
        clear_tmpfs();
        let mut t = vfs::ScratchFds::new();
        put(&mut t, b"/fat/CONFIG", b"old config");
        tmpfs_h::write(b"CONFIG", b"new config").unwrap();
        let names: [&[u8]; 1] = [b"CONFIG"];
        assert!(vfs::vfs_set_root_overlay(b"/tmp", names.into_iter()));
        assert_eq!(get(&mut t, b"/fat/CONFIG").as_deref(), Some(&b"new config"[..]));
        assert_eq!(get(&mut t, b"/fat/CONFIG.").as_deref(), Some(&b"new config"[..]), "a trailing dot is the same name");
        assert_eq!(get(&mut t, b"/fat/config.").as_deref(), Some(&b"new config"[..]));
        assert_eq!(get(&mut t, b"/fat//CONFIG").as_deref(), Some(&b"new config"[..]), "a doubled slash too");
        assert_eq!(vfs::vfs_stat(b"/fat/CONFIG.").map(|s| s.size), Some(10));
        assert!(vfs::vfs_set_root_overlay(b"", core::iter::empty()));
    }

    /// What does not fit is refused whole, and the overlay stays as it was.
    #[test]
    fn what_does_not_fit_changes_nothing() {
        let _g = serial();
        let names: [&[u8]; 1] = [b"SH.ELF"];
        assert!(vfs::vfs_set_root_overlay(b"/tmp", names.into_iter()));
        let long: [&[u8]; 1] = [b"WAYTOOLONGNAME.ELF"];
        assert!(!vfs::vfs_set_root_overlay(b"/tmp", long.into_iter()));
        let nested: [&[u8]; 1] = [b"A/B.ELF"];
        assert!(!vfs::vfs_set_root_overlay(b"/tmp", nested.into_iter()));
        assert!(!vfs::vfs_set_root_overlay(b"/a/directory/path/that/is/far/too/long", names.into_iter()));
        let many = vec![&b"X.ELF"[..]; 33];
        assert!(!vfs::vfs_set_root_overlay(b"/tmp", many.into_iter()));
        assert!(vfs::vfs_set_root_overlay(b"", core::iter::empty()));
    }
}
