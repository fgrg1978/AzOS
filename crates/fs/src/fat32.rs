// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
use azos_abi::fs::RenameMode;

use azos_common::caller_mem::{hand_out, Move};
use azos_sync::pi_owner::{ClaimPi, ClaimWait};
use azos_sync::SpinLock;

// Boot-volume knobs and device. Every other volume is a [`Vol`] of its own.
use super::fat32_dev as dev;

#[path = "fat32_growth.rs"]
mod growth;
use growth::{gather, make_empty, run_buf_make, write_loop, FileChain, RunBuf, There};
#[path = "fat32_check.rs"]
mod check;
use check::{check_budget, mark_tree, replay_asks, replay_budget, FatRun, Marks};
#[cfg(test)]
pub use check::set_check_asks;
#[path = "fat32_replay.rs"]
mod replay;
use replay::{fat32_journal_recover, Kept};
#[path = "fat32_writeback.rs"]
mod writeback;
pub use writeback::*;
#[path = "fat32_remap.rs"]
mod remap;
pub use remap::*;
#[path = "fat32_unsaved.rs"]
mod unsaved;
pub use unsaved::*;
#[path = "fat32_verdict.rs"]
mod verdict;
pub use verdict::ReadOnlyWhy;
use verdict::{record_left, Unwritable, SAVE_AND_FORMAT};

/// What a long walk asks before each request to the device. `false`: it ends there, and the answer stays `false`.
pub type Turn<'a> = &'a dyn Fn() -> bool;

/// Why a discard did not happen.
pub use azos_drv_api::block::DiscardError;
use azos_drv_api::block::BlockError;

/// Where on the device the volume is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Place {
    /// The first FAT32 partition, or the bare medium.
    Search,
    /// This partition and no other.
    Only(u32),
    /// On a partition the device does not have: nothing is mounted.
    Absent,
}

/// The volume's device: 512-byte sectors and the medium's partition table.
pub trait VolDev: Sync {
    fn capacity_sectors(&self) -> u64;
    /// A read the cache owner issues. No read observer.
    fn read_quiet(&self, sector: u64, count: u32, buf: &mut [u8]) -> Result<(), ()>;
    /// A write the cache owner issues. No write observer.
    fn write_quiet(&self, sector: u64, count: u32, buf: &[u8]) -> Result<(), ()>;
    /// `preflush`: completed writes are durable first, or it answers [`BlockError::PreFlush`] and writes nothing.
    /// `fua`: this write is durable on return. Asked only where [`VolDev::fua_commit`] is true.
    fn write_run(&self, sector: u64, count: u32, buf: &[u8], preflush: bool, fua: bool) -> Result<(), BlockError>;
    /// The caller may not do block I/O (a real-time task), and nothing it asks for reaches the device.
    fn refused(&self) -> bool { false }
    fn flush(&self) -> Result<(), azos_drv_api::block::FlushError>;
    /// Does a FUA write commit on its own?
    fn fua_commit(&self) -> bool;
    /// Is discard compiled in?
    fn discard_supported(&self) -> bool;
    fn discard(&self, runs: &[(u64, u32)]) -> Result<(), DiscardError>;
    /// Observers for the medium's other readers and writers. A device nobody else reads does nothing.
    fn set_write_observer(&self, f: fn(u64, u32));
    fn set_read_observer(&self, f: fn(u64, u32), held: fn(u64, u32) -> bool);
    /// Partitions as `(start, sectors)`.
    fn partition_count(&self) -> u32;
    fn partition(&self, index: u32) -> Option<(u64, u64)>;
    fn place(&self) -> Place { Place::Search }
}

/// What differs between volumes, apart from the device.
#[derive(Clone, Copy)]
pub struct Knobs {
    /// Write-back when Kconfig `FS_WRITEBACK` is set for the boot disk. Otherwise write-through.
    pub writeback: bool,
    /// The `fs-wb` task serves this volume's flush tickets.
    pub ticketed: bool,
    /// [`crate::vfs::FileSystem::fs_type`] of the volume.
    pub fs_type: u32,
    /// [`crate::vfs::ContentStamp::fs`] of the volume's files.
    pub stamp: u32,
}

/// No medium. Every transfer fails. [`BOOT`]'s device until [`install_boot_disk`].
pub struct NoDisk;

impl VolDev for NoDisk {
    fn capacity_sectors(&self) -> u64 { 0 }
    fn read_quiet(&self, _sector: u64, _count: u32, _buf: &mut [u8]) -> Result<(), ()> { Err(()) }
    fn write_quiet(&self, _sector: u64, _count: u32, _buf: &[u8]) -> Result<(), ()> { Err(()) }
    fn write_run(&self, _sector: u64, _count: u32, _buf: &[u8], _preflush: bool, _fua: bool) -> Result<(), BlockError> { Err(BlockError::Io) }
    fn flush(&self) -> Result<(), azos_drv_api::block::FlushError> { Err(azos_drv_api::block::FlushError::Io) }
    fn fua_commit(&self) -> bool { false }
    fn discard_supported(&self) -> bool { false }
    fn discard(&self, _runs: &[(u64, u32)]) -> Result<(), DiscardError> { Err(DiscardError::Unsupported) }
    fn set_write_observer(&self, _f: fn(u64, u32)) {}
    fn set_read_observer(&self, _f: fn(u64, u32), _held: fn(u64, u32) -> bool) {}
    fn partition_count(&self) -> u32 { 0 }
    fn partition(&self, _index: u32) -> Option<(u64, u64)> { None }
}

/// The volume's device. One indirection, no lock. The boot disk is installed once. A device this crate drives is named at construction.
struct DevSlot(core::sync::atomic::AtomicPtr<&'static dyn VolDev>);

impl DevSlot {
    const fn new(d: &'static &'static dyn VolDev) -> DevSlot {
        DevSlot(core::sync::atomic::AtomicPtr::new(d as *const &'static dyn VolDev as *mut &'static dyn VolDev))
    }

    #[inline]
    fn get(&self) -> &'static dyn VolDev {
        // SAFETY: the slot only ever holds a `&'static &'static dyn VolDev` (`new`, `install_boot_disk`), never null.
        unsafe { *self.0.load(core::sync::atomic::Ordering::Acquire) }
    }
}

/// The boot volume, `/fat`.
pub static BOOT: Vol = Vol::new(
    &dev::BOOT_DISK,
    Knobs { writeback: dev::WRITEBACK, ticketed: dev::TICKETED, fs_type: dev::FS_TYPE, stamp: dev::STAMP_FS },
    &FAT32_FS,
    VolCache::Boot(&BOOT_CACHE),
);

/// Install the boot disk as [`BOOT`]'s device. Once, before [`fat32_mount`].
pub fn install_boot_disk(d: &'static &'static dyn VolDev) {
    BOOT.dev.0.store(d as *const &'static dyn VolDev as *mut &'static dyn VolDev, core::sync::atomic::Ordering::Release);
}

/// BIOS Parameter Block, as sector 0 carries it.
#[repr(C, packed)]
#[derive(Clone, Copy)]
pub struct Fat32Bpb {
    pub jmp_boot:        [u8; 3],
    pub oem_name:        [u8; 8],
    pub bytes_per_sec:   u16,
    pub sec_per_clus:    u8,
    pub rsvd_sec_cnt:    u16,
    pub num_fats:        u8,
    pub root_ent_cnt:    u16,   // 0 for v.fat32
    pub tot_sec16:       u16,   // 0 for v.fat32
    pub media:           u8,
    pub fat_sz16:        u16,   // 0 for v.fat32
    pub sec_per_trk:     u16,
    pub num_heads:       u16,
    pub hidd_sec:        u32,
    pub tot_sec32:       u32,
    pub fat_sz32:        u32,
    pub ext_flags:       u16,
    pub fs_ver:          u16,
    pub root_clus:       u32,
    pub fs_info:         u16,
    pub bk_boot_sec:     u16,
    pub reserved:        [u8; 12],
    pub drv_num:         u8,
    pub reserved1:       u8,
    pub boot_sig:        u8,
    pub vol_id:          u32,
    pub vol_lab:         [u8; 11],
    pub fil_sys_type:    [u8; 8],
}

/// FAT32 short-name directory entry (32 bytes).
#[repr(C, packed)]
#[derive(Clone, Copy)]
pub struct Fat32Dirent {
    pub name:       [u8; 8],
    pub ext:        [u8; 3],
    pub attr:       u8,
    pub nt_res:     u8,
    pub crt_time_tenth: u8,
    pub crt_time:   u16,
    pub crt_date:   u16,
    pub lst_acc_date: u16,
    pub fst_clus_hi: u16,
    pub wrt_time:   u16,
    pub wrt_date:   u16,
    pub fst_clus_lo: u16,
    pub file_size:  u32,
}

const ATTR_READ_ONLY: u8 = 0x01;
#[expect(dead_code, reason = "the directory attribute map records the DOS hidden bit")]
const ATTR_HIDDEN:    u8 = 0x02;
#[expect(dead_code, reason = "the directory attribute map records the DOS system bit")]
const ATTR_SYSTEM:    u8 = 0x04;
const ATTR_VOLUME_ID: u8 = 0x08;
const ATTR_DIRECTORY: u8 = 0x10;
#[expect(dead_code, reason = "the directory attribute map records the DOS archive bit")]
const ATTR_ARCHIVE:   u8 = 0x20;
const ATTR_LFN:       u8 = 0x0F;  // Long filename entry marker

const FAT32_EOC: u32 = 0x0FFF_FFF8;  // End-of-chain marker
/// Value written to the FAT to terminate a cluster chain (canonical EOC).
const FAT32_END_OF_CHAIN: u32 = 0x0FFF_FFFF;
/// A cluster no file may use: neither free nor in a chain. No cluster has this number or a higher one.
const FAT32_BAD: u32 = 0x0FFF_FFF7;
/// First valid data cluster number (0 and 1 are reserved per the FAT spec).
const FAT32_FIRST_DATA_CLUSTER: u32 = 2;

const SECTOR_SIZE: usize = 512;

const FAT32_ENTRIES_PER_SECTOR: u32 = (SECTOR_SIZE / 4) as u32;

const FAT32_DIR_ENTRY_SIZE: usize = 32;
const FAT32_DIRENTS_PER_SECTOR: usize = SECTOR_SIZE / FAT32_DIR_ENTRY_SIZE;

/// First byte of a directory entry slot that is unused and terminates the dir.
const DIRENT_MARK_END: u8 = 0x00;
/// First byte of a directory entry slot that was deleted (reusable).
const DIRENT_MARK_DELETED: u8 = 0xE5;

const DIRENT_SIZE: usize = 32;
const DIRENTS_PER_SECTOR: usize = SECTOR_SIZE / DIRENT_SIZE;
const _: () = assert!(
    SECTOR_SIZE % DIRENT_SIZE == 0,
    "a sector must hold a whole number of directory entries: the scan loops \
     step by DIRENT_SIZE and stop at DIRENTS_PER_SECTOR, so a remainder would \
     leave a partial entry unread and, worse, make the last full entry's \
     fields index past the sector buffer"
);

const DIRENT_OFF_NAME: usize = 0;
const DIRENT_OFF_EXT: usize = 8;
const DIRENT_OFF_ATTR: usize = 11;
const DIRENT_OFF_FST_CLUS_HI: usize = 20;
const DIRENT_OFF_FST_CLUS_LO: usize = 26;
const DIRENT_OFF_FILE_SIZE: usize = 28;
const DIRENT_OFF_ACC_DATE: usize = 18;
const DIRENT_OFF_WRT_TIME: usize = 22;
const DIRENT_OFF_WRT_DATE: usize = 24;

const DIRENT_ATTR_ARCHIVE_FILE: u8 = 0x20;
const DIRENT_ATTR_SUBDIR: u8 = ATTR_DIRECTORY;

pub const FAT32_MAX_OPEN_FILES: usize = 16;
const FAT32_MAX_PATH_DEPTH: usize = 8;

/// Journal sector, counted in the volume's own sectors ([`Layout::journal`]), inside the reserved region: clear of the boot sector (0), FSInfo (1) and the backup boot pair (6/7).
/// `validate_bpb` refuses a volume whose FSInfo or backup-boot sector aliases this one, or whose reserved region cannot hold it.
pub const JOURNAL_SECTOR: u32 = 8;

const JOURNAL_EMPTY: u8 = 0x00;
const JOURNAL_PENDING: u8 = 0x01;
const JOURNAL_COMMITTED: u8 = 0x02;

/// 1 and 2 stay reserved. An older journal may still carry them, and reassigning either would change that entry's meaning.
#[expect(dead_code, reason = "the journal keeps the legacy allocation opcode reserved")]
const JOURNAL_OP_ALLOC: u8 = 1;
#[expect(dead_code, reason = "the journal keeps the legacy free opcode reserved")]
const JOURNAL_OP_FREE: u8 = 2;
const JOURNAL_OP_WRITE_DIR: u8 = 3;
const JOURNAL_OP_UNLINK: u8 = 4;
/// One record for an overwrite: written once the new chain is on disk and before the old dirent or chain is touched.
/// A PENDING record is replayed. `WRITE_DIR` and `UNLINK` are not, because nothing was touched when they were written.
const JOURNAL_OP_OVERWRITE: u8 = 5;
/// One record for `rename_at` over an existing file. `dir_sector`/`dir_offset` is the destination. `cluster`/`size` is the source chain. `fat_value` is the old chain.
/// `_reserved` holds the source sector `[0..4]`, offset `[4..6]` and 8.3 name `[6..17]`. Replayed whole, so a cut leaves one name on the chain.
const JOURNAL_OP_RENAME: u8 = 6;
/// Where `_reserved` of a record that is replayed holds the 8.3 name of the slot `dir_sector`/`dir_offset` is.
const JOURNAL_SLOT_NAME: core::ops::Range<usize> = 17..28;
/// Where it holds the [`old_stamp`] of that slot.
const JOURNAL_OLD_STAMP: core::ops::Range<usize> = 28..37;

/// Magic bytes `JRNL`.
const JOURNAL_MAGIC: [u8; 4] = [b'J', b'R', b'N', b'L'];

/// Bytes after the fixed fields, so the record fills one sector.
const JOURNAL_RESERVED_SIZE: usize = 486;

/// One sector, written before the FAT or directory update it covers.
#[repr(C)]
#[derive(Clone, Copy)]
struct JournalEntry {
    magic: [u8; 4],                         // "JRNL"
    state: u8,                              // EMPTY, PENDING, COMMITTED
    op_type: u8,                            // ALLOC, FREE, WRITE_DIR, UNLINK, OVERWRITE
    _pad: [u8; 2],
    cluster: u32,                           // target cluster (OVERWRITE: new first cluster)
    fat_value: u32,                         // new FAT entry value (OVERWRITE: the old chain)
    dir_sector: u32,                        // directory sector being modified
    dir_offset: u16,                        // offset within directory sector
    size: u32,                              // OVERWRITE only: new file size
    _reserved: [u8; JOURNAL_RESERVED_SIZE], // padding to 512 bytes
}

impl JournalEntry {
    const fn empty() -> Self {
        JournalEntry {
            magic: JOURNAL_MAGIC,
            state: JOURNAL_EMPTY,
            op_type: 0,
            _pad: [0; 2],
            cluster: 0,
            fat_value: 0,
            dir_sector: 0,
            dir_offset: 0,
            size: 0,
            _reserved: [0; JOURNAL_RESERVED_SIZE],
        }
    }

    /// Pack the entry into a sector.
    fn to_sector(&self, buf: &mut [u8; SECTOR_SIZE]) {
        buf.fill(0);
        buf[0..4].copy_from_slice(&self.magic);
        buf[4] = self.state;
        buf[5] = self.op_type;
        // `_pad` is bytes 6 and 7, left zero.
        buf[8..12].copy_from_slice(&self.cluster.to_le_bytes());
        buf[12..16].copy_from_slice(&self.fat_value.to_le_bytes());
        buf[16..20].copy_from_slice(&self.dir_sector.to_le_bytes());
        buf[20..22].copy_from_slice(&self.dir_offset.to_le_bytes());
        buf[22..26].copy_from_slice(&self.size.to_le_bytes());
        buf[26..].copy_from_slice(&self._reserved);
    }

    /// Read an entry out of a sector.
    fn from_sector(buf: &[u8; SECTOR_SIZE]) -> Self {
        let mut entry = JournalEntry::empty();
        entry.magic.copy_from_slice(&buf[0..4]);
        entry.state = buf[4];
        entry.op_type = buf[5];
        entry.cluster = u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]);
        entry.fat_value = u32::from_le_bytes([buf[12], buf[13], buf[14], buf[15]]);
        entry.dir_sector = u32::from_le_bytes([buf[16], buf[17], buf[18], buf[19]]);
        entry.dir_offset = u16::from_le_bytes([buf[20], buf[21]]);
        entry.size = u32::from_le_bytes([buf[22], buf[23], buf[24], buf[25]]);
        entry._reserved.copy_from_slice(&buf[26..]);
        entry
    }
}

/// `_reserved` of a record that is replayed onto the slot of `name83`.
fn journal_slot_name(name83: &[u8; 11]) -> [u8; JOURNAL_RESERVED_SIZE] {
    let mut reserved = [0u8; JOURNAL_RESERVED_SIZE];
    reserved[JOURNAL_SLOT_NAME].copy_from_slice(name83);
    reserved
}

/// A 1, then the write time, the write date and the size in the entry at `off`: another of them later says that somebody wrote to the file.
fn old_stamp(sector: &[u8; SECTOR_SIZE], off: u16) -> [u8; 9] {
    let entry = &sector[off as usize..][..DIRENT_SIZE];
    let mut stamp = [1u8; 9];
    stamp[1..5].copy_from_slice(&entry[DIRENT_OFF_WRT_TIME..][..4]);
    stamp[5..].copy_from_slice(&entry[DIRENT_OFF_FILE_SIZE..][..4]);
    stamp
}

/// Puts the stamp of the slot a record is replayed onto in the record. Out of line: its sector is off the stack before the record is written.
#[inline(never)]
fn stamp_old_file(v: &'static Vol, record: &mut JournalEntry) -> Result<(), ()> {
    if !matches!(record.op_type, JOURNAL_OP_OVERWRITE | JOURNAL_OP_RENAME) { return Ok(()); }
    let mut slot = [0u8; SECTOR_SIZE];
    read_sector(v, record.dir_sector, &mut slot)?;
    record._reserved[JOURNAL_OLD_STAMP].copy_from_slice(&old_stamp(&slot, record.dir_offset));
    Ok(())
}

/// Write the entry to [`JOURNAL_SECTOR`].
fn fat32_journal_write(v: &'static Vol, entry: &JournalEntry) -> Result<(), ()> {
    let mut buf = [0u8; SECTOR_SIZE];
    entry.to_sector(&mut buf);
    write_sector(v, v.journal_at.load(core::sync::atomic::Ordering::Relaxed), &buf)
}

/// Read the entry from [`JOURNAL_SECTOR`].
fn fat32_journal_read(v: &'static Vol) -> Result<JournalEntry, ()> {
    let mut buf = [0u8; SECTOR_SIZE];
    read_sector(v, v.journal_at.load(core::sync::atomic::Ordering::Relaxed), &mut buf)?;
    Ok(JournalEntry::from_sector(&buf))
}

/// Write an empty entry.
fn fat32_journal_clear(v: &'static Vol) -> Result<(), ()> {
    let entry = JournalEntry::empty();
    fat32_journal_write(v, &entry)
}

/// Record, barrier, `apply`, barrier, COMMITTED, clear, barrier: the old chain may then be freed. `Err` leaves the volume read-only if
/// `apply` may have written: the record then stays for the next mount. Writable after `Err` means the record is gone, and nothing on the
/// medium names the chain only it named.
fn journaled(v: &'static Vol, journal: &JournalEntry, apply: impl FnOnce() -> Result<(), ()>) -> Result<(), ()> {
    // Refused half way, it would end everybody's writes.
    if v.dev().refused() { return Err(()); }
    let mut record = *journal;
    stamp_old_file(v, &mut record)?;
    if fat32_journal_write(v, &record).and_then(|()| journal_barrier(v)).is_err() {
        let gone = fat32_journal_clear(v).and_then(|()| journal_barrier(v)).is_ok();
        // A record that recovery only discards may stay or go.
        if !gone && journal.op_type != JOURNAL_OP_UNLINK { journal_strand(v); }
        return Err(());
    }
    record.state = JOURNAL_COMMITTED;
    let done = apply()
        .and_then(|()| journal_barrier(v))
        .and_then(|()| fat32_journal_write(v, &record))
        .and_then(|()| fat32_journal_clear(v))
        // Write-back orders the clear by its epoch, ahead of the free.
        .and_then(|()| if wb_active(v) { Ok(()) } else { journal_barrier(v) });
    if done.is_err() { journal_strand(v); }
    done
}

/// An operation stopped half way, or a flush failed. The medium is then as a cut leaves it: a record is for the next mount to replay, and
/// writes the device had taken may be gone while RAM still shows them. Nothing more is written over that.
fn journal_strand(v: &'static Vol) {
    if stranded(v) { return; }
    if !wb_active(v) { mark_lost_dirty(v); }
    end_writes(v);
    azos_records::kwarn!("[FAT32] a write could not be finished: read-only until the next mount repairs the volume");
}

fn end_writes(v: &'static Vol) {
    use core::sync::atomic::Ordering::Relaxed;
    v.lost.store(true, Relaxed);
    v.unwritten.store(true, Relaxed);
    v.read_only.store(true, Relaxed);
}

/// This mount's writes ended before all of them were on the medium.
fn stranded(v: &'static Vol) -> bool {
    use core::sync::atomic::Ordering::Relaxed;
    v.unwritten.load(Relaxed) && v.read_only.load(Relaxed)
}

/// A barrier, where a device that cannot flush orders nothing and is no failure.
fn journal_barrier_or_unsupported(v: &'static Vol) -> Result<(), ()> {
    match order_barrier(v) {
        Ok(()) | Err(FsError::Unsupported) => Ok(()),
        Err(_) => Err(()),
    }
}

/// Destination first, on the medium before the source is deleted, so a cut never leaves the chain to the record alone. The caller frees the old
/// chain. Two entries in one sector need no barrier: the second write has both.
/// `new` is the destination's chain and size, `None` where it has them already.
fn rename_apply(v: &'static Vol, dst_sector: u32, dst_off: u16, src_sector: u32, src_off: u16, src_name: &[u8; 11],
                new: Option<(u32, u32)>) -> Result<(), ()> {
    invalidate_handles(v, dst_sector, dst_off);
    invalidate_handles(v, src_sector, src_off);
    if let Some((cluster, size)) = new { fat32_update_dirent_clus_size(v, dst_sector, dst_off, cluster, size)?; }
    // Also where the replay finds it written: the device may hold it in its cache alone.
    if dst_sector != src_sector { journal_barrier_or_unsupported(v)?; }
    let mut buf = [0u8; SECTOR_SIZE];
    read_sector(v, src_sector, &mut buf)?;
    let o = src_off as usize;
    if buf[o..o + 11] == *src_name {
        buf[o] = DIRENT_MARK_DELETED;
        write_sector(v, src_sector, &buf)?;
    }
    Ok(())
}

struct Fat32Vol {
    mounted:       bool,
    fat_start:     u32,
    data_start:    u32,
    root_cluster:  u32,
    secs_per_clus: u32,
    bytes_per_clus: u32,
    fat_sz32:      u32,
    num_fats:      u8,
    /// Data clusters from [`Layout::total`]. [`chain_walk_limit`] uses it.
    data_clusters: u32,
}

impl Fat32Vol {
    const fn new() -> Self {
        Fat32Vol {
            mounted:        false,
            fat_start:      0,
            data_start:     0,
            root_cluster:   2,
            secs_per_clus:  1,
            bytes_per_clus: 512,
            fat_sz32:       0,
            num_fats:       2,
            data_clusters:  0,
        }
    }

    /// `None` when the cluster does not map into a representable sector range.
    #[expect(dead_code, reason = "the volume-local helper exposes the checked cluster mapping")]
    fn cluster_to_sector(&self, cluster: u32) -> Option<u32> {
        cluster_first_sector(self.data_start, cluster, self.secs_per_clus)
    }
}

/// One FAT32 volume. [`BOOT`] is the boot disk (`/fat`). Another volume is another `Vol`.
pub struct Vol {
    dev: DevSlot,
    knobs: Knobs,
    /// Page cache and unmount name this.
    fs: &'static Fat32Fs,
    sector_cache: VolCache,
    fat32: SpinLock<Fat32Vol>,
    /// Per-sector claim for a FAT read-modify-write. Two updates of one sector lose an entry. Two allocators that both see a free entry both claim it.
    /// Claim the slot (`sector %` the slot count), do the I/O, clear the bit, bump the generation, wake waiters. A waiter lends its priority to the holder ([`ClaimPi`]).
    /// Scan with no claim, then claim the candidate's sector and re-read it. Nobody holds two claims. Allocate then link is two claims: a fresh cluster reads end-of-chain, so no later scan can hand it out.
    /// The reset path refuses to write while a claim is out ([`fat32_locks_available`]). Claims are taken only outside `SpinLock`s.
    ///
    /// Canaries put the old `FAT_MUTATE` back around the whole allocation, the
    /// extend branch's alloc-and-link and the whole free walk
    /// ([`FAT_MUTATE_CANARY`]): `fat-mutate-spin-canary` as a `SpinLock`
    /// (preempt-off across the I/O: the `lat: ... FAT spinlock canary` rows),
    /// `fat-mutate-pi-canary` as a `Mutex` (the VF shape: `[LAT] fat pi_io=`
    /// goes non-zero). `fat-sector-claim-canary` claims nothing
    /// (fs-tests' concurrent-mutator tests lose an update / double-allocate).
    fat_sector_busy: core::sync::atomic::AtomicU64,
    /// Bumped on every claim release; a waiter sleeps only while it is unchanged.
    fat_sector_gen: core::sync::atomic::AtomicU32,
    /// Holder tid, 0 when free. A task that panics holding a claim must not be contained ([`fat32_claims_held_by`]).
    fat_sector_owner: [core::sync::atomic::AtomicU32; 64],
    fat_sector_wq: azos_sync::waitqueue::WaitQueue,
    fat_sector_pi: [ClaimPi; 64],
    /// One directory-changing operation at a time. Directory and journal sectors are read-modify-written with no per-sector claim, so two operations lose an entry or share the journal record.
    /// Held across device waits, never with a `SpinLock`, and never nested:
    /// the FAT-sector and write-back claims are taken inside it, never the
    /// other way round. `fat-dir-unserialised-canary` takes nothing.
    mut_busy: core::sync::atomic::AtomicBool,
    mut_owner: core::sync::atomic::AtomicU32,
    mut_gen: core::sync::atomic::AtomicU32,
    mut_wq: azos_sync::waitqueue::WaitQueue,
    mut_pi: ClaimPi,
    wb_busy: core::sync::atomic::AtomicBool,
    wb_owner: core::sync::atomic::AtomicU32,
    wb_gen: core::sync::atomic::AtomicU32,
    wb_wq: azos_sync::waitqueue::WaitQueue,
    wb_pi: ClaimPi,
    /// Mode of the next cache configure, until [`fat32_set_writeback`].
    wb_on: core::sync::atomic::AtomicBool,
    /// A write-back nobody waited on failed. The next sync reports `Io` and clears it.
    wb_error: core::sync::atomic::AtomicBool,
    /// `WB_CLOCK()` milliseconds when the cache went dirty. 0 while clean.
    wb_dirty_since: core::sync::atomic::AtomicU64,
    flush_asked: core::sync::atomic::AtomicU64,
    /// Every ticket `<=` this is done.
    flush_done: core::sync::atomic::AtomicU64,
    /// Union of failed flush tickets. A later failure's range can report `Io` for a ticket whose own flush succeeded.
    flush_fail_lo: core::sync::atomic::AtomicU64,
    flush_fail_hi: core::sync::atomic::AtomicU64,
    vol_base: core::sync::atomic::AtomicU64,
    /// Bumped by every write, mount and unmount. Never 0. A read-only stream trusts its chain while this still matches the open.
    write_gen: core::sync::atomic::AtomicU32,
    /// Same events as `write_gen`, in 64 bits so a stamp never comes back. Bumped after `write_gen`, and only after the write is in the cache and on the device.
    write_epoch: core::sync::atomic::AtomicU64,
    /// [`Layout::total`], or `u64::MAX` while the mount is still reading the BPB.
    vol_sectors: core::sync::atomic::AtomicU64,
    /// [`Layout::journal`] of the mounted volume.
    journal_at: core::sync::atomic::AtomicU32,
    /// This mount wrote the dirty flag, so unmount owes the clear.
    volume_marked_dirty: core::sync::atomic::AtomicBool,
    mount_report: SpinLock<MountReport>,
    /// Until the next mount: the check found damage and `FS_CHECK_FAILED` is read-only, or a journal record is kept for that mount.
    read_only: core::sync::atomic::AtomicBool,
    /// A removable volume whose check is still to end: it is read, and only the check writes.
    checking: core::sync::atomic::AtomicBool,
    /// Check refused the volume (`FS_CHECK_FAILED_REFUSE`). Mount returns `Err` until an unmount.
    check_refused: core::sync::atomic::AtomicBool,
    /// Geometry for `fat32_read_range`, published at mount so a stream does not take the volume lock. 0 before the first mount.
    stream_geom_a: core::sync::atomic::AtomicU64,
    stream_geom_b: core::sync::atomic::AtomicU64,
    /// Leaf lock. Held for one hash and an 11-byte compare.
    dcache: SpinLock<[Dentry; DCACHE_SLOTS]>,
    /// [`fat32_alloc_cluster`] without the canaries' old lock, for the canary
    /// build of `chain_nth_or_extend`, which holds that lock itself.
    /// Last FAT sector an allocation found a free entry in. The next scan starts there.
    alloc_hint: core::sync::atomic::AtomicU32,
    held: SpinLock<[HeldChain; HELD_SLOTS]>,
    /// Clusters in held chains. statfs counts them free on top of the FAT's zeros.
    held_clusters: core::sync::atomic::AtomicU32,
    /// The device refused a discard. None is sent until the next mount.
    discard_off: core::sync::atomic::AtomicBool,
    /// This mount gave up on a write: a chain it leaked, or an entry it could not write. Unmount then leaves the volume dirty for the next check.
    lost: core::sync::atomic::AtomicBool,
    /// Something this mount was given to write did not reach the medium. Lost space alone is only `lost`.
    unwritten: core::sync::atomic::AtomicBool,
    given_up: GivenUp,
    open_files: SpinLock<[OpenFileEntry; FAT32_MAX_OPEN_FILES]>,
    /// The turns of its files ([`crate::vfs::FileSystem::turns`]).
    files: crate::vfs::Turns,
    /// One raw write, cut or unlink at a time per file, and a rename alone. The write-back of cached pages has no other turn, and its
    /// chain must not go to another file under it. Taken before the mutation claim. Nothing in it waits for a page being written back.
    raw: crate::vfs::Turns,
    /// Kconfig `FAT32_WRITE_RUN_KB` of bytes, out while a write uses them. `None` from the start on a volume the heap had no room for.
    run_buf: SpinLock<Option<alloc::vec::Vec<u8>>>,
    /// Bumped by every FAT entry write and every mount.
    free_gen: core::sync::atomic::AtomicU32,
    /// `(generation << 32) | free clusters`. Valid while the generation matches.
    free_cache: core::sync::atomic::AtomicU64,
}

impl Vol {
    #[inline]
    fn dev(&self) -> &'static dyn VolDev {
        self.dev.get()
    }

    pub const fn new(dev: &'static &'static dyn VolDev, knobs: Knobs, fs: &'static Fat32Fs, cache: VolCache) -> Vol {
        Vol {
            dev: DevSlot::new(dev),
            knobs,
            fs,
            sector_cache: cache,
            fat32: SpinLock::new(Fat32Vol::new()),
            fat_sector_busy: core::sync::atomic::AtomicU64::new(0),
            fat_sector_gen: core::sync::atomic::AtomicU32::new(0),
            fat_sector_owner: [const { core::sync::atomic::AtomicU32::new(0) }; 64],
            fat_sector_wq: azos_sync::waitqueue::WaitQueue::new(),
            fat_sector_pi: [const { ClaimPi::new() }; 64],
            mut_busy: core::sync::atomic::AtomicBool::new(false),
            mut_owner: core::sync::atomic::AtomicU32::new(0),
            mut_gen: core::sync::atomic::AtomicU32::new(0),
            mut_wq: azos_sync::waitqueue::WaitQueue::new(),
            mut_pi: ClaimPi::new(),
            wb_busy: core::sync::atomic::AtomicBool::new(false),
            wb_owner: core::sync::atomic::AtomicU32::new(0),
            wb_gen: core::sync::atomic::AtomicU32::new(0),
            wb_wq: azos_sync::waitqueue::WaitQueue::new(),
            wb_pi: ClaimPi::new(),
            wb_on: core::sync::atomic::AtomicBool::new(knobs.writeback),
            wb_error: core::sync::atomic::AtomicBool::new(false),
            wb_dirty_since: core::sync::atomic::AtomicU64::new(0),
            flush_asked: core::sync::atomic::AtomicU64::new(0),
            flush_done: core::sync::atomic::AtomicU64::new(0),
            flush_fail_lo: core::sync::atomic::AtomicU64::new(u64::MAX),
            flush_fail_hi: core::sync::atomic::AtomicU64::new(0),
            vol_base: core::sync::atomic::AtomicU64::new(0),
            write_gen: core::sync::atomic::AtomicU32::new(1),
            write_epoch: core::sync::atomic::AtomicU64::new(1),
            vol_sectors: core::sync::atomic::AtomicU64::new(u64::MAX),
            journal_at: core::sync::atomic::AtomicU32::new(JOURNAL_SECTOR),
            volume_marked_dirty: core::sync::atomic::AtomicBool::new(false),
            mount_report: SpinLock::new(MountReport::new()),
            read_only: core::sync::atomic::AtomicBool::new(false),
            checking: core::sync::atomic::AtomicBool::new(false),
            check_refused: core::sync::atomic::AtomicBool::new(false),
            stream_geom_a: core::sync::atomic::AtomicU64::new(0),
            stream_geom_b: core::sync::atomic::AtomicU64::new(0),
            dcache: SpinLock::new([NO_DENTRY; DCACHE_SLOTS]),
            alloc_hint: core::sync::atomic::AtomicU32::new(0),
            held: SpinLock::new([HeldChain { first: 0, clusters: 0, epoch: 0 }; HELD_SLOTS]),
            held_clusters: core::sync::atomic::AtomicU32::new(0),
            discard_off: core::sync::atomic::AtomicBool::new(false),
            lost: core::sync::atomic::AtomicBool::new(false),
            unwritten: core::sync::atomic::AtomicBool::new(false),
            given_up: GivenUp::new(),
            open_files: SpinLock::new([EMPTY_OPEN_FILE; FAT32_MAX_OPEN_FILES]),
            files: crate::vfs::Turns::new(),
            raw: crate::vfs::Turns::new(),
            run_buf: SpinLock::new(None),
            free_gen: core::sync::atomic::AtomicU32::new(1),
            free_cache: core::sync::atomic::AtomicU64::new(0),
        }
    }
}

/// Kconfig `FAT32_SECTOR_CLAIM_SLOTS` (1..=64): bits of `Vol::fat_sector_busy` used.
const FAT_SECTOR_SLOTS: u32 = {
    let n = azos_limits::FAT32_SECTOR_CLAIM_SLOTS;
    assert!(n >= 1 && n <= 64, "FAT32_SECTOR_CLAIM_SLOTS must be 1..=64");
    n as u32
};
#[cfg(feature = "fat-mutate-spin-canary")]
static FAT_MUTATE_CANARY: SpinLock<()> = SpinLock::new(());
#[cfg(feature = "fat-mutate-pi-canary")]
static FAT_MUTATE_CANARY: azos_sync::kmutex::Mutex<()> = azos_sync::kmutex::Mutex::new(());

/// A claim on one FAT sector's slot; released (published) on drop.
struct FatSectorClaim {
    v: &'static Vol,
    bit: u64,
    slot: usize,
    /// `fat-mutate-spin-canary`: see [`CanaryHold`].
    #[cfg(feature = "fat-mutate-spin-canary")]
    _hold: CanaryHold,
}

/// `fat-mutate-spin-canary` only: a claim (FAT sector, write-back) is held
/// with preemption off. The canary holds a `SpinLock` across paths that may
/// wait. A waiter with preemption off cannot sleep, so the holder must run to the release.
/// Production builds hold no `SpinLock` across a claim wait.
#[cfg(feature = "fat-mutate-spin-canary")]
type CanaryHold = azos_sync::preempt::PreemptGuard;

#[cfg(feature = "fat-mutate-spin-canary")]
fn canary_hold() -> CanaryHold {
    azos_sync::preempt::critical_section()
}

/// Claim FAT sector `fat_sector_off` (relative to the FAT start). Sleep while another updater holds the slot.
fn fat_sector_claim(v: &'static Vol, fat_sector_off: u32) -> FatSectorClaim {
    use core::sync::atomic::Ordering::SeqCst;
    let slot = (fat_sector_off % FAT_SECTOR_SLOTS) as usize;
    let bit = if cfg!(feature = "fat-sector-claim-canary") { 0 } else { 1u64 << slot };
    let me = azos_sync::waitqueue::caller_tid();
    let pi = &v.fat_sector_pi[slot];
    let mut w = ClaimWait::default();
    loop {
        // Generation before the try. A release between a failed try and the sleep changes it, and `wait_if` will not sleep through that.
        let gen = v.fat_sector_gen.load(SeqCst);
        #[cfg(feature = "fat-mutate-spin-canary")]
        let hold = canary_hold();
        if pi.try_take(|| v.fat_sector_busy.fetch_or(bit, SeqCst) & bit == 0, &v.fat_sector_owner[slot], me, &mut w) {
            return FatSectorClaim {
                v,
                bit,
                slot,
                #[cfg(feature = "fat-mutate-spin-canary")]
                _hold: hold,
            };
        }
        #[cfg(feature = "fat-mutate-spin-canary")]
        drop(hold);
        pi.lend(&v.fat_sector_owner[slot], me, &mut w);
        v.fat_sector_wq.wait_if_for(azos_sync::waitstat::Site::FatSector, || v.fat_sector_gen.load(SeqCst) == gen);
    }
}

impl Drop for FatSectorClaim {
    fn drop(&mut self) {
        use core::sync::atomic::Ordering::SeqCst;
        let v = self.v;
        let bit = self.bit;
        let _whole = v.fat_sector_pi[self.slot].release(&v.fat_sector_owner[self.slot], || {
            v.fat_sector_busy.fetch_and(!bit, SeqCst);
        });
        v.fat_sector_gen.fetch_add(1, SeqCst);
        v.fat_sector_wq.wake_all();
    }
}

/// [`fat32_claims_held_by_on`] for [`BOOT`].
#[inline]
pub fn fat32_claims_held_by(tid: u32) -> u32 {
    fat32_claims_held_by_on(&BOOT, tid)
}

/// FAT-sector, write-back and mutation claims `tid` holds. The panic path counts them with held mutexes: a contained task would never release one.
pub fn fat32_claims_held_by_on(v: &'static Vol, tid: u32) -> u32 {
    use core::sync::atomic::Ordering::SeqCst;
    if tid == 0 { return 0; }
    v.fat_sector_owner.iter().filter(|o| o.load(SeqCst) == tid).count() as u32
        + (v.wb_owner.load(SeqCst) == tid) as u32
        + (v.mut_owner.load(SeqCst) == tid) as u32
        + v.files.held_by(tid)
        + v.raw.held_by(tid)
}

/// `fat-pi-io-probe`: device I/O issued while the task held a `Mutex`, counted before `blkdev` takes `BLK_LOCK`.
#[cfg(feature = "fat-pi-io-probe")]
static FAT_PI_IO: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
#[cfg(feature = "fat-pi-io-probe")]
static FAT_PI_IO_WATCHED: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
#[cfg(feature = "fat-pi-io-probe")]
static FAT_PI_IO_WATCH: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
/// Same probe for device I/O issued with preemption off or interrupts masked.
#[cfg(feature = "fat-pi-io-probe")]
static FAT_NOPREEMPT_IO: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
#[cfg(feature = "fat-pi-io-probe")]
static FAT_NOPREEMPT_IO_WATCHED: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

#[inline(always)]
fn pi_io_probe() {
    #[cfg(feature = "fat-pi-io-probe")]
    {
        use core::sync::atomic::Ordering::Relaxed;
        let tid = azos_sync::waitqueue::caller_tid();
        if azos_sync::held::held_by(tid) != 0 {
            FAT_PI_IO.fetch_add(1, Relaxed);
            if tid != 0 && tid == FAT_PI_IO_WATCH.load(Relaxed) {
                FAT_PI_IO_WATCHED.fetch_add(1, Relaxed);
            }
            pi_io_site_record(tid);
        }
        if azos_sync::preempt::disabled() || !azos_sync::preempt::irqs_enabled() {
            FAT_NOPREEMPT_IO.fetch_add(1, Relaxed);
            if tid != 0 && tid == FAT_PI_IO_WATCH.load(Relaxed) {
                FAT_NOPREEMPT_IO_WATCHED.fetch_add(1, Relaxed);
            }
        }
    }
}

/// Distinct (task, held mutexes) from [`pi_io_probe`]. Packed (tid, outermost, innermost). First come, then only counted.
#[cfg(feature = "fat-pi-io-probe")]
const PI_IO_SITES: usize = azos_limits::FAT_PI_IO_SITES;
#[cfg(feature = "fat-pi-io-probe")]
static PI_IO_SITE: azos_sync::SpinLock<[(u32, usize, usize, u32); PI_IO_SITES]> =
    azos_sync::SpinLock::new([(0, 0, 0, 0); PI_IO_SITES]);

#[cfg(feature = "fat-pi-io-probe")]
fn pi_io_site_record(tid: u32) {
    let mut held = [0usize; 4];
    let n = azos_sync::held::held_addrs(tid, &mut held);
    let (outer, inner) = if n == 0 { (0, 0) } else { (held[0], held[n - 1]) };
    let mut t = PI_IO_SITE.lock();
    for e in t.iter_mut() {
        if e.3 != 0 && e.0 == tid && e.1 == outer && e.2 == inner { e.3 += 1; return; }
    }
    if let Some(e) = t.iter_mut().find(|e| e.3 == 0) { *e = (tid, outer, inner, 1); }
}

/// `f(tid, outermost lock, innermost lock, count)` for each recorded site.
#[cfg(feature = "fat-pi-io-probe")]
pub fn fat32_pi_io_sites(mut f: impl FnMut(u32, usize, usize, u32)) {
    let t = *PI_IO_SITE.lock();
    for e in t.iter().filter(|e| e.3 != 0) { f(e.0, e.1, e.2, e.3); }
}

/// Task whose held-mutex I/O [`fat32_pi_io_counts`] reports first.
#[cfg(feature = "fat-pi-io-probe")]
pub fn fat32_pi_io_watch(tid: u32) {
    FAT_PI_IO_WATCH.store(tid, core::sync::atomic::Ordering::Relaxed);
}

/// Device I/Os issued with a `Mutex` held: (watched task, any task).
#[cfg(feature = "fat-pi-io-probe")]
pub fn fat32_pi_io_counts() -> (u32, u32) {
    use core::sync::atomic::Ordering::Relaxed;
    (FAT_PI_IO_WATCHED.load(Relaxed), FAT_PI_IO.load(Relaxed))
}

/// Device I/Os issued with preemption off: (watched task, any task).
#[cfg(feature = "fat-pi-io-probe")]
pub fn fat32_preempt_off_io_counts() -> (u32, u32) {
    use core::sync::atomic::Ordering::Relaxed;
    (FAT_NOPREEMPT_IO_WATCHED.load(Relaxed), FAT_NOPREEMPT_IO.load(Relaxed))
}

/// First data sector of `cluster`, or `None` when it is below [`FAT32_FIRST_DATA_CLUSTER`] or `first + spc` does not fit in u32.
/// On-disk clusters are only bounded by `FAT32_EOC` before this, so `(cluster - 2) * spc` overflows on a crafted image. Success means a caller may add `s < spc` with a plain `+`.
#[inline]
fn cluster_first_sector(data_start: u32, cluster: u32, spc: u32) -> Option<u32> {
    let first = cluster
        .checked_sub(FAT32_FIRST_DATA_CLUSTER)?
        .checked_mul(spc)?
        .checked_add(data_start)?;
    // The whole cluster must fit, so `first + s` for `s < spc` cannot overflow.
    first.checked_add(spc)?;
    Some(first)
}

/// Clusters one chain may visit before it is corrupt. A self-link served from the sector cache does no I/O and never yields.
#[inline]

fn chain_walk_limit(fat_sz32: u32, data_clusters: u32) -> u32 {
    // Smaller of FAT entries (`fat_sz32` is attacker-written) and clusters that exist.
    // Numbering starts at 2, so add `FAT32_FIRST_DATA_CLUSTER`.
    let by_fat = fat_sz32.saturating_mul(FAT32_ENTRIES_PER_SECTOR);
    let by_data = data_clusters.saturating_add(FAT32_FIRST_DATA_CLUSTER);
    by_fat.min(by_data)
}

/// [`chain_walk_limit`] plus Brent. A repeat is a cycle. The saved cluster moves at each power of two. Length L after M steps is caught within about `2 * (M + L)` steps.
#[derive(Clone, Copy)]
struct ChainWalk {
    /// Visits left before the walk is declared corrupt.
    left: u32,
    /// Brent's saved cluster (`u32::MAX`, never a valid cluster, until the
    /// first visit).
    saved: u32,
    /// Steps between moves of `saved`, doubling.
    power: u32,
    /// Steps since `saved` last moved.
    lam: u32,
}

impl ChainWalk {
    #[inline]
    fn new(limit: u32) -> Self {
        ChainWalk { left: limit, saved: u32::MAX, power: 1, lam: 1 }
    }

    #[inline]
    fn for_volume(fat_sz32: u32, data_clusters: u32) -> Self {
        Self::new(chain_walk_limit(fat_sz32, data_clusters))
    }

    /// `false` when the bound is spent or `cluster` repeats.
    #[inline]
    fn visit(&mut self, cluster: u32) -> bool {
        if self.left == 0 { return false; }
        if cluster == self.saved && !cfg!(feature = "fat-walk-cycle-canary") { return false; }
        self.left -= 1;
        if self.power == self.lam {
            self.saved = cluster;
            self.power = self.power.saturating_mul(2);
            self.lam = 0;
        }
        self.lam += 1;
        true
    }
}

// Write-through sector cache (`bcache`, 512 B blocks). A write returns only after the device has it, so a journal barrier already sees it issued.
// `FS_BLOCK_CACHE_KB` of 0 keeps 8 lines. Another writer of the medium reaches the cache through `fat32_on_medium_write`.
// The lock is a leaf, held for one line copy and one set probe. A generation bump drops the cache.

const SECTOR_CACHE_BYTES: usize = if azos_limits::FS_BLOCK_CACHE_KB == 0 {
    8 * SECTOR_SIZE
} else {
    azos_limits::FS_BLOCK_CACHE_KB * 1024
};
const SECTOR_CACHE_LINES: usize = SECTOR_CACHE_BYTES / SECTOR_SIZE;

/// The boot volume's sector cache (Kconfig `FS_BLOCK_CACHE_KB`).
pub type SectorCache = crate::bcache::BlockCache<SECTOR_CACHE_BYTES, SECTOR_CACHE_LINES>;

/// Kconfig `USB_VOLUME_CACHE_KB`: a removable volume's cache (0 keeps eight
/// lines, as for the boot volume).
const REMOVABLE_CACHE_BYTES: usize = if azos_limits::USB_VOLUME_CACHE_KB == 0 {
    8 * SECTOR_SIZE
} else {
    azos_limits::USB_VOLUME_CACHE_KB * 1024
};

/// A removable volume's sector cache (Kconfig `USB_VOLUME_CACHE_KB`): the
/// same cache code over storage of its own size.
pub type RemovableCache = crate::bcache::BlockCache<REMOVABLE_CACHE_BYTES, { REMOVABLE_CACHE_BYTES / SECTOR_SIZE }>;

pub use vol_cache::VolCache;

/// A volume's sector cache, whichever of the two sizes it has: the lock and
/// the operations, which run the one copy of `bcache`'s code over the
/// storage (`CacheMut`, `CacheRef`).
mod vol_cache {
    use super::{BootCacheRef, RemovableCache};
    use crate::bcache::{BlockDev, CacheMut, CacheRef, CacheStats, ConfigError, Dirty, IoError, Mode, Run};
    use azos_sync::{SpinLock, SpinLockGuard};

    /// Where a volume's sector cache is.
    #[derive(Clone, Copy)]
    pub enum VolCache {
        /// `FS_BLOCK_CACHE_KB` of storage (the boot disk).
        Boot(&'static SpinLock<BootCacheRef>),
        /// `USB_VOLUME_CACHE_KB` of storage (a removable volume).
        Removable(&'static SpinLock<RemovableCache>),
    }

    /// A volume's sector cache, locked.
    pub enum CacheGuard<'a> {
        Boot(SpinLockGuard<'a, BootCacheRef>),
        Removable(SpinLockGuard<'a, RemovableCache>),
    }

    impl VolCache {
        #[inline]
        pub fn lock(&self) -> CacheGuard<'static> {
            match *self {
                VolCache::Boot(l) => {
                    super::make_boot_cache();
                    let mut g = l.lock();
                    g.provision();
                    CacheGuard::Boot(g)
                }
                VolCache::Removable(l) => CacheGuard::Removable(l.lock()),
            }
        }
        #[inline]
        pub fn try_lock(&self) -> Option<CacheGuard<'static>> {
            match *self {
                VolCache::Boot(l) => {
                    super::make_boot_cache();
                    l.try_lock().map(|mut g| {
                        g.provision();
                        CacheGuard::Boot(g)
                    })
                }
                VolCache::Removable(l) => l.try_lock().map(CacheGuard::Removable),
            }
        }
    }

    impl CacheGuard<'_> {
        #[inline]
        pub fn view(&mut self) -> CacheMut<'_> {
            match self {
                CacheGuard::Boot(g) => g.view(),
                CacheGuard::Removable(g) => g.view(),
            }
        }
        #[inline]
        pub fn get(&self) -> CacheRef<'_> {
            match self {
                CacheGuard::Boot(g) => g.get(),
                CacheGuard::Removable(g) => g.get(),
            }
        }

    #[inline]
    pub fn block_size(&self) -> usize { self.get().block_size() }
    #[inline]
    pub fn line_count(&self) -> usize { self.get().line_count() }
    #[inline]
    pub fn ways(&self) -> usize { self.get().ways() }
    #[inline]
    pub fn mode(&self) -> Mode { self.get().mode() }
    #[inline]
    pub fn stats(&self) -> CacheStats { self.get().stats() }
    #[inline]
    pub fn epoch(&self) -> u64 { self.get().epoch() }
    #[inline]
    pub fn top_epoch(&self) -> u64 { self.get().top_epoch() }
    #[inline]
    pub fn dirty_count(&self) -> usize { self.get().dirty_count() }
    #[cfg(test)]
    #[inline]
    pub fn dirty_scan(&self) -> usize { self.get().dirty_scan() }
    #[inline]
    pub fn oldest_dirty_epoch(&self) -> Option<u64> { self.get().oldest_dirty_epoch() }
    #[inline]
    pub fn dirty_epochs(&self) -> usize { self.get().dirty_epochs() }
    #[inline]
    pub fn lba_of(&self, block: u64) -> Option<u64> { self.get().lba_of(block) }
    #[inline]
    pub fn peek(&self, block: u64, dst: &mut [u8]) -> bool { self.get().peek(block, dst) }
    #[inline]
    pub fn any_dirty_in(&self, first: u64, count: u64) -> bool { self.get().any_dirty_in(first, count) }
    #[inline]
    pub fn lookup_miss_token(&self) -> u64 { self.get().lookup_miss_token() }
    #[inline]
    pub fn configure(&mut self, block: usize, mode: Mode, base_lba: u64) -> Result<(), ConfigError> { self.view().configure(block, mode, base_lba) }
    #[inline]
    pub fn reset_stats(&mut self) { self.view().reset_stats() }
    #[inline]
    pub fn lookup(&mut self, block: u64, dst: &mut [u8]) -> bool { self.view().lookup(block, dst) }
    #[inline]
    pub fn lookup_bytes(&mut self, block: u64, offset: usize, dst: &mut [u8]) -> bool { self.view().lookup_bytes(block, offset, dst) }
    #[inline]
    pub fn install(&mut self, block: u64, src: &[u8], token: u64) -> bool { self.view().install(block, src, token) }
    #[inline]
    pub fn update_if_present(&mut self, block: u64, src: &[u8]) { self.view().update_if_present(block, src) }
    #[inline]
    pub fn invalidate(&mut self, block: u64) -> bool { self.view().invalidate(block) }
    #[inline]
    pub fn invalidate_range(&mut self, first: u64, count: u64) -> usize { self.view().invalidate_range(first, count) }
    #[inline]
    pub fn invalidate_all(&mut self) -> usize { self.view().invalidate_all() }
    #[cfg(test)]
    #[inline]
    pub fn force_generation(&mut self, g: u32) { self.view().force_generation(g) }
    #[inline]
    pub fn read<D: BlockDev>(&mut self, dev: &mut D, block: u64, dst: &mut [u8]) -> Result<(), IoError> { self.view().read(dev, block, dst) }
    #[inline]
    pub fn write<D: BlockDev>(&mut self, dev: &mut D, block: u64, src: &[u8]) -> Result<(), IoError> { self.view().write(dev, block, src) }
    #[inline]
    pub fn write_dirty(&mut self, block: u64, src: &[u8]) -> Dirty { self.view().write_dirty(block, src) }
    #[inline]
    pub fn write_dirty_ahead(&mut self, block: u64, src: &[u8]) -> Dirty { self.view().write_dirty_ahead(block, src) }
    #[inline]
    pub fn write_dirty_data(&mut self, block: u64, src: &[u8]) -> Dirty { self.view().write_dirty_data(block, src) }
    #[inline]
    pub fn holds_data(&mut self, run: &Run) -> bool { self.view().holds_data(run) }
    #[inline]
    pub fn give_up(&mut self, run: &Run) -> bool { self.view().give_up(run) }
    #[inline]
    pub fn checkout_run(&mut self, upto: u64, max_blocks: usize, buf: &mut [u8]) -> Option<Run> { self.view().checkout_run(upto, max_blocks, buf) }
    #[inline]
    pub fn checkout_begin(&mut self, upto: u64, max_blocks: usize, buf_len: usize) -> Option<Run> { self.view().checkout_begin(upto, max_blocks, buf_len) }
    #[inline]
    pub fn checkout_next(&mut self, run: &mut Run, buf: &mut [u8]) -> bool { self.view().checkout_next(run, buf) }
    #[inline]
    pub fn checkin(&mut self, run: &Run, ok: bool) { self.view().checkin(run, ok) }
    #[inline]
    pub fn note_ordering_flush(&mut self) { self.view().note_ordering_flush() }
    #[inline]
    pub fn barrier(&mut self) -> u64 { self.view().barrier() }
    #[inline]
    pub fn write_back_all<D: BlockDev>(&mut self, dev: &mut D) -> Result<(), IoError> { self.view().write_back_all(dev) }
    #[inline]
    pub fn sync<D: BlockDev>(&mut self, dev: &mut D) -> Result<(), IoError> { self.view().sync(dev) }
    #[inline]
    pub fn note_flushed(&mut self) { self.view().note_flushed() }
    }
}

static BOOT_CACHE: SpinLock<BootCacheRef> = SpinLock::new(BootCacheRef(None));

static BOOT_CACHE_POOL: azos_mm::cache::Cache<SectorCache> = azos_mm::cache::Cache::new();

/// `None` until the first lock takes it from [`BOOT_CACHE_OBJ`].
pub struct BootCacheRef(Option<&'static mut SectorCache>);

static BOOT_CACHE_OBJ: azos_sync::once_obj::OnceObj<&'static mut SectorCache> = azos_sync::once_obj::OnceObj::new();

/// Made on first use with no lock held. `FS_BLOCK_CACHE_KB` is too much to zero under `BOOT_CACHE`.
fn make_boot_cache() {
    // SAFETY: a whole object nobody else has, never given back. All-zero bytes are a `SectorCache` with no lines.
    let made = BOOT_CACHE_OBJ.make(|| unsafe { BOOT_CACHE_POOL.alloc_zeroed().as_mut() });
    assert!(made, "fat32: no memory for the boot sector cache");
}

impl BootCacheRef {
    fn provision(&mut self) {
        if self.0.is_none() { self.0 = BOOT_CACHE_OBJ.take(); }
    }
}

impl core::ops::Deref for BootCacheRef {
    type Target = SectorCache;
    fn deref(&self) -> &SectorCache {
        self.0.as_deref().expect("fat32: boot cache used before a lock made it")
    }
}

impl core::ops::DerefMut for BootCacheRef {
    fn deref_mut(&mut self) -> &mut SectorCache {
        self.0.as_deref_mut().expect("fat32: boot cache used before a lock made it")
    }
}

/// Fill and seal the boot cache pool (`MM_PRELOAD_CACHES`).
pub fn preload_boot_cache() -> bool { BOOT_CACHE_POOL.preload(1) }

pub fn boot_cache_sealed() -> bool { BOOT_CACHE_POOL.is_sealed() }

/// The volume's device, as the shared cache sees it.
struct BlkDev(&'static Vol);

impl crate::bcache::BlockDev for BlkDev {
    fn geometry(&self) -> azos_drv_api::block::Geometry {
        let d = self.0.dev();
        azos_drv_api::block::Geometry { sectors: d.capacity_sectors(), fua: d.fua_commit() }
    }

    fn submit(&mut self, req: azos_drv_api::block::BlockReq<'_>) -> Result<(), crate::bcache::BlockError> {
        use azos_drv_api::block::{BlockData, BlockError, BlockOp, FLAG_FUA, FLAG_PREFLUSH};
        let v = self.0;
        // Quiet: `SECTOR_CACHE` is held, and the observer takes it.
        let r = match (req.op, req.data) {
            (BlockOp::Read, BlockData::Read(buf)) => v.dev().read_quiet(dev_lba(v, req.sector), req.count, buf),
            (BlockOp::Write, BlockData::Write(buf)) if req.flags == 0 => v.dev().write_quiet(dev_lba(v, req.sector), req.count, buf)
                .inspect(|_| v.given_up.written(req.sector, req.count)),
            // The epoch flush rides in the request.
            (BlockOp::Write, BlockData::Write(buf)) => return v.dev().write_run(
                dev_lba(v, req.sector),
                req.count,
                buf,
                req.flags & FLAG_PREFLUSH != 0,
                req.flags & FLAG_FUA != 0,
            ).inspect(|_| v.given_up.written(req.sector, req.count)),
            (BlockOp::Flush, _) => {
                return flush_quiet(v).map_err(|e| match e {
                    FsError::Unsupported => BlockError::Unsupported,
                    _ => BlockError::Io,
                });
            }
            _ => return Err(BlockError::Invalid),
        };
        r.map_err(|()| BlockError::Io)
    }
}

// `device_flush` closes the epoch. `checkout_run` puts a flush between epochs.
// One flusher (`WB_OWNER`). A second could put an epoch-`e` block on the wire while an older one is still in flight.
// Lock order: FAT-sector claim, then the write-back claim, then `SECTOR_CACHE`. The cache lock is not held across the device.

/// Kconfig `FS_WRITEBACK` (the boot volume; a removable one is write-through).
const WB: bool = dev::WRITEBACK;

/// Sectors in one coalesced write-back request (Kconfig `FS_WRITEBACK_RUN_KB`).
const WB_RUN_SECTORS: usize = if WB {
    let n = azos_limits::FS_WRITEBACK_RUN_KB * 1024 / SECTOR_SIZE;
    if n == 0 { 1 } else { n }
} else {
    1
};

/// Staging for one run. Only the write-back claim's holder touches it.
struct WbStage(core::cell::UnsafeCell<[u8; WB_RUN_SECTORS * SECTOR_SIZE]>);
// SAFETY: accessed only by the holder of the write-back claim (`WbClaim`).
unsafe impl Sync for WbStage {}
static WB_STAGE: WbStage = WbStage(core::cell::UnsafeCell::new([0u8; WB_RUN_SECTORS * SECTOR_SIZE]));

azos_common::ro_hook! {
    /// Milliseconds, registered by the kernel. Unset until then.
    static WB_CLOCK: fn() -> u64;
}
azos_common::ro_hook! {
    /// Wakes the `fs-wb` task. Unset means none.
    static WB_WAKE: fn();
}

/// Register the clock (milliseconds) and the `fs-wb` waker.
pub fn fat32_writeback_hooks(clock_ms: fn() -> u64, wake: fn()) {
    WB_CLOCK.set(clock_ms);
    WB_WAKE.set(wake);
}

fn wb_now_ms() -> u64 {
    match WB_CLOCK.get() {
        Some(f) => f().max(1),
        None => 1,
    }
}

fn wb_wake() {
    if let Some(f) = WB_WAKE.get() {
        f();
    }
}

/// Released on drop.
struct MutationClaim {
    v: &'static Vol,
    held: bool,
}

/// Sleep while another directory change holds it. Never under a `SpinLock`, never nested.
fn mutation_claim(v: &'static Vol) -> MutationClaim {
    use core::sync::atomic::Ordering::SeqCst;
    let none = cfg!(feature = "fat-dir-unserialised-canary");
    let me = azos_sync::waitqueue::caller_tid();
    let mut w = ClaimWait::default();
    loop {
        let gen = v.mut_gen.load(SeqCst);
        if none || v.mut_pi.try_take(|| !v.mut_busy.swap(true, SeqCst), &v.mut_owner, me, &mut w) {
            return MutationClaim { v, held: !none };
        }
        v.mut_pi.lend(&v.mut_owner, me, &mut w);
        v.mut_wq.wait_if_for(azos_sync::waitstat::Site::FatMutate, || v.mut_gen.load(SeqCst) == gen);
    }
}

impl Drop for MutationClaim {
    fn drop(&mut self) {
        use core::sync::atomic::Ordering::SeqCst;
        if !self.held { return; }
        let v = self.v;
        let _whole = v.mut_pi.release(&v.mut_owner, || v.mut_busy.store(false, SeqCst));
        v.mut_gen.fetch_add(1, SeqCst);
        v.mut_wq.wake_all();
    }
}

/// The caller holds the mutation claim.
fn mutation_held(v: &'static Vol) -> bool {
    cfg!(feature = "fat-dir-unserialised-canary") || v.mut_busy.load(core::sync::atomic::Ordering::SeqCst)
}

/// Released on drop.
struct WbClaim {
    v: &'static Vol,
    /// `fat-mutate-spin-canary`: see [`CanaryHold`].
    #[cfg(feature = "fat-mutate-spin-canary")]
    _hold: CanaryHold,
}

/// Sleep while another flusher holds it. Never under a `SpinLock`, never nested.
fn wb_claim(v: &'static Vol) -> WbClaim {
    use core::sync::atomic::Ordering::SeqCst;
    let me = azos_sync::waitqueue::caller_tid();
    let mut w = ClaimWait::default();
    loop {
        let gen = v.wb_gen.load(SeqCst);
        #[cfg(feature = "fat-mutate-spin-canary")]
        let hold = canary_hold();
        if v.wb_pi.try_take(|| !v.wb_busy.swap(true, SeqCst), &v.wb_owner, me, &mut w) {
            return WbClaim {
                v,
                #[cfg(feature = "fat-mutate-spin-canary")]
                _hold: hold,
            };
        }
        #[cfg(feature = "fat-mutate-spin-canary")]
        drop(hold);
        v.wb_pi.lend(&v.wb_owner, me, &mut w);
        v.wb_wq.wait_if_for(azos_sync::waitstat::Site::FatWriteback, || v.wb_gen.load(SeqCst) == gen);
    }
}

impl Drop for WbClaim {
    fn drop(&mut self) {
        use core::sync::atomic::Ordering::SeqCst;
        let v = self.v;
        let _whole = v.wb_pi.release(&v.wb_owner, || v.wb_busy.store(false, SeqCst));
        v.wb_gen.fetch_add(1, SeqCst);
        v.wb_wq.wake_all();
    }
}

/// [`fat32_wb_pass_here_on`] for [`BOOT`].
#[inline]
pub fn fat32_wb_pass_here() -> bool {
    fat32_wb_pass_here_on(&BOOT)
}

/// The caller holds the write-back claim. A pass writes oldest epoch first, so a record waiting in the cache goes out with it.
pub fn fat32_wb_pass_here_on(v: &'static Vol) -> bool {
    use core::sync::atomic::Ordering::SeqCst;
    v.knobs.writeback && v.wb_busy.load(SeqCst) && v.wb_owner.load(SeqCst) == azos_sync::waitqueue::caller_tid()
}

/// Run `f` holding the write-back claim, taken the way any flusher takes it.
#[cfg(feature = "ktest")]
pub fn fat32_ktest_with_wb_claim(f: impl FnOnce()) {
    let c = wb_claim(&BOOT);
    f();
    drop(c);
}

/// Tasks asleep on the write-back claim.
#[cfg(feature = "ktest")]
pub fn fat32_ktest_wb_waiters() -> usize {
    BOOT.wb_wq.len()
}

/// Dirty lines of epochs `<= upto`, oldest first. The cache lock is released across each request.
/// A later epoch than one already written since the last flush gets a device flush first. `Unsupported` passes.
/// A write error keeps the lines dirty for the next pass, unless it is one bad sector ([`write_singly`]). A failed flush ends the volume's writes.
fn wb_write_back(v: &'static Vol, claim: &WbClaim, upto: u64, commit: bool) -> Result<bool, FsError> {
    let mut committed = false;
    // A sync row that is one write's flags lets the last run be the commit.
    let commit_flags = match sync_row(v) {
        azos_drv_api::block::Required::Flags(f) if commit => Some(f),
        _ => None,
    };
    loop {
        // SAFETY: the claim makes this task the stage's only user.
        let stage = unsafe { &mut *WB_STAGE.0.get() };
        // Spinlock: the pick, then each copy, never the whole run. A block written between stays dirty at checkin.
        let run = v.sector_cache.lock().checkout_begin(upto, WB_RUN_SECTORS, stage.len());
        let run = run.map(|mut run| {
            while v.sector_cache.lock().checkout_next(&mut run, stage) {}
            run
        });
        // The line went before its copy. Pick again.
        if run.is_some_and(|r| r.blocks == 0) {
            continue;
        }
        let Some(run) = run else {
            if v.sector_cache.lock().dirty_count() == 0 {
                v.wb_dirty_since.store(0, core::sync::atomic::Ordering::Relaxed);
            }
            return Ok(committed);
        };
        if stranded(v) { return Err(FsError::Io); }
        pi_io_probe();
        let bytes = run.sectors as usize * SECTOR_SIZE;
        // The run that leaves no other dirty line carries PREFLUSH | FUA. Its own lines still count until checkin.
        let last = commit_flags.filter(|_| v.sector_cache.lock().dirty_count() == run.blocks as usize);
        let f = last.unwrap_or(0);
        let preflush = run.flush_first || f & azos_drv_api::block::FLAG_PREFLUSH != 0;
        // The flush goes out ahead of the data in the same request. `Unsupported` passes.
        let r = v.dev().write_run(
            dev_lba(v, run.lba), run.sectors, &stage[..bytes], preflush,
            f & azos_drv_api::block::FLAG_FUA != 0);
        match r {
            Ok(()) => {
                v.given_up.written(run.lba, run.sectors);
                let mut c = v.sector_cache.lock();
                if run.flush_first { c.note_ordering_flush(); }
                c.checkin(&run, true);
            }
            // The flush again, as nothing vouches for the first one.
            Err(BlockError::Io) if !preflush || device_flush_raw(v) != Err(FsError::Io) => write_singly(v, claim, &run, &stage[..bytes])?,
            Err(BlockError::PreFlush) => {
                // The lines ahead of the flush are clean here.
                journal_strand(v);
                return Err(FsError::Io);
            }
            Err(_) => return Err(FsError::Io),
        }
        // A later run (a line dirtied meanwhile in an epoch the pass covers)
        // is written after this one, and ends the commit instead.
        committed = r.is_ok() && last.is_some();
    }
}

#[inline]
pub fn fat32_before_medium_read(lba: u64, count: u32) {
    fat32_before_medium_read_on(&BOOT, lba, count)
}

/// A reader outside this file is about to read medium sectors `[lba, lba + count)`. Dirty lines go out first, oldest epoch first.
pub fn fat32_before_medium_read_on(v: &'static Vol, lba: u64, count: u32) {
    use core::sync::atomic::Ordering::Relaxed;
    if !v.knobs.writeback || cfg!(feature = "wb-read-observer-canary") { return; }
    if !fat32_medium_read_would_wait_on(v, lba, count) { return; }
    let claim = wb_claim(v);
    if wb_write_back(v, &claim, u64::MAX, false).is_err() {
        v.wb_error.store(true, Relaxed);
    }
}

#[inline]
pub fn fat32_medium_read_would_wait(lba: u64, count: u32) -> bool {
    fat32_medium_read_would_wait_on(&BOOT, lba, count)
}

/// A dirty sector in medium range `[lba, lba + count)`. Leaf lock only.
pub fn fat32_medium_read_would_wait_on(v: &'static Vol, lba: u64, count: u32) -> bool {
    use core::sync::atomic::Ordering::Relaxed;
    if !v.knobs.writeback { return false; }
    let base = v.vol_base.load(Relaxed);
    let end = base.saturating_add(v.vol_sectors.load(Relaxed));
    let first = lba.max(base);
    let last = lba.saturating_add(count as u64).min(end);
    count != 0 && first < last && v.sector_cache.lock().any_dirty_in(first - base, last - first)
}

#[inline]
pub fn fat32_set_writeback(on: bool) -> Result<(), FsError> {
    fat32_set_writeback_on(&BOOT, on)
}

/// Switch between write-back and write-through. Writes every dirty line back first.
/// (host tests; a kernel canary).
pub fn fat32_set_writeback_on(v: &'static Vol, on: bool) -> Result<(), FsError> {
    if on && !v.knobs.writeback { return Err(FsError::Unsupported); }
    v.wb_on.store(on, core::sync::atomic::Ordering::Relaxed);
    let claim = wb_claim(v);
    wb_write_back(v, &claim, u64::MAX, false)?;
    let mut c = v.sector_cache.lock();
    if c.line_count() == 0 { return Ok(()); }
    let mode = if on { crate::bcache::Mode::WriteBack } else { crate::bcache::Mode::WriteThrough };
    c.configure(SECTOR_SIZE, mode, 0).map_err(|_| FsError::Io)
}

// Sector numbers here are volume-relative. `dev_lba` adds the medium base.
// The base is the first published partition whose boot sector passes [`validate_bpb`] and fits, else 0. Never the BPB's `hidd_sec`.

fn write_gen_bump(v: &'static Vol) {
    use core::sync::atomic::Ordering::AcqRel;
    if cfg!(feature = "write-gen-canary") { return; }
    if v.write_gen.fetch_add(1, AcqRel) == u32::MAX {
        // Wrapped to 0. Step past it. A handle of 0 never matches.
        v.write_gen.fetch_add(1, AcqRel);
    }
    if cfg!(feature = "write-epoch-canary") { return; }
    v.write_epoch.fetch_add(1, AcqRel);
}

#[inline]
pub fn fat32_write_epoch() -> u64 {
    fat32_write_epoch_on(&BOOT)
}

/// The volume's write epoch.
pub fn fat32_write_epoch_on(v: &'static Vol) -> u64 {
    v.write_epoch.load(core::sync::atomic::Ordering::Acquire)
}


#[inline]
fn dev_lba(v: &'static Vol, sector: u64) -> u64 {
    v.vol_base.load(core::sync::atomic::Ordering::Relaxed) + sector
}

#[inline]
pub fn fat32_volume_base() -> u64 {
    fat32_volume_base_on(&BOOT)
}

/// First medium sector of the volume. 0 on a bare medium.
pub fn fat32_volume_base_on(v: &'static Vol) -> u64 {
    v.vol_base.load(core::sync::atomic::Ordering::Relaxed)
}

/// `(start, length)`. Length 0 means the bare medium. A partition that fails the boot-sector check is skipped. `None`: the device names the volume's partition ([`VolDev::place`]) and it holds none.
fn select_volume(v: &'static Vol) -> Option<(u64, u64)> {
    let place = v.dev().place();
    let among = match place {
        Place::Search => 0..v.dev().partition_count(),
        Place::Only(i) => i..i.saturating_add(1),
        Place::Absent => 0..0,
    };
    for i in among {
        let (start, len) = match v.dev().partition(i) {
            Some(p) => p,
            None => continue,
        };
        let mut s0 = [0u8; SECTOR_SIZE];
        if v.dev().read_quiet(start, 1, &mut s0).is_err() {
            continue;
        }
        let bpb = unsafe { &*(s0.as_ptr() as *const Fat32Bpb) };
        if validate_bpb(bpb, &s0).is_ok_and(|l| l.total as u64 <= len) {
            return Some((start, len));
        }
    }
    (place == Place::Search).then_some((0, 0))
}

#[inline]
pub fn fat32_locks_available() -> bool {
    fat32_locks_available_on(&BOOT)
}

/// Volume lock, sector cache, and the three claims are all free. A point-in-time check: a claimed sector's waiter sleeps, which the panic path must not.
pub fn fat32_locks_available_on(v: &'static Vol) -> bool {
    v.fat32.try_lock().is_some() && v.sector_cache.try_lock().is_some()
        && v.fat_sector_busy.load(core::sync::atomic::Ordering::SeqCst) == 0
        && !v.wb_busy.load(core::sync::atomic::Ordering::SeqCst)
        && !v.mut_busy.load(core::sync::atomic::Ordering::SeqCst)
        && v.raw.idle()
}

#[inline]
pub fn fat32_cache_invalidate(sector: u32) {
    fat32_cache_invalidate_on(&BOOT, sector)
}

/// Drop the cached copy of `sector` after a write this file did not make.
pub fn fat32_cache_invalidate_on(v: &'static Vol, sector: u32) {
    v.sector_cache.lock().invalidate(sector as u64);
}

/// Past this, a clean cache is dropped whole so the lock is not held for a long probe.
const EXTERNAL_WRITE_RANGE_MAX: u64 = crate::bcache::MAX_WAYS as u64;

#[inline]
pub fn fat32_on_medium_write(lba: u64, count: u32) {
    fat32_on_medium_write_on(&BOOT, lba, count)
}

/// Medium sectors `[lba, lba + count)` written by someone else. Copies inside this volume are dropped.
/// A reader that raced the write cannot install: the bump makes `install` refuse a token taken earlier.
pub fn fat32_on_medium_write_on(v: &'static Vol, lba: u64, count: u32) {
    if cfg!(feature = "fatcache-observer-canary") {
        return;
    }
    use core::sync::atomic::Ordering::Relaxed;
    let base = v.vol_base.load(Relaxed);
    let end = base.saturating_add(v.vol_sectors.load(Relaxed));
    let first = lba.max(base);
    let last = lba.saturating_add(count as u64).min(end);
    if count == 0 || first >= last {
        return;
    }
    let n = last - first;
    {
        let mut c = v.sector_cache.lock();
        if n > EXTERNAL_WRITE_RANGE_MAX && c.dirty_count() == 0 {
            c.invalidate_all();
        } else {
            // Dirty lines outside the range stay.
            c.invalidate_range(first - base, n);
        }
    }
    // The FAT may have changed under the held chains. Forget them rather than free clusters another writer may use.
    held_reset(v);
    write_gen_bump(v);
}

/// 512 B lines, and every line dropped so a remount cannot hit the previous medium.
fn fat32_cache_reset(v: &'static Vol) {
    write_gen_bump(v);
    {
        let mut c = v.sector_cache.lock();
        if c.line_count() == 0 {
            // First mount configures. 512 is a valid block size, and a write-through cache is never dirty.
            let on = v.knobs.writeback && v.wb_on.load(core::sync::atomic::Ordering::Relaxed);
            let mode = if on { crate::bcache::Mode::WriteBack } else { crate::bcache::Mode::WriteThrough };
            let _ = c.configure(SECTOR_SIZE, mode, 0);
        } else {
            // Later mounts bump the generation.
            c.invalidate_all();
        }
    }
    // Again after the drop. A reader between the first bump and the drop stamped the previous medium.
    write_gen_bump(v);
    v.dev().set_write_observer(fat32_on_medium_write);
    if v.knobs.writeback {
        v.dev().set_read_observer(fat32_before_medium_read, fat32_medium_read_would_wait);
    }
}

#[inline]
pub fn fat32_cache_invalidate_all() {
    fat32_cache_invalidate_all_on(&BOOT)
}

/// Drop every line. A remount must not read the previous medium through the cache.
pub fn fat32_cache_invalidate_all_on(v: &'static Vol) {
    v.sector_cache.lock().invalidate_all();
    write_gen_bump(v);
}


/// Every device read of volume data goes through here, so the `fat-pi-io-probe` count sees all of them.
fn dev_read(v: &'static Vol, sector: u64, count: u32, buf: &mut [u8]) -> Result<(), ()> {
    if v.given_up.covers(sector, count) { return Err(()); }
    if !(cfg!(feature = "fat-pi-run-unprobed-canary") && count > 1) {
        pi_io_probe();
    }
    v.dev().read_quiet(dev_lba(v, sector), count, buf)
}

fn read_sector(v: &'static Vol, sector: u32, buf: &mut [u8; SECTOR_SIZE]) -> Result<(), ()> {
    let token = {
        let mut c = v.sector_cache.lock();
        if c.lookup(sector as u64, buf) {
            return Ok(());
        }
        c.lookup_miss_token()
    };
    crate::census::count(crate::census::DEV_READS);
    dev_read(v, sector as u64, 1, buf)?;
    v.sector_cache.lock().install(sector as u64, buf, token);
    Ok(())
}

/// Installs only when `retain`. A page-cache fill is held there. A resident line still answers.
fn read_sector_with(v: &'static Vol, sector: u32, buf: &mut [u8; SECTOR_SIZE], retain: bool) -> Result<(), ()> {
    if retain {
        return read_sector(v, sector, buf);
    }
    if v.sector_cache.lock().lookup(sector as u64, buf) {
        return Ok(());
    }
    crate::census::count(crate::census::DEV_READS);
    dev_read(v, sector as u64, 1, buf)
}

#[inline]
pub fn fat32_cache_stats() -> (u32, u32) {
    fat32_cache_stats_on(&BOOT)
}

/// Lines configured for this volume.
pub fn fat32_cache_lines_on(v: &'static Vol) -> usize {
    v.sector_cache.lock().line_count()
}

/// Hits and misses.
pub fn fat32_cache_stats_on(v: &'static Vol) -> (u32, u32) {
    let st = v.sector_cache.lock().stats();
    (st.hits, st.misses)
}

#[inline]
pub fn fat32_cache_counters() -> crate::bcache::CacheStats {
    fat32_cache_counters_on(&BOOT)
}

/// Full counters. Write-backs and ordering flushes stay 0 while write-through.
pub fn fat32_cache_counters_on(v: &'static Vol) -> crate::bcache::CacheStats {
    v.sector_cache.lock().stats()
}

#[inline]
pub fn fat32_cache_epoch() -> u64 {
    fat32_cache_epoch_on(&BOOT)
}

/// Current epoch. A barrier moves it by one.
pub fn fat32_cache_epoch_on(v: &'static Vol) -> u64 {
    v.sector_cache.lock().epoch()
}

#[inline]
pub fn fat32_dirty_epochs() -> usize {
    fat32_dirty_epochs_on(&BOOT)
}

/// Distinct epochs among the dirty lines.
pub fn fat32_dirty_epochs_on(v: &'static Vol) -> usize {
    v.sector_cache.lock().dirty_epochs()
}

/// Byte 510 of sector 0. Not a field of `Fat32Bpb`, which ends at byte 90.
const BOOT_SIG_OFFSET: usize = 510;
const BOOT_SIG: [u8; 2] = [0x55, 0xAA];

/// Where a volume's parts are, in the 512-byte sectors every transfer counts in. The BPB counts in the volume's own, up to 4 KiB each.
/// The table and the directories are arrays of bytes that do not care where a sector ends, so nothing past the mount knows the volume's size of one.
#[derive(Clone, Copy)]
struct Layout {
    total: u32,
    fat_start: u32,
    fat_size: u32,
    secs_per_clus: u32,
    journal: u32,
    /// [`unsaved::LIST_SECTOR`], 0 where something else has it.
    unsaved: u32,
}

const VOLUME_SECTOR_MAX: usize = 4096;
/// 64 KiB, the largest cluster in use.
const SECS_PER_CLUS_MAX: u32 = 128;

/// Refuse a BPB this parser would misread. Lock not held.
fn validate_bpb(bpb: &Fat32Bpb, sector0: &[u8; SECTOR_SIZE]) -> Result<Layout, ()> {
    let own = bpb.bytes_per_sec as usize;
    if !own.is_power_of_two() || own < SECTOR_SIZE || own > VOLUME_SECTOR_MAX { return Err(()); }
    let per = (own / SECTOR_SIZE) as u32;

    // FAT12/16 fields. On FAT32 they are zero, because `fat_sz32` and the fields after it occupy those bytes.
    // The spec's "is this FAT32" test is these three being zero.
    if bpb.root_ent_cnt != 0 { return Err(()); }
    if bpb.tot_sec16     != 0 { return Err(()); }
    if bpb.fat_sz16      != 0 { return Err(()); }

    if bpb.fat_sz32 == 0        { return Err(()); }
    // Zero FATs makes `data_start == fat_start` and leaves `fat_sz32` free to inflate the walk bound.
    if bpb.num_fats == 0        { return Err(()); }
    // No sectors means the walk bound is zero.
    if bpb.tot_sec32 == 0       { return Err(()); }

    // Field offsets below assume revision 0.0.
    if bpb.fs_ver != 0 { return Err(()); }

    // Bit 7: mirroring off, only the copy in bits 0-3 is active. Writes update every copy.
    if bpb.ext_flags & 0x0080 != 0 { return Err(()); }

    let spc = bpb.sec_per_clus as u32;
    if !spc.is_power_of_two() || spc * per > SECS_PER_CLUS_MAX { return Err(()); }

    // Field checks pass on an all-zero sector. The spec's boot signature does not.
    if sector0[BOOT_SIG_OFFSET] != BOOT_SIG[0] || sector0[BOOT_SIG_OFFSET + 1] != BOOT_SIG[1] {
        return Err(());
    }

    // The journal sector has to sit in the reserved region, off the FAT and the data.
    if (bpb.rsvd_sec_cnt as u32) <= JOURNAL_SECTOR { return Err(()); }

    // FSInfo or the backup boot sector aliasing the journal would be overwritten by it. `0xFFFF` means unused.
    if bpb.fs_info != 0xFFFF && bpb.fs_info as u32 == JOURNAL_SECTOR { return Err(()); }
    if bpb.bk_boot_sec != 0 && bpb.bk_boot_sec as u32 == JOURNAL_SECTOR { return Err(()); }

    let list = unsaved::LIST_SECTOR;
    let list_free = bpb.rsvd_sec_cnt as u32 > list && bpb.fs_info as u32 != list && bpb.bk_boot_sec as u32 != list;

    Ok(Layout {
        // Past 2 TiB the numbers here do not fit.
        total: bpb.tot_sec32.checked_mul(per).ok_or(())?,
        fat_start: bpb.rsvd_sec_cnt as u32 * per,
        fat_size: bpb.fat_sz32.checked_mul(per).ok_or(())?,
        secs_per_clus: spc * per,
        // Canary: on a volume of 4 KiB sectors this is the FSInfo.
        journal: if cfg!(feature = "fat-4k-journal-canary") { JOURNAL_SECTOR } else { JOURNAL_SECTOR * per },
        unsaved: if list_free { list * per } else { 0 },
    })
}

#[inline]
pub fn fat32_mount() -> Result<(), ()> {
    fat32_mount_on(&BOOT)
}

/// Mount. After journal recovery an unclean volume is checked, then marked dirty until unmount. A removable one is up before its check,
/// for readers alone, and [`fat32_check_late_on`] is owed.
pub fn fat32_mount_on(v: &'static Vol) -> Result<(), ()> {
    let was_mounted = v.fat32.lock().mounted;
    let r = mount_attempt(v);
    // A failed mount that already published geometry is not mounted. A refused volume stays refused until unmount.
    if r.is_err() && !was_mounted {
        v.fat32.lock().mounted = false;
        fat32_cache_reset(v);
    }
    if r.is_ok() { run_buf_make(v); }
    r
}

/// [`fat32_mount_on`] resets what this leaves behind on `Err`.
fn mount_attempt(v: &'static Vol) -> Result<(), ()> {
    // A second mount would replay a journal a writer may still be committing.
    if v.fat32.lock().mounted {
        return Ok(());
    }
    // Stays refused until unmount. Callers that mount on demand must not re-run the check.
    if fat32_check_refused_on(v) {
        return Err(());
    }
    v.read_only.store(false, core::sync::atomic::Ordering::Relaxed);
    v.checking.store(false, core::sync::atomic::Ordering::Relaxed);

    // A remount must not hit the previous medium's cached sectors.
    fat32_cache_reset(v);

    // Chosen before the first read, on an empty cache, so no line holds the old base.
    let (base, part_len) = select_volume(v).ok_or(())?;
    v.vol_sectors.store(u64::MAX, core::sync::atomic::Ordering::Relaxed);
    v.vol_base.store(base, core::sync::atomic::Ordering::Relaxed);
    // No free-count cache carries across a mount.
    free_count_invalidate(v);
    v.alloc_hint.store(0, core::sync::atomic::Ordering::Relaxed);
    held_reset(v);
    v.given_up.reset();
    v.volume_marked_dirty.store(false, core::sync::atomic::Ordering::Relaxed);
    v.lost.store(false, core::sync::atomic::Ordering::Relaxed);
    v.unwritten.store(false, core::sync::atomic::Ordering::Relaxed);

    let mut sector0 = [0u8; SECTOR_SIZE];
    read_sector(v, 0, &mut sector0)?;

    let bpb = unsafe { &*(sector0.as_ptr() as *const Fat32Bpb) };
    let layout = validate_bpb(bpb, &sector0)?;
    // `total` bounds every chain walk. A capacity of 0 means the device has not said.
    let medium = if part_len != 0 {
        part_len
    } else {
        v.dev().capacity_sectors().saturating_sub(base)
    };
    if medium != 0 && layout.total as u64 > medium && !cfg!(feature = "fat-medium-bound-canary") {
        return Err(());
    }
    v.vol_sectors.store(layout.total as u64, core::sync::atomic::Ordering::Relaxed);
    v.journal_at.store(layout.journal, core::sync::atomic::Ordering::Relaxed);
    v.given_up.place_list(layout.unsaved, bpb.vol_id);

    let spc = layout.secs_per_clus;
    let fat_start  = layout.fat_start;
    let fats = (bpb.num_fats as u32).checked_mul(layout.fat_size).ok_or(())?;
    let data_start = fat_start.checked_add(fats).ok_or(())?;
    let root_clus  = bpb.root_clus;
    // The root must be a cluster of this data region. `saturating_sub`: reserved+FAT may exceed `total`.
    let data_clusters = layout.total.saturating_sub(data_start) / spc;
    if root_clus < FAT32_FIRST_DATA_CLUSTER
        || root_clus - FAT32_FIRST_DATA_CLUSTER >= data_clusters
    {
        return Err(());
    }
    // Every data cluster has an entry in the table and a number of its own, or the space past the table is offered and cannot be linked.
    let end = data_clusters.saturating_add(FAT32_FIRST_DATA_CLUSTER);
    if layout.fat_size.saturating_mul(FAT32_ENTRIES_PER_SECTOR) < end || end > FAT32_BAD {
        azos_records::kprintln!("[FAT32] not mounted: the table cannot name all {} clusters", data_clusters);
        return Err(());
    }

    let mut fv = v.fat32.lock();
    fv.fat_start      = fat_start;
    fv.data_start     = data_start;
    fv.root_cluster   = root_clus;
    fv.secs_per_clus  = spc;
    fv.bytes_per_clus = spc * 512;
    fv.fat_sz32       = layout.fat_size;
    fv.num_fats       = bpb.num_fats;
    fv.mounted        = true;
    // Published before any walk.
    fv.data_clusters  = data_clusters;
    // One word per pair, so a reader never mixes `spc` from one mount with `data_start` from another.
    {
        use core::sync::atomic::Ordering::Release;
        let limit = chain_walk_limit(fv.fat_sz32, fv.data_clusters);
        v.stream_geom_a.store(((spc as u64) << 32) | data_start as u64, Release);
        v.stream_geom_b.store(((fat_start as u64) << 32) | limit as u64, Release);
    }

    azos_records::kprintln!(
        "[FAT32] Mounted: FAT@{}, data@{}, root_clus={}, spc={}, base LBA {}",
        fat_start, data_start, root_clus, spc, base
    );

    drop(fv);
    // No device flush means no epoch order, so the mount stays write-through.
    if v.knobs.writeback && v.wb_on.load(core::sync::atomic::Ordering::Relaxed) {
        let flushed = flush_quiet(v);
        let mut c = v.sector_cache.lock();
        // Nothing of the last mount is pending.
        if flushed.is_ok() { c.note_flushed(); }
        let want = if flushed == Err(FsError::Unsupported) { crate::bcache::Mode::WriteThrough } else { crate::bcache::Mode::WriteBack };
        if c.mode() != want && c.dirty_count() == 0 {
            let _ = c.configure(SECTOR_SIZE, want, 0);
        }
    }
    // A journal record means the last run was cut inside an operation, whatever the flag says.
    let journal_busy = !fat32_journal_idle_on(v);
    // Recovery must be on the medium before the volume is used: a record whose clear is not is replayed again after a cut.
    let replayed = fat32_journal_recover(v);
    let recovered = replayed.is_ok()
        && (!journal_busy || matches!(device_flush(v), Ok(()) | Err(FsError::Unsupported)));
    if !recovered {
        azos_records::kwarn!("[FAT32] Journal recovery could not finish: {}", record_left(matches!(replayed, Err(Kept::Limited))));
        v.lost.store(true, core::sync::atomic::Ordering::Relaxed);
        v.read_only.store(true, core::sync::atomic::Ordering::Relaxed);
    }

    // After recovery, so the scan does not judge chains recovery just linked or freed. A medium that cannot be flagged still mounts.
    let mut rep = MountReport::new();
    rep.replay_unfinished = !recovered;
    rep.replay_limited = matches!(replayed, Err(Kept::Limited));
    (rep.unclean, rep.hard_error) = volume_state(v);
    let due = rep.unclean || rep.hard_error || journal_busy;
    if removable(v) {
        // Before anybody reads: the device may still hold the old bytes of a listed sector.
        unsaved::load(v);
        // One that may be refused is not shown before it is checked.
        if due && !CHECK_FAILED_REFUSE {
            v.checking.store(true, core::sync::atomic::Ordering::Release);
            rep.read_only = true;
            *v.mount_report.lock() = rep;
            return Ok(());
        }
    }
    if due && removable(v) {
        azos_records::kprintln!("[FAT32] the removable volume was not shut down cleanly: not mounted until its check ends");
    }
    settle(v, rep, due, &|| true)
}

fn removable(v: &'static Vol) -> bool {
    matches!(v.sector_cache, VolCache::Removable(_))
}

/// The check that [`fat32_mount_on`] left for later, on the task that mounted the volume. Writers stay out until [`fat32_check_ended_on`].
/// `Err`: `turn` ended it, and nothing is judged.
pub fn fat32_check_late_on(v: &'static Vol, turn: Turn) -> Result<(), ()> {
    if !turn() { return Err(()); }
    azos_records::kprintln!("[FAT32] the removable volume was not shut down cleanly: read-only until its check ends");
    settle(v, fat32_mount_report_on(v), true, turn)
}

/// The last mount failed because the check found damage. Until an unmount.
pub fn fat32_check_refused_on(v: &'static Vol) -> bool {
    v.check_refused.load(core::sync::atomic::Ordering::Relaxed)
}

/// [`fat32_check_late_on`] is owed or running.
pub fn fat32_checking_on(v: &'static Vol) -> bool {
    v.checking.load(core::sync::atomic::Ordering::Acquire)
}

/// Opens the volume to writers, unless its check made it read-only, and then names the files of the sectors an earlier mount could not save.
pub fn fat32_check_ended_on(v: &'static Vol, turn: Turn) {
    if v.checking.swap(false, core::sync::atomic::Ordering::AcqRel) && !fat32_read_only_on(v) {
        azos_records::kprintln!("[FAT32] the removable volume passed its check: writable");
    }
    unsaved::tell(v, turn);
}

/// A removable disk whose first sector, read at the mount, does not read now. What failed before says nothing of the medium then.
#[inline(never)]
fn pulled(v: &'static Vol) -> bool {
    let mut first = [0u8; SECTOR_SIZE];
    removable(v) && v.dev().read_quiet(dev_lba(v, 0), 1, &mut first).is_err()
}

/// The check, if it is `due`, and what the volume is after it. `Err`: refused, or ended by `turn`.
fn settle(v: &'static Vol, mut rep: MountReport, due: bool, turn: Turn) -> Result<(), ()> {
    let removable = removable(v);
    if due {
        let repair = !rep.replay_unfinished && mount_repairs(removable, REMOVABLE_REPAIR.load(core::sync::atomic::Ordering::Relaxed));
        let passed = check_volume(v, &mut rep, repair, turn);
        // A disk that was pulled fails its reads too.
        if !turn() { return Err(()); }
        if passed.is_err() {
            v.lost.store(true, core::sync::atomic::Ordering::Relaxed);
        }
        if v.knobs.writeback && v.sector_cache.lock().dirty_count() != 0 {
            let _ = device_flush(v);
        }
    }
    if !removable {
        unsaved::load(v);
        unsaved::tell(v, turn);
    }
    // Damage is not marked clean, so the next mount checks again.
    let verdict = check_verdict(&rep, CHECK_FAILED_REFUSE, removable);
    let gone = verdict != CheckVerdict::Serve && pulled(v);
    if gone {
        azos_records::kwarn!("[FAT32] the removable disk does not answer any more: its check says nothing of its files");
    } else if verdict != CheckVerdict::Serve {
        let which = if removable { "removable" } else { "boot" };
        let refused = verdict == CheckVerdict::Refuse;
        azos_records::kwarn!("[FAT32] the {} {}", which, Unwritable { why: ReadOnlyWhy::of(&rep), removable, refused });
    }
    match verdict {
        CheckVerdict::Serve => {}
        CheckVerdict::ReadOnly => {
            rep.read_only = true;
            v.read_only.store(true, core::sync::atomic::Ordering::Relaxed);
            v.volume_marked_dirty.store(false, core::sync::atomic::Ordering::Relaxed);
            *v.mount_report.lock() = rep;
            return Ok(());
        }
        CheckVerdict::Refuse => {
            rep.refused = !gone;
            v.check_refused.store(!gone, core::sync::atomic::Ordering::Relaxed);
            v.fat32.lock().mounted = false;
            *v.mount_report.lock() = rep;
            return Err(());
        }
    }
    // Lost space the check left there is still lost at the unmount.
    if rep.checked && (!rep.complete || rep.lost_clusters != rep.reclaimed) {
        v.lost.store(true, core::sync::atomic::Ordering::Relaxed);
    }
    rep.marked_dirty = mark_volume_dirty(v);
    v.volume_marked_dirty.store(rep.marked_dirty, core::sync::atomic::Ordering::Relaxed);
    // Pulled after a write, it would read clean. The internal volume is served, and marked once something is lost ([`mark_lost_dirty`]).
    if removable && !rep.marked_dirty { v.read_only.store(true, core::sync::atomic::Ordering::Relaxed); }
    rep.read_only = fat32_read_only_on(v);
    if rep.read_only && !pulled(v) {
        azos_records::kwarn!("[FAT32] the {}", Unwritable { why: ReadOnlyWhy::Unmarked, removable, refused: false });
    }
    *v.mount_report.lock() = rep;

    Ok(())
}

// A cut can leak clusters. The journal does not give them back.
// Clean only when FAT[1] bit 27 is set and boot-sector byte 0x41 bit 0 is clear.
// Mount sets dirty before the first write. Unmount clears it after the last flush.

/// `FAT[1]` bit 27: shut down cleanly.
const FAT_STATE_CLEAN: u32 = 0x0800_0000;
/// `FAT[1]` bit 26 (`HrdErrBitMask`): set means no disk I/O error. A clear bit asks for the check.
const FAT_STATE_NO_HARD_ERROR: u32 = 0x0400_0000;
/// `FS_CHECK_FAILED_REFUSE`: refuse a volume whose check found damage.
const CHECK_FAILED_REFUSE: bool = azos_limits::FS_CHECK_FAILED_REFUSE;

/// `USB_VOLUME_REPAIR`. Host tests flip it.
static REMOVABLE_REPAIR: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(azos_limits::USB_VOLUME_REPAIR);

/// Override `USB_VOLUME_REPAIR`.
pub fn set_removable_repair(on: bool) {
    REMOVABLE_REPAIR.store(on, core::sync::atomic::Ordering::Relaxed);
}

/// Whether an unclean mount writes its repairs. A removable volume is report-only unless `USB_VOLUME_REPAIR`.
/// Gate canary `fat-removable-repair-canary`: always.
pub fn mount_repairs(removable: bool, knob: bool) -> bool {
    !removable || knob || cfg!(feature = "fat-removable-repair-canary")
}
/// Boot sector byte `BS_Reserved1` (offset 0x41), bit 0: dirty.
const BS_STATE_OFF: usize = 0x41;
const BS_STATE_DIRTY: u8 = 0x01;
/// `FAT[1]` is entry 1 of FAT sector 0.
const FAT_STATE_ENTRY_OFF: usize = 4;

/// FAT sectors per device request, when the heap allows it.
const CHECK_RUN_SECTORS: u32 = 16;

/// What the last mount found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MountReport {
    /// Not marked clean.
    pub unclean: bool,
    /// The check ran.
    pub checked: bool,
    /// Every directory and chain was walked. Lost clusters are reclaimed only then.
    pub complete: bool,
    /// FAT sectors that differed from copy 0. Copy 0 is what every walk reads.
    pub fat_mismatch: u32,
    /// Allocated clusters no entry reaches. Counted only when `complete`.
    pub lost_clusters: u32,
    /// Allocated clusters nothing seen names, when not all of the tree was seen: they may be the files of a directory that was not looked in.
    pub unseen_clusters: u32,
    /// Of those, given back. 0 unless `complete`.
    pub reclaimed: u32,
    /// Two chains on one cluster.
    pub cross_linked: u32,
    /// A chain left the data region or ran through a free cluster.
    pub broken_chains: u32,
    /// This mount set the dirty flag.
    pub marked_dirty: bool,
    /// `FAT[1]` hard-error bit was clear.
    pub hard_error: bool,
    /// Stopped for want of memory or of requests, not at damage.
    pub limited: bool,
    /// Check failed. Served read-only.
    pub read_only: bool,
    /// Check failed. Not mounted.
    pub refused: bool,
    /// A journal record could not be replayed or cleared: served read-only, the record kept for the next mount.
    pub replay_unfinished: bool,
    /// Its data is past what a mount may follow, so the next mount ends the same way.
    pub replay_limited: bool,
}

impl MountReport {
    const fn new() -> Self {
        MountReport {
            unclean: false, checked: false, complete: false, fat_mismatch: 0,
            lost_clusters: 0, unseen_clusters: 0, reclaimed: 0, cross_linked: 0, broken_chains: 0,
            marked_dirty: false, hard_error: false, limited: false, read_only: false, refused: false,
            replay_unfinished: false, replay_limited: false,
        }
    }

    /// A broken chain, a cross-link, a read error, or a damaged directory. Leaks, differing FAT copies, and a scan stopped at its own limit are not damage.
    pub fn failed(&self) -> bool {
        if cfg!(feature = "fat-check-never-fails-canary") { return false; }
        self.checked && (self.cross_linked != 0 || self.broken_chains != 0 || (!self.complete && !self.limited))
    }
}

/// What a mount does with the volume after its check.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CheckVerdict {
    /// No check, or one that passed: mounted read-write.
    Serve,
    /// The check failed: mounted, every write refused.
    ReadOnly,
    /// The check failed: not mounted.
    Refuse,
}

/// `refuse` is `FS_CHECK_FAILED_REFUSE`. A scan stopped at its own limit vouches for nothing.
/// A removable volume is then read-only. The internal volume is still served: refusing writes would be a denial of service.
/// An unfinished replay is an I/O failure or a limit, not damage the check found: that alone never refuses the volume.
pub fn check_verdict(rep: &MountReport, refuse: bool, removable: bool) -> CheckVerdict {
    match (rep.failed(), refuse) {
        (false, _) if rep.replay_unfinished => CheckVerdict::ReadOnly,
        (false, _) if removable && rep.checked && rep.limited && !rep.complete
            && !cfg!(feature = "fat-low-hardening-canary") => CheckVerdict::ReadOnly,
        (false, _) => CheckVerdict::Serve,
        (true, false) => CheckVerdict::ReadOnly,
        (true, true) => CheckVerdict::Refuse,
    }
}

#[inline]
pub fn fat32_mount_report() -> MountReport {
    fat32_mount_report_on(&BOOT)
}

/// The report of the most recent mount of this volume.
pub fn fat32_mount_report_on(v: &'static Vol) -> MountReport {
    *v.mount_report.lock()
}

#[inline]
pub fn fat32_read_only() -> bool {
    fat32_read_only_on(&BOOT)
}

/// Is this mount of `v` read-only: damage found by its check, or a journal record that could not be finished?
pub fn fat32_read_only_on(v: &'static Vol) -> bool {
    v.read_only.load(core::sync::atomic::Ordering::Relaxed)
}

/// [`fat32_read_only_on`], or its check has not ended: nobody but the check writes.
fn writers_wait(v: &'static Vol) -> bool {
    fat32_read_only_on(v) || fat32_checking_on(v)
}

#[inline]
pub fn fat32_check() -> Option<MountReport> {
    fat32_check_on(&BOOT)
}

/// Count only. A chain allocated whose entry is not written yet counts as lost. `None` when not mounted.
pub fn fat32_check_on(v: &'static Vol) -> Option<MountReport> {
    if !v.fat32.lock().mounted { return None; }
    let mut rep = MountReport::new();
    // A mounted volume reads unclean (its own mount marked it): only the
    // hard-error bit says anything here.
    rep.hard_error = volume_state(v).1;
    let _ = check_volume(v, &mut rep, false, &|| true);
    rep.read_only = writers_wait(v);
    Some(rep)
}

/// `(unclean, hard error)`. An unreadable sector reads as unclean.
fn volume_state(v: &'static Vol) -> (bool, bool) {
    let fat_start = v.fat32.lock().fat_start;
    let mut boot = [0u8; SECTOR_SIZE];
    let mut fat0 = [0u8; SECTOR_SIZE];
    if read_sector(v, 0, &mut boot).is_err() || read_sector(v, fat_start, &mut fat0).is_err() {
        return (true, false);
    }
    let e = u32::from_le_bytes(fat0[FAT_STATE_ENTRY_OFF..FAT_STATE_ENTRY_OFF + 4].try_into().unwrap());
    let unclean = e & FAT_STATE_CLEAN == 0 || boot[BS_STATE_OFF] & BS_STATE_DIRTY != 0;
    let hard = e & FAT_STATE_NO_HARD_ERROR == 0 && !cfg!(feature = "fat-hard-error-ignored-canary");
    (unclean, hard)
}

/// `FAT[1]` bit 27 in every copy, and boot-sector bit 0. Straight to the device, and only the sectors that change.
fn volume_set_clean(v: &'static Vol, clean: bool) -> Result<(), ()> {
    let (fat_start, fat_sz32, num_fats) = {
        let fv = v.fat32.lock();
        (fv.fat_start, fv.fat_sz32, fv.num_fats.max(1) as u32)
    };
    {
        let _claim = fat_sector_claim(v, 0);
        let mut buf = [0u8; SECTOR_SIZE];
        read_sector(v, fat_start, &mut buf)?;
        let o = FAT_STATE_ENTRY_OFF;
        let cur = u32::from_le_bytes(buf[o..o + 4].try_into().unwrap());
        // A failed check never marks the volume dirty, so a hard error recorded before this mount is answered.
        let new = if clean { cur | FAT_STATE_CLEAN | FAT_STATE_NO_HARD_ERROR } else { cur & !FAT_STATE_CLEAN };
        if new != cur {
            buf[o..o + 4].copy_from_slice(&new.to_le_bytes());
            for i in 0..num_fats {
                let sec = i.checked_mul(fat_sz32).and_then(|off| fat_start.checked_add(off)).ok_or(())?;
                write_sector_direct(v, sec, &buf)?;
            }
        }
    }
    let mut boot = [0u8; SECTOR_SIZE];
    read_sector(v, 0, &mut boot)?;
    let cur = boot[BS_STATE_OFF];
    let new = if clean { cur & !BS_STATE_DIRTY } else { cur | BS_STATE_DIRTY };
    if new != cur {
        boot[BS_STATE_OFF] = new;
        write_sector_direct(v, 0, &boot)?;
    }
    Ok(())
}

/// No dirty line, flushing first if there is one. A failed flush says no.
fn volume_state_write_ready(v: &'static Vol) -> bool {
    if v.sector_cache.lock().dirty_count() == 0 { return true; }
    matches!(device_flush(v), Ok(())) && v.sector_cache.lock().dirty_count() == 0
}

/// Dirty before anything else is written. `false`: the medium refused, and unmount has nothing to clear.
fn mark_volume_dirty(v: &'static Vol) -> bool {
    if cfg!(feature = "fat-dirty-bit-canary") { return false; }
    if !volume_state_write_ready(v) || volume_set_clean(v, false).is_err() { return false; }
    if cfg!(feature = "fat-dirty-unordered-canary") { return true; }
    // The flag reaches the medium before any later write. `Unsupported` orders nothing.
    let failed = flush_quiet(v) == Err(FsError::Io);
    if failed { end_writes(v); }
    !failed
}

/// The mark a mount could not write, tried again once something is lost: a medium that reads clean is not checked.
fn mark_lost_dirty(v: &'static Vol) {
    if fat32_read_only_on(v) || v.volume_marked_dirty.load(core::sync::atomic::Ordering::Relaxed) { return; }
    v.volume_marked_dirty.store(mark_volume_dirty(v), core::sync::atomic::Ordering::Relaxed);
}

/// `CHECK_RUN_SECTORS` twice from the heap, else one sector twice from `small`.
fn check_scratch<'a>(
    heap: &'a mut alloc::vec::Vec<u8>,
    small: &'a mut [u8; 2 * SECTOR_SIZE],
) -> (&'a mut [u8], u32) {
    let big = 2 * CHECK_RUN_SECTORS as usize * SECTOR_SIZE;
    if heap.try_reserve_exact(big).is_ok() {
        heap.resize(big, 0);
        (&mut heap[..], CHECK_RUN_SECTORS)
    } else {
        (&mut small[..], 1)
    }
}

/// Copy 0 wins, because every walk reads it. `repair: false` only counts.
fn check_fat_copies(v: &'static Vol, rep: &mut MountReport, repair: bool, turn: Turn) -> Result<(), ()> {
    let (fat_start, fat_sz32, num_fats) = {
        let fv = v.fat32.lock();
        (fv.fat_start, fv.fat_sz32, fv.num_fats as u32)
    };
    if num_fats < 2 { return Ok(()); }
    let mut heap = alloc::vec::Vec::new();
    let mut small = [0u8; 2 * SECTOR_SIZE];
    let (scratch, run) = check_scratch(&mut heap, &mut small);
    let (a, b) = scratch.split_at_mut(run as usize * SECTOR_SIZE);
    let mut s = 0u32;
    while s < fat_sz32 {
        if !turn() { return Err(()); }
        let n = run.min(fat_sz32 - s);
        let len = n as usize * SECTOR_SIZE;
        read_run_cached(v, fat_start + s, n, &mut a[..len], true)?;
        for k in 1..num_fats {
            let base = k.checked_mul(fat_sz32).and_then(|o| fat_start.checked_add(o)).ok_or(())? + s;
            read_run_cached(v, base, n, &mut b[..len], true)?;
            for i in 0..n as usize {
                let (x, y) = (&a[i * SECTOR_SIZE..][..SECTOR_SIZE], &b[i * SECTOR_SIZE..][..SECTOR_SIZE]);
                if x == y { continue; }
                rep.fat_mismatch += 1;
                if !repair || cfg!(feature = "fat-no-repair-canary") { continue; }
                if !turn() { return Err(()); }
                write_sector(v, base + i as u32, x.try_into().unwrap())?;
            }
        }
        s += n;
    }
    Ok(())
}

/// Free every allocated cluster `marks` does not hold, in every FAT copy.
fn check_reclaim_lost(v: &'static Vol, marks: &Marks, reclaim: bool, rep: &mut MountReport, turn: Turn) -> Result<(), ()> {
    let (fat_start, fat_sz32, num_fats) = {
        let fv = v.fat32.lock();
        (fv.fat_start, fv.fat_sz32, fv.num_fats.max(1) as u32)
    };
    let mut heap = alloc::vec::Vec::new();
    let mut small = [0u8; 2 * SECTOR_SIZE];
    let (scratch, run) = check_scratch(&mut heap, &mut small);
    let a = &mut scratch[..run as usize * SECTOR_SIZE];
    // FAT sectors that hold entries 0 .. clusters + 2.
    let sectors = (marks.clusters + FAT32_FIRST_DATA_CLUSTER).div_ceil(FAT32_ENTRIES_PER_SECTOR).min(fat_sz32);
    let mut s = 0u32;
    while s < sectors {
        if !turn() { return Err(()); }
        let n = run.min(sectors - s);
        read_run_cached(v, fat_start + s, n, &mut a[..n as usize * SECTOR_SIZE], true)?;
        for i in 0..n {
            let sec = &mut a[i as usize * SECTOR_SIZE..][..SECTOR_SIZE];
            let mut changed = 0u32;
            for e in 0..FAT32_ENTRIES_PER_SECTOR {
                let cluster = (s + i) * FAT32_ENTRIES_PER_SECTOR + e;
                if !marks.valid(cluster) { continue; }
                let o = e as usize * 4;
                let raw = u32::from_le_bytes(sec[o..o + 4].try_into().unwrap());
                let v = raw & 0x0FFF_FFFF;
                // Free, or the bad-cluster mark: not ours to give back.
                if v == 0 || v == FAT32_BAD || marks.get(cluster) { continue; }
                if rep.complete { rep.lost_clusters += 1 } else { rep.unseen_clusters += 1 }
                if reclaim {
                    sec[o..o + 4].copy_from_slice(&(raw & 0xF000_0000).to_le_bytes());
                    changed += 1;
                }
            }
            if changed != 0 {
                let buf: &[u8; SECTOR_SIZE] = (&*sec).try_into().unwrap();
                for k in 0..num_fats {
                    let at = k.checked_mul(fat_sz32).and_then(|o| fat_start.checked_add(o)).ok_or(())? + s + i;
                    if !turn() { return Err(()); }
                    write_sector(v, at, buf)?;
                }
                rep.reclaimed += changed;
            }
        }
        s += n;
    }
    if rep.reclaimed != 0 {
        free_count_invalidate(v);
        v.alloc_hint.store(0, core::sync::atomic::Ordering::Relaxed);
    }
    Ok(())
}

/// FAT copies, then clusters no entry reaches. `repair` writes copy 0 over a difference and gives leaks back when the scan finished.
/// A broken or cross-linked chain is never reclaimed. `Err`: the FAT pass stopped, and lost clusters may be left. One that `turn` ended says nothing.
fn check_volume(v: &'static Vol, rep: &mut MountReport, repair: bool, turn: Turn) -> Result<(), ()> {
    rep.checked = true;
    if check_fat_copies(v, rep, repair, turn).is_err() {
        if !turn() { return Err(()); }
        azos_records::kprintln!("[FAT32] check: FAT copy comparison or repair failed (read error, or a medium that refuses writes)");
    }
    let mut marks = Marks::of(v);
    match &mut marks {
        Some(marks) => rep.complete = mark_tree(v, marks, &check_budget(v, turn), rep).is_ok(),
        None => rep.limited = true,
    }
    if !rep.complete && !turn() { return Err(()); }
    let Some(marks) = marks.filter(|_| !rep.limited) else {
        // What the walk did not come to is not lost.
        azos_records::kprintln!("[FAT32] check: stopped at a limit, lost clusters not looked for");
        return Ok(());
    };
    if !rep.complete {
        azos_records::kprintln!("[FAT32] check: directory scan incomplete, nothing reclaimed");
    }
    // Only a sound volume's leaks are given back: past a broken or
    // cross-linked chain, a "lost" cluster may be the tail of a live file.
    let sound = rep.cross_linked == 0 && rep.broken_chains == 0;
    let reclaim = repair && rep.complete && sound && !cfg!(feature = "fat-no-repair-canary");
    let passed = check_reclaim_lost(v, &marks, reclaim, rep, turn);
    if passed.is_err() && turn() { azos_records::kprintln!("[FAT32] check: FAT pass failed"); }
    passed
}

/// Next cluster, or `>= FAT32_EOC` at the end of the chain.
fn fat32_next_cluster(v: &'static Vol, cluster: u32) -> Result<u32, ()> {
    let (fat_start, fat_sz32, data_clusters) = {
        let fv = v.fat32.lock();
        (fv.fat_start, fv.fat_sz32, fv.data_clusters)
    };

    // A crafted cluster up to 0x0FFFFFFF would walk past the table into file data.
    if cluster >= chain_walk_limit(fat_sz32, data_clusters) { return Err(()); }

    // `cluster / 128 < fat_sz32` once the bound above holds. Checked so that proof is not load-bearing.
    let fat_sector = fat_start
        .checked_add(cluster / FAT32_ENTRIES_PER_SECTOR)
        .ok_or(())?;
    let fat_offset = (cluster % FAT32_ENTRIES_PER_SECTOR) as usize;

    // Four bytes. Copying the whole sector per cluster costs more than the data the walk is for.
    let mut entry_bytes = [0u8; 4];
    if !v.sector_cache.lock().lookup_bytes(fat_sector as u64, fat_offset * 4, &mut entry_bytes) {
        let mut buf = [0u8; SECTOR_SIZE];
        read_sector(v, fat_sector, &mut buf)?;
        entry_bytes.copy_from_slice(&buf[fat_offset * 4..fat_offset * 4 + 4]);
    }
    let entry = u32::from_le_bytes(entry_bytes);
    Ok(entry & 0x0FFF_FFFF)
}

/// Sectors one call asks the device for. The driver splits that into its own requests.
const READ_RUN_MAX_SECTORS: u32 = 64;

/// Cached prefix from the cache, the rest in one device read. `retain: false` does not install.
fn read_run_cached(v: &'static Vol, first: u32, run: u32, dst: &mut [u8], retain: bool) -> Result<(), ()> {
    let mut hit = 0u32;
    if !cfg!(feature = "fatcache-run-bypass-canary") {
        while hit < run {
            let o = hit as usize * SECTOR_SIZE;
            let line = &mut dst[o..o + SECTOR_SIZE];
            if !v.sector_cache.lock().lookup((first + hit) as u64, line) {
                break;
            }
            hit += 1;
        }
    }
    if hit == run {
        return Ok(());
    }
    let token = if cfg!(feature = "fatcache-token-canary") {
        0
    } else {
        v.sector_cache.lock().lookup_miss_token()
    };
    let o = hit as usize * SECTOR_SIZE;
    crate::census::count(crate::census::DEV_READS);
    if dev_read(v, (first + hit) as u64, run - hit, &mut dst[o..]).is_err() {
        return read_singly(v, first + hit, &mut dst[o..], retain);
    }
    for k in hit..run {
        let o = k as usize * SECTOR_SIZE;
        let mut c = v.sector_cache.lock();
        // A line present now is newer than the device. It answers.
        if v.knobs.writeback && c.mode() == crate::bcache::Mode::WriteBack && !cfg!(feature = "wb-run-overlay-canary")
            && c.peek((first + k) as u64, &mut dst[o..o + SECTOR_SIZE])
        {
            continue;
        }
        // The canary installs whatever the device returned, however stale:
        // the token is re-read after the fact instead of before the read.
        let t = if cfg!(feature = "fatcache-token-canary") { c.lookup_miss_token() } else { token };
        if retain {
            c.install((first + k) as u64, &dst[o..o + SECTOR_SIZE], t);
        }
    }
    Ok(())
}

#[inline]
pub fn fat32_read_range(first: u32, size: u32, offset: u32, dst: &mut [u8], retain: bool) -> Result<usize, FsError> {
    fat32_read_range_on(&BOOT, first, size, offset, dst, retain)
}

/// Bytes copied at `offset`: all that `size` leaves, 0 at EOF. A sector that does not read or a chain that ends early is `Io`.
/// One walk to that cluster, then forward.
/// `retain: false` does not install the data sectors. A resident line still answers.
pub fn fat32_read_range_on(v: &'static Vol, first: u32, size: u32, offset: u32, dst: &mut [u8], retain: bool) -> Result<usize, FsError> {
    if offset >= size || dst.is_empty() { return Ok(0); }
    let len = dst.len().min((size - offset) as usize);
    let (a, b) = {
        use core::sync::atomic::Ordering::Acquire;
        (v.stream_geom_a.load(Acquire), v.stream_geom_b.load(Acquire))
    };
    let (spc, data_start) = ((a >> 32) as u32, a as u32);
    let (fat_start, limit) = ((b >> 32) as u32, b as u32);
    if spc == 0 { return Err(FsError::NotMounted); }
    let bpc = spc as usize * SECTOR_SIZE;
    let mut fat = FatWindow::new(fat_start, limit);
    let mut steps = offset / bpc as u32;
    if first < FAT32_FIRST_DATA_CLUSTER || steps >= limit { return Err(FsError::Io); }
    let mut cl = first;
    for _ in 0..steps {
        match fat.next(v, cl) {
            Ok(n) if n >= FAT32_FIRST_DATA_CLUSTER && n < FAT32_EOC => cl = n,
            _ => return Err(FsError::Io),
        }
    }
    // Byte position of `cl`'s first byte, relative to `offset`'s cluster.
    let mut pos = offset as usize % bpc;
    let end = pos + len;
    let mut cl_base = 0usize;
    let mut done = 0usize;
    // The successor of `cl`, when a run already read it.
    let mut next_known: Option<u32> = None;
    while pos < end {
        if pos - cl_base >= bpc {
            if steps >= limit { return Err(FsError::Io); }
            let n = match next_known.take() {
                Some(n) => n,
                None => fat.next(v, cl).map_err(|()| FsError::Io)?,
            };
            if n < FAT32_FIRST_DATA_CLUSTER || n >= FAT32_EOC { return Err(FsError::Io); }
            steps += 1;
            cl = n;
            cl_base += bpc;
        }
        let fs = cluster_first_sector(data_start, cl, spc).ok_or(FsError::Io)?;
        let in_cl = pos - cl_base;
        let s = (in_cl / SECTOR_SIZE) as u32;
        let o = in_cl % SECTOR_SIZE;
        let left = end - pos;
        if o == 0 && left >= SECTOR_SIZE {
            // Whole sectors, then contiguous clusters while the request lasts.
            let whole = (left / SECTOR_SIZE) as u32;
            let mut run = whole.min(spc - s);
            let mut tail = cl;
            let mut advanced = 0usize;
            if s + run == spc {
                while run < whole && run < READ_RUN_MAX_SECTORS && steps + 1 < limit {
                    let n = match fat.next(v, tail) { Ok(n) => n, Err(()) => break };
                    let contiguous = n >= FAT32_FIRST_DATA_CLUSTER && n < FAT32_EOC
                        && matches!(
                            (cluster_first_sector(data_start, n, spc), fs.checked_add(s + run)),
                            (Some(a), Some(b)) if a == b
                        );
                    if !contiguous {
                        next_known = Some(n);
                        break;
                    }
                    let take = spc.min(whole - run).min(READ_RUN_MAX_SECTORS - run);
                    run += take;
                    tail = n;
                    steps += 1;
                    advanced += 1;
                    if take < spc { break; }
                }
            }
            let bytes = run as usize * SECTOR_SIZE;
            if read_run_cached(v, fs + s, run, &mut dst[done..done + bytes], retain).is_err() {
                if cfg!(feature = "fat-short-read-ok-canary") { return Ok(done); }
                return Err(FsError::Io);
            }
            done += bytes;
            pos += bytes;
            if advanced > 0 {
                cl = tail;
                cl_base += advanced * bpc;
            }
        } else {
            let chunk = left.min(SECTOR_SIZE - o);
            let out = &mut dst[done..done + chunk];
            if !v.sector_cache.lock().lookup_bytes((fs + s) as u64, o, out) {
                let mut sec = [0u8; SECTOR_SIZE];
                read_sector_with(v, fs + s, &mut sec, retain).map_err(|()| FsError::Io)?;
                out.copy_from_slice(&sec[o..o + chunk]);
            }
            done += chunk;
            pos += chunk;
        }
    }
    Ok(done)
}

/// One FAT sector for this call. Consecutive entries share it. Filled on the first miss.
struct FatWindow {
    fat_start: u32,
    limit: u32,
    sector: u32,
    buf: Option<[u8; SECTOR_SIZE]>,
}

impl FatWindow {
    fn new(fat_start: u32, limit: u32) -> Self {
        FatWindow { fat_start, limit, sector: 0, buf: None }
    }

    /// Same bound as `fat32_next_cluster`.
    fn next(&mut self, v: &'static Vol, cluster: u32) -> Result<u32, ()> {
        if cluster >= self.limit { return Err(()); }
        let sector = self.fat_start.checked_add(cluster / FAT32_ENTRIES_PER_SECTOR).ok_or(())?;
        if self.buf.is_none() || self.sector != sector {
            let buf = self.buf.insert([0u8; SECTOR_SIZE]);
            if read_sector(v, sector, buf).is_err() {
                self.buf = None;
                return Err(());
            }
            self.sector = sector;
        }
        let b = self.buf.as_ref().ok_or(())?;
        let o = (cluster % FAT32_ENTRIES_PER_SECTOR) as usize * 4;
        let e = u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]]);
        Ok(e & 0x0FFF_FFFF)
    }
}

#[inline]
pub fn fat32_read_chain(start_cluster: u32, out_buf: &mut [u8]) -> usize {
    fat32_read_chain_on(&BOOT, start_cluster, out_buf)
}

/// Bytes of the chain copied into `out_buf`.
pub fn fat32_read_chain_on(v: &'static Vol, start_cluster: u32, out_buf: &mut [u8]) -> usize {
    let (spc, data_start, fat_sz32, data_clusters) = {
        let fv = v.fat32.lock();
        (fv.secs_per_clus, fv.data_start, fv.fat_sz32, fv.data_clusters)
    };
    // A self-link would spin for as long as `out_buf` still has room.
    let mut walk = ChainWalk::for_volume(fat_sz32, data_clusters);

    let mut cluster = start_cluster;
    let mut written = 0;

    while written < out_buf.len() {
        if cluster < FAT32_FIRST_DATA_CLUSTER || cluster >= FAT32_EOC { break; }
        if !walk.visit(cluster) { break; }

        // A crafted cluster that maps nowhere. Stop rather than invent a sector.
        let Some(first_sector) = cluster_first_sector(data_start, cluster, spc) else { break };

        // A contiguous run is one device read into `out_buf`. A short cluster or a break goes sector by sector.
        // One token taken before the read covers every install. A write in flight makes all of them refuse.
        let whole = ((out_buf.len() - written) / SECTOR_SIZE) as u32;
        if spc > 0 && whole >= spc && !cfg!(feature = "read-chain-sector-canary") {
            let mut run = spc;
            let mut next = fat32_next_cluster(v, cluster).ok();
            while let Some(n) = next {
                if n != cluster.wrapping_add(run / spc)
                    || n < FAT32_FIRST_DATA_CLUSTER || n >= FAT32_EOC
                    || run + spc > whole || run + spc > READ_RUN_MAX_SECTORS
                    || cluster_first_sector(data_start, n, spc) != first_sector.checked_add(run)
                    // Last: a visit is only taken by a cluster the run keeps.
                    || !walk.visit(n)
                {
                    break;
                }
                run += spc;
                next = fat32_next_cluster(v, n).ok();
            }
            let bytes = run as usize * SECTOR_SIZE;
            if read_run_cached(v, first_sector, run, &mut out_buf[written..written + bytes], true).is_err() {
                break;
            }
            written += bytes;
            match next {
                Some(n) => { cluster = n; continue; }
                None => break,
            }
        }

        for s in 0..spc {
            let remaining = out_buf.len() - written;
            if remaining == 0 { break; }
            let mut sec_buf = [0u8; SECTOR_SIZE];
            // `s < spc` and `cluster_first_sector` proved `first_sector + spc` fits.
            // A read error ends the read. Walking on copied nothing and kept going.
            if read_sector(v, first_sector + s, &mut sec_buf).is_err() {
                if cfg!(feature = "fat-walk-read-error-canary") { break; }
                return written;
            }
            let to_copy = remaining.min(SECTOR_SIZE);
            out_buf[written..written + to_copy].copy_from_slice(&sec_buf[..to_copy]);
            written += to_copy;
        }

        cluster = match fat32_next_cluster(v, cluster) {
            Ok(n) => n,
            Err(_) => break,
        };
    }

    written
}

#[inline]
pub fn fat32_lookup_root(name83: &[u8; 11]) -> Result<(u32, u32), ()> {
    fat32_lookup_root_on(&BOOT, name83)
}

/// `(start cluster, size)` of an 8.3 name in the root, or `Err` when it is not there.
pub fn fat32_lookup_root_on(v: &'static Vol, name83: &[u8; 11]) -> Result<(u32, u32), ()> {
    fat32_lookup_root_entry_on(v, name83).map(|e| (e.cluster, e.size))
}

/// Directory, 8.3 name, and the VFS key. The root is one directory among the rest.
#[derive(Clone, Copy)]
struct FName {
    dir: u32,
    name: [u8; 11],
    key: crate::vfs::InodeKey,
}

impl FName {
    /// `NotFound` when a directory is missing, `WrongType` when one is a file.
    fn of_key(v: &'static Vol, key: &crate::vfs::InodeKey) -> Result<FName, FsError> {
        let n = key.bytes.iter().position(|&b| b == 0).unwrap_or(crate::vfs::INODE_KEY_LEN);
        let (dir, last) = resolve_parent(v, &key.bytes[..n])?;
        let name = component_to_83(last).ok_or(FsError::InvalidArg)?;
        Ok(FName { dir, name, key: *key })
    }


    fn same(&self, other: &FName) -> bool {
        self.dir == other.dir && self.name == other.name
    }
}

/// Canonical path as 8.3 names joined by `/`, no leading slash. A path, not a cluster, so a renamed directory keeps it.
/// `None` when a component is not 8.3, there are more than `FAT32_MAX_PATH_DEPTH`, or it does not fit the key.
fn key_of_path(path: &[u8]) -> Option<crate::vfs::InodeKey> {
    let mut comps: [&[u8]; FAT32_MAX_PATH_DEPTH] = [&[]; FAT32_MAX_PATH_DEPTH];
    let n = split_path(path, &mut comps).ok()?;
    if n == 0 { return None; }
    let mut key = crate::vfs::ZEROED_KEY;
    let mut at = 0;
    for (i, c) in comps[..n].iter().enumerate() {
        let name83 = component_to_83(c)?;
        let mut text = [0u8; 13];
        let len = name83_to_path(&name83, &mut text);
        // The helper leads with `/`. The first component has none.
        let part = if i == 0 { &text[1..len] } else { &text[..len] };
        if at + part.len() >= crate::vfs::PATH_KEY_LEN { return None; }
        key.bytes[at..at + part.len()].copy_from_slice(part);
        at += part.len();
    }
    Some(key)
}

/// One directory entry, as `stat` reports it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RootEntry {
    pub cluster:  u32,
    pub size:     u32,
    pub attr:     u8,
    pub wrt_date: u16,
    pub wrt_time: u16,
    pub crt_date: u16,
    pub crt_time: u16,
    pub acc_date: u16,
}

#[inline]
pub fn fat32_lookup_root_entry(name83: &[u8; 11]) -> Result<RootEntry, ()> {
    fat32_lookup_root_entry_on(&BOOT, name83)
}

/// The whole entry, attributes and DOS stamps included.
pub fn fat32_lookup_root_entry_on(v: &'static Vol, name83: &[u8; 11]) -> Result<RootEntry, ()> {
    let root = v.fat32.lock().root_cluster;
    lookup_entry(v, root, name83).map_err(|_| ())
}

/// In directory `dir`.
fn lookup_entry(v: &'static Vol, dir: u32, name83: &[u8; 11]) -> Result<RootEntry, FsError> {
    // Stamped before the scan, so a write during it leaves the entry already stale.
    let gen = v.write_gen.load(core::sync::atomic::Ordering::Acquire);
    // Canary: the cache is blind to the directory, as it was when only the
    // root had files (a file of the same name below it is answered for).
    let cdir = if cfg!(feature = "dir-blind-dcache-canary") { 0 } else { dir };
    if let Some(e) = dcache_get(v, cdir, name83, gen) { return Ok(e); }
    let e = lookup_entry_scan(v, dir, name83)?;
    dcache_put(v, cdir, name83, gen, e);
    Ok(e)
}

// Good only while `write_gen` is what it was before the scan. Positive answers only.

const DCACHE_SLOTS: usize = 16;

#[derive(Clone, Copy)]
struct Dentry { gen: u32, dir: u32, name: [u8; 11], e: RootEntry }

const NO_DENTRY: Dentry = Dentry {
    gen: 0,
    dir: 0,
    name: [0u8; 11],
    e: RootEntry { cluster: 0, size: 0, attr: 0, wrt_date: 0, wrt_time: 0, crt_date: 0, crt_time: 0, acc_date: 0 },
};

#[inline]
fn dcache_slot(dir: u32, name: &[u8; 11]) -> usize {
    let mut h = dir;
    for &b in name { h = h.wrapping_mul(31).wrapping_add(b as u32); }
    (h as usize) % DCACHE_SLOTS
}

fn dcache_get(v: &'static Vol, dir: u32, name: &[u8; 11], gen: u32) -> Option<RootEntry> {
    let d = v.dcache.lock()[dcache_slot(dir, name)];
    let fresh = d.gen == gen || cfg!(feature = "dcache-stale-canary");
    (d.gen != 0 && fresh && d.dir == dir && d.name == *name).then_some(d.e)
}

fn dcache_put(v: &'static Vol, dir: u32, name: &[u8; 11], gen: u32, e: RootEntry) {
    v.dcache.lock()[dcache_slot(dir, name)] = Dentry { gen, dir, name: *name, e };
}

fn lookup_entry_scan(v: &'static Vol, dir: u32, name83: &[u8; 11]) -> Result<RootEntry, FsError> {
    if !v.fat32.lock().mounted { return Err(FsError::NotMounted); }

    let (spc, data_start, fat_sz32, data_clusters) = {
        let fv = v.fat32.lock();
        (fv.secs_per_clus, fv.data_start, fv.fat_sz32, fv.data_clusters)
    };
    let mut walk = ChainWalk::for_volume(fat_sz32, data_clusters);

    let mut cluster = dir;
    while cluster >= FAT32_FIRST_DATA_CLUSTER && cluster < FAT32_EOC {
        if !walk.visit(cluster) { return Err(FsError::Io); }

        let first_sector = cluster_first_sector(data_start, cluster, spc).ok_or(FsError::Io)?;

        for s in 0..spc {
            let mut sec_buf = [0u8; SECTOR_SIZE];
            // A swallowed read leaves a zero buffer, which is also the end marker. Propagate.
            // s < spc, and cluster_first_sector proved first_sector + spc fits.
            read_sector(v, first_sector + s, &mut sec_buf).map_err(|()| FsError::Io)?;

            for e in 0..DIRENTS_PER_SECTOR {
                let off = e * DIRENT_SIZE;
                let entry = unsafe {
                    &*(sec_buf[off..off + 32].as_ptr() as *const Fat32Dirent)
                };
                if entry.name[0] == 0x00 { return Err(FsError::NotFound); }
                if entry.name[0] == 0xE5 { continue; }
                if entry.attr == ATTR_LFN { continue; }
                if entry.attr & ATTR_VOLUME_ID != 0 { continue; }

                let mut ent_name = [0u8; 11];
                ent_name[..8].copy_from_slice(&entry.name);
                ent_name[8..11].copy_from_slice(&entry.ext);
                if &ent_name == name83 {
                    let cluster_hi = entry.fst_clus_hi as u32;
                    let cluster_lo = entry.fst_clus_lo as u32;
                    let file_cluster = (cluster_hi << 16) | cluster_lo;
                    return Ok(RootEntry {
                        cluster: file_cluster, size: entry.file_size, attr: entry.attr,
                        wrt_date: entry.wrt_date, wrt_time: entry.wrt_time,
                        crt_date: entry.crt_date, crt_time: entry.crt_time,
                        acc_date: entry.lst_acc_date,
                    });
                }
            }
        }

        cluster = fat32_next_cluster(v, cluster).map_err(|()| FsError::Io)?;
    }
    Err(FsError::NotFound)
}

#[inline]
pub fn fat32_mounted() -> bool {
    fat32_mounted_on(&BOOT)
}


pub fn fat32_mounted_on(v: &'static Vol) -> bool {
    v.fat32.lock().mounted
}

fn write_sector(v: &'static Vol, sector: u32, buf: &[u8; SECTOR_SIZE]) -> Result<(), ()> {
    write_sector_in(v, sector, buf, Holds::Structure)
}

/// A file's bytes.
fn write_data_sector(v: &'static Vol, sector: u32, buf: &[u8; SECTOR_SIZE]) -> Result<(), ()> {
    write_sector_in(v, sector, buf, Holds::Data)
}

/// Into the epoch after the current one, no barrier. Write-through answers `Uncached` and the sector goes out now.
fn write_sector_ahead(v: &'static Vol, sector: u32, buf: &[u8; SECTOR_SIZE]) -> Result<(), ()> {
    write_sector_in(v, sector, buf, Holds::StructureAhead)
}

#[derive(Clone, Copy)]
enum Holds { Structure, StructureAhead, Data }

fn write_sector_in(v: &'static Vol, sector: u32, buf: &[u8; SECTOR_SIZE], holds: Holds) -> Result<(), ()> {
    // A read-only volume takes no write, cached or not.
    if fat32_read_only_on(v) { return Err(()); }
    if v.knobs.writeback {
        loop {
            let r = match holds {
                Holds::Structure => v.sector_cache.lock().write_dirty(sector as u64, buf),
                Holds::StructureAhead => v.sector_cache.lock().write_dirty_ahead(sector as u64, buf),
                Holds::Data => v.sector_cache.lock().write_dirty_data(sector as u64, buf),
            };
            match r {
                crate::bcache::Dirty::Done { first } => {
                    if first {
                        v.wb_dirty_since.store(wb_now_ms(), core::sync::atomic::Ordering::Relaxed);
                    }
                    write_gen_bump(v);
                    let (dirty, lines) = fat32_writeback_dirty_on(v);
                    if wb_over_watermark(dirty, lines) { wb_wake(); }
                    return Ok(());
                }
                crate::bcache::Dirty::NeedWriteback(epoch) => {
                    let claim = wb_claim(v);
                    if wb_write_back(v, &claim, epoch, false).is_err() {
                        write_gen_bump(v);
                        return Err(());
                    }
                }
                crate::bcache::Dirty::Uncached => break,
            }
        }
    }
    write_sector_device(v, sector, buf)
}

/// Straight to the device. The line, if present, is updated. For the clean/dirty flag, which must not ride an earlier epoch's bytes.
fn write_sector_direct(v: &'static Vol, sector: u32, buf: &[u8; SECTOR_SIZE]) -> Result<(), ()> {
    if fat32_read_only_on(v) { return Err(()); }
    write_sector_device(v, sector, buf)
}

/// Whole sectors from `first`. How many were taken: a failed device command counts as none, whatever it left there.
fn write_sectors(v: &'static Vol, first: u32, buf: &[u8]) -> u32 {
    let n = (buf.len() / SECTOR_SIZE) as u32;
    if n > 1 && !wb_active(v) {
        return if !fat32_read_only_on(v) && write_sector_device(v, first, buf).is_ok() { n } else { 0 };
    }
    // The cache holds sectors, and its write-back makes the runs.
    for k in 0..n {
        let Some(one) = buf[k as usize * SECTOR_SIZE..].first_chunk() else { return k };
        if write_data_sector(v, first + k, one).is_err() { return k; }
    }
    n
}

/// Whole sectors in one device command.
fn write_sector_device(v: &'static Vol, sector: u32, buf: &[u8]) -> Result<(), ()> {
    // Quiet: this path updates the cache itself.
    // Gate canary only: the bump BEFORE the bytes land (the class of order
    // the comment below rules out).
    if cfg!(feature = "write-gen-early-canary") { write_gen_bump(v); }
    pi_io_probe();
    let r = v.dev().write_quiet(dev_lba(v, sector as u64), (buf.len() / SECTOR_SIZE) as u32, buf);
    if r.is_ok() { v.given_up.written(sector as u64, (buf.len() / SECTOR_SIZE) as u32); }
    for (k, one) in buf.chunks_exact(SECTOR_SIZE).enumerate() {
        let line = sector as u64 + k as u64;
        if r.is_err() {
            // What the device holds now is unknown; the old line must not answer.
            v.sector_cache.lock().invalidate(line);
        } else if !cfg!(feature = "fatcache-writethrough-canary") {
            // Present lines only. A miss installs nothing.
            v.sector_cache.lock().update_if_present(line, one);
        }
    }
    // After the line is current. Bumped before it, a reader can stamp the old bytes with the new generation.
    if !cfg!(feature = "write-gen-early-canary") {
        write_gen_bump(v);
    }
    if r.is_err() { return Err(()); }
    Ok(())
}

/// Write `cluster`'s entry in every FAT copy. The upper 4 bits stay. Claims the sector. Never call it while holding a claim, but by [`data_run_claim`].
fn fat32_write_fat_entry(v: &'static Vol, cluster: u32, value: u32) -> Result<(), ()> {
    let _claim = fat_sector_claim(v, cluster / FAT32_ENTRIES_PER_SECTOR);
    fat32_write_fat_entry_claimed(v, cluster, value)
}

/// Caller already holds the claim on `cluster`'s FAT sector. Without it this is the lost update.
fn fat32_write_fat_entry_claimed(v: &'static Vol, cluster: u32, value: u32) -> Result<(), ()> {
    write_fat_entries_claimed(v, cluster, 1, |_| value)
}

/// The entries of clusters `first..first + n`, all in the claimed FAT sector, in one write of each copy.
fn write_fat_entries_claimed(v: &'static Vol, first: u32, n: u32, value: impl Fn(u32) -> u32) -> Result<(), ()> {
    let (fat_start, fat_sz32, num_fats, data_clusters) = {
        let fv = v.fat32.lock();
        (fv.fat_start, fv.fat_sz32, fv.num_fats, fv.data_clusters)
    };

    // An unbounded `first` is a 4-byte write in every FAT copy. The journal feeds a cluster number in here, and it is attacker-writable. Clusters 0 and 1 hold the media descriptor and the dirty flags.
    if fat_sz32 == 0 { return Err(()); }
    let end = first.checked_add(n).ok_or(())?;
    if n == 0 || first < FAT32_FIRST_DATA_CLUSTER || end > chain_walk_limit(fat_sz32, data_clusters) {
        return Err(());
    }
    let fat_sector_off = first / FAT32_ENTRIES_PER_SECTOR;
    if (end - 1) / FAT32_ENTRIES_PER_SECTOR != fat_sector_off { return Err(()); }

    let mut buf = [0u8; SECTOR_SIZE];
    read_sector(v, fat_start.checked_add(fat_sector_off).ok_or(())?, &mut buf)?;
    for cluster in first..end {
        // Upper nibble stays (FAT32 spec).
        let keep = fat_entry_in(&buf, cluster) & 0xF000_0000;
        let at = (cluster % FAT32_ENTRIES_PER_SECTOR) as usize * 4;
        buf[at..at + 4].copy_from_slice(&(keep | (value(cluster) & 0x0FFF_FFFF)).to_le_bytes());
    }

    // Before the first write. The count is stale even if a later copy is not written.
    free_count_invalidate(v);

    // Both come from the BPB. Checked, so a bogus geometry errors instead of wrapping.
    let copies = num_fats.max(1) as u32;
    for i in 0..copies {
        let sec = i
            .checked_mul(fat_sz32)
            .and_then(|off| fat_start.checked_add(off))
            .and_then(|base| base.checked_add(fat_sector_off))
            .ok_or(())?;
        write_sector(v, sec, &buf)?;
    }
    // Again after. A scan that read the sector before the write must not keep its generation.
    free_count_invalidate(v);
    Ok(())
}

/// `cluster`'s whole entry in its FAT sector.
fn fat_entry_in(buf: &[u8; SECTOR_SIZE], cluster: u32) -> u32 {
    let at = (cluster % FAT32_ENTRIES_PER_SECTOR) as usize * 4;
    u32::from_le_bytes([buf[at], buf[at + 1], buf[at + 2], buf[at + 3]])
}

#[inline]
pub fn fat32_alloc_cluster() -> Result<u32, ()> {
    fat32_alloc_cluster_on(&BOOT)
}

/// A free entry (0), marked end-of-chain. The scan holds nothing. The candidate is re-read under its sector claim and marked there.
pub fn fat32_alloc_cluster_on(v: &'static Vol) -> Result<u32, ()> {
    #[cfg(any(feature = "fat-mutate-spin-canary", feature = "fat-mutate-pi-canary"))]
    let _canary = FAT_MUTATE_CANARY.lock();
    alloc_run(v, 1).map(|(cluster, _)| cluster)
}

/// Up to `want` neighbouring clusters, marked as one chain that ends: `(first, how many)`. At least one.
fn alloc_run(v: &'static Vol, want: u32) -> Result<(u32, u32), ()> {
    if fat32_read_only_on(v) { return Err(()); }
    match alloc_scan(v, want) {
        Ok(c) => Ok(c),
        // Held chains come back on a flush. Scan once more.
        // Not in the FAT_MUTATE canary builds, whose caller may hold the
        // lock the flush's frees would take.
        Err(()) if fat32_held_clusters_on(v) > 0
            && !cfg!(any(feature = "fat-mutate-spin-canary", feature = "fat-mutate-pi-canary"))
            && device_flush(v).is_ok() => alloc_scan(v, want),
        Err(()) => Err(()),
    }
}

fn alloc_scan(v: &'static Vol, want: u32) -> Result<(u32, u32), ()> {
    // In-range numbers sort below out-of-range ones, and the mark refuses `>= chain_walk_limit`, so an out-of-range free entry is never handed out.
    let (fat_start, fat_sz32, root_cluster, data_clusters) = {
        let fv = v.fat32.lock();
        (fv.fat_start, fv.fat_sz32, fv.root_cluster, fv.data_clusters)
    };
    if fat_sz32 == 0 { return Err(()); }
    // Past the data region the last FAT sector reads free. A mid-FAT start would reach those before it wraps, so they are skipped.
    let last_valid = data_clusters.saturating_add(FAT32_FIRST_DATA_CLUSTER);

    // Start where the last allocation found room, then wrap. Same order, so the same full-disk answer.
    let hint = if cfg!(feature = "alloc-hint-canary") {
        0
    } else {
        v.alloc_hint.load(core::sync::atomic::Ordering::Relaxed).min(fat_sz32 - 1)
    };
    for k in 0..fat_sz32 {
        let sec_idx = (hint + k) % fat_sz32;
        let mut buf = [0u8; SECTOR_SIZE];
        // Saturating would rescan the last sector and return a cluster that is not the entry read.
        let sec = match fat_start.checked_add(sec_idx) { Some(v) => v, None => return Err(()) };
        if read_sector(v, sec, &mut buf).is_err() { return Err(()); }
        match free_run_in_fat_sector(&buf, sec_idx, root_cluster, 1)? {
            Some((c, _)) if c < last_valid => {}
            _ => continue,
        }
        // Re-read under the claim. Every write of this sector happens there.
        let _claim = fat_sector_claim(v, sec_idx);
        if read_sector(v, sec, &mut buf).is_err() { return Err(()); }
        let (first, n) = match free_run_in_fat_sector(&buf, sec_idx, root_cluster, want)? {
            Some((c, n)) if c < last_valid => (c, n.min(last_valid - c)),
            _ => continue, // another updater took them: scan on
        };
        let last = first + n - 1;
        // A failed mark can leave copy 0 allocated and a mirror not. Copy 0 is what scans read, so put the entries back to free.
        if write_fat_entries_claimed(v, first, n, |c| if c == last { FAT32_END_OF_CHAIN } else { c + 1 }).is_err() {
            leak_on_err(v, write_fat_entries_claimed(v, first, n, |_| 0));
            return Err(());
        }
        v.alloc_hint.store(sec_idx, core::sync::atomic::Ordering::Relaxed);
        return Ok((first, n));
    }
    Err(()) // Disk full
}

/// The first free entry and how many follow it free, up to `want`, skipping clusters 0 and 1 and the root. `Err` on cluster-number overflow.
fn free_run_in_fat_sector(
    buf: &[u8; SECTOR_SIZE],
    sec_idx: u32,
    root_cluster: u32,
    want: u32,
) -> Result<Option<(u32, u32)>, ()> {
    let base = sec_idx.checked_mul(FAT32_ENTRIES_PER_SECTOR).ok_or(())?;
    let end = base.checked_add(FAT32_ENTRIES_PER_SECTOR).ok_or(())?;
    // The root is in use whatever the FAT says. Handing it out overlays it.
    let free = |c: u32| {
        c >= FAT32_FIRST_DATA_CLUSTER && c != root_cluster && fat_entry_in(buf, c) & 0x0FFF_FFFF == 0
    };
    let Some(first) = (base..end).find(|&c| free(c)) else { return Ok(None) };
    let n = (first..end).take(want.max(1) as usize).take_while(|&c| free(c)).count();
    Ok(Some((first, n as u32)))
}

/// Bytes of zeros a swap file grows by per write.
const SWAP_ZERO_CHUNK: usize = 4096;

/// `0 < new_size < e.size`. The size, then the new end of chain, then the tail, each durable before the next. A cut leaves a tail past
/// the size or leaks it, never a size over a shorter chain. The claim is held and `e` was read under it.
fn fat32_trim_file(v: &'static Vol, f: &FName, e: RootEntry, new_size: u32) -> Result<(), crate::vfs::FsErr> {
    use crate::vfs::FsErr;
    debug_assert!(mutation_held(v));
    let bpc = v.fat32.lock().bytes_per_clus.max(1);
    let keep = new_size.div_ceil(bpc).max(1);
    let last = chain_nth(v, e.cluster, keep - 1).map_err(fs_err)?;
    let tail = fat32_next_cluster(v, last).map_err(|()| FsErr::Io)?;
    let (sector, off) = find_dirent_location(v, f.dir, &f.name).map_err(|()| FsErr::Io)?;
    // A handle knows the old size, and would put it back over the shorter chain.
    invalidate_handles(v, sector, off);
    dirent_clus_size_in(v, sector, off, e.cluster, new_size, false).map_err(|()| FsErr::Io)?;
    if tail < FAT32_FIRST_DATA_CLUSTER || tail >= FAT32_EOC { return Ok(()); }
    journal_barrier_or_unsupported(v).map_err(|()| FsErr::Io)?;
    let ended = fat32_write_fat_entry(v, last, FAT32_END_OF_CHAIN);
    leak_on_err(v, ended);
    ended.map_err(|()| FsErr::Io)?;
    free_dropped(v, tail, e.size.div_ceil(bpc).saturating_sub(keep).max(1).saturating_mul(bpc))
}

/// The chain of `size` bytes from `first`, which the last write took off its name: freed once that write is durable, else leaked.
fn free_dropped(v: &'static Vol, first: u32, size: u32) -> Result<(), crate::vfs::FsErr> {
    if first < FAT32_FIRST_DATA_CLUSTER { return Ok(()); }
    if defer_frees(v) { return defer_free(v, first, size).map_err(fs_err); }
    let ordered = journal_barrier_or_unsupported(v);
    leak_on_err(v, ordered);
    if ordered.is_ok() { free_or_leak(v, first); }
    ordered.map_err(|()| crate::vfs::FsErr::Io)
}

/// The old chain of an operation [`journaled`] finished. Its barrier made the entry and the clear durable in write-through.
fn free_journaled(v: &'static Vol, first: u32, size: u32) {
    if wb_active(v) {
        let _ = free_dropped(v, first, size);
    } else if first >= FAT32_FIRST_DATA_CLUSTER {
        free_or_leak(v, first);
    }
}

#[inline]
pub fn fat32_free_chain(start: u32) -> Result<(), ()> {
    fat32_free_chain_on(&BOOT, start)
}

/// Free the chain at `start`, head first. `Err` stops at the cluster it could not free: that one still links the rest, which stays allocated.
pub fn fat32_free_chain_on(v: &'static Vol, start: u32) -> Result<(), ()> {
    #[cfg(any(feature = "fat-mutate-spin-canary", feature = "fat-mutate-pi-canary"))]
    let _canary = FAT_MUTATE_CANARY.lock();
    free_chain_unlocked(v, start)
}

/// [`fat32_free_chain`] without the canaries' old lock: the release of held
/// chains runs inside an allocation that a canary build may call with that
/// lock held.
fn free_chain_unlocked(v: &'static Vol, start: u32) -> Result<(), ()> {
    // `next` is read before the cluster is freed, so a cluster taken the instant it is free is not followed.
    let (fat_sz32, data_clusters) = { let fv = v.fat32.lock(); (fv.fat_sz32, fv.data_clusters) };
    // An out-of-range cluster is rejected, so a cycle would not end on its own.
    let mut walk = ChainWalk::for_volume(fat_sz32, data_clusters);

    let mut cluster = start;
    while cluster >= FAT32_FIRST_DATA_CLUSTER && cluster < FAT32_EOC {
        if !walk.visit(cluster) { break; }
        let next = fat32_next_cluster(v, cluster)?;
        // A bad cluster links nothing: its mark stays, and what followed it is lost.
        if next == FAT32_BAD { return Err(()); }
        fat32_write_fat_entry(v, cluster, freed_entry(v, cluster))?;
        cluster = next;
    }
    Ok(())
}

/// A free whose failure leaks what is left of a chain nothing names. The volume is then not marked clean, so the next mount's check reclaims it.
/// A read-only volume gave nothing out, so what it refuses loses nothing. Nor does a write-through one to a caller it refuses.
fn leak_on_err(v: &'static Vol, freed: Result<(), ()>) {
    if freed.is_err() && !fat32_read_only_on(v) && (wb_active(v) || !v.dev().refused()) {
        v.lost.store(true, core::sync::atomic::Ordering::Relaxed);
    }
}

/// The end of a handle whose chain and size may be in no entry.
fn entry_on_err(v: &'static Vol, written: Result<(), ()>) {
    if written.is_err() && !fat32_read_only_on(v) {
        v.unwritten.store(true, core::sync::atomic::Ordering::Relaxed);
    }
    leak_on_err(v, written);
}

fn free_or_leak(v: &'static Vol, start: u32) {
    leak_on_err(v, fat32_free_chain_on(v, start));
}

/// After an insert of `name83` failed: the entry may have landed all the same, and then its chain stays.
fn free_unnamed(v: &'static Vol, dir: u32, name83: &[u8; 11], first: u32) {
    let unnamed = match lookup_entry(v, dir, name83) {
        Ok(e) => e.cluster != first,
        Err(e) => e == FsError::NotFound,
    };
    leak_on_err(v, if unnamed { fat32_free_chain_on(v, first) } else { Err(()) });
}

// A chain taken from its name stays allocated until the epoch that stopped naming it is durable, then freed into the next epoch.
// A cut leaks it. A journaled replacement holds its chain until the record is cleared, because a replay names the entry anew.
// The list is RAM. A mount, an unmount, or another writer of the medium drops it, and the chains leak.

/// First cluster (0 = empty), cluster count for statfs, and the epoch whose flush releases it.
#[derive(Copy, Clone)]
struct HeldChain { first: u32, clusters: u32, epoch: u64 }

const HELD_SLOTS: usize = azos_limits::FS_DEFERRED_FREE_SLOTS;

/// Write-back with `FS_DEFERRED_FREE`. Write-through flushes at every barrier.
fn defer_frees(v: &'static Vol) -> bool {
    azos_limits::FS_DEFERRED_FREE && wb_active(v)
}

#[inline]
pub fn fat32_held_clusters() -> u32 {
    fat32_held_clusters_on(&BOOT)
}

/// Clusters held for a later free (statfs counts them free).
pub fn fat32_held_clusters_on(v: &'static Vol) -> u32 {
    v.held_clusters.load(core::sync::atomic::Ordering::Relaxed)
}

/// After the write that stops naming the chain. A full list closes the epoch, then frees into the next. `Err` leaks the chain, and the volume is not marked clean.
fn defer_free(v: &'static Vol, first: u32, size: u32) -> Result<(), FsError> {
    let r = hold_or_free(v, first, size);
    if r.is_err() { v.lost.store(true, core::sync::atomic::Ordering::Relaxed); }
    r
}

fn hold_or_free(v: &'static Vol, first: u32, size: u32) -> Result<(), FsError> {
    if first < FAT32_FIRST_DATA_CLUSTER { return Ok(()); }
    if cfg!(feature = "deferred-free-canary") {
        // Canary: the chain is freed at once, in the unlinking write's own
        // epoch, and the allocator may reuse it there.
        free_or_leak(v, first);
        return Ok(());
    }
    let bpc = v.fat32.lock().bytes_per_clus.max(1);
    let clusters = size.div_ceil(bpc).max(1);
    // An entry written ahead lives in the top epoch. The chain is held until that epoch is durable.
    let epoch = v.sector_cache.lock().top_epoch();
    {
        let mut h = v.held.lock();
        if let Some(s) = h.iter_mut().find(|s| s.first == 0) {
            *s = HeldChain { first, clusters, epoch };
            v.held_clusters.fetch_add(clusters, core::sync::atomic::Ordering::Relaxed);
            return Ok(());
        }
    }
    // Every slot is taken. Close the epochs and free this chain and every held one into the next.
    // One barrier then serves `FS_DEFERRED_FREE_SLOTS` more holds.
    if wb_active(v) && !cfg!(feature = "fw-free-one-held-canary") {
        // Through `barrier_closing`, like every other barrier, so the
        // `wb-barrier-flushes-canary` build flushes here too.
        let top = barrier_closing(v)?;
        free_or_leak(v, first);
        release_held(v, top, false);
        return Ok(());
    }
    match order_barrier(v) {
        // The unlinking write is durable, so the chain can be discarded before it is freed.
        Ok(()) => {
            free_chain_discarding(v, first);
            return Ok(());
        }
        // No flush means nothing durable to discard behind.
        Err(FsError::Unsupported) => {}
        Err(e) => return Err(e),
    }
    free_or_leak(v, first);
    Ok(())
}

/// Chains whose epoch is `<= upto`. Discarded while still allocated, so the discard cannot erase a name or a new file, and only when
/// those epochs are `durable`: until then the medium's names still reach the chains. How many.
fn release_held(v: &'static Vol, upto: u64, durable: bool) -> usize {
    let mut n = 0;
    let discarding = durable && discard_enabled(v);
    let batched = discarding && azos_limits::BLK_DISCARD_BATCHED;
    let mut waiting = [0u32; HELD_SLOTS];
    let mut held = 0;
    let mut batch = DiscardBatch::new();
    loop {
        let first = {
            let mut h = v.held.lock();
            match h.iter_mut().find(|s| s.first != 0 && s.epoch <= upto) {
                Some(s) => {
                    v.held_clusters.fetch_sub(s.clusters, core::sync::atomic::Ordering::Relaxed);
                    s.epoch = RELEASING;
                    s.first
                }
                None => break,
            }
        };
        n += 1;
        if discarding {
            chain_runs(v, first, &mut batch);
            if batched {
                waiting[held] = first;
                held += 1;
                continue;
            }
            batch.issue(v);
        }
        release_one(v, first);
    }
    if held != 0 {
        batch.issue(v);
        for &first in &waiting[..held] {
            release_one(v, first);
        }
    }
    n
}

/// The option is on and the device has not refused.
fn discard_enabled(v: &'static Vol) -> bool {
    v.dev().discard_supported() && !v.discard_off.load(core::sync::atomic::Ordering::Relaxed)
}

/// Up to `FS_DISCARD_RUNS` runs. A full batch is issued, so gathering never fails.
struct DiscardBatch {
    runs: [(u64, u32); azos_limits::FS_DISCARD_RUNS as usize],
    n: usize,
}

impl DiscardBatch {
    const fn new() -> Self {
        DiscardBatch { runs: [(0, 0); azos_limits::FS_DISCARD_RUNS as usize], n: 0 }
    }

    /// `sectors` from volume sector `first`. Adjacent runs merge.
    fn add(&mut self, v: &'static Vol, first: u64, sectors: u32) {
        let lba = dev_lba(v, first);
        for r in &mut self.runs[..self.n] {
            if r.0 + r.1 as u64 == lba {
                r.1 = r.1.saturating_add(sectors);
                return;
            }
            if lba + sectors as u64 == r.0 {
                *r = (lba, r.1.saturating_add(sectors));
                return;
            }
        }
        if self.n == self.runs.len() {
            self.issue(v);
        }
        self.runs[self.n] = (lba, sectors);
        self.n += 1;
    }

    /// A refusal switches discard off for this mount. A failure is dropped. The clusters are freed either way.
    fn issue(&mut self, v: &'static Vol) {
        if self.n == 0 {
            return;
        }
        match v.dev().discard(&self.runs[..self.n]) {
            Ok(()) | Err(DiscardError::Io) => {}
            Err(DiscardError::Unsupported) => {
                v.discard_off.store(true, core::sync::atomic::Ordering::Relaxed);
            }
        }
        self.n = 0;
    }
}

/// Contiguous clusters, while the chain is still allocated. Same cycle guard as the free.
fn chain_runs(v: &'static Vol, start: u32, batch: &mut DiscardBatch) {
    let (fat_sz32, data_clusters, spc, data_start) = {
        let fv = v.fat32.lock();
        (fv.fat_sz32, fv.data_clusters, fv.secs_per_clus, fv.data_start)
    };
    let mut walk = ChainWalk::for_volume(fat_sz32, data_clusters);

    let (mut first, mut len) = (0u32, 0u32);
    let mut cluster = start;
    let mut put = |first: u32, len: u32| {
        if len != 0 {
            if let Some(sec) = cluster_first_sector(data_start, first, spc) {
                batch.add(v, sec as u64, len.saturating_mul(spc));
            }
        }
    };
    while cluster >= FAT32_FIRST_DATA_CLUSTER && cluster < FAT32_EOC {
        if !walk.visit(cluster) { break; }
        if len != 0 && cluster == first + len {
            len += 1;
        } else {
            put(first, len);
            (first, len) = (cluster, 1);
        }
        cluster = fat32_next_cluster(v, cluster).unwrap_or(FAT32_EOC);
    }
    put(first, len);
}

/// Discard, then free. The unlinking write is already durable.
fn free_chain_discarding(v: &'static Vol, start: u32) {
    if discard_enabled(v) {
        let mut batch = DiscardBatch::new();
        chain_runs(v, start, &mut batch);
        batch.issue(v);
    }
    free_or_leak(v, start);
}

/// Forget every held chain. They leak. The medium may no longer be this one.
fn held_reset(v: &'static Vol) {
    let mut h = v.held.lock();
    for s in h.iter_mut() { *s = HeldChain { first: 0, clusters: 0, epoch: 0 }; }
    if v.held_clusters.swap(0, core::sync::atomic::Ordering::Relaxed) != 0 {
        v.lost.store(true, core::sync::atomic::Ordering::Relaxed);
    }

    v.discard_off.store(false, core::sync::atomic::Ordering::Relaxed);
}

/// `data` into `cluster`, the last sector zero-padded.
fn fat32_write_cluster(v: &'static Vol, cluster: u32, data: &[u8]) -> Result<(), ()> {
    let (spc, data_start) = {
        let fv = v.fat32.lock();
        (fv.secs_per_clus, fv.data_start)
    };
    let first_sector = cluster_first_sector(data_start, cluster, spc).ok_or(())?;
    let mut written = 0usize;
    for s in 0..spc {
        let mut sec_buf = [0u8; SECTOR_SIZE];
        let remaining = data.len().saturating_sub(written);
        let to_copy   = remaining.min(SECTOR_SIZE);
        if to_copy > 0 {
            sec_buf[..to_copy].copy_from_slice(&data[written..written + to_copy]);
        }
        // s < spc, and cluster_first_sector proved first_sector + spc fits.
        write_data_sector(v, first_sector + s, &sec_buf)?;
        written += to_copy;
        if written >= data.len() { break; }
    }
    Ok(())
}

/// The next existing slot must be an end marker. Walkers stop at the first one, so the byte after a consumed marker becomes reachable.
/// Never allocates. A full directory must not grow from this.
fn propagate_end_marker(
    v: &'static Vol, cluster: u32,
    sector_in_cluster: u32,
    cur_sector: u32,
    entry_idx: usize,
    entries_per_sector: usize,
    spc: u32,
    data_start: u32,
    cur_buf: &mut [u8; SECTOR_SIZE],
) -> Result<(), ()> {
    if entry_idx + 1 < entries_per_sector {
        // Same sector. The caller writes `cur_buf` back.
        cur_buf[(entry_idx + 1) * DIRENT_SIZE + DIRENT_OFF_NAME] = DIRENT_MARK_END;
        return Ok(());
    }
    // `cur_sector + 1` fits. `cluster_first_sector` proved `first_sector + spc` does. A chain that ends here is already terminated.
    let next_sector = if sector_in_cluster + 1 < spc {
        Some(cur_sector + 1)
    } else {
        match fat32_next_cluster(v, cluster) {
            Ok(next_cluster)
                if next_cluster >= FAT32_FIRST_DATA_CLUSTER && next_cluster < FAT32_EOC =>
            {
                cluster_first_sector(data_start, next_cluster, spc)
            }
            _ => None,
        }
    };
    if let Some(sec) = next_sector {
        let mut buf = [0u8; SECTOR_SIZE];
        read_sector(v, sec, &mut buf)?;
        buf[DIRENT_OFF_NAME] = DIRENT_MARK_END;
        write_sector(v, sec, &buf)?;
    }
    Ok(())
}

/// PENDING, barrier, mark deleted, barrier, COMMITTED, clear, then the chain.
fn unlink_at(v: &'static Vol, f: &FName) -> Result<(), ()> {
    // Before, so no page is written back for nothing. After, for a page dirtied in between.
    cache_forget(v, &f.key);
    let r = {
        let _raw = v.raw.one(v.fs, &f.key);
        let gone = {
            let _m = mutation_claim(v);
            // The caller looked before it waited: the name can be a directory's by now, whose entries would go with its chain.
            match lookup_entry(v, f.dir, &f.name) {
                Ok(e) if e.attr & ATTR_DIRECTORY != 0 => Err(()),
                _ => unlink_inner(v, f.dir, &f.name),
            }
        };
        gone.map(|cluster| {
            if cluster >= FAT32_FIRST_DATA_CLUSTER && !cfg!(feature = "fat-unlink-no-free-canary") { free_or_leak(v, cluster); }
        })
    };
    cache_forget(v, &f.key);
    r
}

/// First cluster the entry held. The claim is held.
fn unlink_inner(v: &'static Vol, dir: u32, name83: &[u8; 11]) -> Result<u32, ()> {
    debug_assert!(mutation_held(v));
    let (spc, data_start, fat_sz32, data_clusters) = {
        let fv = v.fat32.lock();
        (fv.secs_per_clus, fv.data_start, fv.fat_sz32, fv.data_clusters)
    };
    let mut walk = ChainWalk::for_volume(fat_sz32, data_clusters);

    let mut cluster = dir;
    while cluster >= FAT32_FIRST_DATA_CLUSTER && cluster < FAT32_EOC {
        if !walk.visit(cluster) { return Err(()); }
        let first_sector = match cluster_first_sector(data_start, cluster, spc) {
            Some(v) => v,
            None => return Err(()),
        };
        for s in 0..spc {
            let mut sec_buf = [0u8; SECTOR_SIZE];
            // s < spc, and cluster_first_sector proved first_sector + spc fits.
            // A read error ends the walk. The name may be in the sector it could not read.
            if read_sector(v, first_sector + s, &mut sec_buf).is_err() {
                if cfg!(feature = "fat-walk-read-error-canary") { continue; }
                return Err(());
            }
            for e in 0..DIRENTS_PER_SECTOR {
                let off = e * DIRENT_SIZE;
                if sec_buf[off] == 0x00 { return Err(()); }  // End of directory
                if sec_buf[off] == 0xE5 { continue; }         // Already deleted
                let attr = sec_buf[off + 11];
                if attr == ATTR_LFN { continue; }
                if attr & ATTR_VOLUME_ID != 0 { continue; }
                let mut ent_name = [0u8; 11];
                ent_name[..8].copy_from_slice(&sec_buf[off..off + 8]);
                ent_name[8..11].copy_from_slice(&sec_buf[off + 8..off + 11]);
                if &ent_name == name83 {
                    let sector_num = first_sector + s;
                    let cluster_of = (u32::from(u16::from_le_bytes([
                        sec_buf[off + DIRENT_OFF_FST_CLUS_HI],
                        sec_buf[off + DIRENT_OFF_FST_CLUS_HI + 1],
                    ])) << 16) | u32::from(u16::from_le_bytes([
                        sec_buf[off + DIRENT_OFF_FST_CLUS_LO],
                        sec_buf[off + DIRENT_OFF_FST_CLUS_LO + 1],
                    ]));
                    let journal = JournalEntry {
                        magic: JOURNAL_MAGIC,
                        state: JOURNAL_PENDING,
                        op_type: JOURNAL_OP_UNLINK,
                        _pad: [0; 2],
                        cluster: 0,
                        fat_value: 0,
                        dir_sector: sector_num,
                        dir_offset: off as u16,
                        size: 0,
                        _reserved: [0; JOURNAL_RESERVED_SIZE],
                    };
                    sec_buf[off] = DIRENT_MARK_DELETED;
                    return journaled(v, &journal, || {
                        invalidate_handles(v, sector_num, off as u16);
                        write_sector(v, sector_num, &sec_buf)
                    }).map(|()| cluster_of);
                }
            }
        }
        cluster = fat32_next_cluster(v, cluster).unwrap_or(FAT32_EOC);
    }
    Err(())
}

/// Rename, replacing a file. One `JOURNAL_OP_RENAME`: a cut leaves one name on the chain, and the destination is the old file or the new one, whole.
/// A new name is an in-place rewrite of the 8.3 bytes. Across directories, a free name is first an empty entry. A directory is not moved across directories. Durability waits for fsync or sync.
fn rename_at(v: &'static Vol, from: &FName, to: &FName, replace: bool) -> Result<(), crate::vfs::FsErr> {
    // A directory's children are keyed by path, so the whole cache is flushed and dropped.
    let is_dir = fat32_lookup_dir_entry(v, from).is_some_and(|e| e.attr & ATTR_DIRECTORY != 0);
    if is_dir {
        crate::vfs::page_cache_flush_fs(v.fs)?;
    }
    // The source's cached bytes land before the name moves.
    crate::vfs::page_cache_flush_file(v.fs, &from.key)?;
    if replace { cache_forget(v, &to.key); }
    let r = {
        let _raw = v.raw.all();
        let _m = mutation_claim(v);
        // Under the claim every create takes, so no name appears between the look and the rename.
        if !replace && lookup_entry(v, to.dir, &to.name).is_ok() && !cfg!(feature = "rename-noreplace-canary") {
            Err(crate::vfs::FsErr::Exists)
        } else {
            rename_inner(v, from, to)
        }
    };
    cache_forget(v, &from.key);
    if is_dir {
        crate::vfs::page_cache_drop(v.fs, None, 0);
    }
    r
}

/// The entry `f` names, if it exists.
fn fat32_lookup_dir_entry(v: &'static Vol, f: &FName) -> Option<RootEntry> {
    lookup_entry(v, f.dir, &f.name).ok()
}

fn rename_inner(v: &'static Vol, from: &FName, to: &FName) -> Result<(), crate::vfs::FsErr> {
    use crate::vfs::FsErr;
    debug_assert!(mutation_held(v));
    // `Err(())` is `Io`. Refusals are decided before anything is written.
    macro_rules! io { ($e:expr) => { $e.map_err(|_| FsErr::Io)? }; }

    if from.same(to) { return Ok(()); }
    let (old_name83, new_name83) = (&from.name, &to.name);
    let src = lookup_entry(v, from.dir, old_name83).map_err(fs_err)?;
    let (src_cluster, src_size) = (src.cluster, src.size);
    let src_is_dir = src.attr & ATTR_DIRECTORY != 0;
    let mut dest = match lookup_entry(v, to.dir, new_name83) {
        Ok(d) => Some(d),
        Err(FsError::NotFound) => None,
        Err(_) if cfg!(feature = "fat-dir-error-empty-canary") => None,
        Err(e) => return Err(fs_err(e)),
    };
    if let Some(d) = &dest {
        let dest_is_dir = d.attr & ATTR_DIRECTORY != 0;
        // A directory is never the target. The overwrite arm would free its contents.
        if dest_is_dir && !src_is_dir { return Err(FsErr::IsDir); }
        if src_is_dir { return Err(FsErr::Exists); }
    }
    let across = from.dir != to.dir;
    if src_is_dir && across { return Err(FsErr::Unsupported); }
    let (src_sector, src_offset) = io!(find_dirent_location(v, from.dir, old_name83));
    let mut placed = None;
    if dest.is_none() && across {
        // An empty entry takes the free name. The record below is then a rename whose old chain is nothing to free.
        if cfg!(feature = "rename-across-unjournaled-canary") {
            // Canary: the chain is named in the target, then the source is
            // deleted, as two unrelated writes: a cut between them leaves
            // both names on one chain.
            io!(dir_insert(v, to.dir, new_name83, src_cluster, src_size, src.attr));
            io!(unlink_inner(v, from.dir, old_name83));
            return Ok(());
        }
        placed = Some(io!(dir_insert(v, to.dir, new_name83, 0, 0, src.attr)));
        dest = Some(RootEntry { cluster: 0, size: 0, ..src });
    }

    match dest {
        Some(d) => {
            let r = rename_over(v, from, to, (&src, src_sector, src_offset), &d);
            if let (Err(_), Some((sector, off))) = (&r, placed) { remove_slot(v, sector, off); }
            return r;
        }
        None => {
            // Eleven bytes of one sector. A cut leaves the old name or the new one.
            let mut sec_buf = [0u8; SECTOR_SIZE];
            io!(read_sector(v, src_sector, &mut sec_buf));
            let o = src_offset as usize;
            if sec_buf[o..o + 11] != *old_name83 { return Err(FsErr::Io); }
            invalidate_handles_under(v, &from.key);
            sec_buf[o..o + 11].copy_from_slice(new_name83);
            io!(write_sector(v, src_sector, &sec_buf));
        }
    }
    Ok(())
}

/// `src` over the file or the empty entry `d`. One record covers the new chain and the source delete.
fn rename_over(
    v: &'static Vol, from: &FName, to: &FName, (src, src_sector, src_offset): (&RootEntry, u32, u16), d: &RootEntry,
) -> Result<(), crate::vfs::FsErr> {
    let io = |()| crate::vfs::FsErr::Io;
    let (dir_sector, dir_offset) = find_dirent_location(v, to.dir, &to.name).map_err(io)?;
    // The source chain ahead of the record.
    journal_barrier(v).map_err(io)?;
    let mut reserved = journal_slot_name(&to.name);
    reserved[0..4].copy_from_slice(&src_sector.to_le_bytes());
    reserved[4..6].copy_from_slice(&src_offset.to_le_bytes());
    reserved[6..17].copy_from_slice(&from.name);
    let journal = JournalEntry {
        magic: JOURNAL_MAGIC,
        state: JOURNAL_PENDING,
        op_type: if cfg!(feature = "rename-two-records-canary") { JOURNAL_OP_OVERWRITE } else { JOURNAL_OP_RENAME },
        _pad: [0; 2],
        cluster: src.cluster,
        fat_value: d.cluster,
        dir_sector,
        dir_offset,
        size: src.size,
        _reserved: reserved,
    };
    journaled(v, &journal, || {
        rename_apply(v, dir_sector, dir_offset, src_sector, src_offset, &from.name, Some((src.cluster, src.size)))
    }).map_err(io)?;
    if d.cluster != src.cluster { free_journaled(v, d.cluster, d.size); }
    Ok(())
}

/// The empty entry a failed rename made for itself goes again. A read-only volume keeps it: its record may name it.
fn remove_slot(v: &'static Vol, sector: u32, off: u16) {
    let mut buf = [0u8; SECTOR_SIZE];
    if read_sector(v, sector, &mut buf).is_err() { return; }
    buf[off as usize] = DIRENT_MARK_DELETED;
    let _ = write_sector(v, sector, &buf);
}

/// Where `name83`'s dirent is, read-only. The journal records it before the overwrite.
fn find_dirent_location(v: &'static Vol, dir: u32, name83: &[u8; 11]) -> Result<(u32, u16), ()> {
    let (spc, data_start, fat_sz32, data_clusters) = {
        let fv = v.fat32.lock();
        (fv.secs_per_clus, fv.data_start, fv.fat_sz32, fv.data_clusters)
    };
    let mut walk = ChainWalk::for_volume(fat_sz32, data_clusters);

    let mut cluster = dir;
    while cluster >= FAT32_FIRST_DATA_CLUSTER && cluster < FAT32_EOC {
        if !walk.visit(cluster) { return Err(()); }
        let first_sector = match cluster_first_sector(data_start, cluster, spc) {
            Some(v) => v,
            None => return Err(()),
        };
        for s in 0..spc {
            let mut sec_buf = [0u8; SECTOR_SIZE];
            // A read error ends the walk.
            if read_sector(v, first_sector + s, &mut sec_buf).is_err() {
                if cfg!(feature = "fat-walk-read-error-canary") { continue; }
                return Err(());
            }
            for e in 0..DIRENTS_PER_SECTOR {
                let off = e * DIRENT_SIZE;
                if sec_buf[off] == 0x00 { return Err(()); }  // End of directory
                if sec_buf[off] == 0xE5 { continue; }         // Deleted
                let attr = sec_buf[off + DIRENT_OFF_ATTR];
                if attr == ATTR_LFN { continue; }
                if attr & ATTR_VOLUME_ID != 0 { continue; }
                let mut ent_name = [0u8; 11];
                ent_name[..8].copy_from_slice(&sec_buf[off..off + 8]);
                ent_name[8..11].copy_from_slice(&sec_buf[off + 8..off + 11]);
                if &ent_name == name83 {
                    return Ok((first_sector + s, off as u16));
                }
            }
        }
        cluster = fat32_next_cluster(v, cluster).unwrap_or(FAT32_EOC);
    }
    Err(())
}

/// Cluster and size only. The same arguments write the same bytes, so recovery can replay it.
fn fat32_update_dirent_clus_size(
    v: &'static Vol, dir_sector: u32, dir_offset: u16, cluster: u32, size: u32,
) -> Result<(), ()> {
    dirent_clus_size_in(v, dir_sector, dir_offset, cluster, size, false)
}

/// Written ahead when `ahead`.
fn dirent_clus_size_in(
    v: &'static Vol, dir_sector: u32, dir_offset: u16, cluster: u32, size: u32, ahead: bool,
) -> Result<(), ()> {
    let off = dir_offset as usize;
    if off + DIRENT_SIZE > SECTOR_SIZE { return Err(()); }
    let mut sec_buf = [0u8; SECTOR_SIZE];
    read_sector(v, dir_sector, &mut sec_buf)?;
    let hi = ((cluster >> 16) & 0xFFFF) as u16;
    let lo = (cluster & 0xFFFF) as u16;
    sec_buf[off + DIRENT_OFF_FST_CLUS_HI]     = (hi & 0xFF) as u8;
    sec_buf[off + DIRENT_OFF_FST_CLUS_HI + 1] = (hi >> 8) as u8;
    sec_buf[off + DIRENT_OFF_FST_CLUS_LO]     = (lo & 0xFF) as u8;
    sec_buf[off + DIRENT_OFF_FST_CLUS_LO + 1] = (lo >> 8) as u8;
    sec_buf[off + DIRENT_OFF_FILE_SIZE]     = (size & 0xFF) as u8;
    sec_buf[off + DIRENT_OFF_FILE_SIZE + 1] = ((size >> 8) & 0xFF) as u8;
    sec_buf[off + DIRENT_OFF_FILE_SIZE + 2] = ((size >> 16) & 0xFF) as u8;
    sec_buf[off + DIRENT_OFF_FILE_SIZE + 3] = ((size >> 24) & 0xFF) as u8;
    if ahead { write_sector_ahead(v, dir_sector, &sec_buf) } else { write_sector(v, dir_sector, &sec_buf) }
}

/// Never called with empty `data`. Callers use cluster 0 for a zero-length file.
fn fat32_alloc_and_write_chain(v: &'static Vol, data: &[u8], bytes_per_clus: usize) -> Result<u32, ()> {
    let fc = fat32_alloc_cluster_on(v)?;
    if fat32_write_chain_from(v, fc, data, bytes_per_clus).is_err() {
        free_or_leak(v, fc);
        return Err(());
    }
    Ok(fc)
}

/// On `Err` the chain from `fc` is linked or was freed here. The caller frees what remains.
fn fat32_write_chain_from(v: &'static Vol, fc: u32, data: &[u8], bytes_per_clus: usize) -> Result<(), ()> {
    let mut cur = fc;
    let mut off = 0usize;
    loop {
        let end = (off + bytes_per_clus).min(data.len());
        fat32_write_cluster(v, cur, &data[off..end])?;
        off = end;
        if off >= data.len() { break; }
        let next = fat32_alloc_cluster_on(v)?;
        if fat32_write_fat_entry(v, cur, next).is_err() {
            free_or_leak(v, next);
            return Err(());
        }
        cur = next;
    }
    Ok(())
}

/// Create or overwrite, then flush. Create journals, writes the chain, then the dirent. A PENDING `WRITE_DIR` is discarded, so the dirent must not land first.
/// Overwrite builds the new chain, records it with the old dirent, then points the dirent at the new chain and frees the old one. A crash after the record is replayed.
fn write_file_at_in(v: &'static Vol, f: &FName, data: &[u8], there: There) -> Result<(), ()> {
    write_file_journaled(v, f, data, there)?;
    // `Err` means not written, and the data was. `Unsupported` is reported by fsync and sync, which are the calls that claim durability.
    match device_flush(v) {
        Ok(()) | Err(FsError::Unsupported) => Ok(()),
        Err(_) => Err(()),
    }
}

/// No final flush under write-back. A cut leaves the old file or the new one. Which one waits for fsync, sync, or the age bound.
fn write_file_queued_at(v: &'static Vol, f: &FName, data: &[u8]) -> Result<(), ()> {
    write_file_queued_at_in(v, f, data, There::Replace)
}

fn write_file_queued_at_in(v: &'static Vol, f: &FName, data: &[u8], there: There) -> Result<(), ()> {
    if !wb_active(v) || cfg!(feature = "wb-close-flushes-canary") {
        return write_file_at_in(v, f, data, there);
    }
    write_file_journaled(v, f, data, there)
}

fn write_file_journaled(v: &'static Vol, f: &FName, data: &[u8], there: There) -> Result<(), ()> {
    if !v.fat32.lock().mounted { return Err(()); }
    // Again after, for a page dirtied while the new file was being made.
    cache_forget(v, &f.key);
    // The chain is built before the claim. Nothing names it until the record. A chain whose entry has gone is given back.
    let bpc = v.fat32.lock().bytes_per_clus as usize;
    let prebuilt = if there == There::Replace && !data.is_empty() && bpc != 0
        && !cfg!(feature = "fat-write-claim-wide-canary")
        && lookup_entry(v, f.dir, &f.name).is_ok()
    {
        Some(fat32_alloc_and_write_chain(v, data, bpc)?)
    } else {
        None
    };
    let r = {
        let _raw = v.raw.one(v.fs, &f.key);
        let _m = mutation_claim(v);
        if there != There::Replace && lookup_entry(v, f.dir, &f.name).is_ok() { return there.taken(); }
        write_file_journaled_inner(v, f, data, prebuilt)
    };
    cache_forget(v, &f.key);
    r
}

/// Claim held. `prebuilt` is an overwrite's new chain, already written.
fn write_file_journaled_inner(v: &'static Vol, f: &FName, data: &[u8], prebuilt: Option<u32>) -> Result<(), ()> {
    debug_assert!(mutation_held(v));

    // Where the old dirent is. Nothing is modified here.
    let overwrite = match lookup_entry(v, f.dir, &f.name).map(|e| (e.cluster, e.size)) {
        Ok((old_cluster, old_size)) => match find_dirent_location(v, f.dir, &f.name) {
            Ok((dir_sector, dir_offset)) => Some((old_cluster, old_size, dir_sector, dir_offset)),
            // Found, then not found on the location scan. Fail rather than insert a second dirent.
            Err(_) => {
                if let Some(c) = prebuilt { free_or_leak(v, c); }
                return Err(());
            }
        },
        Err(FsError::NotFound) => None,
        Err(_) if cfg!(feature = "fat-dir-error-empty-canary") => None,
        // An unreadable directory is not a free name: an insert would make a second entry.
        Err(_) => {
            if let Some(c) = prebuilt { free_or_leak(v, c); }
            return Err(());
        }
    };
    if overwrite.is_none() {
        if let Some(c) = prebuilt { free_or_leak(v, c); }
    }

    let bytes_per_clus = v.fat32.lock().bytes_per_clus as usize;
    if bytes_per_clus == 0 { return Err(()); }

    if let Some((old_cluster, old_size, dir_sector, dir_offset)) = overwrite {
        let new_cluster = match prebuilt {
            _ if data.is_empty() => 0u32,
            Some(c) => c,
            None => fat32_alloc_and_write_chain(v, data, bytes_per_clus)?,
        };

        // The chain before the record. Recovery points the dirent at `new_cluster`, so the chain has to be on the medium. A failure here is unnamed and is freed. Not after the record.
        if journal_barrier(v).is_err() {
            if new_cluster >= FAT32_FIRST_DATA_CLUSTER { free_or_leak(v, new_cluster); }
            return Err(());
        }

        let journal = JournalEntry {
            magic: JOURNAL_MAGIC,
            state: JOURNAL_PENDING,
            op_type: JOURNAL_OP_OVERWRITE,
            _pad: [0; 2],
            cluster: new_cluster,
            fat_value: old_cluster,
            dir_sector,
            dir_offset,
            size: data.len() as u32,
            _reserved: journal_slot_name(&f.name),
        };
        let installed = journaled(v, &journal, || {
            invalidate_handles(v, dir_sector, dir_offset);
            fat32_update_dirent_clus_size(v, dir_sector, dir_offset, new_cluster, data.len() as u32)
        });
        if installed.is_err() {
            // Read-only: the record is still there, and it names the new chain.
            if new_cluster >= FAT32_FIRST_DATA_CLUSTER && !fat32_read_only_on(v) { free_or_leak(v, new_cluster); }
            return Err(());
        }
        if old_cluster != new_cluster { free_journaled(v, old_cluster, old_size); }
        return Ok(());
    }

    let first_cluster = if data.is_empty() {
        0u32
    } else {
        let fc = fat32_alloc_cluster_on(v)?;

        let journal = JournalEntry {
            magic: JOURNAL_MAGIC,
            state: JOURNAL_PENDING,
            op_type: JOURNAL_OP_WRITE_DIR,
            _pad: [0; 2],
            cluster: fc,
            fat_value: FAT32_EOC,
            dir_sector: 0,
            dir_offset: 0,
            size: 0,
            _reserved: [0; JOURNAL_RESERVED_SIZE],
        };
        // Nothing names the chain until the dirent, and a PENDING `WRITE_DIR` is discarded, so a failure here frees it.
        let written = fat32_journal_write(v, &journal).is_ok()
            && journal_barrier(v).is_ok()
            && fat32_write_chain_from(v, fc, data, bytes_per_clus).is_ok()
            // Chain on the medium before the dirent. A PENDING `WRITE_DIR` is discarded, not rolled back.
            && journal_barrier(v).is_ok();
        if !written {
            free_or_leak(v, fc);
            let _ = fat32_journal_clear(v);
            return Err(());
        }
        fc
    };

    if dir_insert(v, f.dir, &f.name, first_cluster, data.len() as u32, DIRENT_ATTR_ARCHIVE_FILE).is_err() {
        // A cut between the free and the clear leaves a PENDING `WRITE_DIR`, which mount discards.
        if first_cluster >= FAT32_FIRST_DATA_CLUSTER {
            free_unnamed(v, f.dir, &f.name, first_cluster);
            let _ = fat32_journal_clear(v);
        }
        return Err(());
    }

    let committed = JournalEntry {
        magic: JOURNAL_MAGIC,
        state: JOURNAL_COMMITTED,
        op_type: JOURNAL_OP_WRITE_DIR,
        _pad: [0; 2],
        cluster: first_cluster,
        fat_value: FAT32_EOC,
        dir_sector: 0,
        dir_offset: 0,
        size: 0,
        _reserved: [0; JOURNAL_RESERVED_SIZE],
    };
    fat32_journal_write(v, &committed)?;

    fat32_journal_clear(v)
}

/// Drop pages under `key`, dirty ones included. The bytes on the volume are no longer those pages.
fn cache_forget(v: &'static Vol, key: &crate::vfs::InodeKey) {
    crate::vfs::page_cache_drop(v.fs, Some(key), 0);
}

/// The write-back claim for a flush. One at a time, so none passes after another failed: what that one lost is not durable.
/// A refused caller has flushed nothing, and lost nothing.
fn flush_claim(v: &'static Vol) -> Result<WbClaim, FsError> {
    if v.dev().refused() { return Err(FsError::Io); }
    let claim = wb_claim(v);
    if stranded(v) { Err(FsError::Io) } else { Ok(claim) }
}

/// Durable once the device confirms a flush. `Unsupported` when it cannot, `Io` when the flush fails.
/// Write-back closes the epoch, writes through it, then flushes. Write-through flushes what is already out.
fn device_flush(v: &'static Vol) -> Result<(), FsError> {
    if v.knobs.writeback && v.sector_cache.lock().mode() == crate::bcache::Mode::WriteBack {
        // Close the epoch first. A write after this point is not this flush's.
        let claim = flush_claim(v)?;
        // Includes an entry written ahead, so this flush makes that epoch durable too.
        let upto = v.sector_cache.lock().barrier();
        // Skip the explicit flush only when the last run was itself the commit.
        let committed = if cfg!(feature = "wb-flush-no-writeback-canary") {
            false
        } else {
            wb_write_back(v, &claim, upto, true)?
        };
        let r = if committed { Ok(()) } else { device_flush_raw(v) };
        if r.is_ok() {
            v.sector_cache.lock().note_flushed();
        }
        drop(claim);
        // Epochs `<= upto` are durable. Free the chains they released, outside the claim.
        if r.is_ok() && !cfg!(feature = "wb-flush-no-writeback-canary") {
            release_held(v, upto, true);
        }
        return r;
    }
    {
        let mut c = v.sector_cache.lock();
        match c.write_back_all(&mut BlkDev(v)) {
            Ok(()) => {}
            Err(crate::bcache::IoError::Flush(crate::bcache::BlockError::Unsupported)) => return Err(FsError::Unsupported),
            Err(_) => return Err(FsError::Io),
        }
    }
    let _one = flush_claim(v)?;
    // Already on the device. A row that asks for no flag leaves the flush out.
    let r = match sync_row(v) {
        azos_drv_api::block::Required::Flags(0) => Ok(()),
        azos_drv_api::block::Required::Refuse => Err(FsError::Io),
        _ => device_flush_raw(v),
    };
    if r.is_ok() {
        let mut c = v.sector_cache.lock();
        c.note_flushed();
        c.barrier();
    }
    r
}

/// What a sync of this device must do.
fn sync_row(v: &Vol) -> azos_drv_api::block::Required {
    let d = v.dev();
    azos_drv_api::block::required_flags(
        azos_drv_api::block::FsOp::Sync,
        azos_drv_api::block::Geometry { sectors: d.capacity_sectors(), fua: d.fua_commit() },
    )
}

/// The device flush. A failed one ends the volume's writes.
fn device_flush_raw(v: &'static Vol) -> Result<(), FsError> {
    let r = flush_quiet(v);
    if r == Err(FsError::Io) { journal_strand(v); }
    r
}

/// The device flush, mapped onto `FsError`.
fn flush_quiet(v: &'static Vol) -> Result<(), FsError> {
    match v.dev().flush() {
        Ok(()) => Ok(()),
        Err(azos_drv_api::block::FlushError::Unsupported) => Err(FsError::Unsupported),
        Err(azos_drv_api::block::FlushError::Io) => Err(FsError::Io),
    }
}

/// Writes before this reach the medium before writes after it. Anything but a confirmed flush fails closed, including `Unsupported`.
/// `fat32_fsync` lets `Unsupported` pass and then returns it: one dirent, in place, and nothing is replayed.
fn journal_barrier(v: &'static Vol) -> Result<(), ()> {
    order_barrier(v).map_err(|_| ())
}


fn wb_active(v: &'static Vol) -> bool {
    v.knobs.writeback && v.sector_cache.lock().mode() == crate::bcache::Mode::WriteBack
}

/// Write-through flushes. Write-back closes the epoch and the later write-back puts the flush between the epochs.
fn order_barrier(v: &'static Vol) -> Result<(), FsError> {
    barrier_closing(v).map(|_| ())
}

/// Highest epoch closed. Write-back: the cache's barrier, no I/O. Write-through, and the
/// `wb-barrier-flushes-canary` build: a device flush, which closes the same
/// epochs and makes them durable. Every barrier FAT32 puts between its own
/// writes goes through here, so the canary reaches each of them.
fn barrier_closing(v: &'static Vol) -> Result<u64, FsError> {
    if wb_active(v) && !cfg!(feature = "wb-barrier-flushes-canary") {
        return Ok(v.sector_cache.lock().barrier());
    }
    let top = v.sector_cache.lock().top_epoch();
    device_flush(v).map(|()| top)
}

#[inline]
pub fn fat32_journal_idle() -> bool {
    fat32_journal_idle_on(&BOOT)
}

/// No PENDING or COMMITTED record. What recovery must leave behind.
pub fn fat32_journal_idle_on(v: &'static Vol) -> bool {
    match fat32_journal_read(v) {
        Ok(e) => e.magic != JOURNAL_MAGIC || (e.state != JOURNAL_PENDING && e.state != JOURNAL_COMMITTED),
        Err(()) => false,
    }
}

#[inline]
pub fn fat32_check_root_chain(name83: &[u8; 11]) -> Result<Option<(u32, u32)>, &'static str> {
    fat32_check_root_chain_on(&BOOT, name83)
}

/// `Ok(None)` when there is no dirent. `Ok(Some((first, size)))` when every cluster is in range, not free, and the chain ends in EOC covering `size`, tail included.
/// A dirent over a freed chain still reads until the clusters are reused.
/// The entry follows the chain, so a cut can leave the old size over a longer chain. A tail through a FREE cluster is not sound.
pub fn fat32_check_root_chain_on(v: &'static Vol, name83: &[u8; 11]) -> Result<Option<(u32, u32)>, &'static str> {
    let (first, size) = match fat32_lookup_root_on(v, name83) {
        Ok(v) => v,
        Err(()) => return Ok(None),
    };
    let (bpc, data_clusters) = {
        let fv = v.fat32.lock();
        (fv.bytes_per_clus, fv.data_clusters)
    };
    if bpc == 0 { return Err("volume not mounted"); }
    let want = (size as u64).div_ceil(bpc as u64);
    if want == 0 {
        return if first == 0 { Ok(Some((0, 0))) } else { Err("empty file names a cluster") };
    }
    let last_valid = data_clusters.saturating_add(FAT32_FIRST_DATA_CLUSTER);
    let limit = data_clusters as u64;
    let mut cluster = first;
    let mut seen = 0u64;
    loop {
        if cluster < FAT32_FIRST_DATA_CLUSTER || cluster >= last_valid {
            return Err("link to a cluster outside the data region");
        }
        seen += 1;
        // A tail is sound if it ends in EOC. Longer than the data region is a cycle.
        if seen > limit { return Err("chain does not end (a cycle)"); }
        if seen > want && cfg!(feature = "fat-check-exact-chain-canary") {
            return Err("chain longer than its size");
        }
        let next = fat32_next_cluster(v, cluster).map_err(|()| "FAT unreadable")?;
        if next == 0 { return Err("a live chain runs through a FREE cluster"); }
        if next >= FAT32_EOC { break; }
        cluster = next;
    }
    if seen < want { return Err("chain shorter than its size"); }
    Ok(Some((first, size)))
}

/// A COMMITTED record must not be left for the next mount. The caller does not hold the mutation claim.
fn journal_settle(v: &'static Vol) -> Result<(), ()> {
    let committed = || fat32_journal_read(v).map(|e| e.magic == JOURNAL_MAGIC && e.state == JOURNAL_COMMITTED);
    if fat32_read_only_on(v) || !committed()? { return Ok(()); }
    // An operation at its last step reads the same, and the next one's record may be there by the time it is through.
    let _m = mutation_claim(v);
    if committed()? { fat32_journal_clear(v)?; }
    Ok(())
}

#[inline]
pub fn fat32_sync_checked() -> Result<(), FsError> {
    fat32_sync_checked_on(&BOOT)
}

/// Journal settled, then the device flushed. `Unsupported` if it cannot flush, `Io` if the flush failed.
pub fn fat32_sync_checked_on(v: &'static Vol) -> Result<(), FsError> {
    if !v.fat32.lock().mounted { return Err(FsError::NotMounted); }
    // Dirty pages reach the block cache first. A failed write-back is this call's verdict, after the rest was synced.
    let paged = crate::vfs::page_cache_flush_fs(v.fs).map_err(|_| FsError::Io);
    // Straight to the device, so not beside a writer whose epochs it could overtake.
    if v.lost.load(core::sync::atomic::Ordering::Relaxed) && !wb_active(v) { mark_lost_dirty(v); }
    journal_settle(v).map_err(|()| FsError::Io)?;
    device_flush(v)?;
    if remap_given_up(v, false) { device_flush(v)?; }
    if unsaved::save(v) { device_flush(v)?; }
    wb_take_error(v)?;
    paged
}

/// `Err(Io)` once, after a write-back nobody waited for failed.
fn wb_take_error(v: &'static Vol) -> Result<(), FsError> {
    if v.wb_error.swap(false, core::sync::atomic::Ordering::Relaxed) { Err(FsError::Io) } else { Ok(()) }
}

#[inline]
pub fn fat32_sync() -> Result<(), ()> {
    fat32_sync_on(&BOOT)
}

/// [`fat32_sync_checked`] with the error folded to `()`.
pub fn fat32_sync_on(v: &'static Vol) -> Result<(), ()> {
    fat32_sync_checked_on(v).map_err(|_| ())
}

/// Trailing spaces stripped, a `.` only when the extension is not empty. `(buffer, length)`.
fn format_83_name(raw: &[u8; 11]) -> ([u8; 13], usize) {
    let base_end = raw[..8].iter().rposition(|&b| b != b' ').map(|i| i + 1).unwrap_or(0);
    let ext_end  = raw[8..11].iter().rposition(|&b| b != b' ').map(|i| i + 1).unwrap_or(0);
    let mut buf = [0u8; 13];
    let mut len = 0usize;
    buf[..base_end].copy_from_slice(&raw[..base_end]);
    len += base_end;
    if ext_end > 0 {
        buf[len] = b'.';
        len += 1;
        buf[len..len + ext_end].copy_from_slice(&raw[8..8 + ext_end]);
        len += ext_end;
    }
    (buf, len)
}

/// A listing can carry the name: a short name read off a medium may hold a `/`
/// or a NUL, which a caller would read as two components or a shorter name.
fn name_listable(name83: &[u8; 11]) -> bool {
    cfg!(feature = "fat-low-hardening-canary") || !name83.iter().any(|&b| b == b'/' || b == 0)
}

#[inline]
pub fn fat32_ls_root(cb: impl FnMut(&[u8], u32, bool)) -> bool {
    fat32_ls_root_on(&BOOT, cb)
}

/// `cb(name, size, is_dir)` for each live short-name entry. `false`: the volume could not be read to the end.
pub fn fat32_ls_root_on(v: &'static Vol, mut cb: impl FnMut(&[u8], u32, bool)) -> bool {
    if !v.fat32.lock().mounted { return false; }
    let root_cluster = v.fat32.lock().root_cluster;

    let (spc, data_start, fat_sz32, data_clusters) = {
        let fv = v.fat32.lock();
        (fv.secs_per_clus, fv.data_start, fv.fat_sz32, fv.data_clusters)
    };
    let mut walk = ChainWalk::for_volume(fat_sz32, data_clusters);

    let mut cluster = root_cluster;
    while cluster >= FAT32_FIRST_DATA_CLUSTER && cluster < FAT32_EOC {
        if !walk.visit(cluster) { return false; }
        let first_sector = match cluster_first_sector(data_start, cluster, spc) {
            Some(v) => v,
            None => return false,
        };

        'outer: for s in 0..spc {
            let mut sec_buf = [0u8; SECTOR_SIZE];
            // s < spc, and cluster_first_sector proved first_sector + spc fits.
            // A read error ends the listing.
            if read_sector(v, first_sector + s, &mut sec_buf).is_err() {
                if cfg!(feature = "fat-walk-read-error-canary") { break 'outer; }
                return false;
            }

            for e in 0..DIRENTS_PER_SECTOR {
                let off = e * DIRENT_SIZE;
                let entry = unsafe {
                    &*(sec_buf[off..off + 32].as_ptr() as *const Fat32Dirent)
                };
                if entry.name[0] == 0x00 { return true; }   // End of directory
                if entry.name[0] == 0xE5 { continue; }  // Deleted
                if entry.attr == ATTR_LFN { continue; }  // LFN entry
                if entry.attr & ATTR_VOLUME_ID != 0 { continue; }

                let is_dir = entry.attr & ATTR_DIRECTORY != 0;
                let mut name83 = [0u8; 11];
                name83[..8].copy_from_slice(&entry.name);
                name83[8..].copy_from_slice(&entry.ext);
                if !name_listable(&name83) { continue; }
                let (name_buf, name_len) = format_83_name(&name83);
                cb(&name_buf[..name_len], entry.file_size, is_dir);
            }
        }

        cluster = match fat32_next_cluster(v, cluster) {
            Ok(n) => n,
            Err(()) => return false,
        };
    }
    true
}

/// File-level errors.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum FsError {
    NotMounted,
    NotFound,
    /// A directory where a file was expected, or the reverse.
    WrongType,
    BadHandle,
    TooManyOpen,
    InvalidArg,
    Io,
    NoSpace,
    /// No free directory slot and the directory could not be extended.
    DirFull,
    Unsupported,
    Exists,
    /// Unmounted with everything written, and left dirty: space leaked, or a record waits for the next mount.
    LeftDirty,
}

/// Open-mode flags for `fat32_open`.
pub mod open_flags {
    pub const READ: u32 = 0x0001;
    pub const WRITE: u32 = 0x0002;
    pub const CREATE: u32 = 0x0004;
    pub const TRUNCATE: u32 = 0x0008;
    /// Seek to the end before each write.
    pub const APPEND: u32 = 0x0010;
}

/// Seek origin for `fat32_seek`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SeekFrom {
    Start(u32),
    Current(i32),
    End(i32),
}

/// Zero-sized marker the file API takes. The volume itself is a [`Vol`].
#[derive(Copy, Clone)]
pub struct Volume {
    _private: (),
}

/// Slot in the open-file table, plus a generation so a closed handle cannot be reused.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Fat32File {
    slot: u16,
    generation: u16,
}

/// One directory entry a walker yields.
#[derive(Copy, Clone, Debug)]
pub struct DirEntryInfo {
    /// Printable 8.3 name, trailing spaces stripped.
    pub name: [u8; 13],
    pub name_len: u8,
    pub size: u32,
    pub is_dir: bool,
    /// 0 for an empty file.
    pub first_cluster: u32,
}

/// One directory's chain. Stops at the end marker.
pub struct Fat32DirIter {
    v: &'static Vol,
    cluster: u32,
    sector_in_cluster: u32,
    entry_in_sector: usize,
    /// Slots before the next one read.
    slot: u64,
    done: bool,
    failed: bool,
    /// Lives here. A local in `next` would reset on every call, and a cycle of deleted entries would spin.
    walk: ChainWalk,
}

#[derive(Copy, Clone)]
struct OpenFileEntry {
    in_use: bool,
    generation: u16,
    dir_sector: u32,
    dir_offset: u16,
    /// The 8.3 name when the handle found the slot. A later update must not land on a different file.
    name83: [u8; 11],
    first_cluster: u32,
    size: u32,
    pos: u32,
    flags: u32,
    /// Bytes written since the last confirmed sync.
    dirty: bool,
    /// The size or the first cluster moved: the dirent needs a write on sync or close. A write inside the file leaves the entry
    /// alone, because the size this handle found may be older than what another one made of it.
    entry_behind: bool,
    /// Set when the public API opened the handle. Direct cache fills pass `None`.
    cache_name: Option<crate::vfs::InodeKey>,
}

const EMPTY_OPEN_FILE: OpenFileEntry = OpenFileEntry {
    in_use: false,
    generation: 0,
    dir_sector: 0,
    dir_offset: 0,
    name83: [0; 11],
    first_cluster: 0,
    size: 0,
    pos: 0,
    flags: 0,
    dirty: false,
    entry_behind: false,
    cache_name: None,
};

#[inline]
pub fn fat32_mount_volume() -> Result<Volume, FsError> {
    fat32_mount_volume_on(&BOOT)
}

/// [`fat32_mount`], as a `Volume`.
pub fn fat32_mount_volume_on(v: &'static Vol) -> Result<Volume, FsError> {
    fat32_mount_on(v).map(|()| Volume { _private: () }).map_err(|()| FsError::NotMounted)
}

#[inline]
pub fn fat32_unmount(_vol: Volume) -> Result<(), FsError> {
    fat32_unmount_on(&BOOT, _vol)
}

/// Closes open files, flushes, then clears the dirty flag last. Anything short of that leaves the volume dirty.
/// `Err` unmounts anyway: the medium was not left clean, or a flush was not confirmed.
pub fn fat32_unmount_on(v: &'static Vol, _vol: Volume) -> Result<(), FsError> {
    let was_mounted = v.fat32.lock().mounted;
    // Close first, so a dirty handle's entry is written before the clean flag.
    let slots_to_close: [(bool, u16); FAT32_MAX_OPEN_FILES] = {
        let t = v.open_files.lock();
        let mut out = [(false, 0u16); FAT32_MAX_OPEN_FILES];
        for i in 0..FAT32_MAX_OPEN_FILES {
            out[i] = (t[i].in_use, t[i].generation);
        }
        out
    };
    for i in 0..FAT32_MAX_OPEN_FILES {
        if slots_to_close[i].0 {
            let h = Fat32File { slot: i as u16, generation: slots_to_close[i].1 };
            // The handle goes either way, and a close that failed is noted there.
            let _ = fat32_close_on(v, h);
        }
    }
    // Canary: the clean flag goes out ahead of the flush that makes the
    // mount's writes durable, so a cut can keep it over a volume that leaks.
    // (A direct write, as the flag's always is, so it is not queued behind
    // the rest: it reaches the medium first.)
    if cfg!(feature = "fat-clean-early-canary") && v.volume_marked_dirty.load(core::sync::atomic::Ordering::Relaxed) {
        let _ = volume_set_clean(v, true);
    }
    // Dirty pages go out first. The clean flag below promises there are none.
    let mut written = fat32_sync_on(v).is_ok();
    // A sector given up in this mount that this pass neither moves nor cuts off is unwritten, and keeps the volume dirty.
    remap_given_up(v, true);
    // Held chains were freed into a new epoch. Write it, or the invalidation below drops the frees.
    if v.sector_cache.lock().dirty_count() > 0 {
        written &= device_flush(v).is_ok();
    }
    if unsaved::save(v) { written &= device_flush(v).is_ok(); }
    written &= !v.unwritten.load(core::sync::atomic::Ordering::Relaxed) && !v.given_up.any_bytes();
    // Clean only with nothing still held. The flag promises no lost space.
    let clean = written && was_mounted && fat32_held_clusters_on(v) == 0 && fat32_journal_idle_on(v)
        && !v.lost.load(core::sync::atomic::Ordering::Relaxed);
    held_reset(v);
    let mut left = match (written, clean) {
        (false, _) => Err(FsError::Io),
        (true, false) => Err(FsError::LeftDirty),
        (true, true) => Ok(()),
    };
    if clean && volume_state_write_ready(v)
        && v.volume_marked_dirty.swap(false, core::sync::atomic::Ordering::Relaxed)
    {
        // Last write. A cut before it lands leaves the volume dirty, and the next mount checks.
        left = volume_set_clean(v, true).map_err(|_| FsError::Io).and_then(|_| flush_quiet(v));
    }
    if was_mounted && v.lost.load(core::sync::atomic::Ordering::Relaxed) { mark_lost_dirty(v); }
    // A refused volume may be another medium next time. That one is checked afresh.
    v.fat32.lock().mounted = false;
    v.check_refused.store(false, core::sync::atomic::Ordering::Relaxed);
    // Also here, not only at the next mount. The card can be swapped with the cache never told.
    fat32_cache_invalidate_all_on(v);
    v.unwritten.store(false, core::sync::atomic::Ordering::Relaxed);
    // The next mount may be another medium, so the pages go too.
    crate::vfs::page_cache_drop(v.fs, None, 0);
    // Unmounted either way. `LeftDirty`: everything is written. Any other `Err`: something is not, or the medium did not confirm.
    if was_mounted { left } else { Ok(()) }
}

/// Controls, and the bytes FAT forbids. `.` is checked on its own.
fn short_name_byte_ok(b: u8) -> bool {
    b >= 0x20 && b != 0x7F && !b"\"*+,/:;<=>?[\\]|".contains(&b)
}

/// 8.3 uppercase, or `None`. A first byte of `0x00`, `0x05`, `0x20` or `0xE5`, a forbidden byte, a second dot, or a trailing space would not round-trip.
pub(crate) fn component_to_83(name: &[u8]) -> Option<[u8; 11]> {
    if name.is_empty() || name == b"." || name == b".." { return None; }
    let (base, ext) = match name.iter().position(|&b| b == b'.') {
        Some(i) => (&name[..i], &name[i + 1..]),
        None => (name, &[][..]),
    };
    if base.is_empty() || base.len() > 8 || ext.len() > 3 { return None; }
    if !cfg!(feature = "fat-name-bytes-canary") {
        if matches!(base[0], 0x00 | 0x05 | 0x20 | 0xE5) { return None; }
        if !base.iter().chain(ext).all(|&b| short_name_byte_ok(b)) || ext.contains(&b'.') { return None; }
        if base.last() == Some(&b' ') || ext.last() == Some(&b' ') { return None; }
    }
    let mut result = [b' '; 11];
    for (i, &b) in base.iter().enumerate() { result[i] = b.to_ascii_uppercase(); }
    for (i, &b) in ext.iter().enumerate() { result[8 + i] = b.to_ascii_uppercase(); }
    Some(result)
}

/// Components of an absolute path. Empty ones are skipped.
fn split_path<'a>(
    path: &'a [u8],
    out: &mut [&'a [u8]; FAT32_MAX_PATH_DEPTH],
) -> Result<usize, FsError> {
    let mut rest = path;
    while rest.first() == Some(&b'/') { rest = &rest[1..]; }
    let mut count = 0usize;
    while !rest.is_empty() {
        let end = rest.iter().position(|&c| c == b'/').unwrap_or(rest.len());
        let comp = &rest[..end];
        if !comp.is_empty() {
            if count >= FAT32_MAX_PATH_DEPTH { return Err(FsError::InvalidArg); }
            out[count] = comp;
            count += 1;
        }
        rest = if end < rest.len() { &rest[end + 1..] } else { &[] };
    }
    Ok(count)
}

struct DirentLocation {
    sector: u32,
    offset: u16,
    first_cluster: u32,
    size: u32,
    attr: u8,
}


fn dir_find_in(v: &'static Vol, dir_cluster: u32, name83: &[u8; 11]) -> Result<DirentLocation, FsError> {
    let (spc, data_start, fat_sz32, data_clusters) = {
        let fv = v.fat32.lock();
        (fv.secs_per_clus, fv.data_start, fv.fat_sz32, fv.data_clusters)
    };
    // A self-link here is served from the cache and never yields.
    let mut walk = ChainWalk::for_volume(fat_sz32, data_clusters);

    let mut cluster = dir_cluster;
    while cluster >= FAT32_FIRST_DATA_CLUSTER && cluster < FAT32_EOC {
        if !walk.visit(cluster) { return Err(FsError::Io); }
        let first_sector = cluster_first_sector(data_start, cluster, spc)
            .ok_or(FsError::Io)?;
        for s in 0..spc {
            // s < spc, and cluster_first_sector proved first_sector + spc fits.
            let sec_num = first_sector + s;
            let mut buf = [0u8; SECTOR_SIZE];
            read_sector(v, sec_num, &mut buf).map_err(|()| FsError::Io)?;
            for e in 0..FAT32_DIRENTS_PER_SECTOR {
                let off = e * FAT32_DIR_ENTRY_SIZE;
                if buf[off + DIRENT_OFF_NAME] == DIRENT_MARK_END {
                    return Err(FsError::NotFound);
                }
                if buf[off + DIRENT_OFF_NAME] == DIRENT_MARK_DELETED { continue; }
                let attr = buf[off + DIRENT_OFF_ATTR];
                if attr == ATTR_LFN { continue; }
                if attr & ATTR_VOLUME_ID != 0 { continue; }
                let mut ent_name = [0u8; 11];
                ent_name[..8].copy_from_slice(&buf[off + DIRENT_OFF_NAME..off + DIRENT_OFF_NAME + 8]);
                ent_name[8..11].copy_from_slice(&buf[off + DIRENT_OFF_EXT..off + DIRENT_OFF_EXT + 3]);
                if &ent_name == name83 {
                    let hi = u16::from_le_bytes([
                        buf[off + DIRENT_OFF_FST_CLUS_HI],
                        buf[off + DIRENT_OFF_FST_CLUS_HI + 1],
                    ]) as u32;
                    let lo = u16::from_le_bytes([
                        buf[off + DIRENT_OFF_FST_CLUS_LO],
                        buf[off + DIRENT_OFF_FST_CLUS_LO + 1],
                    ]) as u32;
                    let size = u32::from_le_bytes([
                        buf[off + DIRENT_OFF_FILE_SIZE],
                        buf[off + DIRENT_OFF_FILE_SIZE + 1],
                        buf[off + DIRENT_OFF_FILE_SIZE + 2],
                        buf[off + DIRENT_OFF_FILE_SIZE + 3],
                    ]);
                    return Ok(DirentLocation {
                        sector: sec_num,
                        offset: off as u16,
                        first_cluster: (hi << 16) | lo,
                        size,
                        attr,
                    });
                }
            }
        }
        cluster = fat32_next_cluster(v, cluster).map_err(|()| FsError::Io)?;
    }
    Err(FsError::NotFound)
}

/// `(parent cluster, last component)`.
fn resolve_parent<'a>(v: &'static Vol, path: &'a [u8]) -> Result<(u32, &'a [u8]), FsError> {
    if !fat32_mounted_on(v) { return Err(FsError::NotMounted); }
    let mut comps: [&[u8]; FAT32_MAX_PATH_DEPTH] = [&[]; FAT32_MAX_PATH_DEPTH];
    let n = split_path(path, &mut comps)?;
    if n == 0 { return Err(FsError::InvalidArg); }

    let root_cluster = v.fat32.lock().root_cluster;
    let mut dir_cluster = root_cluster;
    // Walk all but the last component.
    for i in 0..(n - 1) {
        let name83 = component_to_83(comps[i]).ok_or(FsError::InvalidArg)?;
        let loc = dir_find_in(v, dir_cluster, &name83)?;
        if loc.attr & ATTR_DIRECTORY == 0 { return Err(FsError::WrongType); }
        if loc.first_cluster < FAT32_FIRST_DATA_CLUSTER { return Err(FsError::NotFound); }
        dir_cluster = loc.first_cluster;
    }
    Ok((dir_cluster, comps[n - 1]))
}

/// Sector and offset of the new slot. The claim is held, so the slot is still free when it is written.
fn dir_insert(
    v: &'static Vol, dir_cluster: u32,
    name83: &[u8; 11],
    first_cluster: u32,
    size: u32,
    attr: u8,
) -> Result<(u32, u16), FsError> {
    debug_assert!(mutation_held(v));
    let (spc, data_start, fat_sz32, data_clusters) = {
        let fv = v.fat32.lock();
        (fv.secs_per_clus, fv.data_start, fv.fat_sz32, fv.data_clusters)
    };
    // Must error rather than fall through. The code below links a new cluster onto `last_cluster`, which on a cycle is the ring.
    let mut walk = ChainWalk::for_volume(fat_sz32, data_clusters);


    let mut cluster = dir_cluster;
    let mut last_cluster = cluster;
    while cluster >= FAT32_FIRST_DATA_CLUSTER && cluster < FAT32_EOC {
        if !walk.visit(cluster) { return Err(FsError::Io); }
        let first_sector = cluster_first_sector(data_start, cluster, spc)
            .ok_or(FsError::Io)?;
        for s in 0..spc {
            // s < spc, and cluster_first_sector proved first_sector + spc fits.
            let sec_num = first_sector + s;
            let mut buf = [0u8; SECTOR_SIZE];
            read_sector(v, sec_num, &mut buf).map_err(|()| FsError::Io)?;
            for e in 0..FAT32_DIRENTS_PER_SECTOR {
                let off = e * FAT32_DIR_ENTRY_SIZE;
                let first_byte = buf[off + DIRENT_OFF_NAME];
                if first_byte == DIRENT_MARK_END || first_byte == DIRENT_MARK_DELETED {
                    write_dirent_into_buf(&mut buf, off, name83, first_cluster, size, attr);
                    if first_byte == DIRENT_MARK_END {
                        // Consuming the end marker must terminate the next slot, including across a sector or cluster.
                        propagate_end_marker(v, 
                            cluster, s, sec_num, e, FAT32_DIRENTS_PER_SECTOR,
                            spc, data_start, &mut buf,
                        ).map_err(|()| FsError::Io)?;
                    }
                    write_sector(v, sec_num, &buf).map_err(|()| FsError::Io)?;
                    return Ok((sec_num, off as u16));
                }
            }
        }
        last_cluster = cluster;
        cluster = fat32_next_cluster(v, cluster).map_err(|()| FsError::Io)?;
    }

    // Link after the new cluster is allocated and zeroed. A failure before the link leaves the directory as it was, and at worst one unreferenced cluster.
    let new_clus = fat32_alloc_cluster_on(v).map_err(|()| FsError::NoSpace)?;
    let filled = cluster_first_sector(data_start, new_clus, spc).ok_or(()).and_then(|first_sector| {
        let mut buf = [0u8; SECTOR_SIZE];
        write_dirent_into_buf(&mut buf, 0, name83, first_cluster, size, attr);
        write_sector(v, first_sector, &buf)?;
        let zero = [0u8; SECTOR_SIZE];
        for s in 1..spc {
            // s < spc, and cluster_first_sector proved first_sector + spc fits.
            write_sector(v, first_sector + s, &zero)?;
        }
        Ok(first_sector)
    });
    // The filled cluster reaches the medium before the link. `Unsupported` orders nothing. An I/O error does not link.
    let first_sector = match filled {
        Ok(sec) if matches!(order_barrier(v), Ok(()) | Err(FsError::Unsupported)) => sec,
        _ => {
            free_or_leak(v, new_clus);
            return Err(FsError::Io);
        }
    };
    // Give `new_clus` back only once every copy is end-of-chain again. A cluster copy 0 may still name must not be freed.
    if fat32_write_fat_entry(v, last_cluster, new_clus).is_err() {
        let undone = fat32_write_fat_entry(v, last_cluster, FAT32_END_OF_CHAIN);
        leak_on_err(v, undone);
        if undone.is_ok() { free_or_leak(v, new_clus); }
        return Err(FsError::Io);
    }
    Ok((first_sector, 0))
}


fn write_dirent_into_buf(
    buf: &mut [u8; SECTOR_SIZE],
    off: usize,
    name83: &[u8; 11],
    first_cluster: u32,
    size: u32,
    attr: u8,
) {
    for b in &mut buf[off..off + FAT32_DIR_ENTRY_SIZE] { *b = 0; }
    buf[off + DIRENT_OFF_NAME..off + DIRENT_OFF_NAME + 8]
        .copy_from_slice(&name83[..8]);
    buf[off + DIRENT_OFF_EXT..off + DIRENT_OFF_EXT + 3]
        .copy_from_slice(&name83[8..11]);
    buf[off + DIRENT_OFF_ATTR] = attr;
    let hi = ((first_cluster >> 16) & 0xFFFF) as u16;
    let lo = (first_cluster & 0xFFFF) as u16;
    buf[off + DIRENT_OFF_FST_CLUS_HI..off + DIRENT_OFF_FST_CLUS_HI + 2]
        .copy_from_slice(&hi.to_le_bytes());
    buf[off + DIRENT_OFF_FST_CLUS_LO..off + DIRENT_OFF_FST_CLUS_LO + 2]
        .copy_from_slice(&lo.to_le_bytes());
    buf[off + DIRENT_OFF_FILE_SIZE..off + DIRENT_OFF_FILE_SIZE + 4]
        .copy_from_slice(&size.to_le_bytes());
}

/// Size and first cluster, in place.
fn dir_update_meta(
    v: &'static Vol, dir_sector: u32,
    dir_offset: u16,
    name83: &[u8; 11],
    first_cluster: u32,
    size: u32,
) -> Result<(), FsError> {
    dir_update_meta_in(v, dir_sector, dir_offset, name83, first_cluster, size, false)
}

/// Written ahead when `ahead`. The slot must still name `name83`, or another file has taken it.
fn dir_update_meta_in(
    v: &'static Vol, dir_sector: u32,
    dir_offset: u16,
    name83: &[u8; 11],
    first_cluster: u32,
    size: u32,
    ahead: bool,
) -> Result<(), FsError> {
    debug_assert!(mutation_held(v));
    let mut buf = [0u8; SECTOR_SIZE];
    read_sector(v, dir_sector, &mut buf).map_err(|()| FsError::Io)?;
    let off = dir_offset as usize;
    if off + FAT32_DIR_ENTRY_SIZE > SECTOR_SIZE { return Err(FsError::Io); }
    if buf[off..off + 11] != *name83 && !cfg!(feature = "fat-dir-unserialised-canary") {
        return Err(FsError::NotFound);
    }
    let hi = ((first_cluster >> 16) & 0xFFFF) as u16;
    let lo = (first_cluster & 0xFFFF) as u16;
    buf[off + DIRENT_OFF_FST_CLUS_HI..off + DIRENT_OFF_FST_CLUS_HI + 2]
        .copy_from_slice(&hi.to_le_bytes());
    buf[off + DIRENT_OFF_FST_CLUS_LO..off + DIRENT_OFF_FST_CLUS_LO + 2]
        .copy_from_slice(&lo.to_le_bytes());
    buf[off + DIRENT_OFF_FILE_SIZE..off + DIRENT_OFF_FILE_SIZE + 4]
        .copy_from_slice(&size.to_le_bytes());
    if ahead { write_sector_ahead(v, dir_sector, &buf) } else { write_sector(v, dir_sector, &buf) }
        .map_err(|()| FsError::Io)?;
    Ok(())
}

/// Cluster at position `n`. `NotFound` when the chain ends first.
fn chain_nth(v: &'static Vol, first_cluster: u32, n: u32) -> Result<u32, FsError> {
    if first_cluster < FAT32_FIRST_DATA_CLUSTER { return Err(FsError::NotFound); }
    // A crafted cycle would hand back a cluster the file never owned.
    let (fat_sz32, data_clusters) = { let fv = v.fat32.lock(); (fv.fat_sz32, fv.data_clusters) };
    if n >= chain_walk_limit(fat_sz32, data_clusters) { return Err(FsError::Io); }

    let mut walk = ChainWalk::for_volume(fat_sz32, data_clusters);
    walk.visit(first_cluster);
    let mut cur = first_cluster;
    for _ in 0..n {
        let next = fat32_next_cluster(v, cur).map_err(|()| FsError::Io)?;
        if next < FAT32_FIRST_DATA_CLUSTER || next >= FAT32_EOC {
            return Err(FsError::NotFound);
        }
        if !walk.visit(next) { return Err(FsError::Io); }
        cur = next;
    }
    Ok(cur)
}

/// One step from a cluster a full walk already proved is on the chain. Same answers as `chain_nth`.
fn chain_step(v: &'static Vol, cluster: u32, n: u32) -> Result<u32, FsError> {
    let (fat_sz32, data_clusters) = { let fv = v.fat32.lock(); (fv.fat_sz32, fv.data_clusters) };
    if n >= chain_walk_limit(fat_sz32, data_clusters) { return Err(FsError::Io); }
    let next = fat32_next_cluster(v, cluster).map_err(|()| FsError::Io)?;
    if next < FAT32_FIRST_DATA_CLUSTER || next >= FAT32_EOC {
        return Err(FsError::NotFound);
    }
    Ok(next)
}

/// Position `n`, allocating as needed. `first_link` is the cluster the first new one was hung after.
fn chain_nth_or_extend(
    v: &'static Vol, first_cluster: u32, n: u32, first_link: &mut Option<u32>,
) -> Result<u32, FsError> {
    if first_cluster < FAT32_FIRST_DATA_CLUSTER { return Err(FsError::InvalidArg); }
    // Same bound as `chain_nth`. A crafted cycle must not turn one write into a walk of the whole FAT.
    let (fat_sz32, data_clusters) = { let fv = v.fat32.lock(); (fv.fat_sz32, fv.data_clusters) };
    if n >= data_clusters { return Err(FsError::NoSpace); }
    // A repeat is not extended. The link below would graft onto the ring.
    let mut walk = ChainWalk::for_volume(fat_sz32, data_clusters);
    walk.visit(first_cluster);
    let mut cur = first_cluster;
    let mut left = n;
    while left > 0 {
        let next = fat32_next_cluster(v, cur).map_err(|()| FsError::Io)?;
        if next >= FAT32_FIRST_DATA_CLUSTER && next < FAT32_EOC && !walk.visit(next) {
            return Err(FsError::Io);
        }
        if next < FAT32_FIRST_DATA_CLUSTER || next >= FAT32_EOC {
            let (fresh, got) = hang_run(v, cur, left)?;
            first_link.get_or_insert(cur);
            cur = fresh + got - 1;
            left -= got;
        } else {
            cur = next;
            left -= 1;
        }
    }
    Ok(cur)
}

/// Up to `want` neighbouring clusters hung after `cur`, the end of a chain: `(first, how many)`.
fn hang_run(v: &'static Vol, cur: u32, want: u32) -> Result<(u32, u32), FsError> {
    // A fresh run reads as a chain that ends, so nothing else can take it. Each FAT write claims its own sector.
    #[cfg(any(feature = "fat-mutate-spin-canary", feature = "fat-mutate-pi-canary"))]
    let _canary = FAT_MUTATE_CANARY.lock(); // the old hold: alloc + both links
    let (fresh, got) = alloc_run(v, want).map_err(|()| FsError::NoSpace)?;
    // The run's own chain reaches the medium before the link. Across a FAT sector they are two lines, and a cut could leave a chain through a FREE cluster.
    // Once per sector boundary. A cut then leaves at worst a sound tail past the size.
    if fresh / FAT32_ENTRIES_PER_SECTOR != cur / FAT32_ENTRIES_PER_SECTOR
        && !cfg!(feature = "fw-tail-link-unordered-canary")
    {
        if let Err(e) = order_barrier(v) {
            if e != FsError::Unsupported {
                leak_on_err(v, free_chain_unlocked(v, fresh));
                return Err(e);
            }
        }
    }
    // Give the run back only when `cur` is end-of-chain again in every copy.
    if fat32_write_fat_entry(v, cur, fresh).is_err() {
        let undone = fat32_write_fat_entry(v, cur, FAT32_END_OF_CHAIN);
        leak_on_err(v, undone);
        if undone.is_ok() { leak_on_err(v, free_chain_unlocked(v, fresh)); }
        return Err(FsError::Io);
    }
    Ok((fresh, got))
}

/// Largest hole one write zero-fills (Kconfig `FS_MAX_HOLE_KB`).
const MAX_HOLE_BYTES: u64 = azos_limits::FS_MAX_HOLE_KB as u64 * 1024;

/// `[start, end)` as zeros. FAT32 has no sparse files, and alloc, free, and the chain walk do not touch content.
/// A hole would otherwise read back the previous file's bytes. `first_cluster` is already allocated.
fn zero_fill_range(
    v: &'static Vol, first_cluster: u32,
    start: u32,
    end: u32,
    bytes_per_clus: u32,
    spc: u32,
    data_start: u32,
    first_link: &mut Option<u32>,
) -> Result<(), FsError> {
    // Every cluster first, in as few FAT writes as they take. A volume with no room for them is told before the zeros go out.
    if end > start { chain_nth_or_extend(v, first_cluster, (end - 1) / bytes_per_clus, first_link)?; }
    let mut pos = start;
    // Next sector is this cluster or one step on.
    let mut cursor: Option<(u32, u32)> = None;
    while pos < end {
        let cluster_index = pos / bytes_per_clus;
        let offset_in_cluster = (pos % bytes_per_clus) as usize;
        let cluster = match cursor {
            Some((i, c)) if i == cluster_index => c,
            Some((i, c)) if i + 1 == cluster_index => chain_nth_or_extend(v, c, 1, first_link)?,
            _ => chain_nth_or_extend(v, first_cluster, cluster_index, first_link)?,
        };
        cursor = Some((cluster_index, cluster));
        let first_sector = cluster_first_sector(data_start, cluster, spc)
            .ok_or(FsError::Io)?;

        // sector_index < spc, and cluster_first_sector proved first_sector + spc fits.
        let sector_index = (offset_in_cluster / SECTOR_SIZE) as u32;
        let offset_in_sector = offset_in_cluster % SECTOR_SIZE;
        let sec_num = first_sector + sector_index;

        let remaining_in_sector = SECTOR_SIZE - offset_in_sector;
        let to_zero = ((end - pos) as usize).min(remaining_in_sector);

        let mut sec_buf = [0u8; SECTOR_SIZE];
        if offset_in_sector != 0 || to_zero < SECTOR_SIZE {
            // Keep the bytes outside the range being zeroed.
            read_sector(v, sec_num, &mut sec_buf).map_err(|()| FsError::Io)?;
        }
        for b in &mut sec_buf[offset_in_sector..offset_in_sector + to_zero] { *b = 0; }
        write_data_sector(v, sec_num, &sec_buf).map_err(|()| FsError::Io)?;

        pos += to_zero as u32;
    }
    Ok(())
}

fn alloc_handle(v: &'static Vol, entry: OpenFileEntry) -> Result<Fat32File, FsError> {
    let mut t = v.open_files.lock();
    for i in 0..FAT32_MAX_OPEN_FILES {
        if !t[i].in_use {
            let gen = t[i].generation.wrapping_add(1);
            let mut e = entry;
            e.in_use = true;
            e.generation = gen;
            t[i] = e;
            return Ok(Fat32File { slot: i as u16, generation: gen });
        }
    }
    Err(FsError::TooManyOpen)
}

/// The slot is going away. A later update from a handle could land on another file that takes it.
fn invalidate_handles(v: &'static Vol, sector: u32, offset: u16) {
    if cfg!(feature = "fat-stale-handle-canary") { return; }
    for e in v.open_files.lock().iter_mut() {
        if e.in_use && e.dir_sector == sector && e.dir_offset == offset {
            e.in_use = false;
        }
    }
}

/// The handles on `name` and on everything beneath it. Each keeps the path it was opened by, and after a rename it would write
/// in the turn of a name that is no longer the file's.
fn invalidate_handles_under(v: &'static Vol, name: &crate::vfs::InodeKey) {
    let path = name.bytes.split(|&b| b == 0).next().unwrap_or(&[]);
    for e in v.open_files.lock().iter_mut() {
        let under = |n: &crate::vfs::InodeKey| n.bytes.starts_with(path) && matches!(n.bytes.get(path.len()), None | Some(0 | b'/'));
        if e.in_use && e.cache_name.as_ref().is_some_and(under) {
            e.in_use = false;
        }
    }
}

fn with_handle<R>(
    v: &'static Vol, file: Fat32File,
    f: impl FnOnce(&mut OpenFileEntry) -> Result<R, FsError>,
) -> Result<R, FsError> {
    let mut t = v.open_files.lock();
    let slot = file.slot as usize;
    if slot >= FAT32_MAX_OPEN_FILES { return Err(FsError::BadHandle); }
    if !t[slot].in_use || t[slot].generation != file.generation {
        return Err(FsError::BadHandle);
    }
    f(&mut t[slot])
}

fn snapshot_handle(v: &'static Vol, file: Fat32File) -> Result<OpenFileEntry, FsError> {
    with_handle(v, file, |e| Ok(*e))
}

#[inline]
pub fn fat32_open(vol: Volume, path: &[u8], flags: u32) -> Result<Fat32File, FsError> {
    fat32_open_on(&BOOT, vol, path, flags)
}

/// Nested up to `FAT32_MAX_PATH_DEPTH`. `TRUNCATE` forgets the page cache under `key_of_path`.
pub fn fat32_open_on(v: &'static Vol, vol: Volume, path: &[u8], flags: u32) -> Result<Fat32File, FsError> {
    let name = key_of_path(path);
    if let Some(n) = &name {
        if flags & open_flags::TRUNCATE != 0 {
            cache_forget(v, n);
        }
    }
    let _raw = name.as_ref().filter(|_| flags & open_flags::TRUNCATE != 0).map(|n| v.raw.one(v.fs, n));
    open_entry(v, vol, path, flags, name)
}

/// Dirty pages go to the volume before a direct read or write.
fn settle_cache(v: &'static Vol, key: &crate::vfs::InodeKey) -> Result<(), FsError> {
    crate::vfs::page_cache_flush_file(v.fs, key).map_err(|_| FsError::Io)
}

/// `cache_name` is settled by later reads and writes. `None` settles nothing.
fn open_entry(v: &'static Vol, _vol: Volume, path: &[u8], flags: u32, cache_name: Option<crate::vfs::InodeKey>) -> Result<Fat32File, FsError> {
    if !fat32_mounted_on(v) { return Err(FsError::NotMounted); }
    if flags & (open_flags::READ | open_flags::WRITE) == 0 {
        return Err(FsError::InvalidArg);
    }

    let (parent_cluster, last) = resolve_parent(v, path)?;
    let name83 = component_to_83(last).ok_or(FsError::InvalidArg)?;
    open_at(v, parent_cluster, &name83, flags, cache_name)
}

/// Directory already resolved.
fn open_at(v: &'static Vol, parent_cluster: u32, name83: &[u8; 11], flags: u32, cache_name: Option<crate::vfs::InodeKey>) -> Result<Fat32File, FsError> {
    // Lookup, insert, and truncate share the claim. A truncate changes the entry and the journal.
    let _m = (flags & (open_flags::CREATE | open_flags::TRUNCATE) != 0).then(|| mutation_claim(v));

    let (dir_sector, dir_offset, first_cluster, size) =
        match dir_find_in(v, parent_cluster, name83) {
            Ok(loc) => {
                if loc.attr & ATTR_DIRECTORY != 0 { return Err(FsError::WrongType); }
                (loc.sector, loc.offset, loc.first_cluster, loc.size)
            }
            Err(FsError::NotFound) => {
                if flags & open_flags::CREATE == 0 { return Err(FsError::NotFound); }

                let (sec, off) = dir_insert(v, 
                    parent_cluster,
                    name83,
                    0,
                    0,
                    DIRENT_ATTR_ARCHIVE_FILE,
                )?;
                (sec, off, 0u32, 0u32)
            }
            Err(e) => return Err(e),
        };

    let mut entry = OpenFileEntry {
        in_use: false,
        generation: 0,
        dir_sector,
        dir_offset,
        name83: *name83,
        first_cluster,
        size,
        pos: 0,
        flags,
        dirty: false,
        entry_behind: false,
        cache_name,
    };

    // PENDING, then the dirent, then the old chain. A free first would leave a dirent over clusters the next allocation can hand out.
    if flags & open_flags::TRUNCATE != 0 && entry.size > 0 {
        let old_cluster = entry.first_cluster;

        let journal = JournalEntry {
            magic: JOURNAL_MAGIC,
            state: JOURNAL_PENDING,
            op_type: JOURNAL_OP_OVERWRITE,
            _pad: [0; 2],
            cluster: 0,
            fat_value: old_cluster,
            dir_sector,
            dir_offset,
            size: 0,
            _reserved: journal_slot_name(name83),
        };
        // No chain to order ahead of the record. Write-through still asks, so a device that cannot order refuses before the record is there.
        if !wb_active(v) { journal_barrier(v).map_err(|()| FsError::Io)?; }
        journaled(v, &journal, || {
            invalidate_handles(v, dir_sector, dir_offset);
            dir_update_meta(v, dir_sector, dir_offset, name83, 0, 0).map_err(|_| ())
        }).map_err(|()| FsError::Io)?;
        free_journaled(v, old_cluster, entry.size);

        entry.first_cluster = 0;
        entry.size = 0;
        entry.dirty = true;
        entry.entry_behind = true;
    }


    if flags & open_flags::APPEND != 0 {
        entry.pos = entry.size;
    }

    alloc_handle(v, entry)
}

#[inline]
pub fn fat32_read(file: Fat32File, buf: &mut [u8]) -> Result<usize, FsError> {
    fat32_read_on(&BOOT, file, buf)
}

/// Bytes read at the current position. 0 at EOF.
pub fn fat32_read_on(v: &'static Vol, file: Fat32File, buf: &mut [u8]) -> Result<usize, FsError> {
    if let Some(n) = snapshot_handle(v, file)?.cache_name {
        settle_cache(v, &n)?;
    }
    // With a page cache installed these reads are one-shot and retain nothing.
    fat32_read_with(v, file, buf, !crate::vfs::page_cache_installed())
}

/// `retain: false` does not install the data sectors.
fn fat32_read_with(v: &'static Vol, file: Fat32File, buf: &mut [u8], retain: bool) -> Result<usize, FsError> {
    let mut e = snapshot_handle(v, file)?;
    if e.flags & open_flags::READ == 0 { return Err(FsError::InvalidArg); }
    if e.pos >= e.size || buf.is_empty() { return Ok(0); }

    // One lock. `sector_index < spc` needs `bytes_per_clus == spc * 512` from the same mount.
    let (bytes_per_clus, spc, data_start) = {
        let fv = v.fat32.lock();
        (fv.bytes_per_clus, fv.secs_per_clus, fv.data_start)
    };
    if bytes_per_clus == 0 { return Err(FsError::NotMounted); }

    let max = (e.size - e.pos) as usize;
    let mut remaining = buf.len().min(max);
    let mut written = 0usize;
    // Next sector is this cluster or the next. A walk from the first per sector is quadratic.
    let mut at: Option<(u32, u32)> = None;

    while remaining > 0 {
        let cluster_index = e.pos / bytes_per_clus;
        let offset_in_cluster = (e.pos % bytes_per_clus) as usize;
        let cluster = match at {
            Some((i, c)) if i == cluster_index => c,
            Some((i, c)) if i + 1 == cluster_index => chain_step(v, c, cluster_index)?,
            _ => chain_nth(v, e.first_cluster, cluster_index)?,
        };
        at = Some((cluster_index, cluster));
        let first_sector = cluster_first_sector(data_start, cluster, spc)
            .ok_or(FsError::Io)?;

        // sector_index < spc, and cluster_first_sector proved first_sector + spc fits.
        let sector_index = (offset_in_cluster / SECTOR_SIZE) as u32;
        let offset_in_sector = offset_in_cluster % SECTOR_SIZE;
        let sec_num = first_sector + sector_index;

        let mut sec_buf = [0u8; SECTOR_SIZE];
        read_sector_with(v, sec_num, &mut sec_buf, retain).map_err(|()| FsError::Io)?;

        let avail_in_sector = SECTOR_SIZE - offset_in_sector;
        let chunk = remaining.min(avail_in_sector);
        buf[written..written + chunk]
            .copy_from_slice(&sec_buf[offset_in_sector..offset_in_sector + chunk]);

        written += chunk;
        remaining -= chunk;
        e.pos += chunk as u32;
    }


    with_handle(v, file, |slot| {
        slot.pos = e.pos;
        Ok(())
    })?;
    Ok(written)
}

#[inline]
pub fn fat32_write(file: Fat32File, buf: &[u8]) -> Result<usize, FsError> {
    fat32_write_on(&BOOT, file, buf)
}

/// Bytes written. A short write returns `Ok(n)`. Only a write that placed nothing returns `Err`, and a chain it started is freed.
/// Dirty pages are written back first and forgotten after. They are older than these bytes.
/// The handle goes on from the size it knows, so a file written this way has one writer: the flight recorder's log, which must not need a
/// mount, a descriptor or the leave of whoever's task flushes it. In the volume's turn and never the file's: a refusal is recorded, and
/// may be flushed, by a task that has some file's turn.
pub fn fat32_write_on(v: &'static Vol, file: Fat32File, buf: &[u8]) -> Result<usize, FsError> {
    let Some(n) = snapshot_handle(v, file)?.cache_name else { return fat32_write_raw(v, file, buf.len(), &mut hand_out(buf)) };
    settle_cache(v, &n)?;
    let r = {
        let _raw = v.raw.one(v.fs, &n);
        let r = fat32_write_raw(v, file, buf.len(), &mut hand_out(buf));
        // In the turn, while the name is still this file's. A write that placed nothing left the pages right, and its handle may have
        // ended.
        if r.is_ok() { crate::vfs::page_cache_expire(v.fs, Some(&n)); }
        r
    };
    // Out of it: dropping a page takes it from the programs that map it.
    if r.is_ok() { crate::vfs::page_cache_expire(v.fs, None); }
    r
}

/// Page cache not consulted. `write_at` is the cache's own write-back. `take` gives the `len` bytes, a run at a time.
/// A sector it gives short is not written, and the write ends before it, with no cluster linked for it.
fn fat32_write_raw(v: &'static Vol, file: Fat32File, len: usize, take: &mut Move<'_>) -> Result<usize, FsError> {
    if len == 0 { return Ok(0); }

    let mut e = snapshot_handle(v, file)?;
    if e.flags & open_flags::WRITE == 0 { return Err(FsError::InvalidArg); }


    if e.flags & open_flags::APPEND != 0 { e.pos = e.size; }

    // `pos + len` past `u32::MAX` is `NoSpace`, not an overflow abort.
    if e.pos.checked_add(len as u32).is_none() {
        return Err(FsError::NoSpace);
    }

    // One lock, as in `fat32_read`. `sector_index < spc` needs one mount's geometry.
    let (bytes_per_clus, spc, data_start) = {
        let fv = v.fat32.lock();
        (fv.bytes_per_clus, fv.secs_per_clus, fv.data_start)
    };
    if bytes_per_clus == 0 { return Err(FsError::NotMounted); }

    // The hole is device work. Past the bound, refuse before anything is taken.
    if e.pos > e.size
        && u64::from(e.pos - e.size) > MAX_HOLE_BYTES
        && !cfg!(feature = "fat-hole-unbounded-canary")
    {
        return Err(FsError::NoSpace);
    }

    // The first bytes before anything is allocated, zeroed or linked: another writer of the file goes on in a cluster it finds
    // linked, so one that would go back for want of bytes must never be there.
    let mut sector = [0u8; SECTOR_SIZE];
    let mut lent = RunBuf::lend(v, len);
    let buf: &mut [u8] = match lent.as_mut() {
        Some(b) => &mut b.bytes,
        None => &mut sector,
    };
    let first = Some(gather(e.pos, len, buf, take, 0)).filter(|g| !g.bytes.is_empty());
    if first.is_none() { return Ok(0); }

    let before = e;
    let mut fresh_first = None;
    if e.first_cluster < FAT32_FIRST_DATA_CLUSTER {
        let fresh = fat32_alloc_cluster_on(v).map_err(|()| FsError::NoSpace)?;

        e.first_cluster = fresh;
        e.dirty = true;
        fresh_first = Some(fresh);
    }

    // A seek past the size would otherwise expose the previous file's bytes.
    let mut written = 0usize;
    let mut first_link = None;
    let outcome = if e.pos > e.size {
        zero_fill_range(v, e.first_cluster, e.size, e.pos, bytes_per_clus, spc, data_start, &mut first_link)
    } else {
        Ok(())
    }
    .and_then(|()| {
        let mut chain = FileChain { v, bytes_per_clus, spc, data_start, first_link: &mut first_link, at: None };
        write_loop(&mut chain, &mut e, len, take, buf, first, &mut written)
    });

    // Nothing landed. A chain this call started is named by nothing, so it goes back.
    if written == 0 {
        if let Some(fresh) = fresh_first {
            free_or_leak(v, fresh);
            e = before;
        } else if cfg!(feature = "fat-stale-size-cut-canary") {
            cut_chain_beyond(v, e.first_cluster, e.size, bytes_per_clus);
        } else if let Some(anchor) = first_link {
            // Clusters this call linked go back. Another handle may have extended the file.
            if !cfg!(feature = "fat-hole-unbounded-canary") {
                cut_chain_after(v, anchor);
            }
        }
    }
    // Also after a failure, so what reached the device is counted.
    with_handle(v, file, |slot| {
        slot.pos = e.pos;
        slot.size = e.size;
        slot.first_cluster = e.first_cluster;
        slot.dirty = e.dirty;
        slot.entry_behind |= (e.size, e.first_cluster) != (before.size, before.first_cluster);
        Ok(())
    })?;
    match outcome {
        Err(err) if written == 0 => Err(err),
        _ => Ok(written),
    }
}

/// End of chain, then the tail. Best effort.
fn cut_chain_after(v: &'static Vol, anchor: u32) {
    let Ok(tail) = fat32_next_cluster(v, anchor) else { return };
    if tail < FAT32_FIRST_DATA_CLUSTER || tail >= FAT32_EOC { return; }
    let ended = fat32_write_fat_entry(v, anchor, FAT32_END_OF_CHAIN);
    leak_on_err(v, ended);
    if ended.is_ok() { free_or_leak(v, tail); }
}

/// `fat-stale-size-cut-canary` only: free clusters past `size`. The new end is written first.
/// What it cannot cut stays linked.
fn cut_chain_beyond(v: &'static Vol, first: u32, size: u32, bytes_per_clus: u32) {
    if first < FAT32_FIRST_DATA_CLUSTER || bytes_per_clus == 0 { return; }
    let keep = size.div_ceil(bytes_per_clus).max(1);
    let Ok(last) = chain_nth(v, first, keep - 1) else { return };
    let Ok(tail) = fat32_next_cluster(v, last) else { return };
    if tail < FAT32_FIRST_DATA_CLUSTER || tail >= FAT32_EOC { return; }
    if fat32_write_fat_entry(v, last, FAT32_END_OF_CHAIN).is_ok() {
        free_or_leak(v, tail);
    }
}

#[inline]
pub fn fat32_seek(file: Fat32File, whence: SeekFrom) -> Result<u32, FsError> {
    fat32_seek_on(&BOOT, file, whence)
}

/// Past EOF is allowed. Clusters wait for a write.
pub fn fat32_seek_on(v: &'static Vol, file: Fat32File, whence: SeekFrom) -> Result<u32, FsError> {
    with_handle(v, file, |e| {
        let new = match whence {
            SeekFrom::Start(p) => p,
            SeekFrom::Current(d) => {
                if d >= 0 { e.pos.saturating_add(d as u32) }
                else { e.pos.saturating_sub((-d) as u32) }
            }
            SeekFrom::End(d) => {
                if d >= 0 { e.size.saturating_add(d as u32) }
                else { e.size.saturating_sub((-d) as u32) }
            }
        };
        e.pos = new;
        Ok(new)
    })
}

#[inline]
pub fn fat32_fsync(file: Fat32File) -> Result<(), FsError> {
    fat32_fsync_on(&BOOT, file)
}

/// Data and chain, then the directory entry, then a flush. The entry first would name a tail the device may not have.
/// `Unsupported` does not stop the entry. `dirty` stays set unless the flush after it was confirmed.
pub fn fat32_fsync_on(v: &'static Vol, file: Fat32File) -> Result<(), FsError> {
    let snapshot = snapshot_handle(v, file)?;
    if !snapshot.dirty { return Ok(()); }
    match order_barrier(v) {
        Ok(()) | Err(FsError::Unsupported) => {}
        Err(e) => return Err(e),
    }
    if snapshot.entry_behind || cfg!(feature = "fat-inside-write-entry-canary") {
        let _raw = snapshot.cache_name.as_ref().map(|n| v.raw.one(v.fs, n));
        // Again: a cut or an unlink that had the turn before this ended the handle, and its chain is not the file's any more.
        let snapshot = snapshot_handle(v, file)?;
        let _m = mutation_claim(v);
        dir_update_meta(v,
            snapshot.dir_sector,
            snapshot.dir_offset,
            &snapshot.name83,
            snapshot.first_cluster,
            snapshot.size,
        )?;
    }
    let _ = journal_settle(v);
    device_flush(v)?;
    wb_take_error(v)?;
    with_handle(v, file, |e| { (e.dirty, e.entry_behind) = (false, false); Ok(()) })
}

#[inline]
pub fn fat32_close(file: Fat32File) -> Result<(), FsError> {
    fat32_close_on(&BOOT, file)
}

/// Released either way. The result is the fsync's: `Ok` means the entry and the flush were confirmed.
pub fn fat32_close_on(v: &'static Vol, file: Fat32File) -> Result<(), FsError> {
    let synced = fat32_fsync_on(v, file);
    with_handle(v, file, |e| {
        e.in_use = false;
        e.dirty = false;
        e.pos = 0;
        e.size = 0;
        e.first_cluster = 0;
        Ok(())
    })?;
    // Without a flush the entry is still written.
    if synced != Err(FsError::Unsupported) { entry_on_err(v, synced.map_err(|_| ())); }
    synced
}

/// The entry goes in a later epoch than the data and the chain, and nothing is flushed. `fat32_close` is the durable close.
/// Write-back writes the entry ahead. Write-through flushes, then writes it.
pub fn fat32_release(v: &'static Vol, file: Fat32File) -> Result<(), FsError> {
    let snapshot = snapshot_handle(v, file)?;
    let behind = snapshot.dirty && (snapshot.entry_behind || cfg!(feature = "fat-inside-write-entry-canary"));
    let r = if behind && wb_active(v) && !cfg!(feature = "fw-entry-per-write-canary") {
        let _m = mutation_claim(v);
        dir_update_meta_in(v, snapshot.dir_sector, snapshot.dir_offset, &snapshot.name83,
            snapshot.first_cluster, snapshot.size, true)
    } else if behind {
        match order_barrier(v) {
            Ok(()) | Err(FsError::Unsupported) => {
                let _m = mutation_claim(v);
                dir_update_meta(v, snapshot.dir_sector, snapshot.dir_offset, &snapshot.name83,
                    snapshot.first_cluster, snapshot.size)
            }
            Err(e) => Err(e),
        }
    } else {
        Ok(())
    };
    // The handle goes, and with it the only trace of the chain and size the entry did not take.
    entry_on_err(v, r.map_err(|_| ()));
    with_handle(v, file, |e| {
        e.in_use = false;
        e.dirty = false;
        e.pos = 0;
        e.size = 0;
        e.first_cluster = 0;
        Ok(())
    })?;
    r
}

#[inline]
pub fn fat32_file_stat(file: Fat32File) -> Result<(u32, u32), FsError> {
    fat32_file_stat_on(&BOOT, file)
}

/// `(position, size)`.
pub fn fat32_file_stat_on(v: &'static Vol, file: Fat32File) -> Result<(u32, u32), FsError> {
    with_handle(v, file, |e| Ok((e.pos, e.size)))
}

#[inline]
pub fn fat32_opendir(_vol: Volume, path: &[u8]) -> Result<Fat32DirIter, FsError> {
    fat32_opendir_on(&BOOT, _vol, path)
}

/// Iterator over the live short-name entries. `b"/"` is the root.
pub fn fat32_opendir_on(v: &'static Vol, _vol: Volume, path: &[u8]) -> Result<Fat32DirIter, FsError> {
    if !fat32_mounted_on(v) { return Err(FsError::NotMounted); }
    let mut comps: [&[u8]; FAT32_MAX_PATH_DEPTH] = [&[]; FAT32_MAX_PATH_DEPTH];
    let n = split_path(path, &mut comps)?;
    let root_cluster = v.fat32.lock().root_cluster;
    let mut dir_cluster = root_cluster;
    for i in 0..n {
        let name83 = component_to_83(comps[i]).ok_or(FsError::InvalidArg)?;
        let loc = dir_find_in(v, dir_cluster, &name83)?;
        if loc.attr & ATTR_DIRECTORY == 0 { return Err(FsError::WrongType); }
        if loc.first_cluster < FAT32_FIRST_DATA_CLUSTER { return Err(FsError::NotFound); }
        dir_cluster = loc.first_cluster;
    }
    let mut walk = { let fv = v.fat32.lock(); ChainWalk::for_volume(fv.fat_sz32, fv.data_clusters) };
    // First visit is this cluster, so a self-link shows up on the first advance.
    walk.visit(dir_cluster);
    Ok(Fat32DirIter {
        v,
        cluster: dir_cluster,
        sector_in_cluster: 0,
        entry_in_sector: 0,
        slot: 0,
        done: false,
        failed: false,
        walk,
    })
}

impl Fat32DirIter {
    /// The next cluster of the chain. One that cannot be followed is `Io`, now and on every later call.
    fn advance(&mut self) -> Result<(), FsError> {
        self.sector_in_cluster = 0;
        // Asked at the advance, so calling `next` again on the same cluster does not consume budget.
        match fat32_next_cluster(self.v, self.cluster) {
            Ok(n) if self.walk.visit(n) => {
                self.cluster = n;
                Ok(())
            }
            _ => {
                self.failed = true;
                Err(FsError::Io)
            }
        }
    }

    /// Go on from slot `slot`, reading no slot before it. Past the chain, the walk is over.
    /// Gate canary `dir-cursor-canary`: every listing starts over.
    fn skip_to(&mut self, slot: u64) -> Result<(), FsError> {
        if cfg!(feature = "dir-cursor-canary") { return Ok(()); }
        let per_cluster = u64::from(self.v.fat32.lock().secs_per_clus) * FAT32_DIRENTS_PER_SECTOR as u64;
        while !self.done && per_cluster != 0 && slot - self.slot >= per_cluster {
            self.slot += per_cluster;
            self.advance()?;
            if self.cluster < FAT32_FIRST_DATA_CLUSTER || self.cluster >= FAT32_EOC { self.done = true; }
        }
        let rest = (slot - self.slot) as usize;
        self.sector_in_cluster = (rest / FAT32_DIRENTS_PER_SECTOR) as u32;
        self.entry_in_sector = rest % FAT32_DIRENTS_PER_SECTOR;
        self.slot = slot;
        Ok(())
    }

    /// Next live entry, or `None` at the end of the directory. A sector that does not read or a chain that cannot be followed is `Io`,
    /// now and on every later call: what was listed is not the whole directory.
    pub fn next(&mut self) -> Result<Option<DirEntryInfo>, FsError> {
        let v = self.v;
        if self.failed { return Err(FsError::Io); }
        if self.done { return Ok(None); }
        let (spc, data_start) = {
            let fv = v.fat32.lock();
            (fv.secs_per_clus, fv.data_start)
        };
        loop {
            if self.cluster < FAT32_FIRST_DATA_CLUSTER || self.cluster >= FAT32_EOC {
                self.done = true;
                return Ok(None);
            }
            // A crafted cluster that maps nowhere ends the walk.
            let first_sector = match cluster_first_sector(data_start, self.cluster, spc) {
                Some(v) => v,
                None => {
                    self.failed = true;
                    return Err(FsError::Io);
                }
            };
            while self.sector_in_cluster < spc {
                // sector_in_cluster < spc, and cluster_first_sector proved first_sector + spc fits.
                let sec_num = first_sector + self.sector_in_cluster;
                let mut buf = [0u8; SECTOR_SIZE];
                if read_sector(v, sec_num, &mut buf).is_err() {
                    self.failed = true;
                    return Err(FsError::Io);
                }
                while self.entry_in_sector < FAT32_DIRENTS_PER_SECTOR {
                    let off = self.entry_in_sector * FAT32_DIR_ENTRY_SIZE;
                    let first_byte = buf[off + DIRENT_OFF_NAME];
                    self.entry_in_sector += 1;
                    self.slot += 1;
                    if first_byte == DIRENT_MARK_END {
                        self.done = true;
                        return Ok(None);
                    }
                    if first_byte == DIRENT_MARK_DELETED { continue; }
                    let attr = buf[off + DIRENT_OFF_ATTR];
                    if attr == ATTR_LFN { continue; }
                    if attr & ATTR_VOLUME_ID != 0 { continue; }
                    let mut name83 = [0u8; 11];
                    name83[..8].copy_from_slice(&buf[off + DIRENT_OFF_NAME..off + DIRENT_OFF_NAME + 8]);
                    name83[8..11].copy_from_slice(&buf[off + DIRENT_OFF_EXT..off + DIRENT_OFF_EXT + 3]);
                    if !name_listable(&name83) { continue; }
                    let (name_buf, name_len) = format_83_name(&name83);
                    let hi = u16::from_le_bytes([
                        buf[off + DIRENT_OFF_FST_CLUS_HI],
                        buf[off + DIRENT_OFF_FST_CLUS_HI + 1],
                    ]) as u32;
                    let lo = u16::from_le_bytes([
                        buf[off + DIRENT_OFF_FST_CLUS_LO],
                        buf[off + DIRENT_OFF_FST_CLUS_LO + 1],
                    ]) as u32;
                    let size = u32::from_le_bytes([
                        buf[off + DIRENT_OFF_FILE_SIZE],
                        buf[off + DIRENT_OFF_FILE_SIZE + 1],
                        buf[off + DIRENT_OFF_FILE_SIZE + 2],
                        buf[off + DIRENT_OFF_FILE_SIZE + 3],
                    ]);
                    return Ok(Some(DirEntryInfo {
                        name: name_buf,
                        name_len: name_len as u8,
                        size,
                        is_dir: attr & ATTR_DIRECTORY != 0,
                        first_cluster: (hi << 16) | lo,
                    }));
                }
                self.entry_in_sector = 0;
                self.sector_in_cluster += 1;
            }
            self.advance()?;
        }
    }
}

#[inline]
pub fn fat32_mkdir(_vol: Volume, path: &[u8]) -> Result<(), FsError> {
    fat32_mkdir_on(&BOOT, _vol, path)
}

/// Parent must exist. The new cluster holds `.` and `..`.
pub fn fat32_mkdir_on(v: &'static Vol, _vol: Volume, path: &[u8]) -> Result<(), FsError> {
    if !fat32_mounted_on(v) { return Err(FsError::NotMounted); }
    let (parent_cluster, last) = resolve_parent(v, path)?;
    let name83 = component_to_83(last).ok_or(FsError::InvalidArg)?;


    let _m = mutation_claim(v);

    match dir_find_in(v, parent_cluster, &name83) {
        Ok(_) => return Err(FsError::Exists),
        Err(FsError::NotFound) => {}
        // A directory that cannot be read to its end may hold the name.
        Err(e) => return Err(e),
    }


    let new_clus = fat32_alloc_cluster_on(v).map_err(|()| FsError::NoSpace)?;
    let (spc, data_start) = {
        let fv = v.fat32.lock();
        (fv.secs_per_clus, fv.data_start)
    };
    let first_sector = match cluster_first_sector(data_start, new_clus, spc) {
        Some(v) => v,
        None => { free_or_leak(v, new_clus); return Err(FsError::Io); }
    };
    let mut buf = [0u8; SECTOR_SIZE];

    let mut dot_name = [b' '; 11];
    dot_name[0] = b'.';
    write_dirent_into_buf(&mut buf, 0, &dot_name, new_clus, 0, DIRENT_ATTR_SUBDIR);
    // Root's parent is stored as 0.
    let root_cluster = v.fat32.lock().root_cluster;
    let dotdot_target = if parent_cluster == root_cluster { 0 } else { parent_cluster };
    let mut dotdot_name = [b' '; 11];
    dotdot_name[0] = b'.';
    dotdot_name[1] = b'.';
    write_dirent_into_buf(
        &mut buf,
        FAT32_DIR_ENTRY_SIZE,
        &dotdot_name,
        dotdot_target,
        0,
        DIRENT_ATTR_SUBDIR,
    );
    // Nothing names the cluster yet. A failed write frees it.
    if write_sector(v, first_sector, &buf).is_err() {
        free_or_leak(v, new_clus);
        return Err(FsError::Io);
    }

    let zero = [0u8; SECTOR_SIZE];
    for s in 1..spc {
        // s < spc, and cluster_first_sector proved first_sector + spc fits.
        if write_sector(v, first_sector + s, &zero).is_err() {
            free_or_leak(v, new_clus);
            return Err(FsError::Io);
        }
    }

    // Cluster and FAT mark before the parent's entry. A cut that keeps the entry lists whatever the cluster held.
    // `Unsupported` orders nothing.
    if !cfg!(feature = "mkdir-unordered-canary")
        && !matches!(order_barrier(v), Ok(()) | Err(FsError::Unsupported))
    {
        free_or_leak(v, new_clus);
        return Err(FsError::Io);
    }

    match dir_insert(v, parent_cluster, &name83, new_clus, 0, DIRENT_ATTR_SUBDIR) {
        Ok(_) => Ok(()),
        Err(e) => {
            free_unnamed(v, parent_cluster, &name83, new_clus);
            Err(e)
        }
    }
}


impl Volume {
    pub const fn assume_mounted() -> Self { Volume { _private: () } }
}

/// One volume's backend. The VFS tells them apart by address.
pub struct Fat32Fs { vol: &'static Vol }

/// The boot volume's backend. Page cache and unmount name it by address.
pub static FAT32_FS: Fat32Fs = Fat32Fs { vol: &BOOT };

impl Fat32Fs {
    /// This volume's backend. The VFS tells them apart by address.
    pub const fn of(v: &'static Vol) -> Fat32Fs {
        Fat32Fs { vol: v }
    }

    /// Zeros from `from` to `to`, `SWAP_ZERO_CHUNK` at a time. A failure is cut back to `from`.
    fn grow_with_zeros(&self, key: &crate::vfs::InodeKey, from: u32, to: u32) -> Result<(), crate::vfs::FsErr> {
        use crate::vfs::{FileSystem as _, FsErr};
        let zeros = [0u8; SWAP_ZERO_CHUNK];
        // Canary: the whole-file buffer a grow used to take.
        #[cfg(feature = "fat-truncate-heap-canary")]
        let _whole = alloc::vec![0u8; (to - from) as usize];
        let mut at = from;
        let r = loop {
            if at >= to { break Ok(()); }
            let n = ((to - at) as usize).min(zeros.len());
            match self.write_at(key, at as u64, &zeros[..n]) {
                Ok(w) if w == n => at += n as u32,
                Ok(_) => break Err(FsErr::NoSpace),
                Err(e) => break Err(e),
            }
        };
        if r.is_err() {
            let _ = self.truncate(key, from as u64);
        }
        r
    }
}

/// One 8.3 name is 12 bytes. A deeper path is `key_of_path`'s problem.
const _: () = assert!(12 < crate::vfs::PATH_KEY_LEN);


#[inline]
fn named(v: &'static Vol, key: &crate::vfs::InodeKey) -> Option<FName> {
    FName::of_key(v, key).ok()
}

/// A name no directory can hold is absent. A directory that cannot be read is not.
fn of_key_or_absent(v: &'static Vol, key: &crate::vfs::InodeKey) -> Result<FName, crate::vfs::FsErr> {
    FName::of_key(v, key).map_err(|e| if e == FsError::Io { crate::vfs::FsErr::Io } else { crate::vfs::FsErr::NotFound })
}

/// Lookups of one read before its failure is the medium's and not a writer's.
const READ_TRIES: usize = 8;

/// The file `key` names now, from `offset`. A chain cut by a writer in the middle of the walk is looked up again.
fn read_named(
    v: &'static Vol, key: &crate::vfs::InodeKey, offset: u32, dst: &mut [u8], retain: bool,
) -> Result<usize, crate::vfs::FsErr> {
    use core::sync::atomic::Ordering::Acquire;
    use crate::vfs::FsErr;
    let f = FName::of_key(v, key).map_err(fs_err)?;
    let mut failed = FsErr::Io;
    for _ in 0..READ_TRIES {
        let gen = v.write_gen.load(Acquire);
        let r = match lookup_entry(v, f.dir, &f.name) {
            Ok(e) if e.attr & ATTR_DIRECTORY != 0 => return Err(FsErr::IsDir),
            Ok(e) => fat32_read_range_on(v, e.cluster, e.size, offset, dst, retain),
            Err(FsError::NotFound) => return Err(FsErr::Stale),
            Err(e) => Err(e),
        };
        match r {
            Ok(n) => return Ok(n),
            Err(e) => failed = fs_err(e),
        }
        if v.write_gen.load(Acquire) == gen { break; }
    }
    Err(failed)
}

impl Fat32Fs {
    /// In place at `offset`, in a file that is there: a write that made one would bring back a name unlinked under it.
    /// `inside`: what lies past the end is dropped and counts as written.
    fn write_taking(
        &self, key: &crate::vfs::InodeKey, offset: u64, len: usize, take: &mut Move<'_>, inside: bool,
    ) -> Result<usize, crate::vfs::FsErr> {
        use crate::vfs::FsErr;
        let v = self.vol;
        let offset = u32::try_from(offset).map_err(|_| FsErr::Io)?;
        let _raw = v.raw.one(v.fs, key);
        let f = of_key_or_absent(v, key).map_err(|e| if e == FsErr::NotFound { FsErr::Stale } else { e })?;
        let t0 = crate::census::now();
        let file = open_at(v,
            f.dir,
            &f.name,
            open_flags::WRITE | if cfg!(feature = "gone-name-comes-back-canary") { open_flags::CREATE } else { 0 },
            None,
        ).map_err(|e| if e == FsError::NotFound { FsErr::Stale } else { FsErr::Io })?;
        let t1 = crate::census::now();
        crate::census::add(crate::census::W_LOOKUP, t0, t1);
        let room = fat32_file_stat_on(v, file).map_or(0, |(_, size)| size.saturating_sub(offset) as usize);
        let fits = if inside { len.min(room) } else { len };
        let result = match fat32_seek_on(v, file, SeekFrom::Start(offset)) {
            Ok(_)  => fat32_write_raw(v, file, fits, take).map_err(|_| ()),
            Err(_) => Err(()),
        };
        let t2 = crate::census::now();
        crate::census::add(crate::census::W_DATA, t1, t2);
        // The entry follows in a later epoch. `fsync` is the durability point.
        let released = fat32_release(v, file);
        crate::census::add(crate::census::W_ENTRY, t2, crate::census::now());
        match (result, released) {
            (Ok(n), Ok(())) => Ok(if n == fits { len } else { n }),
            _ => Err(crate::vfs::FsErr::Io),
        }
    }
}

impl crate::vfs::FileSystem for Fat32Fs {
    #[inline]
    fn fs_type(&self) -> u32 { self.vol.knobs.fs_type }
    fn follows_links(&self) -> bool { false }
    fn turns(&self) -> &'static crate::vfs::Turns { &self.vol.files }

    #[inline]
    fn mount(&self) -> Result<(), crate::vfs::FsErr> { fat32_mount_on(self.vol).map_err(|()| crate::vfs::FsErr::Io) }

    #[inline]
    fn sync(&self) -> Result<(), crate::vfs::FsErr> { fat32_sync_on(self.vol).map_err(|()| crate::vfs::FsErr::Io) }

    /// One ticket for the volume. `None` where no `fs-wb` task serves it, and the caller syncs inline.
    #[inline]
    fn flush_request(&self) -> Option<u64> {
        let v = self.vol;
        if v.knobs.ticketed { Some(fat32_flush_request_on(v)) } else { None }
    }

    #[inline]
    fn flush_done(&self, t: u64) -> Option<Result<(), crate::vfs::FsErr>> {
        fat32_flush_done(t).map(|r| r.map_err(fs_err))
    }

    fn names_fold(&self) -> bool { true }

    /// Canonical path. A leading, trailing, or doubled slash names nothing.
    #[inline]
    fn key_for(&self, name: &[u8]) -> Option<crate::vfs::InodeKey> {
        if name.first() == Some(&b'/') || name.last() == Some(&b'/') || name.windows(2).any(|w| w == b"//") {
            return None;
        }
        key_of_path(name)
    }

    /// Cookie is the start cluster. DOS stamps are Unix seconds, local time, 0 for a stamp of 0.
    #[inline]
    fn stat(&self, key: &crate::vfs::InodeKey) -> Result<crate::vfs::FileStat, crate::vfs::FsErr> {
        let v = self.vol;
        let f = of_key_or_absent(v, key)?;
        let e = lookup_entry(v, f.dir, &f.name).map_err(fs_err)?;
        let is_dir = e.attr & ATTR_DIRECTORY != 0;
        let mut st = if is_dir {
            crate::vfs::FileStat::dir(e.size as u64)
        } else {
            crate::vfs::FileStat::file(e.size as u64, e.cluster)
        };
        st.cookie = e.cluster;
        if e.attr & ATTR_READ_ONLY != 0 { st.mode &= !0o222; }
        st.mtime = dos_to_unix(e.wrt_date, e.wrt_time);
        st.ctime = st.mtime;
        st.atime = dos_to_unix(e.acc_date, 0);
        Ok(st)
    }

    #[inline]
    fn read_all(
        &self,
        _key: &crate::vfs::InodeKey,
        st: &crate::vfs::FileStat,
        dst: &mut [u8],
    ) -> Result<usize, crate::vfs::FsErr> {
        let v = self.vol;
        let want = dst.len().min(usize::try_from(st.size).unwrap_or(usize::MAX));
        // Cookie is the start cluster `stat` already found.
        let n = fat32_read_chain_on(v, st.cookie, dst);
        if n < want { Err(crate::vfs::FsErr::Io) } else { Ok(n) }
    }

    #[inline]
    fn write_all(&self, key: &crate::vfs::InodeKey, src: &[u8]) -> Result<(), crate::vfs::FsErr> {
        let v = self.vol;
        let f = named(v, key).ok_or(crate::vfs::FsErr::Io)?;
        // Queued under write-back. Close is not durability. `fsync` is.
        write_file_queued_at(v, &f, src).map_err(|()| crate::vfs::FsErr::Io)
    }

    /// Dirent first, then the chain. The reverse can hand the clusters out while the name still points at them.
    #[inline]
    fn unlink(&self, key: &crate::vfs::InodeKey) -> Result<(), crate::vfs::FsErr> {
        let v = self.vol;
        let f = named(v, key).ok_or(crate::vfs::FsErr::Io)?;
        unlink_at(v, &f).map_err(|()| crate::vfs::FsErr::Io)
    }

    /// Read-only opens do not load the whole file.
    #[inline]
    fn stream_reads(&self) -> bool { true }

    /// Writes go to the file in place. A write is not atomic. An atomic replace is a temp file, fsync, then rename.
    #[inline]
    fn streaming(&self) -> bool { !cfg!(feature = "fat-proxy-writes-canary") }

    /// Read-only opens keep the read handle.
    #[inline]
    fn ro_handles(&self) -> bool { true }

    /// `read_at` and `write_at` back the page cache when one is installed.
    #[inline]
    fn page_cached(&self) -> bool { true }

    /// Start cluster in the low 32 bits, `write_gen` in the high 32.
    #[inline]
    fn read_handle(&self, cookie: u32) -> u64 {
        let v = self.vol;
        ((v.write_gen.load(core::sync::atomic::Ordering::Acquire) as u64) << 32) | cookie as u64
    }

    /// The start cluster `stat` reports now. A replaced name does not match.
    #[inline]
    fn handle_names(&self, handle: u64, cookie: u32) -> bool {
        handle as u32 == cookie
    }

    /// Start cluster and size, valid while `write_epoch` has not moved. `None` for a directory, an empty file, or a lookup a write overlapped.
    fn content_stamp(&self, key: &crate::vfs::InodeKey) -> Option<crate::vfs::ContentStamp> {
        let v = self.vol;
        let f = named(v, key)?;
        let epoch = fat32_write_epoch_on(v);
        let e = lookup_entry(v, f.dir, &f.name).ok()?;
        if e.attr & ATTR_DIRECTORY != 0 || e.cluster < 2 || e.size == 0 {
            return None;
        }
        if fat32_write_epoch_on(v) != epoch {
            return None;
        }
        Some(crate::vfs::ContentStamp {
            fs: v.knobs.stamp, epoch, id: e.cluster as u64, size: e.size as u64,
        })
    }

    /// Size, directory bit, start cluster. No date conversion.
    #[inline]
    fn stat_brief(&self, key: &crate::vfs::InodeKey) -> Result<(u64, bool, u32), crate::vfs::FsErr> {
        let v = self.vol;
        let f = of_key_or_absent(v, key)?;
        let e = lookup_entry(v, f.dir, &f.name).map_err(fs_err)?;
        Ok((e.size as u64, e.attr & ATTR_DIRECTORY != 0, e.cluster))
    }

    /// While `write_gen` matches, the chain from the open still holds. Otherwise look the name up. The old chain may be another file's.
    fn read_at_handle(
        &self,
        key: &crate::vfs::InodeKey,
        handle: u64,
        size: u64,
        offset: u64,
        dst: &mut [u8],
    ) -> Result<usize, crate::vfs::FsErr> {
        let v = self.vol;
        let offset = match u32::try_from(offset) { Ok(o) => o, Err(_) => return Ok(0) };
        let gen = v.write_gen.load(core::sync::atomic::Ordering::Acquire);
        if (handle >> 32) as u32 == gen && size <= u32::MAX as u64 {
            let r = fat32_read_range_on(v, handle as u32, size as u32, offset, dst, true);
            if r.is_ok() || v.write_gen.load(core::sync::atomic::Ordering::Acquire) == gen {
                return r.map_err(fs_err);
            }
        }
        read_named(v, key, offset, dst, true)
    }

    /// One walk to `offset`, then forward. Data stays in the page cache, not again in the block cache.
    #[inline]
    fn read_at(&self, key: &crate::vfs::InodeKey, offset: u64, dst: &mut [u8]) -> Result<usize, crate::vfs::FsErr> {
        let v = self.vol;
        // Past 4 GiB is past EOF.
        let offset = match u32::try_from(offset) { Ok(o) => o, Err(_) => return Ok(0) };
        read_named(v, key, offset, dst, !crate::vfs::page_cache_installed())
    }

    fn read_before_error(&self, key: &crate::vfs::InodeKey, offset: u64, dst: &mut [u8]) -> Result<usize, crate::vfs::FsErr> {
        read_before_error(self.vol, key, offset, dst)
    }

    // No `read_with`: what the page cache does not hold comes from the device, which fills a buffer.

    #[inline]
    fn write_at(&self, key: &crate::vfs::InodeKey, offset: u64, src: &[u8]) -> Result<usize, crate::vfs::FsErr> {
        self.write_taking(key, offset, src.len(), &mut hand_out(src), false)
    }

    fn write_inside(&self, key: &crate::vfs::InodeKey, offset: u64, src: &[u8]) -> Result<usize, crate::vfs::FsErr> {
        self.write_taking(key, offset, src.len(), &mut hand_out(src), true)
    }

    fn write_with(&self, key: &crate::vfs::InodeKey, offset: u64, len: usize, take: &mut Move<'_>) -> Option<Result<usize, crate::vfs::FsErr>> {
        Some(self.write_taking(key, offset, len, take, false))
    }

    /// An empty file, only when no entry exists. An existing entry is left alone.
    fn create(&self, key: &crate::vfs::InodeKey) -> Result<(), crate::vfs::FsErr> { make_empty(self.vol, key, There::Keep) }

    fn create_new(&self, key: &crate::vfs::InodeKey) -> Result<(), crate::vfs::FsErr> { make_empty(self.vol, key, There::Refuse) }

    /// Zero resets in place, a shrink cuts, a grow writes zeros and a failure cuts back. 4 GiB or more is `NoSpace`. A directory is `Invalid`.
    fn truncate(&self, key: &crate::vfs::InodeKey, len: u64) -> Result<(), crate::vfs::FsErr> {
        let v = self.vol;
        let t0 = crate::census::now();
        let r = (|| -> Result<(), crate::vfs::FsErr> {
            use crate::vfs::FsErr;
            let f = FName::of_key(v, key).map_err(fs_err)?;
            let e = lookup_entry(v, f.dir, &f.name).map_err(fs_err)?;
            if e.attr & ATTR_DIRECTORY != 0 { return Err(FsErr::Invalid); }
            if len == e.size as u64 { return Ok(()); }
            if len == 0 && cfg!(feature = "fat-proxy-writes-canary") {
                return write_file_queued_at(v, &f, &[]).map_err(|()| FsErr::Io);
            }
            if len == 0 {
                // Entry first (no chain, size 0), then the old chain, never the same epoch. A cut leaks or leaves the old file. A live entry over free clusters does not happen.
                // Write-back holds the chain and writes the entry ahead. Write-through orders the entry, then frees.
                // Read again under the claim. The chain freed is the one the entry names now.
                let _raw = v.raw.one(v.fs, key);
                let _m = mutation_claim(v);
                let e = lookup_entry(v, f.dir, &f.name).map_err(fs_err)?;
                if e.attr & ATTR_DIRECTORY != 0 { return Err(FsErr::Invalid); }
                let (sector, off) = find_dirent_location(v, f.dir, &f.name).map_err(|()| FsErr::Io)?;
                let ahead = defer_frees(v) && !cfg!(feature = "fw-entry-per-write-canary");
                invalidate_handles(v, sector, off);
                let emptied = dirent_clus_size_in(v, sector, off, 0, 0, ahead);
                leak_on_err(v, emptied);
                emptied.map_err(|()| FsErr::Io)?;
                free_dropped(v, e.cluster, e.size)?;
                return Ok(());
            }
            let want = u32::try_from(len).map_err(|_| FsErr::NoSpace)?;
            if want > e.size {
                self.grow_with_zeros(key, e.size, want)
            } else {
                let _raw = v.raw.one(v.fs, key);
                let _m = mutation_claim(v);
                let e = lookup_entry(v, f.dir, &f.name).map_err(fs_err)?;
                if want < e.size { fat32_trim_file(v, &f, e, want) } else { Ok(()) }
            }
        })();
        crate::census::add(crate::census::TRUNC, t0, crate::census::now());
        r
    }

    /// Dirent first, then the chain. `NotEmpty` when anything besides `.` and `..` is there. A file is `NotDir`.
    fn rmdir(&self, name: &[u8]) -> Result<(), crate::vfs::FsErr> {
        let v = self.vol;
        use crate::vfs::FsErr;
        let key = self.key_for(name).ok_or(FsErr::Invalid)?;
        let f = FName::of_key(v, &key).map_err(fs_err)?;
        // Emptiness and the removal share the claim a create takes.
        let cluster = {
            let _m = mutation_claim(v);
            let e = lookup_entry(v, f.dir, &f.name).map_err(fs_err)?;
            if e.attr & ATTR_DIRECTORY == 0 { return Err(FsErr::NotDir); }
            if !fat32_dir_is_empty(v, e.cluster).map_err(|()| FsErr::Io)? { return Err(FsErr::NotEmpty); }
            unlink_inner(v, f.dir, &f.name).map_err(|()| FsErr::Io)?
        };
        if cluster >= FAT32_FIRST_DATA_CLUSTER { free_or_leak(v, cluster); }
        Ok(())
    }

    /// The volume's journal and flush. No per-file dirty state here.
    fn fsync(&self, _key: &crate::vfs::InodeKey) -> Result<(), crate::vfs::FsErr> {
        let v = self.vol;
        fat32_sync_checked_on(v).map_err(fs_err)
    }

    /// Grow writes zeros, shrink to zero is the truncate, any other shrink cuts. Durable on return. 4 GiB or more is `NoSpace`.
    fn swap_resize(&self, key: &crate::vfs::InodeKey, len: u64) -> Result<(), crate::vfs::FsErr> {
        let v = self.vol;
        use crate::vfs::FsErr;
        let f = FName::of_key(v, key).map_err(fs_err)?;
        let e = lookup_entry(v, f.dir, &f.name).map_err(fs_err)?;
        if e.attr & ATTR_DIRECTORY != 0 { return Err(FsErr::Invalid); }
        let want = u32::try_from(len).map_err(|_| FsErr::NoSpace)?;
        if want > e.size {
            self.grow_with_zeros(key, e.size, want)?;
        } else if want == 0 && e.size != 0 {
            self.truncate(key, 0)?;
        } else if want < e.size {
            let _raw = v.raw.one(v.fs, key);
            let _m = mutation_claim(v);
            let e = lookup_entry(v, f.dir, &f.name).map_err(fs_err)?;
            if want < e.size { fat32_trim_file(v, &f, e, want)?; }
        }
        fat32_sync_checked_on(v).map_err(fs_err)
    }

    /// Contiguous clusters are one run. `dev_lba` adds the volume's first sector. Shorter than `len` is `Invalid`.
    fn swap_runs(
        &self,
        key: &crate::vfs::InodeKey,
        len: u64,
        out: &mut [crate::vfs::SectorRun],
    ) -> Result<usize, crate::vfs::FsErr> {
        let v = self.vol;
        use crate::vfs::{FsErr, SectorRun};
        // The swap layer writes these sectors itself. A volume whose check failed is `ReadOnly`.
        if writers_wait(v) { return Err(FsErr::ReadOnly); }
        let f = FName::of_key(v, key).map_err(fs_err)?;
        let e = lookup_entry(v, f.dir, &f.name).map_err(fs_err)?;
        if e.attr & ATTR_DIRECTORY != 0 || len > e.size as u64 { return Err(FsErr::Invalid); }
        let mut left = len.div_ceil(SECTOR_SIZE as u64);
        if left == 0 { return Ok(0); }
        let (spc, data_start, fat_sz32, data_clusters) = {
            let fv = v.fat32.lock();
            (fv.secs_per_clus, fv.data_start, fv.fat_sz32, fv.data_clusters)
        };
        let mut walk = ChainWalk::for_volume(fat_sz32, data_clusters);
        let (mut cl, mut n) = (e.cluster, 0usize);
        while left > 0 {
            if cl < FAT32_FIRST_DATA_CLUSTER || cl >= FAT32_EOC || !walk.visit(cl) { return Err(FsErr::Invalid); }
            let first = cluster_first_sector(data_start, cl, spc).ok_or(FsErr::Invalid)?;
            let take = left.min(spc as u64) as u32;
            let lba = dev_lba(v, first as u64);
            match n.checked_sub(1).map(|i| out[i]) {
                Some(r) if r.lba + r.sectors as u64 == lba => out[n - 1].sectors += take,
                _ => {
                    if n == out.len() { return Err(FsErr::NoSpace); }
                    out[n] = SectorRun { lba, sectors: take };
                    n += 1;
                }
            }
            left -= take as u64;
            if left > 0 { cl = fat32_next_cluster(v, cl).map_err(|()| FsErr::Io)?; }
        }
        Ok(n)
    }

    fn mkdir(&self, name: &[u8]) -> Result<(), crate::vfs::FsErr> {
        let v = self.vol;
        fat32_mkdir_on(v, Volume { _private: () }, name).map_err(fs_err)
    }

    /// Within a directory, or a file from one directory to another.
    fn rename(&self, from: &[u8], to: &[u8]) -> Result<(), crate::vfs::FsErr> {
        self.rename_as(from, to, RenameMode::Replace)
    }

    /// No `Exchange`: two entries of two sectors, and the journal has no record for that.
    fn rename_as(&self, from: &[u8], to: &[u8], mode: RenameMode) -> Result<(), crate::vfs::FsErr> {
        if mode == RenameMode::Exchange { return Err(crate::vfs::FsErr::Unsupported); }
        let v = self.vol;
        let a = self.key_for(from).ok_or(crate::vfs::FsErr::Invalid)?;
        let b = self.key_for(to).ok_or(crate::vfs::FsErr::Invalid)?;
        rename_at(v, &FName::of_key(v, &a).map_err(fs_err)?, &FName::of_key(v, &b).map_err(fs_err)?, mode == RenameMode::Replace)
    }

    /// The last change to two seconds, the last use to a day, between 1980 and 2107. One sector, in place.
    fn set_times(&self, key: &crate::vfs::InodeKey, atime: Option<u64>, mtime: Option<u64>) -> Result<(), crate::vfs::FsErr> {
        use crate::vfs::FsErr;
        let v = self.vol;
        let f = FName::of_key(v, key).map_err(fs_err)?;
        let _m = mutation_claim(v);
        lookup_entry(v, f.dir, &f.name).map_err(fs_err)?;
        let (sector, off) = find_dirent_location(v, f.dir, &f.name).map_err(|()| FsErr::Io)?;
        let mut buf = [0u8; SECTOR_SIZE];
        read_sector(v, sector, &mut buf).map_err(|()| FsErr::Io)?;
        let mut put = |at: usize, w: u16| buf[off as usize + at..off as usize + at + 2].copy_from_slice(&w.to_le_bytes());
        if let Some(ns) = atime { put(DIRENT_OFF_ACC_DATE, unix_to_dos(ns / 1_000_000_000).0); }
        if let Some(ns) = mtime {
            let (date, time) = unix_to_dos(ns / 1_000_000_000);
            put(DIRENT_OFF_WRT_TIME, time);
            put(DIRENT_OFF_WRT_DATE, date);
        }
        write_sector(v, sector, &buf).map_err(|()| FsErr::Io)
    }

    fn statfs(&self) -> Result<crate::vfs::StatFs, crate::vfs::FsErr> {
        let v = self.vol;
        let (bpc, clusters) = {
            let fv = v.fat32.lock();
            if !fv.mounted { return Err(crate::vfs::FsErr::NotFound); }
            (fv.bytes_per_clus, fv.data_clusters)
        };
        // Held chains count as free. The allocator flushes them rather than report the volume full.
        let free = (fat32_free_clusters(v).map_err(|()| crate::vfs::FsErr::Io)? as u64
            + fat32_held_clusters_on(v) as u64).min(clusters as u64);
        Ok(crate::vfs::StatFs {
            fs_type: crate::vfs::FS_TYPE_FAT32, block_size: bpc,
            blocks: clusters as u64, blocks_free: free,
            files: 0, files_free: 0, name_max: 12,
        })
    }

    /// The check of the mount failed, or has not ended.
    fn read_only(&self) -> bool { writers_wait(self.vol) }

    /// No checksums, so `scrub` adds nothing.
    fn check(&self, _scrub: bool) -> Result<crate::vfs::FsCheck, crate::vfs::FsErr> {
        let r = fat32_check_on(self.vol).ok_or(crate::vfs::FsErr::NotFound)?;
        let stopped = !r.complete && !r.limited;
        Ok(crate::vfs::FsCheck {
            problems: r.cross_linked + r.broken_chains + stopped as u32,
            leaked: r.lost_clusters as u64,
            mismatched: r.fat_mismatch,
            items: 0,
            scrubbed: 0,
            complete: r.complete,
            read_only: r.read_only,
        })
    }

    /// Cookie is the place in the directory's chain after the entry, counted in 32-byte slots. A slot never moves.
    fn readdir_each(&self, dir: &[u8], cookie: u64, each: crate::vfs::DirEach<'_>) -> Result<bool, crate::vfs::FsErr> {
        let mut it = fat32_opendir_on(self.vol, Volume { _private: () }, dir).map_err(fs_err)?;
        it.skip_to(cookie).map_err(fs_err)?;
        let mut ent = crate::vfs::DirEnt::new();
        loop {
            let e = match it.next() {
                Ok(Some(e)) => e,
                Ok(None) => return Ok(true),
                Err(_) if cfg!(feature = "fat-dir-error-empty-canary") => return Ok(true),
                Err(e) => return Err(fs_err(e)),
            };
            ent.set(&e.name[..e.name_len as usize], e.is_dir, e.size as u64);
            if !each(&ent, it.slot) { return Ok(false); }
        }
    }
}

fn fs_err(e: FsError) -> crate::vfs::FsErr {
    use crate::vfs::FsErr as E;
    match e {
        FsError::NotMounted | FsError::NotFound => E::NotFound,
        FsError::WrongType => E::NotDir,
        FsError::BadHandle | FsError::InvalidArg => E::Invalid,
        FsError::TooManyOpen => E::Busy,
        FsError::Io | FsError::LeftDirty => E::Io,
        FsError::NoSpace | FsError::DirFull => E::NoSpace,
        FsError::Unsupported => E::Unsupported,
        FsError::Exists => E::Exists,
    }
}

/// A DOS date and time (FAT's local-time stamp) as seconds since the Unix
/// epoch, ignoring the time zone FAT does not record. A zero date is "no
/// stamp" and answers 0; out-of-range fields are clamped, never trusted as
/// indices (the volume is attacker-writable).
pub(crate) fn dos_to_unix(date: u16, time: u16) -> u64 {
    if date == 0 { return 0; }
    let year = 1980 + (date >> 9) as u64;
    let month = ((date >> 5) & 0xF).clamp(1, 12) as u64;
    let day = (date & 0x1F).max(1) as u64;
    let hour = ((time >> 11) as u64).min(23);
    let min = (((time >> 5) & 0x3F) as u64).min(59);
    let sec = (((time & 0x1F) as u64) * 2).min(59);
    // Days from 1970-01-01 to 1 January of `year`.
    let leaps = |n: u64| n / 4 - n / 100 + n / 400;
    let mut days = 365 * (year - 1970) + leaps(year - 1) - leaps(1969);
    const CUM: [u64; 12] = [0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334];
    days += CUM[(month - 1) as usize];
    let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    if leap && month > 2 { days += 1; }
    days += day - 1;
    ((days * 24 + hour) * 60 + min) * 60 + sec
}

/// [`dos_to_unix`] backwards, as `(date, time)`: whole pairs of seconds, and the nearest year the stamp has.
pub(crate) fn unix_to_dos(secs: u64) -> (u16, u16) {
    const FIRST: u64 = 315_532_800; // 1980-01-01
    const LAST: u64 = 4_354_819_198; // 2107-12-31 23:59:58
    let s = secs.clamp(FIRST, LAST);
    let (days, of_day) = (s / 86_400, s % 86_400);
    // Gregorian date from days, in years that begin in March: a leap day ends its year.
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z % 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + u64::from(month <= 2);
    let date = ((year - 1980) << 9 | month << 5 | day) as u16;
    let time = ((of_day / 3_600) << 11 | (of_day / 60 % 60) << 5 | (of_day % 60) / 2) as u16;
    (date, time)
}

/// Nothing but `.`, `..`, deleted slots, and long-name fragments.
fn fat32_dir_is_empty(v: &'static Vol, cluster: u32) -> Result<bool, ()> {
    let (spc, data_start, fat_sz32, data_clusters) = {
        let fv = v.fat32.lock();
        (fv.secs_per_clus, fv.data_start, fv.fat_sz32, fv.data_clusters)
    };
    let mut walk = ChainWalk::for_volume(fat_sz32, data_clusters);
    let mut c = cluster;
    while c >= FAT32_FIRST_DATA_CLUSTER && c < FAT32_EOC {
        if !walk.visit(c) { return Err(()); }
        let first = cluster_first_sector(data_start, c, spc).ok_or(())?;
        for s in 0..spc {
            let mut buf = [0u8; SECTOR_SIZE];
            read_sector(v, first + s, &mut buf)?;
            for e in 0..DIRENTS_PER_SECTOR {
                let off = e * DIRENT_SIZE;
                match buf[off] {
                    0x00 => return Ok(true),
                    0xE5 => continue,
                    _ => {}
                }
                let attr = buf[off + 11];
                if attr == ATTR_LFN || attr & ATTR_VOLUME_ID != 0 { continue; }
                let n = &buf[off..off + 11];
                if n == b".          " || n == b"..         " { continue; }
                return Ok(false);
            }
        }
        c = match fat32_next_cluster(v, c) {
            Ok(n) => n,
            Err(()) if cfg!(feature = "fat-dir-error-empty-canary") => FAT32_EOC,
            Err(()) => return Err(()),
        };
    }
    Ok(true)
}

// Cached against `free_gen`. A FAT write bumps it before the first sector and after the last, so a scan that overlaps a write stores nothing.

/// Full FAT scans `statfs` has made.
pub static FREE_SCANS: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

fn free_count_invalidate(v: &'static Vol) {
    v.free_gen.fetch_add(1, core::sync::atomic::Ordering::AcqRel);
}

/// Cached count while `free_gen` matches, else a fresh scan.
fn fat32_free_clusters(v: &'static Vol) -> Result<u32, ()> {
    use core::sync::atomic::Ordering;
    let gen = v.free_gen.load(Ordering::Acquire);
    let c = v.free_cache.load(Ordering::Acquire);
    if (c >> 32) as u32 == gen {
        return Ok(c as u32);
    }
    let free = fat32_free_clusters_scan(v)?;
    FREE_SCANS.fetch_add(1, Ordering::Relaxed);
    if v.free_gen.load(Ordering::Acquire) == gen {
        v.free_cache.store(((gen as u64) << 32) | free as u64, Ordering::Release);
    }
    Ok(free)
}

/// From the device on a miss, so a scan does not evict hot sectors. Write-back may still hold a sector the device does not.
fn fat32_free_clusters_scan(v: &'static Vol) -> Result<u32, ()> {
    let (fat_start, fat_sz32, clusters) = {
        let fv = v.fat32.lock();
        if !fv.mounted { return Err(()); }
        (fv.fat_start, fv.fat_sz32, fv.data_clusters)
    };
    let last = clusters.checked_add(FAT32_FIRST_DATA_CLUSTER).ok_or(())?;
    let mut free = 0u32;
    let mut buf = [0u8; SECTOR_SIZE];
    for s in 0..fat_sz32 {
        let first = s.checked_mul((SECTOR_SIZE / 4) as u32).ok_or(())?;
        if first >= last { break; }
        let lba = fat_start.checked_add(s).ok_or(())?;
        // Write-back may hold a sector the device does not. A miss is not installed.
        if !v.sector_cache.lock().peek(lba as u64, &mut buf) {
            dev_read(v, lba as u64, 1, &mut buf)?;
        }
        for k in 0..SECTOR_SIZE / 4 {
            let c = first + k as u32;
            if c < FAT32_FIRST_DATA_CLUSTER { continue; }
            if c >= last { break; }
            let v = u32::from_le_bytes([buf[4 * k], buf[4 * k + 1], buf[4 * k + 2], buf[4 * k + 3]]);
            if v & 0x0FFF_FFFF == 0 { free += 1; }
        }
    }
    Ok(free)
}

/// Inverse of `component_to_83`. Trailing spaces go, and `.` only when the extension is not empty. Length used in `out`.
fn name83_to_path(name83: &[u8; 11], out: &mut [u8; 13]) -> usize {
    let base_len = name83[..8].iter().rposition(|&b| b != b' ').map(|i| i + 1).unwrap_or(0);
    let ext_len  = name83[8..].iter().rposition(|&b| b != b' ').map(|i| i + 1).unwrap_or(0);
    out[0] = b'/';
    out[1..1 + base_len].copy_from_slice(&name83[..base_len]);
    let mut n = 1 + base_len;
    if ext_len > 0 {
        out[n] = b'.';
        n += 1;
        out[n..n + ext_len].copy_from_slice(&name83[8..8 + ext_len]);
        n += ext_len;
    }
    n
}
