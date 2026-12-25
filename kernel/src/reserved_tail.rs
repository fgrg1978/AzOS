// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The last [`TAIL_SECTORS`] sectors, past the filesystem. [`read`] and [`write`] refuse unless no partition, GPT backup, or FAT32 volume reaches the tail: filesystem data taken for a key is not safe, a missing key is.
//! On a GPT medium the records live in the records partition (`GPT_RECORDS_GUID`), and only after the backup GPT matches the primary. A GPT without one keeps the tail rules.

use azos_crypto::ct;
use azos_crypto::entropy::{seed_tail_check, SeedTail};
use azos_crypto::secure_channel::{link_key_record_decode, LinkKeyFault, LINK_KEY_RECORD_BYTES};
use azos_records::kprintln;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

/// 16 sectors (8 KiB). `tools/image/azos_records.py` and `mk/vars.mk` say the same.
pub const TAIL_SECTORS: u32 = 16;

/// Named offsets, so a later consumer cannot reuse the literal. Companion-link key.
pub const LINK_KEY: u32 = 0;
pub const ENTROPY_SEED: u32 = 1;
pub const DEVICE: u32 = 2;
/// The second copies of the paired sectors (`boot/record_pair.rs`), 4 KiB or more from the first where the store starts on a 4 KiB boundary, so one torn flash
/// page does not take both.
pub const DEVICE_COPY: u32 = 8 + DEVICE;
pub const FLOOR_COPY: u32 = 8 + DEVICE + 1;

/// First tail sector, or the first sector of the records partition. 0 before [`verdict`]: sector 0 is the MBR. A tail refusal is asked again.
static BASE: AtomicU64 = AtomicU64::new(0);

/// Refused once for what the published table says. Not re-read on every access.
static REFUSED: AtomicBool = AtomicBool::new(false);

/// `Clear` when the records partition's backup GPT matches, or when nothing reaches the tail.
pub fn verdict() -> SeedTail {
    if BASE.load(Ordering::Acquire) != 0 {
        return SeedTail::Clear;
    }
    let cap = azos_drv_block::blkdev::capacity_sectors();
    if cap == 0 {
        return SeedTail::TooSmall;
    }
    if let Some((index, start, sectors)) = azos_drv_block::partition::records() {
        return records_verdict(cap, index, start, sectors);
    }
    let mut s0 = [0u8; 512];
    if azos_drv_block::blkdev::read(0, 1, &mut s0).is_err() {
        return SeedTail::UnknownLayout;
    }
    let per = (1u64 << azos_drv_block::blkdev::block_shift()) / azos_drv_block::partition::SECTOR as u64;
    // Primary GPT header, on logical block 1. Looked at only when sector 0 is a protective MBR. Unreadable: empty.
    let mut s1 = [0u8; 512];
    let s1: &[u8] = if azos_drv_block::blkdev::read(per, 1, &mut s1).is_ok() { &s1 } else { &[] };
    let mut parts = [(0u64, 0u64); 16];
    let mut np = 0usize;
    for i in 0..azos_drv_block::partition::count().min(parts.len() as u32) {
        if let Some(p) = azos_drv_block::partition::extent(i) {
            parts[np] = p;
            np += 1;
        }
    }
    let v = seed_tail_check(cap, u64::from(TAIL_SECTORS), per, &parts[..np], &s0, s1);
    if v == SeedTail::Clear {
        BASE.store(cap - u64::from(TAIL_SECTORS), Ordering::Release);
    }
    v
}

/// Big enough for the records, and the backup GPT equal to the primary.
fn records_verdict(cap: u64, index: u32, start: u64, sectors: u64) -> SeedTail {
    use azos_drv_block::partition::{verify_backup, SECTOR};
    if REFUSED.load(Ordering::Acquire) {
        return SeedTail::RecordsRefused;
    }
    if sectors < u64::from(TAIL_SECTORS) {
        azos_records::kwarn!("[DISK] records partition {} refused: {} sectors, the records need {}",
                             index, sectors, TAIL_SECTORS);
        REFUSED.store(true, Ordering::Release);
        return SeedTail::RecordsRefused;
    }
    let mut read = |lba: u64, buf: &mut [u8; SECTOR]| azos_drv_block::blkdev::read(lba, 1, buf);
    if let Err(e) = verify_backup(cap, azos_drv_block::blkdev::block_shift(), &mut read) {
        azos_records::kwarn!("[DISK] records partition {} refused: backup GPT {:?}", index, e);
        // A failed read says nothing about the table: asked again next time.
        if e != azos_drv_block::partition::PartError::Io {
            REFUSED.store(true, Ordering::Release);
        }
        return SeedTail::RecordsRefused;
    }
    BASE.store(start, Ordering::Release);
    kprintln!("[DISK] records: GPT partition {} LBA {} + {}, backup GPT verified", index, start, sectors);
    SeedTail::Clear
}

/// LBA of records sector `offset` when the store is usable and `len` fits one sector.
fn lba(offset: u32, len: usize) -> Result<u64, ()> {
    if len > 512 || offset >= TAIL_SECTORS || verdict() != SeedTail::Clear {
        return Err(());
    }
    Ok(BASE.load(Ordering::Acquire) + u64::from(offset))
}

/// `out` is at most 512 bytes. `Err` when the tail is not ours, `offset` is past it, or the read fails.
pub fn read(offset: u32, out: &mut [u8]) -> Result<(), ()> {
    let lba = lba(offset, out.len())?;
    let mut sector = [0u8; 512];
    azos_drv_block::blkdev::read(lba, 1, &mut sector)?;
    out.copy_from_slice(&sector[..out.len()]);
    ct::secure_zero(&mut sector);
    Ok(())
}

/// First of the sectors the package index marks and floors span: the last two banks of `PKG_INDEX_MARK_SECTORS` sectors.
pub const PKG_MARK_FIRST: u32 = TAIL_SECTORS - 2 * azos_limits::PKG_INDEX_MARK_SECTORS as u32;

/// The sectors a single owner writes whole. The device record's and the topology floor's are not here: each shares its bytes with another
/// record and is kept twice, so `boot::record_pair` is the only way to write them ([`write_copy`]).
#[derive(Clone, Copy, Debug)]
pub enum Whole {
    EntropySeed,
    /// Sector `n` of the package index marks, counted from [`PKG_MARK_FIRST`].
    PkgMark(u32),
}

impl Whole {
    fn offset(self) -> Result<u32, ()> {
        match self {
            Whole::EntropySeed => Ok(ENTROPY_SEED),
            Whole::PkgMark(n) if n < 2 * azos_limits::PKG_INDEX_MARK_SECTORS as u32 => Ok(PKG_MARK_FIRST + n),
            Whole::PkgMark(_) => Err(()),
        }
    }
}

/// Same refusals as [`read`]. The rest of the sector is zeroed so a shorter write cannot leave a stale fragment.
pub fn write(sector: Whole, data: &[u8]) -> Result<(), ()> {
    write_at(sector.offset()?, data)
}

fn write_at(offset: u32, data: &[u8]) -> Result<(), ()> {
    let lba = lba(offset, data.len())?;
    let mut sector = [0u8; 512];
    sector[..data.len()].copy_from_slice(data);
    let done = azos_drv_block::blkdev::write(lba, 1, &sector);
    ct::secure_zero(&mut sector);
    done
}

/// The seed an installed machine made, over the installer's mark and over nothing else.
pub(crate) fn write_made_seed(rec: &[u8; LINK_KEY_RECORD_BYTES]) -> Result<(), ()> {
    let mut now = [0u8; LINK_KEY_RECORD_BYTES];
    read(LINK_KEY, &mut now)?;
    if link_key_record_decode(&now) != Err(LinkKeyFault::Waiting) {
        return Err(());
    }
    write_at(LINK_KEY, rec)
}

pub const FLOOR_SECTOR: u32 = azos_limits::TOPOLOGY_FLOOR_SECTOR as u32;

/// One copy of a sector kept twice, for `boot::record_pair` alone. Any other sector is refused.
pub(crate) fn write_copy(offset: u32, data: &[u8; 512]) -> Result<(), ()> {
    match offset {
        DEVICE | DEVICE_COPY | FLOOR_SECTOR | FLOOR_COPY => write_at(offset, data),
        _ => Err(()),
    }
}
