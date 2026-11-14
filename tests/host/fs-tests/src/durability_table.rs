// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The durability table (`azos_drv_api::block::required_flags`), one row per
//! line: each filesystem op on a device with native FUA and on one without,
//! through `write_durable` into a device that records the flags of every
//! write and every flush. Then azvol's commit, a consumer; FAT32's sync, the
//! other, is `discard_fua`'s `a_fua_commit_run_replaces_the_flush_behind_the_fsync`
//! and the `durability` rows.
//!
//! Canaries (gate rows): `sync-without-flush-canary` turns the sync rows of
//! a device without FUA red; `fua-silently-dropped-canary` turns every row of
//! a device with FUA that needs it red.

#![cfg(test)]

use azos_drv_api::block::{
    required_flags, write_durable, BlockData, BlockDev, BlockError, BlockOp, BlockReq, FsOp, Geometry, Required,
    FLAG_FUA, FLAG_PREFLUSH, SECTOR,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Rq {
    Write(u32),
    Flush,
}

/// A device that records what it is asked, with or without native FUA.
struct Rec {
    fua: bool,
    sectors: u64,
    log: Vec<Rq>,
}

impl Rec {
    fn new(fua: bool) -> Rec {
        Rec { fua, sectors: 64, log: Vec::new() }
    }
}

impl BlockDev for Rec {
    fn geometry(&self) -> Geometry {
        Geometry { sectors: self.sectors, fua: self.fua }
    }

    fn submit(&mut self, req: BlockReq<'_>) -> Result<(), BlockError> {
        req.check(self.sectors)?;
        match (req.op, req.data) {
            (BlockOp::Write, BlockData::Write(_)) => {
                if req.flags & FLAG_FUA != 0 && !self.fua {
                    return Err(BlockError::Unsupported);
                }
                self.log.push(Rq::Write(req.flags));
            }
            (BlockOp::Flush, _) => self.log.push(Rq::Flush),
            _ => return Err(BlockError::Invalid),
        }
        Ok(())
    }
}

/// What `op` sends to a device with (`fua`) or without native FUA.
fn sent(op: FsOp, fua: bool) -> Vec<Rq> {
    let mut d = Rec::new(fua);
    write_durable(&mut d, op, 4, &[0u8; SECTOR]).expect("the row is accepted");
    d.log
}

/// Is a write followed by what `sent` recorded durable when it returns?
fn durable(log: &[Rq]) -> bool {
    match log {
        [.., Rq::Flush] => true,
        [.., Rq::Write(f)] => f & FLAG_FUA != 0,
        [] => false,
    }
}

#[test]
fn sync_with_fua_is_one_preflush_fua_write() {
    assert_eq!(sent(FsOp::Sync, true), [Rq::Write(FLAG_PREFLUSH | FLAG_FUA)]);
}

#[test]
fn sync_without_fua_ends_with_a_flush() {
    assert_eq!(sent(FsOp::Sync, false), [Rq::Write(0), Rq::Flush]);
}

#[test]
fn meta_commit_with_fua_is_one_fua_write() {
    assert_eq!(sent(FsOp::MetaCommit, true), [Rq::Write(FLAG_FUA)]);
}

#[test]
fn meta_commit_without_fua_is_the_write_and_a_flush() {
    assert_eq!(sent(FsOp::MetaCommit, false), [Rq::Write(0), Rq::Flush]);
}

#[test]
fn a_data_write_asks_for_nothing_on_either_device() {
    assert_eq!(sent(FsOp::DataWrite, true), [Rq::Write(0)]);
    assert_eq!(sent(FsOp::DataWrite, false), [Rq::Write(0)]);
}

/// Every op but a data write is durable when it returns, on either device,
/// and no device is sent a FUA it does not have.
#[test]
fn every_op_that_commits_is_durable_and_fua_goes_only_where_it_is_native() {
    for op in [FsOp::Sync, FsOp::MetaCommit] {
        for fua in [true, false] {
            let log = sent(op, fua);
            assert!(durable(&log), "{op:?} fua={fua}: {log:?}");
            assert!(fua || log.iter().all(|r| !matches!(r, Rq::Write(f) if f & FLAG_FUA != 0)), "{op:?}: {log:?}");
        }
    }
}

#[test]
fn a_device_with_no_medium_is_refused_before_anything_is_written() {
    let geo = Geometry { sectors: 0, fua: true };
    for op in [FsOp::Sync, FsOp::MetaCommit, FsOp::DataWrite] {
        assert_eq!(required_flags(op, geo), Required::Refuse, "{op:?}");
    }
    let mut d = Rec::new(true);
    d.sectors = 0;
    assert_eq!(write_durable(&mut d, FsOp::MetaCommit, 0, &[]), Err(BlockError::Unsupported));
    assert!(d.log.is_empty());
}

// ── The consumers ───────────────────────────────────────────────────────

#[allow(dead_code, unused_imports)]
#[path = "../../../../crates/fs/src/azvol/mod.rs"]
mod azvol;

/// azvol's commit writes its superblock with the `MetaCommit` row, after the
/// barrier that orders what it names: a FUA write on a device with FUA, the
/// write and a flush without.
#[test]
fn an_azvol_commit_ends_with_the_meta_commit_row() {
    use azvol::layout::Kind;
    use azvol::{FormatOptions, Volume, BLOCK_SIZE};
    for fua in [true, false] {
        let mut d = Rec::new(fua);
        d.sectors = 256 * (BLOCK_SIZE / SECTOR) as u64;
        let mut v = Volume::format(Img(d, vec![0; 256 * BLOCK_SIZE]), &FormatOptions { block_count: None, label: b"table", uuid: [4; 16], time_ns: 1_000 }).unwrap();
        let f = v.create(1, b"f", Kind::File, 0o644).unwrap();
        v.write(f, 0, &[7u8; 100]).unwrap();
        v.device_mut().0.log.clear();
        v.commit().unwrap();
        let log = &v.device().0.log;
        // The data barrier, then the superblock as the row says; the bitmap
        // of what the commit freed follows it.
        let row: &[Rq] = if fua { &[Rq::Flush, Rq::Write(FLAG_FUA)] } else { &[Rq::Flush, Rq::Write(0), Rq::Flush] };
        assert!(log.windows(row.len()).any(|w| w == row), "fua={fua}: {log:?}");
        assert_eq!(log.iter().filter(|r| **r == Rq::Flush).count(), if fua { 1 } else { 2 }, "fua={fua}: {log:?}");
    }
}

/// A device with native FUA as the build reports it: `blkdev`'s geometry is
/// `BLK_FUA && caps.fua`, so with Kconfig `BLK_FUA` off the table never sees
/// the FUA.
fn native_fua_device() -> Rec {
    Rec::new(azos_limits::BLK_FUA)
}

/// The rows on a device that has FUA, by Kconfig `BLK_FUA`: on, a commit is
/// one FUA write; off (`blk-fua-off` cell), the write and a flush, and no FUA
/// is sent. A data write asks for nothing either way.
#[test]
fn a_commit_on_a_fua_device_follows_blk_fua() {
    for op in [FsOp::Sync, FsOp::MetaCommit] {
        let mut d = native_fua_device();
        write_durable(&mut d, op, 4, &[0u8; SECTOR]).unwrap();
        if azos_limits::BLK_FUA {
            assert!(matches!(d.log[..], [Rq::Write(f)] if f & FLAG_FUA != 0), "{op:?} on: {:?}", d.log);
        } else {
            assert_eq!(d.log, [Rq::Write(0), Rq::Flush], "{op:?} off");
        }
    }
    let mut d = native_fua_device();
    write_durable(&mut d, FsOp::DataWrite, 4, &[0u8; SECTOR]).unwrap();
    assert_eq!(d.log, [Rq::Write(0)]);
}

/// azvol's commit on a device that has FUA, by Kconfig `BLK_FUA`: on, the
/// superblock is one FUA write after the data barrier; off, the write and a
/// flush, as on a device without FUA.
#[test]
fn an_azvol_commit_on_a_fua_device_follows_blk_fua() {
    use azvol::layout::Kind;
    use azvol::{FormatOptions, Volume, BLOCK_SIZE};
    let mut d = native_fua_device();
    d.sectors = 256 * (BLOCK_SIZE / SECTOR) as u64;
    let mut v = Volume::format(Img(d, vec![0; 256 * BLOCK_SIZE]), &FormatOptions { block_count: None, label: b"fua", uuid: [5; 16], time_ns: 1_000 }).unwrap();
    let f = v.create(1, b"f", Kind::File, 0o644).unwrap();
    v.write(f, 0, &[7u8; 100]).unwrap();
    v.device_mut().0.log.clear();
    v.commit().unwrap();
    let log = &v.device().0.log;
    let row: &[Rq] = if azos_limits::BLK_FUA { &[Rq::Flush, Rq::Write(FLAG_FUA)] } else { &[Rq::Flush, Rq::Write(0), Rq::Flush] };
    assert!(log.windows(row.len()).any(|w| w == row), "BLK_FUA={}: {log:?}", azos_limits::BLK_FUA);
    assert!(azos_limits::BLK_FUA || log.iter().all(|r| !matches!(r, Rq::Write(f) if f & FLAG_FUA != 0)), "no FUA with BLK_FUA off: {log:?}");
}

/// [`Rec`] with the bytes, so a volume can be formatted and read back.
struct Img(Rec, Vec<u8>);

impl BlockDev for Img {
    fn geometry(&self) -> Geometry {
        self.0.geometry()
    }

    fn submit(&mut self, req: BlockReq<'_>) -> Result<(), BlockError> {
        let o = req.sector as usize * SECTOR;
        match req.data {
            BlockData::Read(b) => {
                b.copy_from_slice(&self.1[o..o + b.len()]);
                return Ok(());
            }
            BlockData::Write(b) => self.1[o..o + b.len()].copy_from_slice(b),
            _ => {}
        }
        self.0.submit(req)
    }
}
