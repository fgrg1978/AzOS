// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The native volumes the topology declares are mounted here.
//! Each `[volume.NAME]` row names a partition by its GPT GUID, on the boot disk or a data disk, and a mount point.
//! [`install_azvol`] probes the partition, mounts an azvol volume, and serves it through the VFS.
//! A task's `Cap<Dir>` on that path reaches the volume like any other tree.
//! FAT32 remains what the boot, the latch, and `CRASH.LOG` use.
//! A row has its own partition, and the probe refuses a FAT32 partition.
//! This file supplies what the kernel must: the partition as a [`BlockDev`], the [`Env`], and the sealed-row key.
//! [`Env`] is the clock, the calling task, and whether a transaction's owner still runs.
//! A row with `aead = true` requires the row-specific key derived by [`volume_key`].
//! A missing key or a key ID mismatch produces a `DeviceAdmission` refusal. The engine checks the key ID
//! in the superblock before reading file data.
//! An unclean mount is checked. Damage serves the volume read-only or refuses it (`FS_CHECK_FAILED`).
//! The same walk runs by hand, counting only, through the `Volume` interface (the toolbox `fsck`).
//! [`install_azvol`] installs that hook for every mounted volume, including FAT32.
//! A volume's number, in the `Volume` interface and in a record, is its row's place in the topology, from 1.

use azos_decision::numbers::{DeviceBus, VolumeWhy};
use azos_drv_api::block::{BlockData, BlockDev, BlockError, BlockOp, BlockReq, Geometry, Part, FLAG_PREFLUSH, SECTOR};
use azos_drv_api::partition::{Guid, GuidText};
use azos_drv_block::blkdev::Medium;
use azos_drv_block::registry;
use azos_records::{kprintln, kwarn};
use azos_fs::azvol::key as azvol_key;
use azos_fs::azvol::verity::{Fail, Tamper};
use azos_fs::azvol::{Error, VolumeKey, BLOCK_SIZE};
use azos_fs::azvol_mount::{mount_rows, Env, Outcome, Row, Why};
use azos_fs::probe::VolumeKind;

/// Sectors per azvol block.
const SECTORS_PER_BLOCK: u64 = (BLOCK_SIZE / SECTOR) as u64;
/// Most sectors moved by one call to the block layer. It bounds the staging a driver needs, however long a run is.
const RUN_SECTORS: u64 = 256;

/// A partition as a block device: its disk with its checks, windowed to the partition.
/// Only whole azvol blocks are used; a trailing partial block is not used.
pub(super) struct PartDev {
    part: Part<Medium>,
}

impl BlockDev for PartDev {
    fn geometry(&self) -> Geometry {
        self.part.geometry()
    }

    fn submit(&mut self, req: BlockReq<'_>) -> Result<(), BlockError> {
        // The whole request is refused before any piece is written.
        req.check(self.part.geometry().sectors)?;
        match (req.op, req.data) {
            (BlockOp::Read, BlockData::Read(buf)) => {
                for (i, piece) in buf.chunks_mut(RUN_SECTORS as usize * SECTOR).enumerate() {
                    self.part.read(req.sector + i as u64 * RUN_SECTORS, piece)?;
                }
                Ok(())
            }
            (BlockOp::Write, BlockData::Write(buf)) => {
                for (i, piece) in buf.chunks(RUN_SECTORS as usize * SECTOR).enumerate() {
                    // The flush ahead of the request is sent once, with the first piece.
                    let flags = if i == 0 { req.flags } else { req.flags & !FLAG_PREFLUSH };
                    self.part.write_flagged(req.sector + i as u64 * RUN_SECTORS, piece, flags)?;
                }
                Ok(())
            }
            (op, data) => self.part.submit(BlockReq { op, data, ..req }),
        }
    }

    fn medium_start(&self) -> Option<u64> {
        self.part.medium_start()
    }

    fn disk_start(&self) -> Option<(u32, u64)> {
        self.part.disk_start()
    }
}

/// The device of the partition a row names.
/// `None` when no disk has it, when two beside the boot disk do, or when its window leaves the disk.
pub(super) fn open(guid: &Guid) -> Option<PartDev> {
    let (disk, start, sectors) = registry::find(guid)?;
    let sectors = sectors / SECTORS_PER_BLOCK * SECTORS_PER_BLOCK;
    Some(PartDev { part: Part::new(Medium::of(disk)?, start, sectors)? })
}

const _: () = assert!(azos_topology::MAX_VOLUMES < azos_devif::volume::VOLUMES as usize, "a volume row has no number in the Volume interface");

/// The system around a mounted volume.
struct KernelEnv;

static ENV: KernelEnv = KernelEnv;

/// The wall-ish clock the volumes stamp their files with.
pub(super) fn clock_ns() -> u64 {
    use azos_abi::time::{clock_now_with, ClockId};
    clock_now_with(
        ClockId::REAL,
        || azos_abi::time::ticks_to_ns(azos_time::now(), azos_time::TIMER_FREQ),
        azos_mm::vdso::clock_offsets,
    )
    .unwrap_or(0)
}

/// The key of sealed row `name`, from the board's seed; `None` when the board
/// holds none (nothing provisioned, or no reserved sector to read it from).
pub(super) fn volume_key(name: &[u8]) -> Option<VolumeKey> {
    let mut root = azos_syscall::link_key::seed_key(azos_syscall::link_key::Use::Azvol)?;
    let key = azvol_key::derive(&root, name);
    azos_crypto::ct::secure_zero(&mut root);
    key.map(|mut k| {
        let v = VolumeKey::from_bytes(&k);
        azos_crypto::ct::secure_zero(&mut k);
        v
    })
}

/// Open the volume of row `name` on `dev` with the engine itself (not the VFS): sealed when the row is, plain
/// otherwise.
/// For the steps that run before the VFS serves the volume.
#[cfg(feature = "pkg-boot-apply")]
pub(super) fn engine_mount(dev: PartDev, name: &[u8], aead: bool) -> Result<azos_fs::azvol::Volume<PartDev>, Why> {
    use azos_fs::azvol::Volume;
    if !aead {
        return Volume::mount(dev).map_err(Why::Engine);
    }
    let key = volume_key(name).ok_or(Why::NoKey)?;
    Volume::mount_sealed(dev, &key).map_err(Why::Engine)
}

impl Env for KernelEnv {
    fn now_ns(&self) -> u64 {
        clock_ns()
    }

    fn tid(&self) -> u32 {
        azos_sync::waitqueue::caller_tid()
    }

    fn alive(&self, tid: u32) -> bool {
        azos_sched::task_row(tid).is_some_and(|r| r.state != b'Z')
    }

    /// A verity failure warns on the first count and each doubling, so retries of a bad block cannot flood the console.
    fn tampered(&self, t: &Tamper) {
        if !t.count.is_power_of_two() {
            return;
        }
        let what = match t.what {
            Fail::Header => "the header, or the superblock that places it, does not match the verity root",
            Fail::Data => "a volume block does not match its hash",
            Fail::Hash(_) => "a hash block does not match the hash above it",
        };
        let level = if let Fail::Hash(l) = t.what { l } else { 0 };
        kwarn!("[AZVOL] verity: block {} (level {}): {}; {} failure(s) so far", t.block, level, what, t.count);
    }
}

/// Mount the azvol rows of the installed topology.
/// After `install_topology` and `publish_partitions`, before any task opens a mount path.
/// Log the reason for each refused row.
pub(crate) fn install_azvol() {
    azos_syscall::volume_host::set_check_hook(volume_check);
    let Some(topo) = azos_topology::get() else { return };
    let rows = topo.volumes();
    if rows.is_empty() {
        return;
    }
    // An ext4 row is the ring-3 server's (`super::ext4`), never the engine's.
    let table = rows.iter().filter(|v| v.format == azos_topology::VolumeFormat::Azvol).map(|v| Row {
        name: v.name.as_bytes(),
        partition: v.partition,
        mount: v.mount.as_bytes(),
        read_only: v.read_only,
        aead: v.aead,
        verity_root: v.verity_root,
    });
    mount_rows(table, &mut |guid| open(guid), &mut |row| volume_key(row.name), &ENV, &mut |row, outcome| {
        let name = core::str::from_utf8(row.name).unwrap_or("?");
        let at = core::str::from_utf8(row.mount).unwrap_or("?");
        let (guid, volume) = (GuidText(&row.partition), rows.iter().position(|v| v.name.as_bytes() == row.name).map_or(0, |n| n as u8 + 1));
        // Record missing keys, key mismatches, and damage found by the mount-time check.
        let receipt = match outcome {
            Outcome::Refused(Why::NoKey) => Some(admission_receipt(volume, VolumeWhy::NoKey)),
            Outcome::Refused(Why::Engine(Error::WrongKey)) => Some(admission_receipt(volume, VolumeWhy::WrongKey)),
            Outcome::Refused(Why::CheckFailed(_)) => Some(record_check_failed(volume, true)),
            Outcome::MountedReadOnly(..) => Some(record_check_failed(volume, false)),
            _ => None,
        };
        match outcome {
            Outcome::Mounted(r) => kprintln!(
                "[AZVOL] {}: partition {} mounted at {}{} (generation {}{})",
                name, guid, at, if row.read_only { " read-only" } else { "" }, r.generation,
                if r.bitmap_rebuilt { ", free-space map rebuilt" } else { "" },
            ),
            Outcome::MountedReadOnly(r, d) => kwarn!(
                "[AZVOL] {}: partition {} mounted at {} READ-ONLY (generation {}): the check after an unclean \
                 mount found {} problem(s), the first: {}{}",
                name, guid, at, r.generation, d.problems, d.first, ReceiptNote(receipt),
            ),
            Outcome::Refused(why) => kprintln!(
                "[AZVOL] {}: partition {} NOT mounted at {}: {}{}", name, guid, at, refusal(why),
                ReceiptNote(receipt),
            ),
        }
    });
}

/// The `Volume` interface's check of volume `n`: the boot volume when `n` is 0, otherwise the topology's `n`-th row.
/// The counts the caller gets are printed too, so a check by hand leaves a trace whoever ran it.
fn volume_check(n: u32, scrub: bool) -> Result<azos_devif::VolumeReport, u32> {
    use azos_devif::{outcome, volume};
    use azos_fs::{FileSystem, FsErr};
    let (name, r) = if n == 0 {
        ("boot volume", azos_fs::FAT32_FS.check(scrub))
    } else {
        let topo = azos_topology::get().ok_or(outcome::NO_RESOURCE)?;
        let row = topo.volumes().get(n as usize - 1).ok_or(outcome::NO_RESOURCE)?;
        (row.name.as_str(), azos_fs::vfs_check(row.mount.as_bytes(), scrub))
    };
    let c = r.map_err(|e| match e {
        FsErr::NotFound => outcome::NO_RESOURCE,
        FsErr::Unsupported => outcome::UNSUPPORTED,
        FsErr::Busy => outcome::BUSY,
        _ => outcome::FAULT,
    })?;
    kprintln!(
        "[FSCK] volume {} ({}): {} problem(s), {} leaked, {} mismatched, {} item(s), {} block(s) scrubbed{}{}",
        n, name, c.problems, c.leaked, c.mismatched, c.items, c.scrubbed,
        if c.complete { "" } else { ", walk incomplete" },
        if c.read_only { ", served read-only" } else { "" },
    );
    let flags = if c.complete { volume::FLAG_COMPLETE } else { 0 } | if c.read_only { volume::FLAG_READ_ONLY } else { 0 };
    Ok(azos_devif::VolumeReport {
        problems: c.problems,
        leaked: c.leaked,
        mismatched: c.mismatched,
        items: c.items,
        scrubbed: c.scrubbed,
        flags,
    })
}

/// What the FAT32 boot volume's mount-time check found: the counts when it ran.
/// A volume it made read-only or refused is a warning with its record.
pub(crate) fn fat32_check_report(r: &azos_fs::MountReport) {
    if r.replay_unfinished {
        let then = if r.replay_limited { "the record stays" } else { "the next mount replays it" };
        kwarn!("[FAT32] a journal record could not be finished: the boot volume is READ-ONLY for this boot, {}", then);
    }
    if !r.checked {
        return;
    }
    kprintln!(
        "[FAT32] check: unclean={} hard_error={} complete={} fat_mismatch={} lost={} reclaimed={} cross_linked={} broken={} unseen={}",
        r.unclean, r.hard_error, r.complete, r.fat_mismatch, r.lost_clusters, r.reclaimed, r.cross_linked,
        r.broken_chains, r.unseen_clusters,
    );
    if r.refused || (r.read_only && (r.failed() || !r.replay_unfinished)) {
        let receipt = record_check_failed(0, r.refused);
        kwarn!(
            "[FAT32] check failed: the boot volume is {}{}",
            if r.refused { "NOT mounted (Kconfig FS_CHECK_FAILED_REFUSE)" } else { "READ-ONLY for this boot" },
            ReceiptNote(Some(receipt)),
        );
    }
}

/// The record of a volume whose mount-time check failed: served read-only, or
/// `refused`. `volume` is the row's number, 0 for the FAT32 boot volume.
/// Returns the receipt (0: decision records are off in this build).
fn record_check_failed(volume: u8, refused: bool) -> u64 {
    admission_receipt(volume, if refused { VolumeWhy::DamagedNotMounted } else { VolumeWhy::DamagedReadOnly })
}

/// Record the admission reason with the volume's number as both the subject and the device ID.
fn admission_receipt(volume: u8, why: VolumeWhy) -> u64 {
    azos_decision::record_receipt(
        azos_decision::Rule::DeviceAdmission,
        azos_decision::Verdict::Refuse,
        u32::from(volume),
        [DeviceBus::Volume.code(), u64::from(volume), why.code()],
    )
}

/// ` (decision recorded)` for a refusal that left a record, nothing for the
/// others. The record's id is not printed: it counts every Domain's decisions,
/// and the console is read from ring 3; `why list -r device-admission` finds it.
struct ReceiptNote(Option<u64>);

impl core::fmt::Display for ReceiptNote {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self.0 {
            Some(0) => f.write_str(" (receipt not stored: decision records are off in this build)"),
            Some(_) => f.write_str(" (decision recorded)"),
            None => Ok(()),
        }
    }
}

fn refusal(why: Why) -> &'static str {
    match why {
        Why::NoKey => "the row is sealed and the system holds no key for it",
        Why::SealedAndHashed => "the row is both sealed (aead) and hash-checked (verity_root), which is not defined",
        Why::Verity(_) => "the partition does not open as the volume the row's verity root names",
        Why::Tampered => "a block read by the mount does not match the verity root",
        Why::NoDevice => "the partition is on no disk, or on two and not on the boot disk",
        Why::NotAzvol(VolumeKind::Fat32) => "the partition holds a FAT32 volume",
        Why::NotAzvol(VolumeKind::Unknown) => "the partition holds no azvol volume (not formatted here)",
        Why::NotAzvol(VolumeKind::AzvolRefused(_)) => "the partition's azvol superblock is damaged or unsupported",
        Why::NotAzvol(VolumeKind::Azvol { .. }) => "the partition holds an azvol volume",
        Why::Engine(Error::WrongKey) => "the system's key does not open the sealed volume",
        Why::Engine(Error::Unsupported(_)) => "the row is sealed and the volume is not (it will not be served as sealed)",
        Why::Engine(Error::KeyRequired) => "the volume is sealed and the row does not say so",
        Why::Engine(_) => "the volume failed its mount checks",
        Why::CheckFailed(_) => "the check after an unclean mount found damage (Kconfig FS_CHECK_FAILED_REFUSE)",
        Why::Vfs => "the mount point is taken or the mount table is full",
    }
}
