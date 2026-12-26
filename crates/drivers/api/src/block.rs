// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The one request every block role submits, and the device that runs it.

/// [`BlockDev::flush`] could not confirm the writes are durable.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FlushError {
    /// No flush to send, or no way to check one. A completed write is only as
    /// durable as the device left it, and this kernel cannot tell.
    Unsupported,
    /// The flush did not finish, or the device is not usable.
    Io,
}

/// Where a record that has to survive a power cut landed, after the write
/// and the flush that followed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Durability {
    /// Written, and the device confirmed the flush.
    Durable,
    /// Written, but no cache control ([`FlushError::Unsupported`]). A power
    /// cut may or may not keep the record. Callers treat this as not committed.
    Unconfirmed,
    /// The write or the flush failed.
    Failed,
}

impl Durability {
    /// `wrote`, then `flush`. Durable only when that flush was confirmed.
    pub fn of(wrote: bool, flush: Result<(), FlushError>) -> Durability {
        match (wrote, flush) {
            (false, _) | (true, Err(FlushError::Io)) => Durability::Failed,
            (true, Err(FlushError::Unsupported)) => Durability::Unconfirmed,
            (true, Ok(())) => Durability::Durable,
        }
    }
}

// `FLAG_FUA` and `FLAG_PREFLUSH` are the wire bits from `azos_devif::block`.
// Writes only. FUA: the write is on stable media when the command completes,
// not sitting in a volatile cache, and it does not order earlier writes.
// PREFLUSH: every write that already completed is durable before this one
// starts. That is the barrier a write-back cache uses between epochs.
//
// Flush-ahead [`BlockError::Unsupported`] means no volatile cache, and the
// write still goes out. Any other flush failure fails the request with
// [`BlockError::PreFlush`] and the write is not issued. A device with a
// volatile cache and no flush command has to return `PreFlush`. It must not
// skip the barrier. A plain [`BlockDev::flush`] is stricter: `Unsupported`
// is an error there, and the caller treats the data as not committed.
pub use azos_devif::block::{FLAGS_ALL, FLAG_FUA, FLAG_PREFLUSH};
use azos_devif::block::{REQ_DISCARD, REQ_FLUSH, REQ_READ, REQ_WRITE};

/// What a [`BlockReq`] does. Discriminants are the wire codes from
/// `azos_devif::block` (`REQ_READ` through `REQ_DISCARD`). Those numbers
/// are defined only there.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum BlockOp {
    Read = REQ_READ,
    Write = REQ_WRITE,
    /// Make durable every write that completed before this request.
    Flush = REQ_FLUSH,
    /// The sectors hold nothing worth keeping. A hint, not a guarantee.
    Discard = REQ_DISCARD,
}

/// Bytes the request moves. Which variant is legal depends on the op.
pub enum BlockData<'a> {
    /// A flush carries no buffer.
    None,
    /// Where a read lands. `count * 512` bytes.
    Read(&'a mut [u8]),
    /// Bytes a write sends. `count * 512` bytes.
    Write(&'a [u8]),
    /// Discard runs, `(first sector, sectors)`, added to [`BlockReq::sector`].
    /// The device sees the whole list at once.
    Runs(&'a [(u64, u32)]),
}

/// One op over a run of sectors, with its ordering flags and buffers.
/// Sectors are 512 bytes. [`BlockDev::submit`] does not return until the
/// device is done with the request.
pub struct BlockReq<'a> {
    pub op: BlockOp,
    /// [`FLAG_FUA`] and [`FLAG_PREFLUSH`]. Writes only. Anything else is zero.
    pub flags: u32,
    /// First sector of a read or write. The base a discard's runs are
    /// relative to. Zero for a flush.
    pub sector: u64,
    /// Sector count of a read or write. The sum of a discard's runs. Zero
    /// for a flush.
    pub count: u32,
    pub data: BlockData<'a>,
}

impl<'a> BlockReq<'a> {
    pub fn read(sector: u64, buf: &'a mut [u8]) -> Self {
        BlockReq { op: BlockOp::Read, flags: 0, sector, count: (buf.len() / SECTOR) as u32, data: BlockData::Read(buf) }
    }

    pub fn write(sector: u64, buf: &'a [u8]) -> Self {
        BlockReq { op: BlockOp::Write, flags: 0, sector, count: (buf.len() / SECTOR) as u32, data: BlockData::Write(buf) }
    }

    pub fn flush() -> Self {
        BlockReq { op: BlockOp::Flush, flags: 0, sector: 0, count: 0, data: BlockData::None }
    }

    /// Discard `runs`, each relative to sector 0 of the device it is sent to.
    pub fn discard(runs: &'a [(u64, u32)]) -> Self {
        let count = runs.iter().fold(0u64, |a, r| a.saturating_add(r.1 as u64)).min(u32::MAX as u64) as u32;
        BlockReq { op: BlockOp::Discard, flags: 0, sector: 0, count, data: BlockData::Runs(runs) }
    }

    pub fn with_flags(mut self, flags: u32) -> Self {
        self.flags = flags;
        self
    }

    /// Well formed for a device of `sectors` sectors. Buffer length matches
    /// the count, flags ride only on a write, and the range stays inside the
    /// device. [`BlockError::Invalid`] is a shape that means nothing.
    /// [`BlockError::Range`] leaves the device.
    pub fn check(&self, sectors: u64) -> Result<(), BlockError> {
        if self.flags & !FLAGS_ALL != 0 || (self.flags != 0 && self.op != BlockOp::Write) {
            return Err(BlockError::Invalid);
        }
        let bytes = (self.count as usize).checked_mul(SECTOR).ok_or(BlockError::Invalid)?;
        match (&self.op, &self.data) {
            (BlockOp::Read, BlockData::Read(b)) if b.len() == bytes && self.count != 0 => {}
            (BlockOp::Write, BlockData::Write(b)) if b.len() == bytes && self.count != 0 => return self.within(sectors),
            (BlockOp::Flush, BlockData::None) if self.count == 0 && self.sector == 0 => return Ok(()),
            (BlockOp::Discard, BlockData::Runs(runs)) if !runs.is_empty() => {
                for &(first, n) in runs.iter() {
                    let end = self.sector.checked_add(first).and_then(|s| s.checked_add(n as u64)).ok_or(BlockError::Range)?;
                    if n == 0 || end > sectors {
                        return Err(BlockError::Range);
                    }
                }
                return Ok(());
            }
            _ => return Err(BlockError::Invalid),
        }
        self.within(sectors)
    }

    fn within(&self, sectors: u64) -> Result<(), BlockError> {
        match self.sector.checked_add(self.count as u64) {
            Some(end) if end <= sectors => Ok(()),
            _ => Err(BlockError::Range),
        }
    }
}

/// Bytes in a sector: the unit of every sector number and count, whatever the
/// device's logical block ([`HwCaps::block_shift`]).
pub const SECTOR: usize = 512;
/// `SECTOR` as a power of two, the smallest [`HwCaps::block_shift`].
pub const SECTOR_SHIFT: u8 = 9;
/// The largest [`HwCaps::block_shift`] a driver accepts: 4 KiB.
pub const BLOCK_SHIFT_MAX: u8 = 12;

/// Sectors in a logical block of `1 << shift` bytes. `None` for a size no
/// driver accepts.
pub const fn sectors_per_block(shift: u8) -> Option<u32> {
    if shift < SECTOR_SHIFT || shift > BLOCK_SHIFT_MAX { None } else { Some(1 << (shift - SECTOR_SHIFT)) }
}

/// Why a request came back unfinished.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlockError {
    /// The device does not implement the op. A flush it cannot confirm, a
    /// discard it lacks, or FUA with no native support. Never `Ok`. A caller
    /// that claims durability has to pass this on.
    Unsupported,
    /// The device failed the request, or is not usable.
    Io,
    /// The flush ahead of a [`FLAG_PREFLUSH`] write failed, so the write was
    /// not issued. Writes the device had taken may be lost, so a device that
    /// cannot tell which half failed says this.
    PreFlush,
    /// The run leaves the device.
    Range,
    /// The request means nothing. An unknown flag, or a buffer that is not
    /// `count` sectors.
    Invalid,
    /// The caller may not do block I/O (a real-time task never does); no request exists.
    Refused,
    /// The request's deadline passed before it was started. The device never saw it.
    Deadline,
    /// The device did not answer within its command budget. A write may or may not have reached the medium.
    Timeout,
    /// The medium lost or cannot take a sector of the command. Another copy can repair it; the same request again will not.
    Medium,
    /// The bytes do not match the protection information stored with them.
    DataCheck,
    /// No device, or one that is gone until reboot.
    NoDevice,
}

/// Why the sectors were not discarded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DiscardError {
    /// No device behind the request layer, or one without the command.
    /// Stop asking.
    Unsupported,
    /// The device failed the command.
    Io,
}

impl From<BlockError> for FlushError {
    fn from(e: BlockError) -> FlushError {
        match e {
            BlockError::Unsupported => FlushError::Unsupported,
            _ => FlushError::Io,
        }
    }
}

/// Size of a block device, and whether native FUA can be trusted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Geometry {
    /// How many 512-byte sectors the device has.
    pub sectors: u64,
    /// A [`FLAG_FUA`] write is stable when it completes, and this build
    /// trusts that (Kconfig `BLK_FUA`).
    pub fua: bool,
}

/// [`BlockDev::disk_start`] of the boot disk.
pub const BOOT_DISK: u32 = 0;

/// A boot disk, a stick, a partition of either, or a verity view over one.
/// `submit` returns only after the request has finished.
pub trait BlockDev {
    fn geometry(&self) -> Geometry;

    fn submit(&mut self, req: BlockReq<'_>) -> Result<(), BlockError>;

    /// Medium sector of this device's sector 0, when the device is a plain
    /// window and the bytes written are the bytes on those sectors.
    /// A device that transforms them returns `None`.
    fn medium_start(&self) -> Option<u64> {
        None
    }

    /// The disk under this device, and the sector of it where sector 0 is, on
    /// the terms of [`BlockDev::medium_start`]. That one is for the boot disk
    /// alone: its sector means nothing on another, so whoever writes past the
    /// device goes by both. [`BOOT_DISK`] is the boot disk's number. A number
    /// is of one disk, not of its place, for as long as the kernel runs.
    fn disk_start(&self) -> Option<(u32, u64)> {
        self.medium_start().map(|start| (BOOT_DISK, start))
    }

    #[inline]
    fn read(&mut self, sector: u64, buf: &mut [u8]) -> Result<(), BlockError> {
        self.submit(BlockReq::read(sector, buf))
    }

    #[inline]
    fn write(&mut self, sector: u64, buf: &[u8]) -> Result<(), BlockError> {
        self.submit(BlockReq::write(sector, buf))
    }

    /// Write with `flags`. [`FLAG_PREFLUSH`] makes every completed write
    /// durable before this one starts. [`FLAG_FUA`] makes this one durable
    /// when it completes. Together they commit, with no flush after.
    #[inline]
    fn write_flagged(&mut self, sector: u64, buf: &[u8], flags: u32) -> Result<(), BlockError> {
        self.submit(BlockReq::write(sector, buf).with_flags(flags))
    }

    /// Make every completed write durable. A device that cannot confirm that
    /// returns `Err(Unsupported)`, never `Ok`. After any other error the writes
    /// before it may be lost: write them again, then flush.
    #[inline]
    fn flush(&mut self) -> Result<(), BlockError> {
        self.submit(BlockReq::flush())
    }

    #[inline]
    fn discard(&mut self, runs: &[(u64, u32)]) -> Result<(), BlockError> {
        self.submit(BlockReq::discard(runs))
    }
}

// What a filesystem needs from the device so an op is durable when it
// returns. One row per op, from what the device can actually do. The
// filesystem reads that row instead of picking flags, so a device without
// native FUA is never sent a FUA write it would refuse or quietly ignore.
// An op that has to survive a power cut still ends in a FUA write or a flush.

/// A filesystem operation, as far as durability is concerned.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FsOp {
    /// Make every completed write durable (`fsync`, a volume sync). If the
    /// sync still has a write-back run, the row is for that last write.
    Sync,
    /// The write that commits a transaction, a superblock, or a journal
    /// record, after the caller's own barrier has ordered what it commits.
    MetaCommit,
    /// A data write that commits nothing. The caller's epochs order it.
    DataWrite,
}

/// How [`required_flags`] makes the op durable.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Required {
    /// The write carrying these flags is the whole op. Durable when it completes.
    Flags(u32),
    /// The write carrying these flags, then a device flush. Durable when the
    /// flush completes.
    FlushAfter(u32),
    /// Cannot make the op durable. No medium. Refused before anything is written.
    Refuse,
}

/// The row for `op` on geometry `geo`. `geo.fua` is set only when this build
/// trusts native FUA (Kconfig `BLK_FUA`). Everywhere else the row ends with
/// a flush.
pub const fn required_flags(op: FsOp, geo: Geometry) -> Required {
    if geo.sectors == 0 {
        return Required::Refuse;
    }
    let fua = geo.fua && !cfg!(feature = "fua-silently-dropped-canary");
    match (op, fua) {
        (FsOp::DataWrite, _) => Required::Flags(0),
        (FsOp::Sync, true) => Required::Flags(FLAG_PREFLUSH | FLAG_FUA),
        (FsOp::MetaCommit, true) => Required::Flags(FLAG_FUA),
        // Gate canary `fua-silently-dropped-canary`: a device with FUA is
        // sent the row without it and nothing behind it.
        (FsOp::Sync, false) if geo.fua => Required::Flags(FLAG_PREFLUSH),
        (FsOp::MetaCommit, false) if geo.fua => Required::Flags(0),
        // Gate canary `sync-without-flush-canary`: a sync on a device with no
        // FUA ends with its last write, and no flush.
        (FsOp::Sync, false) if cfg!(feature = "sync-without-flush-canary") => Required::Flags(0),
        (FsOp::Sync, false) | (FsOp::MetaCommit, false) => Required::FlushAfter(0),
    }
}

/// The write that finishes `op`: `buf` at `sector`, made durable the way the
/// row for `dev` says. A refusing row returns `Unsupported` before any byte
/// is written.
#[inline]
pub fn write_durable<D: BlockDev + ?Sized>(dev: &mut D, op: FsOp, sector: u64, buf: &[u8]) -> Result<(), BlockError> {
    match required_flags(op, dev.geometry()) {
        Required::Refuse => Err(BlockError::Unsupported),
        Required::Flags(f) => dev.write_flagged(sector, buf, f),
        Required::FlushAfter(f) => {
            dev.write_flagged(sector, buf, f)?;
            dev.flush()
        }
    }
}

/// A window on `[start, start + sectors)` of the device under it: the
/// stacked device a partition is. Everything forwarded is shifted by
/// `start`. A request that leaves the window is refused before the device
/// sees it.
pub struct Part<D: BlockDev> {
    inner: D,
    start: u64,
    sectors: u64,
}

impl<D: BlockDev> Part<D> {
    /// `None` when the window runs past `inner`.
    pub fn new(inner: D, start: u64, sectors: u64) -> Option<Self> {
        if start.checked_add(sectors)? > inner.geometry().sectors {
            return None;
        }
        Some(Part { inner, start, sectors })
    }

    pub fn device(&self) -> &D {
        &self.inner
    }
}

impl<D: BlockDev> BlockDev for Part<D> {
    fn geometry(&self) -> Geometry {
        Geometry { sectors: self.sectors, ..self.inner.geometry() }
    }

    #[inline]
    fn submit(&mut self, mut req: BlockReq<'_>) -> Result<(), BlockError> {
        req.check(self.sectors)?;
        if req.op != BlockOp::Flush {
            req.sector += self.start;
        }
        self.inner.submit(req)
    }

    fn medium_start(&self) -> Option<u64> {
        Some(self.inner.medium_start()? + self.start)
    }

    fn disk_start(&self) -> Option<(u32, u64)> {
        self.inner.disk_start().map(|(disk, at)| (disk, at + self.start))
    }
}

// The request layer (`azos_drv_block::queue`) drives a device through
// [`HwQueue`]. The types live here because the drivers sit on both sides of
// that crate: NVMe in the block crate, virtio-blk in the virtio crate, and
// the block crate already depends on virtio.

/// Which disk a disk says it is, whatever is written on it. The device's own word: a person can tell two disks apart by it, and it proves nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DiskId {
    kind: IdKind,
    len: u8,
    bytes: [u8; DiskId::MAX],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum IdKind {
    /// Text, as on the label.
    Serial = 1,
    /// A World Wide Name, EUI-64 or NGUID: bytes, the most significant first.
    Wwn = 2,
}

impl DiskId {
    pub const MAX: usize = 20;

    /// `text` without the spaces and zeros around it. `None` when nothing is left, or when a byte could not be shown to a person as it is.
    pub fn serial(text: &[u8; DiskId::MAX]) -> Option<DiskId> {
        let pad = |b: &u8| matches!(b, 0 | b' ');
        let start = text.iter().position(|b| !pad(b))?;
        let end = text.iter().rposition(|b| !pad(b))? + 1;
        let shown = &text[start..end];
        if !shown.iter().all(|b| matches!(b, b' '..=b'~')) {
            return None;
        }
        let mut bytes = [0; DiskId::MAX];
        bytes[..shown.len()].copy_from_slice(shown);
        Some(DiskId { kind: IdKind::Serial, len: shown.len() as u8, bytes })
    }

    /// `None` for all zeros, which is how a disk says it has none, and for more than fits.
    pub fn wwn(name: &[u8]) -> Option<DiskId> {
        let mut bytes = [0; DiskId::MAX];
        if name.iter().all(|&b| b == 0) {
            return None;
        }
        bytes.get_mut(..name.len())?.copy_from_slice(name);
        Some(DiskId { kind: IdKind::Wwn, len: name.len() as u8, bytes })
    }

    pub fn kind(&self) -> IdKind {
        self.kind
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.len as usize]
    }

    /// Zeros after [`DiskId::as_bytes`].
    pub fn padded(&self) -> &[u8; DiskId::MAX] {
        &self.bytes
    }
}

impl core::fmt::Display for DiskId {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self.kind {
            IdKind::Serial => write!(f, "serial {}", core::str::from_utf8(self.as_bytes()).unwrap_or("?")),
            IdKind::Wwn => {
                f.write_str("wwn ")?;
                self.as_bytes().iter().try_for_each(|b| write!(f, "{b:02x}"))
            }
        }
    }
}

/// Where the machine drives a disk from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DiskPath {
    /// Requester id of the PCI function, and the port on it of a SATA disk.
    Pci { function: u32, port: Option<u8> },
    /// Base of a virtio-mmio window.
    Mmio(u64),
    /// USB controller, its root port, the hub ports below it (four bits each, the first lowest), and the logical unit of the device.
    Usb { controller: u8, port: u8, route: u32, unit: u8 },
}

impl core::fmt::Display for DiskPath {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match *self {
            DiskPath::Pci { function: r, port } => {
                write!(f, "pci {:02x}:{:02x}.{}", r >> 8, r >> 3 & 0x1f, r & 7)?;
                port.map_or(Ok(()), |p| write!(f, " port {p}"))
            }
            DiskPath::Mmio(base) => write!(f, "mmio {base:#x}"),
            DiskPath::Usb { controller, port, route, unit } => {
                write!(f, "usb {controller} port {port}")?;
                (0..8).map(|i| route >> (4 * i) & 0xf).take_while(|&p| p != 0).try_for_each(|p| write!(f, ".{p}"))?;
                if unit == 0 { Ok(()) } else { write!(f, " unit {unit}") }
            }
        }
    }
}

/// The name of a disk with nothing on it to name it by.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DiskName {
    pub path: DiskPath,
    pub id: DiskId,
}

impl DiskName {
    /// A hash of all of it under `key`. With a key nobody knows, no disk can be made to have the digest of another.
    pub fn digest(&self, key: &[u64; 2]) -> u64 {
        let (tag, at, port) = match self.path {
            DiskPath::Pci { function, port } => (0u8, function as u64, port.map_or(0, |p| p as u16 + 1)),
            DiskPath::Mmio(base) => (1, base, 0),
            DiskPath::Usb { controller, port, route, unit } => (2, (controller as u64) << 32 | route as u64, port as u16 | (unit as u16) << 8),
        };
        let head = [tag, self.id.kind as u8, self.id.len];
        let mut said = head.into_iter().chain(at.to_le_bytes()).chain(port.to_le_bytes()).chain(self.id.bytes);
        let bytes: [u8; 13 + DiskId::MAX] = core::array::from_fn(|_| said.next().unwrap_or(0));
        azos_common::siphash::siphash24(key, &bytes)
    }

    /// What a decision record calls the disk: the same at every boot, for whoever looks up afterwards which disk it was. Nothing takes
    /// it for a disk. Its key is no secret, so it tells whoever knows the serial number that this disk was here: for records that
    /// stay on the machine.
    pub fn record_id(&self) -> u64 {
        const KEY: [u64; 2] = [u64::from_le_bytes(*b"azos-dis"), u64::from_le_bytes(*b"k-record")];
        self.digest(&KEY)
    }
}

/// A [`DiskName::digest`] in eight hexadecimal digits, for a person: a program's list and the kernel's question say the same ones.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DiskTag(pub u64);

impl core::fmt::Display for DiskTag {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{:08x}", (self.0 ^ self.0 >> 32) as u32)
    }
}

/// Commands a device may hold at once through [`HwQueue`]. 32 is the tag
/// count of SATA native command queuing, the AHCI Kconfig `AHCI_NCQ_DEPTH`.
/// NVMe and virtio-blk use fewer.
pub const HW_TAGS_MAX: usize = 32;

/// Read, write, flush, or discard, as the hardware queue sees it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HwOp {
    Read,
    Write,
    /// Make every completed write durable.
    Flush,
    /// Deallocate the sectors. TRIM, where the device has it.
    Discard,
}

/// One command for the device. A read or write is `segs` concatenated, in
/// order. A flush or a discard has no segments.
pub struct HwCmd<'a> {
    pub op: HwOp,
    pub lba: u64,
    pub sectors: u32,
    /// Force unit access. Data is on stable media when the command completes.
    /// Writes only. The layer sends it only when [`HwCaps::fua`] is set.
    pub fua: bool,
    /// Where a write's bytes are copied from. The lender stays blocked until
    /// the command finishes, so the slices stay valid and unchanged.
    pub segs: &'a [&'a [u8]],
}

impl HwCmd<'_> {
    /// First logical block and block count on a device of `1 << shift` byte
    /// blocks. `None` when the run is not whole blocks.
    pub fn blocks(&self, shift: u8) -> Option<(u64, u32)> {
        let per = sectors_per_block(shift)?;
        if self.lba % per as u64 != 0 || self.sectors % per != 0 {
            return None;
        }
        Some((self.lba / per as u64, self.sectors / per))
    }
}

/// How the device finished one command.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HwStatus {
    Ok,
    /// The device does not implement the command. A flush when there is no
    /// volatile cache, or a discard the device cannot do.
    Unsupported,
    /// The command failed, or the device is dead.
    Io,
    /// The device named the medium: an unrecovered read or a write fault.
    Medium,
    /// The device's end-to-end check of the data failed.
    DataCheck,
    /// The command missed the driver's budget. The driver had the device give
    /// it up, or reset the device, or latched it dead once its resets were
    /// spent ([`crate::recovery`]). Only a command whose own budget ran out says
    /// this. Ones a reset abandoned are [`HwStatus::Reset`]. Ones a dead
    /// device still held are [`HwStatus::Io`]. The request layer fails the
    /// request and reports the timeout
    /// (`azos_drv_block::queue::set_timeout_sink`).
    Timeout,
    /// The device was reset because some other command ran out of budget,
    /// while this command was still in it. It did not finish. A write may
    /// or may not have reached the medium. The device's stop was confirmed,
    /// so the request layer may start it again, but for a flush.
    Reset,
}

/// A command the device has finished, under the tag it was started with.
#[derive(Clone, Copy, Debug)]
pub struct HwDone {
    pub tag: u8,
    pub status: HwStatus,
    /// The device says the same command may succeed later. The request layer
    /// starts it again, a bounded number of times.
    pub again: bool,
}

/// What [`HwQueue::claim`] found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Claim {
    /// A free command slot, below [`HW_TAGS_MAX`]. The claimer has to `start`
    /// it or `release` it.
    Tag(u8),
    /// Every slot is in use, or the device is being reset. Try again after
    /// a completion.
    Busy,
    /// The device is gone for good. Nothing new will be started.
    Dead,
}

/// Limits probed from the device. They do not change.
#[derive(Clone, Copy, Debug)]
pub struct HwCaps {
    /// Sectors on the medium.
    pub sectors: u64,
    /// The device's logical block, a power of two of bytes
    /// ([`SECTOR_SHIFT`]`..=`[`BLOCK_SHIFT_MAX`]). A run that is not whole
    /// blocks is refused. The two maxima below are whole blocks.
    pub block_shift: u8,
    /// Most sectors one read or write command may carry.
    pub max_sectors: u32,
    /// Most sectors one [`HwOp::Discard`] covers. Zero means no discard, and
    /// the layer refuses the request.
    pub max_discard_sectors: u32,
    /// The device honours [`HwCmd::fua`] itself. The write is stable when it
    /// completes, with no flush after. virtio-blk has no per-request FUA and
    /// sets this false. The layer then refuses a request that asks for it.
    pub fua: bool,
}

/// How far a disk's own erase is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EraseStep {
    /// None was begun, as far as the disk says.
    Idle,
    /// Parts of 65536 done; 0 throughout on a disk that does not say.
    Running(u16),
    /// The disk says that the last one ended well.
    Done,
    /// It ended, and what is on the disk is not known.
    Failed,
}

/// An erase the disk does by itself, minutes or hours long. Its commands go
/// past the request queue, so whoever calls has the disk alone and its queue
/// empty: reads and writes fail meanwhile.
pub trait OwnErase {
    /// Begin it and come back. `Err`: the disk did not take the command.
    fn begin(&self) -> Result<(), BlockError>;
    /// `None`: the disk did not say. One begun before a reset or a power cut
    /// may still be [`Running`](EraseStep::Running).
    fn look(&self) -> Option<EraseStep>;
    /// It failed, or was refused, and the disk is to be read and written all
    /// the same. Some disks do neither until they are told so.
    fn give_up(&self);
}

/// A device's hardware queue, driven by the request layer. NVMe and
/// virtio-blk both implement it.
///
/// `claim` reserves a slot and its staging memory, `start` issues the
/// command, `reap` reports it, `copy_out` returns a read, and `release`
/// frees the slot. The device never sees the caller's memory. `start`
/// copies a write into memory the device may DMA, and `copy_out` copies a
/// read back out.
///
/// A failed device reports held commands from `reap` as [`HwStatus::Io`],
/// or [`HwStatus::Timeout`] for the one whose budget ran out, and does not
/// touch their data. It answers [`Claim::Dead`] and keeps that staging
/// memory. A command it could not recall may still be writing there. While
/// a reset is in progress ([`crate::recovery`]) the answer is
/// [`Claim::Busy`]. `Dead` means it will not come back. Once the stop is
/// confirmed, held commands are [`HwStatus::Reset`], the one whose budget
/// ran out is `Timeout`, and those slots are reused. The stopped device
/// writes to none of them.
pub trait HwQueue: Sync {
    fn caps(&self) -> HwCaps;
    /// Where it is and which disk it says it is. `None` when it says neither a
    /// serial nor a WWN: then nobody can be asked about it. It may be read from
    /// the device, so it is asked before the queue carries anything.
    fn name(&self) -> Option<DiskName> {
        None
    }
    /// Is the disk that is there now still `name`? Asked while the queue is in use, so it costs no request. A device that
    /// keeps its object for the disk put in after this one says no then.
    fn still(&self, name: &DiskName) -> bool {
        self.name() == Some(*name)
    }
    /// How often a disk has come to the device since it is driven. The same one pulled and put back counts: nobody saw what was done to it.
    /// 0, the default, where another object or [`HwQueue::still`] says so.
    fn arrivals(&self) -> u32 {
        0
    }
    /// The machine goes down: what is still asked of the device is a last flush. A device that can hold that up bounds it from now on.
    fn last_call(&self) {}

    /// The disk's own erase of all it holds, when it has one that reaches
    /// nothing else. `None`, the default: it has none.
    fn own_erase(&self) -> Option<&dyn OwnErase> {
        None
    }
    /// Which per-hart queue the calling task submits on. That queue is its CPU.
    fn cpu(&self) -> usize;
    /// Queues of the device that take commands without waiting for each other.
    /// The layer starts at most this many commands at once, each from another
    /// task, so `claim`, `start` and `release` may then run beside each other.
    fn queues(&self) -> usize {
        1
    }
    fn claim(&self) -> Claim;
    /// [`HwQueue::claim`] for a command of the real-time class. A driver whose device can be told that a command is urgent
    /// keeps a slot for these and tells it so at `start`.
    fn claim_urgent(&self) -> Claim {
        self.claim()
    }
    /// Start the command on a claimed slot. `Err` only if the device died
    /// between the claim and here. The slot is then the caller's to `release`.
    fn start(&self, tag: u8, cmd: &HwCmd<'_>) -> Result<(), ()>;
    /// Move commands finished since the last call into `out`, and return how
    /// many. Does not block.
    fn reap(&self, out: &mut [HwDone; HW_TAGS_MAX]) -> usize;
    /// Copy `dst.len()` bytes out of a finished read, from byte `off` of the
    /// command's data.
    fn copy_out(&self, tag: u8, off: usize, dst: &mut [u8]);
    /// Retired. The slot can be claimed again.
    fn release(&self, tag: u8);
    /// Out of service for a while: a suspend, or an unbind in progress.
    /// A `start` it refuses goes back on the queue, still pending.
    fn parked(&self) -> bool {
        false
    }
    /// The task that moves the device's commands along: without its turns none
    /// ends. The layer never lets that task wait for one. 0: nobody has to.
    fn server(&self) -> u32 {
        0
    }
    /// Sleep until the device may have finished something, or until `until_ns`
    /// on the monotonic clock. `false` means it cannot sleep (polled, or no
    /// scheduler yet) and the caller should spin. At most one task is in here.
    fn wait(&self, until_ns: u64) -> bool;
}

use core::sync::atomic::{fence, AtomicBool, AtomicU32, AtomicU64, Ordering};

/// Two looks further apart than this mean the guest did not run in between.
/// A hypervisor paused it, or the host starved it. The device is not being
/// slow. A task waiting on the disk looks at least once a millisecond (the
/// request layer's slice). 50 ms is past any scheduling delay a running
/// guest sees, and under a command budget (500 ms).
pub const STALL_GAP_US: u64 = 50_000;

/// A driver logs a credited stall at most this often. The ones it holds back
/// are counted in [`StallNote::held`].
pub const STALL_SAY_EVERY_US: u64 = 10_000_000;

/// A block driver's command budget, counted in time the guest ran.
///
/// The budget (`virtio::blk_proto::BLK_TIMEOUT_US`, NVMe's `IO_TIMEOUT_US`)
/// is wall-clock, there to catch a dead device. A guest whose host stopped
/// it for a second wakes to a clock a second ahead, every command in flight
/// already out of budget, though the device never had a chance to answer.
/// The driver would then reset it, or latch it dead.
///
/// The driver reports each look (a submit, a reap). A gap above
/// [`STALL_GAP_US`] is time the device was not asked and could not be heard.
/// That gap is added to a credit. A command is out of budget only once its
/// deadline plus the credit gained since submit has passed. A device that
/// really died is still found. The credit is that unwatched stretch, once,
/// and the next look sees a short gap.
///
/// A second budget after the first expiry would forgive one stall of any
/// length, and only one. A guest stopped twice during one command would
/// still lose its disk. The credit is how long the device was left to answer.
///
/// Lock-free. Two harts that see the same gap both credit it, which only
/// delays the verdict, by at most that gap, once per hart that saw it.
pub struct StallClock {
    last: AtomicU64,
    credit: AtomicU64,
    said: AtomicU64,
    held: AtomicU32,
}

/// A stall [`StallClock::look`] wants the driver to log.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StallNote {
    /// The stall this look credited, in timebase ticks.
    pub ticks: u64,
    /// Stalls credited since the last log line, not yet said.
    pub held: u32,
}

impl StallClock {
    pub const fn new() -> Self {
        StallClock { last: AtomicU64::new(0), credit: AtomicU64::new(0), said: AtomicU64::new(0), held: AtomicU32::new(0) }
    }

    /// Look at the device at timebase tick `now`. A gap above `stall_ticks`
    /// is credited. Returns the ticks this look credited, or 0 when the guest
    /// was running the whole time.
    ///
    /// Credit is published before the look, so a hart that takes this look as
    /// the previous one also sees the credit that came with it.
    pub fn observe(&self, now: u64, stall_ticks: u64) -> u64 {
        let prev = self.last.load(Ordering::Acquire);
        let gap = if prev == 0 { 0 } else { now.saturating_sub(prev) };
        let credited = if gap > stall_ticks {
            self.credit.fetch_add(gap, Ordering::AcqRel);
            gap
        } else {
            0
        };
        self.last.fetch_max(now, Ordering::AcqRel);
        credited
    }

    /// Look at an idle device at `now`. Nothing was waiting, so the gap since
    /// the last look is not a stall, however long it is. A tickless idle
    /// guest looks once per client I/O, seconds apart. Only the look is
    /// recorded. The next [`observe`](Self::observe) measures from here.
    pub fn touch(&self, now: u64) {
        self.last.fetch_max(now, Ordering::AcqRel);
    }

    /// Look at the device at `now`. A gap is credited only when `busy`: a
    /// command is in the device and its budget is running. An idle disk
    /// looked at seconds apart is not a stall. Logging those gaps fed the
    /// log sink a line per period, and writing that line was the next look.
    ///
    /// What the driver should log, at most once per `say_every` ticks.
    /// `None` when nothing was credited, or the line is being held back.
    pub fn look(&self, now: u64, stall_ticks: u64, say_every: u64, busy: bool) -> Option<StallNote> {
        if !busy {
            self.touch(now);
            return None;
        }
        let ticks = self.observe(now, stall_ticks);
        if ticks == 0 {
            return None;
        }
        let said = self.said.load(Ordering::Relaxed);
        if said != 0 && now.saturating_sub(said) < say_every {
            self.held.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        self.said.store(now, Ordering::Relaxed);
        Some(StallNote { ticks, held: self.held.swap(0, Ordering::Relaxed) })
    }

    /// Credit so far. Record it when a command is submitted, and pass that
    /// value as `credit_at_submit` to [`expired`](Self::expired).
    pub fn credit(&self) -> u64 {
        self.credit.load(Ordering::Acquire)
    }

    /// The command due at `deadline`, submitted when the credit was
    /// `credit_at_submit`, is out of budget at tick `now`. Call
    /// [`observe`](Self::observe) with this same `now` first.
    pub fn expired(&self, now: u64, deadline: u64, credit_at_submit: u64) -> bool {
        now >= deadline.saturating_add(self.credit().saturating_sub(credit_at_submit))
    }
}

/// The task asleep in [`HwQueue::wait`], and the handshake with whatever
/// wakes it, an interrupt or another task. A wake before the sleeper has
/// listed itself reaches nobody, so the sleeper looks again after listing.
///
/// Each half is a store, then a load, and each needs a full fence.
///
/// ```text
///   sleeper                          waker
///   tid.store(me)                    event is visible (a completion posted,
///   fence                                a progress flag set)
///   if ready() { skip the sleep }    fence
///   else { block }                   tid.load()  -> wake it if listed
/// ```
///
/// Each side stores, then loads what the other stored. With no fence between
/// its store and its load, both loads can see the old value: a store sits in
/// the store buffer past a later load. The waker sees nobody listed, the
/// sleeper sees no event, and it blocks until its deadline with the event
/// already posted. With the fences, one of the two loads sees the other
/// side's store, so the sleeper skips the sleep or the waker finds it.
/// Without `ready`, a wake between the last look and the listing is lost
/// for the whole slice.
pub struct DeviceWait {
    tid: AtomicU32,
}

impl DeviceWait {
    pub const fn new() -> Self {
        DeviceWait { tid: AtomicU32::new(0) }
    }

    /// Sleeping half of [`HwQueue::wait`]. List `tid`, then ask `ready` whether
    /// the event has already happened, and call `block` only when it has not.
    /// `true` when `ready` already held, so the caller looks again at once,
    /// the same as after a sleep. Otherwise, what `block` returned.
    pub fn park(&self, tid: u32, ready: impl FnOnce() -> bool, block: impl FnOnce() -> bool) -> bool {
        self.tid.store(tid, Ordering::SeqCst);
        fence(Ordering::SeqCst);
        let slept = if ready() { true } else { block() };
        self.tid.store(0, Ordering::SeqCst);
        slept
    }

    /// Waking half. The task to wake, or 0 when nobody is listed. Call after
    /// the event is visible, the completion posted or the flag set.
    pub fn sleeper(&self) -> u32 {
        fence(Ordering::SeqCst);
        self.tid.load(Ordering::SeqCst)
    }
}

impl Default for DeviceWait {
    fn default() -> Self {
        Self::new()
    }
}

/// What a disk driver says, after its name, when [`IrqWatch`] tells it to.
pub const SILENT_DISK: &str = "WARNING: the disk ends its commands and no interrupt comes: each wait runs to its timer";

/// Whether a disk that was set to interrupt does. A lost interrupt leaves every answer right and every wait long, so nothing else tells.
/// A late one, behind another handler or on a CPU the host did not run, is counted and not said.
pub struct IrqWatch {
    taken: AtomicU32,
    missed: AtomicU32,
    /// When the row began, in timebase ticks. `u64::MAX` while there is none.
    since: AtomicU64,
    late: AtomicU32,
    said: AtomicBool,
}

impl IrqWatch {
    /// One command can end just as the timer does, before its interrupt. The interrupt of a row this long is late or lost.
    pub const ROW: u32 = 16;

    /// Seconds a row lasts before its interrupt counts as lost. The longest late one seen is 1.1 s, on a host running four machines and a
    /// compiler, and the console's two buffers at their defaults take 1.1 s to leave at 115200 baud.
    pub const LOST_S: u64 = 4;

    pub const fn new() -> Self {
        IrqWatch {
            taken: AtomicU32::new(0),
            missed: AtomicU32::new(0),
            since: AtomicU64::new(u64::MAX),
            late: AtomicU32::new(0),
            said: AtomicBool::new(false),
        }
    }

    /// Call after a wait slept, with the interrupts `taken` so far, at `now` of a timebase of `hz`. `done`, whether the disk ended a
    /// command nobody told of, is asked only when none came since the last call. `true` once in the watch's life: say [`SILENT_DISK`].
    pub fn silent(&self, taken: u32, now: u64, hz: u64, done: impl FnOnce() -> bool) -> bool {
        if self.said.load(Ordering::Relaxed) {
            return false;
        }
        if self.taken.swap(taken, Ordering::Relaxed) != taken {
            self.since.store(u64::MAX, Ordering::Relaxed);
            self.late.fetch_add(self.missed.swap(0, Ordering::Relaxed), Ordering::Relaxed);
            return false;
        }
        if !done() {
            return false;
        }
        let row = self.missed.fetch_add(1, Ordering::Relaxed) + 1;
        let since = self.since.fetch_min(now, Ordering::Relaxed).min(now);
        row >= Self::ROW && now - since >= Self::LOST_S * hz && !self.said.swap(true, Ordering::Relaxed)
    }

    /// Waits that ran to their timer with the work done, and whose interrupt came afterwards.
    pub fn late(&self) -> u32 {
        self.late.load(Ordering::Relaxed)
    }
}

impl Default for IrqWatch {
    fn default() -> Self {
        Self::new()
    }
}
