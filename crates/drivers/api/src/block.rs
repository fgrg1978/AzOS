// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The one request every block role submits, and the device that runs it.

/// [`BlockDev::flush`] could not confirm the writes are durable.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FlushError {
    /// Nothing to flush with. The device has no flush command, or the driver
    /// cannot send one and check it. A completed write is only as durable as
    /// the device left it, and this kernel cannot tell.
    Unsupported,
    /// The flush did not finish, or the device is not usable.
    Io,
}

/// Where a record that has to survive a power cut landed, after its write
/// and the flush that followed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Durability {
    /// Written, and the device confirmed the flush.
    Durable,
    /// Written, but the device has no cache control
    /// ([`FlushError::Unsupported`]). The kernel cannot tell whether the
    /// record survives a power cut, so it does not say that it does. Callers
    /// treat this as not committed.
    Unconfirmed,
    /// The write or the flush failed.
    Failed,
}

impl Durability {
    /// A write that did or did not land, followed by `flush`. Durable only
    /// when that flush was confirmed.
    pub fn of(wrote: bool, flush: Result<(), FlushError>) -> Durability {
        match (wrote, flush) {
            (false, _) | (true, Err(FlushError::Io)) => Durability::Failed,
            (true, Err(FlushError::Unsupported)) => Durability::Unconfirmed,
            (true, Ok(())) => Durability::Durable,
        }
    }
}

// The FAT32 cache, azvol, the SCSI target, a partition stacked on a device,
// and the device itself all submit this one request. The caller builds it
// and `submit` returns when the device is done with it.
//
// `FLAG_FUA` and `FLAG_PREFLUSH` are the wire bits from `azos_devif::block`,
// and they apply to writes only. FUA means the write is on stable media when
// the command completes, not merely sitting in a volatile cache, and it does
// not order writes that came before it. PREFLUSH makes every write that
// already completed durable before this one starts. That is the barrier a
// write-back cache uses between epochs.
//
// If the flush ahead returns [`BlockError::Unsupported`], the device has no
// volatile cache and the write still goes out. Any other flush failure fails
// the request with [`BlockError::PreFlush`] and the write is not issued. A
// device that has a volatile cache and no flush command has to return
// `PreFlush`. It must not skip the barrier. A plain [`BlockDev::flush`] is
// stricter. `Unsupported` is an error there, and the caller treats the data
// as not committed.
pub use azos_devif::block::{FLAGS_ALL, FLAG_FUA, FLAG_PREFLUSH};
use azos_devif::block::{REQ_DISCARD, REQ_FLUSH, REQ_READ, REQ_WRITE};

/// Partition named by a `block` endpoint badge. Badge `n + 1` is partition
/// `n` of the table the kernel publishes. Badge 0 is the whole medium and
/// names no partition. The block host serves by this, and capability seeding
/// mints by it.
#[inline]
pub const fn partition_of_badge(badge: u32) -> Option<u32> {
    if badge >= 1 && badge <= azos_devif::block::PARTS { Some(badge - 1) } else { None }
}

/// What a [`BlockReq`] does. The discriminants are the wire codes from
/// `azos_devif::block` (`REQ_READ` through `REQ_DISCARD`), which is the only
/// place those numbers are defined.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum BlockOp {
    Read = REQ_READ,
    Write = REQ_WRITE,
    /// Make every write that completed before this request durable.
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
    /// Discard runs, `(first sector, sectors)`, relative to
    /// [`BlockReq::sector`]. The device sees the whole list at once.
    Runs(&'a [(u64, u32)]),
}

/// One op over a run of sectors, with its ordering flags and buffers.
/// Sectors are 512 bytes. [`BlockDev::submit`] returns the outcome, and it
/// does not return until the request is finished.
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

    /// Well formed for a device of `sectors` sectors. The buffer length matches
    /// the count, flags ride only on a write, and the range stays inside the
    /// device. [`BlockError::Invalid`] is a shape that means nothing.
    /// [`BlockError::Range`] is a shape that leaves the device.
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

/// Bytes in a sector. Every block device in the tree speaks 512.
pub const SECTOR: usize = 512;

/// Why a request came back unfinished.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlockError {
    /// The device does not implement the op. A flush it cannot confirm, a
    /// discard it lacks, or FUA with no native support. Never `Ok`. A caller
    /// that claims durability has to pass this on.
    Unsupported,
    /// The device failed the request, or is not usable.
    Io,
    /// The flush ahead of a [`FLAG_PREFLUSH`] write failed, and the write was
    /// not issued. A device that cannot tell which half failed says `Io`.
    PreFlush,
    /// The run leaves the device.
    Range,
    /// The request means nothing. An unknown flag, or a buffer that is not
    /// `count` sectors.
    Invalid,
}

/// Why the sectors were not discarded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DiscardError {
    /// No device behind the request layer, or one without the command.
    /// The caller should stop asking.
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

/// Size of a block device, and whether a native FUA can be trusted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Geometry {
    /// How many 512-byte sectors the device has.
    pub sectors: u64,
    /// A [`FLAG_FUA`] write is stable when it completes, and the build allows
    /// relying on that (Kconfig `BLK_FUA`).
    pub fua: bool,
}

/// A boot disk, a stick, a partition of either, or a verity view over one.
/// `submit` returns only after the request has finished.
pub trait BlockDev {
    fn geometry(&self) -> Geometry;

    fn submit(&mut self, req: BlockReq<'_>) -> Result<(), BlockError>;

    /// Medium sector where this device's sector 0 lies, when the device is a
    /// plain window and the bytes written are the bytes on those sectors.
    /// A device that transforms them returns `None`.
    fn medium_start(&self) -> Option<u64> {
        None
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
    /// when it completes. Together they commit with no flush afterwards.
    #[inline]
    fn write_flagged(&mut self, sector: u64, buf: &[u8], flags: u32) -> Result<(), BlockError> {
        self.submit(BlockReq::write(sector, buf).with_flags(flags))
    }

    /// Make every write that has completed so far durable. A device that
    /// cannot confirm that returns `Err(Unsupported)`, never `Ok`.
    #[inline]
    fn flush(&mut self) -> Result<(), BlockError> {
        self.submit(BlockReq::flush())
    }

    #[inline]
    fn discard(&mut self, runs: &[(u64, u32)]) -> Result<(), BlockError> {
        self.submit(BlockReq::discard(runs))
    }
}

// What a filesystem needs from the device so an operation is durable by the
// time it returns. One row per op, picked from what the device can actually
// do. The filesystem reads that row instead of choosing flags itself, so a
// device without native FUA is never sent a FUA write it would refuse or
// quietly ignore, and an op that has to survive a power cut always ends in
// a FUA write or a flush.

/// A filesystem operation, as far as durability is concerned.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FsOp {
    /// Make every completed write durable (`fsync`, a volume sync). If the
    /// sync still has a write-back run, the row is for that last write.
    Sync,
    /// The write that commits a transaction, a superblock or a journal
    /// record, after the caller's own barrier has ordered what it commits.
    MetaCommit,
    /// A data write that commits nothing. The caller's epochs order it.
    DataWrite,
}

/// How [`required_flags`] says to make the op durable.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Required {
    /// The write carrying these flags is the whole op. Durable when it completes.
    Flags(u32),
    /// The write carrying these flags, then a device flush. Durable when the
    /// flush completes.
    FlushAfter(u32),
    /// This device cannot make the op durable. It has no medium. Refused
    /// before anything is written.
    Refuse,
}

/// The row for `op` on a device of geometry `geo`. `geo.fua` is set only
/// when native FUA is something the build will trust (Kconfig `BLK_FUA`).
/// Everywhere else the row ends with a flush.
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
/// row for `dev` says. A row that refuses returns `Unsupported` before any
/// byte is written.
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

/// A window on `[start, start + sectors)` of the device under it. This is
/// the stacked device a partition is. Everything forwarded is shifted by
/// `start`, and a request that leaves the window is refused before the
/// device sees it.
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
}

// The request layer (`azos_drv_block::queue`) drives a device through
// [`HwQueue`]. The types live here because the drivers sit on both sides of
// that crate. NVMe is in the block crate, virtio-blk is in the virtio crate,
// and the block crate already depends on virtio.

/// Commands a device may hold at once through [`HwQueue`]. 32 is the tag
/// count of SATA native command queuing, the AHCI driver's Kconfig
/// `AHCI_NCQ_DEPTH`. NVMe and virtio-blk use fewer.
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

/// One command for the device. A read or write covers the concatenation of
/// `segs`, in order. A flush or a discard has no segments.
pub struct HwCmd<'a> {
    pub op: HwOp,
    pub lba: u64,
    pub sectors: u32,
    /// Force unit access. The data is on stable media when the command
    /// completes. Writes only, and the layer sends it only to a device whose
    /// [`HwCaps::fua`] is set.
    pub fua: bool,
    /// Where a write's bytes are copied from. The lender stays blocked until
    /// the command finishes, so the slices remain valid and unchanged.
    pub segs: &'a [&'a [u8]],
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
    /// The command did not finish inside the driver's budget for it. The
    /// driver then reset the device, or latched it dead once its resets were
    /// spent ([`crate::recovery`]). Only the commands whose own budget ran
    /// out say this. Ones a reset abandoned are [`HwStatus::Reset`]. Ones a
    /// dead device still held are [`HwStatus::Io`]. The request layer fails
    /// the request the way it fails `Io`, and reports the timeout
    /// (`azos_drv_block::queue::set_timeout_sink`).
    Timeout,
    /// The device was reset, because some other command ran out of budget,
    /// while this command was still in it. It did not finish, and a write
    /// may or may not have reached the medium. The request layer does not
    /// retry it. The request fails the way an `Io` does.
    Reset,
}

/// A command the device has finished, named by the tag it was started with.
#[derive(Clone, Copy, Debug)]
pub struct HwDone {
    pub tag: u8,
    pub status: HwStatus,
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
    /// The device is gone for good. Nothing will be started.
    Dead,
}

/// Limits probed from the device. They do not change.
#[derive(Clone, Copy, Debug)]
pub struct HwCaps {
    /// Sectors on the medium.
    pub sectors: u64,
    /// Most sectors one read or write command may carry.
    pub max_sectors: u32,
    /// Most sectors one [`HwOp::Discard`] covers. Zero means the device has
    /// no discard, and the layer refuses the request.
    pub max_discard_sectors: u32,
    /// The device honours [`HwCmd::fua`] itself. The write is stable when it
    /// completes, with no flush after it. virtio-blk has no per-request FUA
    /// and sets this false. The layer then refuses a request that asks for it.
    pub fua: bool,
}

/// A device's hardware queue, driven by the request layer. The NVMe driver
/// and virtio-blk both implement it.
///
/// A command is `claim`ed, which reserves a slot and its staging memory, then
/// `start`ed, and later reported by `reap`. A read's bytes come out through
/// `copy_out`, and the slot is `release`d. The device never sees the caller's
/// memory. `start` copies a write into memory the device may DMA from, and
/// `copy_out` copies a read back out of that memory.
///
/// A device that has failed reports every command it still holds as
/// [`HwStatus::Io`], or [`HwStatus::Timeout`] for the one whose budget ran
/// out, from `reap`, and it does not touch their data. It answers
/// [`Claim::Dead`] and keeps that staging memory for good. A command it could
/// not recall may still be writing there. While a reset is in progress
/// ([`crate::recovery`]) the answer is [`Claim::Busy`]. `Dead` means it will
/// not come back. Once the stop is confirmed, commands it held are reported
/// as [`HwStatus::Reset`], the one whose budget ran out as `Timeout`, and
/// those slots are reused. The stopped device writes to none of them.
pub trait HwQueue: Sync {
    fn caps(&self) -> HwCaps;
    /// Which per-hart queue the calling task submits on. That is its CPU.
    fn cpu(&self) -> usize;
    fn claim(&self) -> Claim;
    /// Start the command on a claimed slot. `Err` only if the device died
    /// between the claim and here. The slot is then the caller's to `release`.
    fn start(&self, tag: u8, cmd: &HwCmd<'_>) -> Result<(), ()>;
    /// Move commands finished since the last call into `out`, and return how
    /// many. This does not block.
    fn reap(&self, out: &mut [HwDone; HW_TAGS_MAX]) -> usize;
    /// Copy `dst.len()` bytes out of a finished read, starting at byte `off`
    /// of the command's data.
    fn copy_out(&self, tag: u8, off: usize, dst: &mut [u8]);
    /// Retired. The slot can be claimed again.
    fn release(&self, tag: u8);
    /// Out of service for a while. A suspend, or an unbind in progress.
    /// A `start` it refuses goes back on the queue, still pending.
    fn parked(&self) -> bool {
        false
    }
    /// Sleep until the device may have finished something, or until `until_ns`
    /// on the monotonic clock. `false` means it cannot sleep (it is polled, or
    /// there is no scheduler yet) and the caller should spin. At most one
    /// task is in here.
    fn wait(&self, until_ns: u64) -> bool;
}

use core::sync::atomic::{fence, AtomicU32, AtomicU64, Ordering};

/// Two looks at a device further apart than this mean the guest did not run
/// in between. A hypervisor paused it, or the host starved it. The device
/// is not being slow. A task waiting on the disk looks at least once a
/// millisecond (the request layer's slice). 50 ms is well past any
/// scheduling delay a running guest sees, and well under a command budget
/// (500 ms).
pub const STALL_GAP_US: u64 = 50_000;

/// A driver logs a credited stall at most this often. The ones it holds back
/// are counted in [`StallNote::held`].
pub const STALL_SAY_EVERY_US: u64 = 10_000_000;

/// What a block driver's command budget is measured in: time the guest ran.
///
/// The budget itself (`virtio::blk_proto::BLK_TIMEOUT_US`, NVMe's
/// `IO_TIMEOUT_US`) is wall-clock, and it exists to catch a dead device. A
/// guest whose host stopped it for a second wakes to a clock a second ahead,
/// with every command in flight already out of budget, even though the device
/// never had a chance to answer. The driver would then reset it, or latch it
/// dead.
///
/// The driver tells this clock each time it looks (a submit, a reap). A gap
/// between two looks above [`STALL_GAP_US`] is time the device was not asked
/// and could not be heard. That gap is added to a credit, and a command is
/// out of budget only once its deadline plus the credit gained since submit
/// has passed. A device that really died is still found. The credit is the
/// unwatched stretch, once, and the next look sees a short gap.
///
/// Giving the command a second budget after the first expiry would forgive
/// one stall of any length, and only one. A guest stopped twice during one
/// command would still lose its disk. The credit asks the question that
/// matters, which is how long the device was left to answer.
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
    /// Stalls credited since the last log line and not yet said.
    pub held: u32,
}

impl StallClock {
    pub const fn new() -> Self {
        StallClock { last: AtomicU64::new(0), credit: AtomicU64::new(0), said: AtomicU64::new(0), held: AtomicU32::new(0) }
    }

    /// The driver looks at the device at timebase tick `now`. A gap above
    /// `stall_ticks` is credited. Returns the ticks this look credited, or 0
    /// when the guest was running the whole time.
    ///
    /// The credit is published before the look is, so a hart that takes this
    /// look as the previous one also sees the credit that came with it.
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

    /// The driver looks at an idle device at `now`. Nothing was waiting, so
    /// the gap since the last look is not a stall, however long it is. A
    /// tickless idle guest looks once per client I/O, seconds apart. Only the
    /// look is recorded. The next [`observe`](Self::observe) measures from here.
    pub fn touch(&self, now: u64) {
        self.last.fetch_max(now, Ordering::AcqRel);
    }

    /// The driver's look at the device at `now`. A gap is credited only when
    /// `busy`, meaning a command is in the device and its budget is running.
    /// An idle disk looked at seconds apart is not a stall. Logging those
    /// gaps fed the log sink a line per period, and writing that line was
    /// itself the next look.
    ///
    /// Returns what the driver should log, at most once per `say_every` ticks.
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
/// wakes it, an interrupt or another task. A wake sent before the sleeper
/// has listed itself reaches nobody, so the sleeper looks again after listing.
///
/// The two halves are a store then a load, and each needs a full fence.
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
/// a side's store and its load, both loads can see the old value. A store
/// sits in the store buffer past a later load. The waker sees nobody listed,
/// the sleeper sees no event, and the sleeper blocks until its deadline with
/// the event already posted. With the fences, one of the two loads sees the
/// other side's store, so the sleeper skips the sleep or the waker finds it.
/// Without `ready`, a wake that arrives between the last look and the listing
/// is lost for the whole slice.
pub struct DeviceWait {
    tid: AtomicU32,
}

impl DeviceWait {
    pub const fn new() -> Self {
        DeviceWait { tid: AtomicU32::new(0) }
    }

    /// Sleeping half of [`HwQueue::wait`]. List `tid`, then ask `ready` whether
    /// the event has already happened, and call `block` only when it has not.
    /// Returns `true` when `ready` already held, so the caller looks again at
    /// once, the same as after a sleep. Otherwise it returns what `block` did.
    pub fn park(&self, tid: u32, ready: impl FnOnce() -> bool, block: impl FnOnce() -> bool) -> bool {
        self.tid.store(tid, Ordering::SeqCst);
        fence(Ordering::SeqCst);
        let slept = if ready() { true } else { block() };
        self.tid.store(0, Ordering::SeqCst);
        slept
    }

    /// Waking half. The task to wake, or 0 when nobody is listed. Call it
    /// after the event is visible, the completion posted or the flag set.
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
