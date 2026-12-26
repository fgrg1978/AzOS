// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Sector I/O for the board backend: NVMe or AHCI if PCI attached one before `init`, else virtio-blk (MSHC on VisionFive 2, SDHCI slot 0 on the K1). USB mass-storage is never bound here.
//! [`Boot`] adds the real-time check, the write-back observers, and the chaos point.

use azos_devif::block::{BlockRequest, OWNER_KERNEL, OWNER_NONE};
use crate::data_disks;
use crate::registry::Disk;
use azos_drv_api::block::{
    BlockDev, BlockError, BlockOp, BlockReq, FlushError, Geometry, HwQueue, FLAG_FUA, FLAG_PREFLUSH, SECTOR_SHIFT,
};
#[cfg(any(feature = "starfive", feature = "spacemit"))]
use azos_drv_api::block::BlockData;

/// `$body` sees `$hw` as its own type, so each call the request layer makes is static.
macro_rules! on_bound {
    ($b:expr, $hw:ident => $body:expr) => {
        match $b {
            crate::queue::Bound::VirtioBlk => {
                let $hw = &azos_drv_virtio::virtio::blk::VIRTIO_BLK;
                $body
            }
            #[cfg(feature = "nvme")]
            crate::queue::Bound::Nvme(c) => {
                let $hw = c;
                $body
            }
            #[cfg(feature = "ahci")]
            crate::queue::Bound::Ahci(c) => {
                let $hw = c;
                $body
            }
            crate::queue::Bound::Usb(d) => {
                let $hw = d;
                $body
            }
            #[cfg(not(target_os = "none"))]
            crate::queue::Bound::Host(d) => {
                let $hw = d;
                $body
            }
        }
    };
}

/// NVMe or AHCI if one was attached, else virtio-blk. The device is whatever `queue::bind` was given.
#[cfg(not(any(feature = "starfive", feature = "spacemit")))]
pub struct Queued;

#[cfg(not(any(feature = "starfive", feature = "spacemit")))]
impl Queued {
    /// virtio-blk comes after the PCI controllers. With a boot disk already bound it is asked whether it holds a copy, and becomes a data disk.
    #[inline]
    fn init(&self) -> Result<(), ()> {
        let taken = crate::queue::bound().is_some();
        let function = azos_drv_virtio::virtio::blk::function();
        let ask = crate::boot_part::worth_asking(function, taken);
        if azos_drv_virtio::virtio::blk::init().is_ok() {
            if ask && crate::boot_part::ask_queue(function, &azos_drv_virtio::virtio::blk::VIRTIO_BLK) {
                // Refused: another device bound first and is the block device.
                let _ = crate::queue::bind(crate::queue::Bound::VirtioBlk);
            } else if taken {
                data_disk(crate::queue::Bound::VirtioBlk);
            }
        }
        if crate::queue::bound().is_some() { Ok(()) } else { Err(()) }
    }
}

#[cfg(not(any(feature = "starfive", feature = "spacemit")))]
impl BlockDev for Queued {
    // Not inlined: each crate would compile the driver's request engine again (x86_64 robot kernel: +28.7k instructions, against +6.5k).
    #[inline(never)]
    fn geometry(&self) -> Geometry {
        match crate::queue::bound() {
            None => Geometry { sectors: 0, fua: false },
            Some(b) => {
                let c = on_bound!(b, hw => hw.caps());
                Geometry { sectors: c.sectors, fua: azos_limits::BLK_FUA && c.fua }
            }
        }
    }

    // Not inlined: each crate would compile the driver's request engine again (x86_64 robot kernel: +28.7k instructions, against +6.5k).
    #[inline(never)]
    fn submit(&mut self, req: BlockReq<'_>) -> Result<(), BlockError> {
        let Some(b) = crate::queue::bound() else {
            return Err(if req.op == BlockOp::Discard { BlockError::Unsupported } else { BlockError::NoDevice });
        };
        let owner = owner_now();
        on_bound!(b, hw => crate::queue::request(hw, owner, req))
    }

    #[inline]
    fn medium_start(&self) -> Option<u64> {
        Some(0)
    }
}

#[cfg(not(any(feature = "starfive", feature = "spacemit")))]
type Backend = Queued;

/// DesignWare MSHC (VisionFive 2 microSD). State lives in `dwmshc`.
#[cfg(feature = "starfive")]
pub struct DwMshc;

#[cfg(feature = "starfive")]
impl DwMshc {
    #[inline]
    fn init(&self) -> Result<(), ()> {
        if crate::dwmshc::init() { Ok(()) } else { Err(()) }
    }
}

#[cfg(feature = "starfive")]
impl BlockDev for DwMshc {
    #[inline]
    fn geometry(&self) -> Geometry {
        Geometry { sectors: crate::dwmshc::capacity(), fua: false }
    }

    #[inline]
    fn submit(&mut self, req: BlockReq<'_>) -> Result<(), BlockError> {
        match (req.op, req.data) {
            (BlockOp::Read, BlockData::Read(buf)) => {
                crate::dwmshc::read(req.sector, req.count, buf).map_err(|()| BlockError::Io)
            }
            (BlockOp::Write, BlockData::Write(buf)) => {
                ordered_write(req.flags, || flush_state(crate::dwmshc::flush()), || {
                    crate::dwmshc::write(req.sector, req.count, buf).map_err(|()| BlockError::Io)?;
                    // No request layer completes this write, so the ledger is fed here.
                    crate::write_observer::account(owner_now(), req.count as u64 * crate::queue::SECTOR as u64);
                    Ok(())
                })
            }
            // `Ok` only when CMD13 sees `tran` and READY_FOR_DATA.
            (BlockOp::Flush, _) => flush_state(crate::dwmshc::flush()),
            (BlockOp::Discard, _) => Err(BlockError::Unsupported),
            _ => Err(BlockError::Invalid),
        }
    }

    #[inline]
    fn medium_start(&self) -> Option<u64> {
        Some(0)
    }
}

#[cfg(all(feature = "starfive", not(feature = "spacemit")))]
type Backend = DwMshc;

/// K1 boot slot: "Emmc" slot 0 is wired to the removable SD socket.
#[cfg(feature = "spacemit")]
const BOOT_SLOT: crate::mmc::MmcSlot = crate::mmc::MmcSlot::Emmc;

/// SDHCI (K1). State is `mmc::SLOT_STATE` for [`BOOT_SLOT`].
#[cfg(feature = "spacemit")]
pub struct Mmc;

#[cfg(feature = "spacemit")]
impl Mmc {
    #[inline]
    fn init(&self) -> Result<(), ()> {
        if crate::mmc::mmc_init(BOOT_SLOT) { Ok(()) } else { Err(()) }
    }
}

#[cfg(feature = "spacemit")]
impl BlockDev for Mmc {
    #[inline]
    fn geometry(&self) -> Geometry {
        Geometry { sectors: crate::mmc::mmc_capacity(BOOT_SLOT), fua: false }
    }

    #[inline]
    fn submit(&mut self, req: BlockReq<'_>) -> Result<(), BlockError> {
        match (req.op, req.data) {
            (BlockOp::Read, BlockData::Read(buf)) => {
                crate::mmc::mmc_read(BOOT_SLOT, req.sector, req.count, buf).map_err(|()| BlockError::Io)
            }
            (BlockOp::Write, BlockData::Write(buf)) => {
                ordered_write(req.flags, || flush_state(crate::mmc::mmc_flush(BOOT_SLOT)), || {
                    crate::mmc::mmc_write(BOOT_SLOT, req.sector, req.count, buf).map_err(|()| BlockError::Io)?;
                    // No request layer completes this write, so the ledger is fed here.
                    crate::write_observer::account(owner_now(), req.count as u64 * crate::queue::SECTOR as u64);
                    Ok(())
                })
            }
            // `Ok` only on a confirmed card status. CMD6 FLUSH_CACHE runs only if an eMMC cache was enabled; this driver never enables one.
            (BlockOp::Flush, _) => flush_state(crate::mmc::mmc_flush(BOOT_SLOT)),
            (BlockOp::Discard, _) => Err(BlockError::Unsupported),
            _ => Err(BlockError::Invalid),
        }
    }

    #[inline]
    fn medium_start(&self) -> Option<u64> {
        Some(0)
    }
}

#[cfg(all(feature = "spacemit", not(feature = "starfive")))]
type Backend = Mmc;

/// Both SoC drivers in one image: the JH7110 MSHC if a node bound, else the K1 SDHCI.
#[cfg(all(feature = "starfive", feature = "spacemit"))]
pub enum Either {
    Mshc(DwMshc),
    Sdhci(Mmc),
}

#[cfg(all(feature = "starfive", feature = "spacemit"))]
impl Either {
    #[inline]
    fn init(&self) -> Result<(), ()> {
        match self {
            Either::Mshc(d) => d.init(),
            Either::Sdhci(d) => d.init(),
        }
    }
}

#[cfg(all(feature = "starfive", feature = "spacemit"))]
impl BlockDev for Either {
    #[inline]
    fn geometry(&self) -> Geometry {
        match self {
            Either::Mshc(d) => d.geometry(),
            Either::Sdhci(d) => d.geometry(),
        }
    }

    #[inline]
    fn submit(&mut self, req: BlockReq<'_>) -> Result<(), BlockError> {
        match self {
            Either::Mshc(d) => d.submit(req),
            Either::Sdhci(d) => d.submit(req),
        }
    }

    #[inline]
    fn medium_start(&self) -> Option<u64> {
        Some(0)
    }
}

#[cfg(all(feature = "starfive", feature = "spacemit"))]
type Backend = Either;

/// SD backends have no request layer and no native FUA. `FLAG_PREFLUSH` polls card status (nothing to flush is not an error; a failed flush fails the write). `FLAG_FUA` is [`BlockError::Unsupported`].
#[cfg(any(feature = "starfive", feature = "spacemit", test))]
#[inline]
pub(crate) fn ordered_write(
    flags: u32,
    flush: impl FnOnce() -> Result<(), BlockError>,
    write: impl FnOnce() -> Result<(), BlockError>,
) -> Result<(), BlockError> {
    if flags & FLAG_FUA != 0 {
        return Err(BlockError::Unsupported);
    }
    if flags & FLAG_PREFLUSH != 0 {
        match flush() {
            Ok(()) | Err(BlockError::Unsupported) => {}
            Err(_) => return Err(BlockError::PreFlush),
        }
    }
    write()
}

#[cfg(any(feature = "starfive", feature = "spacemit", test))]
#[inline]
fn flush_state(r: Result<(), FlushError>) -> Result<(), BlockError> {
    r.map_err(|e| match e {
        FlushError::Unsupported => BlockError::Unsupported,
        FlushError::Io => BlockError::Io,
    })
}

/// The board's backend. A fresh value is the device.
#[inline(always)]
fn backend() -> Backend {
    #[cfg(not(any(feature = "starfive", feature = "spacemit")))]
    return Queued;
    #[cfg(all(feature = "starfive", not(feature = "spacemit")))]
    return DwMshc;
    #[cfg(all(feature = "spacemit", not(feature = "starfive")))]
    return Mmc;
    #[cfg(all(feature = "starfive", feature = "spacemit"))]
    return if crate::dwmshc::attached() { Either::Mshc(DwMshc) } else { Either::Sdhci(Mmc) };
}

/// Bring the boot disk up. `Err` when there is none: no disk, none with the partition the loader booted from, or two ([`crate::boot_part`]).
pub fn init() -> Result<(), ()> {
    let up = backend().init().is_ok();
    // The request layer asked its devices before it bound one. An SD slot is asked here.
    #[cfg(any(feature = "starfive", feature = "spacemit"))]
    let up = up
        && crate::boot_part::ask(None, backend().geometry().sectors, SECTOR_SHIFT, |lba, buf| {
            backend().submit(BlockReq::read(lba, buf)).map_err(|_| ())
        });
    if crate::boot_part::settle(up) { Ok(()) } else { Err(()) }
}

/// `dev` is a disk, and not the boot disk: a data disk if its partitions have names and there is a place for it. `true` when it is.
pub(crate) fn data_disk(dev: crate::queue::Bound) -> bool {
    if !data_disks::room() {
        return false;
    }
    match data_disks::add(dev) {
        Ok(()) => true,
        Err(e) => {
            azos_records::kwarn!("[DISK] a disk beside the boot disk is not used: {:?}", e);
            false
        }
    }
}

/// The driver has `dev` again. A no-op for the boot disk.
pub fn data_disk_back(dev: crate::queue::Bound) {
    if crate::queue::bound().is_some_and(|b| !b.same(dev)) {
        data_disk(dev);
    }
}

/// 0 with no boot disk.
#[inline]
pub fn capacity_sectors() -> u64 {
    if crate::boot_part::absent() { 0 } else { backend().geometry().sectors }
}

/// The device's logical block as a power of two of bytes. A transfer that cuts one costs a read of it, and a write of it too when it writes.
#[inline(never)]
pub fn block_shift() -> u8 {
    crate::queue::bound().map_or(SECTOR_SHIFT, |b| on_bound!(b, hw => hw.caps().block_shift))
}

/// I/O errors since boot, the device's and injected ones (CHAOS point `disk-io`). Counted only with CHAOS built in.
static IO_ERRORS: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

pub fn io_errors() -> u32 {
    IO_ERRORS.load(core::sync::atomic::Ordering::Relaxed)
}

#[cold]
fn note_io_error() {
    IO_ERRORS.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
}

/// The device's answer, or an injected I/O error (point `disk-io`, before the device is touched). Either error is counted in [`IO_ERRORS`] when CHAOS is on.
#[inline(always)]
fn io(r: impl FnOnce() -> Result<(), BlockError>) -> Result<(), BlockError> {
    if !azos_chaos::ON {
        return r();
    }
    let r = if azos_chaos::fire(azos_chaos::Point::DiskIo) { Err(BlockError::Io) } else { r() };
    if r.is_err() {
        note_io_error();
    }
    r
}

azos_common::ro_hook! {
    /// The calling Domain's key, or 0 when the context belongs to none. Unset until the kernel registers it.
    static OWNER_SRC: fn() -> u32;
}

/// Register which Domain a request is made for. This crate cannot name the scheduler.
pub fn set_owner_source(f: fn() -> u32) {
    OWNER_SRC.set(f);
}

/// Domain stamped on requests this facade builds: the caller's, or [`OWNER_KERNEL`] when there is none (boot, idle, interrupt). This facade never submits a request with no owner.
fn owner_now() -> u32 {
    match OWNER_SRC.get() {
        None => OWNER_KERNEL,
        Some(f) => match f() {
            OWNER_NONE => OWNER_KERNEL,
            key => key,
        },
    }
}

azos_common::ro_hook! {
    /// Whether the caller is a real-time task whose block I/O is refused (and recorded by the hook). Unset until the kernel registers it: nobody is refused.
    static RT_IO_REFUSAL: fn(u8, u64) -> bool;
}

/// What the real-time task asked for, in the refusal's record.
pub const RT_OP_READ: u8 = 0;
pub const RT_OP_WRITE: u8 = 1;
pub const RT_OP_FLUSH: u8 = 2;
pub const RT_OP_DISCARD: u8 = 3;
/// The wait for a request queued earlier.
pub const RT_OP_WAIT: u8 = 4;

static RT_IO_REFUSED: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

/// Register the check [`rt_io_check`] runs: `(op, sector)` -> refuse.
pub fn set_rt_io_refusal(f: fn(u8, u64) -> bool) {
    RT_IO_REFUSAL.set(f);
}

/// Real-time tasks refused since boot.
pub fn rt_io_refused() -> u32 {
    RT_IO_REFUSED.load(core::sync::atomic::Ordering::Relaxed)
}

/// Run before any request exists. A real-time task never does block I/O: it is refused with [`BlockError::Refused`], in every build. Block I/O may wait, so lockdep reports a SpinLock, interrupts off, or interrupt context.
#[inline(always)]
pub fn rt_io_check(op: u8, sector: u64) -> Result<(), BlockError> {
    azos_sync::lockdep::might_wait_device("block I/O");
    if RT_IO_REFUSAL.get().is_some_and(|refuse| refuse(op, sector)) {
        RT_IO_REFUSED.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        return Err(BlockError::Refused);
    }
    Ok(())
}

const fn rt_op(op: BlockOp) -> u8 {
    match op {
        BlockOp::Read => RT_OP_READ,
        BlockOp::Write => RT_OP_WRITE,
        BlockOp::Flush => RT_OP_FLUSH,
        BlockOp::Discard => RT_OP_DISCARD,
    }
}

/// The boot medium with the real-time check, the write-back observers, and the chaos point.
/// `observed` tells the cache owner which sectors moved and writes a range back before a read. `quiet` is that owner, which may hold the cache lock.
#[derive(Clone, Copy)]
pub struct Boot {
    observed: bool,
}

impl Boot {
    pub const fn observed() -> Boot {
        Boot { observed: true }
    }

    pub const fn quiet() -> Boot {
        Boot { observed: false }
    }
}

impl BlockDev for Boot {
    #[inline]
    fn geometry(&self) -> Geometry {
        backend().geometry()
    }

    #[inline]
    fn submit(&mut self, req: BlockReq<'_>) -> Result<(), BlockError> {
        let (op, sector, count) = (req.op, req.sector, req.count);
        rt_io_check(rt_op(op), sector)?;
        match op {
            BlockOp::Read => {
                if self.observed {
                    crate::write_observer::before_read(sector, count);
                }
                io(|| backend().submit(req))
            }
            BlockOp::Write => {
                let r = io(|| backend().submit(req));
                if self.observed {
                    crate::write_observer::notify(sector, count);
                }
                r
            }
            // Kconfig `BLK_DISCARD=off` refuses a discard whatever the device offers.
            BlockOp::Discard if !DISCARD => Err(BlockError::Unsupported),
            BlockOp::Flush | BlockOp::Discard => backend().submit(req),
        }
    }

    #[inline]
    fn medium_start(&self) -> Option<u64> {
        backend().medium_start()
    }
}

/// Read the medium. A write-back cache first writes any dirty sectors in the range, so the reader cannot see a sector older than a write that returned.
#[inline]
pub fn read(sector: u64, count: u32, buf: &mut [u8]) -> Result<(), ()> {
    Boot::observed().submit(BlockReq { count, ..BlockReq::read(sector, buf) }).map_err(|_| ())
}

/// [`read`] without the read observer, for the cache owner.
#[inline]
pub fn read_quiet(sector: u64, count: u32, buf: &mut [u8]) -> Result<(), ()> {
    Boot::quiet().submit(BlockReq { count, ..BlockReq::read(sector, buf) }).map_err(|_| ())
}

/// Before a boot-medium read that does not go through [`read`].
#[inline]
pub fn note_external_read(sector: u64, count: u32) {
    crate::write_observer::before_read(sector, count);
}

/// Observer every [`read`] calls first, and `held`: would that call write the range back ([`read_would_wait`]).
#[inline]
pub fn set_read_observer(f: fn(u64, u32), held: fn(u64, u32) -> bool) {
    crate::write_observer::set_read(f, held);
}

/// Would [`note_external_read`] of the range wait for the device? A caller that must not wait leaves the read to one that may.
#[inline]
pub fn read_would_wait(sector: u64, count: u32) -> bool {
    crate::write_observer::read_would_wait(sector, count)
}

/// Write the medium, then tell the cache owner which sectors moved, success or not: a failed multi-sector write may have landed in part.
#[inline]
pub fn write(sector: u64, count: u32, buf: &[u8]) -> Result<(), ()> {
    Boot::observed().submit(BlockReq { count, ..BlockReq::write(sector, buf) }).map_err(|_| ())
}

/// [`write`] without the observer: the cache owner, which may hold the cache lock while it writes.
#[inline]
pub fn write_quiet(sector: u64, count: u32, buf: &[u8]) -> Result<(), ()> {
    Boot::quiet().submit(BlockReq { count, ..BlockReq::write(sector, buf) }).map_err(|_| ())
}

/// Write `count` sectors for the cache owner. `preflush`: start only after every write that completed before this call is durable, as one request so the data follows a single flush. `fua`: stable media on return, so with `preflush` it also commits earlier writes. Set `fua` only where [`fua_commit`] is true.
/// Does not tell the write observer. Nothing to flush is not an error. A failed flush is [`BlockError::PreFlush`] and the write is not made.
#[inline]
pub fn write_run(sector: u64, count: u32, buf: &[u8], preflush: bool, fua: bool) -> Result<(), BlockError> {
    let flags = if preflush { FLAG_PREFLUSH } else { 0 } | if fua { FLAG_FUA } else { 0 };
    Boot::quiet().submit(BlockReq { count, ..BlockReq::write(sector, buf) }.with_flags(flags))
}

/// Does a [`write_run`] with `fua` commit natively (Kconfig `BLK_FUA` and a device whose write command has Force Unit Access)? Otherwise durability is the [`flush`] after the writes.
#[inline]
pub fn fua_commit() -> bool {
    backend().geometry().fua
}

/// Discard is compiled in (Kconfig `BLK_DISCARD` is not `off`).
pub const DISCARD: bool = !azos_limits::BLK_DISCARD_OFF;

/// Why [`discard`] did not discard.
pub use azos_drv_api::block::DiscardError;
pub use azos_drv_api::block::Durability;

/// Tell the device the sectors of `runs` (`(first, count)`) hold nothing worth keeping. A hint: the data may stay, and a later read is unspecified. The caller does not reuse the sectors until this returns.
/// `online` is one request at a time. `batched` keeps the batch in the device. Does not tell the write observer.
pub fn discard(runs: &[(u64, u32)]) -> Result<(), DiscardError> {
    if !DISCARD || runs.is_empty() {
        return Ok(());
    }
    match Boot::quiet().submit(BlockReq::discard(runs)) {
        Ok(()) => Ok(()),
        Err(BlockError::Unsupported) => Err(DiscardError::Unsupported),
        Err(_) => Err(DiscardError::Io),
    }
}

/// After a boot-medium write that does not go through [`write`].
#[inline]
pub fn note_external_write(sector: u64, count: u32) {
    crate::write_observer::notify(sector, count);
}

/// Install the observer every [`write`] reports to.
#[inline]
pub fn set_write_observer(f: fn(u64, u32)) {
    crate::write_observer::set(f);
}

/// A data disk's answer. One that is dead is gone: its capabilities end.
fn answer(l: data_disks::Life, r: Result<(), BlockError>) -> Result<(), BlockError> {
    if r == Err(BlockError::NoDevice) {
        data_disks::gone(l);
    }
    r
}

/// The device's read, with no chaos point, real-time check, or write-back observer. For the ring-3 disk syscalls, which do those themselves.
pub fn read_raw(disk: Disk, sector: u64, count: u32, buf: &mut [u8]) -> Result<(), BlockError> {
    match disk {
        Disk::Boot => backend().submit(BlockReq { count, ..BlockReq::read(sector, buf) }),
        Disk::Data(l) => {
            let d = data_disks::of(l).ok_or(BlockError::NoDevice)?;
            answer(l, d.q.read(d.hw, owner_now(), sector, count, buf).map_err(BlockError::from))
        }
    }
}

/// See [`read_raw`]. [`note_external_write`] reports a write of the boot disk.
pub fn write_raw(disk: Disk, sector: u64, count: u32, buf: &[u8]) -> Result<(), BlockError> {
    match disk {
        Disk::Boot => backend().submit(BlockReq { count, ..BlockReq::write(sector, buf) }),
        Disk::Data(l) => {
            let d = data_disks::of(l).ok_or(BlockError::NoDevice)?;
            answer(l, d.q.write(d.hw, owner_now(), sector, count, 0, buf).map_err(BlockError::from))
        }
    }
}

/// The disk under a partition the kernel itself uses: the boot disk behind its cache's observers, or a data disk, which has none.
/// A data disk that was taken out answers `NoDevice` from then on, whatever is in its place.
#[derive(Clone, Copy)]
pub enum Medium {
    Boot(Boot),
    Data(data_disks::Life),
}

impl Medium {
    /// `None` when the disk is not there.
    pub fn of(disk: Disk) -> Option<Medium> {
        match disk {
            Disk::Boot => Some(Medium::Boot(Boot::observed())),
            Disk::Data(l) => data_disks::hold(l).map(Medium::Data),
        }
    }

    /// For sectors no filesystem's cache knows: [`Boot::quiet`].
    pub fn quiet(disk: Disk) -> Option<Medium> {
        Self::of(disk).map(|m| if let Medium::Boot(_) = m { Medium::Boot(Boot::quiet()) } else { m })
    }
}

impl BlockDev for Medium {
    fn geometry(&self) -> Geometry {
        match self {
            Medium::Boot(b) => b.geometry(),
            Medium::Data(l) => data_disks::of(*l).map_or(Geometry { sectors: 0, fua: false }, |d| {
                let caps = d.hw.caps();
                Geometry { sectors: caps.sectors, fua: azos_limits::BLK_FUA && caps.fua }
            }),
        }
    }

    fn medium_start(&self) -> Option<u64> {
        if let Medium::Boot(b) = self { b.medium_start() } else { None }
    }

    fn disk_start(&self) -> Option<(u32, u64)> {
        match self {
            Medium::Boot(b) => b.disk_start(),
            Medium::Data(l) => Some((l.number(), 0)),
        }
    }

    fn submit(&mut self, req: BlockReq<'_>) -> Result<(), BlockError> {
        let l = match self {
            Medium::Boot(b) => return b.submit(req),
            Medium::Data(l) => *l,
        };
        rt_io_check(rt_op(req.op), req.sector)?;
        if req.op == BlockOp::Discard && !DISCARD {
            return Err(BlockError::Unsupported);
        }
        let d = data_disks::of(l).ok_or(BlockError::NoDevice)?;
        answer(l, io(|| d.q.request(d.hw, owner_now(), req)))
    }
}

/// A raw transfer [`submit_raw`] queued. [`wait_raw`] takes it. The slot is held until then.
#[derive(Clone, Copy, Debug)]
pub struct RawTicket {
    disk: Disk,
    t: crate::queue::Ticket,
}

/// Why [`submit_raw`] queued nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unqueued {
    /// The hart's queue has no free slot now.
    Full,
    /// The layer does not take this run on this disk.
    Never,
}

/// Sectors one [`submit_raw`] carries at most. `None` when the disk is not behind the request layer, or is gone: a raw transfer is [`read_raw`] / [`write_raw`].
// Not inlined: each crate would compile the driver's request engine again (x86_64 robot kernel: +28.7k instructions, against +6.5k).
#[inline(never)]
pub fn raw_max_sectors(disk: Disk) -> Option<u32> {
    match disk {
        Disk::Boot => crate::queue::bound().map(|b| on_bound!(b, hw => hw.caps().max_sectors)),
        Disk::Data(l) => data_disks::of(l).map(|d| d.hw.caps().max_sectors),
    }
}

/// Is there a slot for a [`submit_raw`] to `disk` now? A hint, asked before a buffer is made for one. A disk that is gone has: the submit says so.
#[inline(never)]
pub fn raw_has_room(disk: Disk) -> bool {
    match disk {
        Disk::Boot => crate::queue::bound().map_or(true, |b| on_bound!(b, hw => crate::queue::boot_queue().has_room(hw))),
        Disk::Data(l) => data_disks::of(l).map_or(true, |d| d.q.has_room(d.hw)),
    }
}

/// Queue a raw read (`write` false) or write and return at once: no register is touched and no task sleeps. [`wait_raw`] starts it.
/// `start_by_ns` is on the monotonic clock, 0 for none: a request not started by then never starts, and its wait answers [`BlockError::Deadline`].
/// [`Unqueued::Full`] when the hart's queue is full. [`Unqueued::Never`] when the layer does not take it (no queue, more sectors than one command, or a disk of larger logical blocks and a write or a run that cuts one): the caller falls back to [`read_raw`] / [`write_raw`].
///
/// # Safety
/// `buf` is `count * 512` bytes, valid and for a read untouched until [`wait_raw`] returns. The device never sees it: the queue copies through its own staging memory.
// Not inlined: each crate would compile the driver's request engine again (x86_64 robot kernel: +28.7k instructions, against +6.5k).
#[inline(never)]
pub unsafe fn submit_raw(disk: Disk, owner: u32, write: bool, sector: u64, count: u32, buf: *mut u8, start_by_ns: u64) -> Result<RawTicket, Unqueued> {
    // A write of a larger block takes a claim, and may wait for it.
    let t = match disk {
        Disk::Boot if write && block_shift() != SECTOR_SHIFT => return Err(Unqueued::Never),
        Disk::Boot => {
            let b = crate::queue::bound().ok_or(Unqueued::Never)?;
            on_bound!(b, hw => crate::queue::enqueue(hw, owner, write, sector, count, buf, start_by_ns))
        }
        Disk::Data(l) => {
            let d = data_disks::of(l).ok_or(Unqueued::Never)?;
            if write && d.hw.caps().block_shift != SECTOR_SHIFT {
                return Err(Unqueued::Never);
            }
            d.q.enqueue_only(d.hw, &BlockRequest::rw(write, sector, count, owner), buf, if start_by_ns == 0 { u64::MAX } else { start_by_ns })
        }
    };
    t.map(|t| RawTicket { disk, t }).map_err(|why| if why == crate::queue::Failure::Full { Unqueued::Full } else { Unqueued::Never })
}

/// Sleep until a disk that answered [`Unqueued::Full`] has a slot again, whichever it is, at most a wait slice. `false`: the caller cannot sleep.
#[inline(never)]
pub fn sleep_for_room() -> bool {
    const QUEUES: usize = 1 + crate::registry::DATA_DISKS;
    let queues: [_; QUEUES] = core::array::from_fn(|n| if n == 0 { crate::queue::boot_queue() } else { data_disks::queue(n - 1) });
    crate::queue::sleep_for_room(queues)
}

/// Collect `t`, running the device until the request is over, and free its slot.
// Not inlined: each crate would compile the driver's request engine again (x86_64 robot kernel: +28.7k instructions, against +6.5k).
#[inline(never)]
pub fn wait_raw(t: RawTicket) -> Result<(), BlockError> {
    rt_io_check(RT_OP_WAIT, 0)?;
    io(|| match t.disk {
        Disk::Boot => {
            let b = crate::queue::bound().ok_or(BlockError::NoDevice)?;
            on_bound!(b, hw => crate::queue::wait(hw, t.t)).result()
        }
        Disk::Data(l) => {
            let (hw, q) = data_disks::even_gone(l).ok_or(BlockError::NoDevice)?;
            answer(l, q.wait(hw, t.t).result())
        }
    })
}

/// Make every write that completed so far durable.
#[inline]
pub fn flush() -> Result<(), FlushError> {
    Boot::quiet().flush().map_err(FlushError::from)
}

/// After the filesystems are synced: flush the data disks, and the boot disk again (a write that went around them, the reserved tail or a raw partition), then shut the controller down where it has a shutdown (NVMe `CC.SHN`).
/// One `[ORDERLY] disk:` line says what each answered. Bounded by the backend's command budget and `POWER_OFF_STEP_TIMEOUT_MS` (or the controller's RTD3E). Power-off continues either way.
pub fn shutdown() {
    if !data_disks::flush_all() {
        azos_records::kerr!("[ORDERLY] a data disk was not flushed");
    }
    let flush = match flush() {
        Ok(()) => "ok",
        Err(FlushError::Unsupported) => "unsupported (no cache control)",
        Err(FlushError::Io) => "FAILED",
    };
    #[cfg(feature = "nvme")]
    let ctl = match crate::nvme::shutdown(azos_limits::POWER_OFF_STEP_TIMEOUT_MS as u64) {
        None => "none",
        Some(true) => "nvme complete",
        Some(false) => "nvme NOT confirmed",
    };
    #[cfg(not(feature = "nvme"))]
    let ctl = "none";
    azos_records::kprintln!("[ORDERLY] disk: flush {}, controller shutdown {}", flush, ctl);
}
