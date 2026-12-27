// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Once, before any task. A `[swap.NAME]` row of the signed topology names the partition by its GUID, and no capability names it afterwards. The file is pinned, starts empty, and grows by whole segments. Requests are cut along the file's sector runs, so a segment never goes through the filesystem.
//! FAT32 ends below 4 GiB and is never sparse. azvol's copy on write is why the blocks are fixed first and written only directly afterwards. Quiet block I/O because the partition belongs to no filesystem, and a pinned file's cached copies can go stale unseen. One `Rule::SwapOut` per storm: `Admit` when a segment went out, `Refuse` when none did.

use core::sync::atomic::{AtomicBool, Ordering};

use azos_decision::{Rule, Verdict};
use azos_drv_api::block::{BlockDev, BlockError};
use azos_drv_api::partition::GuidText;
use azos_drv_block::blkdev::Medium;
use azos_drv_block::registry::{self, Disk, Unclaimed};
use azos_records::kwarn;
use azos_mm::swap::{Policy, Run, SwapDev, SwapRecord, SECTOR};
use azos_mm::swap_extents::{Bounds, Extents, Grant, RunIo, RunsDev};
use azos_mm::swap_hold::Hold;
use azos_syscall::swap_ctl::Refused;
use azos_sync::SpinLock;

use crate::kprintln;

const _: () = assert!(azos_mm::swap_hold::ROW_MAX == azos_abi::cap::swap_name::MAX);

/// The partition, on whichever disk it is.
static AREA: SpinLock<Option<(Medium, u64)>> = SpinLock::new(None);

struct BlockQueue;

impl BlockQueue {
    fn run(&self, f: impl FnOnce(&mut Medium, u64) -> Result<(), BlockError>) -> Result<(), ()> {
        let (mut disk, start) = (*AREA.lock()).ok_or(())?;
        f(&mut disk, start).map_err(|_| ())
    }
}

impl SwapDev for BlockQueue {
    fn write(&self, sector: u64, buf: &[u8]) -> Result<(), ()> {
        self.run(|disk, start| disk.write(start + sector, buf))
    }

    fn read(&self, sector: u64, buf: &mut [u8]) -> Result<(), ()> {
        self.run(|disk, start| disk.read(start + sector, buf))
    }

    /// SD/eMMC has none. The segment is overwritten later.
    fn discard(&self, sector: u64, sectors: u32) -> Result<(), ()> {
        self.run(|disk, start| disk.discard(&[(start + sector, sectors)]))
    }
}

static DEV: BlockQueue = BlockQueue;

static RT_PINNED: [AtomicBool; azos_sched::domain::DOMAINS_MAX] = [const { AtomicBool::new(false) }; azos_sched::domain::DOMAINS_MAX];

/// Reclaim of every kind leaves a Domain alone when its row is locked or one of its tasks is in a real-time class.
#[cfg(any(feature = "mm-reclaim", feature = "ktest"))]
pub(crate) fn pins_memory(key: azos_sched::domain::Key) -> bool {
    azos_sched::domain::mem_locked(key) || (!canary!("reclaim-rt-pin-skip") && azos_sched::domain_pinning_task(key).is_some())
}

/// The pool lock forbids a task walk per page, so the reclaim task notes each Domain's answer for the swap policy once per round; a class change in between is seen by the next round.
#[cfg(feature = "mm-reclaim")]
pub(crate) fn clear_pins() {
    for p in &RT_PINNED {
        p.store(false, Ordering::Release);
    }
}

#[cfg(any(feature = "mm-reclaim", feature = "ktest"))]
pub(crate) fn note_pins(key: azos_sched::domain::Key) {
    RT_PINNED[azos_sched::domain::index(key)].store(pins_memory(key), Ordering::Release);
}

/// A Domain slot [`pinned`] spares, as of the last [`note_pins`].
pub(crate) fn slot_pinned(slot: usize) -> bool {
    azos_sched::domain::slot_mem_locked(slot) || RT_PINNED.get(slot).is_some_and(|p| p.load(Ordering::Acquire))
}

/// Under the pool's lock. Takes none.
fn pinned(owner: usize) -> bool {
    slot_pinned(owner) || canary!("reclaim-pin-swap")
}

fn record(r: &SwapRecord) {
    let verdict = if r.refused() { Verdict::Refuse } else { Verdict::Admit };
    azos_decision::record(Rule::SwapOut, verdict, 0, r.fields());
}

fn tamper(slot: usize) {
    kwarn!("[SWAP] slot {} failed its tag: changed, moved or replayed on the medium; its pages are lost to the tasks that touch them", slot);
}

/// `None` while the entropy pool is unseeded: nothing may be written.
fn boot_key() -> Option<[u8; 32]> {
    let mut key = [0u8; 32];
    if azos_crypto::rng::fill(&mut key) {
        Some(key)
    } else {
        kprintln!("[SWAP] entropy pool not seeded: swap stays off");
        None
    }
}

/// After the topology, before the first task. A no-op unless the backend is the partition. No row, or unseeded entropy, leaves swap off: a partition is not swap because its type says so.
pub(crate) fn install_swap() {
    if !azos_limits::MM_SWAP_BACKEND_PARTITION {
        return;
    }
    let rows = azos_topology::get().map_or(&[][..], |t| t.swaps());
    let mut rows = rows.iter().filter(|s| s.volume.as_bytes().is_empty());
    let Some(row) = rows.next() else {
        kprintln!("[SWAP] no swap row names a partition: swap stays off");
        return;
    };
    for extra in rows {
        kwarn!("[SWAP] row {}: there is one swap area, and row {} has it", extra.name.as_str(), row.name.as_str());
    }
    let guid = GuidText(&row.partition);
    let Some(mut key) = boot_key() else { return };
    let taken = registry::claim_swap(&row.partition)
        .and_then(|(disk, start, sectors)| Medium::quiet(disk).map(|m| (m, start, sectors)).ok_or(Unclaimed::Absent));
    let (disk, start, sectors) = match taken {
        Ok(area) => area,
        Err(why) => {
            kwarn!("[SWAP] row {}: partition {} {}: swap stays off", row.name.as_str(), guid, match why {
                Unclaimed::Absent => "is on no disk, or on two",
                Unclaimed::NotSwap => "is not of type swap, and what is on it would be lost",
            });
            azos_crypto::ct::secure_zero(&mut key);
            return;
        }
    };
    *AREA.lock() = Some((disk, start));
    let attached = azos_mm::pager::swap_attach(&DEV, sectors, &key, Policy { pinned, record, tamper });
    azos_crypto::ct::secure_zero(&mut key);
    match attached {
        Ok(slots) => kprintln!("[SWAP] {}: partition {}, LBA {} + {}: {} segment slots, encrypted", row.name.as_str(), guid, start, sectors, slots),
        Err(e) => kwarn!("[SWAP] {}: partition {}: {}: swap stays off", row.name.as_str(), guid, why_off(e)),
    }
}

const SEGMENT: usize = azos_mm::zpool::SEGMENT_BYTES;

/// None without the file backend, so the table is not in the image.
const RUNS: usize = if azos_limits::MM_SWAP_BACKEND_FILE { azos_limits::MM_SWAP_FILE_RUNS } else { 0 };

const _: () = assert!(
    !azos_limits::MM_SWAP_BACKEND_FILE || azos_mm::swap::GROW_SLOTS <= azos_mm::zpool::SWAP_SEGMENTS,
    "MM_SWAP_FILE_GROW_SEGMENTS is more than MM_SWAP_SEGMENTS: the file starts longer than it can be used"
);

/// The block queue as the medium of an area made of runs. Quiet block I/O: the sectors belong to no filesystem's cache. `FILE`: the area is a swap file, which grows and shrinks.
struct Blk<const FILE: bool>;

/// The disk of the extents, once the volume is known. A swap file is on the boot disk: its filesystem names no other's sectors.
static EXT_DISK: SpinLock<Option<Medium>> = SpinLock::new(None);

impl<const FILE: bool> Blk<FILE> {
    fn medium() -> Option<Medium> {
        if FILE { Medium::quiet(Disk::Boot) } else { *EXT_DISK.lock() }
    }

    fn run(f: impl FnOnce(&mut Medium) -> Result<(), BlockError>) -> Result<(), ()> {
        f(&mut Self::medium().ok_or(())?).map_err(|_| ())
    }
}

impl<const FILE: bool> RunIo for Blk<FILE> {
    const RESIZABLE: bool = FILE;

    fn disk(&self) -> Option<u32> {
        Self::medium()?.disk_start().map(|(disk, _)| disk)
    }

    fn write(&self, lba: u64, _sectors: u32, buf: &[u8]) -> Result<(), ()> {
        Self::run(|d| d.write(lba, buf))
    }

    fn read(&self, lba: u64, _sectors: u32, buf: &mut [u8]) -> Result<(), ()> {
        Self::run(|d| d.read(lba, buf))?;
        if canary!("swap-read-flip") {
            buf[0] ^= 1;
        }
        Ok(())
    }

    fn discard(&self, lba: u64, sectors: u32) -> Result<(), ()> {
        Self::run(|d| d.discard(&[(lba, sectors)]))
    }

    /// A grow the file system or the map cannot follow is undone. The map is replaced whole, after the file changed. It is the only name for the file's sectors.
    fn resize(&self, before: u64, sectors: u64, load: &dyn Fn(&[Run]) -> bool) -> Result<(), ()> {
        if !FILE {
            return Err(());
        }
        let len = sectors * SECTOR as u64;
        if azos_fs::vfs_swapfile_resize(len).is_err() {
            // A grow that ran out of room part way leaves the blocks it got;
            // they go back, so a refused step does not hold the volume.
            if sectors > before {
                let _ = azos_fs::vfs_swapfile_resize(before * SECTOR as u64);
            }
            return Err(());
        }
        let mut found = [azos_fs::SectorRun::default(); RUNS];
        let loaded = azos_fs::vfs_swapfile_runs(len, &mut found).ok().and_then(|n| {
            let mut runs = [Run::default(); RUNS];
            for (to, from) in runs.iter_mut().zip(&found[..n]) {
                *to = Run { lba: from.lba, sectors: from.sectors };
            }
            load(&runs[..n]).then_some(())
        });
        if loaded.is_none() {
            // A shrink needs no undoing: the slots of the tail are gone
            // already (the pool's count went down first), so the stale map is
            // never asked for them.
            if sectors > before {
                let _ = azos_fs::vfs_swapfile_resize(before * SECTOR as u64);
            }
            return Err(());
        }
        Ok(())
    }
}

/// Rebuilt at each resize.
static FILE_DEV: RunsDev<RUNS, Blk<true>> = RunsDev::new(Blk);

/// After the mounts, before the first task. Stays off when unseeded, or when the filesystem cannot name the sectors (tmpfs, a verity-wrapped azvol volume). Once made, the file stays pinned and empty.
pub(crate) fn install_swap_file() {
    if !azos_limits::MM_SWAP_BACKEND_FILE {
        return;
    }
    let path = azos_limits::MM_SWAP_FILE_PATH.as_bytes();
    let Some(mut key) = boot_key() else { return };
    if let Err(e) = azos_fs::vfs_swapfile_open(path) {
        kprintln!("[SWAP] swap file {}: {:?}: swap stays off", azos_limits::MM_SWAP_FILE_PATH, e);
        azos_crypto::ct::secure_zero(&mut key);
        return;
    }
    let first = (azos_mm::swap::GROW_SLOTS * SEGMENT / SECTOR) as u64;
    let grown = FILE_DEV.resize(first).is_ok();
    let attached = grown.then(|| azos_mm::pager::swap_attach(&FILE_DEV, first, &key, Policy { pinned, record, tamper }));
    azos_crypto::ct::secure_zero(&mut key);
    match attached {
        None => kprintln!("[SWAP] swap file {}: no room for its first {} segments: swap stays off", azos_limits::MM_SWAP_FILE_PATH, azos_mm::swap::GROW_SLOTS),
        Some(Ok(slots)) => kprintln!("[SWAP] file {}: {} segment slots to start, grows and shrinks by {}, encrypted", azos_limits::MM_SWAP_FILE_PATH, slots, azos_mm::swap::GROW_SLOTS),
        Some(Err(e)) => kwarn!("[SWAP] swap file {}: {}: swap stays off", azos_limits::MM_SWAP_FILE_PATH, why_off(e)),
    }
}

/// Why an area that was found is not used, for the boot log.
fn why_off(e: azos_mm::swap_extents::AttachError) -> &'static str {
    use azos_mm::swap_extents::AttachError;
    match e {
        AttachError::NoMemory => "no memory for the slots' records, or for the buffer of one segment that a restore reads into when nothing has room",
        AttachError::Empty => "it does not hold one segment",
        AttachError::Busy => "another area is attached",
        _ => "refused",
    }
}

/// None without the extents backend, so the table is not in the image.
const EXT_RUNS: usize = if azos_limits::MM_SWAP_BACKEND_EXTENTS { azos_limits::MM_SWAP_EXTENT_RUNS } else { 0 };

static EXT_AREA: RunsDev<EXT_RUNS, Blk<false>> = RunsDev::new(Blk);

/// The volume's hold lives as long as the area is attached: dropping it frees the blocks. Only the row it was made for gives it back.
static EXT_HELD: Hold<azos_fs::azvol_mount::SwapExtents> = Hold::new();

/// What the azvol mount handed over, with its volume's number (as `azos_devif::volume` counts) and where its partition is.
struct Volume<'a> {
    object: &'a azos_fs::azvol_mount::SwapExtents,
    number: u8,
    disk: u32,
    bounds: Bounds,
}

impl Extents for Volume<'_> {
    fn volume(&self) -> u8 {
        self.number
    }

    fn disk(&self) -> u32 {
        self.disk
    }

    fn bounds(&self) -> Bounds {
        self.bounds
    }

    fn runs(&self, out: &mut [Run]) -> Result<usize, ()> {
        let mut found = [azos_fs::SectorRun::default(); EXT_RUNS];
        let n = self.object.runs(&mut found).map_err(|_| ())?;
        let slot = out.get_mut(..n).ok_or(())?;
        for (to, from) in slot.iter_mut().zip(&found[..n]) {
            *to = Run { lba: from.lba, sectors: from.sectors };
        }
        Ok(n)
    }
}

fn draw_key(key: &mut [u8; 32]) -> bool {
    azos_crypto::rng::fill(key)
}

/// Why [`swap_on`] or [`swap_off`] did nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SwapCtl {
    /// The image has no extents backend.
    Off,
    NoTopology,
    /// No `[swap.NAME]` row of that name.
    NoRow,
    /// The row names a partition, or a volume that is not a plain azvol one.
    NoVolume,
    /// An area is attached already, or is being given back.
    Busy,
    /// The volume would not hand over the extents, or the entropy pool is not seeded.
    Refused,
    /// The area refused the extents.
    Attach(azos_mm::swap_extents::AttachError),
    /// No area is attached.
    NotAttached,
    /// A segment is parked in the area: its pages would be lost.
    InUse,
}

/// Swap on the fixed extents of the volume that the `[swap.NAME]` row `name` names. The grant is made here from the row, for a caller that is already allowed to ask: the boot step, or the holder of that row's `Cap<Swap>`.
pub(crate) fn swap_on(name: &[u8]) -> Result<usize, SwapCtl> {
    if !azos_limits::MM_SWAP_BACKEND_EXTENTS {
        return Err(SwapCtl::Off);
    }
    let _claim = EXT_HELD.claim().map_err(|_| SwapCtl::Busy)?;
    let topo = azos_topology::get().ok_or(SwapCtl::NoTopology)?;
    let row = topo.swaps().iter().find(|s| s.name.as_bytes() == name).ok_or(SwapCtl::NoRow)?;
    let volume = topo.swap_volume(row).ok_or(SwapCtl::NoVolume)?;
    if EXT_HELD.is_held() {
        return Err(SwapCtl::Busy);
    }
    let Some((disk, part_start, part_sectors)) = registry::find(&volume.partition) else {
        kwarn!("[SWAP] volume {}: its partition is on no disk, or on two", row.volume.as_str());
        return Err(SwapCtl::NoVolume);
    };
    let medium = Medium::quiet(disk).ok_or(SwapCtl::NoVolume)?;
    let bounds = Bounds { device_sectors: medium.geometry().sectors, part_start, part_sectors };
    *EXT_DISK.lock() = Some(medium);
    let number = topo.volumes().iter().position(|v| v.name == volume.name).map_or(0, |n| n as u8 + 1);
    let want = (azos_mm::zpool::SWAP_SEGMENTS * SEGMENT / SECTOR) as u64;
    let object = azos_fs::azvol_mount::swap_extents_open(row.volume.as_bytes(), want).map_err(|e| {
        kprintln!("[SWAP] volume {}: {:?}", row.volume.as_str(), e);
        SwapCtl::Refused
    })?;
    // The mount says which disk the blocks are on, and the area refuses any but its own.
    let Ok(disk) = object.disk() else {
        kprintln!("[SWAP] volume {}: its blocks are no plain sectors of a disk", row.volume.as_str());
        return Err(SwapCtl::Refused);
    };
    let grant = Grant::for_volume(number);
    let ext = Volume { object: &object, number, disk, bounds };
    let slots = azos_mm::pager::swap_attach_extents(Some(&grant), &ext, &EXT_AREA, draw_key, Policy { pinned, record, tamper })
        .map_err(SwapCtl::Attach)?;
    EXT_HELD.put(name, object).map_err(|_| SwapCtl::Busy)?;
    Ok(slots)
}

/// Give the extents of row `name` back: new writes stop, those on the medium end, and then the volume's hold is dropped, which frees the blocks. `Err(InUse)`: a page is still on the area, so swap stays attached; it answers before it stops anything, or the writes it stopped are on again. An area attached for another row, or by no row, is not touched.
pub(crate) fn swap_off(name: &[u8]) -> Result<(), SwapCtl> {
    use azos_time::{now, TIMER_FREQ};
    let _claim = EXT_HELD.claim().map_err(|_| SwapCtl::Busy)?;
    if !EXT_HELD.holds(name) {
        return Err(SwapCtl::NotAttached);
    }
    let step = (TIMER_FREQ / 1000).max(1);
    let deadline = now().saturating_add(step.saturating_mul(azos_limits::MM_SWAP_DETACH_WAIT_MS as u64));
    let idle = || {
        if azos_sched::current_task_killed() || now() >= deadline {
            return false;
        }
        azos_sched::task_block(azos_sched::WaitReason::Timer(now().saturating_add(step)));
        true
    };
    let release = || {
        let _ = EXT_HELD.take(name);
    };
    azos_mm::pager::swap_detach_extents(&EXT_AREA, &idle, &release).map_err(|e| match e {
        azos_mm::swap::DetachError::NotAttached => SwapCtl::NotAttached,
        azos_mm::swap::DetachError::InUse | azos_mm::swap::DetachError::Draining => SwapCtl::InUse,
    })
}

/// A suspend takes the disks down: swap writes, reads and discards stop and the ones on the medium end, within `POWER_OFF_STEP_TIMEOUT_MS`. `false`: they did not end in time and swap is not held.
#[cfg(any(feature = "system-suspend", feature = "ktest"))]
pub(crate) fn hold_for_suspend() -> bool {
    use azos_time::{now, TIMER_FREQ};
    let step = (TIMER_FREQ / 1000).max(1);
    let deadline = now().saturating_add(step.saturating_mul(azos_limits::POWER_OFF_STEP_TIMEOUT_MS as u64));
    azos_mm::pager::swap_hold(&|| {
        if now() >= deadline {
            return false;
        }
        azos_sched::task_block(azos_sched::WaitReason::Timer(now().saturating_add(step)));
        true
    })
}

/// The disks are back: page-ins that waited go on.
#[cfg(any(feature = "system-suspend", feature = "ktest"))]
pub(crate) fn release_after_suspend() {
    azos_mm::pager::swap_release();
}

/// What `NODE_SWAP_ON` and `NODE_SWAP_OFF` reach: the row is the one the caller's capability names.
fn control(on: bool, row: &[u8]) -> Result<usize, Refused> {
    let done = if on { swap_on(row) } else { swap_off(row).map(|()| 0) };
    done.map_err(|e| match e {
        SwapCtl::Off => Refused::Off,
        SwapCtl::NoTopology | SwapCtl::NoRow | SwapCtl::NoVolume => Refused::NoRow,
        SwapCtl::Busy => Refused::Busy,
        SwapCtl::Refused | SwapCtl::Attach(_) => Refused::Refused,
        SwapCtl::NotAttached => Refused::NotAttached,
        SwapCtl::InUse => Refused::InUse,
    })
}

/// Before the first task.
pub(crate) fn install_swap_ctl() {
    azos_syscall::swap_ctl::set_swap_hook(control);
}

/// After the mounts, before the first task: the first `[swap.NAME]` row that names a plain azvol volume. Without such a row, or while the entropy pool is unseeded, swap stays off.
pub(crate) fn install_swap_extents() {
    if !azos_limits::MM_SWAP_BACKEND_EXTENTS {
        return;
    }
    let Some(topo) = azos_topology::get() else { return };
    let Some(row) = topo.swaps().iter().find(|s| topo.swap_volume(s).is_some()) else {
        kprintln!("[SWAP] no swap row names a volume: swap stays off");
        return;
    };
    match swap_on(row.name.as_bytes()) {
        Ok(slots) => kprintln!("[SWAP] volume {}: {} segment slots in fixed extents, encrypted", row.volume.as_str(), slots),
        Err(e) => kprintln!("[SWAP] volume {}: {:?}: swap stays off", row.volume.as_str(), e),
    }
}
