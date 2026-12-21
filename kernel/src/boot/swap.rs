// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Once, before any task. The partition is claimed before any filesystem is mounted, and no capability names it afterwards. The file is pinned, starts empty, and grows by whole segments. Requests are cut along the file's sector runs, so a segment never goes through the filesystem.
//! FAT32 ends below 4 GiB and is never sparse. azvol's copy on write is why the blocks are fixed first and written only directly afterwards. Quiet block I/O because the partition belongs to no filesystem, and a pinned file's cached copies can go stale unseen. One `Rule::SwapOut` per storm: `Admit` when a segment went out, `Refuse` when none did.

use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use azos_decision::{Rule, Verdict};
use azos_records::kwarn;
use azos_mm::swap::{Policy, Run, RunMap, SwapDev, SwapRecord, SECTOR};
use azos_sync::SpinLock;

use crate::kprintln;

static AREA_START: AtomicU64 = AtomicU64::new(0);

struct BlockQueue;

impl SwapDev for BlockQueue {
    fn write(&self, sector: u64, buf: &[u8]) -> Result<(), ()> {
        azos_drv_block::blkdev::write_quiet(AREA_START.load(Ordering::Relaxed) + sector, (buf.len() / SECTOR) as u32, buf)
    }

    fn read(&self, sector: u64, buf: &mut [u8]) -> Result<(), ()> {
        azos_drv_block::blkdev::read_quiet(AREA_START.load(Ordering::Relaxed) + sector, (buf.len() / SECTOR) as u32, buf)
    }

    /// SD/eMMC has none. The segment is overwritten later.
    fn discard(&self, sector: u64, sectors: u32) -> Result<(), ()> {
        azos_drv_block::blkdev::discard(&[(AREA_START.load(Ordering::Relaxed) + sector, sectors)]).map_err(|_| ())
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

/// A no-op unless the backend is the partition. Unseeded entropy leaves swap off.
pub(crate) fn install_swap() {
    if !azos_limits::MM_SWAP_BACKEND_PARTITION {
        return;
    }
    let Some((start, sectors)) = azos_drv_block::partition::claim_swap() else {
        kprintln!("[SWAP] no swap partition");
        return;
    };
    let Some(mut key) = boot_key() else { return };
    AREA_START.store(start, Ordering::Relaxed);
    let slots = azos_mm::pager::swap_attach(&DEV, sectors, &key, Policy { pinned, record, tamper });
    azos_crypto::ct::secure_zero(&mut key);
    kprintln!("[SWAP] partition LBA {} + {}: {} segment slots, encrypted", start, sectors, slots);
}

const SEGMENT: usize = azos_mm::zpool::SEGMENT_BYTES;

/// None without the file backend, so the table is not in the image.
const RUNS: usize = if azos_limits::MM_SWAP_BACKEND_FILE { azos_limits::MM_SWAP_FILE_RUNS } else { 0 };

const _: () = assert!(
    !azos_limits::MM_SWAP_BACKEND_FILE || azos_mm::swap::GROW_SLOTS <= azos_mm::zpool::SWAP_SEGMENTS,
    "MM_SWAP_FILE_GROW_SEGMENTS is more than MM_SWAP_SEGMENTS: the file starts longer than it can be used"
);

/// Rebuilt at each resize. The lock is held for a lookup only.
static FILE_RUNS: SpinLock<RunMap<RUNS>> = SpinLock::new(RunMap::new());

struct FileArea;

impl FileArea {
    /// The lock is dropped before `f` waits. Each piece stays inside one run.
    fn each(sector: u64, count: u32, mut f: impl FnMut(u64, u32, u32) -> Result<(), ()>) -> Result<(), ()> {
        let mut done = 0u32;
        while done < count {
            let piece = FILE_RUNS.lock().piece(sector + done as u64, count - done).ok_or(())?;
            f(piece.lba, piece.sectors, done)?;
            done += piece.sectors;
        }
        Ok(())
    }
}

impl SwapDev for FileArea {
    fn write(&self, sector: u64, buf: &[u8]) -> Result<(), ()> {
        Self::each(sector, (buf.len() / SECTOR) as u32, |lba, n, done| {
            let at = done as usize * SECTOR;
            azos_drv_block::blkdev::write_quiet(lba, n, &buf[at..at + n as usize * SECTOR])
        })
    }

    fn read(&self, sector: u64, buf: &mut [u8]) -> Result<(), ()> {
        Self::each(sector, (buf.len() / SECTOR) as u32, |lba, n, done| {
            let at = done as usize * SECTOR;
            azos_drv_block::blkdev::read_quiet(lba, n, &mut buf[at..at + n as usize * SECTOR])
        })?;
        if canary!("swap-read-flip") {
            buf[0] ^= 1;
        }
        Ok(())
    }

    fn discard(&self, sector: u64, sectors: u32) -> Result<(), ()> {
        Self::each(sector, sectors, |lba, n, _| azos_drv_block::blkdev::discard(&[(lba, n)]).map_err(|_| ()))
    }

    fn resizable(&self) -> bool {
        true
    }

    /// A grow the map cannot describe is undone. The map is replaced whole, after the file changed. It is the only name for the file's sectors.
    fn resize(&self, sectors: u64) -> Result<(), ()> {
        let before = FILE_RUNS.lock().sectors();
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
            let runs = found[..n].iter().map(|f| Run { lba: f.lba, sectors: f.sectors });
            FILE_RUNS.lock().set_iter(runs).then_some(())
        });
        if loaded.is_none() {
            // A grow the map cannot follow is undone. A shrink needs no
            // undoing: the slots of the tail are gone already (the pool's
            // count went down first), so the stale map is never asked for them.
            if sectors > before {
                let _ = azos_fs::vfs_swapfile_resize(before * SECTOR as u64);
            }
            return Err(());
        }
        Ok(())
    }
}

static FILE_DEV: FileArea = FileArea;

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
    let slots = if FILE_DEV.resize(first).is_ok() {
        azos_mm::pager::swap_attach(&FILE_DEV, first, &key, Policy { pinned, record, tamper })
    } else {
        0
    };
    azos_crypto::ct::secure_zero(&mut key);
    if slots == 0 {
        kprintln!("[SWAP] swap file {}: no room for its first {} segments: swap stays off", azos_limits::MM_SWAP_FILE_PATH, azos_mm::swap::GROW_SLOTS);
    } else {
        kprintln!("[SWAP] file {}: {} segment slots to start, grows and shrinks by {}, encrypted", azos_limits::MM_SWAP_FILE_PATH, slots, azos_mm::swap::GROW_SLOTS);
    }
}
