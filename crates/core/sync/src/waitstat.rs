// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Per-site counters of bounded sleeps that hit their deadline with no wake. The deadline is one slice ([`SLICE_NS`]), so a dropped wake costs a slice instead of the task.
//! `expired`: still queued at the deadline. A slow event ends this way legitimately. `lost`: of those, the condition was already true. The event happened and the wake missed the slice. A high count under load is a weaker signal than a nonzero count on an idle board.

use core::sync::atomic::{AtomicU64, Ordering};

/// Longest a bounded sleep lasts without a wake (Kconfig `WAIT_SLICE_US`).
pub const SLICE_NS: u64 = azos_limits::WAIT_SLICE_US as u64 * 1_000;

/// The places that sleep on a deadline and are counted.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Site {
    /// A waiter for a block request to finish (`queue::ReqQueue::sleep`).
    BlockDone,
    /// A submitter waiting for a free slot of its hart's queue.
    BlockSpace,
    /// An updater waiting for a FAT-sector claim (`fat32::fat_sector_claim`).
    FatSector,
    /// A flusher waiting for the FAT write-back claim (`fat32::wb_claim`).
    FatWriteback,
    /// A directory-changing operation waiting for the volume's mutation claim
    /// (`fat32::mutation_claim`).
    FatMutate,
    /// A task waiting for a `claim::Claim` (the F1 exchange).
    Claim,
    /// A request waiting for its turn at a controller (`dev_queue::DevQueue`).
    DevQueue,
    /// A unit waiting for its turn at the ADS1115 bus.
    Ads1115,
    /// A fault or fork waiting for a page store to end (`pager::MARKER_WAIT`).
    PagerStore,
    /// A fault waiting for a swap step to end (`pager::SWAP_WAIT`).
    PagerSwap,
    /// A caller waiting for a bus another task's session owns
    /// (`pi_owner::PiOwner`, the SPI masters).
    SpiBus,
    /// A task waiting in line for spill units of its Domain's path reserve (`mm::path_reserve`).
    PathSpill,
    /// An allocation waiting for the reclaim task to end a pass (`mm::assist`).
    ReclaimWait,
}

/// How many sites there are.
pub const SITES: usize = 13;

impl Site {
    /// Every site, in the order of the counters.
    pub const ALL: [Site; SITES] = [
        Site::BlockDone,
        Site::BlockSpace,
        Site::FatSector,
        Site::FatWriteback,
        Site::FatMutate,
        Site::Claim,
        Site::DevQueue,
        Site::Ads1115,
        Site::PagerStore,
        Site::PagerSwap,
        Site::SpiBus,
        Site::PathSpill,
        Site::ReclaimWait,
    ];

    /// The node name under `metrics/sync/`.
    pub const fn name(self) -> &'static str {
        match self {
            Site::BlockDone => "block_done",
            Site::BlockSpace => "block_space",
            Site::FatSector => "fat_sector",
            Site::FatWriteback => "fat_writeback",
            Site::FatMutate => "fat_mutate",
            Site::Claim => "claim",
            Site::DevQueue => "dev_queue",
            Site::Ads1115 => "ads1115",
            Site::PagerStore => "pager_store",
            Site::PagerSwap => "pager_swap",
            Site::SpiBus => "spi_bus",
            Site::PathSpill => "path_spill",
            Site::ReclaimWait => "reclaim_wait",
        }
    }
}

static EXPIRED: [AtomicU64; SITES] = [const { AtomicU64::new(0) }; SITES];
static LOST: [AtomicU64; SITES] = [const { AtomicU64::new(0) }; SITES];

/// A sleep at `site` ended by its deadline with no wake; `condition_met`: its
/// condition had already become true.
#[inline]
pub fn note_expiry(site: Site, condition_met: bool) {
    EXPIRED[site as usize].fetch_add(1, Ordering::Relaxed);
    if condition_met {
        LOST[site as usize].fetch_add(1, Ordering::Relaxed);
    }
}

/// `(expired, lost)` of `site` since boot.
pub fn stats(site: Site) -> (u64, u64) {
    (EXPIRED[site as usize].load(Ordering::Relaxed), LOST[site as usize].load(Ordering::Relaxed))
}
