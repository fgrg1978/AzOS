// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use crate::*;

mod readahead;
pub(crate) use readahead::create_readahead_task;

/// `fs-wb`'s TID once it runs (0 before). The watermark waker's target.
static FS_WB_TID: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

/// Set by a writer that crossed the dirty watermark. Ends the task's sleep.
static FS_WB_KICK: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// A system suspend holds write-back. The task writes nothing while set.
static FS_WB_HOLD: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

static FS_WB_IN_PASS: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Hold FAT32 write-back (`on`) or let it go. A hold waits out a pass already running, bounded by `POWER_OFF_STEP_TIMEOUT_MS`.
/// `false` if that wait expired. The hold stays set, and the pass's writes stay queued until the disk is back.
#[cfg(any(feature = "system-suspend", feature = "ktest"))]
pub(crate) fn fs_wb_hold(on: bool) -> bool {
    use core::sync::atomic::Ordering::SeqCst;
    use azos_time::{now, TIMER_FREQ};
    FS_WB_HOLD.store(on, SeqCst);
    if !on {
        fs_wb_wake();
        return true;
    }
    let deadline = now().saturating_add(azos_limits::POWER_OFF_STEP_TIMEOUT_MS as u64 * TIMER_FREQ / 1000);
    while FS_WB_IN_PASS.load(SeqCst) {
        if now() >= deadline {
            return false;
        }
        azos_sched::task_block(azos_sched::WaitReason::Timer(now().saturating_add((TIMER_FREQ / 1000).max(1))));
    }
    true
}

pub(crate) fn fs_wb_now_ms() -> u64 {
    azos_time::now() / (azos_time::TIMER_FREQ / 1000).max(1)
}

/// Wake `fs-wb` from task context, with no lock held.
pub(crate) fn fs_wb_wake() {
    use core::sync::atomic::Ordering::SeqCst;
    if FS_WB_KICK.swap(true, SeqCst) { return; }
    let tid = FS_WB_TID.load(SeqCst);
    if tid != 0 {
        azos_sched::scheduler::wake_task_by_tid(tid, &|r| matches!(r, azos_sched::WaitReason::Timer(_)));
    }
}

/// Reads sector 0 until a wait has slept: a disk that answers before the waiter lists itself wakes nobody, and one read proves little.
/// Bounded, so a disk whose waits never sleep still says 0.
fn read_until_a_wait_sleeps(s0: &mut [u8; 512], counts: fn() -> (u32, u32)) -> bool {
    const READS: usize = 64;
    for _ in 0..READS {
        if azos_drv_block::blkdev::read_quiet(0, 1, s0).is_err() {
            return false;
        }
        if counts().1 != 0 {
            break;
        }
    }
    true
}

/// Writes the FAT32 cache's dirty lines back. Never real-time: an RT task does no block I/O.
fn fs_writeback_task(_: usize) {
    use core::sync::atomic::Ordering::SeqCst;
    FS_WB_TID.store(azos_sync::waitqueue::caller_tid(), SeqCst);
    // One read from task context, then the driver's counts. `taken` > 0 and `slept` > 0: a waiter slept and the line woke it.
    if azos_drv_virtio::virtio::blk::irq_mode() {
        let mut s0 = [0u8; 512];
        let _ = read_until_a_wait_sleeps(&mut s0, azos_drv_virtio::virtio::blk::blk_irq_counts);
        let (taken, slept) = azos_drv_virtio::virtio::blk::blk_irq_counts();
        kprintln!("[VIRTIO-BLK] by interrupt: {} taken, {} waits slept, {} interrupts late", taken, slept, azos_drv_virtio::virtio::blk::blk_irq_late());
    }
    // Same check for an NVMe boot disk: a read of sector 0, a flush, then the MSI counts.
    #[cfg(feature = "nvme")]
    if azos_drv_block::nvme::irq_mode() {
        let mut s0 = [0u8; 512];
        let rd = read_until_a_wait_sleeps(&mut s0, azos_drv_block::nvme::irq_counts);
        let fl = azos_drv_block::blkdev::flush();
        let (taken, slept) = azos_drv_block::nvme::irq_counts();
        kprintln!("[NVME] by interrupt: {} taken, {} waits slept (read {}, flush {:?}, sig {:02x}{:02x}), {} interrupts late",
            taken, slept, if rd { "ok" } else { "FAILED" }, fl, s0[510], s0[511], azos_drv_block::nvme::irq_late());
        azos_drv_block::nvme_boot::nvme_prp_selftest();
    }
    // Same check for a SATA boot disk.
    #[cfg(feature = "ahci")]
    if azos_drv_block::ahci::irq_mode() {
        let mut s0 = [0u8; 512];
        let rd = read_until_a_wait_sleeps(&mut s0, azos_drv_block::ahci::irq_counts);
        let fl = azos_drv_block::blkdev::flush();
        let (taken, slept) = azos_drv_block::ahci::irq_counts();
        kprintln!("[AHCI] by interrupt: {} taken, {} waits slept (read {}, flush {:?}, sig {:02x}{:02x}), {} interrupts late",
            taken, slept, if rd { "ok" } else { "FAILED" }, fl, s0[510], s0[511], azos_drv_block::ahci::irq_late());
        #[cfg(feature = "boot-selftests")]
        ahci_queue_selftest();
    }
    let per_ms = (azos_time::TIMER_FREQ / 1000).max(1);
    loop {
        FS_WB_KICK.store(false, SeqCst);
        // Set before the hold is read, so a suspend that sets the hold sees this pass and waits for it.
        FS_WB_IN_PASS.store(true, SeqCst);
        if !FS_WB_HOLD.load(SeqCst) {
            // io_ring OP_FSYNC: a flush asked for runs now, whatever the age, and its completions are posted from here.
            if azos_fs::fat32_flush_service() {
                azos_ipc::io_ring::io_ring_flush_posted();
            }
            azos_fs::fat32_writeback_tick(fs_wb_now_ms());
        }
        FS_WB_IN_PASS.store(false, SeqCst);
        let end = azos_time::now() + azos_fs::fat32_writeback_period_ms() * per_ms;
        while azos_time::now() < end && !FS_WB_KICK.load(SeqCst) {
            azos_sched::task_block(azos_sched::WaitReason::Timer(end));
        }
    }
}

pub(crate) fn create_fs_writeback_task() {
    if !azos_limits::FS_WRITEBACK { return; }
    azos_fs::fat32_writeback_hooks(fs_wb_now_ms, fs_wb_wake);
    azos_sched::task_create(
        "fs-wb", fs_writeback_task, 0, azos_limits::FS_WRITEBACK_PRIORITY as u32);
    kprintln!("[SCHED] Created fs-wb task (prio {}, age {} ms, watermark {}%)",
        azos_limits::FS_WRITEBACK_PRIORITY, azos_limits::FS_WRITEBACK_MAX_AGE_MS,
        azos_limits::FS_WRITEBACK_WATERMARK_PCT);
}
