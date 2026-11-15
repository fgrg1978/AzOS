// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use crate::*;

/// The `fs-wb` task's TID once it runs (0 before): the watermark waker's target.
static FS_WB_TID: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

/// Set by a writer that crossed the dirty watermark; ends the task's sleep.
static FS_WB_KICK: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// A system suspend holds the write-back: the task writes nothing while set.
static FS_WB_HOLD: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// The task is in a write-back pass.
static FS_WB_IN_PASS: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Hold FAT32's write-back (`on`) or let it go on. Holding waits, bounded by
/// `POWER_OFF_STEP_TIMEOUT_MS`, for a pass in progress to end; `false` when it
/// did not (the hold is still set, and the pass's writes wait in the queue
/// for the disk to come back).
#[cfg(any(feature = "system-suspend", feature = "ktest"))]
pub(crate) fn fs_wb_hold(on: bool) -> bool {
    use core::sync::atomic::Ordering::SeqCst;
    use azos_drv_sys::timebase::{now, TIMER_FREQ};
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
    azos_drv_sys::timebase::now() / (azos_drv_sys::timebase::TIMER_FREQ / 1000).max(1)
}

/// The watermark waker of FAT32's cache and of the page cache (any task
/// context, no lock held).
pub(crate) fn fs_wb_wake() {
    use core::sync::atomic::Ordering::SeqCst;
    if FS_WB_KICK.swap(true, SeqCst) { return; }
    let tid = FS_WB_TID.load(SeqCst);
    if tid != 0 {
        azos_sched::scheduler::wake_task_by_tid(tid, &|r| matches!(r, azos_sched::WaitReason::Timer(_)));
    }
}

/// Kconfig `FS_WRITEBACK`: the task that writes the FAT32 cache's dirty lines
/// back (`azos_fs::fat32_writeback_tick`) every quarter of
/// `FS_WRITEBACK_MAX_AGE_MS`, or at once when a writer crosses
/// `FS_WRITEBACK_WATERMARK_PCT`. Never RT (owner rule: an RT task never does
/// block I/O). Created by `kernel_main` on every ISA once FAT32 is mounted;
/// with the option off it is not created.
fn fs_writeback_task(_: usize) {
    use core::sync::atomic::Ordering::SeqCst;
    FS_WB_TID.store(azos_sync::waitqueue::caller_tid(), SeqCst);
    // Evidence for the interrupt-driven disk (`boot::blk_irq`): one
    // read from task context, then the driver's counts. Taken > 0 and slept
    // > 0: a waiter slept and the line woke it.
    if azos_drv_virtio::virtio::blk::irq_mode() {
        let mut s0 = [0u8; 512];
        let _ = azos_drv_block::blkdev::read_quiet(0, 1, &mut s0);
        let (taken, slept) = azos_drv_virtio::virtio::blk::blk_irq_counts();
        kprintln!("[VIRTIO-BLK] by interrupt: {} taken, {} waits slept", taken, slept);
    }
    // The same evidence for an NVMe boot disk (Kconfig DRV_NVME): a read of
    // sector 0 from task context, a flush, then the MSI counts. `taken` > 0
    // and `slept` > 0 show the completion interrupt woke a sleeping waiter.
    #[cfg(feature = "nvme")]
    if azos_drv_block::nvme::irq_mode() {
        let mut s0 = [0u8; 512];
        let rd = azos_drv_block::blkdev::read_quiet(0, 1, &mut s0).is_ok();
        let fl = azos_drv_block::blkdev::flush();
        let (taken, slept) = azos_drv_block::nvme::irq_counts();
        kprintln!("[NVME] by interrupt: {} taken, {} waits slept (read {}, flush {:?}, sig {:02x}{:02x})",
            taken, slept, if rd { "ok" } else { "FAILED" }, fl, s0[510], s0[511]);
        nvme_prp_selftest();
    }
    // The same evidence for a SATA boot disk (Kconfig DRV_AHCI).
    #[cfg(feature = "ahci")]
    if azos_drv_block::ahci::irq_mode() {
        let mut s0 = [0u8; 512];
        let rd = azos_drv_block::blkdev::read_quiet(0, 1, &mut s0).is_ok();
        let fl = azos_drv_block::blkdev::flush();
        let (taken, slept) = azos_drv_block::ahci::irq_counts();
        kprintln!("[AHCI] by interrupt: {} taken, {} waits slept (read {}, flush {:?}, sig {:02x}{:02x})",
            taken, slept, if rd { "ok" } else { "FAILED" }, fl, s0[510], s0[511]);
        #[cfg(feature = "boot-selftests")]
        ahci_queue_selftest();
    }
    let per_ms = (azos_drv_sys::timebase::TIMER_FREQ / 1000).max(1);
    loop {
        FS_WB_KICK.store(false, SeqCst);
        // Set before the hold is read: a suspend that sets the hold then sees
        // this pass and waits for it.
        FS_WB_IN_PASS.store(true, SeqCst);
        if !FS_WB_HOLD.load(SeqCst) {
            // io_ring OP_FSYNC (K1): a flush asked for runs now, whatever the
            // age, and its completions are posted from here.
            if azos_fs::fat32_flush_service() {
                azos_ipc::io_ring::io_ring_flush_posted();
            }
            azos_fs::fat32_writeback_tick(fs_wb_now_ms());
        }
        FS_WB_IN_PASS.store(false, SeqCst);
        let end = azos_drv_sys::timebase::now() + azos_fs::fat32_writeback_period_ms() * per_ms;
        while azos_drv_sys::timebase::now() < end && !FS_WB_KICK.load(SeqCst) {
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
