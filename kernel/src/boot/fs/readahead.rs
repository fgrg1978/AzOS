// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `fs-ra`: reads the windows the file cache's readers are due next.

use core::sync::atomic::{AtomicBool, AtomicU32, Ordering::SeqCst};

/// The task's TID once it runs (0 before).
static TID: AtomicU32 = AtomicU32::new(0);
static KICK: AtomicBool = AtomicBool::new(false);

/// A wake that lands between the look at [`KICK`] and the sleep costs this at most: the reader reads the window itself.
const NAP_MS: u64 = 100;

fn wake() {
    if KICK.swap(true, SeqCst) {
        return;
    }
    let tid = TID.load(SeqCst);
    if tid != 0 {
        azos_sched::scheduler::wake_task_by_tid(tid, &|r| matches!(r, azos_sched::WaitReason::Timer(_)));
    }
}

/// Never real-time: it waits for the disk.
fn readahead_task(_: usize) {
    TID.store(azos_sync::waitqueue::caller_tid(), SeqCst);
    let nap = (azos_time::TIMER_FREQ / 1000).max(1) * NAP_MS;
    loop {
        KICK.store(false, SeqCst);
        while azos_mm::memobj::memobj_paged_ahead_run() {}
        if !KICK.load(SeqCst) {
            azos_sched::task_block(azos_sched::WaitReason::Timer(azos_time::now() + nap));
        }
    }
}

pub(crate) fn create_readahead_task() {
    let pages = azos_limits::MM_READAHEAD_KIB as usize * 1024 / azos_arch_api::PAGE_SIZE;
    if pages < 2 {
        return;
    }
    azos_sched::task_create("fs-ra", readahead_task, 0, azos_limits::FS_WRITEBACK_PRIORITY as u32);
    azos_mm::memobj::set_readahead(pages, wake);
}
