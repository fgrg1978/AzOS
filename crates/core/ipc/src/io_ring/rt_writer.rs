// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! An SQ publication is a userspace store. Preserve a departing RT writer across poller and worker passes.

use super::{published, AtomicU64, Ordering, IO_RINGS, MAX_IO_RINGS, SQ_HEAD};

static LEFT: [AtomicU64; MAX_IO_RINGS] = [const { AtomicU64::new(0) }; MAX_IO_RINGS];
static TAKEN: [AtomicU64; MAX_IO_RINGS] = [const { AtomicU64::new(0) }; MAX_IO_RINGS];

pub(super) fn clear(ring: usize) {
    LEFT[ring].store(0, Ordering::SeqCst);
    TAKEN[ring].store(0, Ordering::SeqCst);
}

/// Called before the thread loses its real-time classification or its group membership.
pub fn realtime_left(process: u32, tid: u32, priority: u32) {
    if process == 0 || tid == 0 {
        return;
    }
    let writer = u64::from(tid) << 32 | u64::from(priority);
    let rings = IO_RINGS.lock_irqsave();
    for (i, st) in rings.iter().enumerate() {
        if (st.active || st.orphaned) && st.owner_task == process as usize
            && (st.in_flight || published(st).0 != SQ_HEAD[i].load(Ordering::Acquire))
        {
            LEFT[i].store(writer, Ordering::SeqCst);
        }
    }
}

// Capture departures before sampling the SQ tail. A later departure may cover entries beyond it.
pub(super) fn take(ring: usize) {
    if LEFT[ring].load(Ordering::SeqCst) != 0 {
        TAKEN[ring].store(LEFT[ring].swap(0, Ordering::SeqCst), Ordering::SeqCst);
    }
}

pub(super) fn drained(ring: usize) {
    if TAKEN[ring].load(Ordering::Relaxed) != 0 {
        TAKEN[ring].store(0, Ordering::SeqCst);
    }
}

pub(super) fn previous(ring: usize) -> Option<(u32, u32)> {
    // Read after checking the live threads. A thread observed as gone left its identity first.
    core::sync::atomic::fence(Ordering::Acquire);
    let mut writer = LEFT[ring].load(Ordering::SeqCst);
    if writer == 0 {
        writer = TAKEN[ring].load(Ordering::SeqCst);
    }
    (writer != 0).then_some(((writer >> 32) as u32, writer as u32))
}
