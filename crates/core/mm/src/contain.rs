// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Containment of shared file mappings follows the degrade level through a worker, never from the setter's context.
//! The setter counts an edge and wakes; the worker reads the level again, so an enter and a leave in quick succession lose nothing.

use core::sync::atomic::{AtomicU64, Ordering};

use azos_sync::waitqueue::WaitQueue;
use azos_sync::waitstat::Site;

static EDGE_SEQ: AtomicU64 = AtomicU64::new(0);
static DONE: AtomicU64 = AtomicU64::new(0);
static WAKE: WaitQueue = WaitQueue::new();

/// The degrade level crossed the containment edge. Any context; takes no mm lock.
pub fn contain_edge() {
    EDGE_SEQ.fetch_add(1, Ordering::Release);
    WAKE.wake_all();
}

/// The edge count the worker has settled. A store made after the worker's pass for edge `n` was
/// refused: nothing stored after `contain_done_epoch() >= n` reaches the volume.
pub fn contain_done_epoch() -> u64 {
    DONE.load(Ordering::Acquire)
}

/// The edge count so far.
pub fn contain_edge_seq() -> u64 {
    EDGE_SEQ.load(Ordering::Acquire)
}

/// One turn of the worker: bring the mappings to what `contained()` says now, then sleep until another edge.
/// `applied` is what the last turn brought them to.
pub fn contain_serve(applied: &mut bool, contained: impl Fn() -> bool) {
    let seen = EDGE_SEQ.load(Ordering::Acquire);
    let want = if cfg!(feature = "contain-worker-trusts-edge-canary") { !*applied } else { contained() };
    if want != *applied {
        crate::memobj::memobj_contain_writable_shared(want);
        *applied = want;
    }
    if EDGE_SEQ.load(Ordering::Acquire) == seen {
        DONE.store(seen, Ordering::Release);
        WAKE.wait_if_for(Site::PagerStore, || EDGE_SEQ.load(Ordering::Acquire) == seen);
    }
}
