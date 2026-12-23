// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use core::sync::atomic::{AtomicU64, Ordering::Relaxed};

#[derive(Clone, Copy)]
pub(super) enum Counter {
    Local,
    RemoteDirect,
    RemoteDeferred,
    IpisSent,
    IpisSkipped,
    Drained,
    Stale,
}

/// One writer CPU with interrupts masked; other CPUs may sample the atomics.
#[derive(Default)]
#[repr(align(64))]
pub(crate) struct WakeCounters([AtomicU64; 7]);
const _: () = assert!(core::mem::size_of::<WakeCounters>() == 64);

impl WakeCounters {
    #[inline(always)]
    pub(super) fn add(&self, counter: Counter, n: u64) {
        let word = &self.0[counter as usize];
        word.store(word.load(Relaxed).wrapping_add(n), Relaxed);
    }

    #[inline(always)]
    pub(super) fn deferred(&self) {
        self.add(Counter::RemoteDeferred, 1);
    }

    #[inline(always)]
    pub(super) fn direct(&self, from: usize, target: usize) {
        self.add(if from == target { Counter::Local } else { Counter::RemoteDirect }, 1);
    }
}

/// Boot totals, sampled independently. Includes CPUs that have since stopped.
/// The doorbell policy accounts sent/skipped IPIs separately from wake placement.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WakeCounts {
    pub local: u64,
    pub remote_direct: u64,
    pub remote_deferred: u64,
    pub ipis_sent: u64,
    pub ipis_skipped: u64,
    pub drained: u64,
    pub stale: u64,
}

pub(super) fn sum<'a>(cpus: impl IntoIterator<Item = &'a WakeCounters>) -> WakeCounts {
    let mut totals = [0u64; 7];
    for cpu in cpus {
        for (total, word) in totals.iter_mut().zip(&cpu.0) {
            *total = total.wrapping_add(word.load(Relaxed));
        }
    }
    WakeCounts {
        local: totals[Counter::Local as usize],
        remote_direct: totals[Counter::RemoteDirect as usize],
        remote_deferred: totals[Counter::RemoteDeferred as usize],
        ipis_sent: totals[Counter::IpisSent as usize],
        ipis_skipped: totals[Counter::IpisSkipped as usize],
        drained: totals[Counter::Drained as usize],
        stale: totals[Counter::Stale as usize],
    }
}
