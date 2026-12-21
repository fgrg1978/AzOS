// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use crate::task::MAX_TASKS;

/// A row of zeros from a module that was never compiled is indistinguishable from a real measurement.
pub static CANARY: u32 = 0x5EED;

/// 10_000 CLINT ticks is 1 ms at QEMU's 10 MHz: above a healthy wake, below the 10 ms tick.
pub const LONG_TICKS: u64 = 10_000;

/// CLINT time of the last `Ready`. 0 = not armed.
pub static READY_AT: [AtomicU64; MAX_TASKS] =
    [const { AtomicU64::new(0) }; MAX_TASKS];
pub static RANG: [AtomicBool; MAX_TASKS] =
    [const { AtomicBool::new(false) }; MAX_TASKS];

pub static LONG: AtomicU32 = AtomicU32::new(0);
pub static LONG_RANG: AtomicU32 = AtomicU32::new(0);
pub static MAX_DELAY: AtomicU64 = AtomicU64::new(0);
/// tid, the `ready_site` tag (`site | hart<<4`) that armed it, and the hart that dispatched it.
pub static MAX_TID:  AtomicU32 = AtomicU32::new(0);
pub static MAX_SITE: AtomicU32 = AtomicU32::new(0);
pub static MAX_HART: AtomicU32 = AtomicU32::new(0);
/// Long waits: 1-2 ms, 2-4 ms, 4-8 ms, above 8 ms.
pub static B1: AtomicU32 = AtomicU32::new(0);
pub static B2: AtomicU32 = AtomicU32::new(0);
pub static B4: AtomicU32 = AtomicU32::new(0);
pub static B8: AtomicU32 = AtomicU32::new(0);
pub static MEASURED: AtomicU32 = AtomicU32::new(0);

#[inline]
pub fn arm(idx: usize) {
    if idx < MAX_TASKS {
        READY_AT[idx].store(azos_time::now(), Ordering::Relaxed);
        RANG[idx].store(false, Ordering::Relaxed);
    }
}

#[inline]
pub fn rang(idx: usize) {
    if idx < MAX_TASKS { RANG[idx].store(true, Ordering::Relaxed); }
}

#[inline]
pub fn measure(idx: usize) {
    if idx >= MAX_TASKS { return; }
    let armed = READY_AT[idx].swap(0, Ordering::Relaxed);
    if armed == 0 { return; }
    let now = azos_time::now();
    let delay = now.saturating_sub(armed);
    MEASURED.fetch_add(1, Ordering::Relaxed);
    MAX_DELAY.fetch_max(delay, Ordering::Relaxed);
    if delay > LONG_TICKS {
        LONG.fetch_add(1, Ordering::Relaxed);
        if RANG[idx].load(Ordering::Relaxed) {
            LONG_RANG.fetch_add(1, Ordering::Relaxed);
        }
        let ms = delay / 10_000;
        if      ms < 2 { B1.fetch_add(1, Ordering::Relaxed); }
        else if ms < 4 { B2.fetch_add(1, Ordering::Relaxed); }
        else if ms < 8 { B4.fetch_add(1, Ordering::Relaxed); }
        else           { B8.fetch_add(1, Ordering::Relaxed); }
        // Racy against a concurrent worse case. Read after the fact: a tear shows as an impossible combination.
        if delay >= MAX_DELAY.load(Ordering::Relaxed) {
            // SAFETY: `idx < MAX_TASKS` was checked at entry, and this runs
            // on the dispatch path where the slot is live by construction —
            // the caller is about to make it `Running`.
            let t = unsafe { crate::scheduler::task_ref(idx) };
            MAX_TID.store(t.tid(), Ordering::Relaxed);
            MAX_SITE.store(t.ready_site.load(Ordering::Relaxed) as u32, Ordering::Relaxed);
            // percpu-hint: a diagnostic on the dispatch path, interrupts off
            MAX_HART.store(crate::scheduler::current_cpu_id() as u32, Ordering::Relaxed);
        }
    }
}

/// `(tid, ready_site_tag, dispatching_hart, b1, b2, b4, b8)`
pub fn worst() -> (u32, u32, u32, u32, u32, u32, u32) {
    (MAX_TID.load(Ordering::Relaxed),
     MAX_SITE.load(Ordering::Relaxed),
     MAX_HART.load(Ordering::Relaxed),
     B1.load(Ordering::Relaxed), B2.load(Ordering::Relaxed),
     B4.load(Ordering::Relaxed), B8.load(Ordering::Relaxed))
}

/// The send site drops SBI's return. A dead hart and a dropped live doorbell look the same there.
pub static IPI_SENT: AtomicU32 = AtomicU32::new(0);
pub static IPI_ERR:  AtomicU32 = AtomicU32::new(0);
/// Taken in the `INT_SOFTWARE_S` arm. Trailing `IPI_SENT` means the IPI was lost. Tracking it means `schedule` failed to dispatch.
pub static IPI_RECV: AtomicU32 = AtomicU32::new(0);

#[inline]
pub fn ipi_sent(err: bool) {
    IPI_SENT.fetch_add(1, Ordering::Relaxed);
    if err { IPI_ERR.fetch_add(1, Ordering::Relaxed); }
}

#[inline]
pub fn ipi_recv() { IPI_RECV.fetch_add(1, Ordering::Relaxed); }

/// `(sent, err, recv)`
pub fn ipi_read() -> (u32, u32, u32) {
    (IPI_SENT.load(Ordering::Relaxed),
     IPI_ERR.load(Ordering::Relaxed),
     IPI_RECV.load(Ordering::Relaxed))
}

/// `(long, long_with_bell, max_delay_ticks, measured)`
pub fn read() -> (u32, u32, u64, u32) {
    (LONG.load(Ordering::Relaxed),
     LONG_RANG.load(Ordering::Relaxed),
     MAX_DELAY.load(Ordering::Relaxed),
     MEASURED.load(Ordering::Relaxed))
}
