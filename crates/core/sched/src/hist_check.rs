// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Pulled into `scheduler.rs` with `#[path]`.

use super::{hist_key_of, HIST_KEY, MAX_TASKS, TASKS};
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};
pub static CHECKS: AtomicU32 = AtomicU32::new(0);
pub static MISMATCH: AtomicU32 = AtomicU32::new(0);
pub static PICK_DIFF: AtomicU32 = AtomicU32::new(0);
/// Queries where some slot's recorded key lagged its live key.
pub static MISMATCH_STALE_KEY: AtomicU32 = AtomicU32::new(0);
/// Queries where no slot lagged: a mid-write scan, or `apply` between its swap and its counter updates.
pub static MISMATCH_NO_STALE_KEY: AtomicU32 = AtomicU32::new(0);
/// A slot lagged the same key pair for `CONFIRM_TICKS`. Counted once per episode.
pub static DRIFT: AtomicU32 = AtomicU32::new(0);
pub static AUDITS: AtomicU32 = AtomicU32::new(0);

const CONFIRM_TICKS: u64 = 100_000; // 10 ms at 10 MHz

static SINCE: [AtomicU64; MAX_TASKS] = [const { AtomicU64::new(0) }; MAX_TASKS];
static PAIR: [AtomicU64; MAX_TASKS] = [const { AtomicU64::new(0) }; MAX_TASKS];

pub(super) fn any_stale_key() -> bool {
    (0..MAX_TASKS).any(|i| unsafe { HIST_KEY[i].load(Ordering::Relaxed) != hist_key_of(i) })
}

pub(super) fn audit_tick(now: u64) {
    AUDITS.fetch_add(1, Ordering::Relaxed);
    for i in 0..MAX_TASKS {
        let rec = HIST_KEY[i].load(Ordering::Relaxed);
        let live = unsafe { hist_key_of(i) };
        // A timer wake on another hart sits between its state CAS and its re-account. Every hart programs the same deadline, so ticks land in that window together.
        let waking = super::timer_sleepers::inflight(i);
        if rec == live || waking {
            SINCE[i].store(0, Ordering::Relaxed);
            continue;
        }
        let pair = (u64::from(rec) << 32) | u64::from(live);
        let since = SINCE[i].load(Ordering::Relaxed);
        if since == 0 || PAIR[i].load(Ordering::Relaxed) != pair {
            SINCE[i].store(now.max(1), Ordering::Relaxed);
            PAIR[i].store(pair, Ordering::Relaxed);
        } else if since != u64::MAX && now.saturating_sub(since) >= CONFIRM_TICKS {
            SINCE[i].store(u64::MAX, Ordering::Relaxed);
            if DRIFT.fetch_add(1, Ordering::Relaxed) < 4 {
                let t = unsafe { &*core::ptr::addr_of!(TASKS[i]) };
                let len = t.name.iter().position(|&x| x == 0).unwrap_or(t.name.len());
                azos_records::kprintln!(
                    "[SCHED] HIST_DRIFT slot={} name={} recorded={:#x} live={:#x} \
                     state={:?} prio={} affinity={} tp={} for_ticks={} ready_site={:#x}",
                    i,
                    core::str::from_utf8(&t.name[..len]).unwrap_or("<?>"),
                    rec, live, t.state(), t.priority.load(Ordering::Relaxed),
                    t.affinity(), t.context.tp, now - since,
                    t.ready_site.load(Ordering::Relaxed),
                );
            }
        }
    }
}
