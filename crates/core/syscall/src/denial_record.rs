// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The `cap-denial` decision record, the task it is booked against and the per-task bound on such records.

use crate::handlers::{durable_bucket, DENIAL_KIND_EXEC_REFUSED, DENIAL_KIND_RAW_SYSCALL, DENIAL_KIND_SECCOMP_AUDIT};

/// One `cap-denial` decision record of task `tid`: capability kind `kind_code`,
/// `reason` as `CapError::code` or one of the `DENIAL_*` words.
pub(crate) fn record_denial_decision(tid: u32, kind_code: u8, reason: u64) {
    azos_decision::record_keyed(
        azos_decision::Rule::CapDenial,
        azos_decision::Verdict::Deny,
        tid,
        durable_bucket(tid),
        [u64::from(kind_code), reason, 0],
    );
}

/// The task running on this CPU.
pub(crate) fn running_tid() -> u32 {
    azos_sched::current_task_tid()
}

// ── The per-task bound on denial records ──────────────────────────────────
//
// Both recorders above end in `log_safety_violation`, which reaches only the
// in-memory ring: 128 records, the oldest overwritten, and `LOG_DROPPED` counts
// none of what is overwritten. A ring-3 loop presenting forged handles pushed
// one record per syscall, and between two watchdog flushes (~0.5 s) that is
// enough to evict the ring-only records next to it — degrade-level changes,
// sys-wdt events, `SAFETY_UNKNOWN_PKT`. Only the e-stop, which flushes as it
//
// So a task may put at most `DENIAL_RECORDS_PER_WINDOW` records of each class
// into the ring per window (capability denials, seccomp audit records, ring-3
// exec refusals: `denial_class`). What it asks for beyond that is counted, and
// each class's count is written as ONE `SAFETY_CAP_DENIED_SUPPRESSED` record
// once the window is over: the flood stays in the black box as its size rather
// than its length, and a flood of one class leaves the other classes their
// budget.
//
// **Per task, never global.** A shared budget would hand the flooding task a
// way to silence every other task's denials, which is a better attack than
// the flood it replaces.
//
// **Keyed by TID, not by task-pool slot.** `NEXT_TID` is monotone and skips 0
// (`crates/core/sched/src/scheduler.rs`), so a TID names one task until the counter
// wraps and equality alone is reuse-safe; a pool slot is handed to the next
// task and would need `cap_store`'s owner check on top. The table is fixed at
// `DENIAL_BUCKETS` entries whatever the TIDs are: a TID with no entry takes a
// free one, else one whose window is over, else the oldest — and a count the
// evicted entry was holding is written out first, so no path drops one.
//
// **Where a count comes out.** On the task's next denial after its window;
// from `cap_denial_flush_pending`, which the kernel calls on its periodic
// flush, for a flood that simply stopped; and from `cap_denial_task_exit` for
// a task that dies holding one.
//
// **Installed, not built in.** The clock and the summary recorder arrive
// together through `set_cap_deny_limiter`: a bound whose counts had nowhere to
// go would be a silencer, so one is never installed without the other. The
// clock is a hook rather than a direct `timebase::now` for the host tests,
// which drive the window by hand. Until the kernel installs it every denial is
// recorded as before — a missing hook costs the old flood, never silence.

/// How many records of one class one task may put into the ring per window.
///
/// **Per class**, not per task alone: capability denials, seccomp audit records
/// and ring-3 exec refusals each get this many ([`denial_class`]). One budget
/// shared by the three let one class silence another: `captest` spends 13
/// capability denial admits before it issues its one audited call (116), and
/// with a shared budget of four that audit record was never written (gate 40).
/// A loop is cut off after the fourth record of its class, and the classes it
/// does not flood keep their own four.
pub(crate) const DENIAL_RECORDS_PER_WINDOW: u32 = azos_limits::CAP_DENIAL_RECORDS_PER_WINDOW as u32;

/// The record classes a task's entry keeps a separate budget for.
const DENIAL_CLASSES: usize = 3;

/// The budget a record of `kind_code` spends: 0 for a capability denial (every
/// code of the frozen kind numbering, typed and untyped alike), 1 for a seccomp
/// audit record, 2 for a ring-3 exec refusal.
#[inline]
fn denial_class(kind_code: u8) -> usize {
    match kind_code {
        DENIAL_KIND_SECCOMP_AUDIT | DENIAL_KIND_RAW_SYSCALL => 1,
        DENIAL_KIND_EXEC_REFUSED => 2,
        _ => 0,
    }
}

/// Entries in the per-task table: `MAX_TASKS` on default builds. Written out
/// rather than taken from `azos_sched::task::MAX_TASKS` because the host
/// harness's `azos_sched` shim (`tests/host/syscall-tests/shims/sched`) does
/// not export it. The eviction rule keeps the table correct at any size — a
/// smaller one only evicts sooner.
pub(crate) const DENIAL_BUCKETS: usize = 64;

/// The action code of a `SAFETY_CAP_DENIED_SUPPRESSED` record whose suppressed
/// denials were of more than one kind. No kind code reaches it: the frozen
/// `CapKind::denial_code` numbering ends in the twenties.
pub const DENIAL_KIND_MIXED: u8 = 0xFF;

/// One class's budget inside a task's entry.
#[derive(Clone, Copy)]
struct ClassBudget {
    /// Records of this class admitted in the current window.
    recorded: u32,
    /// Records of this class refused in the current window.
    suppressed: u32,
    /// The kind those were of, or `DENIAL_KIND_MIXED`. Meaningless while
    /// `suppressed == 0`.
    kind: u8,
}

impl ClassBudget {
    const FRESH: Self = Self { recorded: 0, suppressed: 0, kind: 0 };
}

#[derive(Clone, Copy)]
struct DenialBucket {
    used: bool,
    tid: u32,
    /// Clock value at which the current window opened. One window for every
    /// class: the classes differ in budget, not in time.
    start: u64,
    /// Indexed by [`denial_class`].
    class: [ClassBudget; DENIAL_CLASSES],
}

/// The summaries one entry owes: at most one per class.
#[derive(Clone, Copy)]
struct Owed {
    items: [(u8, u32); DENIAL_CLASSES],
    n: usize,
}

impl Owed {
    const NONE: Self = Self { items: [(0, 0); DENIAL_CLASSES], n: 0 };

    fn push(&mut self, owed: (u8, u32)) {
        // At most one summary per class reaches one `Owed`: an entry is either
        // claimed (its evicted owner's counts) or expired (its own), never both
        // in one admit, so `n` stays within `DENIAL_CLASSES`.
        if self.n < DENIAL_CLASSES {
            self.items[self.n] = owed;
            self.n += 1;
        }
    }

    fn as_slice(&self) -> &[(u8, u32)] {
        &self.items[..self.n]
    }
}

impl DenialBucket {
    const FREE: Self = Self { used: false, tid: 0, start: 0, class: [ClassBudget::FRESH; DENIAL_CLASSES] };

    #[inline]
    fn expired(&self, now: u64, window: u64) -> bool {
        now.wrapping_sub(self.start) >= window
    }

    /// The summaries this entry owes, one per class that suppressed anything,
    /// in class order, and forget them.
    fn take_pending(&mut self) -> Owed {
        let mut owed = Owed::NONE;
        if !self.used {
            return owed;
        }
        for c in self.class.iter_mut() {
            if c.suppressed != 0 {
                owed.push((c.kind, c.suppressed));
                c.suppressed = 0;
            }
        }
        owed
    }
}

#[derive(Clone, Copy)]
struct DenialLimiter {
    now: fn() -> u64,
    window: u64,
    summary: fn(u8, u32),
}

static CAP_DENY_LIMITER: azos_sync::SpinLock<Option<DenialLimiter>> =
    azos_sync::SpinLock::new(None);

static DENIAL_TABLE: azos_sync::SpinLock<[DenialBucket; DENIAL_BUCKETS]> =
    azos_sync::SpinLock::new([DenialBucket::FREE; DENIAL_BUCKETS]);

/// Install the per-task bound on denial records. Called once at boot.
///
/// `now` is the clock a window is measured on and `window_ticks` its length in
/// that clock's units — the kernel passes `timebase::now` and
/// `timebase::TIMER_FREQ`, one second. `summary` writes one
/// `SAFETY_CAP_DENIED_SUPPRESSED` record, `kind_code` as its action code and
/// `count` as its detail.
pub fn set_cap_deny_limiter(
    now: fn() -> u64,
    window_ticks: u64,
    summary: fn(kind_code: u8, count: u32),
) {
    *CAP_DENY_LIMITER.lock() = Some(DenialLimiter { now, window: window_ticks, summary });
}

/// Uninstall the bound and forget every window. Host tests only: both are
/// process statics the next test would inherit.
#[cfg(test)]
pub fn __cap_deny_limiter_clear_for_tests() {
    *CAP_DENY_LIMITER.lock() = None;
    *DENIAL_TABLE.lock() = [DenialBucket::FREE; DENIAL_BUCKETS];
}

/// The entry whose window opened longest ago.
fn oldest_bucket(table: &[DenialBucket; DENIAL_BUCKETS], now: u64) -> usize {
    let mut best = 0;
    for (i, b) in table.iter().enumerate() {
        if now.wrapping_sub(b.start) > now.wrapping_sub(table[best].start) {
            best = i;
        }
    }
    best
}

/// May the calling task put one more denial record of `kind_code` into the
/// ring? The denial is counted either way.
///
/// The table lock is released before a summary is written, the rule every hook
/// in this file follows. A summary owed by the window this call closes is
/// written BEFORE the caller writes its own record, so the ring reads in the
/// order things happened.
pub(crate) fn admit_denial_record(kind_code: u8) -> bool {
    admit_denial_record_for(azos_sched::current_task_tid(), kind_code)
}

/// [`admit_denial_record`] for task `tid` rather than the running task.
pub(crate) fn admit_denial_record_for(tid: u32, kind_code: u8) -> bool {
    let lim = match *CAP_DENY_LIMITER.lock() {
        Some(l) => l,
        None => return true,
    };
    let now = (lim.now)();
    let class = denial_class(kind_code);
    let (admit, owed) = {
        let mut table = DENIAL_TABLE.lock();
        let (idx, mut owed) = match table.iter().position(|b| b.used && b.tid == tid) {
            Some(i) => (i, Owed::NONE),
            None => {
                let i = table
                    .iter()
                    .position(|b| !b.used)
                    .or_else(|| table.iter().position(|b| b.expired(now, lim.window)))
                    .unwrap_or_else(|| oldest_bucket(&table, now));
                let owed = table[i].take_pending();
                table[i] = DenialBucket { used: true, tid, start: now, ..DenialBucket::FREE };
                (i, owed)
            }
        };
        let b = &mut table[idx];
        if b.expired(now, lim.window) {
            // Merged, not assigned: an entry claimed just above holds its
            // evicted owner's counts in `owed` and has none of its own.
            let mine = b.take_pending();
            for &o in mine.as_slice() {
                owed.push(o);
            }
            b.start = now;
            for c in b.class.iter_mut() {
                c.recorded = 0;
            }
        }
        let c = &mut b.class[class];
        let admit = if c.recorded < DENIAL_RECORDS_PER_WINDOW {
            c.recorded += 1;
            true
        } else {
            c.kind = if c.suppressed == 0 || c.kind == kind_code { kind_code } else { DENIAL_KIND_MIXED };
            c.suppressed = c.suppressed.saturating_add(1);
            false
        };
        (admit, owed)
    };
    for &(kind, count) in owed.as_slice() {
        write_out(&lim, kind, count);
    }
    admit
}

/// One count a closed window held back, to the flight record and, as the same
/// count, to the decision log and the security chain.
fn write_out(lim: &DenialLimiter, kind: u8, count: u32) {
    (lim.summary)(kind, count);
    if !cfg!(feature = "cap-window-summary-unrecorded-canary") {
        azos_decision::report_window_suppressed(kind, count);
    }
}

/// Write out every count a closed window is still holding, and free the entries
/// whose windows are over.
///
/// For the flood that stops: its task makes no further denial to close the
/// window, so without this the count would wait for that task's next mistake,
/// possibly forever. The kernel calls it from `system_wdt_task` just before
/// `logger_flush`, so the summary reaches the disk on the same pass. A window
/// still open is left alone — its count is not final.
pub fn cap_denial_flush_pending() {
    let lim = match *CAP_DENY_LIMITER.lock() {
        Some(l) => l,
        None => return,
    };
    let now = (lim.now)();
    // One summary per class per entry at most: 64 entries x 3 classes x 8 bytes,
    // 1.5 KiB on the watchdog's stack.
    let mut owed = [(0u8, 0u32); DENIAL_BUCKETS * DENIAL_CLASSES];
    let mut n = 0;
    {
        let mut table = DENIAL_TABLE.lock();
        for b in table.iter_mut() {
            if b.used && b.expired(now, lim.window) {
                let mine = b.take_pending();
                for &o in mine.as_slice() {
                    owed[n] = o;
                    n += 1;
                }
                *b = DenialBucket::FREE;
            }
        }
    }
    for &(kind, count) in &owed[..n] {
        write_out(&lim, kind, count);
    }
}

/// Write out the counts `tid` is holding, whatever its window, and free its
/// entry. The kernel calls it from the task-exit hook: a task killed mid-flood
/// must not take its counts with it.
pub fn cap_denial_task_exit(tid: u32) {
    let lim = match *CAP_DENY_LIMITER.lock() {
        Some(l) => l,
        None => return,
    };
    let owed = {
        let mut table = DENIAL_TABLE.lock();
        let Some(bucket) = table.iter_mut().find(|b| b.used && b.tid == tid) else { return };
        let pending = bucket.take_pending();
        *bucket = DenialBucket::FREE;
        pending
    };
    for &(kind, count) in owed.as_slice() {
        write_out(&lim, kind, count);
    }
}

