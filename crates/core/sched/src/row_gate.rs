// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Live instances of each topology row. A claim is a compare-exchange, so two harts cannot both take the last.
//! Row index + 1, as `TaskMem::row` stores it. Row 0 counts nothing.
//! The same word keeps how the row's instances ended, so a reader sees a count and its outcome together.

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};
#[cfg(any(test, feature = "personality-linux", feature = "personality-foreign"))]
use core::sync::atomic::AtomicU16;

const ROW_SLOTS: usize = azos_limits::MAX_TASKS;

static ROW_LIVE: [AtomicU32; ROW_SLOTS] = [const { AtomicU32::new(0) }; ROW_SLOTS];
/// An instance of the current run ended badly. Cleared when the run's last instance leaves.
const FAILED: u32 = 1 << 31;
/// A run of the row once ended with every instance in success. Kept for the boot.
const DONE: u32 = 1 << 30;
/// An instance of the row was started since boot.
const STARTED: u32 = 1 << 29;
const COUNT: u32 = STARTED - 1;

/// When an instance of the row was last started, 0 while none runs. A server that forks per client keeps its time.
static ROW_SINCE: [AtomicU64; ROW_SLOTS] = [const { AtomicU64::new(0) }; ROW_SLOTS];

/// Cap last claimed for the row. A fork has no topology to ask, so it reuses this.
#[cfg(any(test, feature = "personality-linux", feature = "personality-foreign"))]
static ROW_CAP: [AtomicU16; ROW_SLOTS] = [const { AtomicU16::new(0) }; ROW_SLOTS];

#[cfg(any(test, feature = "personality-linux", feature = "personality-foreign"))]
pub mod copies {
    use super::{AtomicU16, Ordering, ROW_SLOTS};

    static CHILDREN: [AtomicU16; ROW_SLOTS] = [const { AtomicU16::new(0) }; ROW_SLOTS];
    static CHILD_ROW: [AtomicU16; ROW_SLOTS] = [const { AtomicU16::new(0) }; ROW_SLOTS];

    /// A COW reservation until either setup fails or the held child takes it.
    pub struct Claim(u16);

    impl Claim {
        pub fn take(row: u16, limit: Option<u16>) -> Option<Self> {
            let Some(limit) = limit else { return Some(Self(0)) };
            let count = CHILDREN.get(usize::from(row.checked_sub(1)?))?;
            count.fetch_update(Ordering::AcqRel, Ordering::Relaxed, |n| (n < limit).then(|| n + 1)).ok()?;
            Some(Self(row))
        }

        pub fn install(mut self, slot: usize) {
            CHILD_ROW[slot].store(core::mem::take(&mut self.0), Ordering::Release);
        }
    }

    impl Drop for Claim {
        fn drop(&mut self) {
            if self.0 != 0 {
                CHILDREN[usize::from(self.0 - 1)].fetch_sub(1, Ordering::AcqRel);
            }
        }
    }

    /// The child exited or committed an exec into another row.
    pub fn release(slot: usize) {
        drop(Claim(CHILD_ROW[slot].swap(0, Ordering::AcqRel)));
    }
}

/// Which place of its row a spawn takes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Seat {
    /// One of the row's `instances`.
    Own,
    /// The successor of a live update, beside the instance it replaces. The boot admission counted its memory
    /// (`azos_topology::boot_admission::live_update_pages`). Only the kernel's supervisor asks for it.
    Successor,
}

/// Take one instance of `row` (index + 1) under `cap`. `true` for row 0. `false` when `cap` are already live.
pub fn row_claim(row: u16, cap: u16) -> bool {
    row_claim_seat(row, cap, Seat::Own)
}

/// [`row_claim`] for `seat`. At most one instance is ever past `cap`: with one there, another successor is refused.
pub fn row_claim_seat(row: u16, cap: u16, seat: Seat) -> bool {
    let most = u32::from(cap) + u32::from(seat == Seat::Successor);
    let i = row as usize;
    if i == 0 || i > ROW_SLOTS {
        return true;
    }
    let live = &ROW_LIVE[i - 1];
    let mut cur = live.load(Ordering::Relaxed);
    loop {
        if cur & COUNT >= most {
            return false;
        }
        match live.compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Relaxed) {
            Ok(_) => {
                #[cfg(any(test, feature = "personality-linux", feature = "personality-foreign"))]
                ROW_CAP[i - 1].store(cap, Ordering::Relaxed);
                return true;
            }
            Err(now) => cur = now,
        }
    }
}

/// Fork child of `row`, against the cap that count was claimed under. `false` when the row is full.
/// Canary `fork-row-instance-canary`: a fork child is never refused.
#[cfg(any(test, feature = "personality-linux", feature = "personality-foreign"))]
pub fn row_claim_for_fork(row: u16) -> bool {
    if cfg!(feature = "fork-row-instance-canary") {
        return true;
    }
    let i = row as usize;
    if i == 0 || i > ROW_SLOTS {
        return true;
    }
    row_claim(row, ROW_CAP[i - 1].load(Ordering::Relaxed))
}

#[cfg(any(test, feature = "personality-linux", feature = "personality-foreign"))]
pub fn row_cap(row: u16) -> u16 {
    ROW_CAP.get((row as usize).wrapping_sub(1)).map_or(0, |c| c.load(Ordering::Relaxed))
}

/// A claimed instance is about to run, at `now`. Before its first instruction, so a new run never shows the time of the
/// one before.
pub fn row_note_start(row: u16, now: u64) {
    let i = (row as usize).wrapping_sub(1);
    if let (Some(word), Some(since)) = (ROW_LIVE.get(i), ROW_SINCE.get(i)) {
        since.store(now.max(1), Ordering::Release);
        word.fetch_or(STARTED, Ordering::Release);
    }
}

/// Was an instance of `row` started since boot?
pub fn row_started(row: u16) -> bool {
    ROW_LIVE.get((row as usize).wrapping_sub(1)).is_some_and(|w| w.load(Ordering::Acquire) & STARTED != 0)
}

/// When the running instances of `row` last had one started. `None` when none runs; 0 for one still being made.
pub fn row_since(row: u16) -> Option<u64> {
    (row_live(row) != 0).then(|| ROW_SINCE[row as usize - 1].load(Ordering::Acquire))
}

/// Give one instance back with no verdict: a spawn that failed, or an exec into another row.
pub fn row_release(row: u16) {
    leave(row, None);
}

/// An instance of `row` ended; `ok` when it exited 0.
pub fn row_end(row: u16, ok: bool) {
    leave(row, Some(ok || cfg!(feature = "row-failure-done-canary")));
}

fn leave(row: u16, ok: Option<bool>) {
    let i = row as usize;
    if i == 0 || i > ROW_SLOTS {
        return;
    }
    // Before the count drops: from then on a successor may write its own time.
    if row_live(row) == 1 {
        ROW_SINCE[i - 1].store(0, Ordering::Release);
    }
    let _ = ROW_LIVE[i - 1].fetch_update(Ordering::AcqRel, Ordering::Relaxed, |v| {
        let left = (v & COUNT).checked_sub(1)?;
        let failed = v & FAILED != 0 || ok == Some(false);
        let done = left == 0 && !failed && ok == Some(true);
        Some(left | (v & (DONE | STARTED)) | if done { DONE } else { 0 } | if failed && left != 0 { FAILED } else { 0 })
    });
}

/// Has a run of `row` ended in success since boot? A later run does not take it back.
pub fn row_done(row: u16) -> bool {
    ROW_LIVE.get((row as usize).wrapping_sub(1)).is_some_and(|w| w.load(Ordering::Acquire) & DONE != 0)
}

pub fn row_live(row: u16) -> u32 {
    let i = row as usize;
    if i == 0 || i > ROW_SLOTS {
        return 0;
    }
    ROW_LIVE[i - 1].load(Ordering::Acquire) & COUNT
}

/// Hart from a one-bit `cpu_mask`, else `-1`. A withdrawn reservation leaves the old pin, so exec sets it again.
/// Canary `exec-pin-kept-canary`: every task is pinned to hart 0.
pub fn exec_pin(cpu_mask: Option<u64>) -> i8 {
    if cfg!(feature = "exec-pin-kept-canary") {
        return 0;
    }
    match cpu_mask {
        Some(m) if m.count_ones() == 1 => m.trailing_zeros() as i8,
        _ => -1,
    }
}
