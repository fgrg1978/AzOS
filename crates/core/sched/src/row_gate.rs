// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Live instances of each topology row. A claim is a compare-exchange, so two harts cannot both take the last.
//! Row index + 1, as `TaskMem::row` stores it. Row 0 counts nothing.

use core::sync::atomic::{AtomicU16, AtomicU32, Ordering};

const ROW_SLOTS: usize = azos_limits::MAX_TASKS;

static ROW_LIVE: [AtomicU32; ROW_SLOTS] = [const { AtomicU32::new(0) }; ROW_SLOTS];
/// Cap last claimed for the row. A fork has no topology to ask, so it reuses this.
static ROW_CAP: [AtomicU16; ROW_SLOTS] = [const { AtomicU16::new(0) }; ROW_SLOTS];

/// Take one instance of `row` (index + 1) under `cap`. `true` for row 0. `false` when `cap` are already live.
pub fn row_claim(row: u16, cap: u16) -> bool {
    let i = row as usize;
    if i == 0 || i > ROW_SLOTS {
        return true;
    }
    let live = &ROW_LIVE[i - 1];
    let mut cur = live.load(Ordering::Relaxed);
    loop {
        if cur >= cap as u32 {
            return false;
        }
        match live.compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Relaxed) {
            Ok(_) => {
                ROW_CAP[i - 1].store(cap, Ordering::Relaxed);
                return true;
            }
            Err(now) => cur = now,
        }
    }
}

/// Fork child of `row`, against the cap that count was claimed under. `false` when the row is full.
/// Canary `fork-row-instance-canary`: a fork child is never refused.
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

pub fn row_cap(row: u16) -> u16 {
    ROW_CAP.get((row as usize).wrapping_sub(1)).map_or(0, |c| c.load(Ordering::Relaxed))
}

pub fn row_release(row: u16) {
    let i = row as usize;
    if i == 0 || i > ROW_SLOTS {
        return;
    }
    let _ = ROW_LIVE[i - 1].fetch_update(Ordering::AcqRel, Ordering::Relaxed, |v| v.checked_sub(1));
}

pub fn row_live(row: u16) -> u32 {
    let i = row as usize;
    if i == 0 || i > ROW_SLOTS {
        return 0;
    }
    ROW_LIVE[i - 1].load(Ordering::Relaxed)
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
