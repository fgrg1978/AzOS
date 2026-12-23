// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The per-CPU count of band tasks pinned to a CPU, which the idle governor reads. Each write that can move a slot in or out of it calls `band_reaccount`.

use super::*;

/// Real-time-band tasks pinned to each CPU. The idle governor reads it where it used to walk the pool.
static BOUND_BAND: bound_band::BoundBand = bound_band::BoundBand::new();

/// Where `BOUND_BAND` counts the slot: valid, not a zombie, in the band, pinned. `idx < MAX_TASKS`.
#[inline]
fn band_live(idx: usize) -> u16 {
    let (alive, t) = (TASK_VALID[idx].load(Ordering::Relaxed), task_ref(idx));
    let alive = alive && !matches!(t.state(), TaskState::Zombie | TaskState::Invalid);
    bound_band::home_of(t.affinity(), is_rt_priority(t.priority.load(Ordering::Relaxed)), alive)
}

/// After a write to the slot's affinity, priority, `Zombie` state or `TASK_VALID`. Never on a Running/Blocked flip.
pub(super) fn band_reaccount(idx: usize) {
    if idx >= MAX_TASKS {
        return;
    }
    if azos_limits::CANARY_RUNTIME
        && CANARY_BAND_DRIFT.load(Ordering::Relaxed)
        && BOUND_BAND.recorded(idx) != bound_band::NONE
    {
        return;
    }
    BOUND_BAND.account(idx, || band_live(idx));
}

/// Band tasks pinned to `cpu` that have not exited, asleep or not: their timer wake lands there.
pub fn bound_band_tasks(cpu: usize) -> u32 {
    BOUND_BAND.on(cpu)
}

/// Runtime canary `bound-band-drift`: a counted slot is never uncounted.
static CANARY_BAND_DRIFT: AtomicBool = AtomicBool::new(false);

pub fn canary_bound_band_drift() {
    CANARY_BAND_DRIFT.store(true, Ordering::Relaxed);
}

/// Slots where the count and a sweep of the pool disagree: a CPU's count against the slots whose fields put them there, and a slot's record against its fields. Zero when the pool is quiet.
#[cfg(any(feature = "ktest", feature = "ipc-census"))]
pub fn bound_band_drift() -> usize {
    let mut swept = [0u32; MAX_CPUS];
    let mut bad = 0;
    for idx in 0..MAX_TASKS {
        let live = band_live(idx);
        if live != BOUND_BAND.recorded(idx) {
            bad += 1;
        }
        if let Some(n) = swept.get_mut(live as usize) {
            *n += 1;
        }
    }
    bad + (0..MAX_CPUS).filter(|&c| BOUND_BAND.on(c) != swept[c]).count()
}
