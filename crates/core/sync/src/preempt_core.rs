// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Depth saturates. A wrap would re-enable preemption or disable it forever, and an atomic RMW is not overflow-checked.

#[inline(always)]
pub fn disable(depth: u32) -> u32 {
    depth.saturating_add(1)
}

/// Depth only. Read `need_resched` and `irqs_enabled` after this commits, or a tick in between is lost.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnableOutcome {
    StillDisabled,
    Enabled,
    /// Depth was already 0. Left at 0, not wrapped.
    Underflow,
}

#[inline(always)]
pub fn enable(depth: u32) -> (u32, EnableOutcome) {
    match depth {
        0 => (0, EnableOutcome::Underflow),
        1 => (0, EnableOutcome::Enabled),
        d => (d - 1, EnableOutcome::StillDisabled),
    }
}

/// Both inputs must be read after depth committed to 0. False leaves `need_resched` set.
#[inline(always)]
pub fn should_fire(need_resched: bool, irqs_enabled: bool) -> bool {
    need_resched && irqs_enabled
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TickDispatch {
    Switch,
    Defer,
}

/// `Defer` only skips the switch. Tick accounting still runs.
#[inline(always)]
pub fn tick_dispatch(depth: u32) -> TickDispatch {
    if depth > 0 { TickDispatch::Defer } else { TickDispatch::Switch }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VoluntaryAdmission {
    Proceed,
    RefuseAtomic,
}

/// A yield while a critical section is open must not switch. The holder is the task that can release the lock.
#[inline(always)]
pub fn voluntary_admission(depth: u32) -> VoluntaryAdmission {
    if depth > 0 { VoluntaryAdmission::RefuseAtomic } else { VoluntaryAdmission::Proceed }
}
