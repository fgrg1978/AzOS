// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! TEO-like idle governor (Linux `teo`). Take the deepest state whose residency fits the next timer and whose exit latency fits the real-time slack (I3), then step shallower while recent wake-ups came early. History never picks a deeper state.
//!
//! Each bin keeps `hits` and `intercepts`. A wake-up decays every bin by 1/8 and adds [`STEP`] to one bin, so a counter stays below `8 × STEP + 8`. A CPU with real-time state ([`holds_real_time`]) stops at the first state that loses context ([`allowed`]). Leaving that state re-enters firmware, and no reservation budgeted the detour. State 0 is the shallow wait. I3 applies from state 1 up.

use crate::model::{IdleState, MAX_IDLE_STATES};

/// What one wake-up adds to its bin.
pub const STEP: u16 = 64;
/// A wake-up within `1/TIMER_SLOP_DIV` of the timer bound counts as the timer.
pub const TIMER_SLOP_DIV: u64 = 16;

/// Real-time state that limits how deep this CPU may sleep. `active`: a band task is running or queued, or a reservation is admitted. `bound_band`: band tasks pinned here, asleep included, because their timer wakes this CPU. `isolated`: `isolcpus`.
pub const fn holds_real_time(active: bool, bound_band: u32, isolated: bool) -> bool {
    active || bound_band != 0 || isolated
}

/// States this CPU may enter. With `rt_cpu`, that is the prefix ending before the first state that loses context, so the indices the arch idle seam uses stay the same.
pub fn allowed(states: &[IdleState], rt_cpu: bool) -> &[IdleState] {
    if !rt_cpu || cfg!(feature = "rt-powerdown-canary") {
        return states;
    }
    let n = states.iter().position(|s| s.loses_context).unwrap_or(states.len());
    &states[..n]
}

/// One CPU's wake-up history.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TeoCpu {
    /// Woken by the timer, per bin.
    pub hits: [u16; MAX_IDLE_STATES],
    /// Woken early, per bin.
    pub intercepts: [u16; MAX_IDLE_STATES],
}

impl TeoCpu {
    /// No history.
    pub const NEW: Self = Self { hits: [0; MAX_IDLE_STATES], intercepts: [0; MAX_IDLE_STATES] };
}

/// Why the choice is shallower than the timer bound allows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Limit {
    /// Nothing: the timer bound picked it.
    Timer,
    /// I3: a deeper state's exit latency exceeds the real-time slack.
    RtSlack,
    /// Early wake-ups dominate the history below the candidate.
    History,
}

/// Deepest state whose residency fits in `sleep_us`. Past state 0, the exit latency also has to fit in `rt_slack_us`. The bool is set when slack is what stopped the walk.
pub fn timer_candidate(states: &[IdleState], sleep_us: u64, rt_slack_us: u64) -> (usize, bool) {
    let mut c = 0;
    let mut by_slack = false;
    for (i, s) in states.iter().enumerate().skip(1) {
        if s.target_residency_us as u64 > sleep_us {
            break;
        }
        if s.exit_latency_us as u64 > rt_slack_us && !cfg!(feature = "i3-canary") {
            by_slack = true;
            break;
        }
        c = i;
    }
    (c, by_slack)
}

/// State index to enter, and what limited it. `sleep_us` is time until the next timer. `rt_slack_us` is time until the nearest real-time deadline, or `u64::MAX` when there is none.
pub fn select(states: &[IdleState], sleep_us: u64, rt_slack_us: u64, h: &TeoCpu) -> (usize, Limit) {
    let (mut c, by_slack) = timer_candidate(states, sleep_us, rt_slack_us);
    let mut limit = if by_slack { Limit::RtSlack } else { Limit::Timer };
    let n = states.len().min(MAX_IDLE_STATES);
    let total: u32 = (0..n).map(|i| h.hits[i] as u32 + h.intercepts[i] as u32).sum();
    while c > 0 {
        let early: u32 = (0..c).map(|i| h.intercepts[i] as u32).sum();
        if 2 * early > total {
            c -= 1;
            limit = Limit::History;
        } else {
            break;
        }
    }
    (c, limit)
}

/// Deepest state whose residency `us` reaches, or 0.
pub fn bin_of(states: &[IdleState], us: u64) -> usize {
    let mut b = 0;
    for (i, s) in states.iter().enumerate() {
        if (s.target_residency_us as u64) <= us {
            b = i;
        }
    }
    b.min(MAX_IDLE_STATES - 1)
}

/// Record one wake-up. Returns whether it counted as an early wake.
pub fn reflect(states: &[IdleState], h: &mut TeoCpu, slept_us: u64, sleep_us: u64) -> bool {
    for i in 0..MAX_IDLE_STATES {
        h.hits[i] -= h.hits[i] >> 3;
        h.intercepts[i] -= h.intercepts[i] >> 3;
    }
    let by_timer = slept_us.saturating_add(sleep_us / TIMER_SLOP_DIV) >= sleep_us;
    if by_timer {
        let b = bin_of(states, sleep_us);
        h.hits[b] = h.hits[b].saturating_add(STEP);
    } else {
        let b = bin_of(states, slept_us);
        h.intercepts[b] = h.intercepts[b].saturating_add(STEP);
    }
    !by_timer
}
