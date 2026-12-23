// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The arithmetic of the `sched` lanes, with no ABI in it so a host test can run it.

/// Most CPUs the lanes size their load for. The probe and the stacks are laid out for this many.
pub const MAX_CPUS: usize = 8;
/// Fair spinners per CPU under the measured thread: schbench keeps more runnable threads than CPUs.
pub const HOGS_PER_CPU: usize = 2;

/// CPUs the probe saw, from the bit mask of CPU ids its threads read. At least one: a probe that saw none ran on a CPU it could not name.
pub fn cpus_from_mask(mask: u64) -> usize {
    (mask.count_ones() as usize).clamp(1, MAX_CPUS)
}

pub fn hogs_for(cpus: usize) -> usize {
    cpus.min(MAX_CPUS) * HOGS_PER_CPU
}

/// The load is real only when at least one spinner per CPU advanced during the window.
pub fn load_ok(spinners_that_ran: usize, cpus: usize) -> bool {
    spinners_that_ran > 0 && spinners_that_ran >= cpus
}

/// Index of the `permille`-th sample of `n` sorted ones, nearest rank: the least sample with at least that share at or below it.
pub fn rank_index(n: usize, permille: usize) -> usize {
    (n * permille).div_ceil(1000).max(1) - 1
}

pub fn quantile(sorted: &[u64], permille: usize) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    sorted[rank_index(sorted.len(), permille).min(sorted.len() - 1)]
}

/// Messages one `hackbench` run moves: every sender writes `loops` to each receiver of its group.
pub fn hackbench_messages(groups: usize, per_side: usize, loops: usize) -> u64 {
    (groups * per_side * per_side * loops) as u64
}

/// Index of the pipe from sender `s` to receiver `r` of group `g`.
pub fn pipe_index(per_side: usize, g: usize, s: usize, r: usize) -> usize {
    (g * per_side + s) * per_side + r
}

/// How late a wake is against its deadline, ns. Early is not late.
pub fn late_ns(now: u64, deadline: u64) -> u64 {
    now.saturating_sub(deadline)
}

/// The deadline after the one just served at `now`: one period on, or re-based on `now` when a wake came more than a period late (the second value), so one stall is counted once.
pub fn next_deadline(deadline: u64, now: u64, period: u64) -> (u64, bool) {
    let next = deadline + period;
    if next <= now {
        (now + period, true)
    } else {
        (next, false)
    }
}
