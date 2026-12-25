// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Odd while the CPU is in the kernel, even in user or idle. A counter that moved since the snapshot has passed a quiescent state.

/// Not waited for: the CPU was quiescent, offline, or is the waiter's own. No counter reaches it.
pub const DONE: u64 = u64::MAX;

#[inline(always)]
pub const fn quiescent(v: u64) -> bool {
    v & 1 == 0
}

/// `None` if the CPU was already in the kernel.
#[inline(always)]
pub const fn enter(v: u64) -> Option<u64> {
    if quiescent(v) { Some(v.wrapping_add(1)) } else { None }
}

/// `None` if the CPU was already quiescent.
#[inline(always)]
pub const fn leave(v: u64) -> Option<u64> {
    if quiescent(v) { None } else { Some(v.wrapping_add(1)) }
}

/// +2 stays odd. An even counter, which a switch should not see, becomes odd.
#[inline(always)]
pub const fn switch(v: u64) -> u64 {
    if quiescent(v) { v.wrapping_add(1) } else { v.wrapping_add(2) }
}

/// [`DONE`] when already quiescent. Nothing unpublished before now can still be held there.
#[inline(always)]
pub const fn snapshot(v: u64) -> u64 {
    if quiescent(v) { DONE } else { v }
}

#[inline(always)]
pub const fn passed(snap: u64, now: u64) -> bool {
    snap == DONE || now != snap
}

#[inline(always)]
pub const fn stalled(start_ms: u64, now_ms: u64, timeout_ms: u64) -> bool {
    now_ms.wrapping_sub(start_ms) > timeout_ms
}

/// Bit `c` is scheduler CPU `c`, not the hart id. A non-zero boot hart and sparse hart ids do not match. Past the mask width is absent.
pub const fn cpu_in_mask(mask: usize, cpu: usize) -> bool {
    cpu < usize::BITS as usize && mask >> cpu & 1 != 0
}

pub fn callback_cpu(n: usize, nocbs: usize, possible: impl Fn(usize) -> bool) -> Option<usize> {
    (0..n.min(usize::BITS as usize)).find(|&c| possible(c) && nocbs & (1 << c) == 0)
}

/// What a boot does when its real-time CPUs name every possible CPU (Kconfig SCHED_ALL_RT_*).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum AllRt {
    Refuse,
    Watch,
    Warn,
}

impl AllRt {
    pub const fn of_kconfig(refuse: bool, watch: bool) -> Self {
        if refuse {
            AllRt::Refuse
        } else if watch {
            AllRt::Watch
        } else {
            AllRt::Warn
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum AllRtPlan {
    /// The lowest possible CPU outside the real-time set: nothing to decide.
    Outside(usize),
    /// `Refuse`: this CPU leaves the real-time set.
    Kept(usize),
    /// `Watch`: the thermal task runs on this real-time CPU with a budget.
    Watch(usize),
    /// `Warn`, or no possible CPU at all: the kernel tasks that need a CPU outside say so.
    Warn,
}

pub fn all_rt_plan(policy: AllRt, n: usize, rt: usize, possible: impl Fn(usize) -> bool) -> AllRtPlan {
    if let Some(c) = callback_cpu(n, rt, &possible) {
        return AllRtPlan::Outside(c);
    }
    let Some(lowest) = (0..n.min(usize::BITS as usize)).find(|&c| possible(c)) else {
        return AllRtPlan::Warn;
    };
    match policy {
        AllRt::Refuse => AllRtPlan::Kept(lowest),
        AllRt::Watch => AllRtPlan::Watch(lowest),
        AllRt::Warn => AllRtPlan::Warn,
    }
}

/// `(cpu, inside_rt)`. No CPU outside `nocbs` yields `(0, true)`, recorded as `Rule::RcuCallbackCpu`.
pub fn callback_placement(n: usize, nocbs: usize, possible: impl Fn(usize) -> bool) -> (usize, bool) {
    match callback_cpu(n, nocbs, possible) {
        Some(c) => (c, false),
        None => (0, true),
    }
}

/// `extra` plus, when `from_cluster`, the first `cluster` CPUs, cut so one of `nr_cpus` stays outside.
pub const fn rt_mask(cluster: usize, extra: usize, from_cluster: bool, nr_cpus: usize) -> usize {
    if !from_cluster || nr_cpus < 2 {
        return extra;
    }
    let n = if cluster < nr_cpus - 1 { cluster } else { nr_cpus - 1 };
    let bits = if n >= usize::BITS as usize { usize::MAX } else { (1usize << n) - 1 };
    bits | extra
}

pub const fn rt_set(build: usize, isolated: u64) -> usize {
    build | isolated as usize
}
