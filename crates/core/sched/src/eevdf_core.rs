// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! EEVDF with no scheduler state. Virtual time advances `dt * 1024 / w`. Deadline is `v + r * 1024 / w`, renewed when `v` reaches it. Eligible when `v <= V`, the weighted mean of every entity on the queue, running one included. The pick is the eligible entity with the earliest deadline.
//! `dt`, `slice` and `tick` are monotonic-counter ticks, never scheduler ticks. `v` and `d` are that unit scaled by `1024 / w`. Sums are `i128`.
//! A sleeper keeps lag `V - v`, clamped to two slices or one tick ([`lag_limit`]), and wakes at `v = V - lag * (W + w) / W`. Membership stays the per-priority ready lists. `eevdf_tree` orders that membership by virtual deadline, each node carrying its subtree's minimum `v`.

/// Weight of nice level 0, the unit of virtual time.
pub const NICE_0_WEIGHT: u32 = 1024;

/// Linux's `sched_prio_to_weight`: nice -20 (index 0) to 19 (index 39),
/// 1.25 x per level, 1024 at nice 0.
pub const WEIGHTS: [u32; 40] = [
    88761, 71755, 56483, 46273, 36291, 29154, 23254, 18705, 14949, 11916, //
    9548, 7620, 6100, 4904, 3906, 3121, 2501, 1991, 1586, 1277, //
    1024, 820, 655, 526, 423, 335, 272, 215, 172, 137, //
    110, 87, 70, 56, 45, 36, 29, 23, 18, 15,
];

/// The weight of a nice level; outside -20..=19 the nearest end.
#[inline]
pub const fn weight_of_nice(nice: i32) -> u32 {
    let i = nice as i64 + 20;
    let i = if i < 0 {
        0
    } else if i > 39 {
        39
    } else {
        i
    };
    WEIGHTS[i as usize]
}

/// The weight of priority `prio` when `nice0` is the priority that weighs
/// [`NICE_0_WEIGHT`]: a lower priority number is a better (lower) nice.
#[inline]
pub const fn weight_of_prio(prio: u32, nice0: u32) -> u32 {
    weight_of_nice(prio as i32 - nice0 as i32)
}

/// Weight and slice of a task of `weight` that hinted `qos`: the hint picks the slice, so how soon the task is served, and never the
/// weight, so not how much CPU it gets. That needs a better priority, and a warrant. An unknown hint reads as none.
#[inline]
pub fn hinted(weight: u32, qos: u32, slices: &[u64]) -> (u32, u64) {
    (weight, slices.get(qos as usize).copied().unwrap_or(slices[0]))
}

/// One entity's numbers. `vruntime` and `deadline` are virtual time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ent {
    /// Share of the CPU against the other entities (> 0).
    pub weight: u32,
    /// The run it asks for before its deadline, in time units. A short slice
    /// is an early deadline (lower latency), not a bigger share.
    pub slice: u64,
    /// Virtual runtime: service received, scaled by `1024 / weight`.
    pub vruntime: i64,
    /// Virtual deadline: when the slice it asked for is due.
    pub deadline: i64,
}

impl Ent {
    /// An entity that has not run: `v = 0` and its first deadline one slice on.
    pub fn new(weight: u32, slice: u64) -> Self {
        let mut e = Self { weight, slice, vruntime: 0, deadline: 0 };
        e.deadline = vslice(&e);
        e
    }
}

/// Virtual time `dt` of real time costs an entity of `weight`.
/// `eevdf-weight-canary`: weight ignored, every entity pays the same.
#[inline]
pub fn vdelta(dt: u64, weight: u32) -> i64 {
    #[cfg(feature = "eevdf-weight-canary")]
    let weight = NICE_0_WEIGHT;
    let v = dt.saturating_mul(NICE_0_WEIGHT as u64) / weight.max(1) as u64;
    v.min(i64::MAX as u64) as i64
}

/// The virtual length of `e`'s slice (at least 1: a zero-length slice is a
/// deadline that is already due).
#[inline]
pub fn vslice(e: &Ent) -> i64 {
    vdelta(e.slice, e.weight).max(1)
}

/// How far a sleeper's lag may go either way, in virtual time: two slices or
/// one `tick`, whichever is longer (Linux's limit).
#[inline]
pub fn lag_limit(e: &Ent, tick: u64) -> i64 {
    vdelta(e.slice.saturating_mul(2).max(tick), e.weight).max(1)
}

/// Wait in timer counts when only the nice-0 runner and its nice-0 peer compete
/// and picks occur every `pick_period`. [`place_wake`] can put the peer two lag limits
/// ahead in virtual runtime. The first tick past that point picks the peer.
pub fn peer_wait_bound(slice: u64, placement_tick: u64, pick_period: u64) -> u64 {
    let lim = lag_limit(&Ent::new(NICE_0_WEIGHT, slice), placement_tick) as u64;
    lim.saturating_mul(2).saturating_add(pick_period)
}

/// One task's loop of the two-task smoke. `iterate` runs one unit of work and returns this task's
/// count afterwards (`None` aborts). Past `target` the loop goes on until the peer has advanced
/// or `now()` reaches `give_up`. Returns whether the peer was seen advancing, so a peer that
/// never runs is a failure and not a pass.
pub fn pace_until_peer(
    target: u64,
    give_up: u64,
    mut iterate: impl FnMut() -> Option<u64>,
    mut peer_advanced: impl FnMut() -> bool,
    mut now: impl FnMut() -> u64,
) -> bool {
    let mut saw = false;
    loop {
        let Some(count) = iterate() else { return saw };
        let seen = peer_advanced();
        saw |= seen;
        if count >= target && (seen || now() >= give_up) {
            return saw;
        }
    }
}

#[inline]
fn clamp_lag(lag: i64, limit: i64) -> i64 {
    // `eevdf-noclamp-canary`: a sleeper keeps whatever lag it left with.
    if cfg!(feature = "eevdf-noclamp-canary") {
        lag
    } else {
        lag.clamp(-limit, limit)
    }
}

/// `e` ran for `dt`: advance `v`, and renew the deadline if `v` reached it.
/// Returns whether the slice ended.
#[inline]
pub fn charge(e: &mut Ent, dt: u64) -> bool {
    e.vruntime = e.vruntime.saturating_add(vdelta(dt, e.weight));
    if e.vruntime >= e.deadline {
        e.deadline = e.vruntime.saturating_add(vslice(e));
        true
    } else {
        false
    }
}

/// Real time `e` can still run before its virtual runtime reaches its deadline: the slice it was picked for, less what it has used.
#[inline]
pub fn slice_left(e: &Ent) -> u64 {
    let v = e.deadline.saturating_sub(e.vruntime).max(1) as u64;
    (v.saturating_mul(e.weight.max(1) as u64) / NICE_0_WEIGHT as u64).max(1)
}

/// When the timer is to fire for the slice of a task that starts at `now` with `left` to run: only when another fair task is queued,
/// since a task alone has nobody to yield to and a timer would only wake an idle CPU for nothing. `u64::MAX`: no timer.
#[inline]
pub fn slice_end(now: u64, left: u64, contested: bool) -> u64 {
    if contested { now.saturating_add(left) } else { u64::MAX }
}

/// `e` gives up the CPU voluntarily: its deadline moves one slice on, so an
/// entity that is eligible and next in deadline order does not take the CPU
/// straight back.
#[inline]
pub fn yield_now(e: &mut Ent) {
    e.deadline = e.deadline.saturating_add(vslice(e));
}

/// The weighted mean of the `v` of a set of entities, kept as the anchor
/// `v0`, the total weight `W` and `S = sum w_i * (v_i - v0)`. Nothing is
/// divided until [`mean`](Self::mean): eligibility is the exact comparison
/// `S >= (v - v0) * W`.
#[derive(Clone, Copy, Debug)]
pub struct Avg {
    anchor: i64,
    w: u64,
    s: i128,
}

/// `|S|` past which the anchor moves to the mean: well inside the `i64` that
/// [`Avg::mean`] divides in.
const REBASE_AT: u128 = 1 << 62;

impl Avg {
    /// The empty set.
    pub const fn new() -> Self {
        Self { anchor: 0, w: 0, s: 0 }
    }

    /// Add `e` to the set.
    pub fn add(&mut self, e: &Ent) {
        if self.w == 0 {
            self.anchor = e.vruntime;
        }
        self.w += e.weight as u64;
        self.s += e.weight as i128 * (e.vruntime as i128 - self.anchor as i128);
        self.rebase();
    }

    /// Move the anchor to the mean once `S` has grown large. `V` keeps its
    /// value (`S` becomes the remainder of the division the mean takes), so
    /// a set that never empties, whose virtual time only advances, never
    /// pushes `S` past what [`mean`](Self::mean) divides in.
    fn rebase(&mut self) {
        if cfg!(feature = "eevdf-norebase-canary") || self.w == 0 || self.s.unsigned_abs() <= REBASE_AT {
            return;
        }
        let shift = self.s / self.w as i128;
        self.anchor = self.anchor.saturating_add(shift as i64);
        self.s -= shift * self.w as i128;
    }

    /// Take `e` out of the set: the exact inverse of [`add`](Self::add) for an
    /// `e` that was added with these numbers.
    pub fn remove(&mut self, e: &Ent) {
        self.w = self.w.saturating_sub(e.weight as u64);
        if self.w == 0 {
            self.s = 0;
        } else {
            self.s -= e.weight as i128 * (e.vruntime as i128 - self.anchor as i128);
            self.rebase();
        }
    }

    /// Do `self` and `other` hold the same set (the same weight and the same
    /// weighted sum, whatever anchor each was built on)?
    pub fn same_sums(&self, other: &Avg) -> bool {
        self.w == other.w
            && self.s + self.w as i128 * (self.anchor as i128 - other.anchor as i128) == other.s
    }

    /// Nothing in the set.
    pub fn is_empty(&self) -> bool {
        self.w == 0
    }

    /// `V`: the weighted mean (rounded toward the anchor); `None` for the
    /// empty set. The sum is divided as an `i64` (an `i128` divide is a
    /// library call): [`rebase`](Self::rebase) keeps it inside, the clamp
    /// only guards the bound.
    pub fn mean(&self) -> Option<i64> {
        if self.w == 0 {
            return None;
        }
        let s = self.s.clamp(i64::MIN as i128, i64::MAX as i128) as i64;
        Some(self.anchor.saturating_add(s / self.w.min(i64::MAX as u64) as i64))
    }

    /// Is `e` eligible (`v <= V`)? Everything is, in the empty set.
    pub fn eligible(&self, e: &Ent) -> bool {
        self.admits(e.vruntime)
    }

    /// Is virtual runtime `v` at or below the mean?
    /// `eevdf-eligible-canary`: everything is eligible, always.
    pub fn admits(&self, v: i64) -> bool {
        if cfg!(feature = "eevdf-eligible-canary") || self.w == 0 {
            return true;
        }
        self.s >= (v as i128 - self.anchor as i128) * self.w as i128
    }
}

impl Default for Avg {
    fn default() -> Self {
        Self::new()
    }
}

/// The mean over a set of entities.
pub fn avg_of(it: impl Iterator<Item = Ent>) -> Avg {
    let mut a = Avg::new();
    for e in it {
        a.add(&e);
    }
    a
}

/// `e` is leaving the queue (it blocks, or moves): the lag it keeps.
/// `others` is every entity that stays, the running one included.
pub fn lag_on_sleep(others: &Avg, e: &Ent, tick: u64) -> i64 {
    let mut with = *others;
    with.add(e);
    let v = with.mean().unwrap_or(e.vruntime);
    clamp_lag(v.saturating_sub(e.vruntime), lag_limit(e, tick))
}

/// `e` joins the queue `others` (every entity already there, the running one
/// included). `lag`: what [`lag_on_sleep`] stored; `None` for an entity that
/// left without it, which keeps its `v`, held within the lag limit of `V`.
/// Either way the deadline is one slice past the new `v`.
pub fn place_wake(others: &Avg, e: &mut Ent, lag: Option<i64>, tick: u64) {
    // `eevdf-nowake-canary`: the waker keeps the `v` it slept with.
    if !cfg!(feature = "eevdf-nowake-canary") {
        if let Some(v) = others.mean() {
            let lim = lag_limit(e, tick);
            e.vruntime = match lag {
                Some(l) => {
                    let l = clamp_lag(l, lim);
                    // l * (W + w) / W, as l + l * w / W: no product past i64
                    // (|l| is a few slices, w < 2^17).
                    let share = l.saturating_mul(e.weight as i64) / others.w.min(i64::MAX as u64) as i64;
                    v.saturating_sub(l).saturating_sub(share)
                }
                None => {
                    if cfg!(feature = "eevdf-noclamp-canary") {
                        e.vruntime
                    } else {
                        e.vruntime.clamp(v.saturating_sub(lim), v.saturating_add(lim))
                    }
                }
            };
        }
    }
    e.deadline = e.vruntime.saturating_add(vslice(e));
}

/// Does a task just queued, `cand`, take the CPU from the running `cur` now? `avg` is the mean over every entity on the CPU, both included.
/// `prot` is the virtual runtime up to which `cur` keeps the CPU it was picked for (its deadline then): once it is past that
/// point, or no longer eligible, the plain pick decides. A shorter slice in `cand` cancels the protection.
/// The tick and the wake of a task ask this one rule, on the same CPU or from another.
/// `fair-wake-preempt-canary`: never.
#[inline]
pub fn fair_wake_preempts(cur: &Ent, cand: &Ent, avg: &Avg, prot: i64) -> bool {
    if cfg!(feature = "fair-wake-preempt-canary") || !avg.eligible(cand) {
        return false;
    }
    if !avg.eligible(cur) {
        return true;
    }
    if cur.vruntime < prot && cand.slice >= cur.slice {
        return false;
    }
    cand.deadline < cur.deadline
}

/// What the pick ([`Tree::pick`](crate::eevdf_tree::Tree::pick)) decided.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Choice {
    /// Nothing is runnable.
    Empty,
    /// The running entity keeps the CPU.
    Cur,
    /// This queued entity takes it.
    Task(usize),
}

