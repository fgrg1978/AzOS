// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Real-time admission and budgets, and EDF + CBS arithmetic. No scheduler state in this file.
//! Units are monotonic-counter ticks (`timebase::now()`), never scheduler ticks.
//! Sums saturate. With `overflow-checks` on, an overflow panics in the timer interrupt.

/// Parts per million of one CPU. The cross-level rule and the boot check share this scale.
pub use azos_abi::rt_levels::PPM;

/// The most a task with budget `c` per period `t` releases in a window of `len` ticks: `c` for each release it can have in it.
#[inline]
pub fn envelope(c: u64, t: u64, len: u64) -> u64 {
    ((c as u128) * (len as u128).div_ceil(t.max(1) as u128)).min(u64::MAX as u128) as u64
}

/// A declared fixed-priority task: level (smaller is more urgent), budget and period in ticks. The deadline is the period.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FpDecl {
    pub level: u32,
    pub c: u64,
    pub t: u64,
}

/// An EDF reservation seen from the fixed-priority tasks below it: budget and period in ticks. A reservation outranks every level.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Interf {
    pub q: u64,
    pub t: u64,
}

/// Longest fixed-point walk of [`rta_response`]. A walk that has not settled is refused: fail closed. A set that needs more rounds
/// (many interferers whose periods are tiny against the deadline) is refused though it may be schedulable.
const RTA_ROUNDS: u32 = 512;

/// Response time, in ticks, of `fp[i]` beside the other declared tasks of its hart and the reservations `dl`, plus `blocking`: the
/// fixed point of `R = blocking + c + sum envelope(R + blocking)` over every reservation and every other task at the same or a more
/// urgent level (`blocking` also stands for their release jitter). `None` when it exceeds the task's period (its deadline) or does not settle.
pub fn rta_response(fp: &[FpDecl], i: usize, dl: &[Interf], blocking: u64) -> Option<u64> {
    rta_response_within(fp, i, dl, blocking, RTA_ROUNDS)
}

/// [`rta_response`] with at most `rounds` rounds of the walk.
pub fn rta_response_within(fp: &[FpDecl], i: usize, dl: &[Interf], blocking: u64, rounds: u32) -> Option<u64> {
    let me = fp.get(i)?;
    let mut r = blocking.saturating_add(me.c);
    for _ in 0..rounds {
        let mut next = blocking.saturating_add(me.c);
        for d in dl {
            next = next.saturating_add(envelope(d.q, d.t, r.saturating_add(blocking)));
        }
        for (j, o) in fp.iter().enumerate() {
            if j != i && o.level <= me.level {
                next = next.saturating_add(envelope(o.c, o.t, r.saturating_add(blocking)));
            }
        }
        if next > me.t {
            return None;
        }
        if next == r {
            return Some(r);
        }
        r = next;
    }
    None
}

/// Every declared task meets its period: the admission test. Canary `rt-fp-admit-canary`: always true.
pub fn rta_ok(fp: &[FpDecl], dl: &[Interf], blocking: u64) -> bool {
    cfg!(feature = "rt-fp-admit-canary") || (0..fp.len()).all(|i| rta_response(fp, i, dl, blocking).is_some())
}

/// How far a budget is ahead of its rate as its task leaves it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Lead {
    /// When its rate has caught up with what the task ran: the zero-lag time.
    pub until: u64,
    /// What the task ran in the period in progress, in ticks.
    pub ran: u64,
}

impl Lead {
    pub const NONE: Self = Self { until: 0, ran: 0 };
}

/// The enforced budget of one declared task: `c` ticks of run time in each period of `t` ticks, the periods tiling time from the
/// declaration. The budget is whole again at every period boundary; a task that runs more than `c` inside one period has
/// overrun. A task within it demands at most `c * ceil(L / t)` in `L` ticks, the staircase [`rta_response`] assumes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Budget {
    pub c: u64,
    pub t: u64,
    /// End of the period in progress.
    next: u64,
    /// Run time spent in it.
    used: u64,
    /// Where the run in progress began, `u64::MAX` when the task is off the CPU.
    since: u64,
}

impl Budget {
    pub const NONE: Self = Self { c: 0, t: 1, next: 0, used: 0, since: u64::MAX };

    pub const fn new(c: u64, t: u64, now: u64) -> Self {
        Self { c, t, next: now.saturating_add(t), used: 0, since: u64::MAX }
    }

    fn roll(&mut self, at: u64) {
        if at >= self.next {
            let k = (at - self.next) / self.t.max(1) + 1;
            self.next = self.next.saturating_add(k.saturating_mul(self.t));
            self.used = 0;
        }
    }

    /// The task starts running at `now`.
    pub fn start(&mut self, now: u64) {
        self.roll(now);
        self.since = now;
    }

    /// An interrupt came in the run in progress: its time is not the task's.
    pub fn interrupted(&mut self, left: &crate::irq_time::Left) {
        if self.since != u64::MAX {
            self.since = left.past(self.since);
        }
    }

    /// Book the run in progress up to `now`, which stays open. Whether the period holds more than `c` ticks of it.
    pub fn charge(&mut self, now: u64) -> bool {
        if self.since == u64::MAX || now <= self.since {
            return false;
        }
        let t = self.t.max(1);
        let mut over = false;
        let mut from = self.since;
        self.roll(from);
        if now >= self.next {
            self.used = self.used.saturating_add(self.next - from);
            over |= self.used > self.c;
            from = self.next;
            let k = (now - from) / t;
            over |= k > 0 && t > self.c;
            from = from.saturating_add(k.saturating_mul(t));
            self.next = from.saturating_add(t);
            self.used = 0;
        }
        self.used = self.used.saturating_add(now - from);
        self.since = now;
        over | (self.used > self.c)
    }

    /// The task stops running at `now`. Whether it overran.
    pub fn stop(&mut self, now: u64) -> bool {
        let over = self.charge(now);
        self.since = u64::MAX;
        over
    }

    /// What the task leaves at `now`, its run booked up to `now`. An overrun does not reach into the next period: [`latch_until`] answers it.
    pub fn lead(&self, now: u64) -> Lead {
        if now >= self.next {
            return Lead::NONE;
        }
        let ahead = (self.used as u128 * self.t as u128).div_ceil(self.c.max(1) as u128).min(self.t as u128) as u64;
        Lead { until: self.next.saturating_sub(self.t).saturating_add(ahead), ran: self.used }
    }

    /// Ticks the task may run on from `now`, the run booked up to `now`, before the period holds more than `c`: at least 1. Past
    /// the boundary the budget is whole again, so the instant never lies beyond the next period's.
    pub fn run_left(&self, now: u64) -> u64 {
        let to_empty = self.c.saturating_sub(self.used).saturating_add(1);
        let to_edge = self.next.saturating_sub(now);
        if to_empty <= to_edge {
            to_empty
        } else {
            to_edge.saturating_add(self.c).saturating_add(1)
        }
    }
}

/// Declared tasks whose budget ran over, by task index, waiting for the pick to demote them: an overrun found while another is
/// waiting is kept, and one task is held once.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DueSet<const N: usize> {
    ids: [usize; N],
    n: usize,
}

impl<const N: usize> DueSet<N> {
    pub const EMPTY: Self = Self { ids: [usize::MAX; N], n: 0 };

    /// Hold `idx` (a task index) for the pick. Whether it is held now: it was already, or there was room.
    pub fn mark(&mut self, idx: usize) -> bool {
        if self.ids[..self.n].contains(&idx) {
            return true;
        }
        if self.n == N {
            return false;
        }
        self.ids[self.n] = idx;
        self.n += 1;
        true
    }

    pub fn is_empty(&self) -> bool {
        self.n == 0
    }

    /// Every task held, in the order they overran; the set is empty after it.
    pub fn take(&mut self) -> ([usize; N], usize) {
        let out = (self.ids, self.n);
        *self = Self::EMPTY;
        out
    }
}

/// Take declared task `idx` back out of slot `slot_now` and the hart's ledger, once: false when the slot no longer holds `idx`
/// (an exit or a demotion got there first), and then nothing changes. Under the admission lock.
pub fn unbook_once(slot_now: usize, idx: usize, load: &mut HartLoad, ppm: u32) -> bool {
    if slot_now != idx && !cfg!(feature = "rt-unbook-unchecked-canary") {
        return false;
    }
    load.total_ppm = load.total_ppm.saturating_sub(ppm);
    load.band_ppm = load.band_ppm.saturating_sub(ppm);
    true
}

/// Worst case of admission: harts whose analysis one admission may try, and snapshots it may redo when another admission changed the
/// hart's load meanwhile, before it gives up.
pub const ADMIT_RACES: u32 = 4;

/// How many periods a demoted task waits before it may declare again.
pub const RELATCH_PERIODS: u64 = 16;

/// Counter value from which a task demoted at `now` may declare again.
pub const fn latch_until(now: u64, period_ticks: u64) -> u64 {
    now.saturating_add(period_ticks.saturating_mul(RELATCH_PERIODS))
}

/// The tick as an interferer of the declared tasks: `cost_us` of work every `1 / hz` seconds on a `freq` Hz counter.
pub fn tick_interferer(cost_us: u64, freq: u64, hz: u64) -> Interf {
    Interf { q: us_to_ticks(cost_us, freq), t: (freq / hz.max(1)).max(1) }
}

/// Room for the reservations of one hart plus the candidate and the tick.
pub const DL_ROOM: usize = 20;

/// What outranks every declared task of a hart: its reservations, the candidate reservation and the tick. Whatever does not fit
/// is not dropped: the caller sizes `resv` to `DL_ROOM - 2`.
pub fn dl_interferers(resv: &[Interf], extra: Option<Interf>, tick: Interf) -> ([Interf; DL_ROOM], usize) {
    let mut out = [Interf { q: 0, t: 1 }; DL_ROOM];
    let mut n = 0;
    for r in resv.iter().copied().chain(extra).chain(core::iter::once(tick)) {
        out[n] = r;
        n += 1;
    }
    (out, n)
}

/// One constant-bandwidth server on its task. `q == 0` stays FIFO inside the priority level.
/// Any other `q` is ordered by `deadline`, ahead of that level's FIFO tasks, and charged against `budget`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cbs {
    /// Runtime per period, in ticks.
    pub q: u64,
    pub t: u64,
    /// Relative deadline, in ticks. Always `<= t`.
    pub d: u64,
    /// Hard CBS throttles until the deadline (Linux `SCHED_DEADLINE`).
    /// Soft CBS postpones the deadline by one period, refills, and keeps competing.
    pub hard: bool,
    pub budget: u64,
    pub deadline: u64,
    /// Hard CBS ran out of budget. Ineligible until `deadline`.
    pub throttled: bool,
    /// Blocked since it last ran. The release rule runs at the next pick, on that pick's clock.
    pub release_due: bool,
    pub overruns: u32,
    pub cpu: u8,
    /// Density booked in the hart's ledger, in parts per million.
    pub density_ppm: u32,
    pub band: bool,
    /// Priority level recorded at admission. [`levels_check`] reads it.
    pub level: u32,
}

impl Cbs {
    pub const NONE: Self = Self {
        q: 0, t: 0, d: 0, hard: false, budget: 0, deadline: 0,
        throttled: false, release_due: false, overruns: 0, cpu: 0, density_ppm: 0,
        band: false, level: 0,
    };

    /// A reservation not released yet. Its first pick releases it.
    pub const fn new(q: u64, t: u64, d: u64, hard: bool, cpu: u8, density_ppm: u32) -> Self {
        Self {
            q, t, d, hard, budget: 0, deadline: 0,
            throttled: false, release_due: true, overruns: 0, cpu, density_ppm,
            band: false, level: 0,
        }
    }

    /// The server the kernels admit: always hard (canary `rt-soft-canary`: soft).
    pub const fn admitted(q: u64, t: u64, d: u64, cpu: u8, density_ppm: u32) -> Self {
        Self::new(q, t, d, !cfg!(feature = "rt-soft-canary"), cpu, density_ppm)
    }

    #[inline]
    pub const fn active(&self) -> bool {
        self.q != 0
    }

/// Keep `(budget, deadline)` when the deadline is still ahead and `budget / (deadline - now) <= q / d`. Otherwise `deadline = now + d` and the budget is full. Returns whether a new period started. The rate is `q / d`, not `q / t`. With `d < t`, replenishing at `now + d` would run above the booked density (Linux `dl_entity_overflow`).
    #[inline]
    pub fn release(&mut self, now: u64) -> bool {
        self.release_at_rate(now, self.d)
    }

    /// [`Cbs::release`] at rate `q / span`. `span = d` is the rule. `span = t` is the bandwidth test, kept for canary `rt-wake-rate-canary`.
    #[inline]
    pub fn release_at_rate(&mut self, now: u64, span: u64) -> bool {
        self.release_due = false;
        if self.throttled {
            // Still owes the rest of this period. Leave that to replenishment.
            return false;
        }
        let fresh = self.deadline <= now
            || (self.budget as u128) * (span as u128)
                > ((self.deadline - now) as u128) * (self.q as u128);
        if fresh {
            self.deadline = now.saturating_add(self.d);
            self.budget = self.q;
        }
        fresh
    }

    /// Subtract `ran` ticks of run time. `true` when the budget is now 0.
    #[inline]
    pub fn charge(&mut self, ran: u64) -> bool {
        self.budget = self.budget.saturating_sub(ran);
        self.budget == 0
    }

    /// `(ran_out, exhausted)`. `exhausted` is once per overrun.
    /// A throttled reservation is charged nothing, so a later tick, pick, or dispatch tail does not count it again.
    #[inline]
    pub fn charge_running(&mut self, ran: u64, now: u64) -> (bool, bool) {
        if self.throttled && !cfg!(feature = "cbs-recount-canary") {
            return (true, false);
        }
        let out = self.charge(ran);
        if out {
            self.exhaust(now);
        }
        (out, out)
    }

    /// Budget hit zero at `now`. Count the overrun, then throttle if hard or postpone if soft.
    #[inline]
    pub fn exhaust(&mut self, now: u64) {
        self.overruns = self.overruns.saturating_add(1);
        if self.hard {
            self.throttled = true;
            // Charged late, so the deadline is already past. Pull it up to `now`. The next pick replenishes.
            if self.deadline < now {
                self.deadline = now;
            }
        } else {
            self.deadline = self.deadline.saturating_add(self.t);
            self.budget = self.q;
        }
    }

    /// Throttled, and `deadline` has arrived. Refill, then step the deadline by `t`, or to `now + d` when that step is already past.
    #[inline]
    pub fn replenish_if_due(&mut self, now: u64) -> bool {
        if !self.throttled || now < self.deadline {
            return false;
        }
        self.throttled = false;
        self.deadline = self.deadline.saturating_add(self.t);
        if self.deadline <= now {
            self.deadline = now.saturating_add(self.d);
        }
        self.budget = self.q;
        true
    }

    /// What its task leaves, charged up to now: the deadline less the time the budget left is worth at rate `q / d` (Linux
    /// `task_non_contending`).
    pub fn lead(&self) -> Lead {
        let unused = (self.budget as u128 * self.d as u128 / self.q.max(1) as u128).min(u64::MAX as u128) as u64;
        Lead { until: self.deadline.saturating_sub(unused), ran: self.q.saturating_sub(self.budget) }
    }

    #[inline]
    pub const fn eligible(&self) -> bool {
        !self.throttled
    }
}

/// `(prio_a, deadline_a)` runs before `(prio_b, deadline_b)`. Smaller priority number, then earlier deadline. A tie keeps the incumbent.
#[inline]
pub const fn edf_before(prio_a: u32, deadline_a: u64, prio_b: u32, deadline_b: u64) -> bool {
    prio_a < prio_b || (prio_a == prio_b && deadline_a < deadline_b)
}

/// Competition rank of a reservation at `level`. With `classes` set the rank is 0, ahead of every RT level, and [`edf_before`] then orders by deadline alone. Canary `sched-dl-in-level` passes `classes` false and the rank is the level. Band accounting keeps the real level.
#[inline(always)]
pub const fn dl_rank(classes: bool, level: u32) -> u32 {
    if classes { 0 } else { level }
}

/// Whether the exempt loop at `level` runs before the best eligible reservation (`best_rank`, or `None` if there is none). Canary (`classes` false): only when its level is at least as urgent. Otherwise yes. Exempt loops are the stop class, above DL.
#[inline(always)]
pub const fn exempt_first(classes: bool, level: u32, best_rank: Option<u32>) -> bool {
    match best_rank {
        None => true,
        Some(r) => classes || level <= r,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StopPick {
    /// No exempt loop is in play. The DL, RT, or fair pick follows.
    Pass,
    /// The running exempt loop keeps the CPU.
    Keep,
    /// Dispatch the queued exempt loop, ahead of whatever is running.
    Take,
}

/// Exempt band loops (actuation, e-stop, watchdog) run above DL. `running` is the exempt level on the CPU. `queued` is the most urgent exempt level waiting. The more urgent level wins. A tie keeps the one that is running.
#[inline(always)]
pub const fn stop_pick(running: Option<u32>, queued: Option<u32>) -> StopPick {
    match (running, queued) {
        (Some(r), Some(q)) => if q < r { StopPick::Take } else { StopPick::Keep },
        (Some(_), None) => StopPick::Keep,
        (None, Some(_)) => StopPick::Take,
        (None, None) => StopPick::Pass,
    }
}

#[inline(always)]
pub const fn stop_preempts(cur_exempt: bool, queued_exempt: bool) -> bool {
    !cur_exempt && queued_exempt
}

/// Why a reservation was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// `q` or `t` is zero, or `q > d`, or `d > t`.
    Malformed,
    /// No hart the reservation may run on has room for its density.
    NoRoom,
    /// A hart has room, but not inside that hart's band cap.
    BandCap,
    /// The task already holds a reservation, or the per-hart set is full.
    Busy,
    /// The hart has room, but [`levels_check`] says a level could miss its deadline. Only [`LevelOrder::Fixed`] (canary `sched-dl-in-level`). Cross-level EDF does not return this.
    Levels,
    /// The deadline class is compiled out (`SCHED_CLASS_DL=n`).
    ClassOff,
    /// The domain `rt_time` row refuses a larger share (`Rule::EnvelopeRtTime`).
    Envelope,
    /// CPUs differ in core class (`SCHED_ASYM_CPUS`) and the reservation is not tied to one class. A budget belongs to one core type. It is not scaled, and it is not kept per type ([`single_class`]).
    CoreClass,
    /// The hart has room by density, but the response-time analysis ([`rta_ok`]) says a declared task or a reservation could miss its period.
    Unschedulable,
    /// It fits, but for the time threads that are gone ran ahead of their rate. Asked again within their period, it is admitted.
    RunAhead,
}

impl Refusal {
    /// `Invalid` when the request is malformed, `Busy` when it does not fit. Linux `sched_setattr` answers an over-subscribed `SCHED_DEADLINE` with `EBUSY`.
    pub const fn status(self) -> azos_abi::error::Status {
        use azos_abi::error::Status;
        match self {
            Refusal::Malformed => Status::Invalid,
            Refusal::NoRoom | Refusal::BandCap | Refusal::Busy | Refusal::Levels | Refusal::CoreClass | Refusal::Unschedulable
            | Refusal::RunAhead => {
                Status::Busy
            }
            // Policy answer from the domain row. The hart may still have room.
            Refusal::Envelope => Status::Denied,
            // This build has no deadline class. `SYS_SCHEDCTL` gives the same answer for a class compiled out.
            Refusal::ClassOff => Status::Unsupported,
        }
    }
    /// Reason number stored on the refusal record ([`refusal_numbers`]). 0 means no reason.
    pub const fn code(self) -> u8 {
        match self {
            Refusal::Malformed => 1,
            Refusal::NoRoom => 2,
            Refusal::BandCap => 3,
            Refusal::Busy => 4,
            Refusal::Levels => 5,
            Refusal::ClassOff => 6,
            Refusal::Envelope => 7,
            Refusal::CoreClass => 8,
            Refusal::Unschedulable => 9,
            Refusal::RunAhead => 10,
        }
    }
    pub const fn name(self) -> &'static str {
        match self {
            Refusal::Malformed => "malformed",
            Refusal::NoRoom => "no-room",
            Refusal::BandCap => "band-cap",
            Refusal::Busy => "busy",
            Refusal::Levels => "levels",
            Refusal::ClassOff => "class-off",
            Refusal::Envelope => "envelope",
            Refusal::CoreClass => "core-class",
            Refusal::Unschedulable => "unschedulable",
            Refusal::RunAhead => "run-ahead",
        }
    }
}

/// Whether a task that asked for itself (`itself`) is charged from now on as the one running on `me`: it runs on the hart that
/// booked it, and no switch will charge it, for it is already on the CPU.
pub const fn starts_here(itself: bool, booked_on: usize, me: usize) -> bool {
    itself && booked_on == me
}

/// Where CPUs differ in core class, the CPUs a reservation names are one class. `explicit` means the request, a pin, or the CPU it runs on. The default of every CPU does not qualify.
#[inline(never)]
pub fn single_class(explicit: bool, mask: u64, class_of: impl Fn(usize) -> u8) -> Result<(), Refusal> {
    if !explicit {
        return Err(Refusal::CoreClass);
    }
    // Empty mask: no online CPU was named. `Ok` here. Admission reports no room.
    if mask == 0 {
        return Ok(());
    }
    let first = class_of(mask.trailing_zeros() as usize);
    if (0..64).any(|c| mask >> c & 1 != 0 && class_of(c) != first) {
        return Err(Refusal::CoreClass);
    }
    Ok(())
}

/// Affinity a task is created with when its reservation names exactly one hart: that hart, so no other hart runs it before it is booked. An empty mask, or several harts, yields `-1` (any hart).
pub const fn sole_hart_pin(cpu_mask: u64) -> i8 {
    if cpu_mask.count_ones() == 1 { cpu_mask.trailing_zeros() as i8 } else { -1 }
}

/// Density, `ceil(q * PPM / min(d, t))`. Same rounding as the boot check, so the load is never under-stated.
#[inline]
pub fn density_ppm(q: u64, t: u64, d: u64) -> Result<u32, Refusal> {
    if q == 0 || t == 0 {
        return Err(Refusal::Malformed);
    }
    let d = if d == 0 { t } else { d };
    if d > t || q > d {
        return Err(Refusal::Malformed);
    }
    let v = ((q as u128) * (PPM as u128)).div_ceil(d as u128);
    Ok(v.min(PPM as u128) as u32)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct HartLoad {
    /// Sum of every reservation's density on this hart.
    pub total_ppm: u32,
    /// Sum of the density of band-task reservations on this hart.
    pub band_ppm: u32,
}

/// Largest share of a hart its reservations may sum to, in parts per million (`RT_DL_CAP_PCT`).
pub const DL_CAP_PPM: u64 =
    if cfg!(feature = "rt-dl-cap-canary") { PPM } else { azos_limits::RT_DL_CAP_PCT as u64 * (PPM / 100) };

/// Whether `density` still fits on `load`. A band task (`band`) must also stay within `band_limit_ppm`. Every reservation stays within [`DL_CAP_PPM`].
#[inline]
pub fn fits(load: HartLoad, density: u32, band: bool, band_limit_ppm: u32) -> Result<(), Refusal> {
    fits_cap(load, density, band, band_limit_ppm, DL_CAP_PPM)
}

/// [`fits`], with the total cap set to `cap_ppm`.
#[inline]
pub fn fits_cap(load: HartLoad, density: u32, band: bool, band_limit_ppm: u32, cap_ppm: u64) -> Result<(), Refusal> {
    let total = (load.total_ppm as u64) + (density as u64);
    if total > PPM {
        return Err(Refusal::NoRoom);
    }
    // Runs before the `cap_ppm` check. Over the band limit comes back as `BandCap`, the refusal the caller can act on, including when `cap_ppm` would also fail.
    if band && (load.band_ppm as u64) + (density as u64) > band_limit_ppm as u64 {
        return Err(Refusal::BandCap);
    }
    if total > cap_ppm {
        return Err(Refusal::NoRoom);
    }
    Ok(())
}

/// Largest density [`fits`] still accepts on `load`. For a band task, the band limit applies as well.
#[inline]
pub fn headroom(load: HartLoad, band: bool, band_limit_ppm: u32) -> u32 {
    headroom_cap(load, band, band_limit_ppm, DL_CAP_PPM)
}

/// [`headroom`], with the total cap set to `cap_ppm`.
#[inline]
pub fn headroom_cap(load: HartLoad, band: bool, band_limit_ppm: u32, cap_ppm: u64) -> u32 {
    let mut room = cap_ppm.saturating_sub(load.total_ppm as u64);
    if band {
        room = room.min((band_limit_ppm as u64).saturating_sub(load.band_ppm as u64));
    }
    room as u32
}

/// `ppm` of `window_us`, in microseconds, rounded down. A budget that long has density at most `ppm`. Saturated at `u32::MAX`.
#[inline]
pub fn ppm_of_us(ppm: u32, window_us: u64) -> u64 {
    ((ppm as u128 * window_us as u128) / PPM as u128).min(u32::MAX as u128) as u64
}

/// What the reservation asked for, in the names its refusal record uses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ask {
    pub runtime_us: u64,
    pub period_us: u64,
    /// Relative deadline; 0 = the period.
    pub deadline_us: u64,
    /// A band task. The band cap applies.
    pub band: bool,
}

/// `Rule::DeadlineAdmission` record. Word 0 is the budget asked, word 1 the period asked. Word 2 holds the best hart's remaining budget in the low 32 bits (saturated) and [`Refusal::code`] in bits 32..39. Headroom is [`headroom`] over `mask`, in microseconds via [`ppm_of_us`], rounded down.
#[inline]
pub fn refusal_numbers(why: Refusal, ask: Ask, loads: &[HartLoad], mask: u64, band_limit_ppm: u32) -> [u64; 3] {
    let mut best_ppm = 0u32;
    for (h, l) in loads.iter().enumerate().take(64) {
        if mask & (1u64 << h) == 0 {
            continue;
        }
        best_ppm = best_ppm.max(headroom(*l, ask.band, band_limit_ppm));
    }
    let window = if ask.deadline_us == 0 { ask.period_us } else { ask.deadline_us.min(ask.period_us) };
    [ask.runtime_us, ask.period_us, ppm_of_us(best_ppm, window) | (why.code() as u64) << 32]
}

/// First hart in `mask` (bit n = hart n) that fits. If none does: `BandCap` when a tried hart missed the band cap, otherwise `NoRoom`.
pub fn first_fit(loads: &[HartLoad], mask: u64, density: u32, band: bool, band_limit_ppm: u32)
    -> Result<usize, Refusal>
{
    first_fit_by(loads, mask, density, band, band_limit_ppm, |_| true)
}

/// [`first_fit`] plus `levels_ok(hart)` ([`levels_check`]). Density that fits at bad levels is skipped. That failure is [`Refusal::Levels`] when no hart accepts the reservation.
pub fn first_fit_by(loads: &[HartLoad], mask: u64, density: u32, band: bool, band_limit_ppm: u32,
    levels_ok: impl Fn(usize) -> bool) -> Result<usize, Refusal>
{
    let mask = if cfg!(feature = "rt-mask32-canary") { mask & u32::MAX as u64 } else { mask };
    let mut why = Refusal::NoRoom;
    for (h, l) in loads.iter().enumerate().take(64) {
        if mask & (1u64 << h) == 0 {
            continue;
        }
        match fits(*l, density, band, band_limit_ppm) {
            Ok(()) if levels_ok(h) => return Ok(h),
            Ok(()) => why = Refusal::Levels,
            Err(e) => {
                if e == Refusal::BandCap && why != Refusal::Levels {
                    why = e;
                }
            }
        }
    }
    Err(why)
}

/// [`levels_check`], [`Booked`], and [`LevelOrder`]. The same copy the topology's boot admission uses.
pub use azos_abi::rt_levels::{levels_check, Booked, LevelOrder};

/// Proxy for a blocked reservation holder (seL4 MCS). Follow `server_of` from `holder` at most `depth` hops to the first task that is not `blocked`, unless that task is `reserved`. `None` if the holder is runnable, the chain leaves calls, loops, or exceeds `depth`. Canary `rt-proxy-canary`: never a proxy.
pub fn proxy_chain(
    holder: usize,
    depth: usize,
    blocked: impl Fn(usize) -> bool,
    server_of: impl Fn(usize) -> Option<usize>,
    reserved: impl Fn(usize) -> bool,
) -> Option<usize> {
    if cfg!(feature = "rt-proxy-canary") || !blocked(holder) {
        return None;
    }
    let mut t = holder;
    for _ in 0..depth {
        let s = server_of(t)?;
        if s == holder {
            return None;
        }
        if !blocked(s) {
            return if reserved(s) { None } else { Some(s) };
        }
        t = s;
    }
    None
}

/// Does the chain of calls of `from` reach `server`: `server_of` names the server a task waits on, for at most `depth` hops? A chain
/// that comes back to `from` reaches nothing more.
pub fn waits_on(from: usize, server: usize, depth: usize, server_of: impl Fn(usize) -> Option<usize>) -> bool {
    let mut t = from;
    for _ in 0..depth {
        match server_of(t) {
            Some(s) if s == from => return false,
            Some(s) if s == server => return true,
            Some(s) => t = s,
            None => return false,
        }
    }
    false
}

/// Bandwidth inheritance for declared callers: of `donors` (slot, task, level) the most urgent that waits on `server` ([`waits_on`]).
/// Its budget pays for what `server` runs in the band, at its level. A more urgent waiter with no budget is no donor and changes
/// nothing here. `None`: nobody pays. Of two at one level the first. The chain of a donor that could not win is not walked: this runs
/// under the graph lock.
/// Mutants `band-lender-least-urgent` and `band-lender-no-chain` (any declared task pays).
pub fn band_lender(
    server: usize,
    depth: usize,
    donors: impl Iterator<Item = (usize, usize, u32)>,
    server_of: impl Fn(usize) -> Option<usize>,
) -> Option<(usize, usize, u32)> {
    let mut best: Option<(usize, usize, u32)> = None;
    for (slot, d, level) in donors {
        if best.is_none_or(|(_, _, b)| level < b) && waits_on(d, server, depth, &server_of) {
            best = Some((slot, d, level));
        }
    }
    best
}

/// Canary `ipc-budget-canary`: a server's per-call budget is never over (the donation is never stopped).
const CALL_BUDGET_ON: bool = !cfg!(feature = "ipc-budget-canary");

/// Ticks a proxy has spent on the call it is serving. The key is the handle's low 32 bits and shares this word with the tick count, so another hart cannot pair a key with a different call's total. Runs add up. The bound is per call.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct CallMeter(pub u64);

impl CallMeter {
    pub const NONE: CallMeter = CallMeter(0);

    /// Ticks already spent on the call keyed `key`. 0 when `self` holds a different call.
    pub const fn spent(self, key: u64) -> u64 {
        if self.0 >> 32 == key & 0xFFFF_FFFF { self.0 & 0xFFFF_FFFF } else { 0 }
    }

    pub const fn charge(self, key: u64, elapsed: u64) -> CallMeter {
        let total = self.spent(key).saturating_add(elapsed);
        let total = if total > 0xFFFF_FFFF { 0xFFFF_FFFF } else { total };
        CallMeter((key & 0xFFFF_FFFF) << 32 | total)
    }
}

/// Ticks one call may spend on its caller's reservation, from the server row's `call_budget_us`; 0 when it declares none.
pub fn turn_limit(call_budget_us: u64, freq: u64) -> u64 {
    if call_budget_us == 0 { 0 } else { us_to_ticks(call_budget_us, freq) }
}

/// Whether call `key` has used its server's `limit` ticks. 0 means no per-call budget. True at the limit, the instant enforcement arms for.
pub const fn call_over(m: CallMeter, key: u64, limit: u64) -> bool {
    CALL_BUDGET_ON && limit != 0 && m.spent(key) >= if limit > 0xFFFF_FFFF { 0xFFFF_FFFF } else { limit }
}

/// Ticks until the next enforcement instant: the lesser of `res_left` and the call budget left (`limit` 0 means none). At least 1, so the instant is never the one passing now.
pub const fn proxy_run_bound(res_left: u64, m: CallMeter, key: u64, limit: u64) -> u64 {
    let call_left = if limit == 0 || !CALL_BUDGET_ON { u64::MAX } else { limit.saturating_sub(m.spent(key)) };
    let b = if res_left < call_left { res_left } else { call_left };
    if b == 0 { 1 } else { b }
}

/// Microseconds to counter ticks at `freq` Hz. Rounded up, so a reservation is never shorter than declared. Saturates.
#[inline]
pub fn us_to_ticks(us: u64, freq: u64) -> u64 {
    ((us as u128) * (freq as u128)).div_ceil(1_000_000).min(u64::MAX as u128) as u64
}
