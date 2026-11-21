// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Real-time band budget and EDF + CBS arithmetic, with no scheduler state.
//!
//! Units are monotonic-counter ticks (`timebase::now()`), never scheduler
//! ticks. Every sum saturates: an overflow here panics inside the timer
//! interrupt under `overflow-checks`.

/// One CPU, in parts per million. The cross-level rule and the boot check share this scale.
pub use azos_abi::rt_levels::PPM;

/// Per-hart RT-band server: in each `window` the band (priorities below
/// `RT_PRIORITY_THRESHOLD`) may run at most `cap` ticks while a non-band task
/// is ready. Work-conserving: with nothing else ready the band keeps the hart
/// and the overshoot is charged.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Band {
    pub win_start: u64,
    pub used: u64,
    /// Dispatch stamp of the band task running now; 0 = no band task runs.
    pub since: u64,
    /// `used` reached the cap: while a non-band task is ready, the band waits for the next window.
    pub exhausted: bool,
}

impl Band {
    /// A hart whose band has not run yet. The first charge opens a window.
    pub const NEW: Self = Self { win_start: 0, used: 0, since: 0, exhausted: false };

    /// Open a window at `now` if the current one has ended. Returns whether it did.
    #[inline]
    pub fn roll(&mut self, now: u64, window: u64) -> bool {
        if now.saturating_sub(self.win_start) >= window {
            self.win_start = now;
            self.used = 0;
            self.exhausted = false;
            true
        } else {
            false
        }
    }

    /// Charge the running band task up to `now` (and keep it running).
    #[inline]
    pub fn charge(&mut self, now: u64, window: u64, cap: u64) {
        if self.since != 0 {
            let ran = now.saturating_sub(self.since);
            // A window that ended while the task ran starts afresh: the time is
            // charged to the window it is observed in, never to one already over.
            self.roll(now, window);
            self.used = self.used.saturating_add(ran);
            self.since = now.max(1);
        } else {
            self.roll(now, window);
        }
        if self.used >= cap {
            self.exhausted = true;
        }
    }

    #[inline]
    pub fn start(&mut self, now: u64) {
        self.since = now.max(1);
    }

    /// The running band task stops at `now`: charge it.
    #[inline]
    pub fn stop(&mut self, now: u64, window: u64, cap: u64) {
        self.charge(now, window, cap);
        self.since = 0;
    }

    /// The instant the running band would reach the cap, if it keeps running.
    #[inline]
    pub fn exhaust_at(&self, now: u64, cap: u64) -> u64 {
        now.saturating_add(cap.saturating_sub(self.used))
    }

    #[inline]
    pub fn window_end(&self, window: u64) -> u64 {
        self.win_start.saturating_add(window)
    }
}

/// Skip a ready task of priority `prio` while the band is throttled?
/// Band tasks are, except safety loops exempt from the cap.
#[inline]
pub const fn band_throttled(prio: u32, threshold: u32, exempt: bool, skip_band: bool) -> bool {
    skip_band && prio < threshold && !exempt
}

/// Charge a running task of priority `prio` to the band? Exempt safety loops are outside the cap.
#[inline]
pub const fn band_charged(prio: u32, threshold: u32, exempt: bool) -> bool {
    prio < threshold && !exempt
}

/// Is a band task outside the window? An exempt safety loop is, and so is an
/// admitted band reservation (its CBS polices it). Canary `band-resv-canary`:
/// the window polices it too.
#[inline]
pub const fn band_window_free(exempt: bool, band_reserved: bool) -> bool {
    exempt || (band_reserved && !cfg!(feature = "band-resv-canary"))
}

/// Most a reservation runs in one `window`: its density's share plus budget carried in from the period straddling the start.
#[inline]
pub const fn resv_window_ticks(window: u64, density_ppm: u32, q: u64) -> u64 {
    let share = (window as u128) * (density_ppm as u128) / (PPM as u128);
    let share = if share > u64::MAX as u128 { u64::MAX } else { share as u64 };
    share.saturating_add(q)
}

/// Unreserved-band budget: the cap less `booked` ([`resv_window_ticks`] of the
/// hart's band reservations), so both leave the non-band share. Canary
/// `band-cap-share-canary`: the cap.
#[inline]
pub const fn band_cap_unreserved(cap: u64, booked: u64) -> u64 {
    if cap == u64::MAX || cfg!(feature = "band-cap-share-canary") {
        cap
    } else {
        cap.saturating_sub(booked)
    }
}

/// `window × pct / 100` ticks of band run time per window. `pct >= 100` is no cap.
#[inline]
pub const fn band_cap_ticks(window: u64, pct: u32) -> u64 {
    if pct >= 100 {
        u64::MAX
    } else {
        ((window as u128) * (pct as u128) / 100) as u64
    }
}

/// One constant-bandwidth-server reservation, carried by its task.
///
/// `q == 0` is no reservation: FIFO in its priority level. Otherwise ordered
/// by `deadline` among the level's reservation tasks, ahead of its FIFO tasks,
/// and charged against `budget`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cbs {
    /// Runtime per period (ticks).
    pub q: u64,
    /// Period (ticks).
    pub t: u64,
    /// Relative deadline (ticks), `<= t`.
    pub d: u64,
    /// Hard CBS throttles until the deadline (Linux `SCHED_DEADLINE`). Soft CBS postpones the deadline by one period, refills, and keeps competing.
    pub hard: bool,
    pub budget: u64,
    pub deadline: u64,
    /// Hard CBS ran out: not eligible until `deadline`.
    pub throttled: bool,
    /// Blocked since it last ran: the release rule runs at the next pick, on that pick's clock.
    pub release_due: bool,
    pub overruns: u32,
    pub cpu: u8,
    /// Density booked in the hart's ledger, parts per million.
    pub density_ppm: u32,
    pub band: bool,
    /// Priority level admission booked it at. [`levels_check`] reads it.
    pub level: u32,
}

impl Cbs {
    pub const NONE: Self = Self {
        q: 0, t: 0, d: 0, hard: false, budget: 0, deadline: 0,
        throttled: false, release_due: false, overruns: 0, cpu: 0, density_ppm: 0,
        band: false, level: 0,
    };

    /// A reservation that has not been released yet (its first pick releases it).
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

    /// CBS release (Abeni & Buttazzo) at `now`: keep `(budget, deadline)` only
    /// when the deadline is ahead and `budget / (deadline - now) <= q / d`;
    /// otherwise `deadline = now + d` and a full budget. Returns whether a new
    /// period started. The rate is `q / d`, not `q / t`: the new deadline is
    /// `now + d`, so `q / t` lets a server with `d < t` run above the density
    /// admission booked (Linux `dl_entity_overflow` does the same).
    #[inline]
    pub fn release(&mut self, now: u64) -> bool {
        self.release_at_rate(now, self.d)
    }

    /// [`Cbs::release`] at rate `q / span`. `span = d` is the rule; `span = t`
    /// is the bandwidth test, kept for canary `rt-wake-rate-canary`.
    #[inline]
    pub fn release_at_rate(&mut self, now: u64, span: u64) -> bool {
        self.release_due = false;
        if self.throttled {
            // Still owes the rest of its period: replenishment decides.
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

    /// Charge `ran` ticks of run time. Returns whether the budget is now 0.
    #[inline]
    pub fn charge(&mut self, ran: u64) -> bool {
        self.budget = self.budget.saturating_sub(ran);
        self.budget == 0
    }

    /// Charge `ran` ticks up to `now` and exhaust if the budget ran out.
    /// `(ran_out, exhausted)`: `exhausted` is once per overrun. A throttled
    /// reservation is charged nothing, so later points (tick, pick, dispatch
    /// tail) do not count it again.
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

    /// Budget ran out at `now`: count the overrun, then throttle (hard) or postpone (soft).
    #[inline]
    pub fn exhaust(&mut self, now: u64) {
        self.overruns = self.overruns.saturating_add(1);
        if self.hard {
            self.throttled = true;
            // A deadline already past (charged late) replenishes at the next pick.
            if self.deadline < now {
                self.deadline = now;
            }
        } else {
            self.deadline = self.deadline.saturating_add(self.t);
            self.budget = self.q;
        }
    }

    /// Deadline of a throttled reservation has come: refill and step to the next
    /// period (`deadline += t`, or `now + d` if that is already past).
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

    /// Eligible to be picked: a reservation that is not throttled.
    #[inline]
    pub const fn eligible(&self) -> bool {
        !self.throttled
    }
}

/// EDF inside one level: true when `(prio_a, deadline_a)` runs before
/// `(prio_b, deadline_b)`. Lower priority number, then earlier deadline; ties keep the incumbent.
#[inline]
pub const fn edf_before(prio_a: u32, deadline_a: u64, prio_b: u32, deadline_b: u64) -> bool {
    prio_a < prio_b || (prio_a == prio_b && deadline_a < deadline_b)
}

/// Rank a reservation at `level` competes with. `classes` (false only under
/// the `sched-dl-in-level` canary): 0, so it runs before every RT level
/// (DL > RT) and [`edf_before`] orders by deadline alone. Otherwise its
/// level. Ordering only: band accounting keeps the real level.
#[inline(always)]
pub const fn dl_rank(classes: bool, level: u32) -> u32 {
    if classes { 0 } else { level }
}

/// While the band is skipped, may the exempt loop at `level` run before the
/// best eligible reservation (`best_rank`, `None` if none)? Canary (`classes`
/// false): when its level is at least as urgent. Otherwise always: exempt
/// loops are the stop class, above DL.
#[inline(always)]
pub const fn exempt_first(classes: bool, level: u32, best_rank: Option<u32>) -> bool {
    match best_rank {
        None => true,
        Some(r) => classes || level <= r,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StopPick {
    /// No exempt loop is involved: the DL / RT / fair pick follows.
    Pass,
    /// The running exempt loop keeps the CPU.
    Keep,
    /// Dispatch the queued exempt loop, past any running task.
    Take,
}

/// Stop-class step. Exempt band loops (`exempt_from_band_cap`: actuation,
/// e-stop, watchdog) run above DL. `running` is the running task's level if
/// it is an exempt loop; `queued` is the most urgent queued exempt level.
/// The more urgent level wins; a tie keeps the running one.
#[inline(always)]
pub const fn stop_pick(running: Option<u32>, queued: Option<u32>) -> StopPick {
    match (running, queued) {
        (Some(r), Some(q)) => if q < r { StopPick::Take } else { StopPick::Keep },
        (Some(_), None) => StopPick::Keep,
        (None, Some(_)) => StopPick::Take,
        (None, None) => StopPick::Pass,
    }
}

/// Does a queued exempt loop preempt the running task (`cur_exempt`: it is one)?
#[inline(always)]
pub const fn stop_preempts(cur_exempt: bool, queued_exempt: bool) -> bool {
    !cur_exempt && queued_exempt
}

/// Why a reservation was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// `q`, `t` zero, `q > d` or `d > t`.
    Malformed,
    /// No hart the reservation may run on has room for its density.
    NoRoom,
    /// Room on a hart, but not inside that hart's band cap.
    BandCap,
    /// The task already holds a reservation, or the per-hart set is full.
    Busy,
    /// The hart has room, but reservations at different levels could miss a
    /// deadline ([`levels_check`]). Only under [`LevelOrder::Fixed`] (canary
    /// `sched-dl-in-level`); under cross-level EDF, never.
    Levels,
    /// The deadline class is compiled out (`SCHED_CLASS_DL=n`).
    ClassOff,
    /// The Domain `rt_time` row refuses a larger share (`Rule::EnvelopeRtTime`).
    Envelope,
    /// CPUs differ in core class (`SCHED_ASYM_CPUS`) and the reservation is not
    /// tied to one class. A budget is one core type, neither scaled nor kept per type ([`single_class`]).
    CoreClass,
}

impl Refusal {
    /// Status a syscall answers: `Invalid` if malformed, `Busy` if it does not fit
    /// (Linux `sched_setattr` answers an over-subscribed `SCHED_DEADLINE` with `EBUSY`).
    pub const fn status(self) -> azos_abi::error::Status {
        use azos_abi::error::Status;
        match self {
            Refusal::Malformed => Status::Invalid,
            Refusal::NoRoom | Refusal::BandCap | Refusal::Busy | Refusal::Levels | Refusal::CoreClass => Status::Busy,
            // The Domain's row, not the machine, says no.
            Refusal::Envelope => Status::Denied,
            // No deadline class in this build: what `SYS_SCHEDCTL` answers for a class compiled out.
            Refusal::ClassOff => Status::Unsupported,
        }
    }
    /// Reason number for the refusal record ([`refusal_numbers`]). 0 is no reason.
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
        }
    }
    /// Name used on the refusal line.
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
        }
    }
}

/// Where CPUs differ in core class, the CPUs a reservation names (`explicit`:
/// the request, a pin, or where it runs, not the default of every CPU) are one class.
#[inline(never)]
pub fn single_class(explicit: bool, mask: u64, class_of: impl Fn(usize) -> u8) -> Result<(), Refusal> {
    if !explicit {
        return Err(Refusal::CoreClass);
    }
    // No online CPU named: not a question of class, admission finds no room.
    if mask == 0 {
        return Ok(());
    }
    let first = class_of(mask.trailing_zeros() as usize);
    if (0..64).any(|c| mask >> c & 1 != 0 && class_of(c) != first) {
        return Err(Refusal::CoreClass);
    }
    Ok(())
}

/// `ceil(q * PPM / min(d, t))`, the density. Same rounding as the boot check: never under-stated.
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
    /// Summed density of every reservation on the hart.
    pub total_ppm: u32,
    /// Summed density of the reservations of band tasks.
    pub band_ppm: u32,
}

/// Share of a hart its reservations may sum to, parts per million (`RT_DL_CAP_PCT`).
pub const DL_CAP_PPM: u64 =
    if cfg!(feature = "rt-dl-cap-canary") { PPM } else { azos_limits::RT_DL_CAP_PCT as u64 * (PPM / 100) };

/// Can `density` (a band task's when `band`) be added to `load`? The band is
/// limited to `band_limit_ppm` and every reservation to [`DL_CAP_PPM`].
#[inline]
pub fn fits(load: HartLoad, density: u32, band: bool, band_limit_ppm: u32) -> Result<(), Refusal> {
    fits_cap(load, density, band, band_limit_ppm, DL_CAP_PPM)
}

/// [`fits`] with the total capped at `cap_ppm`.
#[inline]
pub fn fits_cap(load: HartLoad, density: u32, band: bool, band_limit_ppm: u32, cap_ppm: u64) -> Result<(), Refusal> {
    let total = (load.total_ppm as u64) + (density as u64);
    if total > PPM {
        return Err(Refusal::NoRoom);
    }
    // Before the total cap: a band request over either limit is `BandCap`, the refusal its caller can act on.
    if band && (load.band_ppm as u64) + (density as u64) > band_limit_ppm as u64 {
        return Err(Refusal::BandCap);
    }
    if total > cap_ppm {
        return Err(Refusal::NoRoom);
    }
    Ok(())
}

/// Largest density [`fits`] still accepts on `load` (a band task's when `band`).
#[inline]
pub fn headroom(load: HartLoad, band: bool, band_limit_ppm: u32) -> u32 {
    headroom_cap(load, band, band_limit_ppm, DL_CAP_PPM)
}

/// [`headroom`] with the total capped at `cap_ppm`.
#[inline]
pub fn headroom_cap(load: HartLoad, band: bool, band_limit_ppm: u32, cap_ppm: u64) -> u32 {
    let mut room = cap_ppm.saturating_sub(load.total_ppm as u64);
    if band {
        room = room.min((band_limit_ppm as u64).saturating_sub(load.band_ppm as u64));
    }
    room as u32
}

/// `ppm` of `window_us`, in microseconds, rounded down, so a budget that long
/// has density at most `ppm`. Saturated to `u32::MAX`.
#[inline]
pub fn ppm_of_us(ppm: u32, window_us: u64) -> u64 {
    ((ppm as u128 * window_us as u128) / PPM as u128).min(u32::MAX as u128) as u64
}

/// What a reservation asked for, as its refusal's record names it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ask {
    pub runtime_us: u64,
    pub period_us: u64,
    /// Relative deadline; 0 = the period.
    pub deadline_us: u64,
    /// A band task's: the band cap applies.
    pub band: bool,
}

/// Refusal record (`Rule::DeadlineAdmission`): budget asked, period asked, and
/// in word 2 the best hart's remaining budget (low 32 bits, saturated;
/// [`Refusal::code`] in bits 32..39). Headroom is [`headroom`] over `mask`,
/// in microseconds ([`ppm_of_us`]), rounded down.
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

/// First hart in `mask` (bit n = hart n) that fits, or the last hart's refusal (`NoRoom` if none were tried).
pub fn first_fit(loads: &[HartLoad], mask: u64, density: u32, band: bool, band_limit_ppm: u32)
    -> Result<usize, Refusal>
{
    first_fit_by(loads, mask, density, band, band_limit_ppm, |_| true)
}

/// [`first_fit`] plus `levels_ok(hart)` ([`levels_check`]). Density that fits
/// at bad levels is skipped and refuses with [`Refusal::Levels`].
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

/// [`levels_check`], [`Booked`], and [`LevelOrder`], the same copy the topology's boot admission uses.
pub use azos_abi::rt_levels::{levels_check, Booked, LevelOrder};

/// Proxy for a blocked reservation holder (seL4 MCS). Follow `server_of` from
/// `holder` at most `depth` hops to the first task that is not `blocked`,
/// unless that task is `reserved`. `None` if the holder is runnable, the chain
/// leaves calls, loops, or exceeds `depth`. Canary `rt-proxy-canary`: never a proxy.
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

/// Canary `ipc-budget-canary`: a server's per-call budget is never over (the
/// donation is never stopped).
const CALL_BUDGET_ON: bool = !cfg!(feature = "ipc-budget-canary");

/// Ticks spent on the call a proxy is serving. The handle's low 32 bits are
/// the key and the ticks share that word, so another hart never pairs a key
/// with another call's total. Summed across runs: the bound is per call.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct CallMeter(pub u64);

impl CallMeter {
    /// Nothing metered.
    pub const NONE: CallMeter = CallMeter(0);

    /// Ticks spent on the call keyed `key`. 0 if `self` holds another call.
    pub const fn spent(self, key: u64) -> u64 {
        if self.0 >> 32 == key & 0xFFFF_FFFF { self.0 & 0xFFFF_FFFF } else { 0 }
    }

    /// `elapsed` more ticks on the call keyed `key`.
    pub const fn charge(self, key: u64, elapsed: u64) -> CallMeter {
        let total = self.spent(key).saturating_add(elapsed);
        let total = if total > 0xFFFF_FFFF { 0xFFFF_FFFF } else { total };
        CallMeter((key & 0xFFFF_FFFF) << 32 | total)
    }
}

/// Has call `key` used its server's `limit` ticks (0 = no per-call budget)?
/// True at the limit, the instant enforcement is armed for.
pub const fn call_over(m: CallMeter, key: u64, limit: u64) -> bool {
    CALL_BUDGET_ON && limit != 0 && m.spent(key) >= if limit > 0xFFFF_FFFF { 0xFFFF_FFFF } else { limit }
}

/// Ticks the proxy may run before the next enforcement instant: the lesser of
/// `res_left` and the call budget left (`limit` 0 = none). At least 1, so the
/// instant is never the one passing now.
pub const fn proxy_run_bound(res_left: u64, m: CallMeter, key: u64, limit: u64) -> u64 {
    let call_left = if limit == 0 || !CALL_BUDGET_ON { u64::MAX } else { limit.saturating_sub(m.spent(key)) };
    let b = if res_left < call_left { res_left } else { call_left };
    if b == 0 { 1 } else { b }
}

/// Microseconds to counter ticks at `freq` Hz, rounded up so a reservation is never shorter than declared. Saturating.
#[inline]
pub fn us_to_ticks(us: u64, freq: u64) -> u64 {
    ((us as u128) * (freq as u128)).div_ceil(1_000_000).min(u64::MAX as u128) as u64
}
