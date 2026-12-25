// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A safety task's heartbeat as the hardware-watchdog feed judges it.

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering::Relaxed};

/// Read and written from one CPU only (the feeder).
pub struct Liveness {
    last: AtomicU32,
    stalled: AtomicU32,
    advanced_at: AtomicU64,
    /// The call before this one, and the call before the one that saw the last beat: that beat came after it.
    looked_at: AtomicU64,
    beat_after: AtomicU64,
}

impl Liveness {
    pub const fn new() -> Self {
        Self { last: AtomicU32::new(0), stalled: AtomicU32::new(0), advanced_at: AtomicU64::new(0), looked_at: AtomicU64::new(0), beat_after: AtomicU64::new(0) }
    }

    /// Alive while `hb` has never run (0), has advanced since the last call, or has stood still for at most `limit` calls or `grace` counter ticks.
    #[inline]
    pub fn alive(&self, hb: u32, now: u64, limit: u32, grace: u64) -> bool {
        let before = self.looked_at.load(Relaxed);
        self.looked_at.store(now, Relaxed);
        if hb != self.last.load(Relaxed) {
            self.beat_after.store(before, Relaxed);
            self.last.store(hb, Relaxed);
            self.stalled.store(0, Relaxed);
            self.advanced_at.store(now, Relaxed);
            return true;
        }
        if hb == 0 {
            return true;
        }
        // Saturating: a wrapped count would fall back under `limit` and feed again.
        self.stalled.store(self.stalled.load(Relaxed).saturating_add(1), Relaxed);
        self.stood(now, limit, grace).is_none()
    }

    /// Never ran, or surely beat within `grace` counter ticks of `now`: a watcher that slept since its last call cannot date a beat it finds. Counts no call.
    #[inline]
    fn beat_within(&self, now: u64, grace: u64) -> bool {
        self.last.load(Relaxed) == 0 || now.saturating_sub(self.beat_after.load(Relaxed)) <= grace
    }

    /// Counter ticks since the last beat, once past both bounds. Counts no call.
    #[inline]
    fn stood(&self, now: u64, limit: u32, grace: u64) -> Option<u64> {
        let ticks = now.saturating_sub(self.advanced_at.load(Relaxed));
        (self.stalled.load(Relaxed) > limit && ticks > grace).then_some(ticks)
    }
}

/// A loop the timer interrupt judges.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Loop {
    Wheels = 0,
    Enforcement = 1,
    Flight = 2,
}

impl Loop {
    pub const ALL: [Loop; 3] = [Loop::Wheels, Loop::Enforcement, Loop::Flight];

    pub const fn name(self) -> &'static str {
        match self {
            Loop::Wheels => "wheel",
            Loop::Enforcement => "enforcement",
            Loop::Flight => "flight",
        }
    }
}

/// A stall as the timer interrupt that found it saw it. It travels to task context in one word.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Stall {
    pub which: Loop,
    /// The CPU whose timer interrupt judged it: 0 or 1.
    pub watcher: u8,
    /// The CPU the loop last ran on.
    pub cpu: u16,
    pub stood_ms: u32,
    /// How long the timer interrupt of `cpu` had been due without being taken: a CPU stopped from outside, or one that ran with interrupts off.
    pub overdue_ms: u32,
    /// The e-stop latched. Else the wheels and the pump are held until the loops beat again.
    pub latched: bool,
}

const FOUND: u64 = 1 << 63;
const MS_BITS: u32 = 22;
const MS_MAX: u32 = (1 << MS_BITS) - 1;
const CPU_MAX: u16 = (1 << 12) - 1;

impl Stall {
    /// Never 0. The times and the CPU saturate.
    pub const fn pack(self) -> u64 {
        const fn ms(v: u32) -> u64 {
            if v > MS_MAX { MS_MAX as u64 } else { v as u64 }
        }
        let cpu = if self.cpu > CPU_MAX { CPU_MAX } else { self.cpu };
        FOUND | (self.latched as u64) << 62 | (self.which as u64) << 60 | (self.watcher as u64 & 1) << 59
            | (cpu as u64) << (2 * MS_BITS) | ms(self.stood_ms) << MS_BITS | ms(self.overdue_ms)
    }

    pub fn unpack(w: u64) -> Option<Stall> {
        if w & FOUND == 0 {
            return None;
        }
        Some(Stall {
            which: *Loop::ALL.get((w >> 60) as usize & 3)?,
            watcher: (w >> 59) as u8 & 1,
            cpu: (w >> (2 * MS_BITS)) as u16 & CPU_MAX,
            stood_ms: (w >> MS_BITS) as u32 & MS_MAX,
            overdue_ms: w as u32 & MS_MAX,
            latched: w >> 62 & 1 != 0,
        })
    }

    /// The loop's CPU did not take its own timer interrupt for at least half of the stall: the CPU stood still, not the loop alone.
    pub const fn cpu_stood_still(self) -> bool {
        self.overdue_ms as u64 * 2 >= self.stood_ms as u64
    }

    /// `SAFETY_LOOP_STALL`'s action: the loop in bits 0 and 1, then latched, the CPU stood still, the watcher.
    pub const fn action(self) -> u8 {
        self.which as u8 | (self.latched as u8) << 2 | (self.cpu_stood_still() as u8) << 3 | (self.watcher & 1) << 4
    }

    /// `SAFETY_LOOP_STALL`'s detail: the loop's CPU in the high byte, the milliseconds it stood below. Both saturate.
    pub const fn detail(self) -> u32 {
        let cpu = if self.cpu > 0xFF { 0xFF } else { self.cpu as u32 };
        cpu << 24 | if self.stood_ms > 0xFF_FFFF { 0xFF_FFFF } else { self.stood_ms }
    }
}

/// The hardware watchdog is fed only while the control loop and the enforcement task advance. Either one stalled lets the board reset.
pub struct Feed {
    pub control: Liveness,
    pub enforce: Liveness,
    pub flight: Liveness,
}

/// How long a heartbeat may stand still: calls and counter ticks, both.
#[derive(Clone, Copy)]
pub struct Bound {
    pub limit: u32,
    pub grace: u64,
}

/// What one watcher found: the wheel or enforcement loop stalled, the flight loop stalled while armed, and whether the ESCs are armed.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Verdict {
    pub ground_stalled: bool,
    pub flight_stalled: bool,
    pub flight_running: bool,
}

/// What the timer interrupt does about a [`Verdict`].
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Act {
    /// Nothing is stalled.
    Fed,
    /// Latch and hold every output, every tick of the stall.
    Cut,
    /// The ground loops are dead and the ESCs are armed under a live flight loop: hold the wheels and the pump now, ask the flight loop to land, leave the ESCs.
    Land,
    /// The flight loop is dead and the image keeps the ESCs: hold the wheels and the pump, leave the ESCs, the hardware watchdog stops being fed.
    Watch,
}

/// A stalled flight loop is the one case where the image chooses (`cut_dead_flight`): a dead flight loop leaves the last throttle on the ESCs, so the default cuts them. A stalled ground loop in flight is a landing, not a cut.
#[inline]
pub fn act(v: Verdict, cut_dead_flight: bool) -> Act {
    #[cfg(feature = "stall-cuts-flight-canary")]
    {
        let _ = cut_dead_flight;
        return if v.ground_stalled || v.flight_stalled { Act::Cut } else { Act::Fed };
    }
    #[cfg(not(feature = "stall-cuts-flight-canary"))]
    if v.flight_stalled {
        if cut_dead_flight { Act::Cut } else { Act::Watch }
    } else if v.ground_stalled {
        if v.flight_running { Act::Land } else { Act::Cut }
    } else {
        Act::Fed
    }
}

/// The loops have beaten without a stall since `calm_since` (a real count, never 0) for at least `calm` ticks.
#[inline]
pub fn calm_enough(calm_since: u64, now: u64, calm: u64) -> bool {
    cfg!(feature = "land-cancel-uncalm-canary") || now.saturating_sub(calm_since) >= calm
}

/// The pilot's deliberate gesture, from the three stick offsets (microseconds from centre, -500..=500): roll full right, pitch full back, yaw full left, each past 90 %.
#[inline]
pub fn land_cancel_sticks(roll: i32, pitch: i32, yaw: i32) -> bool {
    const FULL: i32 = 450;
    roll >= FULL && pitch <= -FULL && yaw <= -FULL
}

/// Holding the gesture: `since` is when it first held (0 = not holding). Returns the new `since` and whether it has held for `need` ticks. Any tick it does not hold starts over.
#[inline]
pub fn gesture_hold(since: u64, held: bool, now: u64, need: u64) -> (u64, bool) {
    if !held {
        return (0, false);
    }
    let since = if since == 0 { now.max(1) } else { since };
    #[cfg(feature = "land-cancel-no-hold-canary")]
    {
        let _ = need;
        return (since, true);
    }
    #[cfg(not(feature = "land-cancel-no-hold-canary"))]
    (since, now.saturating_sub(since) >= need)
}

/// The pilot's cancel of a stall landing: the held gesture arms it, and the controls change hands only once the sticks match what the landing holds.
#[derive(Clone, Copy, PartialEq, Debug, Default)]
pub struct Cancel {
    since: u64,
    armed: bool,
}

/// What one flight tick sees of the pilot and the loops.
#[derive(Clone, Copy)]
pub struct Pilot {
    /// The loops have beaten without a stall for the calm time.
    pub calm: bool,
    /// A receiver frame no older than the freshness bound, not a failsafe frame.
    pub fresh: bool,
    pub gesture: bool,
    /// Roll, pitch and yaw at centre and the throttle where the landing holds it.
    pub matched: bool,
}

/// One tick. Returns the new state and whether the controls go to the pilot now. Losing calm or the link starts over; a gesture that arms the cancel hands nothing over, because its own sticks are at full deflection.
pub fn cancel_step(c: Cancel, p: Pilot, now: u64, need: u64) -> (Cancel, bool) {
    if !p.calm || !p.fresh {
        return (Cancel::default(), false);
    }
    if c.armed {
        #[cfg(feature = "land-cancel-uncentred-canary")]
        let matched = true;
        #[cfg(not(feature = "land-cancel-uncentred-canary"))]
        let matched = p.matched;
        return if matched { (Cancel::default(), true) } else { (c, false) };
    }
    let (since, fire) = gesture_hold(c.since, p.gesture, now, need);
    (Cancel { since, armed: fire }, false)
}

impl Feed {
    pub const fn new() -> Self {
        Self {
            control: Liveness::new(),
            enforce: Liveness::new(),
            flight: Liveness::new(),
        }
    }

    /// One watcher's look at the three heartbeats. The flight loop is judged, and counts as flying, only while the ESCs are armed (`flight_armed`, which the loop publishes each tick): the loop beats on every robot image, a wheeled one included, and a vehicle with no armed ESC has nothing to land.
    #[inline]
    pub fn judge(&self, control_hb: u32, enforce_hb: u32, flight_hb: u32, flight_armed: bool, now: u64, ground: Bound, flight: Bound) -> Verdict {
        let ground_alive = self.kick(control_hb, enforce_hb, now, ground.limit, ground.grace);
        let flight_alive = self.flight.alive(flight_hb, now, flight.limit, flight.grace);
        #[cfg(feature = "flight-unarmed-judged-canary")]
        let flight_armed = flight_armed || flight_hb != 0;
        Verdict { ground_stalled: !ground_alive, flight_stalled: flight_armed && !flight_alive, flight_running: flight_armed }
    }

    /// Timer ISR, hart 0: whether to kick the hardware watchdog now.
    #[inline]
    pub fn kick(&self, control_hb: u32, enforce_hb: u32, now: u64, limit: u32, grace: u64) -> bool {
        let control = self.control.alive(control_hb, now, limit, grace);
        let enforce = self.enforce.alive(enforce_hb, now, limit, grace);
        control && enforce
    }

    /// Every loop this watcher judges beat within its grace, however few calls the stall has lasted: the flight loop only while `flight_judged`.
    pub fn beat_within(&self, flight_judged: bool, now: u64, ground_grace: u64, flight_grace: u64) -> bool {
        self.control.beat_within(now, ground_grace) && self.enforce.beat_within(now, ground_grace)
            && (!flight_judged || self.flight.beat_within(now, flight_grace))
    }

    /// The stalled loop this watcher's last [`Feed::judge`] found, and the counter ticks since its last beat. The flight loop, when it is one of them, comes first.
    pub fn stalled(&self, flight_stalled: bool, now: u64, ground: Bound, flight: Bound) -> Option<(Loop, u64)> {
        let past = |l: &Liveness, which, b: Bound| Some((which, l.stood(now, b.limit, b.grace)?));
        flight_stalled.then(|| past(&self.flight, Loop::Flight, flight)).flatten()
            .or_else(|| past(&self.control, Loop::Wheels, ground))
            .or_else(|| past(&self.enforce, Loop::Enforcement, ground))
    }
}
