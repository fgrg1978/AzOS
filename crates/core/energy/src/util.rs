// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! How busy a task or a CPU has been, on [`SCALE`] (1024 = always running). Time is raw ticks, converted once at construction, so an update divides only when it crosses a boundary. A clock that reads earlier than the last update changes nothing.
//!
//! **Window**: busy time in fixed windows; the signal is `max(newest, mean)` of the last [`HISTORY`]. **PELT**: `avg·y + input·(1−y)`, `y^32 = 1/2`, in Q32; a gap of `n` periods is one step (`y^n` from a 32-entry table, one shift per 32). Either update is O(1) in the gap, and busy time never exceeds one window or period.

/// Utilisation scale: one CPU running all the time.
pub const SCALE: u32 = 1024;

/// Closed windows the window variant keeps.
pub const HISTORY: usize = 4;

/// PELT half-life, in periods (`y^HALF_LIFE = 1/2`).
pub const HALF_LIFE: u64 = 32;

/// Extra fraction bits the PELT average carries below [`SCALE`].
const PELT_FRAC: u32 = 10;
/// [`SCALE`] in the PELT average's fixed point.
const PELT_FULL: u64 = (SCALE as u64) << PELT_FRAC;
/// `2^32`: one, in the Q32 of [`Y_INV`].
const Q32_ONE: u64 = 1 << 32;

/// `round(y^n · 2^32)` for `n` in `0..32`, `y = 2^(-1/32)`. Entry 0 is unused (no step); it is `2^32 - 1` so the table fits `u32`.
pub const Y_INV: [u32; 32] = [
    4294967295, 4202935003, 4112874773, 4024744348, 3938502376, 3854108391, 3771522796, 3690706840,
    3611622603, 3534232978, 3458501653, 3384393094, 3311872529, 3240905930, 3171459999, 3103502151,
    3037000500, 2971923842, 2908241642, 2845924021, 2784941738, 2725266179, 2666869345, 2609723834,
    2553802834, 2499080105, 2445529972, 2393127307, 2341847524, 2291666561, 2242560872, 2194507417,
];

/// `y^n` in Q32: the table for `n mod 32`, halved once per 32 periods. Zero past 32·32 periods.
#[inline]
pub fn y_pow(n: u64) -> u64 {
    if n == 0 {
        return Q32_ONE;
    }
    let halvings = n / HALF_LIFE;
    if halvings >= 32 {
        return 0;
    }
    let base = if n % HALF_LIFE == 0 { Q32_ONE } else { Y_INV[(n % HALF_LIFE) as usize] as u64 };
    base >> halvings
}

/// Which rule ages the signals, with its time constant in ticks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UtilTracker {
    /// Busy time per window; signal is `max(newest, mean)` of [`HISTORY`].
    Window {
        /// Window length, ticks. At least 1.
        window: u64,
    },
    /// Geometric decay, one step per period, half-life [`HALF_LIFE`] periods.
    Pelt {
        /// Period length, ticks. At least 1.
        period: u64,
    },
}

/// One entity's signal. `hist` is the window history, `avg` the PELT average; the other is unused. All-zero ([`UtilState::ZERO`]) is idle since tick 0, so an untouched slot needs no initialisation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UtilState {
    /// Tick of the last update.
    last: u64,
    /// Start of the window/period `last` falls in.
    start: u64,
    /// Busy ticks of that window/period up to `last`.
    busy: u64,
    /// Window variant: closed windows on `SCALE`, newest first.
    hist: [u16; HISTORY],
    /// PELT variant: the average, `SCALE << PELT_FRAC` = always running.
    avg: u32,
    /// Whether the entity has been running since `last`.
    running: bool,
}

impl UtilState {
    /// Idle since tick 0.
    pub const ZERO: Self =
        Self { last: 0, start: 0, busy: 0, hist: [0; HISTORY], avg: 0, running: false };

    /// Whether the entity is accounted as running since the last update.
    #[inline]
    pub fn running(&self) -> bool {
        self.running
    }

    /// Tick of the last update.
    #[inline]
    pub fn last(&self) -> u64 {
        self.last
    }
}

impl UtilTracker {
    /// The window variant, `window` ticks long (0 is taken as 1).
    pub const fn window(window: u64) -> Self {
        Self::Window { window: if window == 0 { 1 } else { window } }
    }

    /// The PELT-like variant, `period` ticks per step (0 is taken as 1).
    pub const fn pelt(period: u64) -> Self {
        Self::Pelt { period: if period == 0 { 1 } else { period } }
    }

    /// Ticks per window or period.
    #[inline]
    pub const fn step(&self) -> u64 {
        match *self {
            Self::Window { window } => window,
            Self::Pelt { period } => period,
        }
    }

    /// Idle at `now`, aligned to the step grid so every window closes together.
    pub fn new_state(&self, now: u64) -> UtilState {
        let start = now - now % self.step();
        UtilState { last: now, start, ..UtilState::ZERO }
    }

    /// Account time since the last update, then set `running`. Enqueue, dispatch and switch-out call this.
    #[inline]
    pub fn set_running(&self, st: &mut UtilState, now: u64, running: bool) {
        self.update(st, now);
        st.running = running;
    }

    /// Account time since the last update. The tick calls this for what runs.
    pub fn update(&self, st: &mut UtilState, now: u64) {
        if now <= st.last {
            return;
        }
        let step = self.step();
        let end = st.start.saturating_add(step);
        if now < end {
            if st.running {
                st.busy += now - st.last;
            }
            st.last = now;
            return;
        }
        // Close the window or period that holds `last`.
        if st.running {
            st.busy += end - st.last;
        }
        let closed = st.busy.min(step);
        // Whole steps from that end to `now`, still in the current state.
        let full = (now - end) / step;
        match *self {
            Self::Window { window } => {
                push(&mut st.hist, (closed * SCALE as u64 / window) as u16);
                let fill = if st.running { SCALE as u16 } else { 0 };
                for _ in 0..full.min(HISTORY as u64) {
                    push(&mut st.hist, fill);
                }
            }
            Self::Pelt { period } => {
                let input = closed * PELT_FULL / period;
                let mut avg = mix(st.avg as u64, input, Y_INV[1] as u64);
                if full > 0 {
                    let fill = if st.running { PELT_FULL } else { 0 };
                    avg = mix(avg, fill, y_pow(full));
                }
                st.avg = avg.min(PELT_FULL) as u32;
            }
        }
        st.start = end + full * step;
        st.busy = if st.running { now - st.start } else { 0 };
        st.last = now;
    }

    /// The signal as of its last update, on [`SCALE`].
    pub fn util(&self, st: &UtilState) -> u32 {
        match *self {
            Self::Window { .. } => {
                let recent = st.hist[0] as u32;
                let mean = st.hist.iter().map(|&h| h as u32).sum::<u32>() / HISTORY as u32;
                recent.max(mean).min(SCALE)
            }
            Self::Pelt { .. } => {
                (((st.avg as u64 + (1 << (PELT_FRAC - 1))) >> PELT_FRAC) as u32).min(SCALE)
            }
        }
    }

    /// The signal after an update at `now`, without storing it. A reader on another CPU (placement at wake-up) sees this.
    pub fn util_at(&self, st: &UtilState, now: u64) -> u32 {
        let mut copy = *st;
        self.update(&mut copy, now);
        self.util(&copy)
    }
}

/// Newest first; the oldest falls off.
#[inline]
fn push(hist: &mut [u16; HISTORY], v: u16) {
    let mut i = HISTORY - 1;
    while i > 0 {
        hist[i] = hist[i - 1];
        i -= 1;
    }
    hist[0] = v;
}

/// `avg·y + input·(1 − y)`, `y` in Q32, rounded. Both operands are at most `SCALE << PELT_FRAC` (2^20), so each product fits in 52 bits.
#[inline]
fn mix(avg: u64, input: u64, y: u64) -> u64 {
    (avg * y + input * (Q32_ONE - y) + (1 << 31)) >> 32
}
