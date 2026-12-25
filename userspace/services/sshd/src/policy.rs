// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use crate::server::{Decision, Rule, Verdict};
use core::sync::atomic::{AtomicU8, Ordering};

/// Listen only when a login can be authenticated. With nobody to log in, the port is an exposed parser.
pub const fn may_listen(logins: usize) -> bool {
    logins != 0 || cfg!(feature = "sshd-listen-canary")
}

/// What the host-key step does with a pool that may not be seeded yet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SeedStep {
    Go,
    /// Not seeded: say so, once per [`SeedWait::NOTE_MS`].
    Note,
    Wait,
}

/// The wait for the pool's first seed. A host key made before it would be guessable, so none is made.
pub struct SeedWait {
    next_note: u64,
}

impl SeedWait {
    pub const NOTE_MS: u64 = 10_000;

    pub const fn new() -> Self {
        Self { next_note: 0 }
    }

    pub fn step(&mut self, now: u64, seeded: bool) -> SeedStep {
        if seeded || cfg!(feature = "sshd-unseeded-canary") {
            return SeedStep::Go;
        }
        if now < self.next_note {
            return SeedStep::Wait;
        }
        self.next_note = now.saturating_add(Self::NOTE_MS);
        SeedStep::Note
    }
}

/// How far a connection got. It only goes forward.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Stage {
    Login,
    /// Logged in, and nothing asked yet.
    Idle,
    Session,
    /// The command is over, or the client closed the channel: the client should leave.
    Over,
}

/// There is one connection at a time, so only a session may last.
pub struct Clock {
    stage: Stage,
    since: u64,
}

impl Clock {
    pub const STAGE_MS: u64 = 10_000;

    pub const fn new(now: u64) -> Self {
        Self { stage: Stage::Login, since: now }
    }

    pub fn reach(&mut self, stage: Stage, now: u64) {
        if stage > self.stage {
            *self = Self { stage, since: now };
        }
    }

    /// The stage that has lasted too long.
    pub fn overdue(&self, now: u64) -> Option<Stage> {
        (self.stage != Stage::Session && now.saturating_sub(self.since) > Self::STAGE_MS).then_some(self.stage)
    }
}

/// The longest window of [`Refusals`], and the quiet after which the first one is back.
pub const WINDOW_MAX_MS: u64 = 3_600_000;

/// One record per window: a flood costs one append per window, not one per connection.
/// The window doubles with each record, and only an hour without a refusal brings the first one back: a flood that pauses does not get more records.
pub struct Refusals {
    pending: u32,
    /// Time of the last record, in ms. `None` until one is written.
    last: Option<u64>,
    /// Time of the last refusal.
    seen: u64,
    base_ms: u64,
    window_ms: u64,
}

impl Refusals {
    pub const fn new(window_ms: u64) -> Self {
        Self { pending: 0, last: None, seen: 0, base_ms: window_ms, window_ms }
    }

    fn is_over(&self, now: u64) -> bool {
        self.last.is_none_or(|t| now.saturating_sub(t) >= self.window_ms)
    }

    fn write(&mut self, now: u64) -> u32 {
        if self.last.replace(now).is_some() {
            self.window_ms = (self.window_ms * 2).min(WINDOW_MAX_MS);
        }
        core::mem::take(&mut self.pending)
    }

    /// `Some(n)` is this refusal plus those held back. `None` means it is only counted.
    pub fn refused(&mut self, now: u64) -> Option<u32> {
        if now.saturating_sub(self.seen) >= WINDOW_MAX_MS {
            self.window_ms = self.base_ms;
            self.last = None;
        }
        self.seen = now;
        self.pending = self.pending.saturating_add(1);
        self.is_over(now).then(|| self.write(now))
    }

    /// Count still waiting when the window ends. The counter outlives the
    /// connection, so a window still produces one record.
    pub fn flush_due(&mut self, now: u64) -> Option<u32> {
        let due = self.is_over(now) || cfg!(feature = "sshd-flush-canary");
        (self.pending != 0 && due).then(|| self.write(now))
    }
}

/// The refusals of one rule. `last` is the latest one held back, and the record of their count shows it.
struct Held {
    count: Refusals,
    last: Option<Decision>,
}

impl Held {
    const fn new(window_ms: u64) -> Self {
        Self { count: Refusals::new(window_ms), last: None }
    }
}

/// What of the decisions is written. Anyone who can connect causes refusals, so each rule writes one record of them per window.
/// The rules do not share a window: a flood of one kind does not hide the first of another.
pub struct Records {
    kex: Held,
    login: Held,
    session: Held,
}

impl Records {
    pub const fn new(window_ms: u64) -> Self {
        Self { kex: Held::new(window_ms), login: Held::new(window_ms), session: Held::new(window_ms) }
    }

    /// The record to write now. `None`: `d` is only counted.
    /// A login let in is always written. So is a key query: it comes here only when the build asks for a record of each (`SSHD_PROBE_WINDOW_MS` 0).
    pub fn record(&mut self, d: Decision, now: u64) -> Option<Decision> {
        if d.verdict == Verdict::Admit || d.is_key_query() {
            return Some(d);
        }
        let held = match d.rule {
            Rule::Kex => &mut self.kex,
            Rule::Login => &mut self.login,
            Rule::Session => &mut self.session,
        };
        let Some(n) = held.count.refused(now) else {
            held.last = Some(d);
            return None;
        };
        held.last = None;
        Some(d.standing_for(n))
    }

    /// The next record whose window is over. Call it until there is none.
    pub fn due(&mut self, now: u64) -> Option<Decision> {
        [&mut self.kex, &mut self.login, &mut self.session].into_iter().find_map(|held| {
            let n = held.count.flush_due(now)?;
            held.last.take().map(|d| d.standing_for(n))
        })
    }
}

/// Treat the domain as short from here up. `azos_libsys` uses 1 for reclaim and 2 for critical.
const PRESSURE_WARNING: u8 = 1;

/// Last level the kernel reported. It only posts on a change, so silence is not "back to normal".
/// A free function reads this static, so the level has to live in an atomic.
pub struct Pressure {
    level: AtomicU8,
}

impl Pressure {
    pub const fn new() -> Self {
        Self { level: AtomicU8::new(0) }
    }

    /// `next` yields queued levels oldest first, then `None`. The last is the level the Domain is at.
    pub fn short(&self, mut next: impl FnMut() -> Option<u8>) -> bool {
        while let Some(level) = next() {
            self.level.store(level, Ordering::Relaxed);
        }
        self.level.load(Ordering::Relaxed) >= PRESSURE_WARNING
    }
}

pub trait Volume {
    fn append(&mut self, rec: &[u8]) -> bool;
    /// Archive the full log and start a new one. `false` leaves the current log in place.
    fn rotate(&mut self) -> bool;
}

/// A failed append or rotation latches the log shut. A later write must not cover a rotation that never landed.
/// `retry` (`SSHD_LOG_RETRY`) clears the latch on the next connection. A volume that was briefly full still has to leave a durable record.
pub struct Trail {
    len: usize,
    max: usize,
    retry: bool,
    failed: bool,
    head: &'static [u8],
}

impl Trail {
    pub const fn new(max: usize, retry: bool) -> Self {
        Self { len: 0, max, retry, failed: false, head: b"" }
    }

    /// `head` is the first line of every new log.
    pub const fn headed(self, head: &'static [u8]) -> Self {
        Self { head, ..self }
    }

    pub fn set_len(&mut self, len: usize) {
        self.len = len;
    }

    pub fn begin_connection(&mut self) {
        if self.retry && !cfg!(feature = "sshd-log-latch-canary") {
            self.failed = false;
        }
    }

    /// `true` only when `rec` reached the file. Rotate first if this record would pass the cap.
    pub fn record(&mut self, volume: &mut impl Volume, rec: &[u8]) -> bool {
        if self.failed {
            return false;
        }
        if self.len + rec.len() > self.max {
            if !volume.rotate() {
                self.failed = true;
                return false;
            }
            self.len = 0;
        }
        let head = if self.len == 0 { self.head } else { b"" };
        for part in [head, rec] {
            if part.is_empty() {
                continue;
            }
            if !volume.append(part) {
                self.failed = true;
                return false;
            }
            self.len += part.len();
        }
        true
    }
}

/// The two logs. Anyone who can connect causes refusals, so none is written where the logins are: it would rotate them out.
pub struct Logs<V> {
    pub logins: V,
    pub refusals: V,
    login_trail: Trail,
    refusal_trail: Trail,
}

impl<V: Volume> Logs<V> {
    /// `pointer`: the line that opens the log of refusals and says where the logins are.
    pub fn new(max: usize, retry: bool, logins: V, refusals: V, pointer: &'static [u8]) -> Self {
        Self { logins, refusals, login_trail: Trail::new(max, retry), refusal_trail: Trail::new(max, retry).headed(pointer) }
    }

    /// The size of each as it stands.
    pub fn set_len(&mut self, logins: usize, refusals: usize) {
        self.login_trail.set_len(logins);
        self.refusal_trail.set_len(refusals);
    }

    pub fn begin_connection(&mut self) {
        self.login_trail.begin_connection();
        self.refusal_trail.begin_connection();
    }

    /// `true` only when `rec` reached its file.
    pub fn record(&mut self, verdict: Verdict, rec: &[u8]) -> bool {
        match verdict {
            Verdict::Admit => self.login_trail.record(&mut self.logins, rec),
            Verdict::Refuse => self.refusal_trail.record(&mut self.refusals, rec),
        }
    }
}
