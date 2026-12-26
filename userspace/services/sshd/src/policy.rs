// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use crate::server::{Decision, Env, Rule, Sent, Verdict};
use azos_abi::cap::CapError;
use azos_abi::call_error::NetError;
use core::sync::atomic::{AtomicU8, Ordering};

/// Listen only when a login can be authenticated. With nobody to log in, the port is an exposed parser.
pub const fn may_listen(logins: usize) -> bool {
    logins != 0 || cfg!(feature = "sshd-listen-canary")
}

/// What became of the port at this turn.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Turn {
    Opened,
    Closed,
    Same,
    /// It should be open and could not be. The next turn tries once more.
    Again,
    /// The same, [`LISTEN_TRIES`] turns in a row.
    Failed,
}

/// A refused listen may be a key that went a moment ago, or a port that the server before this one still has: a turn later it may work.
pub const LISTEN_TRIES: u32 = 5;

/// How many times a server that starts looks for its keys before it takes the view for one it cannot read.
pub const READ_TRIES: u32 = 5;

/// The first `read` that works, with a `pause` between two. None of [`READ_TRIES`]: no keys.
pub fn first_read<T: Default>(mut read: impl FnMut() -> Option<T>, mut pause: impl FnMut()) -> T {
    for _ in 1..READ_TRIES {
        if let Some(keys) = read() {
            return keys;
        }
        pause();
    }
    read().unwrap_or_default()
}

/// The server's port. `L` is the listening socket, and dropping it closes the port.
pub struct Port<L> {
    socket: Option<L>,
    refused: u32,
}

impl<L> Port<L> {
    pub const fn new() -> Self {
        Self { socket: None, refused: 0 }
    }

    /// Open while somebody has a key, `logins` of them now. It closes with the last one, whoever is still served.
    pub fn follow(&mut self, logins: usize, listen: impl FnOnce() -> Option<L>) -> Turn {
        match (may_listen(logins), self.socket.is_some()) {
            (true, false) => {
                self.socket = listen();
                if self.socket.is_some() {
                    self.refused = 0;
                    return Turn::Opened;
                }
                self.refused += 1;
                if self.refused < LISTEN_TRIES {
                    Turn::Again
                } else {
                    Turn::Failed
                }
            }
            (false, true) => {
                self.socket = None;
                Turn::Closed
            }
            (false, false) => {
                self.refused = 0;
                Turn::Same
            }
            _ => Turn::Same,
        }
    }

    pub const fn listener(&self) -> Option<&L> {
        self.socket.as_ref()
    }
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

/// Connections that may be on their way to a login at once.
pub const WAITING_MAX: usize = 3;

/// What becomes of a connection that just came.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Arrival {
    /// It has a place, under this number. Another may have lost its own to it.
    In(u32),
    /// No place: close it.
    Out,
}

struct Waiting {
    id: u32,
    /// The kernel's tag of the network it comes from.
    from: u64,
    since: u64,
}

/// Who has a place: a few connections before the login and one session after it.
/// Whoever dials from one network can only take places from itself, so a stranger who keeps dialling does not keep the owner out.
pub struct Door {
    waiting: [Option<Waiting>; WAITING_MAX],
    session: Option<u32>,
    last: u32,
}

impl Door {
    /// A connection keeps its place this long against one whose network has no more places than its own: time for a login.
    pub const STAY_MS: u64 = 3_000;

    pub const fn new() -> Self {
        Self { waiting: [const { None }; WAITING_MAX], session: None, last: 0 }
    }

    /// `from` 0: the kernel does not say which network it comes from, so nobody could be charged with the place.
    pub fn arrive(&mut self, from: u64, now: u64) -> Arrival {
        if from == 0 {
            return Arrival::Out;
        }
        if self.session.is_some() {
            return Arrival::Out;
        }
        let place = match self.waiting.iter().position(Option::is_none) {
            Some(free) => free,
            None => match self.loser(from, now) {
                Some(at) => at,
                None => return Arrival::Out,
            },
        };
        self.last = self.last.wrapping_add(1);
        self.waiting[place] = Some(Waiting { id: self.last, from, since: now });
        Arrival::In(self.last)
    }

    /// Every place is taken: the one that a connection from `from` gets. It is the oldest of the network with the most, the new one counted.
    fn loser(&self, from: u64, now: u64) -> Option<usize> {
        let places = |of: u64| self.waiting.iter().flatten().filter(|w| w.from == of).count();
        let mine = places(from) + 1;
        let most = self.waiting.iter().flatten().map(|w| places(w.from)).max()?;
        let oldest = |may: &dyn Fn(&Waiting) -> bool| {
            self.waiting.iter().enumerate().filter_map(|(at, w)| w.as_ref().filter(|w| may(w)).map(|w| (w.since, at))).min()
        };
        if most > mine {
            return oldest(&|w| places(w.from) == most).map(|(_, at)| at);
        }
        let (since, at) = oldest(&|w| mine == 1 || w.from == from)?;
        (now.saturating_sub(since) >= Self::STAY_MS).then_some(at)
    }

    /// `id` proved who it is. `true`: the session is its own, and nobody else has a place any more.
    pub fn enter(&mut self, id: u32) -> bool {
        if self.session.is_some() || !self.holds(id) {
            return false;
        }
        self.waiting = [const { None }; WAITING_MAX];
        self.session = Some(id);
        true
    }

    pub fn holds(&self, id: u32) -> bool {
        self.session == Some(id) || self.waiting.iter().flatten().any(|w| w.id == id)
    }

    /// `id` is over. Only the one that has the session ends the login, and before its place is free: from any other it would be someone else's.
    pub fn leave(&mut self, id: u32, env: &mut impl Env) {
        if self.session == Some(id) {
            env.end_login();
            self.session = None;
        }
        for w in &mut self.waiting {
            if w.as_ref().is_some_and(|w| w.id == id) {
                *w = None;
            }
        }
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

/// The places before a login are few and there is one session, so only a session may last.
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

/// What a send on the connection's socket did.
pub fn sent(answer: Result<usize, NetError>) -> Sent {
    match answer {
        Ok(0) | Err(NetError::WouldBlock | NetError::NoMemory | NetError::Cap(CapError::Contained)) => Sent::Full,
        Ok(n) => Sent::Took(n),
        Err(_) => Sent::Failed,
    }
}

/// Whether the client is still there. The end of a connection comes with a read, and a server that takes no input does not read.
#[derive(Default)]
pub struct Line {
    failing: Option<u64>,
    deaf: Option<u64>,
}

impl Line {
    /// A send may fail once and the next one work: a neighbour's address that had to be asked again.
    pub const FAILING_MS: u64 = 5_000;
    pub const PROBE_MS: u64 = 30_000;

    /// After each flush, whether it `failed`. `true` once sends have failed for too long: the client is gone.
    pub fn is_gone(&mut self, now: u64, failed: bool) -> bool {
        self.failing = failed.then(|| self.failing.unwrap_or(now));
        self.failing.is_some_and(|t| now.saturating_sub(t) > Self::FAILING_MS)
    }

    /// Whether to send something now, only to see it fail if the client is gone. `deaf`: nothing else would show it.
    pub fn is_probe_due(&mut self, now: u64, deaf: bool) -> bool {
        let since = *self.deaf.get_or_insert(now);
        let due = deaf && now.saturating_sub(since) >= Self::PROBE_MS;
        if due || !deaf {
            self.deaf = None;
        }
        due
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
