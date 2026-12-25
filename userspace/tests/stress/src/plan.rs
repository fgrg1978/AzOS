// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What a run does, chosen by its seed and nothing else. No system call here: `tests/host/libsys-tests` runs this file.

/// The phases, in the order a run takes them. Bit `i` of [`Plan::phases`] is `PHASES[i]`.
pub const PHASES: [&[u8]; 5] = [b"map", b"lent", b"life", b"ring", b"calls"];
pub const ALL: u32 = (1 << PHASES.len()) - 1;

/// A stream of choices. Two streams of one seed differ, and a stream is the same in every run.
pub struct Rng(u64);

impl Rng {
    pub const fn new(seed: u64, stream: u64) -> Self {
        // Zero is the one state xorshift never leaves.
        Rng(mix(seed ^ mix(stream.wrapping_add(1))) | 1)
    }

    pub fn draw(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    /// Below `n`; 0 for `n` of 0.
    pub fn below(&mut self, n: u64) -> u64 {
        if n == 0 { 0 } else { (self.draw() >> 32) % n }
    }
}

pub const fn mix(mut x: u64) -> u64 {
    x ^= x >> 33;
    x = x.wrapping_mul(0xff51_afd7_ed55_8ccd);
    x ^= x >> 33;
    x
}

/// FNV-1a.
pub fn sum(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0xcbf2_9ce4_8422_2325, |h, &b| (h ^ b as u64).wrapping_mul(0x100_0000_01b3))
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Plan {
    pub phases: u32,
    pub seconds: u64,
    pub seed: u64,
}

impl Plan {
    /// `[PHASE[,PHASE..]|all] [SECONDS] [SEED]`: what an argument leaves out is `default`'s. `None` for a phase or a number that is none.
    pub fn parse<'a>(mut args: impl Iterator<Item = &'a [u8]>, default: Plan) -> Option<Plan> {
        let mut p = default;
        if let Some(names) = args.next() {
            p.phases = phases(names)?;
        }
        if let Some(s) = args.next() {
            p.seconds = number(s).filter(|&n| n > 0)?;
        }
        if let Some(s) = args.next() {
            p.seed = number(s)?;
        }
        Some(p)
    }

    pub fn has(&self, i: usize) -> bool {
        self.phases & (1 << i) != 0
    }

    /// Milliseconds each phase gets.
    pub fn share_ms(&self) -> u64 {
        self.seconds.saturating_mul(1000) / u64::from((self.phases & ALL).count_ones().max(1))
    }
}

fn phases(names: &[u8]) -> Option<u32> {
    if names == b"all" {
        return Some(ALL);
    }
    names.split(|&c| c == b',').try_fold(0, |set, n| Some(set | 1 << PHASES.iter().position(|p| *p == n)?))
}

pub fn number(s: &[u8]) -> Option<u64> {
    if s.is_empty() {
        return None;
    }
    s.iter().try_fold(0u64, |v, &c| {
        if !c.is_ascii_digit() {
            return None;
        }
        v.checked_mul(10)?.checked_add(u64::from(c - b'0'))
    })
}

/// The programs running that are not this one: how many, and which, as one number whatever their order in the list.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Others {
    pub count: u64,
    which: u64,
}

impl Others {
    /// A listed task, by its name and number. One of this program's own is left out: what this run left behind is so never
    /// taken for somebody else's.
    pub fn add(&mut self, name: &[u8], tid: u64, own: &[u8]) {
        if name.ends_with(b".ELF") && name != own {
            self.count += 1;
            self.which = self.which.wrapping_add(mix(tid));
        }
    }
}

/// The machine's books at one moment.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Look {
    pub free: u64,
    pub domains: u64,
    pub others: Others,
}

impl Look {
    /// Did nothing start or end between these two, but for `slack` pages? One look alone may meet a program half started: its
    /// Domain, its place in the list and its pages do not come at once.
    pub fn agrees(&self, with: &Look, slack: u64) -> bool {
        self.others == with.others && self.domains == with.domains && self.free.abs_diff(with.free) <= slack
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Books {
    Even,
    Short,
}

/// The books of a phase. The counters are the whole machine's, so the pages between a look before the start or the end of
/// another program and a look after it are that program's. What was missing until then is this run's, and stays on the books.
pub struct Ledger {
    first: Look,
    /// The first and the newest look at the programs that run now.
    since: Look,
    last: Look,
    /// Pages missing at each change of the other programs, together. Less than 0 when more came back than were gone: what a
    /// CPU's cache holds at one change and gives back by a later one is missing once, not at each.
    carried: i64,
    changes: u32,
}

/// Starts and ends of other programs in a phase. What is lost between the last look before one and the look after it is not
/// seen, so with one at every look nothing would be.
pub const CHANGES_MAX: u32 = 4;

/// How long no other program may begin or end before a phase's first look. Services that start at boot after this run come
/// in a burst, and inside a phase each of their starts would be one of the [`CHANGES_MAX`].
pub const QUIET_MS: u64 = 2_000;

/// When the other programs last changed, as this run has seen them.
pub struct Quiet {
    seen: Option<Others>,
    since_ms: u64,
}

impl Quiet {
    pub const fn new() -> Self {
        Quiet { seen: None, since_ms: 0 }
    }

    /// The programs that run at `now_ms`. Have they stood still for [`QUIET_MS`]? The first look starts the count.
    pub fn see(&mut self, others: Others, now_ms: u64) -> bool {
        if self.seen != Some(others) {
            self.seen = Some(others);
            self.since_ms = now_ms;
        }
        now_ms.saturating_sub(self.since_ms) >= QUIET_MS
    }
}

impl Ledger {
    pub const fn open(first: Look) -> Self {
        Ledger { first, since: first, last: first, carried: 0, changes: 0 }
    }

    pub const fn first(&self) -> &Look {
        &self.first
    }

    pub const fn last(&self) -> &Look {
        &self.last
    }

    /// Takes a look into the books. Did another program begin or end since the one before?
    pub fn enter(&mut self, now: Look) -> bool {
        let changed = now.others != self.last.others;
        if changed {
            self.carried += gone(&self.since, &self.last);
            self.since = now;
            self.changes += 1;
        }
        self.last = now;
        changed
    }

    /// Pages gone since the phase began that no other program's start or end explains.
    pub const fn missing(&self) -> u64 {
        let pages = self.carried + gone(&self.since, &self.last);
        if pages > 0 { pages as u64 } else { 0 }
    }

    /// Other programs begin and end too often for the books to say anything.
    pub const fn restless(&self) -> bool {
        self.changes > CHANGES_MAX
    }

    /// Did all come back, but for `slack` pages in the whole phase? Each other program has a Domain, and the rest are this run's.
    pub const fn balance(&self, slack: u64) -> Books {
        let domains = self.last.domains + self.first.others.count <= self.first.domains + self.last.others.count;
        if domains && self.missing() <= slack && !self.restless() { Books::Even } else { Books::Short }
    }
}

const fn gone(since: &Look, now: &Look) -> i64 {
    since.free as i64 - now.free as i64
}
