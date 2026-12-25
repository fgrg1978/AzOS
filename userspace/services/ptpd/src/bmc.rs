// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Best master clock for a slave-only ordinary clock (IEEE 1588-2019 §9.3). Class is 255 and this node sends no Announce, so it never offers itself. Follow the best foreign master that qualifies, or follow none.
//! A foreign master qualifies (§9.3.2.5) after [`FOREIGN_MASTER_THRESHOLD`] of its Announces arrive inside [`FOREIGN_MASTER_WINDOW`] announce intervals. One stray Announce selects nothing.
//! Silence of [`RECEIPT_TIMEOUT`] announce intervals drops a master (§9.2.6.12). The next best takes its place.
//! The master followed is kept while it is heard: another must be better than it for [`HOLD_WINDOWS`] qualification windows without a break, so a stray or forged better Announce does not move the clock at once. A master that is lost is replaced at once.
//! Different grandmasters compare (§9.3.4) on priority1, class, accuracy, offset scaled log variance, priority2, then identity. Smaller wins. The same grandmaster on two paths compares on steps removed, then the sender's port identity. The standard also breaks a one-step-longer tie by comparing this node's own ports, to cut a loop. That case cannot happen here: one port, and nothing is forwarded.

use crate::wire::{flag, Announce, PortId};
use core::cmp::Ordering;

/// Foreign masters held at once.
pub const MAX_FOREIGN: usize = 4;
/// Announces inside the window that qualify a foreign master.
pub const FOREIGN_MASTER_THRESHOLD: u8 = 2;
/// Qualification window, in announce intervals.
pub const FOREIGN_MASTER_WINDOW: u64 = 4;
/// Qualification windows a better master waits before it replaces the one followed.
pub const HOLD_WINDOWS: u64 = azos_limits::PTPD_MASTER_HOLD_WINDOWS as u64;
/// Announce intervals of silence before a master is dropped.
pub const RECEIPT_TIMEOUT: u64 = 3;
/// Fallback when a message states no interval. The default 1588 profile announces every 2 s, and that message carries the interval, so the fallback is rarely used.
pub const DEFAULT_INTERVAL_NS: u64 = 1_000_000_000;

/// Grandmaster fields the comparison reads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Dataset {
    pub priority1: u8,
    pub class: u8,
    pub accuracy: u8,
    pub variance: u16,
    pub priority2: u8,
    pub identity: [u8; 8],
    pub steps_removed: u16,
}

impl Dataset {
    pub fn of(a: &Announce) -> Dataset {
        Dataset {
            priority1: a.priority1,
            class: a.class,
            accuracy: a.accuracy,
            variance: a.variance,
            priority2: a.priority2,
            identity: a.identity,
            steps_removed: a.steps_removed,
        }
    }
}

/// `Less` when `a`, from `a_sender`, is the better master.
pub fn compare(a: &Dataset, a_sender: PortId, b: &Dataset, b_sender: PortId) -> Ordering {
    if a.identity != b.identity {
        return (a.priority1, a.class, a.accuracy, a.variance, a.priority2, a.identity)
            .cmp(&(b.priority1, b.class, b.accuracy, b.variance, b.priority2, b.identity));
    }
    (a.steps_removed, a_sender).cmp(&(b.steps_removed, b_sender))
}

/// One port's Announce stream.
#[derive(Clone, Copy, Debug)]
pub struct Foreign {
    pub sender: PortId,
    pub data: Dataset,
    /// Announce `flagField`: which timescale the master's stamps use.
    pub flags: u16,
    pub utc_offset: i16,
    /// This master's announce interval, ns.
    pub interval_ns: u64,
    window_start: u64,
    count: u8,
    qualified: bool,
    last: u64,
    /// Since when it is better than the master followed.
    better_since: Option<u64>,
}

impl Foreign {
    /// PTP (TAI) scale and a valid UTC offset, which a UTC wall clock needs before it can be steered from this master.
    pub fn utc_known(&self) -> bool {
        self.flags & (flag::PTP_TIMESCALE | flag::UTC_OFFSET_VALID) == flag::PTP_TIMESCALE | flag::UTC_OFFSET_VALID
    }

    fn expired(&self, now: u64) -> bool {
        now.saturating_sub(self.last) > RECEIPT_TIMEOUT * self.interval_ns
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Table {
    slots: [Option<Foreign>; MAX_FOREIGN],
    /// The master [`Table::best`] answered last.
    followed: Option<PortId>,
}

impl Table {
    pub const fn new() -> Table {
        Table { slots: [None; MAX_FOREIGN], followed: None }
    }

    /// Store an Announce from `sender`. `now` is monotonic nanoseconds; `interval_ns` is the interval the header stated.
    pub fn announce(&mut self, sender: PortId, flags: u16, a: &Announce, interval_ns: u64, now: u64) {
        self.purge(now);
        let data = Dataset::of(a);
        let at = match self.slots.iter().position(|s| s.is_some_and(|f| f.sender == sender)) {
            Some(i) => i,
            None => {
                let i = if let Some(i) = self.slots.iter().position(Option::is_none) {
                    i
                } else {
                    // The one followed keeps its place, or a crowd of better ones would end it with no wait.
                    let others = self.slots.iter().flatten().enumerate().filter(|(_, f)| Some(f.sender) != self.followed);
                    let (i, worst) = others.max_by(|(_, a), (_, b)| {
                        b.qualified.cmp(&a.qualified)
                            .then_with(|| compare(&a.data, a.sender, &b.data, b.sender))
                    }).unwrap();
                    if compare(&data, sender, &worst.data, worst.sender) != Ordering::Less {
                        return;
                    }
                    i
                };
                self.slots[i] = Some(Foreign {
                    sender,
                    data,
                    flags,
                    utc_offset: a.utc_offset,
                    interval_ns,
                    window_start: now,
                    count: 0,
                    qualified: false,
                    last: now,
                    better_since: None,
                });
                i
            }
        };
        let f = self.slots[at].as_mut().unwrap();
        f.data = data;
        f.flags = flags;
        f.utc_offset = a.utc_offset;
        f.interval_ns = interval_ns;
        f.last = now;
        if now.saturating_sub(f.window_start) > FOREIGN_MASTER_WINDOW * interval_ns {
            f.window_start = now;
            f.count = 0;
        }
        f.count = f.count.saturating_add(1);
        if f.count >= FOREIGN_MASTER_THRESHOLD {
            f.qualified = true;
        }
    }

    pub fn purge(&mut self, now: u64) {
        for s in self.slots.iter_mut() {
            if s.is_some_and(|f| f.expired(now)) {
                *s = None;
            }
        }
    }

    /// The master to follow at `now`, if one qualifies: the one followed so far, until it is lost or a better one has waited its turn.
    pub fn best(&mut self, now: u64) -> Option<Foreign> {
        self.purge(now);
        let current = self.slots.iter().flatten().find(|f| f.qualified && Some(f.sender) == self.followed).copied();
        let mut best = current;
        for f in self.slots.iter_mut().flatten().filter(|f| f.qualified) {
            let waited = match &current {
                Some(c) if compare(&f.data, f.sender, &c.data, c.sender) == Ordering::Less => {
                    // The longer interval of the two: a challenger does not shorten its own wait.
                    let hold = HOLD_WINDOWS * FOREIGN_MASTER_WINDOW * f.interval_ns.max(c.interval_ns);
                    now.saturating_sub(*f.better_since.get_or_insert(now)) >= hold
                }
                Some(_) => {
                    f.better_since = None;
                    false
                }
                None => true,
            };
            if waited && best.is_none_or(|b| compare(&f.data, f.sender, &b.data, b.sender) == Ordering::Less) {
                best = Some(*f);
            }
        }
        self.followed = best.map(|f| f.sender);
        best
    }
}
