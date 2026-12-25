// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Which requesters are behind one unit, on a machine whose firmware lists several that know them by requester id (VT-d, AMD-Vi).

use crate::idmap::{DeviceIds, Route};

/// Ranges of requester ids, first to last, this holds for each side.
const MAX_RANGES: usize = 128;

#[derive(Clone, Copy)]
struct Ranges {
    r: [(u16, u16); MAX_RANGES],
    n: usize,
}

impl Ranges {
    const NONE: Ranges = Ranges { r: [(0, 0); MAX_RANGES], n: 0 };

    fn add(&mut self, r: (u16, u16)) -> bool {
        let room = self.n < MAX_RANGES;
        if room {
            self.r[self.n] = r;
            self.n += 1;
        }
        room
    }

    fn has(&self, rid: u16) -> bool {
        self.r[..self.n].iter().any(|&(first, last)| first <= rid && rid <= last)
    }
}

/// One unit's side of the machine.
#[derive(Clone, Copy)]
pub struct Covers {
    own: Ranges,
    others: Ranges,
    rest: bool,
}

impl Covers {
    /// Nothing is known to be behind the unit.
    pub const NONE: Covers = Covers { own: Ranges::NONE, others: Ranges::NONE, rest: false };

    /// The same, and with `rest` a requester no range names is behind the unit too.
    pub const fn or_rest(self, rest: bool) -> Self {
        Covers { rest, ..self }
    }

    /// The firmware names a requester this machine does not show, for another unit: what no range names is behind this one only when
    /// `known`, the functions there are now. One that comes later is behind none until the table is read again.
    pub fn or_known(mut self, known: impl Iterator<Item = u32>) -> Self {
        for rid in known.filter_map(|r| u16::try_from(r).ok()) {
            if self.others.has(rid) || self.own.has(rid) {
                continue;
            }
            match self.own.r[..self.own.n].last_mut() {
                Some(last) if last.1.checked_add(1) == Some(rid) => last.1 = rid,
                _ => self.add(true, (rid, rid)),
            }
        }
        self
    }

    /// Requesters `first..=last` are behind the unit (`own`) or behind another. One more than fits makes it [`Covers::NONE`]:
    /// a range left out could be another unit's.
    pub fn add(&mut self, own: bool, r: (u16, u16)) {
        let side = if own { &mut self.own } else { &mut self.others };
        if !side.add(r) {
            // The whole space as another's: a later range or `rest` cannot bring any of it back.
            self.others = Ranges { r: [(0, u16::MAX); MAX_RANGES], n: 1 };
        }
    }

    /// A requester two units claim is held by neither for sure.
    pub fn holds(&self, rid: u32) -> bool {
        u16::try_from(rid).is_ok_and(|rid| !self.others.has(rid) && (self.rest || self.own.has(rid)))
    }

    pub fn route(&self, rid: u32) -> Route {
        if self.holds(rid) { Route::Unit(rid) } else { Route::Direct }
    }
}

impl DeviceIds for Covers {
    fn route(&self, rid: u32) -> Route {
        Covers::route(self, rid)
    }
    fn rid_of(&self, id: u32) -> Option<u32> {
        Some(id)
    }
}
