// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Tool calls judged per second, counted apart for who asks.

use crate::warrant::{Bearer, Room, Scope};
use alloc::vec::Vec;

const WINDOW_NS: u64 = 1_000_000_000;

/// The most calls judged in a second. A call that proves nobody has turns of its own, so it takes none of anyone's.
#[derive(Clone, Copy, Debug)]
pub struct Rates {
    pub agents: Room,
    pub humans: usize,
    pub operator: usize,
    pub unproven: usize,
}

pub struct Turns {
    rates: Rates,
    since_ns: u64,
    /// Turns taken in this second, by principal.
    agents: Vec<(u32, usize)>,
    humans: usize,
    operator: usize,
    unproven: usize,
}

impl Turns {
    pub fn new(rates: Rates) -> Turns {
        Turns { rates, since_ns: 0, agents: Vec::new(), humans: 0, operator: 0, unproven: 0 }
    }

    /// Take a turn for `bearer`. `false`: its turns of this second are gone.
    pub fn take(&mut self, bearer: Option<&Bearer>, now_ns: u64) -> bool {
        if now_ns.wrapping_sub(self.since_ns) >= WINDOW_NS {
            *self = Turns { since_ns: now_ns, ..Turns::new(self.rates) };
        }
        let (taken, most) = match bearer.and_then(Bearer::who) {
            Some((Scope::Agent { .. }, principal)) => return self.take_agent(principal),
            Some((Scope::Human { .. }, _)) => (&mut self.humans, self.rates.humans),
            Some((Scope::Admin { .. }, _)) => (&mut self.operator, self.rates.operator),
            None => (&mut self.unproven, self.rates.unproven),
        };
        let free = *taken < most;
        *taken += usize::from(free);
        free
    }

    fn take_agent(&mut self, principal: u32) -> bool {
        let all = self.agents.iter().map(|a| a.1).sum();
        let at = self.agents.iter().position(|a| a.0 == principal);
        if !self.rates.agents.fits(all, at.map_or(0, |i| self.agents[i].1)) {
            return false;
        }
        match at {
            Some(i) => self.agents[i].1 += 1,
            None => self.agents.push((principal, 1)),
        }
        true
    }
}
