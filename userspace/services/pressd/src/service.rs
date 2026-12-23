// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The service around the policy: the victims it holds a Domain for, what each reported, and what the policy's
//! step does to the world (a trait, so the order of the calls is tested on the host). A victim is its place in the
//! topology's list; one with no Domain is looked for again, which also finds a restart.

use super::policy::{Config, Event, Level, Policy, Step, MAX_VICTIMS};

/// What asking victim `i` to shrink came to.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Asked {
    /// Sent, or the Domain has no port to hear it: the wait runs either way.
    Done,
    /// The Domain is gone.
    Gone,
}

/// What the service does in the world.
pub trait World {
    /// Find victim `i`'s Domain and observe its pressure; false when there is none.
    fn find(&mut self, i: usize) -> bool;
    /// Ask victim `i` to give `pages` back within `wait_ms`.
    fn trim(&mut self, i: usize, pages: u32, wait_ms: u32) -> Asked;
    /// End victim `i`'s Domain. False when it is gone already.
    fn end(&mut self, i: usize) -> bool;
}

/// The service's configuration.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Params {
    pub policy: Config,
    pub trim_pages: u32,
    pub probe_ms: u64,
}

/// What each victim last reported per resource: pressure is on while any victim reports it.
#[derive(Clone, Copy, Debug)]
struct Gauge([[(Level, u16); 3]; MAX_VICTIMS]);

impl Gauge {
    const fn new() -> Self {
        Self([[(Level::Normal, 0); 3]; MAX_VICTIMS])
    }

    fn merge(&mut self, victim: usize, e: Event) -> Event {
        let r = e.resource as usize;
        self.0[victim][r] = (e.level, e.permille);
        let level = self.0.iter().map(|v| v[r].0).max().unwrap_or(Level::Normal);
        let permille = self.0.iter().map(|v| v[r]).filter(|v| v.0 == level).map(|v| v.1).max().unwrap_or(0);
        Event { resource: e.resource, level, permille }
    }

    fn forget(&mut self, victim: usize) {
        self.0[victim] = [(Level::Normal, 0); 3];
    }
}

/// The service state.
#[derive(Clone, Copy, Debug)]
pub struct Service {
    params: Params,
    policy: Policy,
    gauge: Gauge,
    victims: usize,
    live: [bool; MAX_VICTIMS],
    probe_at: u64,
}

impl Service {
    /// A service over `victims` places (at most [`MAX_VICTIMS`]), none of them found yet.
    pub fn new(params: Params, victims: usize) -> Self {
        let victims = victims.min(MAX_VICTIMS);
        let mut policy = Policy::new(params.policy, victims);
        for i in 0..victims {
            policy.on_domain(i, false);
        }
        Self { params, policy, gauge: Gauge::new(), victims, live: [false; MAX_VICTIMS], probe_at: 0 }
    }

    /// Whether victim `i` has a Domain the service holds.
    pub fn live(&self, i: usize) -> bool {
        i < self.victims && self.live[i]
    }

    /// Look for the victims that have no Domain, at most once in `probe_ms`.
    pub fn refresh<W: World>(&mut self, w: &mut W, now_ms: u64) {
        if now_ms < self.probe_at || self.live[..self.victims].iter().all(|&l| l) {
            return;
        }
        self.probe_at = now_ms.saturating_add(self.params.probe_ms);
        for i in 0..self.victims {
            if !self.live[i] && w.find(i) {
                self.live[i] = true;
                self.gauge.forget(i);
                self.policy.on_domain(i, true);
            }
        }
    }

    /// Victim `victim` reported `e` at `now_ms`.
    pub fn on_event<W: World>(&mut self, w: &mut W, now_ms: u64, victim: usize, e: Event) {
        if !self.live(victim) {
            return;
        }
        let folded = self.gauge.merge(victim, e);
        let step = self.policy.on_event(now_ms, folded);
        self.act(w, step);
    }

    /// Time passed: `now_ms` is the current time.
    pub fn on_tick<W: World>(&mut self, w: &mut W, now_ms: u64) {
        self.refresh(w, now_ms);
        let step = self.policy.on_tick(now_ms);
        self.act(w, step);
    }

    /// When to wake without an event, in milliseconds on the clock of `now_ms`; `None` to sleep on events.
    pub fn next_wake_ms(&self, now_ms: u64) -> Option<u64> {
        let probe = self.live[..self.victims].iter().any(|&l| !l).then_some(self.probe_at.max(now_ms));
        match (self.policy.next_wake_ms(now_ms), probe) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }

    fn lost(&mut self, i: usize) {
        self.live[i] = false;
        self.policy.on_domain(i, false);
        self.gauge.forget(i);
    }

    fn act<W: World>(&mut self, w: &mut W, step: Step) {
        match step {
            Step::None => {}
            Step::Trim(i) => {
                if w.trim(i, self.params.trim_pages, self.params.policy.trim_wait_ms) == Asked::Gone {
                    self.lost(i);
                }
            }
            Step::End(i) => {
                let _ = w.end(i);
                self.lost(i);
            }
        }
    }
}

/// What a pressure event on key `key` is to the service: the victim's place and the policy's reading.
pub fn victim_event(key: u64, e: &azos_abi::syscall_nr::PortEventInfo) -> Option<(usize, Event)> {
    let victim = usize::try_from(key).ok().filter(|&i| i < MAX_VICTIMS)?;
    Some((victim, Event::read(e)?))
}
