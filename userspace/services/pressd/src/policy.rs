// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What the pressure service decides: pressure events in, one request out. No clock, no syscall and
//! no allocation, so the order of the steps is tested on the host.
//!
//! The victims are the rows of the topology's `[pressure_service]` row, most expendable first
//! (`Topology::pressure_victims`); a victim is its position in that list, never an id a task chose.
//! A Domain is asked to shrink first and ended only when the wait the row gives has run out with the
//! pressure still on. One request per step, and at most one Domain is waited on at a time.

use azos_abi::syscall_nr::{
    PortEventInfo, PORT_EVENT_PRESSURE, PORT_EVENT_PRESSURE_CPU, PORT_EVENT_PRESSURE_FULL, PORT_PRESSURE_PERMILLE_MAX,
};

/// The most victims one row names (`PRESSURE_TERMINATES_MAX` of the topology).
pub const MAX_VICTIMS: usize = 8;

/// What stalled.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Resource {
    /// Some task waited for memory.
    MemSome = 0,
    /// Every task waited for memory.
    MemFull = 1,
    /// Some task waited for a CPU.
    CpuSome = 2,
}

/// How hard the Domain's frame budget is pressed (`source_id` of a [`PORT_EVENT_PRESSURE`] event), the milder first.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Level {
    /// Back within the budget.
    Normal,
    /// Reclaim is due.
    Warning,
    /// The limit is reached.
    Critical,
}

/// One pressure event, as the policy reads it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Event {
    /// What stalled.
    pub resource: Resource,
    /// The level the Domain moved to; a CPU event has none and reads as [`Level::Warning`].
    pub level: Level,
    /// The stalled share of the window, per mille.
    pub permille: u16,
}

impl Event {
    /// Read a port event; `None` for a kind that is not a pressure event or a share past a thousand.
    pub fn read(e: &PortEventInfo) -> Option<Self> {
        let resource = match e.source_type {
            PORT_EVENT_PRESSURE => Resource::MemSome,
            PORT_EVENT_PRESSURE_FULL => Resource::MemFull,
            PORT_EVENT_PRESSURE_CPU => Resource::CpuSome,
            _ => return None,
        };
        if e.code > PORT_PRESSURE_PERMILLE_MAX {
            return None;
        }
        let level = match (resource, e.source_id) {
            (Resource::CpuSome, _) => Level::Warning,
            (_, 0) => Level::Normal,
            (_, 1) => Level::Warning,
            (_, 2) => Level::Critical,
            _ => return None,
        };
        Some(Self { resource, level, permille: e.code })
    }
}

/// What the service does next.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Step {
    /// Nothing.
    None,
    /// Ask victim `i` to shrink.
    Trim(usize),
    /// End victim `i`: it was asked, and the wait ran out with the pressure on.
    End(usize),
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum State {
    Idle,
    Asked(u64),
    Ended,
}

/// What the topology row gives the policy, and what the kernel's measure has to reach.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Config {
    /// `trim_wait_ms` of the row.
    pub trim_wait_ms: u32,
    /// The share, per mille, at which a stall counts as pressure. A Critical level counts whatever the share.
    pub act_permille: u16,
}

/// The policy state: the victims and what each has been told, and which resources are pressed.
#[derive(Clone, Copy, Debug)]
pub struct Policy {
    cfg: Config,
    victims: usize,
    state: [State; MAX_VICTIMS],
    pressed: [bool; 3],
    settle_until: u64,
}

impl Policy {
    /// A policy over `victims` rows (at most [`MAX_VICTIMS`], else the first ones).
    pub const fn new(cfg: Config, victims: usize) -> Self {
        let victims = if victims > MAX_VICTIMS { MAX_VICTIMS } else { victims };
        Self { cfg, victims, state: [State::Idle; MAX_VICTIMS], pressed: [false; 3], settle_until: 0 }
    }

    fn any_pressed(&self) -> bool {
        self.pressed.iter().any(|&p| p)
    }

    fn next_idle(&self) -> Option<usize> {
        (0..self.victims).find(|&i| self.state[i] == State::Idle)
    }

    fn asked(&self) -> Option<(usize, u64)> {
        (0..self.victims).find_map(|i| match self.state[i] {
            State::Asked(at) => Some((i, at)),
            _ => None,
        })
    }

    /// An event arrived at `now_ms`.
    pub fn on_event(&mut self, now_ms: u64, e: Event) -> Step {
        let pressed = e.level == Level::Critical || (e.level == Level::Warning && e.permille >= self.cfg.act_permille);
        self.pressed[e.resource as usize] = pressed;
        if !self.any_pressed() {
            for s in self.state.iter_mut() {
                if matches!(*s, State::Asked(_)) {
                    *s = State::Idle;
                }
            }
            return Step::None;
        }
        self.ask(now_ms)
    }

    /// Time passed: `now_ms` is the current time in milliseconds.
    pub fn on_tick(&mut self, now_ms: u64) -> Step {
        if !self.any_pressed() {
            return Step::None;
        }
        match self.asked() {
            Some((i, at)) if now_ms.saturating_sub(at) >= u64::from(self.cfg.trim_wait_ms) => {
                self.state[i] = State::Ended;
                self.settle_until = now_ms.saturating_add(u64::from(self.cfg.trim_wait_ms));
                Step::End(i)
            }
            Some(_) => Step::None,
            None => self.ask(now_ms),
        }
    }

    fn ask(&mut self, now_ms: u64) -> Step {
        if self.asked().is_some() || now_ms < self.settle_until {
            return Step::None;
        }
        match self.next_idle() {
            Some(i) => {
                self.state[i] = State::Asked(now_ms);
                Step::Trim(i)
            }
            None => Step::None,
        }
    }

    /// Victim `i`'s Domain ended on its own, or was restarted: it is not ended again and a restart is a new Domain.
    pub fn on_domain(&mut self, i: usize, live: bool) {
        if i < self.victims {
            self.state[i] = if live { State::Idle } else { State::Ended };
        }
    }

    /// When the service next needs to wake without an event, in milliseconds; `None` when it can sleep
    /// on events: no pressure, or no victim left to ask.
    pub fn next_wake_ms(&self, now_ms: u64) -> Option<u64> {
        if !self.any_pressed() {
            return None;
        }
        match self.asked() {
            Some((_, at)) => Some(at.saturating_add(u64::from(self.cfg.trim_wait_ms))),
            None => self.next_idle().map(|_| self.settle_until.max(now_ms)),
        }
    }
}
