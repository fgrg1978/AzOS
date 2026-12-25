// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The interrupt of one controller, as its handler sees it ([`Vector`]) and as the task that serves the controller judges it ([`Watch`]).
//! The handler wakes the task and reads nothing: the event ring is the task's. A message needs no acknowledge at the device.

use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

const NONE: u32 = u32::MAX;
/// Interrupts between two turns of the task that cut the vector. Event Handler Busy holds a sound controller at one or two.
pub const STORM: u32 = 64;
/// Lost interrupts in a row that end interrupt mode.
pub const MISSES: u32 = 3;

/// A controller's interrupt message, programmed and routed.
#[derive(Clone, Copy, Debug)]
pub struct Message {
    /// What the interrupt path reports for it.
    pub token: u32,
    /// Address of the MSI-X entry's vector control, 0 for an MSI.
    pub mask_at: usize,
}

pub struct Vector {
    /// [`Message::token`].
    token: AtomicU32,
    taken: AtomicU32,
    since_turn: AtomicU32,
    cut: AtomicBool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Act {
    Wake,
    /// Turn the interrupt off at the device, and wake the task.
    Cut,
}

/// What the task finds at the start of a turn.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Seen {
    pub taken: u32,
    pub cut: bool,
}

impl Vector {
    pub const fn new() -> Vector {
        Vector { token: AtomicU32::new(NONE), taken: AtomicU32::new(0), since_turn: AtomicU32::new(0), cut: AtomicBool::new(false) }
    }

    /// Before the controller may interrupt.
    pub fn arm(&self, token: u32) {
        self.token.store(token, Ordering::Release);
    }

    /// The controller did not start. Its token may be another's later.
    pub fn disarm(&self) {
        self.token.store(NONE, Ordering::Release);
    }

    /// Interrupt context. `None`: not this controller's.
    pub fn fire(&self, token: u32) -> Option<Act> {
        if token == NONE || self.token.load(Ordering::Acquire) != token {
            return None;
        }
        self.taken.fetch_add(1, Ordering::Release);
        if self.since_turn.fetch_add(1, Ordering::Relaxed) >= STORM {
            self.cut.store(true, Ordering::Release);
        }
        Some(if self.cut.load(Ordering::Acquire) { Act::Cut } else { Act::Wake })
    }

    /// The task's turn starts, before it looks at the ring.
    pub fn turn(&self) -> Seen {
        self.since_turn.store(0, Ordering::Relaxed);
        Seen { taken: self.taken.load(Ordering::Acquire), cut: self.cut.load(Ordering::Acquire) }
    }

    /// The task polls from now on. One more interrupt is cut.
    pub fn stop(&self) {
        self.cut.store(true, Ordering::Release);
    }
}

impl Default for Vector {
    fn default() -> Self {
        Vector::new()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Health {
    Fine,
    /// An event waited, and its interrupt never came.
    Lost,
    /// [`MISSES`] in a row: poll.
    Dead,
    /// The vector fired with nothing to say, and was cut: poll.
    Storm,
}

/// The task's judgement of one [`Vector`]. An event the task finds after a sleep nobody ended, with no interrupt, is only a suspect: its interrupt may be on its way ([`crate::xhci::regs::imod`]). It is lost when none came by the next turn.
pub struct Watch {
    on: bool,
    /// An interrupt has arrived, so the route works.
    proven: bool,
    suspect: bool,
    taken: u32,
    in_a_row: u32,
    /// Interrupts lost so far.
    pub lost: u32,
}

impl Watch {
    pub const fn new(on: bool) -> Watch {
        Watch { on, proven: false, suspect: false, taken: 0, in_a_row: 0, lost: 0 }
    }

    /// The controller interrupts, and has done so, and nothing says that it stopped.
    pub fn works(&self) -> bool {
        self.on && self.proven && !self.suspect && self.in_a_row == 0
    }

    /// After a turn. `ran_out`: the sleep before it ran out. `found`: its first look at the ring found an event.
    pub fn turn(&mut self, seen: Seen, ran_out: bool, found: bool) -> Health {
        if !self.on {
            return Health::Fine;
        }
        if seen.cut {
            self.on = false;
            return Health::Storm;
        }
        let suspect = core::mem::replace(&mut self.suspect, false);
        if seen.taken != self.taken {
            self.taken = seen.taken;
            self.proven = true;
            self.in_a_row = 0;
            return Health::Fine;
        }
        self.suspect = ran_out && found;
        if !suspect {
            return Health::Fine;
        }
        self.lost = self.lost.saturating_add(1);
        self.in_a_row += 1;
        if self.in_a_row < MISSES {
            return Health::Lost;
        }
        self.on = false;
        Health::Dead
    }
}
