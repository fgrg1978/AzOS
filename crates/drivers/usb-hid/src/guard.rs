// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The kernel's sink behind [`azos_usb::confirm`]: keys of a device that is not trusted are its code, and nothing else sees them.
//! It stands after the driver, so the kernel placement and the ring-3 one pass the same check. A pointer's events are not held, and those of a device that came while the machine was contained are dropped.

use azos_input_wire::event::*;
use azos_usb::class::Claim;
use azos_usb::confirm::{Gate, Kind, Standing, Subject};

use crate::driver::{Sink, MAX_BINDS};

/// What a key says to the gate.
fn typed(code: u16) -> Option<u8> {
    match code {
        KEY_ENTER | KEY_KPENTER => Some(b'\r'),
        KEY_BACKSPACE => Some(0x7f),
        _ => key_digit(code),
    }
}

const WORDS: usize = (BTN_MOUSE as usize).div_ceil(64);

#[derive(Clone, Copy)]
struct Dev {
    claim: Claim,
    /// Set once it left the machine.
    parted: Option<Parted>,
    /// Keys whose press was swallowed: their repeats and their release are too.
    swallowed: [u64; WORDS],
}

/// What a device might do when it left. The gate has forgotten it, and a driver in ring 3 may still owe its last events: the
/// release of a key, or whatever a device that was not let in sent.
#[derive(Clone, Copy)]
struct Parted {
    types: bool,
    moves: bool,
}

impl Dev {
    fn swallow(&mut self, code: u16) {
        self.swallowed[code as usize / 64] |= 1 << (code % 64);
    }

    /// Whether this event belongs to a swallowed press. The release ends it.
    fn is_swallowed(&mut self, code: u16, value: u32) -> bool {
        let (word, bit) = (&mut self.swallowed[code as usize / 64], 1 << (code % 64));
        let was = *word & bit != 0;
        if value == 0 {
            *word &= !bit;
        }
        was
    }
}

pub struct Guard {
    devs: [Option<Dev>; MAX_BINDS],
}

impl Guard {
    pub const fn new() -> Guard {
        Guard { devs: [None; MAX_BINDS] }
    }

    /// The sink to give the driver for one turn.
    pub fn over<'a>(&'a mut self, gate: &'a mut Gate, sink: &'a mut dyn Sink, now_ms: u64) -> Guarded<'a> {
        Guarded { devs: &mut self.devs, gate, sink, now_ms }
    }
}

impl Default for Guard {
    fn default() -> Self {
        Guard::new()
    }
}

pub struct Guarded<'a> {
    devs: &'a mut [Option<Dev>; MAX_BINDS],
    gate: &'a mut Gate,
    sink: &'a mut dyn Sink,
    now_ms: u64,
}

impl Sink for Guarded<'_> {
    fn seen(&mut self, who: &Subject) {
        self.gate.seen(who, self.now_ms);
    }

    fn bound(&mut self, dev: u8, claim: Claim, keys: bool) {
        if let Some(d) = self.devs.get_mut(dev as usize) {
            *d = Some(Dev { claim, parted: None, swallowed: [0; WORDS] });
            if keys {
                self.gate.meet(claim, Kind::Keyboard);
            }
        }
    }

    fn event(&mut self, dev: u8, ty: u16, code: u16, value: u32) {
        // An interface nobody announced has no device to answer for it.
        let Some(d) = self.devs.get_mut(dev as usize).and_then(Option::as_mut) else { return };
        if ty != EV_KEY || code >= BTN_MOUSE {
            if ty != EV_SYN && self.gate.keys_only(d.claim) && !d.parted.is_some_and(|p| p.moves) {
                return;
            }
            return self.sink.event(dev, ty, code, value);
        }
        let trusted = self.gate.meet(d.claim, Kind::Keyboard) == Standing::Trusted || d.parted.is_some_and(|p| p.types);
        if d.is_swallowed(code, value) {
            return;
        }
        if !trusted {
            if value == 1 {
                d.swallow(code);
                if let Some(b) = typed(code) {
                    self.gate.text(d.claim, b);
                }
            }
            return;
        }
        self.sink.event(dev, ty, code, value);
    }

    fn trusted(&mut self, dev: u8) -> bool {
        let Some(d) = self.devs.get(dev as usize).and_then(Option::as_ref) else { return false };
        self.gate.meet(d.claim, Kind::Keyboard) == Standing::Trusted
    }

    fn gone(&mut self, dev: u8) {
        if let Some(d) = self.devs.get_mut(dev as usize) {
            *d = None;
        }
        self.sink.gone(dev);
    }

    fn left(&mut self, claim: Claim) {
        // The first of its interfaces to leave speaks for all: after it the gate knows none.
        let parted = Parted { types: self.gate.lets_type(claim), moves: !self.gate.keys_only(claim) };
        for d in self.devs.iter_mut().flatten().filter(|d| d.parted.is_none() && d.claim.same_device(claim)) {
            d.parted = Some(parted);
        }
        self.gate.forget(claim);
    }
}
