// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The general-purpose events. The kernel turned off the register a fired event is in and left its status; here its method runs and the register comes back
//! on (ACPI 6.5, 5.6.4). An event is on only with a method (`_Lxx` level, `_Exx` edge), and not when a device only wakes the machine with it.

use crate::firmware::{Firmware, Hardware};
use alloc::vec::Vec;
use azos_aml::{Id, Namespace, Object};
use azos_drvkit::PortIo;

/// `half` status ports from `first` (a 1 written clears its event), then as many enable ports, a byte for 8 events each.
struct Registers<P> {
    io: P,
    first: u16,
    half: u16,
}

impl<P: PortIo> Registers<P> {
    fn status(&self, i: u16) -> u8 {
        self.io.inb(self.first + i)
    }
    fn clear(&self, i: u16, events: u8) {
        self.io.outb(self.first + i, events);
    }
    fn enable(&self, i: u16, events: u8) {
        self.io.outb(self.first + self.half + i, events);
    }
}

struct Event {
    number: u16,
    level: bool,
    method: Id,
}

/// What one look at the events did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Looked {
    pub served: u32,
    /// Turned off: the method failed.
    pub lost: u32,
}

/// Whether a count that went from `before` to `now` is told: at 1, 2, 4, 8 and so on, for an event may fire for ever.
pub fn told(before: u32, now: u32) -> bool {
    now.checked_ilog2() > before.checked_ilog2()
}

/// Acknowledge the events' line with the handle its binding answered, or the line's own when it answered none: the kernel
/// refuses any other. The refusal is the caller's to tell.
pub fn acknowledge<H: Copy, E>(bound: Option<H>, line: H, ack: impl FnOnce(H) -> Result<(), E>) -> Result<(), E> {
    ack(bound.unwrap_or(line))
}

pub struct Events<P> {
    regs: Registers<P>,
    served: Vec<Event>,
}

/// `_L1F`: level, 0x1F.
fn event_of(name: [u8; 4]) -> Option<(u16, bool)> {
    let level = match &name[..2] {
        b"_L" => true,
        b"_E" => false,
        _ => return None,
    };
    let digit = |c: u8| char::from(c).to_digit(16).filter(|_| !c.is_ascii_lowercase());
    Some(((digit(name[2])? << 4 | digit(name[3])?) as u16, level))
}

impl<P: PortIo> Events<P> {
    /// `half` status registers of 8 events from port `first`, then the enable ones. `wakes` are the events of the devices' `_PRW`.
    pub fn new(io: P, first: u16, half: u16, ns: &Namespace<'_>, wakes: &[u64]) -> Self {
        let gpe = ns.child(Id::ROOT, *b"_GPE");
        let served: Vec<Event> = ns
            .nodes()
            .filter(|&n| n != Id::ROOT && Some(ns.parent(n)) == gpe)
            .filter_map(|n| event_of(ns.name(n)).map(|(number, level)| Event { number, level, method: n }))
            .filter(|e| e.number < half * 8 && !wakes.contains(&u64::from(e.number)))
            .collect();
        let regs = Registers { io, first, half };
        for i in 0..half {
            regs.clear(i, 0xFF);
        }
        let mut events = Events { regs, served };
        events.enable_all();
        events
    }

    pub fn count(&self) -> usize {
        self.served.len()
    }

    /// Every register, whatever the kernel had turned off: it tells the service after it turns one off, so none stays off unseen.
    fn enable_all(&mut self) {
        for i in 0..self.regs.half {
            let on = self.served.iter().filter(|e| e.number / 8 == i).fold(0u8, |m, e| m | 1 << (e.number % 8));
            self.regs.enable(i, on);
        }
    }

    /// Serve what fired. A method that fails is not run again: its event would fire for ever.
    pub fn serve<H: Hardware>(&mut self, ns: &mut Namespace<'_>, fw: &mut Firmware<H>) -> Looked {
        let mut did = Looked::default();
        for i in 0..self.regs.half {
            let fired = self.regs.status(i);
            let regs = &self.regs;
            self.served.retain(|e| {
                let bit = 1u8 << (e.number % 8);
                if e.number / 8 != i || fired & bit == 0 {
                    return true;
                }
                if !e.level {
                    regs.clear(i, bit);
                }
                let ran = ns.evaluate(e.method, &[], fw).is_ok();
                if e.level {
                    regs.clear(i, bit);
                }
                *(if ran { &mut did.served } else { &mut did.lost }) += 1;
                ran
            });
        }
        self.enable_all();
        did
    }
}

/// The event a `_PRW` names in block 0. A package names one of another block.
pub fn wake_event(prw: &Object) -> Option<u64> {
    match prw {
        Object::Package(p) => match p.first() {
            Some(Object::Integer(n)) => Some(*n),
            _ => None,
        },
        _ => None,
    }
}
