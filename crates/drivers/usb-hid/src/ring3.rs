// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Ring-3 HID events. [`crate::HidClass`] stays as it is. [`RingSink`] is its [`Sink`]: one word per event. The kernel drains those words into the kernel sink.
//! Admission stays in the kernel (`usb-authorize`). Only a claim the kernel authorized is offered.

use azos_devif::outcome::{NO_RESOURCE, OK, UNSUPPORTED};
use azos_devif::Out;
use azos_rings::region::{RingStep, SpscRing};
use azos_usb::class::{Claim, Host, Match, UsbClass};
use azos_usb::hw::{Clock, Memory, Regs};
use azos_usb::ring3::{Bridge, View, Window};
use azos_usb::usbcore::Usb;

use crate::authorize::{conflicting_class, decide, record, Facts, Policy, Reason};
use crate::driver::{HidClass, Sink, MAX_BINDS};

pub const POLICY: Policy = Policy { admit_hid: true, max_tier: u8::MAX, refuse_composite: false };

pub const EVENT_CAP: u32 = 256;
pub const UPPER_BYTES: usize = SpscRing::bytes(EVENT_CAP);
/// Type byte: the interface is gone.
const GONE: u64 = 0xff;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Item {
    Event { dev: u8, ty: u16, code: u16, value: u32 },
    Gone { dev: u8 },
}

fn pack(dev: u8, ty: u64, code: u16, value: u32) -> u64 {
    dev as u64 | ty << 8 | (code as u64) << 16 | (value as u64) << 32
}

/// What the word means. `None` when it names an interface this driver does not have.
pub fn unpack(w: u64) -> Option<Item> {
    let (dev, ty, code, value) = (w as u8, (w >> 8) as u8, (w >> 16) as u16, (w >> 32) as u32);
    if dev as usize >= MAX_BINDS && !cfg!(feature = "canary-ring3-event-dev") {
        return None;
    }
    Some(if ty as u64 == GONE { Item::Gone { dev } } else { Item::Event { dev, ty: ty as u16, code, value } })
}

pub struct RingSink {
    ring: SpscRing,
    /// A word landed since [`RingSink::take_pushed`]. The kernel still owes a wake.
    pushed: bool,
    pub dropped: u32,
}

impl RingSink {
    pub fn new(base: usize) -> RingSink {
        RingSink { ring: SpscRing { base, cap: EVENT_CAP }, pushed: false, dropped: 0 }
    }

    pub fn take_pushed(&mut self) -> bool {
        core::mem::take(&mut self.pushed)
    }

    fn put(&mut self, w: u64) {
        match self.ring.try_push(w) {
            RingStep::Blocked => self.dropped = self.dropped.saturating_add(1),
            _ => self.pushed = true,
        }
    }
}

impl Sink for RingSink {
    fn event(&mut self, dev: u8, ty: u16, code: u16, value: u32) {
        if ty < GONE as u16 {
            self.put(pack(dev, ty as u64, code, value));
        }
    }

    fn gone(&mut self, dev: u8) {
        self.put(pack(dev, GONE, 0, 0));
    }
}

/// The driver's own words. One that names no interface counts in `strikes` and is dropped.
pub fn drain(ring: &SpscRing, sink: &mut dyn Sink, strikes: &mut u32) -> u32 {
    let mut n = 0;
    while n < EVENT_CAP {
        let (step, w) = ring.try_pop();
        if matches!(step, RingStep::Blocked) {
            break;
        }
        n += 1;
        match unpack(w) {
            Some(Item::Event { dev, ty, code, value }) => sink.event(dev, ty, code, value),
            Some(Item::Gone { dev }) => sink.gone(dev),
            None => *strikes += 1,
        }
    }
    n
}

/// How far a claim got before the driver is shown it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stage {
    Free,
    /// Taken from the core, not yet looked at.
    New,
    Offered,
    /// Policy refused it. Held here until the device leaves.
    Refused,
}

#[derive(Clone, Copy)]
struct Entry {
    stage: Stage,
    claim: Claim,
    vid_pid: u32,
    triple: u32,
    speed_port: u32,
}

const FREE: Entry = Entry { stage: Stage::Free, claim: Claim(0), vid_pid: 0, triple: 0, speed_port: 0 };

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Turn {
    /// Address of the word a sleeping driver waits on (`SYS_FUTEX_WAKE`'s kernel twin).
    pub wake_driver: Option<usize>,
    pub events: u32,
    /// Cut off this turn after breaking the region contract. Pipes are closed, and nothing more is offered.
    pub cut_off: bool,
}

/// Kernel stand-in for [`HidClass`]. The `usb-authorize` record is written here, and only a device the policy accepted is offered.
pub struct Proxy<'q> {
    bridge: Bridge<'q>,
    view: View,
    policy: Policy,
    entries: [Entry; MAX_BINDS],
    cut: bool,
    strikes: u32,
}

impl<'q> Proxy<'q> {
    pub const fn new(bridge: Bridge<'q>, view: View, policy: Policy) -> Proxy<'q> {
        Proxy { bridge, view, policy, entries: [FREE; MAX_BINDS], cut: false, strikes: 0 }
    }

    pub const fn rule() -> Match {
        HidClass::rule()
    }

    pub fn bridge(&self) -> &Bridge<'q> {
        &self.bridge
    }

    pub fn arm(&mut self, view: View, window: Window) {
        self.view = view;
        self.bridge.arm(window);
    }

    pub fn offered(&self) -> usize {
        self.entries.iter().filter(|e| e.stage == Stage::Offered).count()
    }

    /// After the core's service. A cut-off driver is left alone.
    pub fn poll<R: Regs, M: Memory, C: Clock>(&mut self, usb: &mut Usb<'q, R, M, C>, sink: &mut dyn Sink) -> Turn {
        let mut turn = Turn::default();
        if self.cut {
            return turn;
        }
        for e in self.entries.iter_mut().filter(|e| e.stage == Stage::New) {
            let Some(d) = usb.facts(e.claim, conflicting_class) else {
                *e = FREE;
                continue;
            };
            let facts = Facts { root_port: d.root_port, vid_pid: e.vid_pid, triple: e.triple, tier: d.tier, composite_conflict: d.composite_conflict };
            let reason = if cfg!(feature = "canary-ring3-no-admission") { Reason::Authorized } else { decide(&self.policy, &facts) };
            record(&facts, reason);
            e.stage = if reason == Reason::Authorized && self.bridge.offer(e.claim, e.vid_pid, e.triple, e.speed_port) {
                Stage::Offered
            } else {
                Stage::Refused
            };
        }
        let pump = self.bridge.pump(usb, &self.view);
        if pump.to_driver {
            turn.wake_driver = self.view.ring_driver();
        }
        let ring = SpscRing { base: self.view.upper(), cap: EVENT_CAP };
        turn.events = drain(&ring, sink, &mut self.strikes);
        if self.bridge.faulted() || self.strikes >= MAX_STRIKES {
            self.bridge.reset(usb, &self.view);
            self.bridge.cut_off();
            self.cut = true;
            turn.cut_off = true;
        }
        turn
    }
}

/// Unknown-interface words accepted before the driver is cut off.
const MAX_STRIKES: u32 = 8;

impl UsbClass for Proxy<'_> {
    fn attach(&mut self, claim: u64, vid_pid: u32, triple: u32, speed_port: u32) -> Out<u32> {
        let c = Claim(claim);
        if c.is_device_scope() || self.cut {
            return Out::new(UNSUPPORTED, 0);
        }
        let Some(e) = self.entries.iter_mut().find(|e| e.stage == Stage::Free) else {
            return Out::new(NO_RESOURCE, 0);
        };
        *e = Entry { stage: Stage::New, claim: c, vid_pid, triple, speed_port };
        Out::new(OK, 0)
    }

    fn detach(&mut self, claim: u64) -> Out<u32> {
        let c = Claim(claim);
        if let Some(e) = self.entries.iter_mut().find(|e| e.stage != Stage::Free && e.claim == c) {
            if e.stage == Stage::Offered {
                self.bridge.retire(c);
            }
            *e = FREE;
        }
        Out::new(OK, 0)
    }
}
