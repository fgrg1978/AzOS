// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Ring-3 HID events. [`crate::HidClass`] stays as it is. [`RingSink`] is its [`Sink`]: one word per event. The kernel drains those words into the kernel sink.
//! Admission stays in the kernel (`usb-authorize`). Only a claim the kernel authorized is offered, and the driver says which claim each interface number is, so the kernel can hold one's keys.

use azos_devif::outcome::{NO_RESOURCE, OK, UNSUPPORTED};
use azos_devif::Out;
use azos_rings::region::{RingStep, SharedMap, SpscRing};
use azos_usb::class::{Claim, Controllers, Match, UsbClass};
use azos_usb::confirm::{RootPort, Subject};
use azos_usb::ring3::{Bridge, View, Window, MAX_HELD};

use crate::authorize::{conflicting_class, decide, record, Facts, Policy, Reason};
use crate::driver::{has_place, HidClass, Sink, MAX_BINDS};

const _: () = assert!(MAX_BINDS <= MAX_HELD, "an interface with a place is offered to the driver");

pub const POLICY: Policy = Policy { admit_hid: true, max_tier: u8::MAX, refuse_composite: false };

pub const EVENT_CAP: u32 = 256;
pub const UPPER_BYTES: usize = SpscRing::bytes(EVENT_CAP);
/// Type byte: the interface is gone.
const GONE: u64 = 0xff;
/// Type byte: the interface number names a claim. Code: it has keys. Value: slot, interface, controller.
const BOUND: u64 = 0xfe;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Item {
    Event { dev: u8, ty: u16, code: u16, value: u32 },
    Gone { dev: u8 },
    Bound { dev: u8, controller: u8, slot: u8, iface: u8, keys: bool },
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
    Some(match ty as u64 {
        GONE => Item::Gone { dev },
        BOUND => Item::Bound { dev, controller: (value >> 16) as u8, slot: value as u8, iface: (value >> 8) as u8, keys: code != 0 },
        _ => Item::Event { dev, ty: ty as u16, code, value },
    })
}

pub struct RingSink {
    ring: SpscRing<'static>,
    /// A word landed since [`RingSink::take_pushed`]. The kernel still owes a wake.
    pushed: bool,
    pub dropped: u32,
}

impl RingSink {
    /// `upper` is the region's class rings. `None` when they are shorter than [`UPPER_BYTES`].
    pub fn new(upper: SharedMap<'static>) -> Option<RingSink> {
        Some(RingSink { ring: SpscRing::new(upper, EVENT_CAP)?, pushed: false, dropped: 0 })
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
        if ty < BOUND as u16 {
            self.put(pack(dev, ty as u64, code, value));
        }
    }

    fn gone(&mut self, dev: u8) {
        self.put(pack(dev, GONE, 0, 0));
    }

    fn bound(&mut self, dev: u8, claim: Claim, keys: bool) {
        self.put(pack(dev, BOUND, keys as u16, claim.slot() as u32 | (claim.iface() as u32) << 8 | (claim.controller() as u32) << 16));
    }
}

/// The driver's own words. One that names no interface counts in `strikes` and is dropped. A claim `offered` does not know has just left.
pub fn drain(ring: &SpscRing, sink: &mut dyn Sink, strikes: &mut u32, offered: impl Fn(u8, u8, u8) -> Option<Claim>) -> u32 {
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
            Some(Item::Bound { dev, controller, slot, iface, keys }) => {
                if let Some(claim) = offered(controller, slot, iface) {
                    sink.bound(dev, claim, keys);
                }
            }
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
    /// The device left. The sink is told on the next turn.
    Left,
}

#[derive(Clone, Copy)]
struct Entry {
    stage: Stage,
    claim: Claim,
    vid_pid: u32,
    triple: u32,
    speed_port: u32,
}

impl Entry {
    fn port(&self) -> RootPort {
        RootPort { controller: self.claim.controller(), port: self.speed_port as u8 }
    }
}

const FREE: Entry = Entry { stage: Stage::Free, claim: Claim(0), vid_pid: 0, triple: 0, speed_port: 0 };

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Turn {
    /// Address of the word a sleeping driver waits on (`SYS_FUTEX_WAKE`'s kernel twin).
    pub wake_driver: Option<usize>,
    pub events: u32,
    /// Answers for a removed device dropped this turn: the driver made no room for them.
    pub lost: u32,
    /// Cut off this turn after breaking the region contract. Pipes are closed, and nothing more is offered.
    pub cut_off: bool,
}

/// Kernel stand-in for [`HidClass`]. The `usb-authorize` record is written here, and only a device the policy accepted is offered.
pub struct Proxy<'q> {
    bridge: Bridge<'q>,
    /// The region and the driver's event ring in it. `None` until [`Proxy::arm`].
    region: Option<(View, SpscRing<'static>)>,
    policy: Policy,
    entries: [Entry; MAX_BINDS],
    cut: bool,
    strikes: u32,
}

impl<'q> Proxy<'q> {
    pub const fn new(bridge: Bridge<'q>, policy: Policy) -> Proxy<'q> {
        Proxy { bridge, region: None, policy, entries: [FREE; MAX_BINDS], cut: false, strikes: 0 }
    }

    pub const fn rule() -> Match {
        HidClass::rule()
    }

    pub fn bridge(&self) -> &Bridge<'q> {
        &self.bridge
    }

    /// The region the driver is served from. One without room for the event ring is none, and nothing is served.
    pub fn place(&mut self, view: View) {
        self.region = view.upper().and_then(|upper| SpscRing::new(upper, EVENT_CAP)).map(|ring| (view, ring));
    }

    /// `window` is the slice of the region `view` that is mapped for controller `index`.
    pub fn arm(&mut self, view: View, index: u8, window: Window) {
        self.place(view);
        self.bridge.arm(index, window);
    }

    pub fn offered(&self) -> usize {
        self.entries.iter().filter(|e| e.stage == Stage::Offered).count()
    }

    /// After the core's service. A cut-off driver is left alone.
    pub fn poll(&mut self, usb: &mut dyn Controllers, sink: &mut dyn Sink) -> Turn {
        let mut turn = Turn::default();
        let Some((view, ring)) = self.region.filter(|_| !self.cut) else { return turn };
        for e in self.entries.iter_mut().filter(|e| e.stage == Stage::Left) {
            sink.left(e.claim);
            *e = FREE;
        }
        for e in self.entries.iter_mut().filter(|e| e.stage == Stage::New) {
            let Some(d) = usb.facts(e.claim, conflicting_class) else {
                *e = FREE;
                continue;
            };
            let facts = Facts { root_port: d.root_port, vid_pid: e.vid_pid, triple: e.triple, tier: d.tier, composite_conflict: d.composite_conflict };
            let reason = if cfg!(feature = "canary-ring3-no-admission") { Reason::Authorized } else { decide(&self.policy, &facts) };
            record(e.claim.controller(), &facts, reason);
            if reason == Reason::Authorized {
                sink.seen(&Subject {
                    claim: e.claim,
                    root_port: d.root_port,
                    vid_pid: e.vid_pid,
                    triple: e.triple,
                    before: d.before,
                    named: d.named,
                    unlisted: d.unlisted,
                    approved: d.approved,
                    contained: d.contained,
                });
            }
            e.stage = if reason == Reason::Authorized && self.bridge.offer(e.claim, e.vid_pid, e.triple, e.speed_port) {
                Stage::Offered
            } else {
                Stage::Refused
            };
        }
        let lost = self.bridge.lost();
        let pump = self.bridge.pump(usb, &view);
        turn.lost = self.bridge.lost() - lost;
        if pump.to_driver {
            turn.wake_driver = view.ring_driver();
        }
        let entries = &self.entries;
        turn.events = drain(&ring, sink, &mut self.strikes, |controller, slot, iface| {
            entries.iter().find(|e| e.stage == Stage::Offered && (e.claim.controller(), e.claim.slot(), e.claim.iface()) == (controller, slot, iface)).map(|e| e.claim)
        });
        if self.bridge.faulted() || self.strikes >= MAX_STRIKES {
            self.bridge.reset(usb, &view);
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
        let new = Entry { stage: Stage::New, claim: c, vid_pid, triple, speed_port };
        let free = self.entries.iter().filter(|e| e.stage == Stage::Free).count();
        let holds = self.entries.iter().any(|e| !matches!(e.stage, Stage::Free | Stage::Left) && e.port() == new.port());
        let Some(e) = self.entries.iter_mut().find(|e| e.stage == Stage::Free && has_place(free, holds)) else {
            return Out::new(NO_RESOURCE, 0);
        };
        *e = new;
        Out::new(OK, 0)
    }

    fn detach(&mut self, claim: u64) -> Out<u32> {
        let c = Claim(claim);
        if let Some(e) = self.entries.iter_mut().find(|e| !matches!(e.stage, Stage::Free | Stage::Left) && e.claim == c) {
            if e.stage == Stage::Offered {
                self.bridge.retire(c);
            }
            e.stage = Stage::Left;
        }
        Out::new(OK, 0)
    }
}
