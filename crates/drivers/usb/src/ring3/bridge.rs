// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The kernel's half of a ring-3 class driver.
//!
//! The bridge stands where the class driver would stand, and trusts nothing it
//! reads from the region.

use azos_devif::outcome::{BAD_ARGUMENT, DENIED, NO_RESOURCE, OK};
use azos_rings::region::RingStep;
use azos_rings::Push;

use super::layout::{View, CTL_CAP};
use super::wire::{decode_sub, encode_comp, Event, Op, Reply, Request};
use crate::class::{Claim, UsbDevice};
use crate::hw::{Clock, Memory, Regs};
use crate::usbcore::pipe::{Dir, PipeEnd, PipeRings, Transfer};
use crate::usbcore::Usb;
use crate::{MAX_PIPES, PIPE_DEPTH};

/// Claims one placed driver holds at once.
pub const MAX_HELD: usize = 8;
/// Undecodable or out-of-contract slots after which [`Bridge::faulted`] says so.
const MAX_STRIKES: u32 = 8;

/// The DMA window: the memory the controller reaches on the driver's behalf.
#[derive(Clone, Copy, Debug)]
pub struct Window {
    /// Where the kernel reads and writes it.
    pub cpu: *mut u8,
    /// Where the controller does.
    pub bus: u64,
    pub len: usize,
}

// SAFETY: an address pair for memory the kernel owns; it is accessed through
// the pipes' transfers and the cache operations, never through a reference.
unsafe impl Send for Window {}

impl Window {
    /// The bus and CPU address of `len` bytes at `off`, if they lie inside the
    /// window.
    pub fn translate(&self, off: u64, len: u32) -> Option<(u64, *mut u8)> {
        let inside = off <= self.len as u64 && len as u64 <= self.len as u64 - off;
        if !inside && !cfg!(feature = "canary-window-unchecked") {
            return None;
        }
        Some((self.bus.wrapping_add(off), self.cpu.wrapping_add(off as usize)))
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Held {
    /// Offered, the Attach event not yet in the ring.
    Offer,
    /// The driver knows it.
    Live,
    /// Gone, the Detach event not yet in the ring.
    Retire,
}

#[derive(Clone, Copy)]
struct Flight {
    tag: u32,
    cpu: *mut u8,
    len: u32,
    device_writes: bool,
}

// SAFETY: an address and a length for window memory the kernel owns; never dereferenced.
unsafe impl Send for Flight {}

struct PipeSlot<'q> {
    end: PipeEnd<'q>,
    claim: Claim,
    control: bool,
    /// A submission the core's ring had no room for.
    pending: Option<(Transfer, Flight)>,
    flights: [Option<Flight>; PIPE_DEPTH],
}

/// What a pass moved.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Pump {
    pub requests: u32,
    pub submitted: u32,
    pub completed: u32,
    /// Something was left in a ring the driver reads.
    pub to_driver: bool,
}

impl Pump {
    pub fn idle(&self) -> bool {
        self.requests | self.submitted | self.completed == 0 && !self.to_driver
    }
}

pub struct Bridge<'q> {
    rings: &'q [PipeRings; MAX_PIPES],
    window: Option<Window>,
    held: [Option<(Claim, Held, [u32; 3])>; MAX_HELD],
    pipes: [Option<PipeSlot<'q>>; MAX_PIPES],
    strikes: u32,
    cut: bool,
}

impl<'q> Bridge<'q> {
    /// A bridge with no window yet: it serves nothing until [`Bridge::arm`]. The
    /// kernel keeps one in a static and arms it once the controller is up.
    pub const fn unarmed(rings: &'q [PipeRings; MAX_PIPES]) -> Bridge<'q> {
        Bridge { rings, window: None, held: [None; MAX_HELD], pipes: [const { None }; MAX_PIPES], strikes: 0, cut: false }
    }

    pub fn new(rings: &'q [PipeRings; MAX_PIPES], window: Window) -> Bridge<'q> {
        let mut b = Bridge::unarmed(rings);
        b.arm(window);
        b
    }

    pub fn arm(&mut self, window: Window) {
        self.window = Some(window);
    }

    pub fn window(&self) -> Option<&Window> {
        self.window.as_ref()
    }

    /// Slots the driver sent that were out of contract since the last reset.
    pub fn strikes(&self) -> u32 {
        self.strikes
    }

    /// The driver has broken the contract often enough to be stopped.
    pub fn faulted(&self) -> bool {
        self.strikes >= MAX_STRIKES
    }

    /// Claims the driver holds now.
    pub fn held(&self) -> usize {
        self.held.iter().flatten().filter(|h| h.1 != Held::Retire).count()
    }

    /// The core offers `claim` to the driver (the proxy's `attach`, after the
    /// kernel's own admission). `false`: no room, the next driver is asked.
    pub fn offer(&mut self, claim: Claim, vid_pid: u32, triple: u32, speed_port: u32) -> bool {
        match self.held.iter_mut().find(|h| h.is_none()) {
            Some(slot) => {
                *slot = Some((claim, Held::Offer, [vid_pid, triple, speed_port]));
                true
            }
            None => false,
        }
    }

    /// The core took `claim` away (the proxy's `detach`). Its pipes are
    /// already gone from the core; the ends go back here.
    pub fn retire(&mut self, claim: Claim) {
        for p in self.pipes.iter_mut() {
            if p.as_ref().is_some_and(|s| s.claim == claim) {
                if let Some(mut s) = p.take() {
                    while s.end.cq.pop().is_some() {}
                }
            }
        }
        for h in self.held.iter_mut() {
            match h {
                Some((c, Held::Offer, _)) if *c == claim => *h = None,
                Some((c, st, _)) if *c == claim => *st = Held::Retire,
                _ => {}
            }
        }
    }

    fn live(&self, claim: Claim) -> bool {
        cfg!(feature = "canary-claim-unchecked")
            || self.held.iter().flatten().any(|h| h.0 == claim && h.1 == Held::Live)
    }

    /// One pass: events out, requests answered, submissions in, completions
    /// out. When it leaves something for the driver ([`Pump::to_driver`]) the
    /// caller rings the driver's door ([`View::ring_driver`]) once.
    pub fn pump<R: Regs, M: Memory, C: Clock>(
        &mut self,
        usb: &mut Usb<'q, R, M, C>,
        view: &View,
    ) -> Pump {
        let mut out = Pump::default();
        if self.cut || self.window.is_none() {
            return out;
        }
        let hello = view.hello();
        if hello != view.acked() {
            self.reset(usb, view);
            view.ack(hello);
            out.to_driver = true;
        }
        self.events(view, &mut out);
        self.requests(usb, view, &mut out);
        self.submissions(usb, view, &mut out);
        self.completions(usb, view, &mut out);
        out
    }

    fn events(&mut self, view: &View, out: &mut Pump) {
        let evt = view.evt();
        for h in self.held.iter_mut() {
            let Some((claim, st, ids)) = *h else { continue };
            let event = match st {
                Held::Offer => Event::Attach { claim, vid_pid: ids[0], triple: ids[1], speed_port: ids[2] },
                Held::Retire => Event::Detach { claim },
                Held::Live => continue,
            };
            if matches!(evt.try_push(&event.encode()), RingStep::Blocked) {
                break;
            }
            out.to_driver = true;
            *h = if st == Held::Offer { Some((claim, Held::Live, ids)) } else { None };
        }
    }

    fn requests<R: Regs, M: Memory, C: Clock>(
        &mut self,
        usb: &mut Usb<'q, R, M, C>,
        view: &View,
        out: &mut Pump,
    ) {
        let (req, rep) = (view.req(), view.rep());
        for _ in 0..CTL_CAP {
            if rep.len() >= CTL_CAP {
                break;
            }
            let mut w = [0u64; 2];
            if matches!(req.try_pop(&mut w), RingStep::Blocked) {
                break;
            }
            out.requests += 1;
            let Some(r) = Request::decode(w) else {
                self.strikes += 1;
                continue;
            };
            let (code, value) = self.serve(usb, r);
            let _ = rep.try_push(&Reply { seq: r.seq, code, value }.encode());
            out.to_driver = true;
        }
    }

    fn serve<R: Regs, M: Memory, C: Clock>(&mut self, usb: &mut Usb<'q, R, M, C>, r: Request) -> (u32, u64) {
        if !self.live(r.claim) {
            return (DENIED, 0);
        }
        match r.op {
            Op::Info => {
                let o = usb.session(r.claim).info(r.arg);
                (o.code, o.value)
            }
            Op::Endpoint => {
                let o = usb.session(r.claim).endpoint(r.arg);
                (o.code, o.value)
            }
            Op::Misbehaved => {
                let o = usb.session(r.claim).misbehaved();
                (o.code, o.value as u64)
            }
            Op::PipeOpen => {
                let o = usb.session(r.claim).pipe_open(r.arg);
                if o.code != OK {
                    return (o.code, 0);
                }
                let id = o.value as usize;
                let end = self.rings.get(id).and_then(|rings| PipeEnd::take(rings, id as u8));
                match (end, self.pipes.get_mut(id)) {
                    (Some(end), Some(slot @ None)) => {
                        *slot = Some(PipeSlot { end, claim: r.claim, control: r.arg as u8 == 0, pending: None, flights: [None; PIPE_DEPTH] });
                        (OK, id as u64)
                    }
                    _ => {
                        let _ = usb.session(r.claim).pipe_close(id as u32);
                        (NO_RESOURCE, 0)
                    }
                }
            }
            Op::PipeClose => {
                let id = r.arg as usize;
                match self.pipes.get_mut(id) {
                    Some(slot) if slot.as_ref().is_some_and(|s| s.claim == r.claim) => {
                        let o = usb.session(r.claim).pipe_close(id as u32);
                        if let Some(mut s) = slot.take() {
                            while s.end.cq.pop().is_some() {}
                        }
                        (o.code, 0)
                    }
                    Some(_) => (DENIED, 0),
                    None => (BAD_ARGUMENT, 0),
                }
            }
        }
    }

    fn submissions<R: Regs, M: Memory, C: Clock>(&mut self, usb: &mut Usb<'q, R, M, C>, view: &View, out: &mut Pump) {
        for id in 0..MAX_PIPES {
            let Some(slot) = self.pipes[id].as_mut() else { continue };
            let sub = view.sub(id);
            for _ in 0..PIPE_DEPTH {
                let (t, flight) = match slot.pending.take() {
                    Some(p) => p,
                    None => {
                        let mut w = [0u64; 4];
                        if matches!(sub.try_pop(&mut w), RingStep::Blocked) {
                            break;
                        }
                        match decode_sub(w).filter(|(p, _)| *p as usize == id).and_then(|(_, t)| self.window.as_ref().and_then(|w| w.translate(t.buf, t.len)).map(|a| (t, a))) {
                            Some((t, (bus, cpu))) => {
                                let from_dev = match (slot.control, t.dir) {
                                    (true, _) => t.setup[0] & 0x80 != 0,
                                    (false, d) => d == Dir::In,
                                };
                                (Transfer { buf: bus, ..t }, Flight { tag: t.tag, cpu, len: t.len, device_writes: from_dev })
                            }
                            None => {
                                self.strikes += 1;
                                continue;
                            }
                        }
                    }
                };
                let Some(free) = slot.flights.iter().position(|f| f.is_none()) else {
                    slot.pending = Some((t, flight));
                    break;
                };
                if !flight.device_writes && !cfg!(feature = "canary-bridge-no-sync") {
                    usb.controller().mem().to_device(flight.cpu, flight.len as usize);
                }
                match slot.end.sq.push(t) {
                    Push::Pushed => {
                        slot.flights[free] = Some(flight);
                        out.submitted += 1;
                    }
                    Push::Full(t) => {
                        slot.pending = Some((t, flight));
                        break;
                    }
                    Push::Dropped => {}
                }
            }
        }
    }

    fn completions<R: Regs, M: Memory, C: Clock>(
        &mut self,
        usb: &mut Usb<'q, R, M, C>,
        view: &View,
        out: &mut Pump,
    ) {
        for id in 0..MAX_PIPES {
            let Some(slot) = self.pipes[id].as_mut() else { continue };
            let comp = view.comp(id);
            while comp.len() < PIPE_DEPTH as u32 {
                let Some(c) = slot.end.cq.pop() else { break };
                if let Some(f) = slot.flights.iter_mut().find(|f| f.is_some_and(|f| f.tag == c.tag)) {
                    if let Some(f) = f.take() {
                        if f.device_writes && !cfg!(feature = "canary-bridge-no-sync") {
                            let n = (c.actual as usize).min(f.len as usize);
                            usb.controller().mem().from_device(f.cpu, n);
                        }
                    }
                }
                let _ = comp.try_push(&encode_comp(id as u8, &c));
                out.completed += 1;
                out.to_driver = true;
            }
        }
    }

    /// The driver is not trusted any more: after a [`Bridge::reset`], nothing is
    /// offered again and a hello is not answered.
    pub fn cut_off(&mut self) {
        self.held = [None; MAX_HELD];
        self.cut = true;
    }

    /// A new instance of the driver said hello (or the old one is being
    /// stopped): close the pipes it had in the core, give the ends back, clear
    /// the region and offer every claim again, so the instance that waits for
    /// the acknowledgement finds them.
    pub fn reset<R: Regs, M: Memory, C: Clock>(&mut self, usb: &mut Usb<'q, R, M, C>, view: &View) {
        for id in 0..MAX_PIPES {
            if let Some(mut s) = self.pipes[id].take() {
                let _ = usb.session(s.claim).pipe_close(id as u32);
                while s.end.cq.pop().is_some() {}
            }
        }
        // SAFETY: the region is the kernel's and the old driver is stopped.
        unsafe { View::create(view.base, view.layout) };
        for h in self.held.iter_mut() {
            match h {
                Some((_, Held::Retire, _)) => *h = None,
                Some((_, st, _)) => *st = Held::Offer,
                None => {}
            }
        }
        self.strikes = 0;
    }
}
