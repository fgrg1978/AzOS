// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The kernel's half of a ring-3 class driver. It stands where the driver would, and trusts nothing it reads from the region.

use azos_devif::outcome::{BAD_ARGUMENT, DENIED, GONE, NO_RESOURCE, OK};
use azos_devif::Out;
use azos_rings::region::RingStep;
use azos_rings::Push;

use super::layout::{View, CTL_CAP};
use super::wire::{decode_sub, encode_comp, encode_open, Event, Op, Reply, Request};
use crate::class::{Claim, Controllers, UsbDevice};
use crate::usbcore::pipe::{Completion, Dir, PipeEnd, PipeRings, Status, Transfer};
use crate::{HC_MAX, MAX_PIPES, PIPE_DEPTH};

/// Claims one placed driver holds at once.
pub const MAX_HELD: usize = {
    let hid = azos_limits::USB_HID_MAX_IFACES as usize;
    if hid > 8 { hid } else { 8 }
};
/// Undecodable or out-of-contract slots after which [`Bridge::faulted`] says so.
const MAX_STRIKES: u32 = 8;
/// Pumps a removed device's pipe or `Detach` waits on a full ring the driver does not read; then it is dropped, counted and struck.
const GONE_STALL: u32 = 64;

/// One slice of the DMA window: the memory one controller reaches on the driver's behalf.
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
    /// The bus and CPU address of `len` bytes at `off`, if they lie inside the slice.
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
    /// Gone, the Detach event not yet in the ring; the pumps it found the event ring full.
    Retire(u32),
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
    /// Its number in the core. The driver knows it by the index of this slot.
    number: u32,
    end: PipeEnd<'q>,
    claim: Claim,
    /// Which open of its id this is.
    generation: u16,
    control: bool,
    /// A submission the core's ring had no room for.
    pending: Option<(Transfer, Flight)>,
    flights: [Option<Flight>; PIPE_DEPTH],
    /// Its device was removed: every transfer still owed is answered [`Status::Disconnected`], then the slot goes.
    gone: bool,
    /// Pumps since it was gone that left answers owed.
    stalled: u32,
}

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
    rings: &'q [PipeRings],
    /// By controller. A device of one without a slice is not offered.
    windows: [Option<Window>; HC_MAX],
    held: [Option<(Claim, Held, [u32; 3])>; MAX_HELD],
    pipes: [Option<PipeSlot<'q>>; MAX_PIPES],
    /// Opens of each pipe id. A transfer names the open it was queued for, so one left by an earlier device never runs on the next.
    opens: [u16; MAX_PIPES],
    strikes: u32,
    /// Completions and `Detach` events owed to a driver that read none of them and were dropped.
    lost: u32,
    cut: bool,
}

impl<'q> Bridge<'q> {
    /// No window yet: nothing is served until [`Bridge::arm`].
    pub const fn unarmed(rings: &'q [PipeRings]) -> Bridge<'q> {
        Bridge { rings, windows: [None; HC_MAX], held: [None; MAX_HELD], pipes: [const { None }; MAX_PIPES], opens: [0; MAX_PIPES], strikes: 0, lost: 0, cut: false }
    }

    /// `window` is the slice of the first controller.
    pub fn new(rings: &'q [PipeRings], window: Window) -> Bridge<'q> {
        let mut b = Bridge::unarmed(rings);
        b.arm(0, window);
        b
    }

    /// `window` is mapped for controller `index`.
    pub fn arm(&mut self, index: u8, window: Window) {
        if let Some(w) = self.windows.get_mut(index as usize) {
            *w = Some(window);
        }
    }

    pub fn window(&self, index: u8) -> Option<&Window> {
        self.windows.get(index as usize)?.as_ref()
    }

    /// Every controller is up and none has a slice: the driver's hello is answered with nothing to serve, so it ends
    /// instead of waiting for an ack that never comes. `true` when it was told so.
    pub fn close_if_unarmed(&self, view: &View) -> bool {
        let unarmed = self.windows.iter().all(|w| w.is_none());
        if unarmed && !cfg!(feature = "canary-unarmed-silent") {
            view.say_nothing_to_serve();
        }
        unarmed
    }

    /// Slots the driver sent that were out of contract since the last reset.
    pub fn strikes(&self) -> u32 {
        self.strikes
    }

    /// Answers owed to the driver that it never made room for, dropped after [`GONE_STALL`] pumps.
    pub fn lost(&self) -> u32 {
        self.lost
    }

    pub fn faulted(&self) -> bool {
        self.strikes >= MAX_STRIKES
    }

    pub fn held(&self) -> usize {
        self.held.iter().flatten().filter(|h| !matches!(h.1, Held::Retire(_))).count()
    }

    /// The core offers `claim` after its own admission. `false`: no room, or no slice for its controller.
    pub fn offer(&mut self, claim: Claim, vid_pid: u32, triple: u32, speed_port: u32) -> bool {
        if self.window(claim.controller()).is_none() {
            return false;
        }
        match self.held.iter_mut().find(|h| h.is_none()) {
            Some(slot) => {
                *slot = Some((claim, Held::Offer, [vid_pid, triple, speed_port]));
                true
            }
            None => false,
        }
    }

    /// Pipes are already gone from the core. Each transfer the driver still waits for completes as
    /// [`Status::Disconnected`] before its `Detach` event; the ends come back here then.
    pub fn retire(&mut self, claim: Claim) {
        for p in self.pipes.iter_mut() {
            if p.as_ref().is_some_and(|s| s.claim == claim) {
                if cfg!(feature = "canary-unplug-drops-transfers") {
                    if let Some(mut s) = p.take() {
                        while s.end.cq.pop().is_some() {}
                    }
                } else if let Some(s) = p.as_mut() {
                    s.gone = true;
                }
            }
        }
        for h in self.held.iter_mut() {
            match h {
                Some((c, Held::Offer, _)) if *c == claim => *h = None,
                Some((c, st, _)) if *c == claim => *st = Held::Retire(0),
                _ => {}
            }
        }
    }

    fn live(&self, claim: Claim) -> bool {
        cfg!(feature = "canary-claim-unchecked")
            || self.held.iter().flatten().any(|h| h.0 == claim && h.1 == Held::Live)
    }

    /// If anything is left for the driver ([`Pump::to_driver`]), the caller rings its door once.
    pub fn pump(
        &mut self,
        usb: &mut dyn Controllers,
        view: &View,
    ) -> Pump {
        let mut out = Pump::default();
        if self.cut || self.windows.iter().all(|w| w.is_none()) {
            return out;
        }
        let hello = view.hello();
        if hello != view.acked() {
            self.reset(usb, view);
            view.ack(hello);
            out.to_driver = true;
        }
        self.requests(usb, view, &mut out);
        self.submissions(usb, view, &mut out);
        self.completions(usb, view, &mut out);
        self.unplugged(view, &mut out);
        self.events(view, &mut out);
        out
    }

    /// The transfers of removed devices' pipes, answered [`Status::Disconnected`]: the one the core had no room for, those
    /// the driver queued since, and those the core dropped unanswered. A slot whose answers all fit goes; one still owed
    /// answers after [`GONE_STALL`] pumps, for a driver that does not read or keeps queueing, goes too, and they are counted in [`Bridge::lost`].
    fn unplugged(&mut self, view: &View, out: &mut Pump) {
        for id in 0..MAX_PIPES {
            let Some(slot) = self.pipes[id].as_mut().filter(|s| s.gone) else { continue };
            let comp = view.comp(id);
            let sub = view.sub(id);
            let gone = |tag| encode_comp(id as u8, &Completion { tag, status: Status::Disconnected, actual: 0 });
            let mut fits = !self.rings.get(slot.number as usize).is_some_and(|r| !r.cq.is_empty());
            if let Some((t, _)) = slot.pending.filter(|_| fits) {
                fits = !matches!(comp.try_push(&gone(t.tag)), RingStep::Blocked);
                if fits {
                    slot.pending = None;
                    out.completed += 1;
                }
            }
            for f in slot.flights.iter_mut().filter(|f| f.is_some()) {
                if !fits {
                    break;
                }
                let tag = f.map_or(0, |f| f.tag);
                fits = !matches!(comp.try_push(&gone(tag)), RingStep::Blocked);
                if fits {
                    *f = None;
                    out.completed += 1;
                }
            }
            for _ in 0..PIPE_DEPTH {
                if !fits || comp.len() >= PIPE_DEPTH as u32 {
                    break;
                }
                let Some(t) = next_sub(view, id, slot.generation, &mut self.strikes) else { break };
                let _ = comp.try_push(&gone(t.tag));
                out.completed += 1;
            }
            fits &= sub.len() == 0;
            out.to_driver = true;
            if fits {
                self.pipes[id] = None;
                continue;
            }
            slot.stalled += 1;
            if slot.stalled < GONE_STALL || cfg!(feature = "canary-gone-pins-slots") {
                continue;
            }
            let owed = slot.pending.is_some() as u32 + slot.flights.iter().flatten().count() as u32 + sub.len();
            self.lost = self.lost.saturating_add(owed);
            self.strikes += 1;
            if let Some(mut s) = self.pipes[id].take() {
                while s.end.cq.pop().is_some() {}
            }
        }
    }

    fn events(&mut self, view: &View, out: &mut Pump) {
        let evt = view.evt();
        for h in self.held.iter_mut() {
            let Some((claim, st, ids)) = *h else { continue };
            let event = match st {
                Held::Offer => Event::Attach { claim, vid_pid: ids[0], triple: ids[1], speed_port: ids[2] },
                Held::Retire(_) if self.pipes.iter().flatten().any(|s| s.claim == claim) => continue,
                Held::Retire(_) => Event::Detach { claim },
                Held::Live => continue,
            };
            if matches!(evt.try_push(&event.encode()), RingStep::Blocked) {
                if let Some((_, Held::Retire(waited), _)) = h.as_mut() {
                    *waited += 1;
                }
                if matches!(*h, Some((_, Held::Retire(w), _)) if w >= GONE_STALL) && !cfg!(feature = "canary-gone-pins-slots") {
                    *h = None;
                    self.lost = self.lost.saturating_add(1);
                    self.strikes += 1;
                }
                continue;
            }
            out.to_driver = true;
            *h = if st == Held::Offer { Some((claim, Held::Live, ids)) } else { None };
        }
    }

    fn requests(
        &mut self,
        usb: &mut dyn Controllers,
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

    fn serve(&mut self, usb: &mut dyn Controllers, r: Request) -> (u32, u64) {
        if !self.live(r.claim) {
            return (DENIED, 0);
        }
        match r.op {
            Op::Info => ask(usb, r.claim, |d| d.info(r.arg)),
            Op::Endpoint => ask(usb, r.claim, |d| d.endpoint(r.arg)),
            Op::Misbehaved => ask(usb, r.claim, |d| d.misbehaved()),
            Op::Idle => ask(usb, r.claim, |d| d.idle(r.arg)),
            Op::PipeOpen => {
                let Some(id) = self.pipes.iter().position(|p| p.is_none()) else { return (NO_RESOURCE, 0) };
                let (code, number) = ask(usb, r.claim, |d| d.pipe_open(r.arg));
                if code != OK {
                    return (code, 0);
                }
                let end = self.rings.get(number as usize).and_then(|rings| PipeEnd::take(rings, number as u8));
                match end {
                    Some(end) => {
                        let generation = self.opens[id].wrapping_add(1);
                        self.opens[id] = generation;
                        self.pipes[id] = Some(PipeSlot { number: number as u32, end, claim: r.claim, generation, control: r.arg as u8 == 0, pending: None, flights: [None; PIPE_DEPTH], gone: false, stalled: 0 });
                        (OK, encode_open(id as u8, generation))
                    }
                    None => {
                        ask(usb, r.claim, |d| d.pipe_close(number as u32));
                        (NO_RESOURCE, 0)
                    }
                }
            }
            Op::StreamCancel => match self.pipes.get((r.arg & 0xffff) as usize) {
                Some(Some(s)) if s.claim == r.claim => ask(usb, r.claim, |d| d.stream_cancel(s.number, r.arg >> 16)),
                Some(_) => (DENIED, 0),
                None => (BAD_ARGUMENT, 0),
            },
            Op::PipeClose => {
                let id = r.arg as usize;
                match self.pipes.get_mut(id) {
                    Some(slot) => match slot.take_if(|s| s.claim == r.claim) {
                        Some(mut s) => {
                            let (code, _) = ask(usb, r.claim, |d| d.pipe_close(s.number));
                            while s.end.cq.pop().is_some() {}
                            (code, 0)
                        }
                        None => (DENIED, 0),
                    },
                    None => (BAD_ARGUMENT, 0),
                }
            }
        }
    }

    fn submissions(&mut self, usb: &mut dyn Controllers, view: &View, out: &mut Pump) {
        for id in 0..MAX_PIPES {
            let Some(slot) = self.pipes[id].as_mut().filter(|s| !s.gone) else { continue };
            // Offsets count from the start of its controller's slice, and reach no other.
            let slice = self.windows.get(slot.claim.controller() as usize).and_then(|w| w.as_ref());
            for _ in 0..PIPE_DEPTH {
                let (t, flight) = match slot.pending.take() {
                    Some(p) => p,
                    None => {
                        let Some(t) = next_sub(view, id, slot.generation, &mut self.strikes) else { break };
                        match slice.and_then(|s| s.translate(t.buf, t.len)) {
                            Some((bus, cpu)) => {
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
                    if let Some(m) = usb.mem(slot.claim) {
                        m.to_device(flight.cpu, flight.len as usize);
                    }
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

    fn completions(
        &mut self,
        usb: &mut dyn Controllers,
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
                            if let Some(m) = usb.mem(slot.claim) {
                                m.from_device(f.cpu, n);
                            }
                        }
                    }
                }
                let _ = comp.try_push(&encode_comp(id as u8, &c));
                out.completed += 1;
                out.to_driver = true;
            }
        }
    }

    pub fn cut_off(&mut self) {
        self.held = [None; MAX_HELD];
        self.cut = true;
    }

    /// A new instance said hello, or the old one is stopping: close its pipes, return the ends, clear the region, and offer every claim again for the ack.
    pub fn reset(&mut self, usb: &mut dyn Controllers, view: &View) {
        for id in 0..MAX_PIPES {
            if let Some(mut s) = self.pipes[id].take() {
                ask(usb, s.claim, |d| d.pipe_close(s.number));
                while s.end.cq.pop().is_some() {}
            }
        }
        view.clear();
        for h in self.held.iter_mut() {
            match h {
                Some((_, Held::Retire(_), _)) => *h = None,
                Some((_, st, _)) => *st = Held::Offer,
                None => {}
            }
        }
        self.strikes = 0;
    }
}

/// The next transfer the driver queued for open `generation` of pipe `id`. One for an earlier open is dropped, a slot that names no
/// transfer of the pipe is a strike. Looks at a ring's worth at most: the driver may be filling it.
fn next_sub(view: &View, id: usize, generation: u16, strikes: &mut u32) -> Option<Transfer> {
    for _ in 0..PIPE_DEPTH {
        let mut w = [0u64; 4];
        if matches!(view.sub(id).try_pop(&mut w), RingStep::Blocked) {
            return None;
        }
        match decode_sub(w) {
            Some((p, g, t)) if p as usize == id => {
                if g == generation || cfg!(feature = "canary-stale-sub-runs") {
                    return Some(t);
                }
            }
            _ => *strikes += 1,
        }
    }
    None
}

/// `f` on the device of `claim`, as a reply carries it.
fn ask<T: Into<u64>>(usb: &mut dyn Controllers, claim: Claim, f: impl Fn(&mut dyn UsbDevice) -> Out<T>) -> (u32, u64) {
    let mut reply = (GONE, 0);
    usb.with(claim, &mut |d| {
        let o = f(d);
        reply = (o.code, o.value.into());
    });
    reply
}
