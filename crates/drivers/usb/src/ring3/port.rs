// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Ring-3 half of a class driver: claim events, a [`UsbDevice`] per claim, pipe descriptors through the region's rings.
//! A transfer's `buf` is a window offset, because [`WindowMemory`] reports the offset as the bus address.

use core::cell::{Cell, RefCell};

use azos_devif::outcome::{BAD_ARGUMENT, DENIED, FAULT, NO_RESOURCE, OK};
use azos_devif::Out;
use azos_rings::region::RingStep;
use azos_rings::Push;

use super::layout::View;
use super::wire::{decode_comp, decode_open, encode_sub, Event, Op, Reply, Request};
use crate::class::{Claim, DeviceFacts, Host, UsbDevice};
use crate::hw::{DmaBuf, Memory, Quarantine, PAGE};
use crate::usbcore::pipe::{Completion, CoreEnd, PipeEnd, PipeRings, Status, Transfer};
use crate::usbcore::Text;
use crate::{HC_MAX, MAX_PIPES, PIPE_DEPTH};

pub trait Sys {
    /// The kernel announced it sleeps on the word at `addr`: wake it.
    fn wake(&mut self, addr: usize);
    /// Sleep until the driver door moves past `seen`. `false`: it timed out with the door where it was.
    fn park(&mut self, view: &View, seen: u32) -> bool;
    /// Monotonic microseconds.
    fn now_us(&mut self) -> u64;
}

/// Timeouts of a request after which the kernel is given up on.
const REPLY_PARKS: u32 = 8;
/// How long a pipe close waits: the kernel may be busy with a stop of each controller when the request arrives, and then does this one.
/// A wait with no time of its own ends there too, however often the kernel rings the door without answering.
const CLOSE_WAIT_US: u64 = (HC_MAX as u64 + 1) * crate::xhci::STOP_WORST_US;

struct Mirror<'q> {
    core: CoreEnd<'q>,
    /// The kernel's pipe, and its rings in the region. `None`: the kernel gave it to another open, and what is queued here waits for the `Detach`.
    pipe: Option<u8>,
    claim: Claim,
    /// Which open of the pipe this is: the kernel drops a transfer that names another.
    generation: u16,
    sub_pending: Option<Transfer>,
    comp_pending: Option<Completion>,
}

pub struct Port<'q, S: Sys> {
    view: View,
    sys: S,
    /// By controller.
    mem: [WindowMemory; HC_MAX],
    local: &'q [PipeRings; MAX_PIPES],
    /// By class ring, whose index is the pipe number the class driver knows.
    mirrors: [Option<Mirror<'q>>; MAX_PIPES],
    seq: u32,
    /// Completions the kernel wrote that did not decode.
    pub strikes: u32,
}

impl<'q, S: Sys> Port<'q, S> {
    pub fn new(view: View, sys: S, mem: [WindowMemory; HC_MAX], local: &'q [PipeRings; MAX_PIPES]) -> Port<'q, S> {
        Port { view, sys, mem, local, mirrors: [const { None }; MAX_PIPES], seq: 0, strikes: 0 }
    }

    pub fn view(&self) -> &View {
        &self.view
    }

    pub fn sys(&mut self) -> &mut S {
        &mut self.sys
    }

    /// Announce a fresh instance and wait for the kernel to reset the region and offer claims again.
    /// Nothing else may touch the port before this returns `true`: the kernel clears every ring while it answers.
    /// `false` at once when the kernel said it has nothing to serve ([`View::nothing_to_serve`]).
    pub fn hello(&mut self) -> bool {
        let n = self.view.say_hello();
        if let Some(addr) = self.view.ring_kernel() {
            self.sys.wake(addr);
        }
        let parks = Cell::new(0);
        let by = self.by(None);
        while self.view.acked() != n {
            if self.view.nothing_to_serve() || !self.sleep(&parks, None, by) {
                return false;
            }
        }
        true
    }

    /// A `Detach` drops the mirrors of that claim's pipes before the event is returned. The class driver first finds
    /// every transfer it queued on them completed: what the kernel answered, and [`Status::Disconnected`] for the rest.
    pub fn next_event(&mut self) -> Option<Event> {
        let evt = self.view.evt();
        loop {
            let mut w = [0u64; 4];
            if matches!(evt.try_pop(&mut w), RingStep::Blocked) {
                return None;
            }
            let Some(e) = Event::decode(w) else {
                self.strikes += 1;
                continue;
            };
            if let Event::Detach { claim } = e {
                for id in 0..MAX_PIPES {
                    if self.mirrors[id].as_ref().is_some_and(|m| m.claim == claim) {
                        self.unplugged(id);
                        self.mirrors[id] = None;
                    }
                }
            }
            return Some(e);
        }
    }

    /// The kernel answered every transfer of pipe `id` before the `Detach` of its claim. Those answers go to the class
    /// ring, and the transfers never sent complete as [`Status::Disconnected`].
    fn unplugged(&mut self, id: usize) {
        let Some(m) = self.mirrors[id].as_mut() else { return };
        if cfg!(feature = "canary-unplug-drops-transfers") {
            return;
        }
        if let Some(c) = m.comp_pending.take() {
            let _ = m.core.cq.push(c);
        }
        if let Some(pipe) = m.pipe {
            let comp = self.view.comp(pipe as usize);
            let mut w = [0u64; 2];
            while !matches!(comp.try_pop(&mut w), RingStep::Blocked) {
                match decode_comp(w).filter(|(p, _)| *p == pipe) {
                    Some((_, c)) => {
                        let _ = m.core.cq.push(c);
                    }
                    None => self.strikes += 1,
                }
            }
        }
        while let Some(t) = m.sub_pending.take().or_else(|| m.core.sq.pop()) {
            let _ = m.core.cq.push(Completion { tag: t.tag, status: Status::Disconnected, actual: 0 });
        }
    }

    /// Every call is a round trip on the request ring: setup, never the data path.
    pub fn session(&mut self, claim: Claim) -> RingSession<'_, 'q, S> {
        RingSession { port: RefCell::new(self), claim, parks: Cell::new(0) }
    }

    /// Move descriptors between the class rings and the region's. `true` when anything moved.
    pub fn pump(&mut self) -> bool {
        let mut moved = false;
        let mut submitted = false;
        let held = self.mirrors.iter().flatten().filter_map(|m| m.pipe).fold(0u128, |all, p| all | 1 << p);
        for pipe in (0..MAX_PIPES as u8).filter(|&p| held >> p & 1 == 0) {
            self.discard(pipe);
        }
        for m in self.mirrors.iter_mut().flatten() {
            let Some(pipe) = m.pipe else { continue };
            let sub = self.view.sub(pipe as usize);
            let comp = self.view.comp(pipe as usize);
            for _ in 0..PIPE_DEPTH {
                let Some(t) = m.sub_pending.take().or_else(|| m.core.sq.pop()) else { break };
                if matches!(sub.try_push(&encode_sub(pipe, m.generation, &t)), RingStep::Blocked) {
                    m.sub_pending = Some(t);
                    break;
                }
                moved = true;
                submitted = true;
            }
            for _ in 0..PIPE_DEPTH {
                if let Some(c) = m.comp_pending.take() {
                    if let Push::Full(c) = m.core.cq.push(c) {
                        m.comp_pending = Some(c);
                        break;
                    }
                    continue;
                }
                let mut w = [0u64; 2];
                if matches!(comp.try_pop(&mut w), RingStep::Blocked) {
                    break;
                }
                moved = true;
                match decode_comp(w).filter(|(p, _)| *p == pipe) {
                    Some((_, c)) => {
                        if let Push::Full(c) = m.core.cq.push(c) {
                            m.comp_pending = Some(c);
                        }
                    }
                    None => self.strikes += 1,
                }
            }
        }
        if submitted {
            if let Some(addr) = self.view.ring_kernel() {
                self.sys.wake(addr);
            }
        }
        moved
    }

    /// `None`: the kernel did not answer before `until`, or without one in [`REPLY_PARKS`] timeouts or [`CLOSE_WAIT_US`]. It may still serve the request.
    fn call(&mut self, claim: Claim, op: Op, arg: u32, parks: &Cell<u32>, until: Option<u64>) -> Option<Out<u64>> {
        self.seq = self.seq.wrapping_add(1) & 0xff_ffff;
        let seq = self.seq;
        let req = self.view.req();
        let w = Request { seq, op, arg, claim }.encode();
        let by = self.by(until);
        while matches!(req.try_push(&w), RingStep::Blocked) {
            if !self.sleep(parks, until, by) {
                return None;
            }
        }
        if let Some(addr) = self.view.ring_kernel() {
            self.sys.wake(addr);
        }
        let rep = self.view.rep();
        let mut waiting = true;
        loop {
            let mut r = [0u64; 2];
            if !matches!(rep.try_pop(&mut r), RingStep::Blocked) {
                let r = Reply::decode(r);
                if r.seq == seq {
                    return Some(Out::new(r.code, r.value));
                }
                continue;
            }
            if !waiting {
                return None;
            }
            // What the last sleep brought is still looked at.
            waiting = self.sleep(parks, until, by);
        }
    }

    /// The end of a wait: `until`, or [`CLOSE_WAIT_US`] from now.
    fn by(&mut self, until: Option<u64>) -> u64 {
        until.unwrap_or_else(|| self.sys.now_us().saturating_add(CLOSE_WAIT_US))
    }

    /// `false` once `by` is past, and without `until` also once this call has timed out [`REPLY_PARKS`] times.
    fn sleep(&mut self, parks: &Cell<u32>, until: Option<u64>, by: u64) -> bool {
        let seen = self.view.driver_door();
        let view = self.view;
        if matches!(view.sleep_driver(seen), super::layout::DoorSleep::Wait { .. }) && !self.sys.park(&view, seen) {
            parks.set(parks.get() + 1);
        }
        view.woke_driver();
        self.sys.now_us() < by && (until.is_some() || parks.get() < REPLY_PARKS)
    }

    /// Answers of an open that ended: nobody waits for them.
    fn discard(&self, pipe: u8) {
        let comp = self.view.comp(pipe as usize);
        let mut w = [0u64; 2];
        while !matches!(comp.try_pop(&mut w), RingStep::Blocked) {}
    }

    /// The class ring for a pipe the kernel opened. The kernel may have freed that number for a removed device whose `Detach`
    /// is still unread: the class driver holds that ring until then, so this open gets another. Every answer in the region is an earlier open's.
    fn opened(&mut self, claim: Claim, pipe: u8, generation: u16) -> Option<usize> {
        if pipe as usize >= MAX_PIPES {
            return None;
        }
        if let Some(old) = self.mirrors.iter().position(|m| m.as_ref().is_some_and(|m| m.pipe == Some(pipe))) {
            self.unplugged(old);
            if let Some(m) = self.mirrors[old].as_mut() {
                m.pipe = None;
            }
        }
        self.discard(pipe);
        let local = self.local;
        let id = (0..MAX_PIPES).find(|&id| self.mirrors[id].is_none() && PipeEnd::take(&local[id], id as u8).is_some())?;
        let mut core = CoreEnd::take(&local[id])?;
        while core.sq.pop().is_some() {}
        self.mirrors[id] = Some(Mirror { core, pipe: Some(pipe), claim, generation, sub_pending: None, comp_pending: None });
        Some(id)
    }

    /// The kernel's number for the class driver's pipe `id`.
    fn pipe_of(&self, id: u32) -> Option<u8> {
        self.mirrors.get(id as usize)?.as_ref()?.pipe
    }
}

impl<'q, S: Sys> Host<'q> for Port<'q, S> {
    type Mem = WindowMemory;
    type Session<'a>
        = RingSession<'a, 'q, S>
    where
        Self: 'a;

    fn session(&mut self, claim: Claim) -> RingSession<'_, 'q, S> {
        Port::session(self, claim)
    }

    /// The slice of the claim's controller. The kernel offers no claim of one that has none.
    fn mem(&self, claim: Claim) -> &WindowMemory {
        &self.mem[claim.controller() as usize % HC_MAX]
    }

    /// The slices were mapped under each controller's limit by the kernel.
    fn dma_mask(&self) -> u64 {
        u64::MAX
    }

    /// Every claim the kernel offers comes through this port.
    fn drives(&self, _claim: Claim) -> bool {
        true
    }

    /// The kernel offers only claims it admitted; the facts an admission rule reads are the kernel's and are not repeated here.
    fn facts(&self, _claim: Claim, _conflicting: fn(u8) -> bool) -> Option<DeviceFacts> {
        Some(DeviceFacts { root_port: 0, tier: 0, composite_conflict: false, before: None, route: 0, serial: Text::EMPTY, named: false, unlisted: false, approved: false, contained: false })
    }
}

/// One claim's [`UsbDevice`], over the request ring.
pub struct RingSession<'a, 'q, S: Sys> {
    port: RefCell<&'a mut Port<'q, S>>,
    claim: Claim,
    parks: Cell<u32>,
}

impl<S: Sys> RingSession<'_, '_, S> {
    fn ask(&self, op: Op, arg: u32) -> Out<u64> {
        self.port.borrow_mut().call(self.claim, op, arg, &self.parks, None).unwrap_or(Out::new(NO_RESOURCE, 0))
    }
}

impl<S: Sys> UsbDevice for RingSession<'_, '_, S> {
    fn info(&self, what: u32) -> Out<u64> {
        self.ask(Op::Info, what)
    }

    fn endpoint(&self, index: u32) -> Out<u64> {
        self.ask(Op::Endpoint, index)
    }

    fn pipe_open(&mut self, ep: u32) -> Out<u32> {
        let o = self.ask(Op::PipeOpen, ep);
        if o.code != OK {
            return Out::new(o.code, 0);
        }
        let (pipe, generation) = decode_open(o.value);
        let id = self.port.borrow_mut().opened(self.claim, pipe, generation);
        match id {
            Some(id) => Out::new(OK, id as u32),
            None => {
                let _ = self.ask(Op::PipeClose, pipe as u32);
                Out::new(NO_RESOURCE, 0)
            }
        }
    }

    fn pipe_close(&mut self, pipe: u32) -> Out<u32> {
        let mut port = self.port.borrow_mut();
        let Some(number) = port.pipe_of(pipe) else { return Out::new(DENIED, 0) };
        let until = port.sys.now_us().saturating_add(CLOSE_WAIT_US);
        // No answer confirms no stop.
        let code = port.call(self.claim, Op::PipeClose, number as u32, &self.parks, Some(until)).map_or(FAULT, |o| o.code);
        if matches!(code, OK | FAULT) {
            port.mirrors[pipe as usize] = None;
        }
        if code == FAULT {
            port.mem(self.claim).quarantine();
        }
        Out::new(code, 0)
    }

    fn misbehaved(&mut self) -> Out<u32> {
        let o = self.ask(Op::Misbehaved, 0);
        Out::new(o.code, o.value as u32)
    }

    fn idle(&mut self, on: u32) -> Out<u32> {
        Out::new(self.ask(Op::Idle, on).code, 0)
    }

    fn stream_cancel(&mut self, pipe: u32, stream: u32) -> Out<u32> {
        if stream > 0xffff {
            return Out::new(BAD_ARGUMENT, 0);
        }
        let Some(number) = self.port.borrow().pipe_of(pipe) else { return Out::new(DENIED, 0) };
        Out::new(self.ask(Op::StreamCancel, number as u32 | stream << 16).code, 0)
    }
}

const WINDOW_PAGES: usize = 1024;

/// One slice of the window. The bus address is the offset in it; the bridge turns it into the real one. Cache maintenance is the bridge's, so `to_device` and `from_device` do nothing.
pub struct WindowMemory {
    base: usize,
    pages: usize,
    used: [Cell<u64>; WINDOW_PAGES / 64],
    kept: Quarantine,
}

impl WindowMemory {
    /// Every slice of the region `view` is of. `None` when one is larger than this can track.
    ///
    /// # Safety
    /// The region is mapped, and nothing else in the program uses its window.
    pub unsafe fn slices(view: &View) -> Option<[WindowMemory; HC_MAX]> {
        // SAFETY: the caller's. Slices do not overlap.
        let all = core::array::from_fn(|k| unsafe { WindowMemory::new(view.slice(k), view.layout().slice_len()) });
        all.iter().all(|m| m.is_some()).then(|| all.map(|m| m.unwrap_or(WindowMemory { base: 0, pages: 0, used: [const { Cell::new(0) }; WINDOW_PAGES / 64], kept: Quarantine::new() })))
    }

    /// # Safety
    /// `base` must be the start of `len` bytes of the mapped window, page
    /// aligned, that nothing else in the program uses.
    pub unsafe fn new(base: usize, len: usize) -> Option<WindowMemory> {
        let pages = len / PAGE;
        (base % PAGE == 0 && pages <= WINDOW_PAGES).then_some(WindowMemory { base, pages, used: [const { Cell::new(0) }; WINDOW_PAGES / 64], kept: Quarantine::new() })
    }

    fn taken(&self, p: usize) -> bool {
        self.used[p / 64].get() >> (p % 64) & 1 != 0
    }

    fn mark(&self, p: usize, on: bool) {
        let w = &self.used[p / 64];
        w.set(if on { w.get() | 1 << (p % 64) } else { w.get() & !(1 << (p % 64)) });
    }
}

impl Memory for WindowMemory {
    /// A slice is one controller's for good. [`Host::mem`] picks it.
    fn aim(&mut self, _index: u8) -> Option<u64> {
        None
    }

    fn alloc_region(&self, len: usize, align: usize, _mask: u64) -> Option<DmaBuf> {
        if self.kept.is_on() {
            return None;
        }
        let n = len.div_ceil(PAGE);
        let step = (align / PAGE).max(1);
        let mut p = 0;
        while p + n <= self.pages {
            if (p..p + n).all(|q| !self.taken(q)) {
                (p..p + n).for_each(|q| self.mark(q, true));
                let cpu = (self.base + p * PAGE) as *mut u8;
                for i in 0..n * PAGE / 8 {
                    // SAFETY: inside the window this value owns.
                    unsafe { core::ptr::write_volatile((cpu as *mut u64).add(i), 0) };
                }
                // SAFETY: `n` pages of the window at `cpu`, ours until freed.
                return Some(unsafe { DmaBuf::new(cpu, (p * PAGE) as u64, n * PAGE) });
            }
            p += step;
        }
        None
    }

    fn free_region(&self, b: DmaBuf) {
        if self.kept.keep(&b) {
            return;
        }
        let first = b.bus() as usize / PAGE;
        (first..first + b.len() / PAGE).for_each(|q| self.mark(q, false));
    }

    fn quarantine(&self) {
        self.kept.enter();
    }

    fn enable(&self) -> bool {
        true
    }

    fn to_device(&self, _cpu: *const u8, _len: usize) {}

    fn from_device(&self, _cpu: *const u8, _len: usize) {}
}
