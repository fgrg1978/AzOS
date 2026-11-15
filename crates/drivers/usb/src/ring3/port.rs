// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The driver's half of a ring-3 class driver.
//!
//! [`Port`] is what the class logic sees of the core: events for its claims, a
//! [`UsbDevice`] per claim over the request ring, and pipes. The class logic
//! keeps its `PipeRings` in its own memory exactly as it does in the kernel and
//! takes the class-side ends of them; the port holds the other ends and moves
//! the descriptors to and from the region's rings. A transfer's `buf` is a
//! window offset on both sides of that move, because [`WindowMemory`] makes the
//! "bus address" of the buffers it hands out the offset.

use core::cell::{Cell, RefCell};

use azos_devif::outcome::{NO_RESOURCE, OK};
use azos_devif::Out;
use azos_rings::region::RingStep;
use azos_rings::Push;

use super::layout::View;
use super::wire::{decode_comp, encode_sub, Event, Op, Reply, Request};
use crate::class::{Claim, DeviceFacts, Host, UsbDevice};
use crate::hw::{DmaBuf, Memory, PAGE};
use crate::usbcore::pipe::{Completion, CoreEnd, PipeRings, Transfer};
use crate::{MAX_PIPES, PIPE_DEPTH};

/// What the port needs from the program it runs in.
pub trait Sys {
    /// The kernel announced it sleeps on the word at `addr`: wake it.
    fn wake(&mut self, addr: usize);
    /// Sleep until the driver door moves past `seen` or the wait times out.
    /// `false`: it timed out with the door where it was.
    fn park(&mut self, view: &View, seen: u32) -> bool;
}

/// Timeouts of a request after which the kernel is given up on.
const REPLY_PARKS: u32 = 8;

struct Mirror<'q> {
    core: CoreEnd<'q>,
    claim: Claim,
    sub_pending: Option<Transfer>,
    comp_pending: Option<Completion>,
}

pub struct Port<'q, S: Sys> {
    view: View,
    sys: S,
    mem: WindowMemory,
    local: &'q [PipeRings; MAX_PIPES],
    mirrors: [Option<Mirror<'q>>; MAX_PIPES],
    seq: u32,
    /// Completions the kernel wrote that did not decode.
    pub strikes: u32,
}

impl<'q, S: Sys> Port<'q, S> {
    pub fn new(view: View, sys: S, mem: WindowMemory, local: &'q [PipeRings; MAX_PIPES]) -> Port<'q, S> {
        Port { view, sys, mem, local, mirrors: [const { None }; MAX_PIPES], seq: 0, strikes: 0 }
    }

    pub fn view(&self) -> &View {
        &self.view
    }

    pub fn sys(&mut self) -> &mut S {
        &mut self.sys
    }

    /// Announce a fresh instance and wait for the kernel to reset the region
    /// and offer its claims again. Nothing else may touch the port before this
    /// returns `true`: the kernel clears every ring while it answers.
    pub fn hello(&mut self) -> bool {
        let n = self.view.say_hello();
        if let Some(addr) = self.view.ring_kernel() {
            self.sys.wake(addr);
        }
        let parks = Cell::new(0);
        while self.view.acked() != n {
            if !self.sleep(&parks) {
                return false;
            }
        }
        true
    }

    /// The next thing the kernel told the driver. A `Detach` first drops the
    /// mirrors of the claim's pipes.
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
                for m in self.mirrors.iter_mut() {
                    if m.as_ref().is_some_and(|m| m.claim == claim) {
                        *m = None;
                    }
                }
            }
            return Some(e);
        }
    }

    /// The class logic's `UsbDevice` for `claim`: every call is a round trip
    /// over the request ring, the setup path of a device and never a data path.
    pub fn session(&mut self, claim: Claim) -> RingSession<'_, 'q, S> {
        RingSession { port: RefCell::new(self), claim, parks: Cell::new(0) }
    }

    /// Move descriptors between the class logic's rings and the region's. `true`
    /// when anything moved.
    pub fn pump(&mut self) -> bool {
        let mut moved = false;
        let mut submitted = false;
        for id in 0..MAX_PIPES {
            let sub = self.view.sub(id);
            let comp = self.view.comp(id);
            let Some(m) = self.mirrors[id].as_mut() else {
                let mut w = [0u64; 2];
                while !matches!(comp.try_pop(&mut w), RingStep::Blocked) {}
                continue;
            };
            for _ in 0..PIPE_DEPTH {
                let Some(t) = m.sub_pending.take().or_else(|| m.core.sq.pop()) else { break };
                if matches!(sub.try_push(&encode_sub(id as u8, &t)), RingStep::Blocked) {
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
                match decode_comp(w).filter(|(p, _)| *p as usize == id) {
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

    fn call(&mut self, claim: Claim, op: Op, arg: u32, parks: &Cell<u32>) -> Out<u64> {
        self.seq = self.seq.wrapping_add(1) & 0xff_ffff;
        let seq = self.seq;
        let req = self.view.req();
        let w = Request { seq, op, arg, claim }.encode();
        while matches!(req.try_push(&w), RingStep::Blocked) {
            if !self.sleep(parks) {
                return Out::new(NO_RESOURCE, 0);
            }
        }
        if let Some(addr) = self.view.ring_kernel() {
            self.sys.wake(addr);
        }
        let rep = self.view.rep();
        loop {
            let mut r = [0u64; 2];
            if !matches!(rep.try_pop(&mut r), RingStep::Blocked) {
                let r = Reply::decode(r);
                if r.seq == seq {
                    return Out::new(r.code, r.value);
                }
                continue;
            }
            if !self.sleep(parks) {
                return Out::new(NO_RESOURCE, 0);
            }
        }
    }

    /// Sleep on the driver door until the kernel rings it. `false` once the
    /// waits of this call have timed out [`REPLY_PARKS`] times.
    fn sleep(&mut self, parks: &Cell<u32>) -> bool {
        let seen = self.view.driver_door();
        let view = self.view;
        if matches!(view.sleep_driver(seen), super::layout::DoorSleep::Wait { .. }) && !self.sys.park(&view, seen) {
            parks.set(parks.get() + 1);
        }
        view.woke_driver();
        parks.get() < REPLY_PARKS
    }

    fn opened(&mut self, claim: Claim, id: usize) {
        if let Some(core) = self.local.get(id).and_then(CoreEnd::take) {
            self.mirrors[id] = Some(Mirror { core, claim, sub_pending: None, comp_pending: None });
        }
    }

    fn closed(&mut self, id: usize) {
        if let Some(m) = self.mirrors.get_mut(id) {
            *m = None;
        }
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

    fn mem(&self) -> &WindowMemory {
        &self.mem
    }

    /// The window was chosen under the controller's limit by the kernel.
    fn dma_mask(&self) -> u64 {
        u64::MAX
    }

    /// The kernel offers a driver only the claims it admitted; the facts an
    /// admission rule reads are the kernel's and are not repeated here.
    fn facts(&self, _claim: Claim, _conflicting: fn(u8) -> bool) -> Option<DeviceFacts> {
        Some(DeviceFacts { root_port: 0, tier: 0, composite_conflict: false })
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
        self.port.borrow_mut().call(self.claim, op, arg, &self.parks)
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
        if o.code == OK {
            self.port.borrow_mut().opened(self.claim, o.value as usize);
        }
        Out::new(o.code, o.value as u32)
    }

    fn pipe_close(&mut self, pipe: u32) -> Out<u32> {
        let o = self.ask(Op::PipeClose, pipe);
        if o.code == OK {
            self.port.borrow_mut().closed(pipe as usize);
        }
        Out::new(o.code, 0)
    }

    fn misbehaved(&mut self) -> Out<u32> {
        let o = self.ask(Op::Misbehaved, 0);
        Out::new(o.code, o.value as u32)
    }
}

const WINDOW_PAGES: usize = 1024;

/// DMA buffers out of the window, for class logic that allocates its own (the
/// kernel allocates with its page allocator; here the pages are the region's).
/// The "bus address" of a buffer is its offset in the window, which is what a
/// transfer's `buf` carries on the wire; the bridge turns it into the real one.
/// Cache maintenance is the bridge's, so the two operations do nothing here.
pub struct WindowMemory {
    base: usize,
    pages: usize,
    used: [Cell<u64>; WINDOW_PAGES / 64],
}

impl WindowMemory {
    /// # Safety
    /// `base` must be the start of `len` bytes of the mapped window, page
    /// aligned, that nothing else in the program uses.
    pub unsafe fn new(base: usize, len: usize) -> Option<WindowMemory> {
        let pages = len / PAGE;
        (base % PAGE == 0 && pages <= WINDOW_PAGES).then_some(WindowMemory { base, pages, used: [const { Cell::new(0) }; WINDOW_PAGES / 64] })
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
    fn alloc_region(&self, len: usize, align: usize, _mask: u64) -> Option<DmaBuf> {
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
        let first = b.bus() as usize / PAGE;
        (first..first + b.len() / PAGE).for_each(|q| self.mark(q, false));
    }

    fn quarantine(&self) {}

    fn enable(&self) -> bool {
        true
    }

    fn to_device(&self, _cpu: *const u8, _len: usize) {}

    fn from_device(&self, _cpu: *const u8, _len: usize) {}
}
