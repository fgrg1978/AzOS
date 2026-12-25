// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A register-level xHCI controller.
//! The canary for the matching driver bug turns a test red.

use std::alloc::{alloc_zeroed, Layout};
use std::cell::{Cell, RefCell};
use std::rc::Rc;

use azos_usb::hw::{Clock, DmaBuf, Memory, Quarantine};

use crate::devices::DevRef;

const CAPLENGTH: usize = 0x20;
const RTSOFF: usize = 0x1800;
const DBOFF: usize = 0x2000;
const OP: usize = CAPLENGTH;
const PORT0: usize = OP + 0x400;
const IR0: usize = RTSOFF + 0x20;
/// Where the extended capability list starts by default: USB Legacy Support, alone.
const XECP: usize = 0x1c00;
/// The register window by default: the highest doorbell ends at 0x2084.
pub const WINDOW: usize = 0x3000;

pub struct Config {
    pub ac64: bool,
    pub csz64: bool,
    pub scratch: u32,
    pub max_slots: u32,
    pub ports: u32,
    pub ppc: bool,
    /// PAGESIZE register: bit n = 2^(n+12).
    pub pagesize: u32,
    pub reset_us: u64,
    /// The firmware owns the controller at power-on (USB Legacy Support) and runs it.
    pub bios_owned: bool,
    /// ... and does not answer the OS-owned semaphore.
    pub bios_stuck: bool,
    /// How long the controller runs on after Run/Stop is cleared.
    pub halt_us: u64,
    /// The controller does not snoop the CPU's caches.
    pub noncoherent: bool,
    /// The DMA domain refuses to translate ([`Memory::enable`] fails).
    pub refuse_dma: bool,
    /// Bytes of registers the controller's BAR holds. An access past it faults the mock.
    pub window: usize,
    /// Where the extended capability list starts.
    pub xecp: usize,
    /// USB Legacy Support's next-capability pointer, in dwords.
    pub legacy_next: u32,
    /// A capability register that lies: offset and the value it reads.
    pub lie: Option<(usize, u32)>,
    /// A short packet on a non-last TRB is followed by an event for the descriptor's last TRB (xHCI 1.2 4.10.1.1). NEC and Etron parts omit it.
    pub trailing_short: bool,
    /// HCCPARAMS1.MaxPSASize. 0: a controller without streams.
    pub max_psa: u32,
    /// A Debug Capability follows USB Legacy Support in the list (`legacy_next` is then its own).
    pub dbc: bool,
}

impl Default for Config {
    fn default() -> Config {
        Config { ac64: true, csz64: false, scratch: 0, max_slots: 32, ports: 4, ppc: false, pagesize: 1, reset_us: 20_000, bios_owned: false, bios_stuck: false, halt_us: 0, noncoherent: false, refuse_dma: false, window: WINDOW, xecp: XECP, legacy_next: 0, lie: None, trailing_short: true, max_psa: 7, dbc: false }
    }
}

/// The Debug Capability, 16 bytes past Legacy Support, and the machine at the other end of its cable.
#[derive(Default)]
pub struct Debug {
    regs: [u32; 16],
    /// Where the controller stands: event ring (index, cycle), then the ring to that machine and the one from it (pointer, cycle).
    ev: (usize, bool),
    rings: [(u64, bool); 2],
    /// What that machine received, and what it has not been able to send.
    pub received: Vec<u8>,
    pub unsent: Vec<Vec<u8>>,
    /// It asks for nothing.
    pub deaf: bool,
    pub starts: u32,
}

struct Region {
    bus: u64,
    ptr: *mut u8,
    len: usize,
    /// Non-coherent only. `ram` is what RAM holds (the controller's view). `synced` is what it held at each line's last sync. A line is dirty while the CPU's bytes differ.
    ram: Option<Box<[u8]>>,
    synced: Option<Box<[u8]>>,
}

/// The cache line the non-coherent model maintains by.
const LINE: usize = 64;

/// What RAM holds before the CPU's zeroes reach it.
const STALE: u8 = 0xa5;

impl Region {
    fn cpu(&self, off: usize) -> u8 {
        // SAFETY: `off < len` (callers), `ptr` is the region's live memory.
        unsafe { std::ptr::read_volatile(self.ptr.add(off)) }
    }

    fn set_cpu(&self, off: usize, v: u8) {
        // SAFETY: as `cpu`.
        unsafe { std::ptr::write_volatile(self.ptr.add(off), v) }
    }

    fn line(&self, l: usize) -> std::ops::Range<usize> {
        l..(l + LINE).min(self.len)
    }

    fn dirty(&self, l: usize) -> bool {
        let synced = self.synced.as_ref().unwrap();
        self.line(l).any(|i| self.cpu(i) != synced[i])
    }

    fn stale_for_device(&self, l: usize) -> bool {
        let ram = self.ram.as_ref().unwrap();
        self.dirty(l) && self.line(l).any(|i| self.cpu(i) != ram[i])
    }

    fn flush(&mut self, off: usize, len: usize) {
        let mut l = off - off % LINE;
        while l < off + len {
            let dirty = self.dirty(l);
            for i in self.line(l) {
                if dirty {
                    let v = self.cpu(i);
                    self.ram.as_mut().unwrap()[i] = v;
                }
                let v = self.ram.as_ref().unwrap()[i];
                self.set_cpu(i, v);
                self.synced.as_mut().unwrap()[i] = v;
            }
            l += LINE;
        }
    }
}

#[derive(Clone, Copy, Default)]
struct EpState {
    ptr: u64,
    ccs: bool,
    /// 0 disabled, 1 running, 2 halted, 3 stopped.
    state: u8,
    ep_type: u8,
    mps: u16,
    interval: u8,
    ctx: [u32; 8],
    /// Entries of the stream context array `ptr` is then the address of. 0: no streams.
    streams: u16,
}

#[derive(Default)]
struct Slot {
    enabled: bool,
    dev: Option<DevRef>,
    address: u8,
    out_ctx: u64,
    eps: Vec<EpState>,
    slot_ctx: [u32; 8],
}

#[derive(Default)]
struct RootPort {
    dev: Option<DevRef>,
    ccs: bool,
    ped: bool,
    pp: bool,
    /// Link state while enabled: 0 U0, 3 U3, 15 Resume.
    link: u32,
    reset_done_at: Option<u64>,
    changes: u32,
}

pub struct St {
    cfg: Config,
    regions: Vec<Region>,
    next_low: u64,
    next_high: u64,
    usbcmd: u32,
    usbsts: u32,
    /// When a stop still under way ends.
    halt_at: Option<u64>,
    /// Regions given back while the controller was not halted.
    freed_unhalted: u32,
    crcr: u64,
    cmd_ptr: u64,
    cmd_ccs: bool,
    dcbaap: u64,
    config: u32,
    iman: u32,
    erstsz: u32,
    erstba: u64,
    erdp: u64,
    ev_base: u64,
    ev_size: usize,
    ev_enq: usize,
    ev_cycle: bool,
    ehb: bool,
    slots: Vec<Slot>,
    ports: Vec<RootPort>,
    legsup: u32,
    legctl: u32,
    pub debug: Debug,
    inject: Vec<(usize, usize, u8)>,
    /// Commands the controller takes off its ring and never answers.
    lose_commands: u32,
    /// HCRST never completes (the bit stays set).
    hcrst_stuck: bool,
    /// The card was pulled out: every register reads all ones.
    absent: bool,
    /// How long HCRST stays set, and when the one under way ends.
    hcrst_us: u64,
    hcrst_until: Option<u64>,
    /// Register writes seen.
    writes: u32,
    /// The command the ring is stopped at: its device does not answer.
    held_command: Option<u64>,
    /// Host controller resets done (HCRST writes that completed).
    pub hc_resets: u32,
    /// Command TRB types executed, in order.
    pub commands: Vec<u8>,
    /// Interrupts the controller raised (an event posted with EHB clear).
    pub interrupts_raised: u32,
    pub imod: u32,
    /// Post one port event at the driver's next acknowledge: it comes after the last read of the ring.
    pub late_event: bool,
    pub fault: Option<String>,
    /// The next command of a type is answered with this code and does nothing.
    refuse: Vec<(u8, u8)>,
    /// What `free_region` keeps ([`Memory::quarantine`]).
    kept: Quarantine,
    /// [`Memory::enable`] succeeded: the domain translates.
    dma_enabled: bool,
    /// Transfer events posted: (slot, dci, completion code).
    pub xfer_events: Vec<(u8, u8, u8)>,
    /// The first TRB of every data transfer descriptor the controller ran: (slot, dci, TRB words).
    pub td_first: Vec<(u8, u8, [u32; 4])>,
}

pub struct Hw {
    pub st: RefCell<St>,
    pub now: Cell<u64>,
}

impl St {
    fn translate(&self, bus: u64, n: usize) -> Option<*mut u8> {
        self.regions
            .iter()
            .find(|r| bus >= r.bus && bus + n as u64 <= r.bus + r.len as u64)
            .map(|r| match &r.ram {
                Some(ram) => ram.as_ptr().wrapping_add((bus - r.bus) as usize) as *mut u8,
                None => r.ptr.wrapping_add((bus - r.bus) as usize),
            })
    }

    fn check_lines(&mut self, bus: u64, n: usize, write: bool) {
        let Some(r) = self.regions.iter().find(|r| r.ram.is_some() && bus >= r.bus && bus + n as u64 <= r.bus + r.len as u64) else {
            return;
        };
        let off = (bus - r.bus) as usize;
        let mut l = off - off % LINE;
        while l < off + n {
            let bad = if write { r.dirty(l) } else { r.stale_for_device(l) };
            if bad {
                let why = if write {
                    format!("DMA write to {:#x}: the CPU holds the line dirty", r.bus + l as u64)
                } else {
                    format!("DMA read of {:#x}: the CPU wrote the line and never cleaned it", r.bus + l as u64)
                };
                self.fault(why);
                return;
            }
            l += LINE;
        }
    }

    fn fault(&mut self, why: String) {
        if self.fault.is_none() {
            self.fault = Some(why);
        }
        self.usbsts |= 1 << 2; // HSE
    }

    fn dma(&mut self, bus: u64, n: usize) -> Option<*mut u8> {
        if !self.cfg.ac64 && bus + n as u64 > 1 << 32 {
            self.fault(format!("DMA to {bus:#x} on a controller without AC64"));
            return None;
        }
        let p = self.translate(bus, n);
        if p.is_none() {
            self.fault(format!("DMA to unmapped {bus:#x}+{n}"));
        }
        p
    }

    fn rd(&mut self, bus: u64, n: usize) -> Option<Vec<u8>> {
        let p = self.dma(bus, n)?;
        self.check_lines(bus, n, false);
        let mut v = vec![0u8; n];
        for (i, b) in v.iter_mut().enumerate() {
            *b = unsafe { std::ptr::read_volatile(p.add(i)) };
        }
        Some(v)
    }

    fn wr(&mut self, bus: u64, data: &[u8]) -> bool {
        let Some(p) = self.dma(bus, data.len()) else { return false };
        self.check_lines(bus, data.len(), true);
        for (i, b) in data.iter().enumerate() {
            unsafe { std::ptr::write_volatile(p.add(i), *b) };
        }
        true
    }

    fn rd32(&mut self, bus: u64) -> u32 {
        self.rd(bus, 4).map_or(0, |v| u32::from_le_bytes(v.try_into().unwrap()))
    }
    fn rd64(&mut self, bus: u64) -> u64 {
        self.rd(bus, 8).map_or(0, |v| u64::from_le_bytes(v.try_into().unwrap()))
    }

    fn read_trb(&mut self, bus: u64) -> Option<[u32; 4]> {
        let v = self.rd(bus, 16)?;
        let w = |i: usize| u32::from_le_bytes(v[i * 4..i * 4 + 4].try_into().unwrap());
        Some([w(0), w(1), w(2), w(3)])
    }

    fn post(&mut self, trb: [u32; 4]) {
        if self.ev_size == 0 || self.usbcmd & 1 == 0 {
            return;
        }
        let at = self.ev_base + (self.ev_enq * 16) as u64;
        let ctrl = (trb[3] & !1) | self.ev_cycle as u32;
        let mut b = Vec::new();
        for w in [trb[0], trb[1], trb[2], ctrl] {
            b.extend(w.to_le_bytes());
        }
        self.wr(at, &b);
        self.ev_enq += 1;
        if self.ev_enq == self.ev_size {
            self.ev_enq = 0;
            self.ev_cycle = !self.ev_cycle;
        }
        self.interrupt();
    }

    /// Event Handler Busy: an interrupt only when the handler was idle.
    fn interrupt(&mut self) {
        if !self.ehb {
            self.interrupts_raised += 1;
            self.iman |= 1;
            self.usbsts |= 1 << 3;
        }
        self.ehb = true;
    }

    fn post_psc(&mut self, port: usize) {
        self.post([((port + 1) as u32) << 24, 0, 1u32 << 24, 34 << 10]);
    }

    fn post_xfer(&mut self, slot: usize, dci: usize, trb_bus: u64, code: u8, residue: u32) {
        self.xfer_events.push((slot as u8, dci as u8, code));
        self.post([
            trb_bus as u32,
            (trb_bus >> 32) as u32,
            (code as u32) << 24 | (residue & 0xff_ffff),
            32 << 10 | (dci as u32) << 16 | (slot as u32) << 24,
        ]);
    }

    fn csz(&self) -> u64 {
        if self.cfg.csz64 { 64 } else { 32 }
    }

    fn ctx(&mut self, base: u64, idx: u64) -> [u32; 8] {
        let at = base + idx * self.csz();
        let mut out = [0u32; 8];
        if let Some(v) = self.rd(at, 32) {
            for (i, w) in out.iter_mut().enumerate() {
                *w = u32::from_le_bytes(v[i * 4..i * 4 + 4].try_into().unwrap());
            }
        }
        out
    }

    fn put_ctx(&mut self, base: u64, idx: u64, c: &[u32; 8]) {
        let at = base + idx * self.csz();
        let mut b = Vec::new();
        for w in c {
            b.extend(w.to_le_bytes());
        }
        self.wr(at, &b);
    }

    fn set_ep_state(&mut self, slot: usize, dci: usize, state: u8) {
        self.slots[slot].eps[dci].state = state;
        let out = self.slots[slot].out_ctx;
        if out != 0 {
            let mut c = self.ctx(out, dci as u64);
            c[0] = (c[0] & !7) | state as u32;
            self.put_ctx(out, dci as u64, &c);
        }
    }

    fn find_dev(&self, root_port: usize, route: u32) -> Option<DevRef> {
        let mut cur = self.ports.get(root_port.checked_sub(1)?)?.dev.clone()?;
        let mut r = route;
        while r != 0 {
            let n = (r & 0xf) as usize;
            r >>= 4;
            let next = cur.borrow().hub.as_ref()?.children.get(n.checked_sub(1)?)?.clone()?;
            cur = next;
        }
        Some(cur)
    }

    fn commands(&mut self) {
        if self.fault.is_some() || self.usbcmd & 1 == 0 || self.held_command.is_some() {
            return;
        }
        loop {
            let Some(t) = self.read_trb(self.cmd_ptr) else { return };
            if (t[3] & 1 != 0) != self.cmd_ccs {
                return;
            }
            let ty = ((t[3] >> 10) & 0x3f) as u8;
            if ty == 6 {
                let target = (t[0] as u64 | (t[1] as u64) << 32) & !0xf;
                if t[3] & 2 != 0 {
                    self.cmd_ccs = !self.cmd_ccs;
                }
                self.cmd_ptr = target;
                continue;
            }
            let at = self.cmd_ptr;
            self.cmd_ptr += 16;
            if self.lose_commands > 0 {
                self.lose_commands -= 1;
                continue;
            }
            self.commands.push(ty);
            if ty == 11 && self.address_naked(&t) {
                self.held_command = Some(at);
                return;
            }
            let (code, slot) = match self.refuse.iter().position(|r| r.0 == ty) {
                Some(i) => (self.refuse.remove(i).1, (t[3] >> 24) as usize),
                None => self.exec_cmd(ty, &t),
            };
            self.post([at as u32, (at >> 32) as u32, (code as u32) << 24, 33 << 10 | (slot as u32) << 24]);
        }
    }

    /// The device an Address Device command is for answers SET_ADDRESS with NAK for ever.
    fn address_naked(&mut self, t: &[u32; 4]) -> bool {
        let sc = self.ctx(t[0] as u64 | (t[1] as u64) << 32, 1);
        self.find_dev(((sc[1] >> 16) & 0xff) as usize, sc[0] & 0xf_ffff).is_some_and(|d| d.borrow().naks(0x00, 5))
    }

    /// CRCR.CA: the command the ring stands at ends aborted, and the ring stops behind it (xHCI 1.2 section 4.6.1.2).
    fn abort_command(&mut self) {
        let Some(at) = self.held_command.take() else { return };
        for (at, code) in [(at, 25u32), (self.cmd_ptr, 24)] {
            self.post([at as u32, (at >> 32) as u32, code << 24, 33 << 10]);
        }
    }

    fn exec_cmd(&mut self, ty: u8, t: &[u32; 4]) -> (u8, usize) {
        let param = t[0] as u64 | (t[1] as u64) << 32;
        let slot = (t[3] >> 24) as usize;
        let dci = ((t[3] >> 16) & 0x1f) as usize;
        const OK: u8 = 1;
        const NO_SLOTS: u8 = 9;
        const SLOT_NOT_ENABLED: u8 = 11;
        const PARAM_ERR: u8 = 17;
        const CTX_STATE: u8 = 19;
        let valid = slot >= 1 && slot < self.slots.len() && self.slots[slot].enabled;
        match ty {
            23 => (OK, 0),
            9 => match (1..self.slots.len()).find(|&i| !self.slots[i].enabled) {
                Some(i) => {
                    self.slots[i] = Slot { enabled: true, eps: vec![EpState::default(); 32], ..Slot::default() };
                    (OK, i)
                }
                None => (NO_SLOTS, 0),
            },
            10 => {
                if !valid {
                    return (SLOT_NOT_ENABLED, slot);
                }
                self.slots[slot] = Slot::default();
                (OK, slot)
            }
            11 => {
                if !valid {
                    return (SLOT_NOT_ENABLED, slot);
                }
                let icc = self.ctx(param, 0);
                let sc = self.ctx(param, 1);
                let ep0 = self.ctx(param, 2);
                // The input control context must add the slot and endpoint 0, and endpoint 0 must be a control endpoint with a ring.
                if icc[1] & 3 != 3 || (ep0[1] >> 3) & 7 != 4 || ep0[2] & !0xf == 0 && ep0[3] == 0 {
                    return (PARAM_ERR, slot);
                }
                let route = sc[0] & 0xf_ffff;
                let root_port = ((sc[1] >> 16) & 0xff) as usize;
                let Some(dev) = self.find_dev(root_port, route) else { return (4, slot) };
                let out = {
                    let a = self.dcbaap + 8 * slot as u64;
                    self.rd64(a)
                };
                if out == 0 {
                    return (PARAM_ERR, slot);
                }
                let addr = slot as u8;
                let mut oc = sc;
                oc[3] = (oc[3] & !0xf800_00ff) | 2 << 27 | addr as u32;
                self.put_ctx(out, 0, &oc);
                let mut e0 = ep0;
                e0[0] = (e0[0] & !7) | 1;
                self.put_ctx(out, 1, &e0);
                let s = &mut self.slots[slot];
                s.dev = Some(dev);
                s.address = addr;
                s.out_ctx = out;
                s.slot_ctx = sc;
                s.eps[1] = EpState {
                    ptr: (ep0[2] as u64 | (ep0[3] as u64) << 32) & !0xf,
                    ccs: ep0[2] & 1 != 0,
                    state: 1,
                    ep_type: 4,
                    mps: (ep0[1] >> 16) as u16,
                    interval: 0,
                    ctx: ep0,
                    streams: 0,
                };
                (OK, slot)
            }
            12 => {
                if !valid || self.slots[slot].out_ctx == 0 {
                    return (SLOT_NOT_ENABLED, slot);
                }
                let icc = self.ctx(param, 0);
                let (drop, add) = (icc[0], icc[1]);
                let out = self.slots[slot].out_ctx;
                for d in 2..32 {
                    if drop & 1 << d != 0 {
                        self.set_ep_state(slot, d, 0);
                    }
                }
                for d in 2..32usize {
                    if add & 1 << d != 0 {
                        let mut c = self.ctx(param, d as u64 + 1);
                        if (c[1] >> 3) & 7 == 0 {
                            return (PARAM_ERR, slot);
                        }
                        // MaxPStreams, on a bulk endpoint, with a linear array and no cycle state of its own.
                        let pstreams = (c[0] >> 10) & 0x1f;
                        if pstreams != 0 && (pstreams > self.cfg.max_psa || c[0] & 1 << 15 == 0 || c[2] & 1 != 0 || !matches!((c[1] >> 3) & 7, 2 | 6)) {
                            return (PARAM_ERR, slot);
                        }
                        c[0] = (c[0] & !7) | 1;
                        self.put_ctx(out, d as u64, &c);
                        self.slots[slot].eps[d] = EpState {
                            ptr: (c[2] as u64 | (c[3] as u64) << 32) & !0xf,
                            ccs: c[2] & 1 != 0,
                            state: 1,
                            ep_type: ((c[1] >> 3) & 7) as u8,
                            mps: (c[1] >> 16) as u16,
                            interval: (c[0] >> 16) as u8,
                            ctx: c,
                            streams: if pstreams != 0 { 2 << pstreams } else { 0 },
                        };
                    }
                }
                if add & 1 != 0 {
                    let sc = self.ctx(param, 1);
                    let mut oc = self.ctx(out, 0);
                    oc[3] = (oc[3] & !0xf800_0000) | 3 << 27;
                    oc[0] = (oc[0] & !(0x1f << 27)) | (sc[0] & 0x1f << 27);
                    self.put_ctx(out, 0, &oc);
                    self.slots[slot].slot_ctx = sc;
                }
                (OK, slot)
            }
            13 => {
                if !valid || self.slots[slot].out_ctx == 0 {
                    return (SLOT_NOT_ENABLED, slot);
                }
                let icc = self.ctx(param, 0);
                let out = self.slots[slot].out_ctx;
                if icc[1] & 1 != 0 {
                    let sc = self.ctx(param, 1);
                    self.slots[slot].slot_ctx = sc;
                    let mut oc = self.ctx(out, 0);
                    // Hub fields and the max exit latency are evaluated.
                    oc[0] = (oc[0] & !(1 << 26 | 1 << 25)) | (sc[0] & (1 << 26 | 1 << 25));
                    oc[1] = sc[1];
                    oc[2] = sc[2];
                    self.put_ctx(out, 0, &oc);
                }
                if icc[1] & 2 != 0 {
                    let c = self.ctx(param, 2);
                    let mps = (c[1] >> 16) as u16;
                    let mut oc = self.ctx(out, 1);
                    oc[1] = (oc[1] & 0xffff) | (mps as u32) << 16;
                    self.put_ctx(out, 1, &oc);
                    self.slots[slot].eps[1].mps = mps;
                }
                (OK, slot)
            }
            14 => {
                if !valid || dci < 1 {
                    return (SLOT_NOT_ENABLED, slot);
                }
                if self.slots[slot].eps[dci].state != 2 {
                    return (CTX_STATE, slot);
                }
                self.set_ep_state(slot, dci, 3);
                (OK, slot)
            }
            15 => {
                if !valid || dci < 1 {
                    return (SLOT_NOT_ENABLED, slot);
                }
                let ep = self.slots[slot].eps[dci];
                if ep.state != 1 {
                    return (CTX_STATE, slot);
                }
                // The descriptor it was on reports, before the command does: with streams, the first that has one.
                let on = self.stream_ids(slot, dci).into_iter().find_map(|s| {
                    let (ptr, ccs) = self.ring_at(slot, dci, s)?;
                    self.read_td(ptr, ccs)
                });
                if let Some(td) = on {
                    self.post_xfer(slot, dci, td.trbs[0].0, 26, 0);
                }
                self.set_ep_state(slot, dci, 3);
                (OK, slot)
            }
            16 => {
                if !valid || dci < 1 {
                    return (SLOT_NOT_ENABLED, slot);
                }
                let e = self.slots[slot].eps[dci];
                if e.state != 3 {
                    return (CTX_STATE, slot);
                }
                let stream = (t[2] >> 16) as u16;
                if e.streams != 0 && (stream == 0 || stream >= e.streams || (param >> 1) & 7 != 1) {
                    return (PARAM_ERR, slot);
                }
                self.move_ring(slot, dci, if e.streams != 0 { stream } else { 0 }, param & !0xf, param & 1 != 0);
                // It stays stopped until a doorbell, which one with streams may need more of these before.
                if e.streams == 0 {
                    self.set_ep_state(slot, dci, 1);
                }
                (OK, slot)
            }
            _ => (PARAM_ERR, slot),
        }
    }

    /// The streams an endpoint has: 0 alone for a plain one.
    fn stream_ids(&self, slot: usize, dci: usize) -> Vec<u16> {
        match self.slots[slot].eps[dci].streams {
            0 => vec![0],
            n => (1..n).collect(),
        }
    }

    /// Where the controller stands on a ring. A stream's place is in its context, which must be a transfer ring's.
    fn ring_at(&mut self, slot: usize, dci: usize, stream: u16) -> Option<(u64, bool)> {
        let ep = self.slots[slot].eps[dci];
        if stream == 0 {
            return Some((ep.ptr, ep.ccs));
        }
        let c = self.rd64(ep.ptr + 16 * stream as u64);
        ((c >> 1) & 7 == 1).then_some((c & !0xf, c & 1 != 0))
    }

    fn move_ring(&mut self, slot: usize, dci: usize, stream: u16, ptr: u64, ccs: bool) {
        if stream == 0 {
            let e = &mut self.slots[slot].eps[dci];
            (e.ptr, e.ccs) = (ptr, ccs);
        } else {
            let at = self.slots[slot].eps[dci].ptr + 16 * stream as u64;
            self.wr(at, &(ptr | 1 << 1 | ccs as u64).to_le_bytes());
        }
    }

    fn process_ring(&mut self, slot: usize, dci: usize) {
        if slot >= self.slots.len() || !self.slots[slot].enabled || dci >= 32 {
            return;
        }
        for s in self.stream_ids(slot, dci) {
            self.process_stream(slot, dci, s);
        }
    }

    fn process_stream(&mut self, slot: usize, dci: usize, stream: u16) {
        if self.fault.is_some() || slot >= self.slots.len() || !self.slots[slot].enabled || dci >= 32 {
            return;
        }
        loop {
            let ep = self.slots[slot].eps[dci];
            if ep.state != 1 {
                return;
            }
            let Some((ptr, ccs)) = self.ring_at(slot, dci, stream) else { return };
            let Some(td) = self.read_td(ptr, ccs) else { return };
            // The 64 KiB rule is the controller's: a TRB may not cross one.
            for (bus, t) in &td.trbs {
                let ty = (t[3] >> 10) & 0x3f;
                let len = (t[2] & 0x1_ffff) as u64;
                let buf = t[0] as u64 | (t[1] as u64) << 32;
                if matches!(ty, 1 | 3 | 5) && len > 0 && (buf & 0xffff) + len > 0x1_0000 {
                    self.post_xfer(slot, dci, *bus, 5, 0);
                    self.set_ep_state(slot, dci, 2);
                    return;
                }
            }
            if let Some(pos) = self.inject.iter().position(|&(s, d, _)| s == slot && d == dci) {
                let (_, _, code) = self.inject.remove(pos);
                if ep.ep_type == 5 {
                    // An isochronous endpoint does not halt on an error. The interval's descriptor completes with the code and the ring moves on.
                    self.post_xfer(slot, dci, td.trbs.last().unwrap().0, code, 0);
                    self.move_ring(slot, dci, stream, td.end_ptr, td.end_ccs);
                    continue;
                }
                self.post_xfer(slot, dci, td.trbs[0].0, code, 0);
                self.set_ep_state(slot, dci, 2);
                return;
            }
            match self.exec_td(slot, dci, stream, &td) {
                Exec::Pending => return,
                Exec::Halted => return,
                Exec::Done => {
                    if dci != 1 {
                        self.td_first.push((slot as u8, dci as u8, td.trbs[0].1));
                    }
                    self.move_ring(slot, dci, stream, td.end_ptr, td.end_ccs);
                }
            }
        }
    }

    fn read_td(&mut self, ptr: u64, ccs: bool) -> Option<Td> {
        let (mut p, mut c) = (ptr, ccs);
        let mut trbs: Vec<(u64, [u32; 4])> = Vec::new();
        let mut hops = 0;
        loop {
            let t = self.read_trb(p)?;
            if (t[3] & 1 != 0) != c {
                return None;
            }
            let ty = ((t[3] >> 10) & 0x3f) as u8;
            if ty == 6 {
                hops += 1;
                if hops > 4 {
                    return None;
                }
                // A Link inside a descriptor is chained like the TRB before it, or the controller ends the descriptor there.
                if let Some((_, prev)) = trbs.last() {
                    if (prev[3] ^ t[3]) & 1 << 4 != 0 {
                        self.fault(format!("the Link at {p:#x} is not chained as its descriptor is"));
                        return None;
                    }
                }
                p = (t[0] as u64 | (t[1] as u64) << 32) & !0xf;
                if t[3] & 2 != 0 {
                    c = !c;
                }
                continue;
            }
            trbs.push((p, t));
            p += 16;
            let first_ty = ((trbs[0].1[3] >> 10) & 0x3f) as u8;
            let end = if first_ty == 2 { ty == 4 } else { t[3] & (1 << 4) == 0 };
            if end {
                return Some(Td { trbs, end_ptr: p, end_ccs: c });
            }
        }
    }

    fn exec_td(&mut self, slot: usize, dci: usize, stream: u16, td: &Td) -> Exec {
        let dev = self.slots[slot].dev.clone();
        let Some(dev) = dev else { return Exec::Halted };
        let first = td.trbs[0].1;
        let is_ctl = ((first[3] >> 10) & 0x3f) == 2;
        let data_trbs: Vec<&(u64, [u32; 4])> = td
            .trbs
            .iter()
            .filter(|(_, t)| matches!((t[3] >> 10) & 0x3f, 1 | 3 | 5))
            .collect();
        let total: usize = data_trbs.iter().map(|(_, t)| (t[2] & 0x1_ffff) as usize).sum();
        let last = td.trbs.last().unwrap();

        let gather = |st: &mut St| -> Vec<u8> {
            let mut out = Vec::new();
            for (_, t) in &data_trbs {
                let buf = t[0] as u64 | (t[1] as u64) << 32;
                let n = (t[2] & 0x1_ffff) as usize;
                if let Some(v) = st.rd(buf, n) {
                    out.extend(v);
                }
            }
            out
        };
        let scatter = |st: &mut St, data: &[u8]| -> usize {
            let mut off = 0;
            for (_, t) in &data_trbs {
                let buf = t[0] as u64 | (t[1] as u64) << 32;
                let n = ((t[2] & 0x1_ffff) as usize).min(data.len() - off);
                if n > 0 {
                    st.wr(buf, &data[off..off + n]);
                }
                off += n;
            }
            off
        };
        // Report a short transfer: an event on the TRB where the data ended, if that TRB asked for one (ISP).
        let short_event = |st: &mut St, moved: usize| -> bool {
            let mut acc = 0;
            for (bus, t) in &data_trbs {
                let n = (t[2] & 0x1_ffff) as usize;
                if moved <= acc + n {
                    if t[3] & (1 << 2) != 0 {
                        st.post_xfer(slot, dci, *bus, 13, (acc + n - moved) as u32);
                        // The descriptor's own last TRB reports too, unless this was it. A control transfer's status stage reports anyway.
                        if !is_ctl && *bus != last.0 && st.cfg.trailing_short {
                            st.post_xfer(slot, dci, last.0, 1, (last.1[2] & 0x1_ffff) as u32);
                        }
                        return true;
                    }
                    return false;
                }
                acc += n;
            }
            false
        };

        if is_ctl {
            let setup = first[0..2].iter().fold([0u8; 8], |mut a, w| {
                let i = if a == [0u8; 8] && *w == first[0] { 0 } else { 4 };
                a[i..i + 4].copy_from_slice(&w.to_le_bytes());
                a
            });
            let mut setup_bytes = [0u8; 8];
            setup_bytes[..4].copy_from_slice(&first[0].to_le_bytes());
            setup_bytes[4..].copy_from_slice(&first[1].to_le_bytes());
            let _ = setup;
            let dir_in = setup_bytes[0] & 0x80 != 0;
            let out = if !dir_in && total > 0 { gather(self) } else { Vec::new() };
            if dev.borrow().naks(setup_bytes[0], setup_bytes[1]) {
                return Exec::Pending;
            }
            let res = dev.borrow_mut().control(setup_bytes, &out);
            match res {
                Err(()) => {
                    let at = data_trbs.first().map_or(last.0, |(b, _)| *b);
                    self.post_xfer(slot, dci, at, 6, total as u32);
                    self.set_ep_state(slot, dci, 2);
                    Exec::Halted
                }
                Ok(resp) => {
                    if dir_in {
                        let n = scatter(self, &resp);
                        if n < total {
                            short_event(self, n);
                        }
                    }
                    self.post_xfer(slot, dci, last.0, 1, 0);
                    Exec::Done
                }
            }
        } else {
            let ep = self.slots[slot].eps[dci];
            let epnum = (dci / 2) as u8;
            if matches!(ep.ep_type, 5 | 6 | 7) {
                let is_hub_status = dev.borrow().hub.is_some() && epnum == 1;
                let data = dev.borrow_mut().poll_in(epnum, stream, is_hub_status);
                let Some(data) = data else { return Exec::Pending };
                if data.len() > total {
                    self.post_xfer(slot, dci, td.trbs[0].0, 3, 0);
                    self.set_ep_state(slot, dci, 2);
                    return Exec::Halted;
                }
                let n = scatter(self, &data);
                if n < total {
                    if !short_event(self, n) {
                        self.post_xfer(slot, dci, last.0, 1, (total - n) as u32);
                    }
                } else {
                    self.post_xfer(slot, dci, last.0, 1, 0);
                }
            } else {
                let out = gather(self);
                match stream {
                    0 => dev.borrow_mut().out_log.push((epnum, out)),
                    s => dev.borrow_mut().stream_out.push((epnum, s, out)),
                }
                self.post_xfer(slot, dci, last.0, 1, 0);
            }
            Exec::Done
        }
    }
}

struct Td {
    trbs: Vec<(u64, [u32; 4])>,
    end_ptr: u64,
    end_ccs: bool,
}

enum Exec {
    Done,
    Pending,
    Halted,
}

impl St {
    fn portsc(&self, i: usize) -> u32 {
        let p = &self.ports[i];
        let mut v = 0u32;
        if p.ccs {
            v |= 1;
        }
        if p.ped {
            v |= 2;
        }
        if p.reset_done_at.is_some() {
            v |= 1 << 4;
        }
        let pls = if p.ped { p.link } else if p.ccs { 7 } else { 5 };
        v |= pls << 5;
        if p.pp {
            v |= 1 << 9;
        }
        if p.ccs && p.ped {
            let psiv = p.dev.as_ref().map_or(0, |d| d.borrow().speed_psiv);
            v |= psiv << 10;
        }
        v | p.changes
    }

    fn read(&mut self, off: usize) -> u32 {
        if self.absent {
            return u32::MAX;
        }
        let cfg = &self.cfg;
        if let Some((at, v)) = cfg.lie {
            if at == off {
                return v;
            }
        }
        match off {
            0x00 => CAPLENGTH as u32 | 0x0120 << 16,
            0x04 => cfg.max_slots | 1 << 8 | cfg.ports << 24,
            0x08 => ((cfg.scratch >> 5) & 0x1f) << 21 | (cfg.scratch & 0x1f) << 27,
            0x0c => 0,
            0x10 => cfg.ac64 as u32 | (cfg.csz64 as u32) << 2 | (cfg.ppc as u32) << 3 | cfg.max_psa << 12 | ((cfg.xecp / 4) as u32) << 16,
            0x14 => DBOFF as u32,
            0x18 => RTSOFF as u32,
            o if cfg.dbc && (cfg.xecp + 0x10..cfg.xecp + 0x50).contains(&o) => {
                let r = (o - cfg.xecp - 0x10) / 4;
                if r == 0 { 10 } else { self.debug.regs[r] }
            }
            o if o == cfg.xecp => self.legsup | if cfg.dbc { 4 << 8 } else { 0 },
            o if o == cfg.xecp + 4 => self.legctl,
            o if o == OP => self.usbcmd,
            o if o == OP + 0x04 => self.usbsts,
            o if o == OP + 0x08 => cfg.pagesize,
            o if o == OP + 0x18 => self.crcr as u32,
            o if o == OP + 0x1c => (self.crcr >> 32) as u32,
            o if o == OP + 0x30 => self.dcbaap as u32,
            o if o == OP + 0x34 => (self.dcbaap >> 32) as u32,
            o if o == OP + 0x38 => self.config,
            o if (PORT0..PORT0 + 16 * cfg.ports as usize).contains(&o) => {
                let i = (o - PORT0) / 16;
                if (o - PORT0) % 16 == 0 { self.portsc(i) } else { 0 }
            }
            o if o == IR0 => self.iman,
            o if o == IR0 + 0x08 => self.erstsz,
            o if o == IR0 + 0x10 => self.erstba as u32,
            o if o == IR0 + 0x14 => (self.erstba >> 32) as u32,
            o if o == IR0 + 0x18 => self.erdp as u32 | (self.ehb as u32) << 3,
            o if o == IR0 + 0x1c => (self.erdp >> 32) as u32,
            _ => 0,
        }
    }

    fn write(&mut self, off: usize, v: u32) {
        let acks = off == OP + 4 && v & 1 << 3 != 0 || off == IR0 + 0x18 && v & 8 != 0;
        if acks && core::mem::take(&mut self.late_event) {
            self.post_psc(0);
        }
        match off {
            o if self.cfg.dbc && (self.cfg.xecp + 0x10..self.cfg.xecp + 0x50).contains(&o) => {
                let r = (o - self.cfg.xecp - 0x10) / 4;
                self.debug_write(r, v);
            }
            o if o == self.cfg.xecp => {
                // The OS-owned semaphore: the firmware lets go at once, or only when the OS clears its bit.
                self.legsup = (self.legsup & !(1 << 24)) | (v & 1 << 24);
                if v & 1 << 24 != 0 && (!self.cfg.bios_stuck || v & 1 << 16 == 0) {
                    self.legsup &= !(1 << 16);
                }
            }
            o if o == self.cfg.xecp + 4 => {
                // Enables are plain bits. The status bits (31:29) are RW1C.
                self.legctl = (v & !(7 << 29)) | (self.legctl & !v & (7 << 29));
            }
            o if o == OP => {
                let was = self.usbcmd;
                if v & 2 != 0 {
                    if self.hcrst_stuck {
                        self.usbcmd |= 2;
                        return;
                    }
                    if self.hcrst_us != 0 {
                        self.usbcmd |= 2;
                        self.hcrst_until = Some(u64::MAX); // armed, and the clock fills in the time
                        return;
                    }
                    self.hc_reset();
                    return;
                }
                self.usbcmd = v & !2;
                if v & 1 != 0 && was & 1 == 0 {
                    if !self.dma_enabled {
                        self.fault("set to run before its DMA domain translates".into());
                    }
                    self.start();
                }
                if v & 1 == 0 && was & 1 != 0 && self.cfg.halt_us == 0 {
                    self.usbsts |= 1;
                }
            }
            o if o == OP + 0x04 => {
                // RW1C: HSE, EINT, PCD.
                self.usbsts &= !(v & (1 << 2 | 1 << 3 | 1 << 4));
            }
            // A running command ring takes only the abort.
            o if o == OP + 0x18 && self.usbcmd & 1 != 0 => {
                if v & 4 != 0 {
                    self.abort_command();
                }
            }
            o if o == OP + 0x1c && self.usbcmd & 1 != 0 => {}
            o if o == OP + 0x18 => {
                self.crcr = (self.crcr & !0xffff_ffff) | v as u64;
            }
            o if o == OP + 0x1c => {
                self.crcr = (self.crcr & 0xffff_ffff) | (v as u64) << 32;
                self.cmd_ptr = self.crcr & !0x3f;
                self.cmd_ccs = self.crcr & 1 != 0;
            }
            o if o == OP + 0x30 => self.dcbaap = (self.dcbaap & !0xffff_ffff) | v as u64,
            o if o == OP + 0x34 => self.dcbaap = (self.dcbaap & 0xffff_ffff) | (v as u64) << 32,
            o if o == OP + 0x38 => self.config = v,
            o if (PORT0..PORT0 + 16 * self.cfg.ports as usize).contains(&o) && (o - PORT0) % 16 == 0 => {
                let i = (o - PORT0) / 16;
                self.write_portsc(i, v);
            }
            o if o == IR0 => {
                if v & 1 != 0 {
                    self.iman &= !1;
                }
                self.iman = (self.iman & !2) | (v & 2);
            }
            o if o == IR0 + 0x04 => self.imod = v,
            o if o == IR0 + 0x08 => self.erstsz = v,
            o if o == IR0 + 0x10 => self.erstba = (self.erstba & !0xffff_ffff) | v as u64,
            o if o == IR0 + 0x14 => {
                self.erstba = (self.erstba & 0xffff_ffff) | (v as u64) << 32;
                // Writing the base arms the ring: read the one segment.
                let base = self.erstba & !0x3f;
                let seg = self.rd64(base);
                let size = self.rd32(base + 8) as usize;
                self.ev_base = seg;
                self.ev_size = size.min(self.erstsz as usize * 4096 / 16).max(size);
                self.ev_enq = 0;
                self.ev_cycle = true;
            }
            o if o == IR0 + 0x18 => {
                self.erdp = (self.erdp & !0xffff_ffff) | (v & !0xf) as u64;
                if v & 8 != 0 {
                    self.ehb = false;
                    // An event the driver has not read interrupts again.
                    if self.ev_size != 0 && self.erdp != self.ev_base + (self.ev_enq * 16) as u64 {
                        self.interrupt();
                    }
                }
            }
            o if o == IR0 + 0x1c => self.erdp = (self.erdp & 0xffff_ffff) | (v as u64) << 32,
            _ => {}
        }
    }

    fn debug_write(&mut self, r: usize, v: u32) {
        const CTRL: usize = 8;
        const PORT: usize = 10;
        match r {
            // Doorbells do nothing until the change to configured was written back.
            1 if self.debug.regs[CTRL] & (1 << 31 | 1 << 4 | 1) == 1 << 31 | 1 => self.debug_run((v >> 8 & 1) as usize),
            1 => {}
            CTRL => {
                let was = self.debug.regs[CTRL];
                // Run belongs to the other machine, its change bit clears when written, the burst size is fixed.
                self.debug.regs[CTRL] = v & (1 << 31 | 2) | 7 << 16 | was & 1 | was & !v & 1 << 4;
                if v & 1 << 31 == 0 {
                    self.debug.regs[CTRL] = 7 << 16;
                } else if was & 1 << 31 == 0 {
                    self.debug_start();
                }
            }
            PORT => self.debug.regs[PORT] &= !(v & 0x00e2_0000),
            _ => self.debug.regs[r] = v,
        }
    }

    fn debug_reg64(&self, r: usize) -> u64 {
        self.debug.regs[r] as u64 | (self.debug.regs[r + 1] as u64) << 32
    }

    fn debug_start(&mut self) {
        self.debug.starts += 1;
        self.debug.ev = (0, true);
        let ctx = self.debug_reg64(12);
        // Endpoint context 1 is from the other machine, 2 is to it.
        for (n, want) in [(1u64, 2u32), (2, 6)] {
            let kind = self.rd32(ctx + 64 * n + 4);
            if (kind >> 3) & 7 != want || kind >> 16 != 1024 {
                return self.fault(format!("debug endpoint context {n} is {kind:#x}"));
            }
            let deq = self.rd64(ctx + 64 * n + 8);
            self.debug.rings[n as usize - 1] = (deq & !0xf, deq & 1 != 0);
        }
        let (name, lengths) = (self.rd64(ctx), self.rd32(ctx + 32));
        for i in 0..4 {
            let at = self.rd64(ctx + 8 * i);
            if at == 0 || self.rd(at, 1).is_none_or(|b| b[0] as u32 != lengths >> (8 * i) & 0xff) {
                return self.fault(format!("debug string {i} at {name:#x}"));
            }
        }
    }

    /// Run the ring to the other machine (`to` 1) or from it (0).
    fn debug_run(&mut self, to: usize) {
        while !(to == 1 && self.debug.deaf || to == 0 && self.debug.unsent.is_empty()) {
            let (ptr, ccs) = self.debug.rings[to];
            let Some(t) = self.read_trb(ptr) else { return };
            if (t[3] & 1 != 0) != ccs {
                return;
            }
            if (t[3] >> 10) & 0x3f == 6 {
                self.debug.rings[to] = ((t[0] as u64 | (t[1] as u64) << 32) & !0xf, ccs ^ (t[3] & 2 != 0));
                continue;
            }
            let (buf, len) = (t[0] as u64 | (t[1] as u64) << 32, (t[2] & 0x1_ffff) as usize);
            let left = if to == 1 {
                let data = self.rd(buf, len).unwrap_or_default();
                self.debug.received.extend(data);
                0
            } else {
                let data = self.debug.unsent.remove(0);
                self.wr(buf, &data);
                len - data.len()
            };
            self.debug.rings[to].0 += 16;
            let (base, (i, cycle)) = (self.debug_reg64(4), self.debug.ev);
            let seg = self.rd64(base);
            let event = [ptr as u32, (ptr >> 32) as u32, (if left == 0 { 1 } else { 13 }) << 24 | left as u32, 32 << 10 | (to as u32) << 16 | cycle as u32];
            let bytes: Vec<u8> = event.iter().flat_map(|w| w.to_le_bytes()).collect();
            self.wr(seg + 16 * i as u64, &bytes);
            self.debug.ev = if i + 1 == 256 { (0, !cycle) } else { (i + 1, cycle) };
        }
    }

    fn hc_reset(&mut self) {
        self.debug.regs = [0; 16];
        self.hc_resets += 1;
        self.held_command = None;
        self.usbcmd = 0;
        self.usbsts = 1;
        self.halt_at = None;
        self.ev_size = 0;
        self.ehb = false;
        self.iman = 0;
        self.imod = 4000;
        for s in &mut self.slots {
            *s = Slot::default();
        }
        // Every port goes back to disabled, and a device still connected reports its connection again.
        for p in &mut self.ports {
            p.ped = false;
            p.reset_done_at = None;
            p.changes = if p.ccs { 1 << 17 } else { 0 };
        }
    }

    fn start(&mut self) {
        self.usbsts &= !1;
        // Scratchpad buffers: the array in DCBAA[0] must hold every entry.
        if self.cfg.scratch > 0 {
            let arr = self.rd64(self.dcbaap);
            let psz = 4096u64 << self.cfg.pagesize.trailing_zeros();
            for i in 0..self.cfg.scratch as u64 {
                let e = self.rd64(arr + 8 * i);
                if e == 0 || e % psz != 0 || self.translate(e, psz as usize).is_none() {
                    self.fault(format!("scratchpad buffer {i} of {} is not a mapped page: {e:#x}", self.cfg.scratch));
                    return;
                }
            }
        }
        for i in 0..self.ports.len() {
            if self.ports[i].ccs {
                self.post_psc(i);
            }
        }
        self.slots.resize_with(self.cfg.max_slots as usize + 1, Slot::default);
    }

    fn write_portsc(&mut self, i: usize, v: u32) {
        let now = 0;
        let _ = now;
        if v & 1 << 16 != 0 {
            self.write_link(i, v >> 5 & 0xf);
        }
        let p = &mut self.ports[i];
        p.changes &= !(v & 0x00fe_0000);
        if v & 2 != 0 {
            p.ped = false;
        }
        if self.cfg.ppc && v & (1 << 9) != 0 {
            p.pp = true;
        }
        if v & (1 << 4) != 0 && p.ccs && p.reset_done_at.is_none() {
            p.reset_done_at = Some(u64::MAX); // armed, and the clock fills in the time
        }
    }

    /// Slots of the devices on root port `i`.
    fn slots_on(&self, i: usize) -> Vec<usize> {
        (1..self.slots.len()).filter(|&s| self.slots[s].enabled && (self.slots[s].slot_ctx[1] >> 16) & 0xff == i as u32 + 1).collect()
    }

    fn write_link(&mut self, i: usize, to: u32) {
        let from = self.ports[i].link;
        let usb3 = self.ports[i].dev.as_ref().is_some_and(|d| d.borrow().speed_psiv >= 4);
        match (from, to) {
            (0, 3) => {
                if self.slots_on(i).iter().any(|&s| self.slots[s].eps.iter().any(|e| e.state == 1)) {
                    return self.fault("a port is suspended with an endpoint running".into());
                }
            }
            (3, 15) if !usb3 => {}
            (15, 0) => {}
            (3, 0) if usb3 => {}
            _ => return self.fault(format!("link state {from} to {to}")),
        }
        self.ports[i].link = to;
        if to == 0 {
            self.ports[i].changes |= 1 << 22;
            self.post_psc(i);
        }
    }

    fn doorbell(&mut self, n: usize, value: u32) {
        if self.ports.iter().enumerate().any(|(i, p)| p.link != 0 && self.slots_on(i).contains(&n)) {
            return self.fault(format!("doorbell for slot {n}, whose port sleeps"));
        }
        if self.fault.is_some() {
            return;
        }
        if n == 0 {
            return self.commands();
        }
        let (dci, stream) = ((value & 0xff) as usize, (value >> 16) as u16);
        let Some(ep) = self.slots.get(n).and_then(|s| s.eps.get(dci)).copied() else { return };
        if (stream == 0) != (ep.streams == 0) || stream > 0 && stream >= ep.streams {
            return self.fault(format!("doorbell for stream {stream} of an endpoint with {}", ep.streams));
        }
        // A stopped endpoint goes on at its doorbell.
        if ep.state == 3 {
            self.set_ep_state(n, dci, 1);
        }
        self.process_stream(n, dci, stream);
    }
}

impl Hw {
    pub fn new(cfg: Config) -> Rc<Hw> {
        let ports = cfg.ports as usize;
        let pp = !cfg.ppc;
        let bios_owned = cfg.bios_owned;
        Rc::new(Hw {
            st: RefCell::new(St {
                regions: Vec::new(),
                next_low: 0x0010_0000,
                next_high: 0x20_0000_0000,
                usbcmd: bios_owned as u32,
                usbsts: !bios_owned as u32,
                halt_at: None,
                freed_unhalted: 0,
                crcr: 0,
                cmd_ptr: 0,
                cmd_ccs: true,
                dcbaap: 0,
                config: 0,
                iman: 0,
                erstsz: 0,
                erstba: 0,
                erdp: 0,
                ev_base: 0,
                ev_size: 0,
                ev_enq: 0,
                ev_cycle: true,
                ehb: false,
                slots: Vec::new(),
                ports: (0..ports).map(|_| RootPort { pp, ..RootPort::default() }).collect(),
                legsup: 1 | cfg.legacy_next << 8 | if bios_owned { 1 << 16 } else { 0 },
                legctl: if bios_owned { 1 | 1 << 4 | 1 << 13 } else { 0 },
                debug: Debug::default(),
                inject: Vec::new(),
                lose_commands: 0,
                hcrst_stuck: false,
                absent: false,
                hcrst_us: 0,
                hcrst_until: None,
                writes: 0,
                held_command: None,
                hc_resets: 0,
                commands: Vec::new(),
                interrupts_raised: 0,
                imod: 0,
                late_event: false,
                fault: None,
                refuse: Vec::new(),
                kept: Quarantine::new(),
                dma_enabled: false,
                xfer_events: Vec::new(),
                td_first: Vec::new(),
                cfg,
            }),
            now: Cell::new(0),
        })
    }

    pub fn regs(self: &Rc<Hw>) -> MockRegs {
        MockRegs(self.clone())
    }
    /// Bytes of registers the controller's BAR holds.
    pub fn window(&self) -> usize {
        self.st.borrow().cfg.window
    }
    pub fn clock(self: &Rc<Hw>) -> MockClock {
        MockClock(self.clone())
    }
    pub fn mem(self: &Rc<Hw>) -> MockMem {
        MockMem(self.clone())
    }

    /// Plug `dev` into root port `port` (1-based).
    pub fn attach_root(&self, port: usize, dev: DevRef) {
        let mut st = self.st.borrow_mut();
        let p = &mut st.ports[port - 1];
        p.dev = Some(dev);
        p.ccs = true;
        p.changes |= 1 << 17;
        st.post_psc(port - 1);
    }

    pub fn detach_root(&self, port: usize) {
        let mut st = self.st.borrow_mut();
        let p = &mut st.ports[port - 1];
        p.dev = None;
        p.ccs = false;
        p.ped = false;
        p.link = 0;
        p.changes |= 1 << 17;
        st.post_psc(port - 1);
    }

    pub fn hub_attach(&self, hub: &DevRef, port: usize, child: DevRef) {
        {
            let mut h = hub.borrow_mut();
            let psiv = child.borrow().speed_psiv;
            let hm = h.hub.as_mut().unwrap();
            hm.children[port - 1] = Some(child);
            let p = &mut hm.ports[port - 1];
            p.connected = true;
            p.low = psiv == 2;
            p.high = psiv == 3;
            p.change |= 1;
        }
        self.kick_dev(hub);
    }

    pub fn hub_detach(&self, hub: &DevRef, port: usize) {
        {
            let mut h = hub.borrow_mut();
            let hm = h.hub.as_mut().unwrap();
            hm.children[port - 1] = None;
            let p = &mut hm.ports[port - 1];
            p.connected = false;
            p.enabled = false;
            p.change |= 1;
        }
        self.kick_dev(hub);
    }

    /// Raise change bits on root port `port` and post the event, with nothing connecting or disconnecting.
    pub fn poke_port(&self, port: usize, changes: u32) {
        let mut st = self.st.borrow_mut();
        st.ports[port - 1].changes |= changes;
        st.post_psc(port - 1);
    }

    pub fn slot_of(&self, dev: &DevRef) -> Option<usize> {
        let st = self.st.borrow();
        (1..st.slots.len()).find(|&i| st.slots[i].dev.as_ref().is_some_and(|d| Rc::ptr_eq(d, dev)))
    }

    /// Re-run every ring of a device (new IN data, a hub change, a control request it stops NAKing).
    pub fn kick_dev(&self, dev: &DevRef) {
        if let Some(s) = self.slot_of(dev) {
            let mut st = self.st.borrow_mut();
            for dci in 1..32 {
                st.process_ring(s, dci);
            }
        }
    }

    pub fn inject_in(&self, dev: &DevRef, ep: usize, data: &[u8]) {
        dev.borrow_mut().in_queue[ep].push_back(data.to_vec());
        self.kick_dev(dev);
    }

    /// Another machine at the end of the debug cable: it configures the device, or goes away.
    pub fn debug_cable(&self, there: bool) {
        let mut st = self.st.borrow_mut();
        st.debug.regs[10] = if there { 3 | 1 << 17 | 1 << 21 } else { 1 << 17 };
        if there {
            st.debug.regs[8] |= 1 | 1 << 4;
        } else {
            st.debug.regs[8] &= !1;
        }
    }

    /// That machine sends `data`.
    pub fn debug_send(&self, data: &[u8]) {
        let mut st = self.st.borrow_mut();
        st.debug.unsent.push(data.to_vec());
        st.debug_run(0);
    }

    /// Link state of root port `port`.
    pub fn link(&self, port: usize) -> u32 {
        self.st.borrow().ports[port - 1].link
    }

    /// The device on root port `port` has something to say and wakes it, if it was asked to.
    pub fn remote_wake(&self, port: usize) {
        let mut st = self.st.borrow_mut();
        let (wakes, usb3) = st.ports[port - 1].dev.as_ref().map(|d| (d.borrow().wakes, d.borrow().speed_psiv >= 4)).expect("a device");
        assert!(wakes && st.ports[port - 1].link == 3, "nobody asked it to wake the port");
        st.ports[port - 1].link = if usb3 { 0 } else { 15 };
        st.ports[port - 1].changes |= 1 << 22;
        st.post_psc(port - 1);
    }

    /// `data` from the device on `stream` of IN endpoint `ep`.
    pub fn inject_stream(&self, dev: &DevRef, ep: u8, stream: u16, data: &[u8]) {
        dev.borrow_mut().stream_in.push((ep, stream, data.to_vec()));
        self.kick_dev(dev);
    }

    pub fn inject_error(&self, slot: usize, dci: usize, code: u8) {
        self.st.borrow_mut().inject.push((slot, dci, code));
    }

    /// The next `n` commands are taken off the ring and never answered (a controller that stopped answering).
    pub fn lose_commands(&self, n: u32) {
        self.st.borrow_mut().lose_commands = n;
    }

    pub fn refuse_command(&self, ty: u8, code: u8) {
        self.st.borrow_mut().refuse.push((ty, code));
    }

    pub fn running(&self) -> bool {
        self.st.borrow().usbcmd & 1 != 0
    }
    pub fn live_regions(&self) -> usize {
        self.st.borrow().regions.len()
    }
    pub fn freed_unhalted(&self) -> u32 {
        self.st.borrow().freed_unhalted
    }
    /// Regions the driver gave back after the quarantine.
    pub fn leaked(&self) -> u32 {
        self.st.borrow().kept.kept().0
    }
    pub fn kept_pages(&self) -> u32 {
        self.st.borrow().kept.kept().1
    }
    pub fn register_writes(&self) -> u32 {
        self.st.borrow().writes
    }

    /// Map memory that is not this controller's own, as a slice of a shared region is.
    pub fn map(&self, cpu: *mut u8, len: usize) -> u64 {
        let mut st = self.st.borrow_mut();
        let bus = st.next_high.next_multiple_of(65536);
        st.next_high = bus + len as u64;
        st.regions.push(Region { bus, ptr: cpu, len, ram: None, synced: None });
        bus
    }

    pub fn mapped(&self, bus: u64) -> bool {
        self.st.borrow().translate(bus, 1).is_some()
    }

    /// The controller hits a host system error: USBSTS.HSE set, and it halts (xHCI 1.2 section 4.10.2.6).
    pub fn raise_hse(&self) {
        let mut st = self.st.borrow_mut();
        st.usbcmd &= !1;
        st.usbsts |= 1 << 2 | 1;
    }

    /// The next resets take `us` microseconds.
    pub fn slow_hcrst(&self, us: u64) {
        self.st.borrow_mut().hcrst_us = us;
    }
    pub fn pull_card(&self) {
        self.st.borrow_mut().absent = true;
    }
    pub fn stick_hcrst(&self) {
        self.st.borrow_mut().hcrst_stuck = true;
    }

    /// The next command goes unanswered and the halt the reset asks for never comes: the controller confirms no stop.
    pub fn stop_answering(&self) {
        self.st.borrow_mut().cfg.halt_us = u64::MAX;
        self.lose_commands(1);
    }

    /// Host controller resets done, the bring-up's included.
    pub fn hc_resets(&self) -> u32 {
        self.st.borrow().hc_resets
    }

    pub fn fault(&self) -> Option<String> {
        self.st.borrow().fault.clone()
    }
    pub fn commands(&self) -> Vec<u8> {
        self.st.borrow().commands.clone()
    }
    pub fn iman(&self) -> u32 {
        self.st.borrow().iman
    }
    pub fn usbcmd(&self) -> u32 {
        self.st.borrow().usbcmd
    }
    pub fn interrupts(&self) -> u32 {
        self.st.borrow().interrupts_raised
    }
    pub fn xfer_events(&self) -> Vec<(u8, u8, u8)> {
        self.st.borrow().xfer_events.clone()
    }
    pub fn slot_ctx(&self, slot: usize) -> [u32; 8] {
        self.st.borrow().slots[slot].slot_ctx
    }
    pub fn slot_enabled(&self, slot: usize) -> bool {
        self.st.borrow().slots.get(slot).is_some_and(|s| s.enabled)
    }
    pub fn enabled_slots(&self) -> usize {
        self.st.borrow().slots.iter().filter(|s| s.enabled).count()
    }
    /// (type, max packet, interval, state) of an endpoint the controller holds.
    pub fn ep_info(&self, slot: usize, dci: usize) -> (u8, u16, u8, u8) {
        let e = self.st.borrow().slots[slot].eps[dci];
        (e.ep_type, e.mps, e.interval, e.state)
    }
    pub fn ep_ctx(&self, slot: usize, dci: usize) -> [u32; 8] {
        self.st.borrow().slots[slot].eps[dci].ctx
    }
    pub fn first_trbs(&self, slot: usize, dci: usize) -> Vec<[u32; 4]> {
        let st = self.st.borrow();
        st.td_first.iter().filter(|(s, d, _)| *s as usize == slot && *d as usize == dci).map(|x| x.2).collect()
    }
    pub fn dcbaa_entry(&self, slot: usize) -> u64 {
        let mut st = self.st.borrow_mut();
        let a = st.dcbaap + 8 * slot as u64;
        st.rd64(a)
    }
    /// (USBLEGSUP, USBLEGCTLSTS) as the controller holds them.
    pub fn legacy_support(&self) -> (u32, u32) {
        let st = self.st.borrow();
        (st.legsup, st.legctl)
    }
}

pub struct MockRegs(Rc<Hw>);
pub struct MockClock(Rc<Hw>);
pub struct MockMem(Rc<Hw>);

impl MockRegs {
    fn rd(&self, off: usize) -> u32 {
        let mut st = self.0.st.borrow_mut();
        let window = st.cfg.window;
        if off + 4 > window {
            st.fault(format!("register read at {off:#x}, past the {window:#x}-byte window"));
            return 0;
        }
        if st.hcrst_until.is_some() && off != OP && off != OP + 0x04 {
            st.fault(format!("register read at {off:#x} in a reset"));
        }
        st.read(off)
    }
    fn wr(&self, off: usize, val: u32) {
        let mut st = self.0.st.borrow_mut();
        st.writes += 1;
        let window = st.cfg.window;
        if off + 4 > window {
            st.fault(format!("register write at {off:#x}, past the {window:#x}-byte window"));
            return;
        }
        if st.hcrst_until.is_some() {
            st.fault(format!("register write at {off:#x} in a reset"));
        }
        if off >= DBOFF {
            st.doorbell((off - DBOFF) / 4, val);
            return;
        }
        // A port reset armed by this write completes `reset_us` from now.
        let armed_before: Vec<bool> = st.ports.iter().map(|p| p.reset_done_at.is_some()).collect();
        let ran = st.usbcmd & 1 != 0;
        st.write(off, val);
        let now = self.0.now.get();
        if ran && st.usbcmd & 1 == 0 && st.usbsts & 1 == 0 {
            st.halt_at = Some(now.saturating_add(st.cfg.halt_us));
        }
        if st.hcrst_until == Some(u64::MAX) {
            st.hcrst_until = Some(now + st.hcrst_us);
        }
        let reset_us = st.cfg.reset_us;
        for (p, was) in st.ports.iter_mut().zip(armed_before) {
            if !was && p.reset_done_at == Some(u64::MAX) {
                p.reset_done_at = Some(now + reset_us);
            }
        }
    }
}

azos_drvkit::model32!(MockRegs);

impl Clock for MockClock {
    fn now_us(&self) -> u64 {
        self.0.now.get()
    }
    fn delay_us(&self, us: u32) {
        let now = self.0.now.get() + us as u64;
        self.0.now.set(now);
        let mut st = self.0.st.borrow_mut();
        if st.halt_at.is_some_and(|t| t <= now) {
            st.halt_at = None;
            st.usbsts |= 1;
        }
        if st.hcrst_until.is_some_and(|t| t <= now) {
            st.hcrst_until = None;
            st.hc_reset();
        }
        for i in 0..st.ports.len() {
            if st.ports[i].reset_done_at.is_some_and(|t| t <= now) {
                let p = &mut st.ports[i];
                p.reset_done_at = None;
                p.link = 0;
                if p.ccs {
                    p.ped = true;
                    p.changes |= 1 << 21 | 1 << 18;
                }
                st.post_psc(i);
            }
        }
    }
}

impl Memory for MockMem {
    fn aim(&mut self, _index: u8) -> Option<u64> {
        Some(u64::MAX)
    }

    fn alloc_region(&self, len: usize, align: usize, mask: u64) -> Option<DmaBuf> {
        let mut st = self.0.st.borrow_mut();
        if st.kept.is_on() {
            return None;
        }
        let align = align.max(4096);
        let layout = Layout::from_size_align(len, align).ok()?;
        // SAFETY: the layout has a non-zero size; the memory is leaked, which
        // is what a test wants.
        let ptr = unsafe { alloc_zeroed(layout) };
        if ptr.is_null() {
            return None;
        }
        // A request with a 32-bit limit gets low bus addresses. One without gets addresses above 4 GiB, so an addressing bug cannot hide.
        let bus = if mask <= 0xffff_ffff {
            let b = st.next_low.next_multiple_of(align as u64);
            st.next_low = b + len as u64;
            b
        } else {
            let b = st.next_high.next_multiple_of(align as u64);
            st.next_high = b + len as u64;
            b
        };
        if bus + len as u64 - 1 > mask {
            return None;
        }
        let mut r = Region { bus, ptr, len, ram: None, synced: None };
        if st.cfg.noncoherent {
            // RAM still holds what was there and the CPU's zeroes sit dirty in its cache, until the region is written back and dropped whole, as the kernel's `KMem::alloc_region` does.
            r.ram = Some(vec![STALE; len].into_boxed_slice());
            r.synced = Some(vec![STALE; len].into_boxed_slice());
            r.flush(0, len);
        }
        st.regions.push(r);
        // SAFETY: `ptr` is `len` bytes of live, leaked memory.
        Some(unsafe { DmaBuf::new(ptr, bus, len) })
    }

    fn free_region(&self, b: DmaBuf) {
        let mut st = self.0.st.borrow_mut();
        if st.kept.keep(&b) {
            return;
        }
        st.freed_unhalted += (st.usbsts & 1 == 0) as u32;
        st.regions.retain(|r| r.bus != b.bus());
    }

    fn quarantine(&self) {
        self.0.st.borrow().kept.enter();
    }

    fn enable(&self) -> bool {
        let mut st = self.0.st.borrow_mut();
        st.dma_enabled = !st.cfg.refuse_dma;
        st.dma_enabled
    }

    fn to_device(&self, cpu: *const u8, len: usize) {
        self.sync(cpu, len);
    }
    fn from_device(&self, cpu: *const u8, len: usize) {
        self.sync(cpu, len);
    }
}

/// The mock's memory and clock are `Rc`s; the kernel's adapters want `Send`, as the kernel's are. For a bench that stays on its test's own thread.
pub struct SendMem(pub MockMem);
pub struct SendClock(pub MockClock);

// SAFETY: the test never moves a bench to another thread.
unsafe impl Send for SendMem {}
// SAFETY: as above.
unsafe impl Send for SendClock {}

impl Memory for SendMem {
    fn aim(&mut self, index: u8) -> Option<u64> {
        self.0.aim(index)
    }
    fn alloc_region(&self, len: usize, align: usize, mask: u64) -> Option<DmaBuf> {
        self.0.alloc_region(len, align, mask)
    }
    fn free_region(&self, b: DmaBuf) {
        self.0.free_region(b)
    }
    fn quarantine(&self) {
        self.0.quarantine()
    }
    fn enable(&self) -> bool {
        self.0.enable()
    }
    fn to_device(&self, cpu: *const u8, len: usize) {
        self.0.to_device(cpu, len)
    }
    fn from_device(&self, cpu: *const u8, len: usize) {
        self.0.from_device(cpu, len)
    }
}

impl Clock for SendClock {
    fn now_us(&self) -> u64 {
        self.0.now_us()
    }
    fn delay_us(&self, us: u32) {
        self.0.delay_us(us)
    }
}

impl MockMem {
    /// Both directions are a flush, as `KMem` makes them (`Bidirectional`). Nothing for a coherent controller.
    fn sync(&self, cpu: *const u8, len: usize) {
        let mut st = self.0.st.borrow_mut();
        let Some(r) = st.regions.iter_mut().find(|r| r.ram.is_some() && cpu >= r.ptr as *const u8 && (cpu as usize) + len <= r.ptr as usize + r.len) else {
            return;
        };
        let off = cpu as usize - r.ptr as usize;
        r.flush(off, len);
    }
}
