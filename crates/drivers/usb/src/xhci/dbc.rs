// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The Debug Capability of an xHCI (xHCI 1.2, 7.6): the controller shows itself on one of its USB 3 ports as a device with a bulk pipe each way, to another machine joined by a debug cable.
//! Its rings, its events and its registers are its own, so it works beside the host stack and without it. It interrupts nobody: [`Dbc::poll`] moves everything.
//! What goes out is copied to a page of its own first. Without `input` no transfer is ever queued for what the other machine sends, so none of it reaches memory.
//! A reset of the controller turns it off. The next poll that sees that starts it again.

use super::context;
use super::controller::{each_ext_cap, read_caps, Error};
use super::regs::{self, within, XCAP_DEBUG};
use super::ring::{EventRing, ProducerRing, RING_TRBS};
use super::trb::{cc, ty, Trb, C_IOC, C_ISP};
use crate::hw::{Clock, DmaBuf, Memory, Regs, PAGE};

/// Registers, from the capability.
const DCDB: usize = 0x04;
const DCERSTSZ: usize = 0x08;
const DCERSTBA: usize = 0x10;
const DCERDP: usize = 0x18;
const DCCTRL: usize = 0x20;
const DCPORTSC: usize = 0x28;
const DCCP: usize = 0x30;
const DCDDI1: usize = 0x38;
const DCDDI2: usize = 0x3c;
const LEN: usize = 0x40;

/// DCCTRL: the other machine configured the device; that changed, and doorbells are deaf until it is written back; the halts it asks for; on.
const RUN: u32 = 1 << 0;
const LINK_EVENTS: u32 = 1 << 1;
const HALTS: u32 = 3 << 2;
const RUN_CHANGE: u32 = 1 << 4;
const ENABLE: u32 = 1 << 31;
/// DCPORTSC.
const CONNECTED: u32 = 1 << 0;
const RESET_CHANGE: u32 = 1 << 21;
const CHANGES: u32 = 1 << 17 | RESET_CHANGE | 1 << 22 | 1 << 23;

/// The ids Linux gives its own, which its `usb_debug` driver turns into a serial port on the other machine.
const VENDOR: u32 = 0x1d6b;
const PRODUCT: u32 = 0x0010;
/// bInterfaceProtocol 0: no protocol, bytes.
const PROTOCOL: u32 = 0;
const REVISION: u32 = 0x0010;
/// Bytes [`Dbc::poll`] hands on at most from one transfer.
pub const PACKET: u16 = 1024;
const DOOR_OUT: u32 = 0;
const DOOR_IN: u32 = 1 << 8;

const ENABLE_US: u64 = 1_000;
/// How long the other machine may take to accept a transfer before [`Dbc::write_now`] gives up on it.
const TAKE_US: u64 = 20_000;

// The region, by page.
const EVENTS: usize = 0;
const TABLES: usize = 1;
const TO_HOST: usize = 2;
const FROM_HOST: usize = 3;
const SENT: usize = 4;
const RECEIVED: usize = 5;
const PAGES: usize = 6;
// In the page of tables: the event ring's segment, three contexts, four strings.
const CONTEXTS: usize = 64;
const CONTEXT: usize = 64;
const STRINGS: usize = 512;
const STRING: usize = 64;

const NAMES: [&str; 3] = ["AzOS", "AzOS debug console", "0"];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    /// The controller has no Debug Capability.
    Missing,
    /// Its registers, or the way to them, are not where a controller has them.
    Registers,
    NoMemory,
}

pub struct Dbc<R: Regs, M: Memory, C: Clock> {
    regs: R,
    mem: M,
    clock: C,
    /// Offset of the capability, and of the operational registers.
    at: usize,
    op: usize,
    buf: DmaBuf,
    events: EventRing,
    to_host: ProducerRing,
    from_host: ProducerRing,
    /// The other machine configured the device.
    up: bool,
    /// The TRB under way in each direction.
    sending: Option<u64>,
    receiving: Option<u64>,
    input: bool,
}

impl<R: Regs, M: Memory, C: Clock> Dbc<R, M, C> {
    /// Turn it on, on a controller that was reset already and whose DMA is enabled. `window` and `dma_mask` as for [`super::Xhci::new`]. `input`: take what the other machine sends.
    pub fn new(regs: R, window: usize, mem: M, clock: C, dma_mask: u64, input: bool) -> Result<Self, Refused> {
        let caps = read_caps(&regs, window).map_err(|_| Refused::Registers)?;
        let mut at = None;
        each_ext_cap(&regs, caps.xecp, window, |off, v| {
            if v & 0xff == XCAP_DEBUG && at.is_none() {
                at = Some(off);
            }
            Ok(())
        })
        .map_err(|_: Error| Refused::Registers)?;
        let at = at.ok_or(Refused::Missing)?;
        if !within(window, at, LEN) {
            return Err(Refused::Registers);
        }
        let mask = if caps.ac64 { dma_mask } else { dma_mask.min(u32::MAX as u64) };
        let buf = mem.alloc_region(PAGES * PAGE, PAGE, mask).ok_or(Refused::NoMemory)?;
        let page = |n: usize| buf.sub(n * PAGE, PAGE);
        let mut d = Dbc {
            regs,
            mem,
            clock,
            at,
            op: caps.op_base(),
            buf,
            events: EventRing::new(page(EVENTS)),
            to_host: ProducerRing::new(page(TO_HOST)),
            from_host: ProducerRing::new(page(FROM_HOST)),
            up: false,
            sending: None,
            receiving: None,
            input,
        };
        d.arm();
        Ok(d)
    }

    /// The other machine has it configured.
    pub fn is_up(&self) -> bool {
        self.up
    }

    fn r(&self, reg: usize) -> u32 {
        self.regs.read32(self.at + reg)
    }
    fn w(&self, reg: usize, v: u32) {
        self.regs.write32(self.at + reg, v)
    }
    fn page(&self, n: usize) -> DmaBuf {
        self.buf.sub(n * PAGE, PAGE)
    }

    /// Off, everything as new, and on again.
    fn arm(&mut self) {
        self.w(DCCTRL, 0);
        let until = self.clock.now_us() + ENABLE_US;
        while self.r(DCCTRL) & ENABLE != 0 {
            if self.clock.now_us() >= until {
                return;
            }
            self.clock.delay_us(20);
        }
        (self.up, self.sending, self.receiving) = (false, None, None);
        self.events.reset(&self.mem);
        self.to_host.reset(&self.mem);
        self.from_host.reset(&self.mem);
        self.fill_tables();
        self.w(DCERSTSZ, 1);
        self.regs.write64_lo_hi(self.at + DCERSTBA, self.page(TABLES).bus());
        self.regs.write64_lo_hi(self.at + DCERDP, self.events.base());
        self.regs.write64_lo_hi(self.at + DCCP, self.page(TABLES).bus_at(CONTEXTS));
        self.w(DCDDI1, VENDOR << 16 | PROTOCOL);
        self.w(DCDDI2, REVISION << 16 | PRODUCT);
        // What the registers point at has to be there before the device is.
        azos_dma::order::io_wmb();
        self.w(DCCTRL, ENABLE | LINK_EVENTS);
    }

    fn fill_tables(&self) {
        let t = self.page(TABLES);
        t.zero();
        t.w64(0, self.events.base());
        t.w32(8, RING_TRBS as u32);
        // Descriptor 0 names the language, US English.
        t.write_bytes(STRINGS, &[4, 3, 0x09, 0x04]);
        let mut lengths = 4u32;
        t.w64(CONTEXTS, t.bus_at(STRINGS));
        for (i, name) in NAMES.iter().enumerate().map(|(i, n)| (i + 1, n)) {
            let at = STRINGS + i * STRING;
            let len = 2 + 2 * name.len();
            t.write_bytes(at, &[len as u8, 3]);
            for (k, b) in name.bytes().enumerate() {
                t.write_bytes(at + 2 + 2 * k, &[b, 0]);
            }
            t.w64(CONTEXTS + 8 * i, t.bus_at(at));
            lengths |= (len as u32) << (8 * i);
        }
        t.w32(CONTEXTS + 32, lengths);
        let burst = (self.r(DCCTRL) >> 16) & 0xff;
        for (n, ep_type, ring) in [(1, context::EP_TYPE_BULK_OUT, &self.from_host), (2, context::EP_TYPE_BULK_IN, &self.to_host)] {
            let (deq, dcs) = ring.enqueue_ptr();
            t.w32(CONTEXTS + n * CONTEXT + 4, (ep_type as u32) << 3 | burst << 8 | (PACKET as u32) << 16);
            t.w64(CONTEXTS + n * CONTEXT + 8, deq | dcs as u64);
        }
        self.mem.to_device(t.cpu(), PAGE);
    }

    /// Everything there is to do. `fill` puts the next bytes for the other machine in what it is given and says how many; `take` gets what came from it.
    pub fn poll(&mut self, mut fill: impl FnMut(&mut [u8]) -> usize, mut take: impl FnMut(&[u8])) {
        // In a reset of the controller, and once the card was pulled out, nothing of it is to be touched.
        let (cmd, sts) = (self.regs.read32(self.op + regs::USBCMD), self.regs.read32(self.op + regs::USBSTS));
        if sts == u32::MAX || cmd & regs::CMD_HCRST != 0 || sts & regs::STS_CNR != 0 {
            return;
        }
        let ctrl = self.r(DCCTRL);
        let port = self.r(DCPORTSC);
        let lost = self.up && (ctrl & RUN == 0 || port & CONNECTED == 0 || port & RESET_CHANGE != 0);
        if ctrl & ENABLE == 0 || lost {
            return self.arm();
        }
        if port & CHANGES != 0 {
            self.w(DCPORTSC, port);
        }
        if ctrl & RUN == 0 {
            return;
        }
        self.up = true;
        if ctrl & RUN_CHANGE != 0 {
            self.w(DCCTRL, ctrl & !HALTS);
        }
        self.drain(&mut take);
        if self.sending.is_none() {
            self.send(&mut fill);
        }
        if self.input && self.receiving.is_none() {
            let page = self.page(RECEIVED);
            self.receiving = Some(self.from_host.push(&self.mem, Trb::data(ty::NORMAL, page.bus(), PACKET as u32, 0, C_IOC | C_ISP)));
            self.ring(DOOR_OUT);
        }
    }

    fn drain(&mut self, take: &mut impl FnMut(&[u8])) {
        let mut any = false;
        // A ring's worth at most: one that is written faster than it is read must not keep a halting CPU here.
        for _ in 0..RING_TRBS {
            let Some(e) = self.events.pop(&self.mem) else { break };
            any = true;
            if e.trb_type() != ty::TRANSFER_EVENT {
                continue;
            }
            // By the TRB, not by the endpoint the event names: controllers number the two differently.
            let at = e.param & !0xf;
            if self.sending == Some(at) {
                self.sending = None;
            } else if self.receiving == Some(at) {
                self.receiving = None;
                if matches!(e.code(), cc::SUCCESS | cc::SHORT_PACKET) {
                    self.received((PACKET as u32).saturating_sub(e.residue()) as usize, take);
                }
            }
        }
        if any {
            self.regs.write64_lo_hi(self.at + DCERDP, self.events.dequeue());
        }
    }

    fn received(&self, len: usize, take: &mut impl FnMut(&[u8])) {
        let page = self.page(RECEIVED);
        self.mem.from_device(page.cpu(), len);
        let mut b = [0u8; 64];
        for off in (0..len).step_by(b.len()) {
            let part = &mut b[..(len - off).min(64)];
            page.read_bytes(off, part);
            take(part);
        }
    }

    fn send(&mut self, fill: &mut impl FnMut(&mut [u8]) -> usize) {
        let page = self.page(SENT);
        let mut b = [0u8; 256];
        let mut len = 0;
        while len < PAGE {
            let n = fill(&mut b).min(b.len());
            page.write_bytes(len, &b[..n]);
            len += n;
            if n < b.len() {
                break;
            }
        }
        if len == 0 {
            return;
        }
        self.mem.to_device(page.cpu(), len);
        self.sending = Some(self.to_host.push(&self.mem, Trb::data(ty::NORMAL, page.bus(), len as u32, 0, C_IOC)));
        self.ring(DOOR_IN);
    }

    fn ring(&self, door: u32) {
        azos_dma::order::io_wmb();
        self.w(DCDB, door);
    }

    /// Send what `fill` gives until it gives nothing, waited out here by polling: for a machine that is going down. `false`: the other one is not there, or stopped taking it.
    pub fn write_now(&mut self, mut fill: impl FnMut(&mut [u8]) -> usize) -> bool {
        let mut until = self.clock.now_us() + TAKE_US;
        loop {
            let mut gave = false;
            self.poll(
                |b| {
                    let n = fill(b);
                    gave |= n != 0;
                    n
                },
                |_| {},
            );
            if !self.up {
                return false;
            }
            if gave {
                until = self.clock.now_us() + TAKE_US;
            } else if self.sending.is_none() {
                return true;
            } else if self.clock.now_us() >= until {
                return false;
            }
            self.clock.delay_us(20);
        }
    }
}

const _: () = assert!(STRINGS >= CONTEXTS + 3 * CONTEXT && STRINGS + 4 * STRING <= PAGE);
