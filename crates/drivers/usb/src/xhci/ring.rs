// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! xHCI rings (xHCI 1.2, section 4.9): one page, or a part of one. The last TRB is a Link that toggles the cycle bit.
//! A TRB belongs to the consumer while its cycle matches the consumer's. The producer starts at cycle 1 on a zeroed page and flips on each wrap, so a stale lap never looks valid.

use super::trb::{Trb, C_CH, C_CYCLE, TRB_BYTES};
use crate::hw::{DmaBuf, Memory, PAGE};

/// TRBs in a one-page ring, Link TRB included.
pub const RING_TRBS: usize = PAGE / TRB_BYTES;

/// Parameter and status first. The control word (the cycle bit) goes last, after `dma_wmb`, so a half-written TRB never looks valid.
fn put(buf: &DmaBuf, idx: usize, t: Trb, cycle: bool) {
    let o = idx * TRB_BYTES;
    buf.w64(o, t.param);
    buf.w32(o + 8, t.status);
    azos_dma::order::dma_wmb();
    buf.w32(o + 12, (t.control & !C_CYCLE) | cycle as u32);
}

fn get(buf: &DmaBuf, idx: usize) -> Trb {
    let o = idx * TRB_BYTES;
    let control = buf.r32(o + 12);
    // The controller publishes the cycle bit last. Read the other words after it.
    azos_dma::order::dma_rmb();
    Trb { param: buf.r64(o), status: buf.r32(o + 8), control }
}

/// A ring the driver writes and the controller reads.
pub struct ProducerRing {
    buf: DmaBuf,
    enq: usize,
    cycle: bool,
}

impl ProducerRing {
    /// Ring over the zeroed `buf`.
    pub fn new(buf: DmaBuf) -> ProducerRing {
        ProducerRing::at(buf, 0, true)
    }

    /// The ring in `buf` with its producer at TRB `enq`.
    pub fn at(buf: DmaBuf, enq: usize, cycle: bool) -> ProducerRing {
        debug_assert!(buf.len() <= PAGE && enq < buf.len() / TRB_BYTES);
        ProducerRing { buf, enq, cycle }
    }

    /// TRBs in the ring, Link TRB included.
    pub fn trbs(&self) -> usize {
        self.buf.len() / TRB_BYTES
    }
    /// Longest descriptor it takes.
    pub fn max_td(&self) -> usize {
        self.trbs() - 4
    }
    pub fn index(&self) -> usize {
        self.enq
    }

    pub fn buf(&self) -> DmaBuf {
        self.buf
    }
    /// Bus address of the first TRB: a context's dequeue pointer.
    pub fn base(&self) -> u64 {
        self.buf.bus()
    }
    /// Dequeue pointer for a context: where the producer is, and the cycle the controller must start with.
    pub fn enqueue_ptr(&self) -> (u64, bool) {
        (self.buf.bus_at(self.enq * TRB_BYTES), self.cycle)
    }
    pub fn cycle(&self) -> bool {
        self.cycle
    }

    pub fn index_of(&self, bus: u64) -> Option<usize> {
        let off = bus.checked_sub(self.buf.bus())? as usize;
        (off < self.buf.len() && off % TRB_BYTES == 0).then_some(off / TRB_BYTES)
    }

    /// Step past the TRB just written. `chained`: its descriptor goes on, and so a Link in between is part of it (xHCI 1.2, 4.11.7).
    fn advance<M: Memory>(&mut self, m: &M, chained: bool) {
        self.enq += 1;
        if self.enq == self.trbs() - 1 {
            // The Link TRB carries the current cycle so the controller follows it. The producer flips afterwards.
            let mut link = Trb::link(self.buf.bus(), true);
            if chained {
                link.control |= C_CH;
            }
            put(&self.buf, self.enq, link, self.cycle);
            m.to_device(self.buf.cpu().wrapping_add(self.enq * TRB_BYTES), TRB_BYTES);
            #[cfg(not(feature = "canary-cycle"))]
            {
                self.cycle = !self.cycle;
            }
            self.enq = 0;
        }
    }

    /// Append one TRB. Returns the bus address it was written at.
    pub fn push<M: Memory>(&mut self, m: &M, t: Trb) -> u64 {
        let at = self.buf.bus_at(self.enq * TRB_BYTES);
        put(&self.buf, self.enq, t, self.cycle);
        m.to_device(self.buf.cpu().wrapping_add(self.enq * TRB_BYTES), TRB_BYTES);
        self.advance(m, t.control & C_CH != 0);
        at
    }

    /// Append a TD the controller sees whole or not at all. The first cycle bit is written last. Returns the first and last bus addresses.
    pub fn push_td<M: Memory>(&mut self, m: &M, td: &[Trb]) -> (u64, u64) {
        debug_assert!(!td.is_empty() && td.len() <= self.max_td());
        let first_idx = self.enq;
        let first_cycle = self.cycle;
        let first_at = self.buf.bus_at(first_idx * TRB_BYTES);
        let mut last_at = first_at;
        for (i, t) in td.iter().enumerate() {
            if i == 0 {
                // Written with the cycle the controller is not accepting yet.
                let at = self.buf.bus_at(self.enq * TRB_BYTES);
                put(&self.buf, self.enq, *t, !self.cycle);
                m.to_device(self.buf.cpu().wrapping_add(self.enq * TRB_BYTES), TRB_BYTES);
                last_at = at;
                self.advance(m, t.control & C_CH != 0);
            } else {
                last_at = self.push(m, *t);
            }
        }
        let o = first_idx * TRB_BYTES + 12;
        azos_dma::order::dma_wmb();
        let c = self.buf.r32(o);
        self.buf.w32(o, (c & !C_CYCLE) | first_cycle as u32);
        m.to_device(self.buf.cpu().wrapping_add(first_idx * TRB_BYTES), TRB_BYTES);
        (first_at, last_at)
    }

    /// Put the ring back at its start, after Set TR Dequeue Pointer has parked the controller there.
    pub fn reset<M: Memory>(&mut self, m: &M) {
        self.buf.zero();
        m.to_device(self.buf.cpu(), self.buf.len());
        self.enq = 0;
        self.cycle = true;
    }
}

/// Event ring as the driver sees it. One segment.
pub struct EventRing {
    buf: DmaBuf,
    deq: usize,
    ccs: bool,
}

impl EventRing {
    pub fn new(buf: DmaBuf) -> EventRing {
        EventRing { buf, deq: 0, ccs: true }
    }

    pub fn base(&self) -> u64 {
        self.buf.bus()
    }

    pub fn reset<M: Memory>(&mut self, m: &M) {
        self.buf.zero();
        m.to_device(self.buf.cpu(), PAGE);
        self.deq = 0;
        self.ccs = true;
    }

    pub fn pop<M: Memory>(&mut self, m: &M) -> Option<Trb> {
        m.from_device(self.buf.cpu().wrapping_add(self.deq * TRB_BYTES), TRB_BYTES);
        let t = get(&self.buf, self.deq);
        if t.cycle() != self.ccs {
            return None;
        }
        self.deq += 1;
        if self.deq == RING_TRBS {
            self.deq = 0;
            self.ccs = !self.ccs;
        }
        Some(t)
    }

    /// Bus address of the next event.
    pub fn dequeue(&self) -> u64 {
        self.buf.bus_at(self.deq * TRB_BYTES)
    }

    /// ERDP after a drain: the next TRB, with EHB set. The controller raises no interrupt while EHB stays set.
    pub fn erdp(&self) -> u64 {
        let p = self.buf.bus_at(self.deq * TRB_BYTES);
        #[cfg(feature = "canary-erdp-ehb")]
        {
            p
        }
        #[cfg(not(feature = "canary-erdp-ehb"))]
        {
            p | super::regs::ERDP_EHB
        }
    }
}
