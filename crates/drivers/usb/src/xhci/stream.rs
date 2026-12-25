// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Streams of a bulk endpoint (xHCI 1.2, 4.12.2 and 6.2.4). One page: the linear stream context array, then a small transfer ring per stream.
//! A stream has one descriptor in flight, so its ring only needs room for the longest one. Stream 0 is reserved.

use super::ring::ProducerRing;
use super::trb::{Trb, TRB_BYTES};
use crate::hw::{DmaBuf, Memory, PAGE};

/// Streams an endpoint is given at most.
pub const MAX_STREAMS: usize = 8;
const CTX_BYTES: usize = 16;
const RINGS_OFF: usize = (MAX_STREAMS + 1).next_power_of_two() * CTX_BYTES;
const RING_BYTES: usize = (PAGE - RINGS_OFF) / MAX_STREAMS / TRB_BYTES * TRB_BYTES;
/// Stream context type 1: a transfer ring, not a secondary array.
const SCT_PRIMARY: u64 = 1 << 1;

pub struct Streams {
    page: DmaBuf,
    count: u8,
    /// Where each ring's producer is, and its cycle (bit `stream - 1`).
    enq: [u8; MAX_STREAMS],
    cycle: u8,
}

/// MaxPStreams of an endpoint context for `count` streams: an array of `2^(n + 1)` contexts, and 0 means no streams.
pub const fn exponent(count: u8) -> u8 {
    let entries = (count as u32 + 1).next_power_of_two();
    if entries < 4 { 1 } else { entries.trailing_zeros() as u8 - 1 }
}

/// Streams a controller with this HCCPARAMS1.MaxPSASize can serve on one endpoint, up to [`MAX_STREAMS`].
pub const fn served(max_psa: u8) -> u8 {
    if max_psa == 0 {
        return 0;
    }
    let n = (2u32 << max_psa) - 1;
    if n > MAX_STREAMS as u32 { MAX_STREAMS as u8 } else { n as u8 }
}

impl Streams {
    /// Over the zeroed `page`. `count` is 1 to [`MAX_STREAMS`].
    pub fn new<M: Memory>(m: &M, page: DmaBuf, count: u8) -> Streams {
        let s = Streams { page, count, enq: [0; MAX_STREAMS], cycle: 0xff };
        for stream in 1..=count as u16 {
            let (deq, dcs) = s.ring(stream).enqueue_ptr();
            // Canary: the context says its pointer is a secondary array's.
            let sct = if cfg!(feature = "canary-xhci-stream-type") { 0 } else { SCT_PRIMARY };
            page.w64(stream as usize * CTX_BYTES, deq | sct | dcs as u64);
        }
        m.to_device(page.cpu(), PAGE);
        s
    }

    /// The array, for the endpoint context.
    pub fn array(&self) -> u64 {
        self.page.bus()
    }
    pub fn page(&self) -> DmaBuf {
        self.page
    }
    pub fn count(&self) -> u8 {
        self.count
    }

    pub fn has(&self, stream: u16) -> bool {
        stream >= 1 && stream <= self.count as u16
    }

    pub fn ring(&self, stream: u16) -> ProducerRing {
        let k = stream as usize - 1;
        ProducerRing::at(self.page.sub(RINGS_OFF + k * RING_BYTES, RING_BYTES), self.enq[k] as usize, self.cycle & 1 << k != 0)
    }

    /// Append a descriptor. The bus addresses of its first and last TRB; `None` when it is longer than a ring.
    pub fn push<M: Memory>(&mut self, m: &M, stream: u16, td: &[Trb]) -> Option<(u64, u64)> {
        let mut r = self.ring(stream);
        if td.is_empty() || td.len() > r.max_td() {
            return None;
        }
        let at = r.push_td(m, td);
        let k = stream as usize - 1;
        self.enq[k] = r.index() as u8;
        self.cycle = self.cycle & !(1 << k) | (r.cycle() as u8) << k;
        Some(at)
    }

    /// The stream whose ring holds the TRB at `bus`, and its index there.
    pub fn locate(&self, bus: u64) -> Option<(u16, usize)> {
        let off = bus.checked_sub(self.page.bus_at(RINGS_OFF))? as usize;
        let stream = u16::try_from(off / RING_BYTES + 1).ok().filter(|&s| self.has(s))?;
        Some((stream, self.ring(stream).index_of(bus)?))
    }
}

const _: () = assert!(RINGS_OFF + MAX_STREAMS * RING_BYTES <= PAGE && RING_BYTES / TRB_BYTES <= u8::MAX as usize);
