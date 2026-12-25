// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Virtio entropy device (id 4), written once for any host and any transport ([`Transport`]), with no syscalls and no statics.
//! One request is in flight: `request` posts the buffer, `complete` reports how many bytes landed, `copy_out` reads them.
#![no_std]
#![forbid(unsafe_code)]

mod mmio;
mod pci;

pub use mmio::MmioTransport;
pub use pci::PciTransport;

use azos_drvkit::Mmio;
use azos_virtio_proto::{
    virtq_avail_bytes, virtq_used_bytes, VIRTQ_AVAIL_IDX_OFF, VIRTQ_AVAIL_RING_OFF, VIRTQ_DESC_BYTES, VIRTQ_DESC_FLAGS_OFF,
    VIRTQ_DESC_F_WRITE, VIRTQ_DESC_LEN_OFF, VIRTQ_DESC_NEXT_OFF, VIRTQ_USED_ELEM_BYTES, VIRTQ_USED_ELEM_LEN_OFF,
    VIRTQ_USED_IDX_OFF, VIRTQ_USED_RING_OFF,
};

/// Entries requested (fewer if the device has fewer). One request is in flight, so two means none waits on a descriptor.
pub const QUEUE_ENTRIES: u16 = 2;
/// Bytes one request asks for at most.
pub const BUF_BYTES: usize = 64;
/// Why the device cannot be used.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// No virtio transport there this driver speaks.
    NotVirtio,
    /// A virtio device, not an entropy one.
    NotEntropy,
    /// The device did not read back 0 after a reset.
    ResetTimeout,
    /// The device refused the features (no `FEATURES_OK`).
    Features,
    /// Queue 0 does not exist.
    NoQueue,
    /// The device did not take the interrupt vector of its queue.
    NoVector,
    /// The region is smaller than [`Layout::bytes`], or not page-aligned in bus space for a legacy device.
    Region,
    /// A request is in flight already.
    Busy,
}

/// Where the queue sits in the region. The legacy transport places the used ring from `n` and the page size, so the driver matches it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Layout {
    pub n: u16,
    pub avail: u64,
    pub used: u64,
    pub buf: u64,
    /// Bytes the region must have.
    pub bytes: u64,
}

const fn align_up(v: u64, a: u64) -> u64 {
    v.div_ceil(a) * a
}

impl Layout {
    pub const fn of(n: u16, page: u64) -> Layout {
        let avail = VIRTQ_DESC_BYTES * n as u64;
        let used = align_up(avail + virtq_avail_bytes(n as u64), page);
        let buf = align_up(used + virtq_used_bytes(n as u64), 64);
        Layout { n, avail, used, buf, bytes: buf + BUF_BYTES as u64 }
    }
}

/// How the device's registers are reached.
pub trait Transport {
    /// Reset the device and agree on the features: queue 0 can be set after it.
    fn begin(&mut self) -> Result<(), Error>;
    /// Entries queue 0 can have, 0 for no such queue.
    fn queue_max(&mut self) -> u16;
    /// Tell the device where queue 0 is, `layout` from bus address `bus` in pages of `page`, and that the driver is ready.
    fn start(&mut self, layout: &Layout, bus: u64, page: u64) -> Result<(), Error>;
    /// Queue 0 has a request, whose memory is written. Orders it before the doorbell.
    fn notify(&mut self);
    /// Cause bits of the device's interrupt, acknowledged so its line drops.
    fn ack_interrupt(&mut self) -> u32;
    /// Reset the device and confirm it: no request it held is used after this.
    fn reset(&mut self) -> bool;
}

pub struct Rng<T: Transport, M: Mmio> {
    regs: T,
    mem: M,
    layout: Layout,
    bus: u64,
    avail_idx: u16,
    used_idx: u16,
    asked: Option<u32>,
}

impl<T: Transport, M: Mmio> Rng<T, M> {
    /// Bring the device up with its queue in `mem` (`region` bytes at bus address `bus`, pages of `page`). The region is zeroed first.
    pub fn bring_up(mut regs: T, mem: M, bus: u64, region: u64, page: u64) -> Result<Self, Error> {
        regs.begin()?;
        let n = regs.queue_max().min(QUEUE_ENTRIES);
        if n == 0 {
            return Err(Error::NoQueue);
        }
        let layout = Layout::of(n, page);
        if layout.bytes > region {
            return Err(Error::Region);
        }
        for off in (0..layout.bytes as usize).step_by(4) {
            mem.write32(off, 0);
        }
        regs.start(&layout, bus, page)?;
        Ok(Rng { regs, mem, layout, bus, avail_idx: 0, used_idx: 0, asked: None })
    }

    pub fn layout(&self) -> Layout {
        self.layout
    }

    /// Ask for `len` bytes (at most [`BUF_BYTES`]): one device-writable descriptor, published, then the doorbell.
    pub fn request(&mut self, len: usize) -> Result<(), Error> {
        if self.asked.is_some() {
            return Err(Error::Busy);
        }
        let len = len.clamp(1, BUF_BYTES) as u32;
        let d = 0usize;
        self.mem.write64(d, self.bus + self.layout.buf);
        self.mem.write32(d + VIRTQ_DESC_LEN_OFF as usize, len);
        self.mem.write16(d + VIRTQ_DESC_FLAGS_OFF as usize, VIRTQ_DESC_F_WRITE);
        self.mem.write16(d + VIRTQ_DESC_NEXT_OFF as usize, 0);
        let avail = self.layout.avail as usize;
        let slot = (self.avail_idx % self.layout.n) as usize;
        self.mem.write16(avail + VIRTQ_AVAIL_RING_OFF as usize + 2 * slot, 0);
        // The descriptor and the ring entry before the index the device reads.
        azos_dma::order::dma_wmb();
        self.avail_idx = self.avail_idx.wrapping_add(1);
        self.mem.write16(avail + VIRTQ_AVAIL_IDX_OFF as usize, self.avail_idx);
        self.regs.notify();
        self.asked = Some(len);
        Ok(())
    }

    /// Bytes the device wrote, at most what was asked (the length is the device's word). `None` if the request is not finished.
    pub fn complete(&mut self) -> Option<usize> {
        let asked = self.asked?;
        let used = self.layout.used as usize;
        if self.mem.read16(used + VIRTQ_USED_IDX_OFF as usize) == self.used_idx {
            return None;
        }
        // The index before the element it publishes.
        azos_dma::order::dma_rmb();
        let slot = (self.used_idx % self.layout.n) as usize;
        let elem = used + VIRTQ_USED_RING_OFF as usize + slot * VIRTQ_USED_ELEM_BYTES as usize;
        let len = self.mem.read32(elem + VIRTQ_USED_ELEM_LEN_OFF as usize);
        self.used_idx = self.used_idx.wrapping_add(1);
        self.asked = None;
        Some(len.min(asked) as usize)
    }

    /// Copy the first `out.len()` bytes the device wrote, and clear them.
    pub fn copy_out(&self, out: &mut [u8]) {
        let buf = self.layout.buf as usize;
        for (i, b) in out.iter_mut().take(BUF_BYTES).enumerate() {
            *b = self.mem.read8(buf + i);
            self.mem.write8(buf + i, 0);
        }
    }

    /// Cause bits of the device's interrupt, acknowledged so its line drops.
    pub fn ack_interrupt(&mut self) -> u32 {
        self.regs.ack_interrupt()
    }

    /// Reset the device and confirm it. After `true` it does not touch the region.
    pub fn stop(&mut self) -> bool {
        self.regs.reset()
    }
}
