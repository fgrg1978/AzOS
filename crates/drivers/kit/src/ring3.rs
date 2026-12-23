// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A driver process takes its interrupt as a line or a message-signalled slot on one of its ports. DMA is physically contiguous objects bound to its `Device` capability.
//! Lines arrive mask-until-ACK. [`PortIrq`] holds the ACK of a delivery that came in while masked and sends it on unmask; a level still asserted then fires again.
//! A message-signalled slot cannot be masked. Deliveries while masked are dropped, same as in the kernel. U-mode cache-block and `dc` instructions are closed, so [`Ring3Dma::alloc`] refuses a device that does not snoop.

use crate::{Ack, Direction, Dma, DmaBuf, DmaError, Irq};
use core::cell::Cell;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event {
    /// Interrupt this driver bound.
    Irq,
    /// Some other event on the same port.
    Other,
}

pub trait IrqSys {
    /// Time counter, in nanoseconds.
    fn now_ns(&self) -> u64;
    /// Next port event, or `None` if `deadline_ns` has passed or the port failed.
    fn next(&self, deadline_ns: u64) -> Option<Event>;
    /// `DEVICE_IRQ_ACK`. `Err` when the line has no binder.
    fn ack(&self) -> Result<Ack, ()>;
}

pub struct PortIrq<S: IrqSys> {
    sys: S,
    masked: Cell<bool>,
    /// A delivery arrived while masked and has not been ACKed. The kernel still holds the line masked.
    unacked: Cell<bool>,
}

impl<S: IrqSys> PortIrq<S> {
    pub const fn new(sys: S) -> Self {
        PortIrq { sys, masked: Cell::new(false), unacked: Cell::new(false) }
    }
}

impl<S: IrqSys> Irq for PortIrq<S> {
    fn wait(&self, timeout_us: u64) -> bool {
        let deadline = self.sys.now_ns().saturating_add(timeout_us.saturating_mul(1000));
        loop {
            match self.sys.next(deadline) {
                None => return false,
                Some(Event::Other) => {}
                Some(Event::Irq) if self.masked.get() && !cfg!(feature = "ring3-masked-reported-canary") => {
                    self.unacked.set(true)
                }
                Some(Event::Irq) => return true,
            }
        }
    }

    fn ack(&self) -> Ack {
        self.sys.ack().unwrap_or(Ack::Held)
    }

    fn mask(&self) {
        self.masked.set(true);
    }

    fn unmask(&self) {
        self.masked.set(false);
        if self.unacked.replace(false) {
            let _ = self.sys.ack();
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bound {
    pub handle: usize,
    pub cpu: *mut u8,
    pub bus: u64,
    pub len: usize,
    pub coherent: bool,
}

pub trait DmaSys {
    /// Page size these objects are made of.
    fn page(&self) -> usize;
    /// `pages` pages, zeroed and physically contiguous. Mapped into this task and bound to the device for `dir`.
    fn bind(&self, pages: usize, dir: Direction) -> Result<Bound, DmaError>;
    /// Drop the device's access to `handle`, then release the object.
    fn unbind(&self, handle: usize) -> Result<(), DmaError>;
}

#[derive(Clone, Copy, Debug)]
pub struct Ring3Buf {
    cpu: *mut u8,
    bus: u64,
    len: usize,
    handle: usize,
}

impl DmaBuf for Ring3Buf {
    #[inline(always)]
    fn cpu(&self) -> *mut u8 {
        self.cpu
    }
    #[inline(always)]
    fn bus(&self) -> u64 {
        self.bus
    }
    #[inline(always)]
    fn len(&self) -> usize {
        self.len
    }
    /// No-op. A buffer is handed out only to a device that snoops.
    #[inline(always)]
    unsafe fn sync_for_device(&self, _off: usize, _len: usize, _dir: Direction) {}
    #[inline(always)]
    unsafe fn sync_for_cpu(&self, _off: usize, _len: usize, _dir: Direction) {}
}

pub struct Ring3Dma<S: DmaSys> {
    sys: S,
}

impl<S: DmaSys> Ring3Dma<S> {
    pub const fn new(sys: S) -> Self {
        Ring3Dma { sys }
    }
}

impl<S: DmaSys> Dma for Ring3Dma<S> {
    type Buf = Ring3Buf;

    /// Always true. `alloc` hands out a buffer only when the device snoops.
    fn coherent(&self) -> bool {
        true
    }

    fn alloc(&self, len: usize, dir: Direction) -> Result<Ring3Buf, DmaError> {
        let pages = len.div_ceil(self.sys.page()).max(1);
        let b = self.sys.bind(pages, dir)?;
        if !b.coherent && !cfg!(feature = "ring3-noncoherent-canary") {
            let _ = self.sys.unbind(b.handle);
            return Err(DmaError::NonCoherent);
        }
        Ok(Ring3Buf { cpu: b.cpu, bus: b.bus, len, handle: b.handle })
    }

    fn free(&self, buf: Ring3Buf) -> Result<(), DmaError> {
        self.sys.unbind(buf.handle)
    }
}
