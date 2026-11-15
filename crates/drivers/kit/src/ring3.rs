// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The ring-3 host of [`Irq`] and [`Dma`]: a driver process's interrupt is a
//! line (or a message-signalled slot) bound to one of its ports, its DMA
//! memory physically contiguous objects bound to its `Device` capability.
//!
//! [`PortIrq`] and [`Ring3Dma`] hold the contract; the calls they make are a
//! [`IrqSys`] / [`DmaSys`]: `azos_libsys::device::{KitIrq, KitDma}` (its
//! feature `drvkit`) in a driver process, a model of the kernel in the host
//! tests.
//!
//! What ring 3 cannot do, and so refuses rather than gets wrong:
//! * mask a line: the kernel delivers a line mask-until-ACK, so [`PortIrq`]
//!   holds back the ACK of a delivery that came while masked and gives it at
//!   the unmask (a level line still asserted then comes again); a
//!   message-signalled slot cannot be masked at all, and its deliveries while
//!   masked are dropped, as the kernel's own are;
//! * maintain the CPU's caches (U-mode cache-block and `dc` instructions are
//!   closed): [`Ring3Dma::alloc`] refuses a device that does not snoop them.

use crate::{Ack, Direction, Dma, DmaBuf, DmaError, Irq};
use core::cell::Cell;

/// One event the interrupt's port reported.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event {
    /// The interrupt this driver bound.
    Irq,
    /// Something else on the port.
    Other,
}

/// The calls [`PortIrq`] makes.
pub trait IrqSys {
    /// The time counter, in nanoseconds.
    fn now_ns(&self) -> u64;
    /// The next event on the port, or `None` once `deadline_ns` passed (or the
    /// port failed).
    fn next(&self, deadline_ns: u64) -> Option<Event>;
    /// `DEVICE_IRQ_ACK`; `Err` when nobody binds the line.
    fn ack(&self) -> Result<Ack, ()>;
}

/// An interrupt bound to a port.
pub struct PortIrq<S: IrqSys> {
    sys: S,
    masked: Cell<bool>,
    /// A delivery came while masked and was not acknowledged: the line is
    /// still masked by the kernel.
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

/// A bound object: its handle, where it is mapped, its bus address and length,
/// and whether the device snoops the CPU's caches.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bound {
    pub handle: u32,
    pub cpu: *mut u8,
    pub bus: u64,
    pub len: usize,
    pub coherent: bool,
}

/// The calls [`Ring3Dma`] makes.
pub trait DmaSys {
    /// The page size objects are made of.
    fn page(&self) -> usize;
    /// A zeroed physically contiguous object of `pages` pages, mapped into
    /// this task and bound to the device for `dir`.
    fn bind(&self, pages: usize, dir: Direction) -> Result<Bound, DmaError>;
    /// End the device's reach of the object `handle` and release it.
    fn unbind(&self, handle: u32) -> Result<(), DmaError>;
}

/// A buffer of [`Ring3Dma`]: an object the device reaches.
#[derive(Clone, Copy, Debug)]
pub struct Ring3Buf {
    cpu: *mut u8,
    bus: u64,
    len: usize,
    handle: u32,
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
    /// Nothing: only a coherent device is handed a buffer.
    #[inline(always)]
    unsafe fn sync_for_device(&self, _off: usize, _len: usize, _dir: Direction) {}
    #[inline(always)]
    unsafe fn sync_for_cpu(&self, _off: usize, _len: usize, _dir: Direction) {}
}

/// A device's DMA reach from a driver process: one object per buffer.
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

    /// True: a buffer is only handed out for a device that snoops.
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
