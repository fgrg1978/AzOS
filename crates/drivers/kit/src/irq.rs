// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! [`Irq`]: a device's interrupt as its driver sees it.
//!
//! The driver's handler (read the device's cause, clear it) is the same code
//! in both hosts; who runs it differs. In the kernel the interrupt entry runs
//! it, in interrupt context, and a thread that sleeps on the device is woken
//! by it. In ring 3 the kernel masks the line and queues an event on a port;
//! the driver's thread wakes from [`Irq::wait`], runs the handler and calls
//! [`Irq::ack`]. So a driver written once runs its handler and then acks, and
//! the kernel's ack costs nothing.
//!
//! The contract every implementer keeps:
//! * a delivery that comes before [`Irq::wait`] is called is reported by it,
//!   not lost; a wait with none in its time answers `false`;
//! * deliveries between two waits are reported at least once; a second report
//!   of the same burst is possible (the handler then finds no cause);
//! * while masked, a delivery is not reported, not even after the unmask: a
//!   message-signalled interrupt cannot be held, and a level line that still
//!   asserts is delivered again once unmasked;
//! * [`Irq::ack`] after the handler answers whether the line is live again
//!   ([`Ack::Held`]: a ring-3 handler's budget is spent, and the line stays
//!   masked until its reservation is replenished).

/// What [`Irq::ack`] left the interrupt as.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ack {
    /// The next interrupt is delivered.
    Live,
    /// Masked until the handler's budget is replenished.
    Held,
}

/// One device interrupt the driver holds.
pub trait Irq {
    /// Sleep until the interrupt is delivered or `timeout_us` microseconds
    /// pass; whether it was delivered.
    fn wait(&self, timeout_us: u64) -> bool;
    /// The handler has cleared the device's cause: let the next interrupt in.
    fn ack(&self) -> Ack;
    /// Stop reporting deliveries.
    fn mask(&self);
    /// Report deliveries again, from the next one on.
    fn unmask(&self);
}

impl<T: Irq + ?Sized> Irq for &T {
    #[inline(always)]
    fn wait(&self, timeout_us: u64) -> bool {
        (**self).wait(timeout_us)
    }
    #[inline(always)]
    fn ack(&self) -> Ack {
        (**self).ack()
    }
    #[inline(always)]
    fn mask(&self) {
        (**self).mask()
    }
    #[inline(always)]
    fn unmask(&self) {
        (**self).unmask()
    }
}
