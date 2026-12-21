// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `wait` reports an early delivery at least once, sometimes twice. Masking drops edges; a level that stays asserted comes back on unmask.
//! Clear the cause before ack. [`Ack::Held`] keeps the line masked until the handler's budget is back.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ack {
    Live,
    /// Stays masked until the handler's budget is back.
    Held,
}

pub trait Irq {
    /// `false` if `timeout_us` microseconds pass with no delivery.
    fn wait(&self, timeout_us: u64) -> bool;
    /// Cause is already clear. Let the next interrupt in.
    fn ack(&self) -> Ack;
    fn mask(&self);
    /// Report again from the next delivery. What arrived while masked is gone.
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
