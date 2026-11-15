// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! [`MsiIrq`]: the kernel host of `azos_drvkit::Irq` for a message-signalled
//! interrupt.
//!
//! The interrupt entry of every ISA calls the drivers' hooks with the number
//! its controller reported (`MsiRoute::isr_token`: a LAPIC vector, an IMSIC
//! identity, an LPI slot). A driver's hook asks [`MsiIrq::claim`] whether the
//! number is its interrupt, unmasked, and only then runs the driver's handler,
//! in interrupt context. A driver whose thread sleeps in [`Irq::wait`] also has
//! its hook call [`MsiIrq::notify`] after the handler; one that is drained by
//! another task (the NIC table's poller) does not, and the entry pays nothing
//! for the wait it does not use.
//!
//! The vector is completed by the entry (EOI), so [`Irq::ack`] has nothing to
//! do. A message cannot be held: masked, the hook answers "not mine" and the
//! entry drops the delivery.

use azos_drv_api::block::DeviceWait;
use azos_drvkit::{Ack, Irq};
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

pub struct MsiIrq {
    token: AtomicU32,
    /// Bound and unmasked.
    live: AtomicBool,
    /// Notified since the last wait looked.
    fired: AtomicBool,
    waiter: DeviceWait,
}

impl MsiIrq {
    pub const fn new() -> Self {
        MsiIrq { token: AtomicU32::new(0), live: AtomicBool::new(false), fired: AtomicBool::new(false), waiter: DeviceWait::new() }
    }

    /// The device's message is programmed: the entry reports it as `token`.
    /// Masked until [`Irq::unmask`].
    pub fn bind(&self, token: u32) {
        self.token.store(token, Ordering::Relaxed);
    }

    /// Interrupt entry: is `token` this interrupt, unmasked? The caller then
    /// runs the driver's handler.
    #[inline(always)]
    pub fn claim(&self, token: u32) -> bool {
        (cfg!(feature = "kit-irq-claims-masked-canary") || self.live.load(Ordering::Acquire))
            && self.token.load(Ordering::Relaxed) == token
    }

    /// Interrupt entry, after the handler: report the delivery to the thread
    /// asleep in [`Irq::wait`], waking it.
    #[inline]
    pub fn notify(&self) {
        self.fired.store(true, Ordering::SeqCst);
        let tid = self.waiter.sleeper();
        if tid != 0 && !cfg!(feature = "kit-irq-notify-no-wake-canary") {
            azos_sync::wait_seam::wake(tid);
        }
    }
}

impl Default for MsiIrq {
    fn default() -> Self {
        Self::new()
    }
}

impl Irq for MsiIrq {
    fn wait(&self, timeout_us: u64) -> bool {
        let f = crate::timebase::TIMER_FREQ;
        let deadline = crate::timebase::now()
            .saturating_add((timeout_us / 1_000_000).saturating_mul(f).saturating_add(timeout_us % 1_000_000 * f / 1_000_000));
        let tid = azos_sync::wait_seam::current();
        loop {
            if self.fired.swap(false, Ordering::SeqCst) {
                return true;
            }
            if crate::timebase::now() >= deadline {
                return false;
            }
            if tid == 0 {
                // No scheduler to sleep in: poll.
                core::hint::spin_loop();
                continue;
            }
            // A notify between the look above and the listing is seen by
            // `ready`, not slept through (`DeviceWait`).
            self.waiter.park(tid, || self.fired.load(Ordering::SeqCst), || azos_sync::wait_seam::block_until(deadline));
        }
    }

    #[inline(always)]
    fn ack(&self) -> Ack {
        Ack::Live
    }

    #[inline(always)]
    fn mask(&self) {
        self.live.store(false, Ordering::Release);
        self.fired.store(false, Ordering::Relaxed);
    }

    #[inline(always)]
    fn unmask(&self) {
        self.live.store(true, Ordering::Release);
    }
}
