// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Host of `azos_drvkit::Irq` for a message-signalled interrupt.
//! The entry passes the controller's number (`MsiRoute::isr_token`: a LAPIC vector, an IMSIC identity, an LPI slot).
//! The entry completes the vector (EOI), so [`Irq::ack`] has nothing to do.
//! Masked, the hook answers "not mine" and the delivery is dropped: a message cannot be held.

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

    /// The entry reports this `token`. Masked until [`Irq::unmask`].
    pub fn bind(&self, token: u32) {
        self.token.store(token, Ordering::Relaxed);
    }

    /// The bound token while the interrupt is unmasked, for the kernel to register its handler under.
    pub fn bound_token(&self) -> Option<u32> {
        self.live.load(Ordering::Acquire).then(|| self.token.load(Ordering::Relaxed))
    }

    /// Whether `token` is this interrupt, unmasked. The caller then runs the driver's handler.
    #[inline(always)]
    pub fn claim(&self, token: u32) -> bool {
        (cfg!(feature = "kit-irq-claims-masked-canary") || self.live.load(Ordering::Acquire))
            && self.token.load(Ordering::Relaxed) == token
    }

    /// After the handler, wake the thread asleep in [`Irq::wait`]. Skip this when another task drains the driver.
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
        let f = azos_time::TIMER_FREQ;
        let deadline = azos_time::now()
            .saturating_add((timeout_us / 1_000_000).saturating_mul(f).saturating_add(timeout_us % 1_000_000 * f / 1_000_000));
        let tid = azos_sync::wait_seam::current();
        loop {
            if self.fired.swap(false, Ordering::SeqCst) {
                return true;
            }
            if azos_time::now() >= deadline {
                return false;
            }
            if tid == 0 {
                // No scheduler to sleep in: poll.
                core::hint::spin_loop();
                continue;
            }
            // A notify between the check above and `park` listing this thread is caught by `ready`, so the sleep does not miss it (`DeviceWait`).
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
