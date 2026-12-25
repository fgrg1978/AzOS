// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Host of `azos_drvkit::Irq` for a message-signalled interrupt.
//! The entry passes the controller's number (`MsiRoute::isr_token`: a LAPIC vector, an IMSIC identity, an LPI slot).
//! The entry completes the vector (EOI), so [`Irq::ack`] has nothing to do.
//! Masked, the hook answers "not mine" and the delivery is dropped: a message cannot be held.

use azos_drv_api::block::DeviceWait;
use azos_drvkit::{Ack, Irq};
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

/// Where MSI-X vectors are delivered. riscv64 AIA: an IMSIC file address and an interrupt identity per vector (`AiaRoute`).
/// aarch64 GICv3: `GITS_TRANSLATER` and an ITS EventID per vector, translated to an LPI.
pub trait MsiRoute {
    /// Make vectors `0..n` deliverable. `false` = no route on this machine.
    fn prepare(&mut self, n: u16) -> bool;
    /// The source has confirmed reset and MSI-X is disabled: the vectors go back. `disarm` is told the [`isr_token`](Self::isr_token) of
    /// each one before its handler goes. Nothing for a route that was never prepared.
    fn release_quiesced(&mut self, disarm: &dyn Fn(u32));
    /// The (address, data) pair to program into MSI-X table entry `vec`.
    fn target(&self, vec: u16) -> (u64, u32);
    /// Deliveries counted so far for vector `vec`.
    fn delivered(&self, vec: u16) -> u64;
    /// The number the kernel interrupt path sees for vector `vec` (`virtio::net::msi_irq`). riscv64 AIA: the IMSIC identity, the MSI data word.
    /// aarch64 ITS: `intid - LPI_INTID_BASE`, which differs from the EventID when the route maps EventID N to an LPI other than `LPI_INTID_BASE + N`.
    fn isr_token(&self, vec: u16) -> u32 {
        self.target(vec).1
    }
}

/// The vector a driver of one device answers for.
pub struct OneVector(AtomicU32);

impl OneVector {
    const NONE: u32 = u32::MAX;

    pub const fn new() -> Self {
        OneVector(AtomicU32::new(Self::NONE))
    }

    /// `None`: the device is polled.
    pub fn arm(&self, token: Option<u32>) {
        self.0.store(token.unwrap_or(Self::NONE), Ordering::Release);
    }

    pub fn token(&self) -> Option<u32> {
        Some(self.0.load(Ordering::Acquire)).filter(|&t| t != Self::NONE)
    }

    #[inline]
    pub fn is(&self, token: u32) -> bool {
        self.token() == Some(token)
    }

    /// `token` goes back to its pool. It may be the one of a second device this driver refused: then the first keeps its own.
    pub fn give_back(&self, token: u32) {
        if cfg!(feature = "one-vector-any-canary") {
            return self.arm(None);
        }
        let _ = self.0.compare_exchange(token, Self::NONE, Ordering::AcqRel, Ordering::Relaxed);
    }
}

impl Default for OneVector {
    fn default() -> Self {
        Self::new()
    }
}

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
