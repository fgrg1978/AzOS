// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The queue pair a NIC backend implements.

use core::sync::atomic::{AtomicBool, AtomicU16, Ordering};

/// A [`NetQueue`] call failed. `Copy` and one word, no payload, which is the
/// shape a ring-3 host can pass (`azos_drv_net::net_queue`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NetError {
    /// No backend yet, or bring-up is unfinished (`is_ready` was false).
    NotReady,
    /// `frame` was empty, or longer than the backend's fixed TX buffer.
    BadLength,
    /// The TX ring had no free slot. The device is fine. Try again.
    QueueFull,
}

/// One NIC queue pair. The stack posts on the submission ring and takes
/// received frames off the completion ring. Each method tries once and
/// returns. The driver queues frames and hits the doorbell only when asked.
/// When to ring is [`TxDoorbell`], applied in `azos_drv_net::net_queue`.
pub trait NetQueue: Send + Sync {
    /// Bring-up has finished.
    fn is_ready(&self) -> bool;
    /// MAC address. All zeros until the queue pair is ready.
    fn mac(&self) -> [u8; 6];
    /// Put `frame` (Ethernet header included) on the submission ring and
    /// leave the doorbell alone. Returns `frame.len()`, or
    /// [`NetError::QueueFull`] when the ring has no slot.
    fn post(&self, frame: &[u8]) -> Result<usize, NetError>;
    /// Hit the doorbell for frames posted since the last ring, and for the
    /// receive buffers [`reap_rx`](Self::reap_rx) put back.
    fn ring(&self);
    /// Pass up to `max` received frames to `f`, oldest first, and return how
    /// many. The slice lasts only for that call. A driver that owns its
    /// receive buffers hands them over in place and posts them back
    /// afterwards, without ringing. `f` may itself post.
    fn reap_rx(&self, max: usize, f: &mut dyn FnMut(&[u8])) -> usize;
    /// Take back frames the device has sent, and apply the transmit budget
    /// (`recovery::TxWatch`, Kconfig `NET_TX_TIMEOUT_MS`). Past the budget the
    /// device is reset. While frames remain outstanding, returns the tick by
    /// which the ring has to be looked at again (`recovery::TX_LOOK_US` from
    /// now). `None` means the ring is idle. The network poller calls this
    /// every pass. The default has no budget to watch.
    fn reap_tx(&self) -> Option<u64> {
        None
    }
}

/// When the doorbell rings. One rule, shared by every NIC.
///
/// With no batch open, a posted frame is announced at once. It must not sit
/// waiting for a flush that never comes. Inside a batch
/// ([`begin`](Self::begin) through [`end`](Self::end)) frames wait until the
/// batch closes or `bound` of them have piled up. A full submission ring is
/// announced too, so the device can drain it. Batches nest, stay lock-free,
/// and may be open on several harts. Any `end` announces everything posted
/// so far, which keeps a frame from waiting on another hart's batch.
pub struct TxDoorbell {
    depth: AtomicU16,
    pending: AtomicU16,
    every_frame: AtomicBool,
}

impl TxDoorbell {
    pub const fn new() -> Self {
        TxDoorbell { depth: AtomicU16::new(0), pending: AtomicU16::new(0), every_frame: AtomicBool::new(false) }
    }

    /// Open one more batch level. Frames posted inside it wait to be announced.
    pub fn begin(&self) {
        let _ = self.depth.fetch_update(Ordering::AcqRel, Ordering::Acquire, |d| d.checked_add(1));
    }

    /// Close one batch level. This is when the doorbell rings.
    pub fn end(&self) {
        let _ = self.depth.fetch_update(Ordering::AcqRel, Ordering::Acquire, |d| d.checked_sub(1));
        self.pending.store(0, Ordering::Release);
    }

    /// Count a frame just queued. `true` when the doorbell should ring for it now.
    pub fn posted(&self, bound: u16) -> bool {
        let pending = self.pending.fetch_add(1, Ordering::AcqRel).saturating_add(1);
        let ring = self.every_frame.load(Ordering::Relaxed) || self.depth.load(Ordering::Acquire) == 0 || pending >= bound;
        if ring {
            self.pending.store(0, Ordering::Release);
        }
        ring
    }

    /// The doorbell already rang (ring full, or a flush point). Drop the pending count.
    pub fn rang(&self) {
        self.pending.store(0, Ordering::Release);
    }

    /// Drop open batches and the pending count. The queue pair is gone, or a new one took its place.
    pub fn reset(&self) {
        self.depth.store(0, Ordering::Release);
        self.pending.store(0, Ordering::Release);
    }

    /// A batch is open, and per-frame ringing is off.
    pub fn batching(&self) -> bool {
        self.depth.load(Ordering::Acquire) != 0 && !self.every_frame.load(Ordering::Relaxed)
    }

    /// canary `net-kick-per-frame`: every frame rings, batches ignored.
    pub fn set_every_frame(&self, on: bool) {
        self.every_frame.store(on, Ordering::Relaxed);
    }
}

/// Largest frame a backend hands up. Ethernet header plus a 1500-byte payload, no FCS, no VLAN tag.
pub const ETH_FRAME_MAX: usize = 1514;
