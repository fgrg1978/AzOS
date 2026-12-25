// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use core::sync::atomic::{AtomicBool, AtomicU16, Ordering};

/// A [`NetQueue`] call failed. `Copy`, one word, no payload: a ring-3 host can pass it (`azos_drv_net::net_queue`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NetError {
    /// No backend yet, or bring-up is unfinished (`is_ready` was false).
    NotReady,
    /// Empty `frame`, or longer than the backend's fixed TX buffer.
    BadLength,
    /// No free TX slot. The device is fine. Try again.
    QueueFull,
}

/// The multicast frames a NIC hands up. Its own address and broadcast always come.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RxFilter<'a> {
    AllMulticast,
    /// Frames to these addresses. A NIC may let others through (a hash table has collisions), never fewer.
    Groups(&'a [[u8; 6]]),
}

/// One NIC queue pair. A call tries once and returns. The doorbell fires only when asked ([`TxDoorbell`], in `azos_drv_net::net_queue`).
pub trait NetQueue: Send + Sync {
    /// Bring-up has finished.
    fn is_ready(&self) -> bool;
    /// All zeros until the queue pair is ready.
    fn mac(&self) -> [u8; 6];
    /// Queue `frame`, Ethernet header included, and leave the doorbell alone. Returns `frame.len()`, or [`NetError::QueueFull`] when the ring has no slot.
    fn post(&self, frame: &[u8]) -> Result<usize, NetError>;
    /// Ring for frames posted since the last ring, and for buffers [`reap_rx`](Self::reap_rx) just put back.
    fn ring(&self);
    /// Hand up to `max` received frames to `f`, oldest first. The slice lasts only for that call.
    /// A driver that owns its receive buffers lends them in place and posts them back after, without ringing. `f` may post.
    fn reap_rx(&self, max: usize, f: &mut dyn FnMut(&[u8])) -> usize;
    /// Receive queues that can have a consumer each. Queue 0 is [`reap_rx`](Self::reap_rx)'s.
    fn queues(&self) -> usize {
        1
    }
    /// [`reap_rx`](Self::reap_rx) of one queue. Frames of one flow stay in one queue.
    fn reap_rx_on(&self, queue: usize, max: usize, f: &mut dyn FnMut(&[u8])) -> usize {
        if queue == 0 { self.reap_rx(max, f) } else { 0 }
    }
    /// The consumer of `queue` runs, so flows may go there. `key` is the secret of the hash that spreads them.
    fn join(&self, _queue: usize, _key: &[u8; 40]) {}
    /// Reclaim sent frames and apply the transmit budget (`recovery::TxWatch`, Kconfig `NET_TX_TIMEOUT_MS`). Past the budget the device is reset.
    /// While frames are still out, returns the tick by which the ring has to be looked at again (`recovery::TX_LOOK_US` from now). `None` means the ring is idle. The default has nothing to watch.
    fn reap_tx(&self) -> Option<u64> {
        None
    }
    /// After [`NetError::QueueFull`]: has the transmit ring room for a batch again? While it says `false` the device raises an
    /// interrupt, or the poller looks each period, so [`reap_tx`](Self::reap_tx) runs when it changes. `None`: this NIC cannot tell.
    fn tx_room(&self) -> Option<bool> {
        None
    }
    /// A received frame wakes the network poller: by the NIC's interrupt, or by the task that reaps its bus. `false`: the poller has to look every period.
    fn wakes_poller(&self) -> bool {
        false
    }
    /// This NIC stamps frames on the wire itself: some that arrive, and one that asks ([`post_stamped`](Self::post_stamped)).
    fn stamps(&self) -> bool {
        false
    }
    /// [`post`](Self::post) a frame whose departure the NIC should stamp. The number that [`tx_left_at`](Self::tx_left_at) takes; `None` when the NIC will not stamp this one.
    fn post_stamped(&self, frame: &[u8]) -> Result<Option<u32>, NetError> {
        self.post(frame).map(|_| None)
    }
    /// After [`ring`](Self::ring): when the frame `ticket` left, in monotonic ns. It waits a bounded time. `None` when the NIC does not say, never another frame's.
    fn tx_left_at(&self, _ticket: u32) -> Option<u64> {
        None
    }
    /// Inside [`reap_rx_on`](Self::reap_rx_on)'s `f`: when the frame came, in monotonic ns, if the NIC stamped it.
    fn rx_came_at(&self, _queue: usize) -> Option<u64> {
        None
    }
    /// Take the filter, which holds across a reset. `false`: this NIC does not filter, and every multicast frame comes up.
    fn set_rx_filter(&self, _filter: RxFilter<'_>) -> bool {
        false
    }
}

azos_common::ro_hook! {
    /// Wakes the task that calls [`NetQueue::reap_tx`]. The kernel parks the network poller's wake here.
    static TX_KICK: fn();
}

pub fn set_tx_kick(f: fn()) {
    TX_KICK.set(f);
}

/// A NIC has work only [`NetQueue::reap_tx`] does: a reset a sender found due.
pub fn kick_worker() {
    if let Some(f) = TX_KICK.get() {
        f();
    }
}

/// When the doorbell rings. One rule for every NIC. With no batch open, a posted frame is announced at once, so it cannot wait on a flush that never comes.
/// Inside a batch ([`begin`](Self::begin) through [`end`](Self::end)) frames wait until the batch closes or `bound` of them have piled up. A full submission ring is announced too, so the device can drain it. Batches nest, take no lock, and may be open on several harts. Any `end` announces everything posted so far, so a frame does not wait on another hart's batch.
pub struct TxDoorbell {
    depth: AtomicU16,
    pending: AtomicU16,
    every_frame: AtomicBool,
}

impl TxDoorbell {
    pub const fn new() -> Self {
        TxDoorbell { depth: AtomicU16::new(0), pending: AtomicU16::new(0), every_frame: AtomicBool::new(false) }
    }

    /// One more batch level. Frames posted inside it wait to be announced.
    pub fn begin(&self) {
        let _ = self.depth.fetch_update(Ordering::AcqRel, Ordering::Acquire, |d| d.checked_add(1));
    }

    /// Close one batch level. Ring for what was posted. The pending count is dropped here.
    pub fn end(&self) {
        let _ = self.depth.fetch_update(Ordering::AcqRel, Ordering::Acquire, |d| d.checked_sub(1));
        self.pending.store(0, Ordering::Release);
    }

    /// A frame was just queued. `true` when the doorbell should ring for it now.
    pub fn posted(&self, bound: u16) -> bool {
        let pending = self.pending.fetch_add(1, Ordering::AcqRel).saturating_add(1);
        let ring = self.every_frame.load(Ordering::Relaxed) || self.depth.load(Ordering::Acquire) == 0 || pending >= bound;
        if ring {
            self.pending.store(0, Ordering::Release);
        }
        ring
    }

    /// The doorbell already rang (ring full, or a flush point). Clear the pending count.
    pub fn rang(&self) {
        self.pending.store(0, Ordering::Release);
    }

    /// Clear open batches and the pending count. The queue pair is gone, or a new one took its place.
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

/// Longest frame every backend sends and hands up: Ethernet header, a VLAN tag and a 1500-byte payload. No FCS.
pub const ETH_FRAME_MAX: usize = 1518;
