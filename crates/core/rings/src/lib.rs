// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
#![no_std]

//! [`Queue`] is SPSC. Full either returns the item or drops it and counts. [`Log`] is a seqlock with no consumer index. `Log<T, 1>` is a latest-value cell.
//! [`region::trace`] is a different overwrite ring on purpose: one consumer, stamps in the shared memory, a reader the producer does not trust.
//! [`Writer`], [`Producer`] and [`Consumer`] come out once. They are not `Clone`.

// 64-bit atomics. AzOS-micro's rv32 has none, and only needs `version`. Its topology parser reads the format words.
#[cfg(target_has_atomic = "64")]
mod log;
#[cfg(target_has_atomic = "64")]
mod log_slot;
#[cfg(target_has_atomic = "64")]
mod queue;
#[cfg(target_has_atomic = "64")]
pub mod region;
#[cfg(feature = "stamp")]
mod stamp;
pub mod version;
#[cfg(target_has_atomic = "64")]
mod word;

#[cfg(target_has_atomic = "64")]
pub use log::{Log, Next, Reader, Writer};
#[cfg(target_has_atomic = "64")]
pub use queue::{Consumer, Full, Producer, Push, Queue};
#[cfg(feature = "stamp")]
pub use stamp::{Stamp, StampBook};

/// Wake hook. `head` is how many items have been published. Must not block.
pub trait Doorbell {
    fn ring(&self, head: u64);
}

impl Doorbell for () {
    #[inline]
    fn ring(&self, _head: u64) {}
}

impl Doorbell for fn(u64) {
    #[inline]
    fn ring(&self, head: u64) {
        self(head)
    }
}

/// A guard during whose life the task that holds it is not preempted. The writer of a [`Log`] of one
/// slot shows one to publish: a reader that preempted it mid-store would wait for it for ever.
pub trait NoPreempt {}

#[repr(C, align(64))]
pub struct Pad<T>(pub T);

#[cfg(target_has_atomic = "64")]
pub(crate) const CLAIM_PRODUCER: u32 = 1;
#[cfg(target_has_atomic = "64")]
pub(crate) const CLAIM_CONSUMER: u32 = 2;
