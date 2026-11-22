// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
#![no_std]

//! In-process rings, and the shared-memory forms of the same SPSC protocol.
//!
//! [`Queue`] is SPSC with backpressure. Every item is consumed once. When the
//! queue is full the producer either gets the item back ([`Full::Backpressure`],
//! and the caller blocks or retries) or the item is dropped and counted
//! ([`Full::DropNewest`]). That choice is the [`Full`] flag. A queue is a
//! [`region`] ring that lives in the process: same layout, same index and wake
//! functions, called with the queue's own address as the base, plus a typed
//! slot and a compile-time capacity. The shared-memory forms are that protocol
//! with a runtime capacity and a slot format both address spaces compile. The
//! index protocol is written once, in [`region`].
//!
//! [`Log`] is one writer, sequence-numbered slots, overwrite-oldest, and any
//! number of readers with private cursors. A reader that falls behind learns
//! how many items it lost and resumes at the oldest one still kept. `Log<T, 1>`
//! is a latest-value cell. The writer never blocks, and a reader retries while
//! a store is in progress (a seqlock). It has no consumer index, so it does
//! not share [`region`]'s protocol. [`region::trace`] is the other overwrite
//! ring and is different on purpose: one consumer, whose tail the producer
//! has to read, per-record stamps in the shared memory, and a reader the
//! producer does not trust. The kernel tracer is not a `region::record` ring
//! for the same kind of reason. It stamps with per-CPU cycles, drops the
//! newest record when full, and is read by `tracectl` and the profiler.
//!
//! [`region`] is the SPSC form over a mapping two address spaces share.
//! Capacity is taken from the mapping. The doorbell rings only when the other
//! side has said it may be asleep. Ring 3 shares these with the kernel, and
//! the kernel tracer keeps a per-CPU record ring of the same family.
//!
//! [`Queue`] and [`Log`] ring a [`Doorbell`] after the head moves. A `Queue`
//! rings only when its consumer has announced a sleep. This crate does not
//! depend on the kernel. A caller that has to mask preemption around a write,
//! as the kernel's channels do, wraps the writer.
//!
//! # One writer, by construction
//!
//! [`Writer`], [`Producer`] and [`Consumer`] come out once per ring.
//! `Log::writer`, `Queue::producer` and `Queue::consumer` return `None` the
//! second time. They are not `Clone` or `Copy`, and `publish`, `push` and
//! `pop` take `&mut self`. A second handle cannot be built. The compile-fail
//! tests in `tests/host/rings-tests` cover that. They live there because this
//! crate builds only for the bare-metal targets.

// 64-bit atomics. AzOS-micro's rv32 has none, and only needs `version`:
// its topology parser reads the format words.
#[cfg(target_has_atomic = "64")]
mod log;
#[cfg(target_has_atomic = "64")]
mod queue;
#[cfg(target_has_atomic = "64")]
pub mod region;
#[cfg(feature = "stamp")]
mod stamp;
pub mod version;

#[cfg(target_has_atomic = "64")]
pub use log::{Log, Next, Reader, Writer};
#[cfg(target_has_atomic = "64")]
pub use queue::{Consumer, Full, Producer, Push, Queue};
#[cfg(feature = "stamp")]
pub use stamp::{GenCounter, Stamp, StampBook};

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

/// Own cache line, so the two sides do not false-share.
#[repr(C, align(64))]
pub struct Pad<T>(pub T);

#[cfg(target_has_atomic = "64")]
pub(crate) const CLAIM_PRODUCER: u32 = 1;
#[cfg(target_has_atomic = "64")]
pub(crate) const CLAIM_CONSUMER: u32 = 2;
