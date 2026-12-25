// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// rings-tests includes this crate root as a module, where `no_std` does not apply.
#![cfg_attr(any(target_os = "none", target_os = "azos"), no_std)]
#![forbid(unsafe_code)]

//! Latest-value channel: a [`Log`] of one slot, plus a timestamp.
//!
//! `Channel<T>` is `Log<Stamped<T>, 1>` from `azos_rings`. One writer, any
//! number of readers, no heap, `T: Copy`. The writer never blocks. A reader
//! that meets a store in progress retries. The sequence is the log head
//! (0 = never published). The caller supplies the timestamp, usually
//! `timebase::now()`, and `channel.age(now) > threshold` is the watchdog.
//!
//! [`Publisher`] masks preemption around the store. A reader on the same
//! hart that outranks a preempted writer would spin forever on that
//! in-progress store (SpinLock hazard K-C29).
//!
//! [`Channel::publisher`] hands out the single [`Publisher`] and returns
//! `None` after that. The handle is not `Clone`. A task restarted at its
//! entry does not unwind, so the handle is never dropped; keep it in a
//! static.
//!
//! ```ignore
//! use azos_channel::Channel;
//!
//! static CH: Channel<Cmd> = Channel::new(Cmd { speed: 0 });
//!
//! let mut tx = CH.publisher().unwrap();
//! tx.publish(Cmd { speed: 50 }, timebase::now());
//!
//! let snap = CH.read();
//! if snap.seq > 0 {
//!     use_cmd(snap.val);
//! }
//! ```

use azos_rings::{Log, Writer};
use azos_sync::critical_section;

/// A value and the time it was published.
#[derive(Clone, Copy)]
pub struct Stamped<T: Copy> {
    pub val: T,
    pub timestamp: u64,
}

/// A latest-value channel: a [`Log`] of one [`Stamped`] slot.
pub struct Channel<T: Copy>(Log<Stamped<T>, 1>);

/// Consistent snapshot from [`Channel::read`].
#[derive(Clone, Copy)]
pub struct Snapshot<T: Copy> {
    /// The latest published value.
    pub val: T,
    /// Monotonic sequence number (0 = never published).
    pub seq: u64,
    /// Caller-provided timestamp of the last publish.
    pub timestamp: u64,
}

/// The channel's only writer. Not `Clone`.
pub struct Publisher<'a, T: Copy>(Writer<'a, Stamped<T>, 1>);

impl<T: Copy> Publisher<'_, T> {
    /// Store `val` and the caller's timestamp. Does not block.
    ///
    /// Preemption is off for the store. A higher-priority reader on this
    /// hart spins forever on an in-progress store the preempted publisher
    /// cannot finish. The masked window is those few stores.
    pub fn publish(&mut self, val: T, timestamp: u64) {
        let held = critical_section();
        self.0.publish_held(Stamped { val, timestamp }, &held);
    }
}

impl<T: Copy> Channel<T> {
    /// Starts at `default`, sequence 0 (never published).
    pub const fn new(default: T) -> Self {
        Channel(Log::new(Stamped { val: default, timestamp: 0 }))
    }

    /// The one publisher, or `None` if it is already out.
    pub fn publisher(&self) -> Option<Publisher<'_, T>> {
        self.0.writer().map(Publisher)
    }

    /// Copy-out of the value, sequence, and timestamp.
    ///
    /// Retries while the writer is mid-store. Does not block the writer.
    pub fn read(&self) -> Snapshot<T> {
        let (seq, s) = self.0.latest();
        Snapshot { val: s.val, seq, timestamp: s.timestamp }
    }

    /// Sequence number of the latest publish (0 = never), without a copy.
    pub fn seq(&self) -> u64 {
        self.0.head()
    }

    /// `true` once a value has been published.
    pub fn is_valid(&self) -> bool {
        self.seq() > 0
    }

    /// Ticks from the last publish to `now`.
    ///
    /// `u64::MAX` when nothing has been published (`seq` == 0).
    ///
    /// Ticks are counted modulo 2^64, so a clock that wrapped after the
    /// publish still ages. A stamp up to half the range ahead of `now` is a
    /// publish that landed after the caller read its clock (another CPU, or
    /// an interrupt in between): age 0.
    pub fn age(&self, now: u64) -> u64 {
        let snap = self.read();
        if snap.seq == 0 {
            return u64::MAX;
        }
        let ticks = now.wrapping_sub(snap.timestamp);
        if ticks > i64::MAX as u64 {
            0
        } else {
            ticks
        }
    }

    /// Age since the last publish, in microseconds. Saturates at `u64::MAX`.
    ///
    /// [`age`](Self::age) is `u64::MAX` until the first publish. Call sites
    /// used to compute `ch.age(now) * 1_000_000 / TIMER_FREQ`. The kernel
    /// builds with `overflow-checks = true` and `panic = "abort"`, so that
    /// multiply on an unpublished channel resets the board.
    ///
    /// `flight_control_task` (`crates/domains/robot/safety-core`, started at
    /// boot) reads `CH_RC_INPUT` every pass. A real receiver is
    /// `RcMode::Sbus`: the driver fails closed, `rc_read()` returns `None`,
    /// and the channel stays unpublished, so the first pass multiplies
    /// `u64::MAX`. QEMU uses `RcMode::Simulated`, which publishes, so the
    /// reset stays hidden there. A failsafe frame before any good frame
    /// opens the same window: `rc_frame_is_fresh_input` refuses to publish it.
    ///
    /// Callers ask whether RC has been quiet too long. An unpublished
    /// channel is older than any threshold, and `u64::MAX` microseconds
    /// trips the failsafe. With no RC data the controller has to fail safe.
    /// An `Option` would allow `.unwrap_or(0)`, which reports missing data
    /// as fresh.
    ///
    /// `timer_freq` is the platform tick rate. Zero means the clock is
    /// unknown: return `u64::MAX` and skip the division.
    pub fn age_us(&self, now: u64, timer_freq: u64) -> u64 {
        let ticks = self.age(now);
        if ticks == u64::MAX || timer_freq == 0 {
            return u64::MAX;
        }
        // When `ticks * 1_000_000` would overflow, divide by the tick rate
        // first. That drops sub-second precision. By then the age is already
        // past every staleness threshold in the tree.
        match ticks.checked_mul(1_000_000) {
            Some(us) => us / timer_freq,
            None => (ticks / timer_freq).saturating_mul(1_000_000),
        }
    }
}
