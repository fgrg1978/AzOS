// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Most urgent first: `Stop > Dl > Rt > Fair > Idle`.
//! Inside `Dl`, the earlier deadline. Inside `Rt` and `Fair`, the smaller `prio`.

use core::sync::atomic::{AtomicBool, Ordering};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PiAttr {
    Idle,
    Fair { prio: u8 },
    Rt { prio: u8 },
    /// Absolute deadline, nanoseconds of the monotonic clock.
    Dl { deadline_ns: u64 },
    Stop,
}

impl PiAttr {
    const fn rank(self) -> u8 {
        match self {
            PiAttr::Idle => 0,
            PiAttr::Fair { .. } => 1,
            PiAttr::Rt { .. } => 2,
            PiAttr::Dl { .. } => 3,
            PiAttr::Stop => 4,
        }
    }

    #[inline]
    pub fn max_urgent(self, o: PiAttr) -> PiAttr {
        if o > self { o } else { self }
    }

    /// High byte is the rank, low byte is `255 - prio` for `Rt` and `Fair`. Same order as [`Ord`].
    /// `Dl` encodes as [`QUIET_DL`]. The deadline is known only on the reservation's hart, and [`quiet_le`] does not treat a `Dl` as quiet.
    #[inline]
    pub const fn quiet_key(self) -> u32 {
        match self {
            PiAttr::Dl { .. } => QUIET_DL,
            PiAttr::Rt { prio } | PiAttr::Fair { prio } => ((self.rank() as u32) << 8) | (255 - prio as u32),
            _ => (self.rank() as u32) << 8,
        }
    }
}

pub const QUIET_DL: u32 = u32::MAX;

/// Quiet-key `<=`. False when either side is `Dl`.
/// A `Dl` owner wraps `owner + 1` to 0. A `Dl` waiter is `u32::MAX`, and `owner + 1` never reaches it (`Stop` is 1024).
#[inline(always)]
pub const fn quiet_le(waiter: u32, owner: u32) -> bool {
    waiter < owner.wrapping_add(1)
}

impl Ord for PiAttr {
    /// Greater means more urgent.
    fn cmp(&self, o: &Self) -> core::cmp::Ordering {
        use core::cmp::Ordering;
        match self.rank().cmp(&o.rank()) {
            Ordering::Equal => match (*self, *o) {
                (PiAttr::Rt { prio: a }, PiAttr::Rt { prio: b }) => b.cmp(&a),
                (PiAttr::Fair { prio: a }, PiAttr::Fair { prio: b }) => b.cmp(&a),
                (PiAttr::Dl { deadline_ns: a }, PiAttr::Dl { deadline_ns: b }) => b.cmp(&a),
                _ => Ordering::Equal,
            },
            r => r,
        }
    }
}

impl PartialOrd for PiAttr {
    fn partial_cmp(&self, o: &Self) -> Option<core::cmp::Ordering> {
        Some(self.cmp(o))
    }
}

/// Runtime canary `async-lend-above-ceiling`: the port's ceiling is not applied.
static CANARY_ASYNC_CEILING: AtomicBool = AtomicBool::new(false);
/// Runtime canary `async-lend-into-rt-band`: a server with no declared band is lent a level inside it.
static CANARY_ASYNC_BAND: AtomicBool = AtomicBool::new(false);

/// Arm `async-lend-above-ceiling` (boot only).
pub fn canary_async_above_ceiling() {
    CANARY_ASYNC_CEILING.store(true, Ordering::Relaxed);
}

/// Arm `async-lend-into-rt-band` (boot only).
pub fn canary_async_into_rt_band() {
    CANARY_ASYNC_BAND.store(true, Ordering::Relaxed);
}

/// The priority number an asynchronous publisher lends its server, or `None` when it lends nothing.
/// Priority only: a deadline or a bandwidth is never lent. A lower number is more urgent.
/// The level is the publisher's, held back by the port's ceiling and by the server's floor. A server inside the real-time band
/// was admitted at its own level, so lending above it would void the analysis of the tasks admitted around it: it has none.
/// Any other server is lent no further than `rt_floor`, the first level outside the band.
pub fn async_level(publisher: PiAttr, port_ceiling: u32, server_base: u32, server_in_band: bool, rt_floor: u32) -> Option<u32> {
    let urgency = match publisher {
        PiAttr::Stop | PiAttr::Dl { .. } => 0,
        PiAttr::Rt { prio } => prio as u32,
        PiAttr::Fair { .. } | PiAttr::Idle => return None,
    };
    let ceiling = if CANARY_ASYNC_CEILING.load(Ordering::Relaxed) { 0 } else { port_ceiling };
    let floor = if server_in_band {
        server_base
    } else if CANARY_ASYNC_BAND.load(Ordering::Relaxed) {
        0
    } else {
        rt_floor
    };
    let level = urgency.max(ceiling).max(floor);
    (level < server_base).then_some(level)
}

/// What a port publisher lends: 0 for nothing, else `1 + priority number` (`azos_ipc::lend::Urge`).
/// Stop and DL are priority 0: a port carries no deadline. Fair and idle lend nothing.
pub const fn port_urge(class: crate::sc::Class, prio: u32) -> u16 {
    use crate::sc::Class;
    match class {
        Class::Stop | Class::Dl => 1,
        Class::Rt => 1 + if prio > u8::MAX as u32 { u8::MAX as u16 } else { prio as u16 },
        Class::Fair | Class::Idle => 0,
    }
}

/// The publisher attribute a port urgency stands for: a priority, never a deadline. `None` for 0.
pub const fn port_attr(urge: u16) -> Option<PiAttr> {
    match urge {
        0 => None,
        u => Some(PiAttr::Rt { prio: if u - 1 > u8::MAX as u16 { u8::MAX } else { (u - 1) as u8 } }),
    }
}

/// How long an asynchronous lend lasts at most: `bound_ns`, never more than one fair slice (`slice_ns`); `0` asks for one fair slice.
pub const fn lend_bound_ns(bound_ns: u64, slice_ns: u64) -> u64 {
    if bound_ns == 0 || bound_ns > slice_ns { slice_ns } else { bound_ns }
}
