// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Under `NOHZ_FULL` the tick may stop after [`LONE_TICKS_TO_STOP`] ticks
//! on the same lone task.
//! The first entry to user is a context switch, not a trap return, so RCU
//! has no quiescent state yet. `qsbr.rs` records one on the trap-return path.
//! The second tick's interrupt return has recorded it. A different task
//! starts the count over.

/// Ticks the same lone task must occupy before the tick stops.
pub const LONE_TICKS_TO_STOP: u8 = 2;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Cpu {
    pub isolated: bool,
    pub running_rt: bool,
    pub other_ready: bool,
    /// A wake for this CPU sits on the deferred list, not in the run queue yet.
    pub wake_pending: bool,
}

/// Bit n is CPU n. A CPU past the mask width matches nothing.
#[inline(always)]
pub const fn in_mask(mask: u64, cpu: usize) -> bool {
    cpu < u64::BITS as usize && mask >> cpu & 1 != 0
}

#[inline(always)]
pub const fn running_rt(running: bool, prio: u32, rt_threshold: u32) -> bool {
    running && prio < rt_threshold
}

/// The idle task is always ready, so its bit does not count.
#[inline(always)]
pub const fn others_ready(ready_bitmap: u32, idle_prio: u32) -> bool {
    ready_bitmap & !(1u32 << idle_prio) != 0
}

#[inline(always)]
pub const fn lone_rt(c: Cpu) -> bool {
    c.isolated && c.running_rt && !c.other_ready && !c.wake_pending
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Seen {
    pub tid: u32,
    pub ticks: u8,
}

/// Not lone, or a different task: the count starts over.
/// It saturates at [`LONE_TICKS_TO_STOP`], so a later tick still says stop.
#[inline]
pub const fn observe(prev: Seen, tid: u32, lone: bool) -> (Seen, bool) {
    if !lone {
        return (Seen { tid: 0, ticks: 0 }, false);
    }
    let ticks = if prev.tid == tid && prev.ticks < LONE_TICKS_TO_STOP {
        prev.ticks + 1
    } else if prev.tid == tid {
        prev.ticks
    } else {
        1
    };
    (Seen { tid, ticks }, ticks >= LONE_TICKS_TO_STOP)
}

#[inline(always)]
pub const fn pack(s: Seen) -> u64 {
    (s.tid as u64) << 8 | s.ticks as u64
}

#[inline(always)]
pub const fn unpack(w: u64) -> Seen {
    Seen { tid: (w >> 8) as u32, ticks: w as u8 }
}

/// How long a stopped tick may sleep, in counter ticks.
/// `residual`, clipped to hart 0's watchdog `keepalive` and to `poll` while
/// work only the tick will see is still pending.
/// The scheduler then takes the earlier of this and the nearest deadline.
#[inline]
pub const fn stop_bound(residual: u64, keepalive: Option<u64>, poll: Option<u64>) -> u64 {
    let mut b = residual;
    if let Some(k) = keepalive {
        if k < b { b = k; }
    }
    if let Some(p) = poll {
        if p < b { b = p; }
    }
    b
}

/// Ticks until the next idle wake, when the watchdog or polling needs one.
#[inline]
pub fn idle_bound(keepalive: Option<u64>, poll_wanted: bool, poll_ticks: u64) -> Option<u64> {
    let poll = poll_wanted.then_some(poll_ticks);
    (keepalive.is_some() || poll.is_some()).then(|| stop_bound(u64::MAX, keepalive, poll))
}
