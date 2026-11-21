// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! When a busy CPU may stop its periodic tick (Kconfig `NOHZ_FULL`).
//!
//! The stop waits for [`LONE_TICKS_TO_STOP`] ticks on the same lone real-time
//! task. The first user entry is a context switch, not a trap return, so RCU's
//! extended quiescent state is not recorded yet (`qsbr.rs` records it on the
//! trap-return path). Stopping on that first tick would leave the CPU in the
//! kernel for RCU until the task traps. By the second tick the interrupt
//! return has recorded it. A different task starts the count again.

/// Consecutive ticks that must see the same lone task before the tick stops.
pub const LONE_TICKS_TO_STOP: u8 = 2;

/// What the scheduler reads of one CPU at a tick.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Cpu {
    /// The CPU is in `[sched] isolcpus`.
    pub isolated: bool,
    /// The task the tick interrupted is running and in the real-time band.
    pub running_rt: bool,
    /// Another task is ready on this CPU's queues (idle excluded).
    pub other_ready: bool,
    /// A wake for this CPU is on its deferred list, not yet queued.
    pub wake_pending: bool,
}

/// Whether `cpu` is in `mask` (bit n = CPU n); a CPU past the mask's width is
/// in no mask.
#[inline(always)]
pub const fn in_mask(mask: u64, cpu: usize) -> bool {
    cpu < u64::BITS as usize && mask >> cpu & 1 != 0
}

/// Is a task of priority `prio` and state "running" in the real-time band
/// (priorities below `rt_threshold`)?
#[inline(always)]
pub const fn running_rt(running: bool, prio: u32, rt_threshold: u32) -> bool {
    running && prio < rt_threshold
}

/// Is any level but the idle one set in a CPU's ready bitmap? The idle task
/// is always ready, so its bit does not count.
#[inline(always)]
pub const fn others_ready(ready_bitmap: u32, idle_prio: u32) -> bool {
    ready_bitmap & !(1u32 << idle_prio) != 0
}

/// The CPU is isolated, its one runnable task is real-time, and nothing is
/// queued or about to be.
#[inline(always)]
pub const fn lone_rt(c: Cpu) -> bool {
    c.isolated && c.running_rt && !c.other_ready && !c.wake_pending
}

/// One tick's observation, kept per CPU: the task seen and how many ticks in
/// a row have seen it alone.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Seen {
    pub tid: u32,
    pub ticks: u8,
}

/// State after a tick that saw `tid`, and whether the tick may stop.
/// Not lone, or a different task: the count restarts. It saturates at
/// [`LONE_TICKS_TO_STOP`], so a later tick keeps answering stop while that task stays alone.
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

/// Pack a [`Seen`] into one word (a per-CPU atomic).
#[inline(always)]
pub const fn pack(s: Seen) -> u64 {
    (s.tid as u64) << 8 | s.ticks as u64
}

/// Inverse of [`pack`].
#[inline(always)]
pub const fn unpack(w: u64) -> Seen {
    Seen { tid: (w >> 8) as u32, ticks: w as u8 }
}

/// How far a stopped tick may sleep, in counter ticks: `residual`, cut to
/// hart 0's watchdog `keepalive` and to `poll` while work only the tick sees
/// is pending. The scheduler then takes the earlier of this and the nearest deadline.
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
