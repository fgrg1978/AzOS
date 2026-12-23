// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Which ring-3 task last left each wheel turning, so its death, or the loss of its authority in an exec, can stop it. A duty stays on the channel until something writes another.
//! `rt_motor_task` rewrites both wheels only while its command channel is live. In SAFE STOP it writes once and leaves them, so a later ring-3 write persists. A non-zero applied duty names the caller. Zero clears the wheel. [`release`] takes the wheels that task still names and the exit hook stops them (duty 0, coast).
//! The record is `SAFETY_ESTOP` / `ESTOP_ACTION_COMMANDER_LOST` and does not latch: a restarted commander drives again. Compare-and-swap on release, so a wheel another task has taken over is not stopped.

use core::sync::atomic::{fence, AtomicU32, Ordering};

#[cfg(not(feature = "use-robot"))]
use crate::no_robot::robot as azos_robot;

/// Per wheel: the TID that last left it at a non-zero duty, 0 for none.
pub struct Commanders<const N: usize> {
    by_wheel: [AtomicU32; N],
}

impl<const N: usize> Commanders<N> {
    pub const fn new() -> Self {
        Self { by_wheel: [const { AtomicU32::new(0) }; N] }
    }

    /// A write to `wheel` by `tid` left `applied` (`None`: the write was refused and changed nothing).
    pub fn note(&self, wheel: u32, tid: u32, applied: Option<u32>) {
        let Some(w) = self.by_wheel.get(wheel as usize) else { return };
        match applied {
            Some(0) => w.store(0, Ordering::Release),
            Some(_) => w.store(tid, Ordering::Release),
            None => {}
        }
    }

    /// `tid` is exiting: take every wheel it still commands. Bit `i` of the result is wheel `i`.
    pub fn release(&self, tid: u32) -> u32 {
        if tid == 0 {
            return 0;
        }
        let mut mask = 0u32;
        for (i, w) in self.by_wheel.iter().enumerate().take(32) {
            // A load first: almost every exit names no wheel.
            if w.load(Ordering::Relaxed) == tid
                && w.compare_exchange(tid, 0, Ordering::AcqRel, Ordering::Acquire).is_ok()
            {
                mask |= 1 << i;
            }
        }
        mask
    }

    pub fn commander(&self, wheel: u32) -> u32 {
        self.by_wheel.get(wheel as usize).map_or(0, |w| w.load(Ordering::Acquire))
    }
}

static COMMANDERS: Commanders<{ azos_robot::MAX_MOTORS }> = Commanders::new();

#[inline]
pub fn note_current(wheel: u32, applied: Option<u32>) {
    if azos_limits::MOTOR_COMMANDER_EXIT_STOP {
        COMMANDERS.note(wheel, azos_sched::current_task_tid(), applied);
    }
}

/// [`note_current`] for a caller that already has the TID.
#[inline]
pub fn note(wheel: u32, tid: u32, applied: Option<u32>) {
    if azos_limits::MOTOR_COMMANDER_EXIT_STOP {
        COMMANDERS.note(wheel, tid, applied);
    }
}

pub fn commander(wheel: u32) -> u32 {
    COMMANDERS.commander(wheel)
}

azos_common::ro_hook! {
    /// `(tid, taken, stopped)` of every [`exit_stop`] that took a wheel: the kernel writes the safety record.
    static LOST: fn(u32, u32, u32);
}

/// Register who records a lost commander. Once, before ring 3.
pub fn set_on_lost(f: fn(u32, u32, u32)) {
    LOST.set(f);
}

/// The last [`exit_stop`] that stopped something: `(tid << 32) | mask` of the wheels confirmed at duty 0.
static LAST_EXIT_STOP: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// `(tid, wheels confirmed at duty 0)` of the last [`exit_stop`] that took a wheel.
pub fn last_exit_stop() -> (u32, u32) {
    let v = LAST_EXIT_STOP.load(Ordering::Acquire);
    ((v >> 32) as u32, v as u32)
}

/// `tid` is exiting, or an exec takes its authority: coast every wheel it still commands and report it. `(taken, stopped)`, bit `i` =
/// wheel `i`. Nothing is taken with the exit-stop switch off.
pub fn exit_stop(tid: u32) -> (u32, u32) {
    if !azos_limits::MOTOR_COMMANDER_EXIT_STOP {
        return (0, 0);
    }
    // After the exit's mark (`tid_is_exiting`): a drive that does not see the mark has noted its wheel already.
    fence(Ordering::SeqCst);
    let taken = COMMANDERS.release(tid);
    if taken == 0 {
        return (0, 0);
    }
    let mut stopped = 0u32;
    // Gate canary: the wheels are taken and never stopped.
    if !cfg!(feature = "commander-exit-nostop-canary") {
        // A dead commander's last drivetrain command would otherwise run until the watchdog.
        azos_robot::motor_cmd_zero();
        for i in 0..32 {
            if taken & (1 << i) != 0
                && matches!(azos_robot::motor_stop_reporting(i), (0, Some(0)))
            {
                stopped |= 1 << i;
            }
        }
    }
    LAST_EXIT_STOP.store(((tid as u64) << 32) | stopped as u64, Ordering::Release);
    if let Some(lost) = LOST.get() {
        lost(tid, taken, stopped);
    }
    (taken, stopped)
}
