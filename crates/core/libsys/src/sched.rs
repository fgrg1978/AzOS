// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The caller's dispatch class and QoS hint, typed (`SYS_SCHEDCTL` on the
//! calling task).

use azos_abi::call_error::SchedError;
use azos_abi::cap::{targets::Endpoint, CapRef};
use azos_abi::syscall_nr::{
    QOS_BACKGROUND, QOS_DEFAULT, QOS_LATENCY, QOS_THROUGHPUT, SCHEDCTL_CLASS_DL, SCHEDCTL_CLASS_FAIR,
    SCHEDCTL_CLASS_RT, SCHEDCTL_HINT_QOS, SYS_SCHEDCTL,
};

use super::syscall6;

/// A dispatch class. Real time, deadline and a fair priority more favoured than
/// the caller's need the row's `time` endpoint capability, the warrant, with `WRITE`.
#[derive(Clone, Copy, Debug)]
pub enum Class<'w> {
    /// Time-shared, at base priority `prio`.
    Fair { prio: u32, warrant: Option<CapRef<'w, Endpoint>> },
    /// Fixed priority `prio`, above every fair task.
    RealTime { prio: u32, warrant: CapRef<'w, Endpoint> },
    /// A reservation of `runtime_us` every `period_us`, at level `prio`.
    Deadline { prio: u32, runtime_us: u64, period_us: u64, warrant: CapRef<'w, Endpoint> },
}

/// What the caller wants of the scheduler, a hint that changes no class.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u32)]
pub enum Qos {
    Default = QOS_DEFAULT,
    Latency = QOS_LATENCY,
    /// Its timers may fire late, sharing other sleepers' wake-ups.
    Throughput = QOS_THROUGHPUT,
    /// As `Throughput`.
    Background = QOS_BACKGROUND,
}

/// Put the calling task in `class`.
#[inline(always)]
pub fn schedule(class: Class<'_>) -> Result<(), SchedError> {
    let (c, prio, runtime_us, period_us, warrant) = match class {
        Class::Fair { prio, warrant } => {
            (SCHEDCTL_CLASS_FAIR, prio, 0, 0, warrant.map_or(0, |w| w.raw()))
        }
        Class::RealTime { prio, warrant } => (SCHEDCTL_CLASS_RT, prio, 0, 0, warrant.raw()),
        Class::Deadline { prio, runtime_us, period_us, warrant } => {
            (SCHEDCTL_CLASS_DL, prio, runtime_us, period_us, warrant.raw())
        }
    };
    done(unsafe { syscall6(SYS_SCHEDCTL, 0, c, prio as u64, runtime_us, period_us, warrant as u64) })
}

/// Tell the scheduler what the calling task wants.
#[inline(always)]
pub fn qos(level: Qos) -> Result<(), SchedError> {
    done(unsafe { syscall6(SYS_SCHEDCTL, 0, SCHEDCTL_HINT_QOS, level as u64, 0, 0, 0) })
}

#[inline(always)]
fn done(r: isize) -> Result<(), SchedError> {
    if r == 0 {
        Ok(())
    } else {
        Err(sched_error(r))
    }
}

#[cold]
#[inline(never)]
fn sched_error(w: isize) -> SchedError {
    SchedError::from_word(w)
}
