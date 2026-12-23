// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The interrupts of a CPU that stops, and of one that is back. A CPU stops only once none of its interrupts is left on it: [`leave`]
//! moves them all or puts back what it moved and says no, and then the CPU stays online. A bind that chose the CPU before it left and
//! stores after is sent where the others went ([`landing`]).

use core::sync::atomic::{AtomicU32, Ordering};

use crate::lines::{irq_move_cpu, Moved};
use crate::{managed, IrqChip};
use azos_percpu::AtomicCpuMask;

/// CPUs whose interrupts left. A CPU is in here before the first of its bindings is looked at and until it takes interrupts again. Read
/// under the binding table's hold: a bind that does not see it stored before the scan, which then moves it.
static AWAY: AtomicCpuMask = AtomicCpuMask::new();
/// Where the interrupts of the last CPU that left went. CPUs leave from the top of the online ones, so this one outlives them.
static TAKEOVER: AtomicU32 = AtomicU32::new(0);

/// `cpu` is about to stop, and this runs on it: its interrupts go to `to`, a queue's vector to another CPU of its device. `Err`: one
/// would not move ([`Moved::stuck`]), everything is back on `cpu`, and `cpu` must not stop.
///
/// A line in service moves at its acknowledgement, when `cpu` is gone. If the controller refuses then, the line and its owner are named
/// in a `line-grant` record (`LineWhy::CpuGone`) and it is served again once `cpu` is back.
pub fn leave<C: IrqChip>(chip: &C, cpu: u32, to: u32) -> Result<Moved, Moved> {
    TAKEOVER.store(to, Ordering::Relaxed);
    AWAY.set(cpu as usize);
    let queues = managed::cpu_down(cpu as usize);
    let m = with_queues(irq_move_cpu(chip, cpu, to, false), queues);
    if m.failed == 0 {
        return Ok(m);
    }
    let _ = come_back(chip, cpu, true);
    Err(m)
}

/// `cpu` takes interrupts again. A queue's vector always goes home; the lines bound to `cpu` do with `lines`.
pub fn come_back<C: IrqChip>(chip: &C, cpu: u32, lines: bool) -> Moved {
    AWAY.clear(cpu as usize);
    let queues = managed::settle_online();
    with_queues(if lines { irq_move_cpu(chip, cpu, cpu, true) } else { Moved::default() }, queues)
}

fn with_queues(mut m: Moved, queues: managed::Settled) -> Moved {
    m.msis += queues.moved + queues.shut;
    m.failed += queues.refused;
    m
}

pub(crate) fn is_away(cpu: u32) -> bool {
    AWAY.test(cpu as usize)
}

/// The CPU an interrupt meant for `cpu` lands on now.
pub(crate) fn landing(cpu: u32) -> u32 {
    if is_away(cpu) { TAKEOVER.load(Ordering::Relaxed) } else { cpu }
}

/// Host suites only.
#[cfg(not(target_os = "none"))]
pub fn reset_for_host_tests() {
    AWAY.store(&azos_percpu::CpuMask::EMPTY);
    TAKEOVER.store(0, Ordering::Relaxed);
}
