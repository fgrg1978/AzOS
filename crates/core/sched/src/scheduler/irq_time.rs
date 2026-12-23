// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Interrupt time per Domain (Kconfig `IRQ_TIME_CHARGE`): the rule is [`azos_sched_core::irq_time`]; this is where a CPU's interrupts begin
//! and end, and what is charged for them. The task that serves a line pays the top half and the dispatch of its interrupts out of its own
//! reservation, so a storm runs that reservation dry and masks its lines, and the task it interrupts keeps its budget and its share.

use super::*;
use azos_sched_core::irq_time::{Meter, Share};
use core::sync::atomic::{AtomicU32, AtomicU64};

const ON: bool = azos_limits::IRQ_TIME_CHARGE;

struct Cell {
    start: AtomicU64,
    mark: AtomicU64,
    owner: AtomicU32,
}

static METERS: [Cell; MAX_CPUS] =
    [const { Cell { start: AtomicU64::new(0), mark: AtomicU64::new(0), owner: AtomicU32::new(0) } }; MAX_CPUS];
/// Interrupt ticks no Domain pays: the tick, the IPIs, the kernel's own lines, and those of a task that is gone.
static KERNEL: AtomicU64 = AtomicU64::new(0);

/// `cpu` is the caller's and interrupts are off.
fn with<R>(cpu: usize, f: impl FnOnce(&mut Meter) -> R) -> Option<R> {
    let c = METERS.get(cpu)?;
    let mut m = Meter { start: c.start.load(Ordering::Relaxed), mark: c.mark.load(Ordering::Relaxed), owner: c.owner.load(Ordering::Relaxed) };
    let r = f(&mut m);
    c.start.store(m.start, Ordering::Relaxed);
    c.mark.store(m.mark, Ordering::Relaxed);
    c.owner.store(m.owner, Ordering::Relaxed);
    Some(r)
}

/// An interrupt begins on `cpu`.
#[inline]
pub fn enter(cpu: usize) {
    if ON {
        with(cpu, |m| m.enter(azos_time::now()));
    }
}

/// The interrupt being served on this CPU is for the task `tid`, which bound the line. Outside an interrupt, nothing.
#[inline]
pub fn note(tid: u32) {
    if !ON || tid == 0 {
        return;
    }
    // percpu-hint: interrupts are off in the interrupt path; elsewhere the meter is idle and nothing is noted
    let cpu = crate::smp::current_cpu_id();
    if let Some(Some(share)) = with(cpu, |m| m.note(tid, azos_time::now)) {
        charge(cpu, share);
    }
}

/// The interrupt on `cpu` ends, on the interrupt stack, before any reschedule.
#[inline]
pub fn leave(cpu: usize) {
    if !ON {
        return;
    }
    let Some(Some(left)) = with(cpu, |m| m.leave(azos_time::now())) else { return };
    rt::interrupted(cpu, &left);
    fairq::interrupted(PER_CPU[cpu].current_idx.load(Ordering::Relaxed), &left);
    charge(cpu, left.rest);
}

/// `now`, or the start of the interrupt on `cpu`: what a run is charged up to.
/// The start may also be sampled for a remote runner.
#[inline(always)]
pub(super) fn task_now(cpu: usize, now: u64) -> u64 {
    if !ON {
        return now;
    }
    METERS.get(cpu).map_or(now, |c| {
        Meter { start: c.start.load(Ordering::Relaxed), ..Meter::IDLE }.task_now(now)
    })
}

fn charge(cpu: usize, share: Share) {
    if share.ticks == 0 {
        return;
    }
    let idx = if share.owner == 0 { None } else { idx_for_tid(share.owner) };
    if !idx.is_some_and(|i| crate::domain::add_irq_ticks(task_domain(i), share.ticks)) {
        KERNEL.fetch_add(share.ticks, Ordering::Relaxed);
    }
    if let Some(idx) = idx {
        // Only a reservation of this CPU: a line is routed to its handler's.
        rt::charge_interrupt(cpu, idx, share.ticks);
    }
}

/// Interrupt ticks since boot that no Domain pays.
pub fn kernel_ticks() -> u64 {
    KERNEL.load(Ordering::Relaxed)
}
