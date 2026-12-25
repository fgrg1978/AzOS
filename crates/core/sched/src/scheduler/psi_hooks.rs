// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Where the ready queues and the dispatch feed the CPU pressure cells (`psi.rs`, Kconfig `SCHED_PSI`).

use super::*;

const PSI_DOMAINS: usize = if azos_limits::SCHED_PSI { crate::domain::DOMAINS_MAX } else { 0 };
const _: () = assert!(azos_limits::SCHED_PSI_CRIT_PERMILLE >= azos_limits::SCHED_PSI_WARN_PERMILLE, "the critical mark is below the warning mark");

/// Interrupts off for as long as a cell is held, whoever calls.
pub(crate) struct CellIrq;

impl crate::psi::Irq for CellIrq {
    type Saved = azos_arch::InterruptState;
    fn off() -> azos_arch::InterruptState {
        use azos_arch::Interrupts;
        azos_arch::ARCH.disable_all()
    }
    fn on(saved: azos_arch::InterruptState) {
        use azos_arch::Interrupts;
        azos_arch::ARCH.restore(saved);
    }
}

/// CPU pressure cells, one per Domain slot.
pub(crate) static PSI: crate::psi::Table<MAX_CPUS, PSI_DOMAINS, MAX_TASKS, CellIrq> = crate::psi::Table::new();

/// The cell slot of the task's Domain. An idle task never waits for work, so it is not counted.
#[inline(always)]
fn psi_slot(idx: usize) -> Option<usize> {
    let t = task_ref(idx);
    let key = t.domain();
    (key != crate::domain::NONE && t.priority.load(Ordering::Relaxed) != crate::task::IDLE_PRIORITY).then(|| crate::domain::index(key))
}

/// `idx` joined a ready queue. Caller holds that CPU's lock.
#[inline(always)]
pub(super) fn psi_ready(idx: usize) {
    if azos_limits::SCHED_PSI && idx < MAX_TASKS {
        if let Some(d) = psi_slot(idx) {
            PSI.task_ready(idx, d, azos_time::now());
        }
    }
}

static CANARY_PSI_LOST_UNREADY: AtomicBool = AtomicBool::new(false);

/// Arm the `psi-lost-unready` runtime canary (boot only): a task that leaves a ready queue is never taken off its Domain's ready count.
pub fn canary_psi_lost_unready() {
    CANARY_PSI_LOST_UNREADY.store(true, Ordering::Relaxed);
}

/// `idx` left a ready queue, to run or to go away. Caller holds that CPU's lock. The cell it leaves is the one it joined (`Table::task_unready`), whatever Domain it is in now.
#[inline(always)]
pub(super) fn psi_unready(idx: usize) {
    if azos_limits::SCHED_PSI && idx < MAX_TASKS && !(azos_limits::CANARY_RUNTIME && CANARY_PSI_LOST_UNREADY.load(Ordering::Relaxed)) {
        PSI.task_unready(idx, azos_time::now());
    }
}

/// `next_idx` is what `cpu` runs from now on.
#[inline(always)]
pub(super) fn psi_switched(cpu: usize, next_idx: usize) {
    if azos_limits::SCHED_PSI {
        PSI.switched(cpu, if next_idx < MAX_TASKS { psi_slot(next_idx) } else { None }, azos_time::now());
    }
}

/// What the live Domain in table slot `slot` has waited, run and used a CPU for, in timer counts at `now`, and its key. `None` for a free slot.
pub fn cpu_pressure_at(slot: usize, now: u64) -> Option<(crate::domain::Key, crate::psi::Sample)> {
    if !azos_limits::SCHED_PSI {
        return None;
    }
    let (key, _) = crate::domain::slot_wakes(slot)?;
    Some((key, PSI.sample(slot, now)))
}

/// The Domain slot `slot` is about to hold a new Domain (`domain::create_child_with`): nothing of a former occupant stays in its cell.
pub(super) fn psi_reset(slot: usize) {
    if azos_limits::SCHED_PSI {
        PSI.reset(slot);
    }
}
