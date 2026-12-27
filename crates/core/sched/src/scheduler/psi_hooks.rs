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

/// A CPU's pressure cells, one per Domain slot, in its own area ([`PerCpuQueues`]).
pub(super) type PsiCells = crate::psi::Cells<PSI_DOMAINS, CellIrq>;

/// What the readers were answered: nothing a queue or a switch touches.
static REPORTED: crate::psi::Reported<PSI_DOMAINS> = crate::psi::Reported::new();

/// The cells of every CPU this machine has.
fn all_cells() -> impl Iterator<Item = &'static PsiCells> {
    (0..ncpu()).filter(|&cpu| PER_CPU_QUEUES.attached(cpu)).map(|cpu| &cpu_queue_state(cpu).psi)
}

/// The cell slot of the task's Domain. An idle task never waits for work, so it is not counted.
#[inline(always)]
fn psi_slot(idx: usize) -> Option<usize> {
    let t = task_ref(idx);
    let key = t.domain();
    (key != crate::domain::NONE && t.priority.load(Ordering::Relaxed) != crate::task::IDLE_PRIORITY).then(|| crate::domain::index(key))
}

/// `idx` joined a ready queue of `cpu`. Caller holds that CPU's lock.
#[inline(always)]
pub(super) fn psi_ready(cpu: usize, idx: usize) {
    if azos_limits::SCHED_PSI && idx < MAX_TASKS {
        if let Some(d) = psi_slot(idx) {
            cpu_queue_state(cpu).psi.task_ready(&task_ref(idx).psi_joined, d, azos_time::now());
        }
    }
}

static CANARY_PSI_LOST_UNREADY: AtomicBool = AtomicBool::new(false);

/// Arm the `psi-lost-unready` runtime canary (boot only): a task that leaves a ready queue is never taken off its Domain's ready count.
pub fn canary_psi_lost_unready() {
    CANARY_PSI_LOST_UNREADY.store(true, Ordering::Relaxed);
}

/// `idx` left a ready queue of `cpu`, to run or to go away. Caller holds that CPU's lock.
#[inline(always)]
pub(super) fn psi_unready(cpu: usize, idx: usize) {
    if azos_limits::SCHED_PSI && idx < MAX_TASKS && !(azos_limits::CANARY_RUNTIME && CANARY_PSI_LOST_UNREADY.load(Ordering::Relaxed)) {
        cpu_queue_state(cpu).psi.task_unready(&task_ref(idx).psi_joined, azos_time::now());
    }
}

/// `next_idx` is what `cpu` runs from now on.
#[inline(always)]
pub(super) fn psi_switched(cpu: usize, next_idx: usize) {
    if azos_limits::SCHED_PSI {
        cpu_queue_state(cpu).psi.switched(if next_idx < MAX_TASKS { psi_slot(next_idx) } else { None }, azos_time::now());
    }
}

/// What the live Domain in table slot `slot` has waited, run and used a CPU for, in timer counts at `now`, and its key. `None` for a free slot.
pub fn cpu_pressure_at(slot: usize, now: u64) -> Option<(crate::domain::Key, crate::psi::Sample)> {
    if !azos_limits::SCHED_PSI {
        return None;
    }
    REPORTED.answer(slot, || crate::domain::slot_wakes(slot).map(|(key, _)| key), all_cells().map(|c| c.read(slot, now)))
}

/// As [`cpu_pressure_at`], with what each CPU's cell reads left in `parts`, by CPU number: zero for one the machine has not.
pub fn cpu_pressure_parts(slot: usize, now: u64, parts: &mut [crate::psi::Sample]) -> Option<crate::domain::Key> {
    if !azos_limits::SCHED_PSI {
        return None;
    }
    parts.fill(crate::psi::Sample::default());
    let here = parts.iter_mut().enumerate().take(ncpu()).filter(|(cpu, _)| PER_CPU_QUEUES.attached(*cpu));
    let each = here.map(|(cpu, p)| {
        *p = cpu_queue_state(cpu).psi.read(slot, now);
        *p
    });
    REPORTED.answer(slot, || crate::domain::slot_wakes(slot).map(|(key, _)| key), each).map(|(key, _)| key)
}

/// A new Domain under `parent` ([`crate::domain::NONE`]: a root), with nothing of its slot's former occupant in the pressure cells.
pub fn new_domain(parent: crate::domain::Key) -> Option<crate::domain::Key> {
    crate::domain::create_child_with(parent, psi_reset)
}

/// The Domain slot `slot` is about to hold a new Domain: nothing of a former occupant stays in its cells.
fn psi_reset(slot: usize) {
    if azos_limits::SCHED_PSI {
        REPORTED.reset(slot, || all_cells().for_each(|c| c.reset(slot)));
    }
}
