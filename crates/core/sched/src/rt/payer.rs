// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The kernel's side of [`lend`]: the lends of all tasks, the graph's writes and the dispatch's charges.

use super::lend::{self, Lends};
use super::*;

static LENDS: Lends<MAX_TASKS> = Lends::new();

/// Runtime canary `rt-lend-unpaid`: the budget of a lend is never charged.
static CANARY_UNPAID: AtomicBool = AtomicBool::new(false);
/// Runtime canary `rt-lend-off`: a caller lends its band level to no ring-3 server.
static CANARY_OFF: AtomicBool = AtomicBool::new(false);
/// Runtime canary `rt-lend-caller-queues`: a caller that wakes waits behind the server it pays for.
static CANARY_CALLER_QUEUES: AtomicBool = AtomicBool::new(false);

pub fn canary_lend_unpaid() {
    CANARY_UNPAID.store(true, Ordering::Relaxed);
}

pub fn canary_lend_off() {
    CANARY_OFF.store(true, Ordering::Relaxed);
}

pub fn canary_lend_caller_queues() {
    CANARY_CALLER_QUEUES.store(true, Ordering::Relaxed);
}

struct Kernel;

impl lend::Tasks for Kernel {
    const SLOTS: usize = FP_CAP;
    const DEPTH: usize = azos_sync::waitgraph::LEND_DEPTH;

    fn declared_on(&self, cpu: usize) -> bool {
        cpu < ncpu() && FLAGS[cpu].load(Ordering::Acquire) & F_FP != 0
    }

    fn donor(&self, cpu: usize, slot: usize) -> Option<(usize, u32)> {
        if cpu >= ncpu() {
            return None;
        }
        let c = rt_cpu(cpu);
        let (idx, _, w) = terms::published(c.fp_set.get(slot)?, c.declared.get(slot)?, |_| {})?;
        Some((idx, Decl::of(w).level))
    }

    fn server_of(&self, t: usize) -> Option<usize> {
        CALL_SERVER_HOOK.get()?(t).filter(|&s| s < MAX_TASKS)
    }

    fn borrows(&self, s: usize) -> bool {
        !CANARY_OFF.load(Ordering::Relaxed)
            && crate::scheduler::donation::ring3_floor_at(s) != 0
            && crate::scheduler::classes::class_of(s) != Some(Class::Dl)
    }

    fn base(&self, s: usize) -> u32 {
        task_ref(s).base_priority.load(Ordering::Relaxed)
    }

    fn asleep(&self, s: usize) -> bool {
        task_ref(s).state() == TaskState::Blocked
    }

    fn home(&self, s: usize) -> usize {
        task_ref(s).context.tp as usize
    }

    fn woken(&self, t: usize, cpu: usize) -> bool {
        !self.asleep(t) && self.home(t) == cpu && !CANARY_CALLER_QUEUES.load(Ordering::Relaxed)
    }

    fn may_run(&self, s: usize, cpu: usize) -> bool {
        task_ref(s).pinned().is_none_or(|p| p == cpu)
    }

    fn here(&self) -> usize {
        // percpu-hint: the graph lock and the dispatch both run with interrupts off
        crate::smp::current_cpu_id()
    }

    fn settle(&self, s: usize) {
        crate::donation::settle_locked(&crate::scheduler::TaskDonation::new(s, 0));
    }
}

/// The declared tasks' budgets on the hart of `h` at `now`, where `runs` runs.
struct Budgets<'a, 'h> {
    h: &'a mut Held<'h>,
    runs: usize,
    now: u64,
}

impl lend::Meter for Budgets<'_, '_> {
    fn charged(&self) -> Option<(usize, usize)> {
        (self.h.o.fp_cur < MAX_TASKS).then_some((self.h.o.fp_slot, self.h.o.fp_cur))
    }

    fn own(&self, idx: usize) -> Option<usize> {
        self.h.fp.slot_of(idx)
    }

    fn armed(&self, slot: usize) -> bool {
        rt_cpu(self.h.cpu).armed[slot].load(Ordering::Relaxed)
    }

    fn book(&mut self) -> bool {
        charge_fp(self.h, self.now, false)
    }

    fn stop(&mut self) -> bool {
        charge_fp(self.h, self.now, true)
    }

    fn start(&mut self, slot: usize, task: usize) {
        // Booked after this step took the budgets: the next look finds it.
        if self.h.fp.task(slot) != task {
            return;
        }
        if task != self.runs && CANARY_UNPAID.load(Ordering::Relaxed) {
            return;
        }
        self.h.fp[slot].start(self.now);
        self.h.o.fp_cur = task;
        self.h.o.fp_slot = slot;
    }
}

/// The tick or the pick of the hart of `h` looks at `idx`, which runs there ([`lend::look`]).
pub(super) fn look(h: &mut Held, idx: usize, now: u64) -> bool {
    h.o.stale_lend = false;
    let cpu = h.cpu;
    lend::look(&mut Budgets { h, runs: idx, now }, &Kernel, &LENDS, cpu, idx)
}

/// The hart of `h` switches to `idx`, and the task before it is charged no more ([`lend::switch_in`]).
pub(super) fn switch_in(h: &mut Held, idx: usize, now: u64) {
    // Beside the fence of [`told`]: this switch reads the new lend, or the writer sees `idx` running here and asks for a look.
    core::sync::atomic::fence(Ordering::SeqCst);
    let cpu = h.cpu;
    let stale = lend::switch_in(&mut Budgets { h: &mut *h, runs: idx, now }, &Kernel, &LENDS, cpu, idx);
    h.o.stale_lend = stale;
}

/// Who pays for band time of `idx`, asked again: a wait on it, or a wait or a booking further down its chain, changed. From the graph
/// alone, under its lock. Whether the answer changed: its live priority is then to be settled, and [`told`] called.
pub(in crate::scheduler) fn relend(idx: usize) -> bool {
    LENDS.renew(idx, |held| lend::choose(&Kernel, idx, held))
}

/// Must the task `idx`, which runs on `cpu`, let a task that waits on it run ([`lend::gives_way`])? One load when it has no lend.
pub(in crate::scheduler) fn gives_way(cpu: usize, idx: usize) -> bool {
    lend::gives_way(&Kernel, &LENDS, cpu, idx)
}

/// The declared caller whose budget does not reach the end of the chain `t` waits in, and the first server left out ([`lend::left_out`]).
pub(in crate::scheduler) fn left_out(t: usize) -> Option<(usize, usize)> {
    lend::left_out(&Kernel, &LENDS, t)
}

/// The lend of `idx` changed. If it runs, its CPU looks at once: no switch will. Not for a lend that ends on the calling CPU: the
/// server answered, and the caller it wakes takes the CPU.
pub(in crate::scheduler) fn told(idx: usize) {
    core::sync::atomic::fence(Ordering::SeqCst);
    let cpu = crate::scheduler::classes::on_cpu(idx) as usize;
    // percpu-hint: under the graph lock, interrupts off
    if cpu < ncpu() && (LENDS.get(idx).is_some() || cpu != crate::smp::current_cpu_id()) {
        crate::scheduler::kick_hart(cpu);
    }
}

/// The task of slot `idx` is over: no lend, also from a walk of the graph under way. Whether it had one.
pub(in crate::scheduler) fn forget_lend(idx: usize) -> bool {
    LENDS.close(idx).is_some()
}

/// Slot `idx` is for a new task: it may be lent to.
pub(in crate::scheduler) fn open_lend(idx: usize) {
    LENDS.open(idx);
}

/// The band level lent to `idx`, `u32::MAX` for none.
pub(in crate::scheduler) fn lent_level(idx: usize) -> u32 {
    LENDS.get(idx).map_or(u32::MAX, |(l, _)| l.level)
}

/// Where a wake takes `idx` if it has a lend ([`lend::cpu_of`]).
pub(in crate::scheduler) fn lend_cpu(idx: usize) -> Option<usize> {
    lend::cpu_of(&LENDS, idx, crate::smp::NUM_ONLINE_CPUS.load(Ordering::Acquire))
}

/// Ktest: the CPU and the task that pay for band time of `idx`.
#[cfg(feature = "ktest")]
pub fn ktest_payer(idx: usize) -> Option<(usize, usize)> {
    LENDS.get(idx).map(|(l, _)| (l.cpu, l.donor))
}

/// The kernel with every table full of callers that wait elsewhere, on three CPUs whatever the machine has. Each question is put to the
/// real tables first, for its cost.
#[cfg(feature = "ktest")]
struct Full {
    reads: core::cell::Cell<usize>,
}

#[cfg(feature = "ktest")]
impl Full {
    fn asked<R>(&self, real: R) {
        core::hint::black_box(real);
        self.reads.set(self.reads.get() + 1);
    }
}

#[cfg(feature = "ktest")]
impl lend::Tasks for Full {
    const SLOTS: usize = <Kernel as lend::Tasks>::SLOTS;
    const DEPTH: usize = <Kernel as lend::Tasks>::DEPTH;

    fn declared_on(&self, cpu: usize) -> bool {
        self.asked(Kernel.declared_on(cpu % ncpu()));
        true
    }

    fn donor(&self, cpu: usize, slot: usize) -> Option<(usize, u32)> {
        self.asked(Kernel.donor(cpu % ncpu(), slot));
        Some((slot + 1, 0))
    }

    /// Chains that never meet the server, which is task 0.
    fn server_of(&self, t: usize) -> Option<usize> {
        self.asked(Kernel.server_of(t % MAX_TASKS));
        Some(t + Self::SLOTS)
    }

    fn borrows(&self, s: usize) -> bool {
        core::hint::black_box(Kernel.borrows(s));
        true
    }

    fn base(&self, _: usize) -> u32 {
        IDLE_PRIORITY
    }

    fn asleep(&self, _: usize) -> bool {
        true
    }

    fn home(&self, _: usize) -> usize {
        1
    }

    fn woken(&self, _: usize, _: usize) -> bool {
        false
    }

    fn may_run(&self, s: usize, cpu: usize) -> bool {
        core::hint::black_box(Kernel.may_run(s, cpu));
        true
    }

    fn here(&self) -> usize {
        2
    }

    fn settle(&self, _: usize) {}
}

/// Ktest: the searches of one hold of the graph lock at their worst, two walks of `LEND_ASKS` servers. Not in it:
/// the search made again for a server whose lend another CPU ends meanwhile, twice at most ([`Lends::renew`]). The reads they made, and the
/// most they may make; `None` when a search found a payer.
#[cfg(feature = "ktest")]
pub fn ktest_worst_hold() -> Option<(usize, usize)> {
    use lend::Tasks;
    const SEARCHES: usize = 2 * azos_sync::waitgraph::LEND_ASKS;
    let full = Full { reads: core::cell::Cell::new(0) };
    for _ in 0..SEARCHES {
        let held = lend::Lend { donor: 1, slot: 0, cpu: 0, level: 0 };
        if lend::choose(&full, 0, Some(held)).is_some() {
            return None;
        }
    }
    Some((full.reads.get(), SEARCHES * (3 * (1 + Full::SLOTS) + Full::SLOTS * Full::DEPTH)))
}
