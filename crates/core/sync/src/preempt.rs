// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Per-hart nesting counter the scheduler consults before switching. A tick that evicts a SpinLock holder leaves a higher-priority task spinning forever: strict-priority dispatch never picks the holder again.
//! Preemption is off for every `SpinLock` section, so section length is a real-time property. `SpinLock::lock` takes `critical_section()` before the spin.
//! `crates/core/sched` depends on this crate, so the deferred reschedule is a function pointer registered at boot. Before that, dropping the outermost guard does not reschedule.
//! One slot per hart, no clamp. A tick while preemption is off is recorded and paid after the tick bookkeeping. Firing is gated on `sstatus.SIE`. The admission check runs after `total_runtime`, deadline replenish, and `DEADLINE_TICK_COUNTER`.

use core::marker::PhantomData;
use core::sync::atomic::{compiler_fence, AtomicBool, AtomicU32, Ordering};

use crate::preempt_core::{self, EnableOutcome};

// Decrement depth before reading `need_resched` and `irqs_enabled`. A tick between those sees depth 1, sets the flag, and a drop that decided first misses it. The next tick's `Switch` arm pays it, so it is not a hang, but the task waits a full tick. `EnableOutcome` forces that read order.

/// `align(64)`: four harts in one cache line make every store a coherence miss. A hart touches only its own slot.
#[repr(align(64))]
struct PreemptSlot {
    /// `> 0` means preemption is off. Relaxed load and store, never an RMW. Atomic so an interrupt on this hart is not a data race. Same `sw`/`lw`, `str`/`ldr`, `mov`.
    depth: AtomicU32,
    need_resched: AtomicBool,
}

impl PreemptSlot {
    const fn new() -> Self {
        Self { depth: AtomicU32::new(0), need_resched: AtomicBool::new(false) }
    }
}

/// `NR_CPUS`, the same constant `MAX_HARTS` and `boot.S` use. Static: every spinlock takes a guard from the first `kprintln!`, before the frame allocator exists.
pub const SLOTS: usize = azos_limits::NR_CPUS;

static PREEMPT: [PreemptSlot; SLOTS] = [const { PreemptSlot::new() }; SLOTS];

/// Unbalanced release. Must stay zero.
static UNDERFLOW: AtomicU32 = AtomicU32::new(0);

/// `hart_id()` outside `0..SLOTS`. Must stay zero. `boot.S` range-checks against `MAX_HARTS`.
static HART_OOR: AtomicU32 = AtomicU32::new(0);

/// Ticks that recorded a debt instead of switching. Expected to grow. Lives here because `tests/host/sync-tests` drives it and `crates/core/sched` does not build for the host.
static DEFERRED: AtomicU32 = AtomicU32::new(0);

/// Incremented where `should_fire` is true, whether or not a callback is registered. Counted here because `Drop` lives in this crate.
/// `deferred - fired` is traffic, not outstanding debt. `need_resched` is a boolean, so several ticks inside one section are one fire. `clear_need_resched` and `force_zero_depth` discharge without a fire.
/// `deferred >= fired` always: `set_need_resched` bumps `DEFERRED` before return, same hart, program order. Both saturate. A cross-hart `Relaxed` pair can be momentarily stale.
static FIRED: AtomicU32 = AtomicU32::new(0);

/// Saturates, so a counter cannot wrap through zero and read as clean.
#[inline(always)]
fn bump(c: &AtomicU32) {
    let _ = c.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |v| Some(v.saturating_add(1)));
}

/// The slot of the hart this runs on now. At depth 0 with interrupts on, the task can be elsewhere before it uses it.
/// `None` is unreachable: `hart_id` is range-checked against `MAX_HARTS` (`tp` on riscv64, `TPIDR_EL1` on aarch64). Reached, lock holders on that hart are freely preempted, and `HART_OOR` counts it. Do not fold with `hart % SLOTS`.
#[inline(always)]
fn this_slot() -> Option<&'static PreemptSlot> {
    let hart = azos_arch::Cpu::hart_id(&azos_arch::ARCH);
    match PREEMPT.get(hart) {
        Some(s) => Some(s),
        None => { bump(&HART_OOR); None }
    }
}

/// A dropped guard may call the scheduler, which is legal only from task context. `task_yield`, `block_current` and `task_exit_with_code` clear `SSTATUS_SIE` around `do_schedule`. The timer ISR has SIE clear from trap entry. A drop there does not fire. The debt stays in `need_resched`. `do_schedule` with SIE set would bring the reentrancy back.
#[inline(always)]
pub fn irqs_enabled() -> bool {
    // Not a hand-read of `sstatus.SIE`. On aarch64 the question is `DAIF.I` clear, so the bit test would be inverted.
    use azos_arch::Interrupts;
    azos_arch::ARCH.interrupts_enabled()
}

azos_common::ro_hook! {
    /// Deferred-reschedule callback, registered at boot.
    static RESCHED_FN: fn();
}

/// Once, at boot. Outermost drop only, interrupts on, after `need_resched` is cleared. The kernel registers `azos_sched::task_yield`.
pub fn set_resched_callback(f: fn()) {
    RESCHED_FN.set(f);
}

#[inline]
fn resched_callback() -> Option<fn()> {
    RESCHED_FN.get()
}

/// Hart-local. `!Send`/`!Sync`: a drop on another hart decrements a counter it never raised. Only `critical_section()` builds one. `mem::forget` leaks preempt-off rather than underflowing.
pub struct PreemptGuard {
    _not_send: PhantomData<*mut ()>,
    /// Caller site recorded when this drop re-enables preemption.
    #[cfg(feature = "lat-trace")]
    site: &'static core::panic::Location<'static>,
}

#[inline]
#[must_use = "preemption is re-enabled the instant the guard is dropped"]
#[cfg_attr(feature = "lat-trace", track_caller)]
pub fn critical_section() -> PreemptGuard {
    // Masked from the hart read through the store. A tick that switches the task away can resume it on another hart (`SCHED_BALANCE`, `fairq::balance_idle`). The store would then write `d + 1` into the hart it left, which keeps depth 1 forever (`block_current` refuses), while the new hart sees `UNDERFLOW` and the section runs preemptible. Seen on x86_64 as an exit starved 20 s and boots hung in `block_current refused`.
    use azos_arch::Interrupts;
    let irq = azos_arch::ARCH.disable_all();
    if let Some(s) = this_slot() {
        // Load and store, not an RMW. `disable` saturates, so a wrap cannot re-enable preemption. The drop needs no mask: depth is already >= 1, so the tick defers and the task cannot migrate before its store.
        let d = s.depth.load(Ordering::Relaxed);
        #[cfg(test)]
        window_hook::fire();
        s.depth.store(preempt_core::disable(d), Ordering::Relaxed);
        #[cfg(feature = "lat-trace")]
        if d == 0 {
            azos_arch::lat_hook::preempt_off(core::panic::Location::caller());
        }
    }
    azos_arch::ARCH.restore(irq);
    // Compiler barrier only (Linux `barrier()`). Stops a critical-section load being hoisted above the preempt-off store. No cross-hart fence.
    compiler_fence(Ordering::SeqCst);
    PreemptGuard {
        _not_send: PhantomData,
        #[cfg(feature = "lat-trace")]
        site: core::panic::Location::caller(),
    }
}

impl Drop for PreemptGuard {
    #[inline]
    fn drop(&mut self) {
        compiler_fence(Ordering::SeqCst);
        // percpu-hint: depth is 1 or more until the store below, so the tick defers and the task stays on this hart
        let Some(s) = this_slot() else { return };

        // `enable` so a wrap of depth 0 never stores `u32::MAX`. An interrupt would then read the hart as preempt-off. Load and store, not an RMW: depth stays >= 1 until the store, so the tick defers.
        let d = s.depth.load(Ordering::Relaxed);
        let (new, outcome) = preempt_core::enable(d);
        #[cfg(test)]
        window_hook::fire();
        s.depth.store(new, Ordering::Relaxed);

        match outcome {
            EnableOutcome::Underflow => bump(&UNDERFLOW),
            EnableOutcome::Enabled => {
                #[cfg(feature = "lat-trace")]
                azos_arch::lat_hook::preempt_on(self.site);
                // Pins the `need_resched` load after the depth store. Relaxed atomics on two locations give the compiler no data dependency.
                compiler_fence(Ordering::SeqCst);

                // `irqs_enabled()` first: it reads a CSR, so host tests can inject a tick there and the next line sees it.
                let irqs = irqs_enabled();
                // percpu-hint: at depth 0 the task can be on another hart by now, so this only says a debt is likely
                let need = s.need_resched.load(Ordering::Relaxed);

                // Cleared before the callback. An inner drop would otherwise fire again for a debt already being paid.
                if preempt_core::should_fire(need, irqs) && take_debt() {
                    bump(&FIRED);
                    if let Some(f) = resched_callback() { f(); }
                }
            }
            EnableOutcome::StillDisabled => {}
        }
    }
}

/// Whether the hart this runs on owes a switch, which is then the caller's to pay. The flag of the hart a tick took the task from
/// belongs to the task that runs there now: clearing it would leave a woken task waiting for the following tick.
#[inline(never)]
fn take_debt() -> bool {
    use azos_arch::Interrupts;
    let irq = azos_arch::ARCH.disable_all();
    let owed = this_slot().is_some_and(|s| {
        #[cfg(test)]
        window_hook::fire();
        s.need_resched.load(Ordering::Relaxed) && {
            s.need_resched.store(false, Ordering::Relaxed);
            true
        }
    });
    azos_arch::ARCH.restore(irq);
    owed
}

/// Host injection between the depth load and store, and between the slot and its flag. A host thread cannot interrupt itself. `cfg(test)` is off in the kernel.
#[cfg(test)]
pub(crate) mod window_hook {
    use std::cell::Cell;
    thread_local! {
        static HOOK: Cell<Option<fn()>> = const { Cell::new(None) };
    }
    pub fn arm(f: fn()) { HOOK.with(|c| c.set(Some(f))); }
    pub fn clear() { HOOK.with(|c| c.set(None)); }
    /// Taken before it runs, so a guard the hook takes does not re-fire it.
    pub(super) fn fire() {
        if let Some(f) = HOOK.with(|c| c.take()) { f(); }
    }
}

/// Timer interrupt nests a guard (ktest `preempt_count_survives_irq_nesting`). One load on an unarmed hart.
#[cfg(feature = "ktest")]
pub mod ktest_probe {
    use super::{critical_section, depth};
    use core::sync::atomic::{AtomicU32, AtomicUsize, Ordering};

    static HART: AtomicUsize = AtomicUsize::new(usize::MAX);
    static LEAK: AtomicU32 = AtomicU32::new(0);
    static HITS: AtomicU32 = AtomicU32::new(0);
    static MAX_SEEN: AtomicU32 = AtomicU32::new(0);

    /// `leak` (the test's canary) keeps every probe's guard until `disarm`. A leak inside a load-to-store window is overwritten by the interrupted store.
    pub fn arm(hart: usize, leak: bool) {
        HITS.store(0, Ordering::Relaxed);
        MAX_SEEN.store(0, Ordering::Relaxed);
        LEAK.store(leak as u32, Ordering::Relaxed);
        HART.store(hart, Ordering::Release);
    }

    /// `(guards taken, deepest depth seen)`.
    pub fn disarm() -> (u32, u32) {
        HART.store(usize::MAX, Ordering::Release);
        (HITS.load(Ordering::Relaxed), MAX_SEEN.load(Ordering::Relaxed))
    }

    pub fn hits() -> u32 {
        HITS.load(Ordering::Relaxed)
    }

    pub fn from_tick() {
        // percpu-hint: the timer interrupt: interrupts are off
        if HART.load(Ordering::Acquire) != azos_arch::Cpu::hart_id(&azos_arch::ARCH) {
            return;
        }
        let g = critical_section();
        MAX_SEEN.fetch_max(depth(), Ordering::Relaxed);
        HITS.fetch_add(1, Ordering::Relaxed);
        if LEAK.load(Ordering::Relaxed) != 0 {
            core::mem::forget(g);
        }
    }
}

/// The caller's own depth, exactly.
#[inline(always)]
pub fn depth() -> u32 {
    // percpu-hint: 0 is the caller's on whatever hart it was read, since at a depth of its own the tick defers and it stays
    // where it is. Any other value may be of the task that took its place on the hart it has just left.
    if load_depth(this_slot()) == 0 { 0 } else { depth_masked() }
}

#[inline(never)]
fn depth_masked() -> u32 {
    use azos_arch::Interrupts;
    let irq = azos_arch::ARCH.disable_all();
    let d = load_depth(this_slot());
    azos_arch::ARCH.restore(irq);
    d
}

#[inline(always)]
fn load_depth(slot: Option<&PreemptSlot>) -> u32 {
    #[cfg(test)]
    window_hook::fire();
    slot.map_or(0, |s| s.depth.load(Ordering::Relaxed))
}

#[inline(always)]
pub fn disabled() -> bool {
    depth() > 0
}

/// Depth 0 and interrupts on. `azos_syscall::kcall` refuses rather than sleeping with a lock held (`cap_store::with_table` is one such section).
#[inline(always)]
pub fn may_block() -> bool {
    depth() == 0 && irqs_enabled()
}

#[inline]
pub fn set_need_resched() {
    // percpu-hint: the tick and a wake under a CPU's lock, interrupts off
    if let Some(s) = this_slot() {
        s.need_resched.store(true, Ordering::Relaxed);
        bump(&DEFERRED);
    }
}

/// Load first. An unconditional store would dirty this hart's slot line on every tick.
#[inline]
pub fn clear_need_resched() {
    // percpu-hint: the tick, interrupts off
    if let Some(s) = this_slot() {
        if s.need_resched.load(Ordering::Relaxed) {
            s.need_resched.store(false, Ordering::Relaxed);
        }
    }
}

#[inline]
pub fn need_resched() -> bool {
    // percpu-hint: a hint to yield: another hart's flag costs one yield too many, or one tick more before it
    match this_slot() {
        Some(s) => s.need_resched.load(Ordering::Relaxed),
        None => false,
    }
}

/// Task exit only. Outstanding drops then count `UNDERFLOW`: the task exited holding a lock. Can only enable preemption.
#[inline]
#[cfg_attr(feature = "lat-trace", track_caller)]
pub fn force_zero_depth() {
    use azos_arch::Interrupts;
    // Masked: a migration between the hart read and the stores would zero another hart's real section.
    let irq = azos_arch::ARCH.disable_all();
    force_zero_depth_masked();
    azos_arch::ARCH.restore(irq);
}

#[inline]
#[cfg_attr(feature = "lat-trace", track_caller)]
fn force_zero_depth_masked() {
    // percpu-hint: `force_zero_depth` masks around this
    if let Some(s) = this_slot() {
        #[cfg(feature = "lat-trace")]
        if s.depth.load(Ordering::Relaxed) != 0 {
            azos_arch::lat_hook::preempt_on(core::panic::Location::caller());
        }
        s.depth.store(0, Ordering::Relaxed);
        s.need_resched.store(false, Ordering::Relaxed);
    }
}

/// `(underflow, hart_out_of_range)`. Both must stay zero. Separate from `deferred`/`fired`, which are expected to grow.
pub fn audit_counters() -> (u32, u32) {
    (UNDERFLOW.load(Ordering::Relaxed), HART_OOR.load(Ordering::Relaxed))
}

pub fn deferred() -> u32 {
    DEFERRED.load(Ordering::Relaxed)
}

pub fn fired() -> u32 {
    FIRED.load(Ordering::Relaxed)
}
