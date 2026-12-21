// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A handler only raises [`Resched::request`]. It runs on the interrupt stack, and `schedule()` would save `sp`.
//! [`resched_exit`] spends the flag from entry asm once `sp` is the interrupted task's own stack.

use core::sync::atomic::{AtomicBool, Ordering};
#[cfg(all(feature = "ktest", feature = "chaos"))]
use core::sync::atomic::AtomicU64;

use super::fault::fatal_note;
use azos_arch_api::Frame;
use azos_syscall_api::services::{FaultServices, IrqServices};

pub struct Resched<const N: usize> {
    live: AtomicBool,
    need: [AtomicBool; N],
}

impl<const N: usize> Resched<N> {
    pub const fn new() -> Self {
        Self { live: AtomicBool::new(false), need: [const { AtomicBool::new(false) }; N] }
    }

    /// `Release` pairs with the exit's `AcqRel` swap. The store can be an IPI on another CPU.
    #[inline]
    pub fn request(&self, cpu: usize) {
        if let Some(slot) = self.need.get(cpu) {
            slot.store(true, Ordering::Release);
        }
    }

    #[inline]
    fn take(&self, cpu: usize) -> bool {
        let Some(slot) = self.need.get(cpu) else { return false };
        slot.swap(false, Ordering::AcqRel)
    }

    /// `Release`, once, before the boot CPU enters the scheduler. Until then [`resched_exit`] leaves a raised flag raised.
    /// Early boot unmasks IPIs before a task exists, so `schedule()` must not run yet.
    pub fn set_live(&self) {
        self.live.store(true, Ordering::Release);
    }

    #[inline]
    pub fn is_live(&self) -> bool {
        self.live.load(Ordering::Acquire)
    }
}

impl<const N: usize> Default for Resched<N> {
    fn default() -> Self {
        Self::new()
    }
}

/// QSBR boundary (leaves idle's extended quiescent state) and ISR depth. A same-hart fast-IPC deadlock is detected from the depth, not masked, to keep interrupt latency down.
/// Out of line so the syscall path's frame does not grow with the guard's registers.
#[inline(never)]
pub fn arm<S: IrqServices<F>, F: Frame>(frame: &mut F, body: impl FnOnce(&mut F)) {
    let _guard = S::arm_guard(frame.came_from_user());
    let cpu = <S as IrqServices<F>>::cpu();
    S::isr_enter(cpu);
    body(frame);
    S::isr_exit(cpu);
}

/// Timer interrupts taken since boot. The ktest `chaos_timer_wake_late_is_not_a_storm` reads this.
#[cfg(all(feature = "ktest", feature = "chaos"))]
static TICKS_TAKEN: [AtomicU64; azos_limits::NR_CPUS] = [const { AtomicU64::new(0) }; azos_limits::NR_CPUS];

#[cfg(all(feature = "ktest", feature = "chaos"))]
pub fn ticks_taken(cpu: usize) -> u64 {
    TICKS_TAKEN.get(cpu).map_or(0, |t| t.load(Ordering::Relaxed))
}

/// Runs after the ISA re-arms the timer. A one-shot wake has no second chance, so the tick consumes a stamp left on a parked task.
/// `ticks` is the vDSO counter (`None` uses the watchdog's). `uptime_ms` is `None` while the clock cannot say.
#[inline]
pub fn tick_work<S: IrqServices<F>, F: Frame>(now: u64, ticks: Option<u64>, uptime_ms: Option<u64>) {
    #[cfg(all(feature = "ktest", feature = "chaos"))]
    if let Some(t) = TICKS_TAKEN.get(<S as IrqServices<F>>::cpu()) {
        t.fetch_add(1, Ordering::Relaxed);
    }
    let wd = S::watchdog_tick();
    S::hung_tick(now);
    S::vdso_tick(ticks.unwrap_or(wd), uptime_ms, now);
    // `now` is 0 until this CPU's timer is armed: nothing can have expired.
    if now != 0 {
        S::wake_expired(now);
    }
    S::reap_stamped();
}

/// Entry asm calls this after the arm, with `sp` on the interrupted task's stack. Never from the syscall path or a nested interrupt.
/// Task work runs again after each `schedule()` so a stop or signal is honoured before user mode, not a tick later or never on a tickless CPU. `cpu` is reread: the task may return on another CPU, and spending the old flag would take that CPU's reschedule.
pub fn resched_exit<S: IrqServices<F> + FaultServices<F>, F: Frame, const N: usize>(r: &Resched<N>, frame: &mut F) {
    let mut cpu = <S as IrqServices<F>>::cpu();
    if !S::irq_stack_intact(cpu) {
        // Same ending as a kernel page fault: stop before driving on a corrupted stack.
        fatal_note::<S, F>(format_args!("[FATAL] Interrupt stack of cpu {} overflowed its slot", cpu));
    }
    if !r.is_live() {
        return;
    }
    let user = frame.came_from_user();
    // Lockdep: no lock held on return to user mode, including after the switch below.
    let _guard = S::exit_guard(user);
    loop {
        if user {
            S::user_return_work(frame);
        }
        if !r.take(cpu) {
            break;
        }
        S::schedule();
        cpu = <S as IrqServices<F>>::cpu();
    }
}
