// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The idle wait of a CPU, and the wake that ends it with a store instead of an interrupt.

use super::*;
use crate::idle_word::{IdleWord, WATCHING};
use azos_arch::{Cpu as _, SpinWait as _};

static WORDS: [IdleWord; MAX_CPUS] = [const { IdleWord::new() }; MAX_CPUS];

static CANARY_WORD_IGNORED: AtomicBool = AtomicBool::new(false);

/// Arm the `idle-word-ignored` runtime canary (boot only): a waker never uses the word and always rings.
pub fn canary_idle_word_ignored() {
    CANARY_WORD_IGNORED.store(true, Ordering::Relaxed);
}

#[cfg(feature = "ktest")]
static KTEST_POLL_US: AtomicU32 = AtomicU32::new(0);

/// Ktest: how long an idle CPU polls its word before it sleeps, in place of `SCHED_IDLE_POLL_US`.
#[cfg(feature = "ktest")]
pub fn ktest_idle_poll_us(us: u32) {
    KTEST_POLL_US.store(us, Ordering::Relaxed);
}

#[inline(always)]
fn poll_us() -> u64 {
    #[cfg(feature = "ktest")]
    if let us @ 1.. = KTEST_POLL_US.load(Ordering::Relaxed) {
        return us as u64;
    }
    azos_limits::SCHED_IDLE_POLL_US as u64
}

/// Waker, on another CPU and after its enqueue or push: does a store wake `cpu`?
#[inline]
pub(super) fn woken_by_word(cpu: usize) -> bool {
    !(azos_limits::CANARY_RUNTIME && CANARY_WORD_IGNORED.load(Ordering::Relaxed)) && WORDS[cpu].ask()
}

/// Own hart, interrupts masked, before the pick of any pass: an interrupt may have ended the wait and be about to run a task, and from
/// here a waker must ring.
#[inline(always)]
pub(super) fn leave_idle(cpu: usize) {
    if WORDS[cpu].is_watched() {
        stop_watching(cpu);
    }
}

/// Own hart: take the word back. Whether somebody asked, in which case this does what the doorbell would have done.
fn stop_watching(cpu: usize) -> bool {
    let asked = WORDS[cpu].leave();
    if asked {
        // Pairs with the fence of `defer_remote_wake`: a second waker that read `ASKED` rang nothing, and its push must be in the list
        // this reads. The swap alone lets the read of the list go first (aarch64 `ldaxr`/`stlxr`).
        core::sync::atomic::fence(Ordering::SeqCst);
        drain_remote_wakes();
    }
    asked
}

/// The idle task's wait in idle state `depth`. Returns the microseconds spent, as `Cpu::cpu_idle` does.
/// A state that stores to memory cannot end (a firmware suspend) is entered with the word at rest, so its wakers ring.
pub fn idle_enter(depth: u8) -> u64 {
    // percpu-hint: the idle task is pinned to its CPU
    let cpu = current_cpu_id();
    let arch = &azos_arch::ARCH;
    let polled = poll_us();
    if polled != 0 {
        let (word, t0) = (&WORDS[cpu], azos_time::now());
        let span = azos_time::TIMER_FREQ * polled / 1_000_000;
        word.watch();
        while word.word().load(Ordering::Relaxed) == WATCHING && azos_time::now().wrapping_sub(t0) < span {
            arch.cpu_relax();
        }
        if stop_watching(cpu) {
            return azos_time::now().wrapping_sub(t0) * 1_000_000 / azos_time::TIMER_FREQ;
        }
    }
    let word = &WORDS[cpu];
    if !azos_limits::SCHED_IDLE_MONITOR_WAIT || !word.sleeps() || !arch.idle_watches(depth) {
        return arch.cpu_idle(depth);
    }
    word.watch();
    let us = arch.cpu_idle_on(depth, word.word(), WATCHING);
    word.note(us, stop_watching(cpu));
    us
}
