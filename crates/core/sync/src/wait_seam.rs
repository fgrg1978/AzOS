// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Callers sit below the scheduler, so the seam is function pointers installed at boot, not a named dependency.
//! With nothing installed, [`block_until`] returns false, [`wake`] does nothing and [`current`] is 0.

azos_common::ro_hook! {
    static CURRENT: fn() -> u32;
}
azos_common::ro_hook! {
    static BLOCK_UNTIL: fn(u64) -> bool;
}
azos_common::ro_hook! {
    static BLOCK_UNTIL_KILLABLE: fn(u64) -> bool;
}
azos_common::ro_hook! {
    static WAKE: fn(u32);
}

/// What the scheduler offers to a sleeper and to its waker.
pub trait WaitSeam {
    /// The calling task's id, 0 when the caller is not a task. In an
    /// interrupt handler it is the interrupted task's id: a sleep from there
    /// is refused by [`block_until`](WaitSeam::block_until)'s interrupts-off
    /// check, not by the id. The one "my tid" word of every seam user.
    fn current() -> u32;
    /// Block the caller until a [`wake`](WaitSeam::wake) of its id or the
    /// absolute `deadline_ticks`; `true` at once when the deadline has
    /// passed. `false` (refused, nothing slept) where a task cannot block:
    /// before the scheduler, not a task, interrupts or preemption off. The
    /// caller then spins or polls.
    fn block_until(deadline_ticks: u64) -> bool;
    /// [`block_until`](WaitSeam::block_until) for a wait a kill may end: the
    /// same answers, and also `false` for a task with a forced stop pending.
    fn block_until_killable(deadline_ticks: u64) -> bool;
    /// Wake task `tid` if it is blocked on a timer; when it has not blocked
    /// yet, leave a stamp so its next block returns at once. Interrupt-safe.
    fn wake(tid: u32);
}

/// Install the kernel's seam, once at boot. Hosted builds replace it.
pub fn install<S: WaitSeam>() {
    CURRENT.set(S::current);
    WAKE.set(S::wake);
    BLOCK_UNTIL_KILLABLE.set(S::block_until_killable);
    // Last: a reader that sees a block sees every other function.
    BLOCK_UNTIL.set(S::block_until);
}

/// Has a seam been installed?
#[inline]
pub fn installed() -> bool {
    BLOCK_UNTIL.is_set()
}

/// The calling task's id, 0 when the caller is not a task or nothing is
/// installed; in an interrupt handler, the interrupted task's
/// ([`WaitSeam::current`]).
#[inline]
pub fn current() -> u32 {
    match CURRENT.get() {
        Some(f) => f(),
        None => 0,
    }
}

/// See [`WaitSeam::block_until`]; `false` when nothing is installed.
#[inline]
pub fn block_until(deadline_ticks: u64) -> bool {
    match BLOCK_UNTIL.get() {
        Some(f) => f(deadline_ticks),
        None => false,
    }
}

/// See [`WaitSeam::block_until_killable`]; `false` when nothing is installed.
#[inline]
pub fn block_until_killable(deadline_ticks: u64) -> bool {
    match BLOCK_UNTIL_KILLABLE.get() {
        Some(f) => f(deadline_ticks),
        None => false,
    }
}

/// See [`WaitSeam::wake`]; nothing when nothing is installed.
#[inline]
pub fn wake(tid: u32) {
    #[cfg(feature = "wait-seam-wake-canary")]
    return;
    #[cfg(not(feature = "wait-seam-wake-canary"))]
    if let Some(f) = WAKE.get() {
        f(tid);
    }
}

/// Forget the installed seam: host-test hygiene (hooks are process-wide
/// there). Hosted builds only.
#[cfg(not(any(target_os = "none", target_os = "azos")))]
pub fn clear_for_tests() {
    CURRENT.clear_for_tests();
    BLOCK_UNTIL.clear_for_tests();
    BLOCK_UNTIL_KILLABLE.clear_for_tests();
    WAKE.clear_for_tests();
}
