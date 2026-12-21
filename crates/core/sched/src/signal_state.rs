// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Per-task signal words. A slot has them only after the Linux personality
//! attaches them ([`attach`]). A signal for a native task is not posted here;
//! the caller maps it onto `task_stop`.
//!
//! A signal is posted from another task's syscall, from an exit (`SIGCHLD`),
//! or from the console interrupt (`^C`). The words are atomics: posting is a
//! `fetch_or`, a counter, and the same TID wake a stop uses. Only the sender
//! of a signal that becomes pending is stored under [`SENDER`], with
//! interrupts off. The task itself decides the handler, mask, and default
//! action at return to user mode.
//!
//! A slot with a posted signal, or a `rt_sigreturn` to apply, is counted in
//! [`super::return_work::WORK`]. Trap paths call out of line only when that
//! count is not zero, so a task with nothing pending pays one load and a
//! branch per return.
//!
//! The pending set and the mask belong to the thread. Dispositions belong to
//! the process (`CLONE_SIGHAND`), so [`set_current_ignored`] writes every
//! member. [`post_thread`] (`tkill` / `tgkill`) posts to that TID. [`post`]
//! (`kill`, `SIGCHLD`, console `^C`) posts to a member that does not block
//! the signal, the leader first, or the leader when every member blocks it
//! ([`deliver_to`]), and marks the bit [`PROC_PENDING`]. Linux keeps that
//! signal in a shared set. Here the chosen member holds it, and [`detach`]
//! posts it to the process again if that member exits first.

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use super::return_work::WORK;
use super::{idx_for_tid, current_slot, wake_task_by_tid, MAX_TASKS};
use crate::task::WaitReason;

/// These words belong to this TID. Zero means the slot has no signal state.
static TID: [AtomicU32; MAX_TASKS] = [const { AtomicU32::new(0) }; MAX_TASKS];
/// Signals posted and not yet taken. Bit `n - 1` is signal `n`.
static PENDING: [AtomicU64; MAX_TASKS] = [const { AtomicU64::new(0) }; MAX_TASKS];
/// Bits of [`PENDING`] posted by [`post`]. [`detach`] returns them to the process if this thread exits first.
static PROC_PENDING: [AtomicU64; MAX_TASKS] = [const { AtomicU64::new(0) }; MAX_TASKS];
/// The task's signal mask from `rt_sigprocmask`.
static BLOCKED: [AtomicU64; MAX_TASKS] = [const { AtomicU64::new(0) }; MAX_TASKS];
/// Discarded on arrival when the disposition is `SIG_IGN`, or `SIG_DFL`
/// where the default is to ignore. Never `SIGKILL`.
static IGNORED: [AtomicU64; MAX_TASKS] = [const { AtomicU64::new(0) }; MAX_TASKS];
/// Posters inside [`post_one`]'s window. [`quiesce`] waits for 0 before the slot is cleared or reused.
static POSTERS: [AtomicU32; MAX_TASKS] = [const { AtomicU32::new(0) }; MAX_TASKS];
/// The sender table has `LINUX_SIGINFO_SLOTS` entries with the Linux personality, and none otherwise.
const SENDER_SLOTS: usize = if azos_limits::PERSONALITY_LINUX { azos_limits::LINUX_SIGINFO_SLOTS } else { 0 };

/// First poster of each pending signal (`si_pid`, 0 for the kernel), as Linux
/// keeps the first siginfo. `sig[i] == 0` is a free entry.
#[derive(Clone, Copy)]
struct Senders {
    sig: [u8; SENDER_SLOTS],
    tid: [u32; SENDER_SLOTS],
}

impl Senders {
    const EMPTY: Senders = Senders { sig: [0; SENDER_SLOTS], tid: [0; SENDER_SLOTS] };

    /// Canary `signal-sender-per-slot-canary`: one cell for every signal, as the
    /// slot's single sender word was (host `later_post_keeps_other_senders`).
    fn one_cell() -> bool {
        cfg!(feature = "signal-sender-per-slot-canary")
    }

    fn full(&self) -> bool {
        !Self::one_cell() && self.sig.iter().all(|&s| s != 0)
    }

    /// Remember `sender` for newly pending `sig`; false when the table is full.
    fn record(&mut self, sig: u32, sender: u32) -> bool {
        let at = if Self::one_cell() { Some(0) } else { self.sig.iter().position(|&s| s == 0) };
        match at {
            Some(i) => {
                self.sig[i] = sig as u8;
                self.tid[i] = sender;
                true
            }
            None => false,
        }
    }

    /// The sender of `sig`, whose bit was just cleared: its entry goes; 0 with none.
    fn take(&mut self, sig: u32) -> u32 {
        if Self::one_cell() {
            return self.tid.first().copied().unwrap_or(0);
        }
        match self.sig.iter().position(|&s| s as u32 == sig) {
            Some(i) => {
                self.sig[i] = 0;
                self.tid[i]
            }
            None => 0,
        }
    }

    /// Forget the signals in `mask`.
    fn forget(&mut self, mask: u64) {
        for s in self.sig.iter_mut() {
            if *s != 0 && mask & bit(*s as u32) != 0 {
                *s = 0;
            }
        }
    }
}

/// Sender of each [`PENDING`] bit, written with that bit under the slot lock so a taker sees both.
static SENDER: [azos_sync::SpinLock<Senders>; MAX_TASKS] =
    [const { azos_sync::SpinLock::new(Senders::EMPTY) }; MAX_TASKS];

/// A `rt_sigreturn` waits to be applied at this slot's return to user mode.
static RESTORE: [AtomicU32; MAX_TASKS] = [const { AtomicU32::new(0) }; MAX_TASKS];
/// Where that `rt_sigreturn` found its frame (the user stack pointer).
static RESTORE_SP: [AtomicU64; MAX_TASKS] = [const { AtomicU64::new(0) }; MAX_TASKS];
/// `a0` or `x0` of a restartable call, valid while [`RESTART_SET`] is 1. Stored when the call returns `Interrupted`.
static RESTART: [AtomicU64; MAX_TASKS] = [const { AtomicU64::new(0) }; MAX_TASKS];
static RESTART_SET: [AtomicU32; MAX_TASKS] = [const { AtomicU32::new(0) }; MAX_TASKS];
/// Mask to restore after `rt_sigsuspend`, valid while [`SUSPENDED`] is 1.
/// Each task has its own, so two threads of one process can suspend at once.
static SUSPEND_SAVED: [AtomicU64; MAX_TASKS] = [const { AtomicU64::new(0) }; MAX_TASKS];
static SUSPENDED: [AtomicU32; MAX_TASKS] = [const { AtomicU32::new(0) }; MAX_TASKS];
/// Runtime canary `sigsuspend-shared`: every task keeps its saved mask in the
/// first slot's cell, as the per-process field did.
static CANARY_SUSPEND_SHARED: AtomicBool = AtomicBool::new(false);
/// Signals posted, and taken for delivery, since boot (diagnostics).
static POSTED: AtomicU32 = AtomicU32::new(0);
static DELIVERED: AtomicU32 = AtomicU32::new(0);

/// The slot holds 1 when a deliverable signal (pending and not blocked) is
/// counted in [`WORK`]. A blocked signal is not counted, so it does not
/// force the slow path until the task unblocks it ([`resync`]).
static COUNTED: [AtomicU32; MAX_TASKS] = [const { AtomicU32::new(0) }; MAX_TASKS];

/// Match slot `idx` in [`WORK`] to its deliverable set. The set is read
/// again after the [`COUNTED`] swap, so two racers leave the count matching
/// the last state either of them saw.
fn resync(idx: usize) {
    loop {
        let d = PENDING[idx].load(Ordering::Acquire) & !BLOCKED[idx].load(Ordering::Acquire) != 0;
        if d {
            if COUNTED[idx].swap(1, Ordering::AcqRel) == 0 {
                WORK.fetch_add(1, Ordering::AcqRel);
            }
        } else if COUNTED[idx].swap(0, Ordering::AcqRel) != 0 {
            WORK.fetch_sub(1, Ordering::AcqRel);
        }
        let now = PENDING[idx].load(Ordering::Acquire) & !BLOCKED[idx].load(Ordering::Acquire) != 0;
        if now == d {
            return;
        }
    }
}

const fn bit(sig: u32) -> u64 {
    if sig == 0 || sig > 64 { 0 } else { 1u64 << (sig - 1) }
}
const SIGKILL: u32 = 9;
const SIGRTMIN: u32 = 32;
const UNBLOCKABLE: u64 = bit(9) | bit(19);

fn slot_of(tid: u32) -> Option<usize> {
    let idx = idx_for_tid(tid)?;
    (TID[idx].load(Ordering::Acquire) == tid).then_some(idx)
}

/// Give live task `tid` signal state: mask `blocked`, discarded set
/// `ignored`, nothing pending. A fork child passes its parent's mask and
/// dispositions. A previous occupant's words are cleared.
pub fn attach(tid: u32, blocked: u64, ignored: u64) -> bool {
    let Some(idx) = idx_for_tid(tid) else { return false };
    detach_slot(idx);
    BLOCKED[idx].store(blocked & !UNBLOCKABLE, Ordering::Relaxed);
    IGNORED[idx].store(ignored & !bit(SIGKILL), Ordering::Relaxed);
    TID[idx].store(tid, Ordering::Release);
    true
}

/// Runtime canary `sig-stale-slot`: [`quiesce`] does not wait, so a post can
/// land on the slot's next task (ktest `signal_post_leaves_a_reused_slot_alone`).
static CANARY_NO_QUIESCE: AtomicBool = AtomicBool::new(false);

/// Arm the `sig-stale-slot` canary (boot only).
pub fn canary_no_quiesce() {
    CANARY_NO_QUIESCE.store(true, Ordering::Relaxed);
}

/// Wait out posters that saw slot `idx` before `TID` was stored 0. SeqCst
/// pairs that store with the check, and the poster increment with this load,
/// so a late post cannot hit the next occupant.
fn quiesce(idx: usize) {
    if CANARY_NO_QUIESCE.load(Ordering::Relaxed) {
        return;
    }
    while POSTERS[idx].load(Ordering::SeqCst) != 0 {
        core::hint::spin_loop();
    }
}

fn detach_slot(idx: usize) {
    SUSPENDED[idx].store(0, Ordering::Release);
    TID[idx].store(0, Ordering::SeqCst);
    quiesce(idx);
    PENDING[idx].store(0, Ordering::Release);
    SENDER[idx].lock_irqsave().forget(!0);
    PROC_PENDING[idx].store(0, Ordering::Release);
    resync(idx);
    if RESTORE[idx].swap(0, Ordering::AcqRel) != 0 {
        WORK.fetch_sub(1, Ordering::AcqRel);
    }
    RESTART_SET[idx].store(0, Ordering::Relaxed);
}

/// Exit clears the slot so a stale pending bit cannot hold every return on
/// the slow path. A process-directed signal still pending on a non-leader is
/// posted to the process again, unless the process is ending. Thread-directed
/// signals end with the thread. `TID` is cleared first and [`quiesce`]
/// finishes posters before the pending set is taken.
/// Runtime canary `sig-exit-drop`: [`detach`] drops a process-directed
/// signal with the thread instead of posting it to the process again (ktest
/// `signal_retarget_on_thread_detach`).
static CANARY_EXIT_DROP: AtomicBool = AtomicBool::new(false);

/// Arm the `sig-exit-drop` canary (boot only).
pub fn canary_exit_drop() {
    CANARY_EXIT_DROP.store(true, Ordering::Relaxed);
}

pub fn detach(tid: u32) {
    let Some(idx) = slot_of(tid) else { return };
    let lead = crate::group::lead_of_idx(idx);
    TID[idx].store(0, Ordering::SeqCst);
    quiesce(idx);
    let moved = PENDING[idx].swap(0, Ordering::SeqCst) & PROC_PENDING[idx].swap(0, Ordering::AcqRel);
    let mut senders = *SENDER[idx].lock_irqsave();
    detach_slot(idx);
    // Runtime canary `sig-exit-drop`: the signal is dropped with the thread.
    if moved == 0
        || lead == 0
        || lead == tid
        || crate::group::exiting(lead).is_some()
        || CANARY_EXIT_DROP.load(Ordering::Relaxed)
    {
        return;
    }
    let mut m = moved;
    while m != 0 {
        let sig = m.trailing_zeros() + 1;
        m &= m - 1;
        let _ = post(lead, sig, senders.take(sig));
    }
}

/// The result of posting one signal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Posted {
    /// No signal state: a native task, or none. The caller maps this onto the native ABI.
    NotLinux,
    /// Its disposition discards the signal.
    Discarded,
    /// Pending; it is delivered at the target's next return to user mode.
    Pending,
    /// `SIGKILL` ended the task on the forced-stop path (`128 + 9`).
    Killed,
    /// A new real-time signal was refused because the sender table is full (Linux `EAGAIN`).
    Overflow,
}

/// Who takes process-directed `sig`: the leader if it does not block it, else
/// the first member that does not, else the leader. `tid` itself when its
/// process has no other threads, and while no process has any.
pub fn deliver_to(tid: u32, sig: u32) -> u32 {
    // Gate canary only: the process's leader takes it, blocked or not.
    if !crate::group::any_groups() || cfg!(feature = "linux-sig-thread-canary") {
        return tid;
    }
    let lead = crate::group::proc_tid(tid);
    let b = bit(sig);
    let open = |t: u32| slot_of(t).is_some_and(|i| BLOCKED[i].load(Ordering::Acquire) & b == 0);
    if open(lead) {
        return lead;
    }
    let mut members = [0u32; crate::group::GROUP_THREADS_MAX as usize];
    let n = crate::group::members_of(lead, lead, &mut members).min(members.len());
    members[..n].iter().copied().find(|&t| open(t)).unwrap_or(lead)
}

/// Post process-directed `sig` (1..=64) from `sender` (0 is the kernel) to a
/// member of `tid`'s process that does not block it ([`deliver_to`]). A
/// syscall, an exit, or an interrupt may call it: the only lock is the slot's
/// sender lock, taken with interrupts off.
pub fn post(tid: u32, sig: u32, sender: u32) -> Posted {
    post_one(deliver_to(tid, sig), sig, sender, Some(tid))
}

/// Post `sig` to thread `tid` only (`tkill` / `tgkill`). If that thread blocks it, the signal stays pending there.
pub fn post_thread(tid: u32, sig: u32, sender: u32) -> Posted {
    post_one(tid, sig, sender, None)
}

/// Post `sig` to thread `tid`. `process` is the process it was aimed at
/// ([`post`]), or `None` when the post is thread-directed.
fn post_one(tid: u32, sig: u32, sender: u32, process: Option<u32>) -> Posted {
    post_one_between(tid, sig, sender, process, || {})
}

fn post_one_between(tid: u32, sig: u32, sender: u32, process: Option<u32>, between: impl FnOnce()) -> Posted {
    let Some(idx) = slot_of(tid) else { return Posted::NotLinux };
    let b = bit(sig);
    if b == 0 {
        return Posted::Discarded;
    }
    if sig == SIGKILL {
        // Without the personality no task is Linux (`slot_of` found none).
        #[cfg(feature = "personality-linux")]
        let reason = azos_linux_abi::stop::reason_of(SIGKILL as u64);
        #[cfg(not(feature = "personality-linux"))]
        let reason = super::StopReason::OPERATOR;
        return if super::task_stop(tid, true, reason) { Posted::Killed } else { Posted::NotLinux };
    }
    {
        // Preemption stays off: [`quiesce`] spins until this window closes, and that waiter may be this hart.
        let _cs = azos_sync::preempt::critical_section();
        POSTERS[idx].fetch_add(1, Ordering::SeqCst);
        if TID[idx].load(Ordering::SeqCst) != tid {
            POSTERS[idx].fetch_sub(1, Ordering::Release);
            // The thread ended after `slot_of`. A process-directed post is tried on another member.
            return match process {
                Some(p) if p != tid => post(p, sig, sender),
                _ => Posted::NotLinux,
            };
        }
        between();
        if IGNORED[idx].load(Ordering::Acquire) & b != 0 {
            POSTERS[idx].fetch_sub(1, Ordering::Release);
            return Posted::Discarded;
        }
        let mut senders = SENDER[idx].lock_irqsave();
        let fresh = PENDING[idx].load(Ordering::SeqCst) & b == 0;
        if fresh && sig >= SIGRTMIN && senders.full() {
            drop(senders);
            POSTERS[idx].fetch_sub(1, Ordering::Release);
            return Posted::Overflow;
        }
        if process.is_some() {
            PROC_PENDING[idx].fetch_or(b, Ordering::AcqRel);
        }
        if PENDING[idx].fetch_or(b, Ordering::SeqCst) & b == 0 {
            senders.record(sig, sender);
        }
        drop(senders);
        POSTERS[idx].fetch_sub(1, Ordering::Release);
    }
    resync(idx);
    POSTED.fetch_add(1, Ordering::Relaxed);
    if BLOCKED[idx].load(Ordering::Acquire) & b == 0 && tid != super::current_task_tid() {
        // Interruptible waits are `Timer` waits (console, pipe, sleep, child
        // exit) and are re-tested after the wake, as a stop request is.
        wake_task_by_tid(tid, &|r| matches!(r, WaitReason::Timer(_)));
    }
    Posted::Pending
}

/// ktest: [`post_thread`] with `between` run inside the window, after the
/// check that the slot is still `tid`'s and before its words are written.
#[cfg(feature = "ktest")]
pub fn ktest_post_thread_between(tid: u32, sig: u32, sender: u32, between: impl FnOnce()) -> Posted {
    post_one_between(tid, sig, sender, None, between)
}

/// ktest: is `sig` pending on `tid`'s slot (whoever holds it)?
#[cfg(feature = "ktest")]
pub fn ktest_pending_on(tid: u32, sig: u32) -> bool {
    idx_for_tid(tid).is_some_and(|i| PENDING[i].load(Ordering::Acquire) & bit(sig) != 0)
}

/// True when the current task has a pending signal its mask does not block.
/// Interruptible waits re-test this and return `Interrupted`.
pub fn current_deliverable() -> bool {
    let Some(idx) = current_slot() else { return false };
    PENDING[idx].load(Ordering::Acquire) & !BLOCKED[idx].load(Ordering::Relaxed) != 0
}

/// Take the lowest pending signal the current task does not block, as
/// `(signal, sender)`. The caller is that task, at return to user mode.
pub fn take_current() -> Option<(u32, u32)> {
    let idx = current_slot()?;
    let tid = super::TASKS[idx].tid();
    if TID[idx].load(Ordering::Acquire) != tid {
        return None;
    }
    let mut senders = SENDER[idx].lock_irqsave();
    loop {
        let p = PENDING[idx].load(Ordering::Acquire);
        let ready = p & !BLOCKED[idx].load(Ordering::Relaxed);
        if ready == 0 {
            return None;
        }
        let sig = ready.trailing_zeros() + 1;
        let b = bit(sig);
        if PENDING[idx].compare_exchange(p, p & !b, Ordering::AcqRel, Ordering::Acquire).is_ok() {
            let sender = senders.take(sig);
            drop(senders);
            PROC_PENDING[idx].fetch_and(!b, Ordering::AcqRel);
            resync(idx);
            DELIVERED.fetch_add(1, Ordering::Relaxed);
            return Some((sig, sender));
        }
    }
}

/// The current task's mask; `None` without signal state.
pub fn current_blocked() -> Option<u64> {
    let idx = current_slot()?;
    (TID[idx].load(Ordering::Acquire) != 0).then(|| BLOCKED[idx].load(Ordering::Relaxed))
}

/// The cell the current task's saved `rt_sigsuspend` mask lives in.
fn suspend_cell() -> Option<usize> {
    let idx = current_slot()?;
    Some(if CANARY_SUSPEND_SHARED.load(Ordering::Relaxed) { 0 } else { idx })
}

/// Remember `mask` as the current task's mask to put back after a suspend.
pub fn set_current_suspend_saved(mask: u64) {
    if let Some(i) = suspend_cell() {
        SUSPEND_SAVED[i].store(mask, Ordering::Relaxed);
        SUSPENDED[i].store(1, Ordering::Release);
    }
}

/// The mask [`set_current_suspend_saved`] stored, taken once. `None` when the task is not suspended.
pub fn take_current_suspend_saved() -> Option<u64> {
    let i = suspend_cell()?;
    (SUSPENDED[i].swap(0, Ordering::AcqRel) != 0).then(|| SUSPEND_SAVED[i].load(Ordering::Relaxed))
}

/// Arm the `sigsuspend-shared` canary (boot only).
pub fn canary_suspend_shared() {
    CANARY_SUSPEND_SHARED.store(true, Ordering::Relaxed);
}

/// Set the current task's mask. `SIGKILL` and `SIGSTOP` stay unblocked. A
/// signal this unblocks is counted in [`WORK`] and delivered on this return.
pub fn set_current_blocked(mask: u64) {
    if let Some(idx) = current_slot() {
        BLOCKED[idx].store(mask & !UNBLOCKABLE, Ordering::Release);
        resync(idx);
    }
}

/// Pending set of live task `tid`, or 0 without signal state (ktest hook).
#[cfg(feature = "ktest")]
pub fn pending_of(tid: u32) -> u64 {
    slot_of(tid).map_or(0, |idx| PENDING[idx].load(Ordering::Acquire))
}

/// The current task's pending set (`rt_sigpending`).
pub fn current_pending() -> u64 {
    current_slot().map_or(0, |idx| PENDING[idx].load(Ordering::Acquire))
}

/// Set the discarded set of the current task and every other thread of its
/// process. A signal that is now discarded is dropped, as Linux drops it when
/// `SIG_IGN` is set.
pub fn set_current_ignored(ignored: u64) {
    let Some(idx) = current_slot() else { return };
    let ign = ignored & !bit(SIGKILL);
    let set = |i: usize| {
        IGNORED[i].store(ign, Ordering::Release);
        PENDING[i].fetch_and(!ign, Ordering::AcqRel);
        PROC_PENDING[i].fetch_and(!ign, Ordering::AcqRel);
        SENDER[i].lock_irqsave().forget(ign);
        resync(i);
    };
    set(idx);
    let lead = crate::group::lead_of_idx(idx);
    if lead != 0 {
        let me = super::current_task_tid();
        let mut members = [0u32; crate::group::GROUP_THREADS_MAX as usize];
        let n = crate::group::members_of(lead, me, &mut members).min(members.len());
        for &t in &members[..n] {
            if let Some(i) = slot_of(t) {
                set(i);
            }
        }
    }
}

/// The signal ending this task (default action, forced stop, fault, or
/// seccomp kill), or 0 for an exit. Cleared when the slot is filled again
/// ([`clear_slot_signalled`]).
static SIGNALLED: [AtomicU32; MAX_TASKS] = [const { AtomicU32::new(0) }; MAX_TASKS];

/// Record that the current task is ending by signal `sig`. A group member
/// marks its leader too. The first mark wins, and the leader's exit carries
/// the process's end.
pub fn mark_current_signalled(sig: u32) {
    if !azos_limits::PERSONALITY_LINUX {
        return;
    }
    let Some(idx) = current_slot() else { return };
    let _ = SIGNALLED[idx].compare_exchange(0, sig, Ordering::AcqRel, Ordering::Acquire);
    let lead = crate::group::lead_of_idx(idx);
    if lead != 0 {
        if let Some(l) = idx_for_tid(lead) {
            let _ = SIGNALLED[l].compare_exchange(0, sig, Ordering::AcqRel, Ordering::Acquire);
        }
    }
}

/// Clear the ending signal when slot `idx` is filled with a new task.
pub(crate) fn clear_slot_signalled(idx: usize) {
    if idx < MAX_TASKS {
        SIGNALLED[idx].store(0, Ordering::Relaxed);
    }
}

/// `(child, signal)` for a Linux parent's `wait4`. The oldest of 32 entries
/// is overwritten. TIDs are never reused, so a stale entry names no other child.
static KILLED: azos_sync::SpinLock<[(u32, u32); 32]> = azos_sync::SpinLock::new([(0, 0); 32]);
static KILLED_NEXT: AtomicU32 = AtomicU32::new(0);

/// If `child` in slot `idx` ended by a signal and `parent` is a Linux task,
/// remember that signal for the parent's `wait4`.
pub(crate) fn note_child_end(idx: usize, child: u32, parent: u32) {
    if idx >= MAX_TASKS {
        return;
    }
    let sig = SIGNALLED[idx].swap(0, Ordering::AcqRel);
    if sig == 0 || slot_of(parent).is_none() {
        return;
    }
    let i = KILLED_NEXT.fetch_add(1, Ordering::Relaxed) as usize % 32;
    KILLED.lock()[i] = (child, sig);
}

/// The signal `child` ended by, taken once, if it ended by a signal.
pub fn take_killed(child: u32) -> Option<u32> {
    if child == 0 {
        return None;
    }
    let mut k = KILLED.lock();
    let e = k.iter_mut().find(|e| e.0 == child)?;
    let sig = e.1;
    *e = (0, 0);
    Some(sig)
}

/// `rt_sigreturn` found its frame at `sp`. Count it so this return takes the slow path and reads the frame.
pub fn set_current_restore(sp: u64) {
    if let Some(idx) = current_slot() {
        RESTORE_SP[idx].store(sp, Ordering::Relaxed);
        if RESTORE[idx].swap(1, Ordering::AcqRel) == 0 {
            WORK.fetch_add(1, Ordering::AcqRel);
        }
    }
}

/// Take the current task's pending sigreturn, if any: its frame's address.
pub fn take_current_restore() -> Option<u64> {
    let idx = current_slot()?;
    if RESTORE[idx].swap(0, Ordering::AcqRel) != 0 {
        WORK.fetch_sub(1, Ordering::AcqRel);
        return Some(RESTORE_SP[idx].load(Ordering::Relaxed));
    }
    None
}

/// Remember `a0` of the current task's interrupted restartable call.
pub fn set_current_restart(a0: u64) {
    if let Some(idx) = current_slot() {
        RESTART[idx].store(a0, Ordering::Relaxed);
        RESTART_SET[idx].store(1, Ordering::Release);
    }
}

/// The interrupted call's first argument, if one was stored since the last take.
pub fn take_current_restart() -> Option<u64> {
    let idx = current_slot()?;
    if RESTART_SET[idx].swap(0, Ordering::AcqRel) != 0 {
        return Some(RESTART[idx].load(Ordering::Relaxed));
    }
    None
}

/// How many signals have been posted and delivered since boot, machine-wide.
pub fn counts() -> (u32, u32) {
    (POSTED.load(Ordering::Relaxed), DELIVERED.load(Ordering::Relaxed))
}

/// A non-leader exec moves the leader's signal words from `from` to `to` with
/// the TID. Process-pending signals and the ignored set move. `to` keeps its
/// own mask and pending signals, and `from` keeps nothing.
pub(crate) fn hand_over(from: usize, to: usize) {
    if from >= MAX_TASKS || to >= MAX_TASKS {
        return;
    }
    let (ft, tt) = (TID[from].load(Ordering::Acquire), TID[to].load(Ordering::Acquire));
    TID[to].store(ft, Ordering::Release);
    TID[from].store(tt, Ordering::Release);
    // Canary `exec-sig-handover-canary` (gate rows `linux: exec-sig
    // handover canary`): the leader's pending set is dropped, not handed over.
    let moved = PENDING[from].swap(0, Ordering::AcqRel);
    let moved_proc = PROC_PENDING[from].swap(0, Ordering::AcqRel);
    if !cfg!(feature = "exec-sig-handover-canary") {
        let mut from_senders = *SENDER[from].lock_irqsave();
        SENDER[from].lock_irqsave().forget(!0);
        let mut to_senders = SENDER[to].lock_irqsave();
        PROC_PENDING[to].fetch_or(moved_proc & moved, Ordering::AcqRel);
        let mut m = moved;
        while m != 0 {
            let sig = m.trailing_zeros() + 1;
            m &= m - 1;
            if PENDING[to].fetch_or(bit(sig), Ordering::AcqRel) & bit(sig) == 0 {
                to_senders.record(sig, from_senders.take(sig));
            }
        }
    }
    IGNORED[to].store(IGNORED[from].load(Ordering::Acquire), Ordering::Release);
    resync(from);
    resync(to);
}
