// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! An exec from a process with threads: every other thread ends, and the process goes on in its leader's slot.
//!
//! A thread that is not the leader does not become the process. It gives the new image to the leader and ends, and the
//! leader enters the image in its place (`exec_turn`). So the TID, and what the kernel keeps by the TID or by its slot, stay
//! where they are. Only what the image keeps of the thread that execs is copied ([`carry`]).

extern crate alloc;

use alloc::boxed::Box;
use alloc::vec::Vec;

use azos_abi::ushell::StopReason;
use azos_arch::ArchPlatform;

use super::*;
use crate::task::WaitReason;

/// A new image that every check has passed.
pub trait ExecImage: Send {
    /// In the process's leader, its only thread by now: the old image goes and this one is published
    /// (`process::exec_commit`). `ended`: the threads the exec ended. `Err`: the image may not run, and the process ends with this code.
    fn enter(self, ended: u32) -> Result<(), i32>;
    /// The exec will not run.
    fn abort(self);
}

/// An image on its way to the leader.
pub(crate) trait Handed: Send {
    fn enter(self: Box<Self>, ended: u32) -> Result<(), i32>;
    fn abort(self: Box<Self>);
}

impl<I: ExecImage> Handed for [I; 1] {
    fn enter(self: Box<Self>, ended: u32) -> Result<(), i32> {
        let [image] = *self;
        image.enter(ended)
    }
    fn abort(self: Box<Self>) {
        let [image] = *self;
        image.abort();
    }
}

/// `image` in memory that can be refused: `Box::new` ends the kernel when the heap is full.
fn boxed<I: ExecImage + 'static>(image: I) -> Option<Box<dyn Handed>> {
    let mut v = Vec::new();
    if v.try_reserve_exact(1).is_err() {
        image.abort();
        return None;
    }
    v.push(image);
    let one: Box<[I; 1]> = v.into_boxed_slice().try_into().ok()?;
    Some(one)
}

/// The image is published and may not run: its process ends without an instruction of it, on the new root.
fn end_entered(code: i32) -> ! {
    let _ = crate::process::take_current_task_exec_ctx();
    task_exit_with_code(code)
}

fn enter_or_end<I: ExecImage>(image: I, ended: u32) {
    if let Err(code) = image.enter(ended) {
        end_entered(code)
    }
}

/// Why [`exec_enter`] refused. The image was given back.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ExecError {
    /// The process is ending (`exit_group`, a fault, a forced stop), or
    /// another of its threads is already exec'ing.
    Ending,
    NoMemory,
}

/// The current task's process runs `image` instead: POSIX's "all other threads are terminated" (Linux `de_thread`), then
/// the image. An exec that fails before this leaves every thread running.
///
/// Every other thread is stopped and waited for: each ends only itself (`group::begin_exit` refuses while the group is
/// exec'ing), on the old image, and leaves the shared root before the image replaces it.
///
/// `Ok`: the image is entered and the caller's return to user mode starts it. A caller that is not the leader does not come
/// back: its frames must own nothing.
///
/// The wait has no deadline: every thread that ends wakes the one that execs (`group::member_gone`), and so do a stop of it and
/// the leader that lets it go. A wake before it sleeps is kept in its state word.
pub fn exec_enter<I: ExecImage + 'static>(image: I) -> Result<(), ExecError> {
    let (idx, lead) = current_slot().map_or((usize::MAX, 0), |i| (i, crate::group::lead_of_idx(i)));
    // Gate canary: the other threads keep running across the exec.
    if lead == 0 || cfg!(feature = "exec-no-dethread-canary") {
        enter_or_end(image, 0);
        return Ok(());
    }
    let me = TASKS[idx].tid();
    if lead != me {
        let image = boxed(image).ok_or(ExecError::NoMemory)?;
        return hand_over(idx, lead, me, image);
    }
    if !crate::group::begin_exec(lead, me) {
        image.abort();
        return Err(ExecError::Ending);
    }
    let ended = crate::group::live_members(lead).saturating_sub(1);
    stop_others(lead, me);
    while crate::group::live_members(lead) > 1 {
        // The caller itself is being stopped: its exec must not run.
        if current_forced_exit().is_some() {
            let _ = crate::group::abandon_exec(lead, me);
            image.abort();
            return Err(ExecError::Ending);
        }
        wq_block_current();
    }
    enter_or_end(image, ended);
    Ok(())
}

/// [`exec_enter`] by thread `me`, in slot `idx`, that is not the leader: it ends when the leader has all it needs of it.
fn hand_over(idx: usize, lead: u32, me: u32, image: Box<dyn Handed>) -> Result<(), ExecError> {
    // Gate canary: a thread that is not the leader is refused.
    if cfg!(feature = "exec-no-pid-swap-canary") || !crate::group::begin_exec(lead, me) {
        image.abort();
        return Err(ExecError::Ending);
    }
    let ended = crate::group::live_members(lead).saturating_sub(1);
    let mut image = Some((image, ended));
    stop_others(lead, me);
    loop {
        if current_forced_exit().is_some() {
            // Once the leader has claimed the image, it runs, and the stop goes with it ([`carry`]).
            if let Some(back) = crate::group::abandon_exec(lead, me) {
                if let Some((image, _)) = back.or(image) {
                    image.abort();
                }
                return Err(ExecError::Ending);
            }
        }
        if crate::group::live_members(lead) <= 2 {
            if let Some(i) = image.take() {
                image = crate::group::offer_image(lead, me, i).err();
                wake_task_by_tid(lead, &|r| matches!(r, WaitReason::Timer(_)));
            }
            if crate::group::thread_released(lead, me) {
                // SAFETY: the current task, a member that is not the leader, whose frames own nothing.
                unsafe { member_exit(idx, me, lead, 0) }
            }
        }
        wq_block_current();
    }
}

/// Stops the other threads of `me`'s process, once each. Called with the exec under way, so the list is complete: a thread
/// created since is stopped by its creator (`group::join`).
fn stop_others(lead: u32, me: u32) {
    for tid in crate::group::group_tids(lead) {
        if tid != 0 && tid != me {
            stop_thread(tid);
        }
    }
}

fn stop_thread(tid: u32) {
    let Some(idx) = idx_for_tid(tid) else { return };
    if record_stop(idx, tid, stop_policy::Stop { force: true, reason: StopReason::SHUTDOWN }, false) {
        wake_stopped(tid, true);
    }
}

/// The leader `lead`, in slot `idx`, on its way out with one other thread left: if that thread offers a new image, take
/// what the image keeps of it and let it end.
pub(super) fn claim_from_thread(idx: usize, lead: u32) {
    let Some(by) = crate::group::claim_image(lead) else { return };
    if let Some(from) = idx_for_tid(by) {
        carry(from, by, idx, lead);
    }
    crate::group::release_thread(lead);
    wq_wake_by_tid(by);
}

/// The leader is its process's last thread: if the exec left it a new image, it enters that and does not end.
pub(super) fn enter_if_handed(idx: usize, lead: u32) {
    if !crate::group::holds_image(lead) {
        return;
    }
    // Its old code had ended (`group_exit`). The new one locks as any does.
    classes::owns_pi_futexes_again(idx);
    let top = task_stack_top(TASKS[idx].stack_idx);
    // SAFETY: the current task's own stack. The exit path holds no lock and owns nothing: it was not going to return.
    unsafe { azos_arch::ARCH.restart_stack(top, enter_handed) }
}

extern "C" fn enter_handed() -> ! {
    if let Some((image, ended)) = current_slot().and_then(|idx| crate::group::take_image(TASKS[idx].tid(), idx)) {
        if let Err(code) = image.enter(ended) {
            end_entered(code)
        }
        // A stop asked of the exec'ing thread came with the image, and no return to user mode looks at it before this one.
        exit_if_forced();
        if let Some(ctx) = crate::process::take_current_task_exec_ctx() {
            // SAFETY: the context the image just published, its root installed.
            unsafe { crate::process::sret_to_user(ctx.entry as usize, ctx.user_sp as usize, ctx.satp as usize, ctx.seed_word) }
        }
    }
    task_exit_with_code(-1)
}

/// What the new image keeps of the thread `by` in slot `from`, which execs and only waits now, for the leader `lead` in slot
/// `idx`, which runs it: as Linux, the thread's filter, signal mask, signals sent to it alone, class, priority and pinned
/// CPU; and who it acted as and what it had read. A stop somebody asked of either holds for the image; the exec's own stop
/// of the leader ends here. tools/lint/areas/sched/slot_tables.tsv says it for every per-slot table.
fn carry(from: usize, by: u32, idx: usize, lead: u32) {
    TASKS.carry_filter(from, idx);
    {
        use crate::donation::DonationCell;
        let (first, second) = (TaskDonation::new(from.min(idx), 0), TaskDonation::new(from.max(idx), 0));
        first.lock();
        second.lock();
        let asked = stop_policy::asked_carry(&ASKED_STOP[idx], lead, &ASKED_STOP[from], by);
        STOP_TID[idx].store(0, Ordering::Release);
        stop_policy::forced_clear(&FORCED_ACCT[idx], &FORCED_PENDING);
        if let Some(stop) = asked {
            stop_policy::asked_add(&ASKED_STOP[idx], lead, stop);
            record_stop_locked(idx, lead, stop);
        }
        second.unlock();
        first.unlock();
    }
    crate::task_hooks::carried(from, idx);
    #[cfg(feature = "personality-linux")]
    signal::carry(from, idx);
    // A reservation is not carried: the admission of the task that holds it. The leader keeps its own.
    if crate::rt::task_reservation(from).is_none() && crate::rt::task_reservation(idx).is_none() {
        let (prio, class) = (TASKS[from].base_priority.load(Ordering::Relaxed), TASKS[from].sched_class_raw);
        if TASKS[idx].affinity() != TASKS[from].affinity() {
            set_task_cpu_affinity(lead, TASKS[from].affinity());
        }
        if (prio, class) != current_sched_params() {
            let _ = set_current_sched_params(prio, class);
        }
    }
}
