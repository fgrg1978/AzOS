// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A kernel task that makes the calls a kernel component has for a ring-3
//! server, so that a client waits for the answer with a timer.
//!
//! The kernel's endpoint call (`azos_syscall::kcall`) waits for the server for
//! as long as it takes, and the component's callers are tasks on their own
//! syscall paths. The task owns the server's capabilities (the component's
//! `run` makes the call from its table), makes one call at a time, and a
//! client waits for it for at most the budget it names: a server that is alive
//! and not answering costs a client that budget, never more. The slot's rules
//! (`azos_devif::call_slot`) are checked on the host.
//!
//! A client that is more urgent than the task lends it its priority while it
//! waits, and takes it back however it leaves.

use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use azos_abi::ipc_msg::MsgDesc;
use azos_devif::call_slot::{carried_deadline_ns, deadline_in, park_reason, CallSlot, Caps, Poll};
use azos_devif::{IdlError, IdlResult};
use azos_sched::{BlockOutcome, WaitReason};
use azos_sync::SpinLock;
use azos_syscall::kcall;

/// `SHARE`: a request equal to the one under way joins it. `LENDS`: an answer
/// carries a capability the caller keeps. Not both (`azos_devif::call_slot::composes`).
pub(crate) struct CallTask<const W: usize, const SHARE: bool, const LENDS: bool> {
    name: &'static str,
    /// Makes one call (to the node it names, or the server's directory) in the
    /// task's own table, and closes any capability the answer carries beyond
    /// what the caller keeps.
    run: fn(Option<u32>, &mut MsgDesc) -> IdlResult,
    /// Gives back capability `handle` of task `tid`'s table (the call task's):
    /// callable from any task, never waiting for the call task.
    close: fn(u32, u32),
    slot: SpinLock<CallSlot<W, SHARE, LENDS>>,
    started: AtomicBool,
    tid: AtomicU32,
}

/// The call's own deadline, which its wait ends at (`azos_syscall::kcall`), as
/// the error a client that waits past it gets.
fn deadline_error(e: IdlError) -> IdlError {
    match e {
        IdlError::Transport(c) if c as i64 == azos_abi::error::Status::Deadline.to_syscall_ret() => IdlError::DeadlineExpired,
        e => e,
    }
}

fn wake(tid: u32, deadline: u64) {
    if tid != 0 {
        let _ = azos_sched::scheduler::wake_task_by_tid(tid, &|r| matches!(r, WaitReason::Timer(d) if *d == deadline));
    }
}

impl<const W: usize, const SHARE: bool, const LENDS: bool> CallTask<W, SHARE, LENDS> {
    pub(crate) const fn new(
        name: &'static str,
        run: fn(Option<u32>, &mut MsgDesc) -> IdlResult,
        close: fn(u32, u32),
    ) -> Self {
        Self {
            name,
            run,
            close,
            slot: SpinLock::new(CallSlot::new()),
            started: AtomicBool::new(false),
            tid: AtomicU32::new(0),
        }
    }

    /// Start the task, once, from a kernel context.
    pub(crate) fn start(&'static self) {
        if !self.started.swap(true, Ordering::AcqRel) {
            azos_sched::task_create_affinity(self.name, Self::task, self as *const Self as usize, azos_sched::DEFAULT_PRIORITY, -1);
        }
    }

    /// The task's TID, 0 before it ran.
    pub(crate) fn tid(&self) -> u32 {
        self.tid.load(Ordering::Acquire)
    }

    fn kick(&self) {
        wake(self.tid(), park_reason(azos_drv_sys::timebase::now()));
    }

    fn task(arg: usize) {
        // SAFETY: `start` passes a `&'static Self`.
        let this = unsafe { &*(arg as *const Self) };
        this.tid.store(azos_sched::current_task_tid(), Ordering::Release);
        loop {
            let job = this.slot.lock().take();
            let Some(job) = job else {
                let _ = azos_sched::task_block_outcome(WaitReason::Timer(park_reason(azos_drv_sys::timebase::now())));
                continue;
            };
            let mut msg = job.msg;
            msg.deadline = carried_deadline_ns(msg.deadline, job.until, azos_drv_sys::timebase::freq());
            let res = (this.run)(job.node, &mut msg).map_err(deadline_error);
            let woken = this.slot.lock().finish(job.seq, &msg, res);
            let me = azos_sched::current_task_tid();
            for &h in woken.close.as_slice() {
                (this.close)(me, h);
            }
            for &(tid, deadline) in &woken.waiters {
                wake(tid, deadline);
            }
        }
    }

    /// The request in `*msg` to `node` (`None`: the server's directory)
    /// through the task, answered within `reply_ms` or not at all
    /// (`IdlError::DeadlineExpired`). Blocks the caller: never from an
    /// interrupt handler or with a lock held.
    pub(crate) fn call(&self, node: Option<u32>, msg: &mut MsgDesc, reply_ms: u64) -> IdlResult {
        const BUSY: IdlError = azos_devif::call_slot::BUSY;
        // Refused where the caller may not block, before anything is posted,
        // as `kcall::call` refuses (counted, `Busy`).
        kcall::admit_blocking().map_err(|e| IdlError::Transport(e as isize))?;
        if !self.started.load(Ordering::Acquire) {
            return Err(IdlError::Transport(-1));
        }
        let me = azos_sched::current_task_tid();
        let deadline = deadline_in(azos_drv_sys::timebase::now(), azos_drv_sys::timebase::freq(), reply_ms);
        let posted = self.slot.lock().post(me, deadline, node, msg)?;
        let _lent = Lent::to(self.tid(), me);
        if posted.wake {
            self.kick();
        }
        loop {
            let (polled, unread) = self.slot.lock().poll(posted.waiter, azos_drv_sys::timebase::now());
            self.give_back(unread);
            match polled {
                Poll::Answer(m, res) => {
                    *msg = m;
                    return res;
                }
                Poll::Expired => return Err(IdlError::DeadlineExpired),
                Poll::Pending => {}
            }
            if azos_sched::task_block_killable(WaitReason::Timer(deadline)) == BlockOutcome::Refused {
                let unread = self.slot.lock().leave(posted.waiter);
                self.give_back(unread);
                return Err(BUSY);
            }
        }
    }

    /// Closes, in the call task's table, what an answer left that nobody kept.
    fn give_back(&self, caps: Caps) {
        for &h in caps.as_slice() {
            (self.close)(self.tid(), h);
        }
    }

    /// A capability of the task's table the caller is done with, closed at
    /// once whatever the task is doing; `false`: the task never ran, so it
    /// holds none.
    #[cfg(feature = "fs-ext4-ring3")]
    pub(crate) fn close(&self, handle: u32) -> bool {
        let task = self.tid();
        if task != 0 {
            (self.close)(task, handle);
        }
        task != 0
    }
}

/// A client's priority lent to the task (`azos_sched::boost_ready_task`,
/// counted: the task's base priority comes back when the last lender leaves).
/// Only a client more urgent than the task's own lends. Runtime canary
/// `call-no-lend`: nobody lends.
struct Lent(u32, u32);

impl Lent {
    fn to(task: u32, client: u32) -> Option<Lent> {
        let prio = azos_sched::task_priority(client)?;
        if task == 0 || prio >= azos_sched::DEFAULT_PRIORITY || canary!("call-no-lend") {
            return None;
        }
        azos_sched::lend_ready_task(task, prio);
        Some(Lent(task, prio))
    }
}

impl Drop for Lent {
    fn drop(&mut self) {
        azos_sched::unlend_ready_task(self.0, self.1);
    }
}
