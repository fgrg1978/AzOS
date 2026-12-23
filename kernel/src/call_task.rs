// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! One call at a time, from the component's own table. A client waits at most the budget it names. A more urgent client lends its priority through the wait graph for the wait and takes it back however it leaves.

use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use azos_abi::cap::HandleWord;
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
    run: fn(Option<HandleWord>, &mut MsgDesc) -> IdlResult,
    /// Gives back capability `handle` of task `tid`'s table (the call task's):
    /// callable from any task, never waiting for the call task.
    close: fn(u32, HandleWord),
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
        run: fn(Option<HandleWord>, &mut MsgDesc) -> IdlResult,
        close: fn(u32, HandleWord),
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

    /// Names a task that is not live, so the lend edge is refused.
    #[cfg(feature = "ktest")]
    pub(crate) fn forge_tid(&self, tid: u32) {
        self.started.store(true, Ordering::Release);
        self.tid.store(tid, Ordering::Release);
    }

    /// A request is waiting in the slot.
    #[cfg(feature = "ktest")]
    pub(crate) fn has_posted(&self) -> bool {
        self.slot.lock().take().is_some()
    }

    /// The task's TID, 0 before it ran.
    pub(crate) fn tid(&self) -> u32 {
        self.tid.load(Ordering::Acquire)
    }

    fn kick(&self) {
        wake(self.tid(), park_reason(azos_time::now()));
    }

    fn task(arg: usize) {
        // SAFETY: `start` passes a `&'static Self`.
        let this = unsafe { &*(arg as *const Self) };
        this.tid.store(azos_sched::current_task_tid(), Ordering::Release);
        loop {
            let job = this.slot.lock().take();
            let Some(job) = job else {
                let _ = azos_sched::task_block_outcome(WaitReason::Timer(park_reason(azos_time::now())));
                continue;
            };
            let mut msg = job.msg;
            msg.deadline = carried_deadline_ns(msg.deadline, job.until, azos_time::freq());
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
    pub(crate) fn call(&self, node: Option<HandleWord>, msg: &mut MsgDesc, reply_ms: u64) -> IdlResult {
        const BUSY: IdlError = azos_devif::call_slot::BUSY;
        // Refused where the caller may not block, before anything is posted,
        // as `kcall::call` refuses (counted, `Busy`).
        kcall::admit_blocking().map_err(|e| IdlError::Transport(e as isize))?;
        if !self.started.load(Ordering::Acquire) {
            return Err(IdlError::Transport(-1));
        }
        let me = azos_sched::current_task_tid();
        let deadline = deadline_in(azos_time::now(), azos_time::freq(), reply_ms);
        let _lent = Lent::to(self.tid(), me).map_err(|()| BUSY)?;
        let posted = self.slot.lock().post(me, deadline, node, msg)?;
        if posted.wake {
            self.kick();
        }
        loop {
            let (polled, unread) = self.slot.lock().poll(posted.waiter, azos_time::now());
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
    pub(crate) fn close(&self, handle: HandleWord) -> bool {
        let task = self.tid();
        if task != 0 {
            (self.close)(task, handle);
        }
        task != 0
    }
}

/// The client's wait-graph edge to the task: its effective priority reaches
/// the task through the graph for as long as the call waits, and the edge is
/// retired however the call leaves. Only a client more urgent than the task's
/// own lends. Runtime canary `call-no-lend`: nobody lends.
struct Lent(u32);

impl Lent {
    /// `Err`: the graph refused the edge (task gone, cycle, depth); the caller
    /// answers `Busy` before anything is posted.
    fn to(task: u32, client: u32) -> Result<Option<Lent>, ()> {
        let Some(prio) = azos_sched::task_priority(client) else { return Ok(None) };
        if task == 0 || prio >= azos_sched::DEFAULT_PRIORITY || canary!("call-no-lend") {
            return Ok(None);
        }
        azos_sched::lend_edge(task, client).map_err(|_| ())?;
        Ok(Some(Lent(client)))
    }
}

impl Drop for Lent {
    fn drop(&mut self) {
        azos_sched::unlend_edge(self.0);
    }
}
