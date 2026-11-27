// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The state of a kernel call task: the one call posted or under way, the
//! clients waiting for its answer, and the capabilities to close.
//!
//! A kernel component that calls a ring-3 server from the syscall path of any
//! task hands the call to a task of its own and waits for it with a timer
//! (`kernel/src/call_task.rs`). This is that hand-off without the scheduler:
//! every method is a step the caller makes under its lock, so the rules (one
//! call in flight, who joins it, what an abandoned call costs, how long an
//! idle task may sleep) are checked on the host.

use azos_abi::ipc_msg::{MsgDesc, MSG_CAPS_MAX};
use azos_idl::{IdlError, Result as IdlResult};

/// The `Timer` value a call task with nothing posted sleeps on, and that a
/// client's wake names. One value for every park, whatever the time: a wake
/// names the value read before the task committed to sleep, and a task that
/// parked on another by then is found asleep on a reason the wake does not
/// match and is left asleep. With one value, a wake that comes before the sleep
/// is kept by the scheduler (a stamp that the commit consumes) and one that
/// comes after matches.
pub fn park_reason(now: u64) -> u64 {
    if cfg!(feature = "call-slot-park-canary") {
        return now | 1;
    }
    u64::MAX
}

/// The absolute tick `ms` from `now`.
pub fn deadline_in(now: u64, freq: u64, ms: u64) -> u64 {
    now.saturating_add(freq.saturating_mul(ms) / 1000)
}

/// The deadline a call made through the call task carries to the server, in
/// nanoseconds on the monotonic clock: the client's own when it set one, else
/// the instant the first client stops waiting (`until`, in timer ticks). A
/// call with a deadline lends the caller's priority on to the server; one
/// without lends nothing.
pub fn carried_deadline_ns(own_ns: u64, until: u64, freq: u64) -> u64 {
    if cfg!(feature = "call-deadline-canary") || own_ns != 0 {
        return own_ns;
    }
    azos_abi::time::ticks_to_ns(until, freq).max(1)
}

/// What the task that called a ring-3 server does at a wake with no answer yet.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum TimedWait {
    /// Back to sleep: the call's deadline is ahead.
    Sleep,
    /// The deadline passed: the call is withdrawn unless an answer published
    /// first (`azos_ipc::ep_queue::abandon_unanswered`), and the task is free.
    Settle,
}

/// The step of a wait bounded by the call's deadline `until`, in timer ticks,
/// read at `now`. Gate canary `call-wait-untimed-canary` (never in a build): the
/// wait is never bounded, so a hung server keeps the task inside its call.
pub fn timed_wait_step(now: u64, until: u64) -> TimedWait {
    if now >= until && !cfg!(feature = "call-wait-untimed-canary") {
        TimedWait::Settle
    } else {
        TimedWait::Sleep
    }
}

/// How a task that called a ring-3 server waits for the answer.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum CallWait {
    /// Blocked on the reply, the server handed the cpu directly: a call with no
    /// deadline, which nothing ends but the answer.
    Handoff,
    /// Asleep on a timer that the reply also ends, until this tick.
    Timer(u64),
}

/// The wait of a call that carries deadline `eff_ns` on clock `clock_id`
/// (0: none), for a timer of `freq` ticks per second. Only a deadline on the
/// monotonic clock can be waited on by the timer; the descriptor checks have
/// refused any other clock by now. Gate canaries `call-deadline-handoff-canary`
/// (never in a build: a call with a deadline takes the hand-off, so a hung
/// server keeps its caller) and `call-wait-always-timed-canary` (a call with no
/// deadline sleeps on a timer of its own).
pub fn call_wait_for(eff_ns: u64, clock_id: u32, freq: u64) -> CallWait {
    if cfg!(feature = "call-wait-always-timed-canary") {
        return CallWait::Timer(u64::MAX);
    }
    if eff_ns == 0 || clock_id != 0 || cfg!(feature = "call-deadline-handoff-canary") {
        return CallWait::Handoff;
    }
    CallWait::Timer(azos_abi::time::ns_to_ticks_ceil(eff_ns, freq))
}

/// The call a client posted, or joined.
#[derive(Clone, Copy)]
pub struct Posted {
    /// The waiter's place in the slot, for [`CallSlot::poll`] and [`CallSlot::leave`].
    pub waiter: usize,
    /// The call task must be woken: the call is posted and not yet taken.
    pub wake: bool,
}

/// What a call task takes to make.
#[derive(Clone, Copy)]
pub struct Take {
    pub seq: u32,
    pub node: Option<u32>,
    pub msg: MsgDesc,
    /// The tick the client that posted the call stops waiting.
    pub until: u64,
}

/// What a waiting client finds.
pub enum Poll {
    Pending,
    Answer(MsgDesc, IdlResult),
    /// Its deadline passed. A call nobody took is withdrawn; one under way runs
    /// to its end and its answer is dropped.
    Expired,
}

/// Capabilities of the call task's table that nobody is left to keep: the
/// task's owner closes each once, at once, from any task (nothing queues, so
/// no server that is slow to answer holds a close back and none can be lost).
#[derive(Clone, Copy)]
pub struct Caps {
    handles: [u32; MSG_CAPS_MAX],
    n: usize,
}

impl Caps {
    const NONE: Caps = Caps { handles: [0; MSG_CAPS_MAX], n: 0 };

    fn of(m: &MsgDesc) -> Caps {
        let mut c = Caps::NONE;
        c.n = (m.n_caps as usize).min(m.caps.len());
        for (h, d) in c.handles.iter_mut().zip(&m.caps[..c.n]) {
            *h = d.handle;
        }
        c
    }

    pub fn as_slice(&self) -> &[u32] {
        &self.handles[..self.n]
    }
}

/// Clients to wake once a call is answered: `(tid, deadline)` of each.
pub struct Woken<const W: usize> {
    pub waiters: [(u32, u64); W],
    /// Nobody was waiting: the answer's capabilities have no taker.
    pub orphan: bool,
    /// The answer's capabilities to close: all of them when nobody waits, and
    /// in a slot that lends none, where no waiter is given any.
    pub close: Caps,
}

/// May a slot that shares its answer be one that lends capabilities? A
/// capability is one grant, so an answer given to every joiner would have each
/// close it: a double close. Never both.
pub const fn composes(share: bool, lends: bool) -> bool {
    !(share && lends) || cfg!(feature = "call-slot-share-lends-canary")
}

#[derive(Clone, Copy)]
struct Job {
    seq: u32,
    node: Option<u32>,
    req: MsgDesc,
    until: u64,
    taken: bool,
}

#[derive(Clone, Copy)]
struct Waiter {
    tid: u32,
    deadline: u64,
    seq: u32,
    answer: Option<(MsgDesc, IdlResult)>,
}

/// One call at a time and at most `W` clients waiting for it.
///
/// `SHARE`: a request equal to the one under way joins it and shares its
/// answer. `LENDS`: the answer carries a capability the client keeps. A slot
/// is not both (`composes`, checked when it is built), and a slot that does not
/// lend delivers no capability to any waiter, whatever the server sent.
pub struct CallSlot<const W: usize, const SHARE: bool, const LENDS: bool> {
    job: Option<Job>,
    last: u32,
    waiters: [Option<Waiter>; W],
}

/// The refusal of a call that cannot be posted now: another is under way, or
/// no place is left to wait.
pub const BUSY: IdlError = IdlError::Transport(azos_abi::error::Status::Busy.to_syscall_ret() as isize);

impl<const W: usize, const SHARE: bool, const LENDS: bool> CallSlot<W, SHARE, LENDS> {
    const COMPOSES: () = assert!(composes(SHARE, LENDS), "a slot that shares its answer cannot lend capabilities");

    pub const fn new() -> Self {
        let () = Self::COMPOSES;
        Self { job: None, last: 0, waiters: [None; W] }
    }

    /// Post `msg` (to `node`: `None` is the server's directory), or join the
    /// call under way when it asks the same and the slot shares.
    pub fn post(&mut self, tid: u32, deadline: u64, node: Option<u32>, msg: &MsgDesc) -> Result<Posted, IdlError> {
        let Some(waiter) = self.waiters.iter().position(Option::is_none) else { return Err(BUSY) };
        let (seq, wake) = match self.job {
            Some(j) if SHARE && j.node == node && j.req == *msg => {
                (j.seq, !j.taken && !cfg!(feature = "call-slot-joiner-canary"))
            }
            Some(_) => return Err(BUSY),
            None => {
                self.last = self.last.wrapping_add(1);
                self.job = Some(Job { seq: self.last, node, req: *msg, until: deadline, taken: false });
                (self.last, true)
            }
        };
        self.waiters[waiter] = Some(Waiter { tid, deadline, seq, answer: None });
        Ok(Posted { waiter, wake })
    }

    /// The call posted and not yet taken, now taken.
    pub fn take(&mut self) -> Option<Take> {
        let j = self.job.as_mut().filter(|j| !j.taken)?;
        j.taken = true;
        Some(Take { seq: j.seq, node: j.node, msg: j.req, until: j.until })
    }

    /// The call `seq` is answered: every client waiting for it has the answer.
    /// Expired at the slot's deadline while a joiner waits longer, it is posted again for that joiner.
    pub fn finish(&mut self, seq: u32, msg: &MsgDesc, res: IdlResult) -> Woken<W> {
        let expired = SHARE && res == Err(IdlError::DeadlineExpired) && !cfg!(feature = "call-slot-joiner-cut-canary");
        let again = self.job.take().filter(|j| expired && j.seq == seq && j.req.deadline == 0).and_then(|j| {
            let until = self.waiters.iter().flatten().filter(|w| w.seq == seq).map(|w| w.deadline).max()?;
            (until > j.until).then_some(Job { until, taken: false, ..j })
        });
        if again.is_some() {
            self.job = again;
            return Woken { waiters: [(0, 0); W], orphan: false, close: Caps::of(msg) };
        }
        let mut out = Woken { waiters: [(0, 0); W], orphan: true, close: Caps::NONE };
        let mut given = *msg;
        if !LENDS && !cfg!(feature = "call-slot-share-caps-canary") {
            out.close = Caps::of(msg);
            given.n_caps = 0;
        }
        for (w, o) in self.waiters.iter_mut().flatten().filter(|w| w.seq == seq).zip(out.waiters.iter_mut()) {
            w.answer = Some((given, res));
            *o = (w.tid, w.deadline);
            out.orphan = false;
        }
        if out.orphan {
            out.close = Caps::of(msg);
        }
        out
    }

    /// A client's look at its wait. `Expired` is a wait that ended, so a
    /// capability of an answer the client did not read comes back as `Caps`.
    pub fn poll(&mut self, waiter: usize, now: u64) -> (Poll, Caps) {
        let Some(w) = self.waiters[waiter].as_mut() else { return (Poll::Expired, Caps::NONE) };
        if let Some((msg, res)) = w.answer.take() {
            self.waiters[waiter] = None;
            return (Poll::Answer(msg, res), Caps::NONE);
        }
        if now >= w.deadline {
            return (Poll::Expired, self.leave(waiter));
        }
        (Poll::Pending, Caps::NONE)
    }

    /// A client stops waiting. The call it posted, if nobody took it and
    /// nobody else waits for it, is withdrawn. The capabilities of an answer
    /// that had come and that the client did not read are the caller's to close
    /// (they are in the call task's table).
    pub fn leave(&mut self, waiter: usize) -> Caps {
        let Some(w) = self.waiters[waiter].take() else { return Caps::NONE };
        let others = self.waiters.iter().flatten().any(|o| o.seq == w.seq);
        if !others && self.job.is_some_and(|j| j.seq == w.seq && !j.taken) {
            self.job = None;
        }
        match w.answer {
            Some((m, _)) if !cfg!(feature = "call-close-held-canary") => Caps::of(&m),
            _ => Caps::NONE,
        }
    }
}
