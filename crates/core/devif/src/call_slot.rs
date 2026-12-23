// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Each step of the call hand-off runs under the caller's lock.

use azos_abi::cap::HandleWord;
use azos_abi::ipc_msg::{MsgDesc, MSG_CAPS_MAX};
use azos_idl::{IdlError, Result as IdlResult};

/// Use the same timer reason for every park so a wake racing with sleep still matches.
/// The scheduler saves an early wake as a stamp that sleep commit consumes.
pub fn park_reason(now: u64) -> u64 {
    if cfg!(feature = "call-slot-park-canary") {
        return now | 1;
    }
    u64::MAX
}

/// The absolute tick `ms` milliseconds from `now`.
pub fn deadline_in(now: u64, freq: u64, ms: u64) -> u64 {
    now.saturating_add(freq.saturating_mul(ms) / 1000)
}

/// Send the client's deadline, or the first waiter's tick limit converted to monotonic nanoseconds.
/// A carried deadline lends the caller's priority to the server.
pub fn carried_deadline_ns(own_ns: u64, until: u64, freq: u64) -> u64 {
    if cfg!(feature = "call-deadline-canary") || own_ns != 0 {
        return own_ns;
    }
    azos_abi::time::ticks_to_ns(until, freq).max(1)
}

/// What the task that called a ring-3 server does at a wake with no answer yet.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum TimedWait {
    Sleep,
    /// At the deadline, settle the wait and withdraw the call unless an answer was already published.
    Settle,
}

/// `now` and `until` are timer ticks. Keep `call-wait-untimed-canary` out of normal builds.
/// The canary removes the wait bound, so a hung server can strand its caller.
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
    /// A deadline-free call hands the CPU to the server and waits until it replies.
    Handoff,
    /// The reply or this timer tick ends the wait.
    Timer(u64),
}

/// Only monotonic deadlines may use a timer. Reject unsupported clocks in descriptor checks.
/// Gate canaries: `call-deadline-handoff-canary` skips the timer. `call-wait-always-timed-canary` times untimed calls.
pub fn call_wait_for(eff_ns: u64, clock_id: u32, freq: u64) -> CallWait {
    if cfg!(feature = "call-wait-always-timed-canary") {
        return CallWait::Timer(u64::MAX);
    }
    if eff_ns == 0 || clock_id != 0 || cfg!(feature = "call-deadline-handoff-canary") {
        return CallWait::Handoff;
    }
    CallWait::Timer(azos_abi::time::ns_to_ticks_ceil(eff_ns, freq))
}

#[derive(Clone, Copy)]
pub struct Posted {
    /// The waiter's place in the slot, for [`CallSlot::poll`] and [`CallSlot::leave`].
    pub waiter: usize,
    /// The call task must be woken: the call is posted and not yet taken.
    pub wake: bool,
}

#[derive(Clone, Copy)]
pub struct Take {
    pub seq: u32,
    pub node: Option<HandleWord>,
    pub msg: MsgDesc,
    /// The tick the client that posted the call stops waiting.
    pub until: u64,
}

pub enum Poll {
    Pending,
    Answer(MsgDesc, IdlResult),
    /// An untaken call is withdrawn; a call under way finishes and its answer is dropped.
    Expired,
}

/// The call task's owner can close these unclaimed capabilities from any task.
/// Close each once and immediately, without waiting on the server.
#[derive(Clone, Copy)]
pub struct Caps {
    handles: [HandleWord; MSG_CAPS_MAX],
    n: usize,
}

impl Caps {
    const NONE: Caps = Caps { handles: [0; MSG_CAPS_MAX], n: 0 };

    fn of(m: &MsgDesc) -> Caps {
        let mut c = Caps::NONE;
        c.n = (m.n_caps as usize).min(m.caps.len());
        for (h, d) in c.handles.iter_mut().zip(&m.caps[..c.n]) {
            *h = d.handle_word().unwrap_or(0);
        }
        c
    }

    pub fn as_slice(&self) -> &[HandleWord] {
        &self.handles[..self.n]
    }
}

/// Clients to wake, as `(tid, deadline)` pairs.
pub struct Woken<const W: usize> {
    pub waiters: [(u32, u64); W],
    /// Nobody was waiting: the answer's capabilities have no taker.
    pub orphan: bool,
    /// Close all capabilities if nobody waits or the slot lends none.
    pub close: Caps,
}

/// A shared answer cannot lend a capability: joiners would each close the same grant.
pub const fn composes(share: bool, lends: bool) -> bool {
    !(share && lends) || cfg!(feature = "call-slot-share-lends-canary")
}

#[derive(Clone, Copy)]
struct Job {
    seq: u32,
    node: Option<HandleWord>,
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

/// One call and at most `W` waiters; `SHARE` joins equal requests and `LENDS` gives the answer's capability to the client.
/// The two modes cannot coexist; a slot that does not lend delivers no capabilities.
pub struct CallSlot<const W: usize, const SHARE: bool, const LENDS: bool> {
    job: Option<Job>,
    last: u32,
    waiters: [Option<Waiter>; W],
}

/// Another call is under way or no waiter slot is free.
pub const BUSY: IdlError = IdlError::Transport(azos_abi::error::Status::Busy.to_syscall_ret() as isize);

impl<const W: usize, const SHARE: bool, const LENDS: bool> CallSlot<W, SHARE, LENDS> {
    const COMPOSES: () = assert!(composes(SHARE, LENDS), "a slot that shares its answer cannot lend capabilities");

    pub const fn new() -> Self {
        let () = Self::COMPOSES;
        Self { job: None, last: 0, waiters: [None; W] }
    }

    /// Join an equal in-flight request only if this slot shares answers. `node = None` names the server's directory.
    pub fn post(&mut self, tid: u32, deadline: u64, node: Option<HandleWord>, msg: &MsgDesc) -> Result<Posted, IdlError> {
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

    pub fn take(&mut self) -> Option<Take> {
        let j = self.job.as_mut().filter(|j| !j.taken)?;
        j.taken = true;
        Some(Take { seq: j.seq, node: j.node, msg: j.req, until: j.until })
    }

    /// Deliver the answer to waiters, or repost an expired call for a joiner waiting longer.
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

    /// An expired wait returns the capabilities of any unread answer for closing.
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

    /// Withdraw an untaken call if no one else waits.
    /// The caller must close any returned capabilities in the call task's table.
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
