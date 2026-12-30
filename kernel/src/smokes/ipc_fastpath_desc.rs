// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Descriptor-form calls through the IPC fast path (`azos_syscall::fastpath`).
//! `ipc_typed_call_takes_the_fast_path`: a server parks in the descriptor accept. Each call goes
//! twice, through `fastpath::entry` as a trap entry makes it and through plain dispatch, and the
//! return code and the descriptor that comes back must be equal. A call of up to four words
//! and no deadline is handed straight to the parked server (the caller's fast-call counter rises);
//! one of more words, or with a deadline, is queued (it does not), and a refused call (an unknown
//! capability, a deadline already past) meets the same refusal on both paths and moves no counter.
//! Canary `canary=ipc-typed-fast-skip-canary` queues every descriptor-form call, and
//! `canary=ipc-force-slow` turns the fast path off: the counter does not rise, `not ok`.

use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use azos_abi::error::Status;
use azos_abi::ipc_msg::{MsgDesc, MSG_VERSION};
use azos_abi::syscall_nr::{SYS_IPC_ACCEPT, SYS_IPC_CALL, SYS_IPC_REPLY};
use azos_syscall::fastpath;
use azos_syscall::SyscallOut;

use super::ipc_fastpath::{call, client_cap, my_slot, serve, until_parked};

const PRIO: u32 = 12;
const EP: &[u8] = b"fpd.typed";
/// The word that ends the server.
const STOP: u64 = 0x5709;
const ROUNDS: u32 = 8;
const NOT_A_HANDLE: u64 = 0xdead_beef;
const DEADLINE_AHEAD_NS: u64 = 5_000_000_000;

/// What a call of a case does on the fast path.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Way {
    /// Handed to the parked server.
    Handed,
    /// Queued, and answered.
    Queued,
    /// Refused before anything is delivered.
    Refused,
}

struct Case {
    n_words: u8,
    /// The deadline, ns past now (0: none).
    ahead_ns: u64,
    /// A capability handle that names no endpoint of the caller, or 0 for the real one.
    handle: u64,
    /// A deadline that has passed.
    past: bool,
    way: Way,
}

const CASES: [Case; 6] = [
    Case { n_words: 0, ahead_ns: 0, handle: 0, past: false, way: Way::Handed },
    Case { n_words: 4, ahead_ns: 0, handle: 0, past: false, way: Way::Handed },
    Case { n_words: 5, ahead_ns: 0, handle: 0, past: false, way: Way::Queued },
    Case { n_words: 4, ahead_ns: DEADLINE_AHEAD_NS, handle: 0, past: false, way: Way::Queued },
    Case { n_words: 4, ahead_ns: 0, handle: NOT_A_HANDLE, past: false, way: Way::Refused },
    Case { n_words: 4, ahead_ns: 0, handle: 0, past: true, way: Way::Refused },
];

static READY: AtomicBool = AtomicBool::new(false);
static SRV_TID: AtomicU32 = AtomicU32::new(0);
static SERVED: AtomicBool = AtomicBool::new(false);
static DONE: AtomicBool = AtomicBool::new(false);
/// 0: every case held; else why the first one did not.
static FAILED: AtomicU32 = AtomicU32::new(0);

const NO_CAP: u32 = 1;
const RC_DIFFERS: u32 = 2;
const DESC_DIFFERS: u32 = 3;
const NOT_HANDED: u32 = 4;
const HANDED_ANYWAY: u32 = 5;
const WRONG_ANSWER: u32 = 6;
const NOT_REFUSED: u32 = 7;
const NOT_COUNTED: u32 = 8;

fn dispatch(num: u64, a: [u64; 6], out: &mut SyscallOut) -> i64 {
    let regs = azos_sched::UserRegs::default();
    azos_syscall::syscall_dispatch_out(num, a[0], a[1], a[2], a[3], a[4], a[5], 0, 0, &regs, out)
}

fn now_ns() -> u64 {
    azos_abi::time::ticks_to_ns(azos_time::now(), azos_time::TIMER_FREQ)
}

/// Accepts with the descriptor form and answers each request with its words plus one, until [`STOP`].
fn server(_: usize) {
    if !serve(EP) {
        SERVED.store(true, Ordering::Release);
        return;
    }
    SRV_TID.store(azos_sched::current_task_tid(), Ordering::Release);
    READY.store(true, Ordering::Release);
    let mut out = SyscallOut::new();
    loop {
        let mut m = MsgDesc { version: MSG_VERSION, ..MsgDesc::default() };
        let h = dispatch(SYS_IPC_ACCEPT, [&mut m as *mut MsgDesc as u64, 0, 0, 0, 0, 0], &mut out);
        if h < 0 {
            break;
        }
        let mut r = MsgDesc { version: MSG_VERSION, n_words: m.n_words, ..MsgDesc::default() };
        for (d, s) in r.words.iter_mut().zip(m.words.iter()).take(usize::from(m.n_words)) {
            *d = s.wrapping_add(1);
        }
        dispatch(SYS_IPC_REPLY, [h as u64, &r as *const MsgDesc as u64, 0, 0, 0, 0], &mut out);
        if m.n_words > 0 && m.words[0] == STOP {
            break;
        }
    }
    SERVED.store(true, Ordering::Release);
}

fn request(c: &Case) -> MsgDesc {
    let mut m = MsgDesc { version: MSG_VERSION, n_words: c.n_words, ..MsgDesc::default() };
    for (k, w) in m.words.iter_mut().enumerate().take(usize::from(c.n_words)) {
        *w = 0x100 * (k as u64 + 1) + u64::from(c.n_words);
    }
    m.deadline = if c.past { 1 } else if c.ahead_ns != 0 { now_ns() + c.ahead_ns } else { 0 };
    m
}

/// The call `m` through `cap`, by the trap entry's way (`fast`) or plain dispatch.
fn go(cap: u64, m: &MsgDesc, fast: bool) -> (i64, MsgDesc) {
    let mut d = *m;
    let args = [cap, &mut d as *mut MsgDesc as u64, 0, 0, 0, 0];
    let rc = if fast { call(SYS_IPC_CALL, args).0 } else { dispatch(SYS_IPC_CALL, args, &mut SyscallOut::new()) };
    (rc, d)
}

fn hits() -> u32 {
    fastpath::hits_of(my_slot()).0
}

fn answered(m: &MsgDesc, got: &MsgDesc) -> bool {
    got.n_words == m.n_words && (0..usize::from(m.n_words)).all(|k| got.words[k] == m.words[k].wrapping_add(1))
}

/// The first reason a case does not hold, or 0.
fn judge(cap: u64, srv: u32, c: &Case) -> u32 {
    let handle = if c.handle != 0 { c.handle } else { cap };
    let rounds = if c.way == Way::Handed { ROUNDS } else { 2 };
    let before = hits();
    let totals = fastpath::path_totals();
    let mut fast = (0, MsgDesc::default());
    let m = request(c);
    for _ in 0..rounds {
        until_parked(srv);
        fast = go(handle, &request(c), true);
    }
    let delta = hits().wrapping_sub(before);
    until_parked(srv);
    let slow = go(handle, &m, false);
    let counted = fastpath::path_totals();
    if c.way == Way::Handed
        && (counted.fast_calls.wrapping_sub(totals.fast_calls) < u64::from(delta) || counted.slow_calls == totals.slow_calls)
    {
        return NOT_COUNTED;
    }
    if fast.0 != slow.0 {
        return RC_DIFFERS;
    }
    if c.way != Way::Refused && fast.1 != slow.1 {
        return DESC_DIFFERS;
    }
    match c.way {
        Way::Handed if delta < rounds / 2 => return NOT_HANDED,
        Way::Queued | Way::Refused if delta != 0 => return HANDED_ANYWAY,
        _ => {}
    }
    match c.way {
        Way::Refused if fast.0 >= 0 => NOT_REFUSED,
        Way::Refused if c.past && fast.0 != Status::Deadline.to_syscall_ret() => NOT_REFUSED,
        Way::Refused => 0,
        _ if fast.0 != 0 || !answered(&m, &fast.1) => WRONG_ANSWER,
        _ => 0,
    }
}

fn client(_: usize) {
    let Some(cap) = client_cap(EP) else {
        FAILED.store(NO_CAP, Ordering::Release);
        DONE.store(true, Ordering::Release);
        return;
    };
    let srv = SRV_TID.load(Ordering::Acquire);
    until_parked(srv);
    for c in &CASES {
        let why = judge(cap, srv, c);
        if why != 0 {
            FAILED.store(why, Ordering::Release);
            break;
        }
    }
    until_parked(srv);
    let mut stop = MsgDesc { version: MSG_VERSION, n_words: 1, ..MsgDesc::default() };
    stop.words[0] = STOP;
    go(cap, &stop, false);
    DONE.store(true, Ordering::Release);
}

azos_ktest::ktest_late! {
    fn ipc_typed_call_takes_the_fast_path() {
        if !fastpath::ENABLED || azos_ipc::fastcall::V2_WORDS < 5 {
            return Ok(());
        }
        azos_sched::task_create_affinity("fpd-srv", server, 0, PRIO, azos_sched::place::boot());
        crate::ktest::wait("the server never claimed its endpoint", || READY.load(Ordering::Acquire))?;
        azos_sched::task_create_affinity("fpd-cli", client, 0, PRIO, azos_sched::place::boot());
        crate::ktest::wait("the client did not finish its calls",
            || DONE.load(Ordering::Acquire) && SERVED.load(Ordering::Acquire))?;
        match FAILED.load(Ordering::Acquire) {
            0 => Ok(()),
            NO_CAP => Err("the client has no capability for the endpoint"),
            RC_DIFFERS => Err("the fast path and plain dispatch returned different codes"),
            DESC_DIFFERS => Err("the fast path and plain dispatch returned different descriptors"),
            NOT_HANDED => Err("a call of up to four words was not handed to the parked server"),
            HANDED_ANYWAY => Err("a call that needs the queue, or a refused one, took the fast path"),
            WRONG_ANSWER => Err("an answered call came back wrong"),
            NOT_COUNTED => Err("the path counters missed a fast call or the ordinary one"),
            _ => Err("a call that must be refused was not, or with another code"),
        }
    }
}
