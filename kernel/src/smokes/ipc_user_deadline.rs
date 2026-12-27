// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A descriptor-form `SYS_IPC_CALL` that carries a deadline waits on the timer, not for ever.
//!
//! Canary `call-deadline-handoff-canary`: the wait ignores the deadline.
//! Canary `call-abandon-answered-canary`: a timed-out wait withdraws an answer that published first.
//! Canary `call-timeout-strands-caps` (runtime): it is not given back.
//! Canary `call-wait-always-timed-canary`: it sleeps on one.

use core::sync::atomic::{AtomicBool, AtomicI64, AtomicU32, Ordering};

use azos_abi::error::Status;
use azos_abi::ipc_msg::{CapDesc, MsgDesc, CAP_MODE_MOVE, CAP_MODE_SAME_RIGHTS, MSG_VERSION};
use azos_abi::syscall_nr::{SYS_IPC_ACCEPT, SYS_IPC_CALL, SYS_IPC_REPLY};
use azos_caps::cap::CapPerms;
use azos_caps::cap_store;
use azos_syscall::SyscallOut;

use super::ipc_endpoint::object_to_send;

const PRIO: u32 = 12;
const NOT_YET: i64 = i64::MIN;
const DEADLINE: i64 = Status::Deadline.to_syscall_ret();

const OP_ECHO: u64 = 1;
const OP_HANG: u64 = 2;
const OP_DELAY: u64 = 3;
const OP_STOP: u64 = 4;
const OP_EDGE: u64 = 5;
const OP_CYCLE: u64 = 6;

const HUNG: usize = 0;
const RACE: usize = 1;
const QUEUED: usize = 2;
const DIRECT: usize = 3;
const LEND: usize = 4;
const TAKES: usize = 5;
const EPS: [&[u8]; 6] = [b"ipcdl.hung", b"ipcdl.race", b"ipcdl.queued", b"ipcdl.direct", b"ipc.lend", b"ipcdl.takes"];
const CYCLE_EP: &[u8] = b"ipc.lend.cycle";

static READY: [AtomicBool; EPS.len()] = [const { AtomicBool::new(false) }; EPS.len()];
static DONE: [AtomicBool; EPS.len()] = [const { AtomicBool::new(false) }; EPS.len()];
/// What the server's reply returned: per round (`RACE`), and for the late reply (`HUNG`).
static REPLY_RC: [AtomicI64; ROUNDS] = [const { AtomicI64::new(NOT_YET) }; ROUNDS];
static LATE_RC: AtomicI64 = AtomicI64::new(NOT_YET);
/// 1: the capability of the late reply is still the server's, in its table once, and the descriptor names it.
static LATE_CAP: AtomicI64 = AtomicI64::new(NOT_YET);
/// The first op the server saw after its delay (`QUEUED`): the withdrawn call must not be it.
static FIRST_OP: AtomicI64 = AtomicI64::new(NOT_YET);

const ROUNDS: usize = 22;
/// The last round: its answer comes after the caller's wait ran out and before the caller withdraws the call.
const HELD_ROUND: usize = ROUNDS - 1;
const DEADLINE_MS: u64 = 40;
const RACE_FIRST_MS: u64 = DEADLINE_MS - 10;

fn dispatch(num: u64, a: [u64; 6], out: &mut SyscallOut) -> i64 {
    let regs = azos_sched::UserRegs::default();
    azos_syscall::syscall_dispatch_out(num, a[0], a[1], a[2], a[3], a[4], a[5], 0, 0, &regs, out)
}

fn sleep_ms(ms: u64) {
    let per_ms = (azos_time::TIMER_FREQ / 1000).max(1);
    azos_sched::task_block(azos_sched::WaitReason::Timer(azos_time::now() + ms * per_ms));
}

fn now_ns() -> u64 {
    azos_abi::time::ticks_to_ns(azos_time::now(), azos_time::TIMER_FREQ)
}

fn may_carry_caps() -> bool {
    azos_limits::IPC_MSG_MAX_CAPS > 0
}

fn reply(h: i64, rep: &mut MsgDesc) -> i64 {
    dispatch(SYS_IPC_REPLY, [h as u64, rep as *mut MsgDesc as u64, 0, 0, 0, 0], &mut SyscallOut::new())
}

fn answer(words: u64) -> MsgDesc {
    let mut r = MsgDesc { version: MSG_VERSION, n_words: 1, ..MsgDesc::default() };
    r.words[0] = words;
    r
}

/// Serves `EPS[rig]`: each call's first word is the op, the second the round or the delay.
fn server(rig: usize) {
    let me = azos_sched::current_task_tid();
    if azos_ipc::endpoint::endpoint_named_cap(me, CapPerms::READ, EPS[rig]).is_none() {
        return;
    }
    READY[rig].store(true, Ordering::Release);
    if rig == QUEUED {
        // Not accepting while the call's deadline passes: the call waits in the queue.
        sleep_ms(DEADLINE_MS * 4);
    }
    let mut first = true;
    loop {
        let mut req = MsgDesc { version: azos_abi::ipc_msg::MSG_VERSION, ..MsgDesc::default() };
        let h = dispatch(SYS_IPC_ACCEPT, [&mut req as *mut MsgDesc as u64, 0, 0, 0, 0, 0], &mut SyscallOut::new());
        if h < 0 {
            continue;
        }
        if first && rig == QUEUED {
            FIRST_OP.store(req.words[0] as i64, Ordering::Release);
        }
        first = false;
        let op = req.words[0];
        match op {
            OP_HANG => {
                let late = if may_carry_caps() { object_to_send(me) } else { None };
                let held = cap_store::occupied(me);
                let mut rep = answer(0xDEAD);
                if let Some((c, _)) = &late {
                    rep.n_caps = 1;
                    rep.caps[0] = CapDesc { handle: azos_syscall::caps::seal_handle(azos_sched::current_task_tid(), c.raw()), mode: CAP_MODE_MOVE | CAP_MODE_SAME_RIGHTS, _pad: 0, rights: 0, _pad2: 0, expiry_ns: 0 };
                }
                // Its caller gives up with the reply between its move and its answer.
                azos_syscall::ipc_v2::hold_replies_of(me);
                let rc = reply(h, &mut rep);
                azos_syscall::ipc_v2::hold_replies_of(0);
                let named = late.map_or(true, |(_, obj)| object_named(me, rep.caps[0].handle) == Some(obj));
                LATE_CAP.store(i64::from(cap_store::occupied(me) == held && named), Ordering::Release);
                LATE_RC.store(rc, Ordering::Release);
            }
            OP_DELAY => {
                let held = req.words[1] as usize == HELD_ROUND;
                sleep_ms(RACE_FIRST_MS + req.words[1] + if held { DEADLINE_MS } else { 0 });
                REPLY_RC[req.words[1] as usize].store(reply(h, &mut answer(req.words[1])), Ordering::Release);
            }
            OP_EDGE | OP_CYCLE => {
                let edge = azos_ipc::fastcall::warrant_peer(h as u64, me)
                    .and_then(|(caller, _)| azos_sched::idx_for_tid(caller))
                    .and_then(azos_ipc::fastcall::call_server_of);
                let lent = edge.is_some() && edge == azos_sched::idx_for_tid(me);
                let value = if op == OP_EDGE {
                    u64::from(lent)
                } else if lent {
                    azos_ipc::endpoint::endpoint_named_cap(me, CapPerms::WRITE, CYCLE_EP)
                        .map_or(u64::MAX, |ep| call(azos_syscall::caps::seal_handle(me, ep.raw()), &mut request(OP_ECHO, 0, 0)) as u64)
                } else {
                    u64::MAX
                };
                let _ = reply(h, &mut answer(value));
            }
            _ => {
                let _ = reply(h, &mut answer(req.words[1] + 1));
                if op == OP_STOP {
                    break;
                }
            }
        }
    }
    DONE[rig].store(true, Ordering::Release);
}

fn call(ep: u64, m: &mut MsgDesc) -> i64 {
    dispatch(SYS_IPC_CALL, [ep, m as *mut MsgDesc as u64, 0, 0, 0, 0], &mut SyscallOut::new())
}

fn request(op: u64, arg: u64, deadline: u64) -> MsgDesc {
    let mut m = MsgDesc { version: MSG_VERSION, n_words: 2, reply_caps: u8::from(may_carry_caps()), deadline, ..MsgDesc::default() };
    m.words[0] = op;
    m.words[1] = arg;
    m
}

fn start(rig: usize) -> Result<u64, &'static str> {
    azos_sched::task_create_affinity("ipcdl-srv", server, rig, PRIO, -1);
    crate::ktest::wait("the server never claimed its endpoint", || READY[rig].load(Ordering::Acquire))?;
    let me = azos_sched::current_task_tid();
    azos_ipc::endpoint::endpoint_named_cap(me, CapPerms::WRITE, EPS[rig])
        .map(|c| azos_syscall::caps::seal_handle(azos_sched::current_task_tid(), c.raw()))
        .ok_or("the caller got no capability on the endpoint")
}

fn stop(rig: usize, ep: u64) -> Result<(), &'static str> {
    let mut m = request(OP_STOP, 0, 0);
    if call(ep, &mut m) != 0 {
        return Err("the call that releases the server was not served");
    }
    crate::ktest::wait("the server never finished", || DONE[rig].load(Ordering::Acquire))
}

fn slot() -> usize {
    azos_sched::current_task_slot().map_or(usize::MAX, |(i, _)| i)
}

static HUNG_STEP: AtomicI64 = AtomicI64::new(NOT_YET);

fn hung_client(_: usize) {
    let Ok(ep) = start(HUNG) else {
        HUNG_STEP.store(11, Ordering::Release);
        return;
    };
    let deadline = now_ns() + DEADLINE_MS * 1_000_000;
    let mut m = request(OP_HANG, 0, deadline);
    let rc = call(ep, &mut m);
    let past = now_ns() >= deadline;
    let step = if rc != DEADLINE {
        12
    } else if !past {
        13
    } else {
        let mut next = request(OP_ECHO, 6, 0);
        if call(ep, &mut next) != 0 || next.words[0] != 7 {
            14
        } else {
            1
        }
    };
    HUNG_STEP.store(step, Ordering::Release);
    let _ = stop(HUNG, ep);
}

azos_ktest::ktest_late! {
    fn a_user_call_with_a_deadline_to_a_hung_server_ends_at_it() {
        azos_sched::task_create_affinity("ipcdl-hung", hung_client, 0, PRIO, -1);
        let returned = crate::ktest::wait("the caller never returned from a call to a server that answers nothing", || HUNG_STEP.load(Ordering::Acquire) != NOT_YET);
        if returned.is_err() {
            // The held reply polls every millisecond until its call is over: released, it ends the call and both tasks.
            azos_syscall::ipc_v2::hold_replies_of(0);
            let _ = crate::ktest::until_for(2_000, || DONE[HUNG].load(Ordering::Acquire));
        }
        returned?;
        match HUNG_STEP.load(Ordering::Acquire) {
            1 => {}
            11 => return Err("the rig did not start"),
            12 => return Err("the call did not end in Deadline"),
            13 => return Err("the call ended before its deadline"),
            _ => return Err("the call after the timed-out one was not served"),
        }
        crate::ktest::wait("the late reply was never made", || LATE_RC.load(Ordering::Acquire) != NOT_YET)?;
        if LATE_RC.load(Ordering::Acquire) == 0 {
            return Err("a reply to a call withdrawn at its deadline was taken");
        }
        if may_carry_caps() && LATE_CAP.load(Ordering::Acquire) != 1 {
            return Err("the capability of the refused late reply is not the server's under the handle its descriptor says");
        }
        Ok(())
    }
}

static RACE_STEP: AtomicI64 = AtomicI64::new(NOT_YET);
static RACE_DELIVERED: AtomicU32 = AtomicU32::new(0);

fn race_client(_: usize) {
    let Ok(ep) = start(RACE) else {
        RACE_STEP.store(11, Ordering::Release);
        return;
    };
    // The server answers after RACE_FIRST_MS + round ms, so rounds fall on both sides of the deadline.
    let mut step = 1;
    for round in 0..ROUNDS {
        if round == HELD_ROUND {
            azos_syscall::ipc_v2::hold_settle_of(azos_sched::current_task_tid());
        }
        let holds = azos_syscall::ipc_v2::settle_holds();
        let mut m = request(OP_DELAY, round as u64, now_ns() + DEADLINE_MS * 1_000_000);
        let rc = call(ep, &mut m);
        azos_syscall::ipc_v2::hold_settle_of(0);
        if round == HELD_ROUND && azos_syscall::ipc_v2::settle_holds() == holds {
            step = 16;
            break;
        }
        if rc == 0 {
            RACE_DELIVERED.fetch_add(1, Ordering::Relaxed);
        }
        let _ = crate::ktest::until_for(2_000, || REPLY_RC[round].load(Ordering::Acquire) != NOT_YET);
        let server = REPLY_RC[round].load(Ordering::Acquire);
        step = match (rc, server) {
            (0, 0) if m.words[0] == round as u64 => step,
            (DEADLINE, s) if s != 0 && s != NOT_YET => if round == HELD_ROUND { 15 } else { step },
            (0, _) => 12,
            (DEADLINE, 0) => 13,
            _ => 14,
        };
        if step != 1 {
            break;
        }
    }
    RACE_STEP.store(step, Ordering::Release);
    let _ = stop(RACE, ep);
}

azos_ktest::ktest_late! {
    fn a_user_call_and_its_deadline_settle_once() {
        azos_sched::task_create_affinity("ipcdl-race", race_client, 0, PRIO, -1);
        crate::ktest::wait("the caller never returned", || RACE_STEP.load(Ordering::Acquire) != NOT_YET)?;
        match RACE_STEP.load(Ordering::Acquire) {
            1 => {}
            11 => return Err("the rig did not start"),
            12 => return Err("the server's reply was refused but the caller got the answer, or the reverse"),
            13 => return Err("the caller timed out but the server's reply was taken"),
            15 => return Err("the held caller withdrew its call before the answer came"),
            16 => return Err("the last round was never held between its deadline and its withdrawal: the race did not run"),
            _ => return Err("a round ended in neither an answer nor Deadline"),
        }
        azos_records::kprintln!("# settle once: {} of {} calls were answered before their deadline", RACE_DELIVERED.load(Ordering::Acquire), ROUNDS);
        Ok(())
    }
}

static QUEUED_STEP: AtomicI64 = AtomicI64::new(NOT_YET);

/// The memory object the word `w` names in `me`'s table.
fn object_named(me: u32, w: u64) -> Option<u32> {
    use azos_caps::cap::{targets::Shm, Cap};
    let h = azos_syscall::caps::open_handle(me, w).ok()?;
    cap_store::get(me, Cap::<Shm>::from_raw(h), CapPerms::READ).ok()
}

fn queued_client(_: usize) {
    let me = azos_sched::current_task_tid();
    let Ok(ep) = start(QUEUED) else {
        QUEUED_STEP.store(11, Ordering::Release);
        return;
    };
    let mut m = request(OP_HANG, 0, now_ns() + DEADLINE_MS * 1_000_000);
    let mut sent = None;
    if may_carry_caps() {
        let Some((c, obj)) = object_to_send(me) else {
            QUEUED_STEP.store(12, Ordering::Release);
            return;
        };
        sent = Some(obj);
        m.n_caps = 1;
        m.caps[0] = CapDesc { handle: azos_syscall::caps::seal_handle(azos_sched::current_task_tid(), c.raw()), mode: CAP_MODE_MOVE | CAP_MODE_SAME_RIGHTS, _pad: 0, rights: 0, _pad2: 0, expiry_ns: 0 };
    }
    let held_with = cap_store::occupied(me);
    let rc = call(ep, &mut m);
    let step = if rc != DEADLINE {
        13
    } else if cap_store::occupied(me) != held_with {
        14
    } else if sent.is_some_and(|obj| object_named(me, m.caps[0].handle) != Some(obj)) {
        15
    } else {
        1
    };
    QUEUED_STEP.store(step, Ordering::Release);
    let _ = stop(QUEUED, ep);
}

azos_ktest::ktest_late! {
    fn a_user_call_that_times_out_in_the_queue_gets_its_capability_back() {
        azos_sched::task_create_affinity("ipcdl-queued", queued_client, 0, PRIO, -1);
        crate::ktest::wait("the caller never returned", || QUEUED_STEP.load(Ordering::Acquire) != NOT_YET)?;
        match QUEUED_STEP.load(Ordering::Acquire) {
            1 => {}
            11 => return Err("the rig did not start"),
            12 => return Err("the caller could not grant itself a capability to send"),
            13 => return Err("the call did not end in Deadline"),
            15 => return Err("the descriptor does not name the capability that came back"),
            _ => return Err("the capability the withdrawn call moved is not back with the caller exactly once"),
        }
        crate::ktest::wait("the server never took a call", || FIRST_OP.load(Ordering::Acquire) != NOT_YET)?;
        if FIRST_OP.load(Ordering::Acquire) != OP_STOP as i64 {
            return Err("the server still found the withdrawn call in its queue");
        }
        Ok(())
    }
}

static DIRECT_STEP: AtomicI64 = AtomicI64::new(NOT_YET);
static DIRECT_HITS: [AtomicU32; 2] = [const { AtomicU32::new(0) }; 2];

fn direct_client(_: usize) {
    let Ok(ep) = start(DIRECT) else {
        DIRECT_STEP.store(11, Ordering::Release);
        return;
    };
    let before = azos_syscall::ipc_v2::wait_hits_of(slot());
    let mut m = request(OP_ECHO, 9, 0);
    let rc = call(ep, &mut m);
    let after = azos_syscall::ipc_v2::wait_hits_of(slot());
    DIRECT_HITS[0].store(after.0.wrapping_sub(before.0), Ordering::Release);
    DIRECT_HITS[1].store(after.1.wrapping_sub(before.1), Ordering::Release);
    DIRECT_STEP.store(if rc == 0 && m.words[0] == 10 { 1 } else { 12 }, Ordering::Release);
    let _ = stop(DIRECT, ep);
}

azos_ktest::ktest_late! {
    fn a_user_call_without_a_deadline_takes_the_handoff() {
        azos_sched::task_create_affinity("ipcdl-direct", direct_client, 0, PRIO, -1);
        crate::ktest::wait("the caller never returned", || DIRECT_STEP.load(Ordering::Acquire) != NOT_YET)?;
        match DIRECT_STEP.load(Ordering::Acquire) {
            1 => {}
            11 => return Err("the rig did not start"),
            _ => return Err("the call without a deadline was not served"),
        }
        if DIRECT_HITS[0].load(Ordering::Acquire) != 0 {
            return Err("a call without a deadline slept on a timer");
        }
        if DIRECT_HITS[1].load(Ordering::Acquire) != 1 {
            return Err("a call without a deadline did not take the direct hand-off");
        }
        Ok(())
    }
}

static LEND_STEP: AtomicI64 = AtomicI64::new(NOT_YET);

fn lend_client(_: usize) {
    let me = azos_sched::current_task_tid();
    if azos_ipc::endpoint::endpoint_named_cap(me, CapPerms::READ, CYCLE_EP).is_none() {
        LEND_STEP.store(11, Ordering::Release);
        return;
    }
    let Ok(ep) = start(LEND) else {
        LEND_STEP.store(11, Ordering::Release);
        return;
    };
    let mut untimed = request(OP_EDGE, 0, 0);
    let mut timed = request(OP_EDGE, 0, now_ns() + 1_000_000_000);
    let mut cycle = request(OP_CYCLE, 0, 0);
    let step = if call(ep, &mut untimed) != 0 || untimed.words[0] != 1 {
        12
    } else if call(ep, &mut timed) != 0 || timed.words[0] != 1 {
        13
    } else if call(ep, &mut cycle) != 0 || cycle.words[0] as i64 != Status::Deadlock.to_syscall_ret() {
        14
    } else {
        1
    };
    let _ = stop(LEND, ep);
    LEND_STEP.store(step, Ordering::Release);
}

azos_ktest::ktest_late! {
    fn descriptor_lending_rejects_cycles() {
        azos_sched::task_create_affinity("ipc-lend-root", lend_client, 0, PRIO, -1);
        crate::ktest::wait("the caller never returned", || LEND_STEP.load(Ordering::Acquire) != NOT_YET)?;
        match LEND_STEP.load(Ordering::Acquire) {
            1 => Ok(()),
            11 => Err("the rig did not start"),
            12 => Err("untimed descriptor call has no wait edge"),
            13 => Err("timed descriptor call has no wait edge"),
            _ => Err("untimed descriptor cycle did not return Deadlock"),
        }
    }
}

static TAKES_STEP: AtomicI64 = AtomicI64::new(NOT_YET);

fn takes_client(_: usize) {
    let me = azos_sched::current_task_tid();
    let step: Result<(), i64> = (|| {
        let ep = start(TAKES).map_err(|_| 11)?;
        // The first exchange leaves the server with its accept declared: no capability.
        if call(ep, &mut request(OP_ECHO, 0, 0)) != 0 {
            return Err(12);
        }
        let (c, obj) = object_to_send(me).ok_or(13)?;
        let held = cap_store::occupied(me);
        let mut m = request(OP_ECHO, 0, 0);
        m.n_caps = 1;
        m.caps[0] = CapDesc { handle: azos_syscall::caps::seal_handle(me, c.raw()), mode: CAP_MODE_MOVE | CAP_MODE_SAME_RIGHTS, _pad: 0, rights: 0, _pad2: 0, expiry_ns: 0 };
        if call(ep, &mut m) != Status::MsgForm.to_syscall_ret() {
            return Err(14);
        }
        if cap_store::occupied(me) != held || cap_store::get(me, c, CapPerms::READ) != Ok(obj) {
            return Err(15);
        }
        stop(TAKES, ep).map_err(|_| 16)
    })();
    TAKES_STEP.store(step.err().unwrap_or(1), Ordering::Release);
}

azos_ktest::ktest_late! {
    fn undeclared_cap_call_is_refused() {
        if !may_carry_caps() {
            return Ok(());
        }
        azos_sched::task_create_affinity("ipcdl-takes", takes_client, 0, PRIO, -1);
        crate::ktest::wait("the caller never returned", || TAKES_STEP.load(Ordering::Acquire) != NOT_YET)?;
        match TAKES_STEP.load(Ordering::Acquire) {
            1 => Ok(()),
            14 => Err("a server that declared no capability was sent one"),
            15 => Err("the refused capability is not where it was"),
            16 => Err("the server did not serve the call after the refused one"),
            _ => Err("the rig did not start"),
        }
    }
}
