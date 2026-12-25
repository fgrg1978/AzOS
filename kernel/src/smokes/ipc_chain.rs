// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Kernel tasks make descriptor-form calls through `syscall_dispatch_out`, the arm ring 3 reaches.
//! Canary `canary=ipc-chain-canary`: a nested call is not held to the ceiling, the inflated one is queued and the test is `not ok`.
//! Canary `canary=ipc-late-canary`: no answer is late, `not ok`.
//! Canary `canary=ipc-budget-canary`: the server spends the root's whole reservation and the root is throttled, `not ok`.
//! Canary `canary=ipc-chain-canary`: the actuator reads no deadline, `not ok`.
//! Canary `canary=ipc-reg-reply-canary`: the register reply answers it, `not ok`.
//! Canary `canary=ipc-hosted-chain-canary`: the stop is refused `Deadline` before the gate, `not ok`.

use core::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};

use azos_abi::error::Status;
use azos_abi::ipc_msg::{MsgDesc, MSG_LATE, MSG_VERSION};
use azos_abi::syscall_nr::{SYS_IPC_ACCEPT, SYS_IPC_CALL, SYS_IPC_REPLY};
use azos_caps::cap::CapPerms;
use azos_syscall::SyscallOut;

const PRIO: u32 = 12;
const NOT_YET: i64 = i64::MIN;
/// A result word a task has not written yet.
const UNSET: i64 = -12345;
/// The task's reservation was refused.
const NO_RESERVATION: i64 = -12346;

fn dispatch(num: u64, a: [u64; 6], out: &mut SyscallOut) -> i64 {
    let regs = azos_sched::UserRegs::default();
    azos_syscall::syscall_dispatch_out(num, a[0], a[1], a[2], a[3], a[4], a[5], 0, 0, &regs, out)
}

fn now_ns() -> u64 {
    azos_abi::time::ticks_to_ns(azos_time::now(), azos_time::TIMER_FREQ)
}

fn client_cap(name: &[u8]) -> Option<u64> {
    let me = azos_sched::current_task_tid();
    azos_ipc::endpoint::endpoint_named_cap(me, CapPerms::WRITE, name).map(|c| azos_syscall::caps::seal_handle(azos_sched::current_task_tid(), c.raw()))
}

fn serve(name: &[u8]) -> bool {
    let me = azos_sched::current_task_tid();
    azos_ipc::endpoint::endpoint_named_cap(me, CapPerms::READ, name).is_some()
}

const HOPS: usize = 3;
const CH_EPS: [&[u8]; HOPS] = [b"r1.s1", b"r1.s2", b"r1.s3"];
const INFLATE_NS: u64 = 5_000_000_000;

static CH_READY: [AtomicBool; HOPS] = [const { AtomicBool::new(false) }; HOPS];
/// The deadline each server read in the descriptor it accepted.
static CH_SEEN: [AtomicU64; HOPS] = [const { AtomicU64::new(0) }; HOPS];
/// Inflated nested call: its return, the kind word and deadline it read back, and its receipt.
static CH_INFL_RC: [AtomicI64; HOPS] = [const { AtomicI64::new(NOT_YET) }; HOPS];
static CH_INFL_KIND: [AtomicU64; HOPS] = [const { AtomicU64::new(0) }; HOPS];
static CH_INFL_DL: [AtomicU64; HOPS] = [const { AtomicU64::new(0) }; HOPS];
static CH_INFL_RECEIPT: [AtomicU64; HOPS] = [const { AtomicU64::new(0) }; HOPS];
/// The task each server ran as: a receipt is resolved for the task it was handed to.
static CH_TID: [AtomicU64; HOPS] = [const { AtomicU64::new(0) }; HOPS];
/// What the nested call with no deadline returned, and the answer it read.
static CH_INH_RC: [AtomicI64; HOPS] = [const { AtomicI64::new(NOT_YET) }; HOPS];
static CH_INH_ANS: [AtomicU64; HOPS] = [const { AtomicU64::new(0) }; HOPS];
static CH_DONE: [AtomicBool; HOPS] = [const { AtomicBool::new(false) }; HOPS];
static CH_DEADLINE: AtomicU64 = AtomicU64::new(0);
static CH_CLIENT_RC: AtomicI64 = AtomicI64::new(NOT_YET);
static CH_CLIENT_ANS: AtomicU64 = AtomicU64::new(0);

fn desc(words0: u64, deadline: u64) -> MsgDesc {
    let mut m = MsgDesc { version: MSG_VERSION, n_words: 1, deadline, ..MsgDesc::default() };
    m.words[0] = words0;
    m
}

fn ch_server(k: usize) {
    if !serve(CH_EPS[k]) {
        return;
    }
    CH_READY[k].store(true, Ordering::Release);
    let mut m = MsgDesc { version: azos_abi::ipc_msg::MSG_VERSION, ..MsgDesc::default() };
    let mut out = SyscallOut::new();
    let h = dispatch(SYS_IPC_ACCEPT, [&mut m as *mut MsgDesc as u64, 0, 0, 0, 0, 0], &mut out);
    if h < 0 {
        return;
    }
    CH_SEEN[k].store(m.deadline, Ordering::Release);
    if k + 1 < HOPS {
        match client_cap(CH_EPS[k + 1]) {
            None => {
                CH_INFL_RC[k].store(UNSET, Ordering::Release);
            }
            Some(ep) => {
                let mut n = desc(0xBAD, m.deadline + INFLATE_NS);
                let rc = dispatch(SYS_IPC_CALL, [ep, &mut n as *mut MsgDesc as u64, 0, 0, 0, 0], &mut out);
                CH_INFL_KIND[k].store(n.words[1], Ordering::Relaxed);
                CH_INFL_DL[k].store(n.deadline, Ordering::Relaxed);
                CH_INFL_RECEIPT[k].store(n.words[0], Ordering::Relaxed);
                CH_TID[k].store(azos_sched::current_task_slot().map_or(0, |(_, t)| u64::from(t)), Ordering::Relaxed);
                CH_INFL_RC[k].store(rc, Ordering::Release);
                let mut n2 = desc(0xC0DE, 0);
                let rc2 = dispatch(SYS_IPC_CALL, [ep, &mut n2 as *mut MsgDesc as u64, 0, 0, 0, 0], &mut out);
                CH_INH_ANS[k].store(n2.words[0], Ordering::Relaxed);
                CH_INH_RC[k].store(rc2, Ordering::Release);
            }
        }
    }
    let r = desc(0x100 + k as u64, 0);
    dispatch(SYS_IPC_REPLY, [h as u64, &r as *const MsgDesc as u64, 0, 0, 0, 0], &mut out);
    CH_DONE[k].store(true, Ordering::Release);
}

fn ch_client(_: usize) {
    let Some(ep) = client_cap(CH_EPS[0]) else {
        CH_CLIENT_RC.store(UNSET, Ordering::Release);
        return;
    };
    let d = now_ns() + 2_000_000_000;
    CH_DEADLINE.store(d, Ordering::Release);
    let mut m = desc(0x1, d);
    let mut out = SyscallOut::new();
    let rc = dispatch(SYS_IPC_CALL, [ep, &mut m as *mut MsgDesc as u64, 0, 0, 0, 0], &mut out);
    CH_CLIENT_ANS.store(m.words[0], Ordering::Relaxed);
    CH_CLIENT_RC.store(rc, Ordering::Release);
}

/// Timing margins need one hart under `-icount shift=0,sleep=off`. With more harts online the host's load would decide the verdict, so these skip.
fn deterministic_clock() -> Result<(), &'static str> {
    let online = (0..azos_percpu::nr_cpu_ids()).filter(|&c| azos_percpu::cpu_online(c)).count();
    if online > 1 {
        return azos_ktest::skip!("timing margins need one hart on a deterministic clock (gate: -icount shift=0,sleep=off)");
    }
    Ok(())
}

azos_ktest::ktest_late! {
    fn ipc_chain_holds_a_nested_call_to_the_ceiling() {
        for k in (0..HOPS).rev() {
            let name = ["r1-s1", "r1-s2", "r1-s3"][k];
            azos_sched::task_create_affinity(name, ch_server, k, PRIO, -1);
            crate::ktest::wait("a server never claimed its endpoint", || CH_READY[k].load(Ordering::Acquire))?;
        }
        azos_sched::task_create_affinity("r1-cli", ch_client, 0, PRIO, -1);
        crate::ktest::wait("the client's call was never answered", || CH_CLIENT_RC.load(Ordering::Acquire) != NOT_YET)?;
        crate::ktest::wait("a server never finished", || CH_DONE.iter().all(|d| d.load(Ordering::Acquire)))?;
        if CH_CLIENT_RC.load(Ordering::Acquire) != 0 || CH_CLIENT_ANS.load(Ordering::Relaxed) != 0x100 {
            return Err("the client did not get the first server's answer");
        }
        let d = CH_DEADLINE.load(Ordering::Acquire);
        for k in 0..HOPS {
            if CH_SEEN[k].load(Ordering::Acquire) != d {
                return Err("a server did not read the client's deadline in the descriptor it accepted");
            }
        }
        for k in 0..HOPS - 1 {
            if CH_INFL_RC[k].load(Ordering::Acquire) != Status::Admission.to_syscall_ret() {
                return Err("a nested call past the ceiling was not refused with Admission");
            }
            if CH_INFL_KIND[k].load(Ordering::Relaxed) != azos_syscall::ipc_deadline::ALT_CEILING
                || CH_INFL_DL[k].load(Ordering::Relaxed) != d
            {
                return Err("the refusal did not offer the ceiling");
            }
            let receipt = CH_INFL_RECEIPT[k].load(Ordering::Relaxed);
            if azos_decision::OWN_IDS {
                // The server's own Domain, and its first refusal: receipt 1, whatever other Domains decided first.
                if receipt != 1 {
                    return Err("the receipt is not the server's Domain's first");
                }
                let tid = CH_TID[k].load(Ordering::Relaxed) as u32;
                let Some(r) = azos_decision::owned::resolve(tid, receipt).and_then(azos_decision::get) else {
                    return Err("the receipt names no record");
                };
                if r.rule != azos_decision::Rule::CallAdmission as u8
                    || r.verdict != azos_decision::Verdict::Refuse as u8
                    || r.n[0] != d + INFLATE_NS
                    || r.n[1] != d
                {
                    return Err("the receipt does not carry the asked deadline and the ceiling");
                }
            } else if receipt != 0 {
                return Err("a receipt was handed out with DECISION_OWN_IDS off");
            }
            if CH_INH_RC[k].load(Ordering::Acquire) != 0 || CH_INH_ANS[k].load(Ordering::Relaxed) != 0x100 + k as u64 + 1 {
                return Err("the nested call with no deadline was not answered by the next server");
            }
        }
        Ok(())
    }
}

const REG_RELAY: &[u8] = b"r1.reg.relay";
const REG_LEAF: &[u8] = b"r1.reg.leaf";
static REG_READY: [AtomicBool; 2] = [const { AtomicBool::new(false) }; 2];
static REG_SEEN: [AtomicU64; 2] = [const { AtomicU64::new(0) }; 2];
static REG_RESULT: [AtomicI64; 2] = [const { AtomicI64::new(NOT_YET) }; 2];
static REG_LEAF_DONE: [AtomicBool; 2] = [const { AtomicBool::new(false) }; 2];

fn register_chain_server(role: usize) {
    if !serve([REG_RELAY, REG_LEAF][role]) { return; }
    REG_READY[role].store(true, Ordering::Release);
    let mut out = SyscallOut::new();
    for pass in 0..2 {
        let mut m = MsgDesc { version: MSG_VERSION, ..MsgDesc::default() };
        let h = dispatch(SYS_IPC_ACCEPT, [&mut m as *mut _ as u64, 0, 0, 0, 0, 0], &mut out);
        if h < 0 { return; }
        if role == 0 {
            let Some(ep) = client_cap(REG_LEAF) else { return };
            let args = [ep, 0, 123, 0, 0, 0];
            let rc = if pass == 0 { dispatch(SYS_IPC_CALL, args, &mut out) }
                else { super::ipc_fastpath::call(SYS_IPC_CALL, args).0 };
            REG_RESULT[pass].store(rc, Ordering::Release);
        } else {
            REG_SEEN[pass].store(m.deadline, Ordering::Release);
            sleep_ms(100);
        }
        let reply = desc(17, 0);
        dispatch(SYS_IPC_REPLY, [h as u64, &reply as *const _ as u64, 0, 0, 0, 0], &mut out);
        if role == 1 { REG_LEAF_DONE[pass].store(true, Ordering::Release); }
    }
}

azos_ktest::ktest_late! {
    fn ipc_nested_register_calls_wait_only_until_the_inherited_deadline() {
        if !azos_limits::IPC_DEADLINE_CHAIN {
            return azos_ktest::skip!("deadline chaining is off");
        }
        deterministic_clock()?;
        for (role, name) in ["reg-relay", "reg-leaf"].iter().enumerate() {
            azos_sched::task_create_affinity(name, register_chain_server, role, PRIO, -1);
            crate::ktest::wait("server never started", || REG_READY[role].load(Ordering::Acquire))?;
        }
        let ep = client_cap(REG_RELAY).ok_or("relay cap")?;
        for pass in 0..2 {
            let deadline = now_ns() + 40_000_000;
            let mut msg = desc(0, deadline);
            let mut out = SyscallOut::new();
            dispatch(SYS_IPC_CALL, [ep, &mut msg as *mut _ as u64, 0, 0, 0, 0], &mut out);
            crate::ktest::wait("leaf never received the nested call", || REG_LEAF_DONE[pass].load(Ordering::Acquire))?;
            crate::ktest::wait("nested call never returned", || REG_RESULT[pass].load(Ordering::Acquire) != NOT_YET)?;
            if REG_SEEN[pass].load(Ordering::Acquire) != deadline
                || REG_RESULT[pass].load(Ordering::Acquire) != Status::Deadline.to_syscall_ret() {
                return Err("register call escaped the inherited deadline");
            }
        }
        Ok(())
    }
}

const LATE_EP: &[u8] = b"r1.late";
const LATE_WINDOW_NS: u64 = 20_000_000;
/// How far past the first call's deadline its reply is given.
const LATE_OVER_NS: u64 = 5_000_000;

static LATE_READY: AtomicBool = AtomicBool::new(false);
static LATE_SERVER_DONE: AtomicBool = AtomicBool::new(false);
static LATE_RC: [AtomicI64; 2] = [const { AtomicI64::new(NOT_YET) }; 2];
static LATE_FLAGS: [AtomicU64; 2] = [const { AtomicU64::new(0) }; 2];
static LATE_DEADLINE: [AtomicU64; 2] = [const { AtomicU64::new(0) }; 2];
static LATE_CALLER: AtomicU64 = AtomicU64::new(0);
static LATE_RETURNED: AtomicU64 = AtomicU64::new(0);

fn sleep_ms(ms: u64) {
    let per_ms = (azos_time::TIMER_FREQ / 1000).max(1);
    let due = azos_time::now() + ms * per_ms;
    azos_sched::task_block(azos_sched::WaitReason::Timer(due));
}

fn late_server(_: usize) {
    if !serve(LATE_EP) {
        return;
    }
    LATE_READY.store(true, Ordering::Release);
    let mut out = SyscallOut::new();
    for n in 0..2 {
        let mut m = MsgDesc { version: azos_abi::ipc_msg::MSG_VERSION, ..MsgDesc::default() };
        let h = dispatch(SYS_IPC_ACCEPT, [&mut m as *mut MsgDesc as u64, 0, 0, 0, 0, 0], &mut out);
        if h < 0 {
            return;
        }
        // The caller's deadline wake withdraws an unanswered call, so the reply is published before it can run.
        let np = (n == 0).then(|| {
            let g = azos_sync::critical_section();
            let past = LATE_DEADLINE[0].load(Ordering::Acquire) + LATE_OVER_NS;
            while now_ns() <= past {
                core::hint::spin_loop();
            }
            g
        });
        let r = desc(0x200 + n, 0);
        dispatch(SYS_IPC_REPLY, [h as u64, &r as *const MsgDesc as u64, 0, 0, 0, 0], &mut out);
        drop(np);
    }
    LATE_SERVER_DONE.store(true, Ordering::Release);
}

fn late_client(_: usize) {
    let Some(ep) = client_cap(LATE_EP) else {
        LATE_RC[0].store(UNSET, Ordering::Release);
        return;
    };
    LATE_CALLER.store(azos_sched::current_task_tid() as u64, Ordering::Release);
    let mut out = SyscallOut::new();
    for n in 0..2usize {
        // The second call's deadline is far: its answer is in time.
        let window = if n == 0 { LATE_WINDOW_NS } else { 10_000_000_000 };
        let d = now_ns() + window;
        LATE_DEADLINE[n].store(d, Ordering::Release);
        let mut m = desc(n as u64, d);
        let rc = dispatch(SYS_IPC_CALL, [ep, &mut m as *mut MsgDesc as u64, 0, 0, 0, 0], &mut out);
        LATE_FLAGS[n].store(m.flags as u64, Ordering::Relaxed);
        if n == 0 {
            LATE_RETURNED.store(now_ns(), Ordering::Relaxed);
        }
        LATE_RC[n].store(rc, Ordering::Release);
    }
}

azos_ktest::ktest_late! {
    fn ipc_late_answer_says_so() {
        deterministic_clock()?;
        let records_before = late_records();
        azos_sched::task_create_affinity("r1-late-srv", late_server, 0, PRIO, -1);
        crate::ktest::wait("the server never claimed its endpoint", || LATE_READY.load(Ordering::Acquire))?;
        azos_sched::task_create_affinity("r1-late-cli", late_client, 0, PRIO, -1);
        crate::ktest::wait("the calls were never answered", || LATE_RC.iter().all(|r| r.load(Ordering::Acquire) != NOT_YET))?;
        crate::ktest::wait("the server never finished", || LATE_SERVER_DONE.load(Ordering::Acquire))?;
        if LATE_RC.iter().any(|r| r.load(Ordering::Acquire) != 0) {
            return Err("a call was not answered");
        }
        if LATE_RETURNED.load(Ordering::Relaxed) <= LATE_DEADLINE[0].load(Ordering::Acquire) {
            return Err("the first call was answered before its deadline");
        }
        if LATE_FLAGS[0].load(Ordering::Relaxed) & MSG_LATE as u64 == 0 {
            return Err("an answer past its deadline did not carry MSG_LATE");
        }
        if LATE_FLAGS[1].load(Ordering::Relaxed) & MSG_LATE as u64 != 0 {
            return Err("an answer in time carried MSG_LATE");
        }
        let (n, ceiling) = (late_records() - records_before, LATE_DEADLINE[0].load(Ordering::Acquire));
        if n != 1 {
            return Err("an answer past its deadline did not write exactly one record");
        }
        let mut ok = false;
        azos_decision::for_each(|r| {
            ok |= r.rule == azos_decision::Rule::CallAdmission as u8
                && r.verdict == azos_decision::Verdict::Admit as u8
                && r.subject as u64 == LATE_CALLER.load(Ordering::Acquire)
                && r.n[0] == ceiling
                && r.n[1] > ceiling
                && r.n[2] >> 32 == azos_syscall::ipc_deadline::ALT_LATE;
        });
        if ok { Ok(()) } else { Err("the record does not carry the ceiling, the instant and the late kind") }
    }
}

fn late_records() -> usize {
    let mut n = 0;
    azos_decision::for_each(|r| {
        if r.rule == azos_decision::Rule::CallAdmission as u8
            && r.verdict == azos_decision::Verdict::Admit as u8
            && r.n[2] >> 32 == azos_syscall::ipc_deadline::ALT_LATE
        {
            n += 1;
        }
    });
    n
}

const DIE_EP: &[u8] = b"r1.die";
static DIE_READY: AtomicBool = AtomicBool::new(false);
static DIE_SLOT: AtomicU64 = AtomicU64::new(u64::MAX);
static DIE_TID: AtomicU64 = AtomicU64::new(0);
static DIE_HELD: AtomicBool = AtomicBool::new(false);
static DIE_RC: AtomicI64 = AtomicI64::new(NOT_YET);

fn die_server(_: usize) {
    if !serve(DIE_EP) {
        return;
    }
    DIE_READY.store(true, Ordering::Release);
    let mut m = MsgDesc { version: azos_abi::ipc_msg::MSG_VERSION, ..MsgDesc::default() };
    let mut out = SyscallOut::new();
    let h = dispatch(SYS_IPC_ACCEPT, [&mut m as *mut MsgDesc as u64, 0, 0, 0, 0, 0], &mut out);
    if h < 0 {
        return;
    }
    let (idx, tid) = azos_sched::current_task_slot().unwrap_or((usize::MAX, 0));
    DIE_HELD.store(matches!(azos_ipc::fastcall::held(idx, tid), azos_ipc::fastcall::Held::Live { .. }), Ordering::Release);
    DIE_TID.store(tid as u64, Ordering::Relaxed);
    DIE_SLOT.store(idx as u64, Ordering::Release);
}

fn die_client(_: usize) {
    let Some(ep) = client_cap(DIE_EP) else {
        DIE_RC.store(UNSET, Ordering::Release);
        return;
    };
    let mut m = desc(1, now_ns() + 2_000_000_000);
    let mut out = SyscallOut::new();
    let rc = dispatch(SYS_IPC_CALL, [ep, &mut m as *mut MsgDesc as u64, 0, 0, 0, 0], &mut out);
    DIE_RC.store(rc, Ordering::Release);
}

azos_ktest::ktest_late! {
    fn ipc_chain_server_death_ends_the_warrant() {
        azos_sched::task_create_affinity("r1-die-srv", die_server, 0, PRIO, -1);
        crate::ktest::wait("the server never claimed its endpoint", || DIE_READY.load(Ordering::Acquire))?;
        azos_sched::task_create_affinity("r1-die-cli", die_client, 0, PRIO, -1);
        crate::ktest::wait("the call was never completed", || DIE_RC.load(Ordering::Acquire) != NOT_YET)?;
        if DIE_RC.load(Ordering::Acquire) != Status::PeerDied.to_syscall_ret() {
            return Err("the caller of a server that died did not get PeerDied");
        }
        if !DIE_HELD.load(Ordering::Acquire) {
            return Err("the server did not work under its warrant while it held it");
        }
        let (idx, tid) = (DIE_SLOT.load(Ordering::Acquire) as usize, DIE_TID.load(Ordering::Relaxed) as u32);
        if azos_ipc::fastcall::held(idx, tid) != azos_ipc::fastcall::Held::None {
            return Err("a server that died still holds a live warrant");
        }
        Ok(())
    }
}

const BUD_EP: &[u8] = b"r1.budget";
const BUD_CALL_US: u64 = 2_000;
const BUD_SPIN_US: u64 = 10_000;
const BUD_SERVER_PRIO: u32 = 8;

static BUD_READY: AtomicBool = AtomicBool::new(false);
static BUD_SERVER_DONE: AtomicBool = AtomicBool::new(false);
static BUD_RC: AtomicI64 = AtomicI64::new(NOT_YET);
static BUD_ELAPSED_NS: AtomicU64 = AtomicU64::new(0);
static BUD_ROOT: AtomicU64 = AtomicU64::new(0);
static BUD_T_ACCEPT: AtomicU64 = AtomicU64::new(0);
static BUD_T_SPUN: AtomicU64 = AtomicU64::new(0);
static BUD_T0: AtomicU64 = AtomicU64::new(0);
static BUD_LEFT_BEFORE: AtomicU64 = AtomicU64::new(0);
static BUD_LEFT_AFTER: AtomicU64 = AtomicU64::new(0);
/// The counter-offer of a refused call: its kind and the low half of its value.
static BUD_REFUSAL: AtomicU64 = AtomicU64::new(0);

/// Passive: a budget per call and no reservation. It spins, so the work stays on the donated budget.
fn bud_server(_: usize) {
    let me = azos_sched::current_task_tid();
    if let Some(idx) = azos_sched::idx_for_tid(me) {
        if let Some(sc) = azos_sched::classes::sc_of(idx) {
            sc.set_call_budget(BUD_CALL_US);
        }
    }
    if !serve(BUD_EP) {
        return;
    }
    BUD_READY.store(true, Ordering::Release);
    let mut m = MsgDesc { version: azos_abi::ipc_msg::MSG_VERSION, ..MsgDesc::default() };
    let mut out = SyscallOut::new();
    let h = dispatch(SYS_IPC_ACCEPT, [&mut m as *mut MsgDesc as u64, 0, 0, 0, 0, 0], &mut out);
    if h < 0 {
        return;
    }
    BUD_T_ACCEPT.store(now_ns(), Ordering::Relaxed);
    let per_us = (azos_time::TIMER_FREQ / 1_000_000).max(1);
    let until = azos_time::now() + BUD_SPIN_US * per_us;
    while azos_time::now() < until {
        core::hint::spin_loop();
    }
    BUD_T_SPUN.store(now_ns(), Ordering::Relaxed);
    let r = desc(0x300, 0);
    dispatch(SYS_IPC_REPLY, [h as u64, &r as *const MsgDesc as u64, 0, 0, 0, 0], &mut out);
    BUD_SERVER_DONE.store(true, Ordering::Release);
}

/// 8 ms in 40 ms. The server's 10 ms of work would use that up if it ran on the root's reservation the whole call. The numbers sit above the millisecond or two a call costs on an emulated hart.
fn bud_root(_: usize) {
    use azos_sched::rt::{self, Reservation};
    let me = azos_sched::idx_for_tid(azos_sched::current_task_tid()).unwrap_or(usize::MAX);
    let r = Reservation { runtime_us: 8_000, period_us: 40_000, deadline_us: 0, cpu_mask: 1, band: false, level: PRIO };
    if rt::reserve(me, r).is_err() {
        BUD_RC.store(NO_RESERVATION, Ordering::Release);
        return;
    }
    let Some(ep) = client_cap(BUD_EP) else {
        BUD_RC.store(UNSET, Ordering::Release);
        return;
    };
    // A reservation refreshes on wake only after its period, or when the budget left is too much for the time left. Sleep one period so the call starts from a full one.
    sleep_ms(45);
    BUD_ROOT.store(azos_sched::current_task_tid() as u64, Ordering::Release);
    BUD_LEFT_BEFORE.store(rt::running_reservation(me).map_or(u64::MAX, |(l, _)| l), Ordering::Relaxed);
    let t0 = now_ns();
    BUD_T0.store(t0, Ordering::Relaxed);
    let mut m = desc(1, t0 + 200_000_000);
    let mut out = SyscallOut::new();
    let rc = dispatch(SYS_IPC_CALL, [ep, &mut m as *mut MsgDesc as u64, 0, 0, 0, 0], &mut out);
    BUD_ELAPSED_NS.store(now_ns() - t0, Ordering::Relaxed);
    BUD_LEFT_AFTER.store(rt::running_reservation(me).map_or(u64::MAX, |(l, _)| l), Ordering::Relaxed);
    BUD_REFUSAL.store(m.words[1] << 32 | (m.words[2] & 0xFFFF_FFFF), Ordering::Relaxed);
    BUD_RC.store(rc, Ordering::Release);
}

azos_ktest::ktest_late! {
    fn ipc_call_budget_stops_the_donation_and_keeps_the_roots_budget() {
        deterministic_clock()?;
        if !azos_limits::IPC_CALL_BUDGET_ENFORCE {
            return Err("Kconfig IPC_CALL_BUDGET_ENFORCE is off in this ktest kernel");
        }
        let (stops_before, records_before) = (azos_sched::rt::call_budget_stops(), budget_records());
        // Above the runner, and every fair task, once it is off the root's reservation. At the runner's priority it would wait out the runner's sleep.
        azos_sched::task_create_affinity("r1-bud-srv", bud_server, 0, BUD_SERVER_PRIO, -1);
        crate::ktest::wait("the server never claimed its endpoint", || BUD_READY.load(Ordering::Acquire))?;
        azos_sched::task_create_affinity("r1-bud-root", bud_root, 0, PRIO, -1);
        crate::ktest::wait("the call was never answered", || BUD_RC.load(Ordering::Acquire) != NOT_YET)?;
        match BUD_RC.load(Ordering::Acquire) {
            0 => {}
            NO_RESERVATION => return Err("the root's reservation was refused"),
            rc => {
                azos_records::kprintln!("# r1-budget: the root's call returned {} (offer kind/value {:#x})", rc, BUD_REFUSAL.load(Ordering::Relaxed));
                return Err("the call was not answered");
            }
        }
        crate::ktest::wait("the server never finished", || BUD_SERVER_DONE.load(Ordering::Acquire))?;
        if azos_sched::rt::call_budget_stops() != stops_before + 1 {
            return Err("the donation to the server was not stopped when the call used its budget");
        }
        let elapsed_ms = BUD_ELAPSED_NS.load(Ordering::Relaxed) / 1_000_000;
        if elapsed_ms >= 30 {
            let t0 = BUD_T0.load(Ordering::Relaxed);
            azos_records::kprintln!("# r1-budget: the root's call took {} ms; budget left before {} after {} ticks; server accepted at {} us, spun until {} us",
                elapsed_ms, BUD_LEFT_BEFORE.load(Ordering::Relaxed), BUD_LEFT_AFTER.load(Ordering::Relaxed),
                BUD_T_ACCEPT.load(Ordering::Relaxed).saturating_sub(t0) / 1000, BUD_T_SPUN.load(Ordering::Relaxed).saturating_sub(t0) / 1000);

            return Err("the root's call waited for its reservation to be replenished: it was throttled for the server's work");
        }
        if budget_records() != records_before + 1 {
            return Err("the stop did not write exactly one record");
        }
        let mut spent_ok = false;
        azos_decision::for_each(|r| {
            spent_ok |= r.rule == azos_decision::Rule::CallAdmission as u8
                && r.verdict == azos_decision::Verdict::Admit as u8
                && r.n[2] >> 32 == azos_syscall::ipc_deadline::ALT_BUDGET
                && r.n[0] == BUD_CALL_US
                && r.n[1] >= BUD_CALL_US
                && r.n[1] < 4 * BUD_CALL_US;
        });
        if spent_ok { Ok(()) } else { Err("the record does not carry the budget and a spent time just past it") }
    }
}

fn budget_records() -> usize {
    let mut n = 0;
    azos_decision::for_each(|r| {
        if r.rule == azos_decision::Rule::CallAdmission as u8
            && r.verdict == azos_decision::Verdict::Admit as u8
            && r.n[2] >> 32 == azos_syscall::ipc_deadline::ALT_BUDGET
        {
            n += 1;
        }
    });
    n
}

const DM_FILTER: &[u8] = b"r1.dm.filter";
const DM_ACT: &[u8] = b"r1.dm.act";
const DM_PERIODS: usize = 40;
const DM_PERIOD_MS: u64 = 20;
/// Sized for an emulated hart in real time, where a call costs a millisecond or two of its caller's budget.
const DM_WINDOW_NS: u64 = 15_000_000;
const DM_FILTER_BUDGET_US: u64 = 3_000;
const DM_ACT_BUDGET_US: u64 = 2_000;
const DM_FILTER_WORK_US: u64 = 200;
const DM_ACT_WORK_US: u64 = 100;
/// A deadline no server can afford: 100 us ahead against a 3 ms budget.
const DM_FLOOD_NS: u64 = 100_000;

static DM_ACT_READY: AtomicBool = AtomicBool::new(false);
static DM_FILTER_READY: AtomicBool = AtomicBool::new(false);
static DM_STOP: AtomicBool = AtomicBool::new(false);
static DM_LOOP_DONE: AtomicBool = AtomicBool::new(false);
/// Periods answered, answered late, and answered with the actuator's deadline.
static DM_OK: AtomicU64 = AtomicU64::new(0);
static DM_LATE: AtomicU64 = AtomicU64::new(0);
static DM_REACHED: AtomicU64 = AtomicU64::new(0);
static DM_LOOP_RC: AtomicI64 = AtomicI64::new(0);
/// Flood: calls refused, refusals whose receipt is a call-admission record, offers taken and admitted.
static DM_REFUSED: AtomicU64 = AtomicU64::new(0);
static DM_RECEIPTS: AtomicU64 = AtomicU64::new(0);
static DM_TAKEN: AtomicU64 = AtomicU64::new(0);
/// Refusals whose offer was at least the server's budget past the call.
static DM_OFFERS_OK: AtomicU64 = AtomicU64::new(0);

fn spin_us(us: u64) {
    let per_us = (azos_time::TIMER_FREQ / 1_000_000).max(1);
    let until = azos_time::now() + us * per_us;
    while azos_time::now() < until {
        core::hint::spin_loop();
    }
}

fn set_budget(us: u64) {
    let me = azos_sched::current_task_tid();
    if let Some(idx) = azos_sched::idx_for_tid(me) {
        if let Some(sc) = azos_sched::classes::sc_of(idx) {
            sc.set_call_budget(us);
        }
    }
}

fn dm_act(_: usize) {
    set_budget(DM_ACT_BUDGET_US);
    if !serve(DM_ACT) {
        return;
    }
    DM_ACT_READY.store(true, Ordering::Release);
    let mut out = SyscallOut::new();
    while !DM_STOP.load(Ordering::Acquire) {
        let mut m = MsgDesc { version: azos_abi::ipc_msg::MSG_VERSION, ..MsgDesc::default() };
        let h = dispatch(SYS_IPC_ACCEPT, [&mut m as *mut MsgDesc as u64, 0, 0, 0, 0, 0], &mut out);
        if h < 0 {
            continue;
        }
        spin_us(DM_ACT_WORK_US);
        let r = desc(m.deadline, 0);
        dispatch(SYS_IPC_REPLY, [h as u64, &r as *const MsgDesc as u64, 0, 0, 0, 0], &mut out);
    }
}

/// Calls the actuator with no deadline of its own, so the call inherits the one it was given.
fn dm_filter(_: usize) {
    set_budget(DM_FILTER_BUDGET_US);
    let Some(act) = client_cap(DM_ACT) else { return };
    if !serve(DM_FILTER) {
        return;
    }
    DM_FILTER_READY.store(true, Ordering::Release);
    let mut out = SyscallOut::new();
    while !DM_STOP.load(Ordering::Acquire) {
        let mut m = MsgDesc { version: azos_abi::ipc_msg::MSG_VERSION, ..MsgDesc::default() };
        let h = dispatch(SYS_IPC_ACCEPT, [&mut m as *mut MsgDesc as u64, 0, 0, 0, 0, 0], &mut out);
        if h < 0 {
            continue;
        }
        spin_us(DM_FILTER_WORK_US);
        let mut n = desc(0, 0);
        let rc = dispatch(SYS_IPC_CALL, [act, &mut n as *mut MsgDesc as u64, 0, 0, 0, 0], &mut out);
        let r = desc(if rc == 0 { n.words[0] } else { u64::MAX }, 0);
        dispatch(SYS_IPC_REPLY, [h as u64, &r as *const MsgDesc as u64, 0, 0, 0, 0], &mut out);
    }
}

/// Stops when the loop does. On one hart it outranks the test runner and would starve it.
fn dm_flood(_: usize) {
    let Some(ep) = client_cap(DM_FILTER) else { return };
    let me = azos_sched::current_task_slot().map_or(0, |(_, t)| t);
    let mut out = SyscallOut::new();
    while !DM_STOP.load(Ordering::Acquire) && !DM_LOOP_DONE.load(Ordering::Acquire) {
        let asked_at = now_ns();
        let mut m = desc(1, asked_at + DM_FLOOD_NS);
        let rc = dispatch(SYS_IPC_CALL, [ep, &mut m as *mut MsgDesc as u64, 0, 0, 0, 0], &mut out);
        if rc == Status::Admission.to_syscall_ret() {
            DM_REFUSED.fetch_add(1, Ordering::Relaxed);
            let held = !azos_decision::OWN_IDS
                || azos_decision::owned::resolve(me, m.words[0])
                    .and_then(azos_decision::get)
                    .is_some_and(|r| r.rule == azos_decision::Rule::CallAdmission as u8);
            if held {
                DM_RECEIPTS.fetch_add(1, Ordering::Relaxed);
            }
            // The offer is the deadline the server can meet: its budget past the instant of the refusal.
            if m.deadline >= asked_at + DM_FILTER_BUDGET_US * 1_000 {
                DM_OFFERS_OK.fetch_add(1, Ordering::Relaxed);
            }
            // An emulated hart spends more than a server's budget between the refusal and the next call, so the offer is taken with a margin. The value itself is checked above.
            let mut again = desc(1, m.deadline + 10_000_000);
            if dispatch(SYS_IPC_CALL, [ep, &mut again as *mut MsgDesc as u64, 0, 0, 0, 0], &mut out) == 0 {
                DM_TAKEN.fetch_add(1, Ordering::Relaxed);
            }
        }
        azos_sched::task_yield();
    }
}

fn dm_loop(_: usize) {
    use azos_sched::rt::{self, Reservation};
    let me = azos_sched::idx_for_tid(azos_sched::current_task_tid()).unwrap_or(usize::MAX);
    // A relative deadline inside the call's window. A call whose deadline is before its reservation's is refused: the budget is promised only by then.
    let r = Reservation { runtime_us: 6_000, period_us: DM_PERIOD_MS * 1_000, deadline_us: 10_000, cpu_mask: 1, band: false, level: PRIO };
    if rt::reserve(me, r).is_err() {
        DM_LOOP_RC.store(NO_RESERVATION, Ordering::Release);
        DM_LOOP_DONE.store(true, Ordering::Release);
        return;
    }
    let Some(ep) = client_cap(DM_FILTER) else {
        DM_LOOP_RC.store(UNSET, Ordering::Release);
        DM_LOOP_DONE.store(true, Ordering::Release);
        return;
    };
    let mut out = SyscallOut::new();
    // Past one period, so the reservation is released afresh.
    sleep_ms(DM_PERIOD_MS + 5);
    for _ in 0..DM_PERIODS {
        let release = now_ns();
        let d = release + DM_WINDOW_NS;
        let mut m = desc(1, d);
        let rc = dispatch(SYS_IPC_CALL, [ep, &mut m as *mut MsgDesc as u64, 0, 0, 0, 0], &mut out);
        if rc != 0 {
            DM_LOOP_RC.store(rc, Ordering::Release);
            break;
        }
        DM_OK.fetch_add(1, Ordering::Relaxed);
        if m.flags & MSG_LATE != 0 {
            DM_LATE.fetch_add(1, Ordering::Relaxed);
        }
        if m.words[0] == d {
            DM_REACHED.fetch_add(1, Ordering::Relaxed);
        }
        let next = release + DM_PERIOD_MS * 1_000_000;
        let now = now_ns();
        if next > now {
            sleep_ms((next - now) / 1_000_000);
        }
    }
    DM_LOOP_DONE.store(true, Ordering::Release);
}

azos_ktest::ktest_late! {
    fn ipc_chain_demonstrator() {
        deterministic_clock()?;
        azos_sched::task_create_affinity("r1-dm-act", dm_act, 0, BUD_SERVER_PRIO, -1);
        crate::ktest::wait("the actuator never claimed its endpoint", || DM_ACT_READY.load(Ordering::Acquire))?;
        azos_sched::task_create_affinity("r1-dm-filter", dm_filter, 0, BUD_SERVER_PRIO, -1);
        crate::ktest::wait("the filter never claimed its endpoint", || DM_FILTER_READY.load(Ordering::Acquire))?;
        azos_sched::task_create_affinity("r1-dm-flood", dm_flood, 0, PRIO + 2, -1);
        azos_sched::task_create_affinity("r1-dm-loop", dm_loop, 0, PRIO, -1);
        crate::ktest::wait("the loop never finished its periods", || DM_LOOP_DONE.load(Ordering::Acquire))?;
        DM_STOP.store(true, Ordering::Release);
        match DM_LOOP_RC.load(Ordering::Acquire) {
            0 => {}
            NO_RESERVATION => return Err("the loop's reservation was refused"),
            rc => {
                azos_records::kprintln!("# r1-demo: a period's call returned {}", rc);
                return Err("a period's call was refused or failed");
            }
        }
        if DM_OK.load(Ordering::Relaxed) != DM_PERIODS as u64 {
            return Err("a period was not answered");
        }
        if DM_REACHED.load(Ordering::Relaxed) != DM_PERIODS as u64 {
            return Err("the deadline did not reach the actuator in every period");
        }
        if DM_LATE.load(Ordering::Relaxed) != 0 {
            return Err("an answer came after its deadline");
        }
        let (refused, receipts, taken) = (DM_REFUSED.load(Ordering::Relaxed), DM_RECEIPTS.load(Ordering::Relaxed), DM_TAKEN.load(Ordering::Relaxed));
        if refused == 0 {
            return Err("the flood was never refused: its deadlines were affordable");
        }
        if receipts != refused {
            return Err("a refusal carried no call-admission receipt");
        }
        if DM_OFFERS_OK.load(Ordering::Relaxed) != refused {
            return Err("a counter-offer was nearer than the server's budget");
        }
        if taken == 0 {
            return Err("an offer, taken, was not admitted");
        }
        Ok(())
    }
}

const RR_EP: &[u8] = b"r1.regreply";
static RR_READY: AtomicBool = AtomicBool::new(false);
static RR_REG: AtomicI64 = AtomicI64::new(NOT_YET);
static RR_DESC: AtomicI64 = AtomicI64::new(NOT_YET);
static RR_CLIENT: AtomicI64 = AtomicI64::new(NOT_YET);

fn rr_server(_: usize) {
    if !serve(RR_EP) {
        return;
    }
    RR_READY.store(true, Ordering::Release);
    let mut m = MsgDesc { version: azos_abi::ipc_msg::MSG_VERSION, ..MsgDesc::default() };
    let mut out = SyscallOut::new();
    let h = dispatch(SYS_IPC_ACCEPT, [&mut m as *mut MsgDesc as u64, 0, 0, 0, 0, 0], &mut out);
    if h < 0 {
        return;
    }
    // Register form: a1 = 0, reply words in a2..a5.
    RR_REG.store(dispatch(SYS_IPC_REPLY, [h as u64, 0, 1, 2, 3, 4], &mut out), Ordering::Release);
    let r = desc(0x55, 0);
    RR_DESC.store(dispatch(SYS_IPC_REPLY, [h as u64, &r as *const MsgDesc as u64, 0, 0, 0, 0], &mut out), Ordering::Release);
}

fn rr_client(_: usize) {
    let Some(ep) = client_cap(RR_EP) else {
        RR_CLIENT.store(UNSET, Ordering::Release);
        return;
    };
    let mut m = desc(1, now_ns() + 2_000_000_000);
    let mut out = SyscallOut::new();
    let rc = dispatch(SYS_IPC_CALL, [ep, &mut m as *mut MsgDesc as u64, 0, 0, 0, 0], &mut out);
    RR_CLIENT.store(if rc == 0 { m.words[0] as i64 } else { rc }, Ordering::Release);
}

azos_ktest::ktest_late! {
    fn ipc_chain_register_reply_of_a_deadline_call_is_refused() {
        azos_sched::task_create_affinity("r1-rr-srv", rr_server, 0, PRIO, -1);
        crate::ktest::wait("the server never claimed its endpoint", || RR_READY.load(Ordering::Acquire))?;
        azos_sched::task_create_affinity("r1-rr-cli", rr_client, 0, PRIO, -1);
        crate::ktest::wait("the call was never answered", || RR_CLIENT.load(Ordering::Acquire) != NOT_YET)?;
        crate::ktest::wait("the server never finished", || RR_DESC.load(Ordering::Acquire) != NOT_YET)?;
        if RR_REG.load(Ordering::Acquire) != -1 {
            return Err("the register-form reply answered a call that carries a deadline");
        }
        if RR_DESC.load(Ordering::Acquire) != 0 || RR_CLIENT.load(Ordering::Acquire) != 0x55 {
            return Err("the descriptor reply did not answer it afterwards");
        }
        Ok(())
    }
}

const CN_EP: &[u8] = b"r1.cancel";
const CN_KEY: u64 = 0xC4_0001;
static CN_READY: AtomicBool = AtomicBool::new(false);
static CN_HELD: AtomicBool = AtomicBool::new(false);
static CN_CLIENT_TID: AtomicU64 = AtomicU64::new(0);
static CN_EVENT: AtomicU64 = AtomicU64::new(u64::MAX);
static CN_DONE: AtomicBool = AtomicBool::new(false);
static CN_RELEASED: AtomicBool = AtomicBool::new(false);

fn cn_server(_: usize) {
    let me = azos_sched::current_task_tid();
    let Some(cap) = azos_ipc::endpoint::endpoint_named_cap(me, CapPerms::READ, CN_EP) else { return };
    let Ok(port) = super::ipc_endpoint::new_port() else { return };
    if super::ipc_endpoint::bind(port, azos_abi::syscall_nr::PORT_SRC_ENDPOINT, azos_syscall::caps::seal_handle(azos_sched::current_task_tid(), cap.raw()), CN_KEY) != 0 {
        return;
    }
    CN_READY.store(true, Ordering::Release);
    let mut m = MsgDesc { version: azos_abi::ipc_msg::MSG_VERSION, ..MsgDesc::default() };
    let mut out = SyscallOut::new();
    let h = dispatch(SYS_IPC_ACCEPT, [&mut m as *mut MsgDesc as u64, 0, 0, 0, 0, 0], &mut out);
    if h < 0 {
        return;
    }
    CN_HELD.store(true, Ordering::Release);
    while !CN_RELEASED.load(Ordering::Acquire) {
        sleep_ms(2);
    }
    if let Some((key, ty, code)) = super::ipc_endpoint::wait_event(port, 500) {
        CN_EVENT.store(key << 32 | (ty as u64) << 16 | code as u64, Ordering::Release);
    }
    // The withdrawn caller is still blocked: wake it so it returns.
    azos_sched::wait::wake_fast_ipc_client_tid(CN_CLIENT_TID.load(Ordering::Acquire) as u32, h as u64);
    CN_DONE.store(true, Ordering::Release);
}

fn cn_client(_: usize) {
    let Some(ep) = client_cap(CN_EP) else { return };
    CN_CLIENT_TID.store(azos_sched::current_task_tid() as u64, Ordering::Release);
    let mut m = desc(1, now_ns() + 2_000_000_000);
    let mut out = SyscallOut::new();
    let _ = dispatch(SYS_IPC_CALL, [ep, &mut m as *mut MsgDesc as u64, 0, 0, 0, 0], &mut out);
}

azos_ktest::ktest_late! {
    fn ipc_chain_cancel_notice_reaches_the_server() {
        azos_sched::task_create_affinity("r1-cn-srv", cn_server, 0, PRIO, -1);
        crate::ktest::wait("the server never bound its port", || CN_READY.load(Ordering::Acquire))?;
        azos_sched::task_create_affinity("r1-cn-cli", cn_client, 0, PRIO, -1);
        crate::ktest::wait("the server never took the call", || CN_HELD.load(Ordering::Acquire))?;
        // The caller's exit hook: its call is withdrawn and the server is told.
        azos_ipc::fastcall::release_all(CN_CLIENT_TID.load(Ordering::Acquire) as u32);
        CN_RELEASED.store(true, Ordering::Release);
        crate::ktest::wait("the server never finished", || CN_DONE.load(Ordering::Acquire))?;
        let e = CN_EVENT.load(Ordering::Acquire);
        let want = CN_KEY << 32 | (azos_abi::syscall_nr::PORT_EVENT_CALL_NOTICE as u64) << 16 | Status::Canceled as u64;
        if e == want { Ok(()) } else { Err("no call notice with code Canceled reached the server's port") }
    }
}

const PROXY_EP: &[u8] = b"ipc.lend.proxy";
const PROXY_KEY: u64 = 0xC4_0002;
static PROXY_READY: AtomicBool = AtomicBool::new(false);
static PROXY_RESULT: AtomicI64 = AtomicI64::new(NOT_YET);
/// What the server's accept returned: 0 for a call taken.
static PROXY_ACCEPT: AtomicI64 = AtomicI64::new(NOT_YET);

fn untimed_proxy_server(_: usize) {
    use azos_sched::rt;
    let Some((idx, tid)) = azos_sched::current_task_slot() else { return };
    let Some(cap) = azos_ipc::endpoint::endpoint_named_cap(tid, CapPerms::READ, PROXY_EP) else { return };
    let Ok(port) = super::ipc_endpoint::new_port() else { return };
    if super::ipc_endpoint::bind(port, azos_abi::syscall_nr::PORT_SRC_ENDPOINT, azos_syscall::caps::seal_handle(tid, cap.raw()), PROXY_KEY) != 0 {
        return;
    }
    PROXY_READY.store(true, Ordering::Release);
    let mut m = MsgDesc { version: MSG_VERSION, ..MsgDesc::default() };
    let mut out = SyscallOut::new();
    let h = dispatch(SYS_IPC_ACCEPT, [&mut m as *mut MsgDesc as u64, 0, 0, 0, 0, 0], &mut out);
    PROXY_ACCEPT.store(h.min(0), Ordering::Release);
    if h < 0 { return; }
    let holder = azos_ipc::fastcall::warrant_peer(h as u64, tid).and_then(|(c, _)| azos_sched::idx_for_tid(c));
    let before = holder.and_then(rt::task_reservation);
    let borrowed = rt::task_reservation(idx).is_none() && rt::running_reservation(idx).is_some_and(|(left, _)| left != 0);
    spin_us(20_000);
    let exhausted = before.zip(holder.and_then(rt::task_reservation))
        .is_some_and(|(old, new)| new.0 > old.0 && new.1);
    let stopped = rt::running_reservation(idx).is_none_or(|(left, _)| left == 0);
    let notice = !azos_limits::IPC_PORT_NOTICES || super::ipc_endpoint::wait_event(port, 20)
        == Some((PROXY_KEY, azos_abi::syscall_nr::PORT_EVENT_CALL_NOTICE, Status::TimedOut as u16));
    let result = if m.deadline != 0 || !borrowed { 12 } else if !exhausted || !stopped { 13 } else if !notice { 14 } else { 1 };
    let r = desc(result, 0);
    dispatch(SYS_IPC_REPLY, [h as u64, &r as *const MsgDesc as u64, 0, 0, 0, 0], &mut out);
}

fn untimed_proxy_client(_: usize) {
    use azos_sched::rt::{self, Reservation};
    let me = azos_sched::current_task_slot().map_or(usize::MAX, |(idx, _)| idx);
    let r = Reservation { runtime_us: 8_000, period_us: 100_000, deadline_us: 100_000, cpu_mask: 1, band: false, level: PRIO };
    if rt::reserve(me, r).is_err() {
        PROXY_RESULT.store(NO_RESERVATION, Ordering::Release);
        return;
    }
    let Some(ep) = client_cap(PROXY_EP) else {
        PROXY_RESULT.store(UNSET, Ordering::Release);
        return;
    };
    sleep_ms(105);
    let mut m = desc(1, 0);
    let rc = dispatch(SYS_IPC_CALL, [ep, &mut m as *mut MsgDesc as u64, 0, 0, 0, 0], &mut SyscallOut::new());
    PROXY_RESULT.store(if rc == 0 { m.words[0] as i64 } else { rc }, Ordering::Release);
}

azos_ktest::ktest_late! {
    fn untimed_proxy_exhausts_reservation() {
        deterministic_clock()?;
        azos_sched::task_create_affinity("ipc-proxy-srv", untimed_proxy_server, 0, BUD_SERVER_PRIO, 0);
        crate::ktest::wait("the server never bound its port", || PROXY_READY.load(Ordering::Acquire))?;
        azos_sched::task_create_affinity("ipc-proxy-cli", untimed_proxy_client, 0, PRIO, 0);
        crate::ktest::wait("the client never returned", || PROXY_RESULT.load(Ordering::Acquire) != NOT_YET)?;
        match PROXY_RESULT.load(Ordering::Acquire) {
            1 => Ok(()),
            12 => Err("the passive server did not run on the lent reservation"),
            13 => Err("the caller's reservation was not exhausted and stopped"),
            14 => Err("the server did not receive the timeout notice"),
            rc => {
                azos_records::kprintln!("# untimed proxy: the call returned {}, the server's accept {}", rc, PROXY_ACCEPT.load(Ordering::Acquire));
                Err("the untimed proxy call did not complete")
            }
        }
    }
}

#[cfg(feature = "effect-gate")]
mod stop_lands {
    use super::*;

    const SL_EP: &[u8] = b"r1.stoplands";
    const SL_EP_GONE: &[u8] = b"r1.stopgone";
    const MOTOR_ID: u32 = azos_devif::motor::MOTOR_ID;
    /// The IDL request header word: interface, level, op (`azos_idl::header`).
    const fn header(id: u32, level: u16, op: u16) -> u64 {
        ((id as u64) << 32) | ((level as u64) << 16) | op as u64
    }
    const OP_SPEED: u16 = 1;
    const OP_DRIVE: u16 = 2;
    static SL_READY: AtomicBool = AtomicBool::new(false);
    static SL_DONE: AtomicBool = AtomicBool::new(false);
    static SL_STEP: AtomicU64 = AtomicU64::new(0);
    static SL_RC: [AtomicI64; 4] = [const { AtomicI64::new(NOT_YET) }; 4];
    static SL_STATUS: [AtomicU64; 4] = [const { AtomicU64::new(u64::MAX) }; 4];
    static SL_RECORDS: [AtomicU64; 4] = [const { AtomicU64::new(0) }; 4];
    static SL_TID: AtomicU64 = AtomicU64::new(0);
    static SL_BACK: AtomicBool = AtomicBool::new(false);
    /// The test gave up: the server answers instead of waiting for its caller to leave.
    static SL_GIVE_UP: AtomicBool = AtomicBool::new(false);

    fn sl_reset() {
        for ((rc, status), records) in SL_RC.iter().zip(&SL_STATUS).zip(&SL_RECORDS) {
            rc.store(NOT_YET, Ordering::Relaxed);
            status.store(u64::MAX, Ordering::Relaxed);
            records.store(0, Ordering::Relaxed);
        }
        SL_READY.store(false, Ordering::Relaxed);
        SL_DONE.store(false, Ordering::Relaxed);
        SL_BACK.store(false, Ordering::Relaxed);
        SL_GIVE_UP.store(false, Ordering::Relaxed);
        SL_STEP.store(0, Ordering::Relaxed);
    }

    fn effect_deadline_records(tid: u32) -> u64 {
        let mut n = 0;
        azos_decision::for_each(|r| {
            if r.rule == azos_decision::Rule::EffectDeadline as u8 && r.subject == tid {
                n += 1;
            }
        });
        n
    }

    fn motor_call(ep: u64, op: u16, a: u64, b: u64, n: u8) -> (i64, u64) {
        let mut m = MsgDesc { version: MSG_VERSION, n_words: n, ..MsgDesc::default() };
        m.words[0] = header(MOTOR_ID, 1, op);
        m.words[1] = a;
        m.words[2] = b;
        let mut out = SyscallOut::new();
        let rc = dispatch(SYS_IPC_CALL, [ep, &mut m as *mut MsgDesc as u64, 0, 0, 0, 0], &mut out);
        (rc, m.words[0])
    }

    /// `withdrawn`: 1 serves the call until its caller has left at the deadline; 0 spins past the deadline with the caller still waiting.
    fn sl_server(withdrawn: usize) {
        let me = azos_sched::current_task_tid();
        SL_TID.store(me as u64, Ordering::Release);
        if !serve(if withdrawn == 1 { SL_EP_GONE } else { SL_EP }) {
            return;
        }
        SL_READY.store(true, Ordering::Release);
        let mut m = MsgDesc { version: azos_abi::ipc_msg::MSG_VERSION, ..MsgDesc::default() };
        let mut out = SyscallOut::new();
        let h = dispatch(SYS_IPC_ACCEPT, [&mut m as *mut MsgDesc as u64, 0, 0, 0, 0, 0], &mut out);
        if h < 0 {
            return;
        }
        let Some(cap) = azos_ipc::endpoint::kernel_endpoint_cap(me, CapPerms::RW, azos_devif::key::MOTOR, 0) else {
            SL_STEP.store(1, Ordering::Release);
            SL_DONE.store(true, Ordering::Release);
            return;
        };
        let ep = azos_syscall::caps::seal_handle(azos_sched::current_task_tid(), cap.raw());
        if withdrawn == 1 {
            while !SL_BACK.load(Ordering::Acquire) {
                if SL_GIVE_UP.load(Ordering::Acquire) {
                    return sl_answer(h);
                }
                sleep_ms(1);
            }
        } else {
            // Spin on the caller's hart, above its priority, so its deadline wake cannot withdraw the call and drop this warrant before the calls below.
            while now_ns() <= m.deadline {
                core::hint::spin_loop();
            }
        }
        // 0: SYS_IPC_CALL stop; 1: SYS_IPC_CALL drive.
        let r0 = effect_deadline_records(me);
        let (rc, st) = motor_call(ep, OP_SPEED, 0, 0, 2);
        SL_RC[0].store(rc, Ordering::Relaxed);
        SL_STATUS[0].store(st, Ordering::Relaxed);
        SL_RECORDS[0].store(effect_deadline_records(me) - r0, Ordering::Relaxed);
        let r1 = effect_deadline_records(me);
        let (rc, st) = motor_call(ep, OP_DRIVE, 0, 30, 3);
        SL_RC[1].store(rc, Ordering::Relaxed);
        SL_STATUS[1].store(st, Ordering::Relaxed);
        SL_RECORDS[1].store(effect_deadline_records(me) - r1, Ordering::Relaxed);
        // 2 and 3: the same two calls through a ring pass whose deadline has passed.
        if let Some((id, phys)) = azos_ipc::io_ring::io_ring_create(me as usize) {
            use azos_ipc::io_ring::{IoRing, SqEntry, OP_CALL};
            let ring = azos_mm::addr::phys_to_virt(phys) as *mut IoRing;
            let words = [[header(MOTOR_ID, 1, OP_SPEED), 0u64, 0], [header(MOTOR_ID, 1, OP_DRIVE), 0, 30]];
            for (k, w) in words.iter().enumerate() {
                let before = effect_deadline_records(me);
                // SAFETY: a fresh ring this task owns; only this task submits.
                let (res, status) = unsafe {
                    (*ring).deadline.store(1, Ordering::Release);
                    for (i, x) in w.iter().enumerate() {
                        (&mut (*ring).data_buf)[k * 64 + i * 8..k * 64 + i * 8 + 8].copy_from_slice(&x.to_ne_bytes());
                    }
                    let tail = (*ring).sq_tail.load(Ordering::Acquire);
                    (*ring).sq_entries[tail as usize % azos_ipc::io_ring::RING_SQ_SIZE] = SqEntry {
                        opcode: OP_CALL, flags: 0, param0: ep as u32, param1: (k * 64) as u32,
                        param2: if k == 0 { 2 } else { 3 }, addr: 0, reg: 0, param3: (ep >> 32) as u32, user_data: k as u64,
                    };
                    (*ring).sq_tail.store(tail + 1, Ordering::Release);
                    let n = azos_ipc::io_ring::io_ring_submit(id);
                    let c = (*ring).cq_entries[k % azos_ipc::io_ring::RING_CQ_SIZE];
                    let w0 = u64::from_ne_bytes((&(*ring).data_buf)[k * 64..k * 64 + 8].try_into().unwrap());
                    (if n == 1 { c.result as i64 } else { -777 }, if c.flags & azos_ipc::io_ring::CQE_F_REFUSED != 0 { u64::MAX - 1 } else { w0 })
                };
                SL_RC[2 + k].store(res, Ordering::Relaxed);
                SL_STATUS[2 + k].store(status, Ordering::Relaxed);
                SL_RECORDS[2 + k].store(effect_deadline_records(me) - before, Ordering::Relaxed);
            }
        }
        sl_answer(h);
    }

    fn sl_answer(h: i64) {
        let r = desc(1, 0);
        dispatch(SYS_IPC_REPLY, [h as u64, &r as *const MsgDesc as u64, 0, 0, 0, 0], &mut SyscallOut::new());
        SL_DONE.store(true, Ordering::Release);
    }

    fn sl_client(withdrawn: usize) {
        let Some(ep) = client_cap(if withdrawn == 1 { SL_EP_GONE } else { SL_EP }) else { return };
        let mut m = desc(1, now_ns() + 20_000_000);
        let mut out = SyscallOut::new();
        let _ = dispatch(SYS_IPC_CALL, [ep, &mut m as *mut MsgDesc as u64, 0, 0, 0, 0], &mut out);
        SL_BACK.store(true, Ordering::Release);
    }

    fn stop_lands_result() -> Result<(), &'static str> {
        if SL_STEP.load(Ordering::Acquire) == 1 {
            return Err("the server got no capability on the motor interface");
        }
        for (k, what) in ["SYS_IPC_CALL stop", "SYS_IPC_CALL drive", "ring stop", "ring drive"].iter().enumerate() {
            azos_records::kprintln!("# r1-stop: {} rc={} status={:#x} effect-deadline records={}", what,
                SL_RC[k].load(Ordering::Relaxed), SL_STATUS[k].load(Ordering::Relaxed), SL_RECORDS[k].load(Ordering::Relaxed));
        }
        for k in [0, 2] {
            if SL_RC[k].load(Ordering::Relaxed) < 0 || SL_STATUS[k].load(Ordering::Relaxed) >= u64::MAX - 1 {
                return Err("a stop under an expired ceiling was refused before it reached the interface");
            }
            if SL_RECORDS[k].load(Ordering::Relaxed) != 0 {
                return Err("a stop was refused by the effect gate");
            }
        }
        for k in [1, 3] {
            if SL_RC[k].load(Ordering::Relaxed) < 0 || SL_STATUS[k].load(Ordering::Relaxed) >= u64::MAX - 1 {
                return Err("a drive was refused before the effect gate saw it");
            }
            if SL_RECORDS[k].load(Ordering::Relaxed) != 1 {
                #[cfg(feature = "use-robot")]
                crate::smokes::wheel_guard::wheel_is_free(0)?;
                return Err("the effect gate did not refuse a drive under an expired ceiling with one Rule::EffectDeadline record");
            }
        }
        Ok(())
    }

    azos_ktest::ktest_late! {
        fn ipc_chain_stop_lands_under_an_expired_ceiling() {
            azos_sched::task_create_affinity("r1-sl-srv", sl_server, 0, BUD_SERVER_PRIO, 0);
            crate::ktest::wait("the server never claimed its endpoint", || SL_READY.load(Ordering::Acquire))?;
            azos_sched::task_create_affinity("r1-sl-cli", sl_client, 0, PRIO, 0);
            crate::ktest::wait("the server never finished", || SL_DONE.load(Ordering::Acquire))?;
            stop_lands_result()
        }
    }

    azos_ktest::ktest_late! {
        fn ipc_chain_withdrawn_ceiling_binds() {
            sl_reset();
            azos_sched::task_create_affinity("r1-sg-srv", sl_server, 1, BUD_SERVER_PRIO, 0);
            crate::ktest::wait("the server never claimed its endpoint", || SL_READY.load(Ordering::Acquire))?;
            azos_sched::task_create_affinity("r1-sg-cli", sl_client, 1, PRIO, 0);
            let finished = crate::ktest::wait("the server never finished", || SL_DONE.load(Ordering::Acquire));
            if finished.is_err() {
                SL_GIVE_UP.store(true, Ordering::Release);
                let _ = crate::ktest::until_for(2_000, || SL_DONE.load(Ordering::Acquire) && SL_BACK.load(Ordering::Acquire));
            }
            finished?;
            stop_lands_result()
        }
    }
}
