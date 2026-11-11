// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The deadline chain, every ISA. Kernel tasks make the descriptor-form calls
//! through `syscall_dispatch_out`, the arm ring 3 reaches.
//!
//! * `ipc_chain_holds_a_nested_call_to_the_ceiling`: a client calls S1 with a
//!   deadline, S1 calls S2 and S2 calls S3. Each server first asks its callee
//!   for a deadline later than the one it was given: refused `-EADMIT`, the
//!   counter-offer kind says ceiling, the offered deadline is the client's, and
//!   the receipt names a `call-admission` record with the numbers. Then it
//!   calls with no deadline: the callee reads the client's deadline in the
//!   descriptor it accepts, three hops down. Canary `canary=ipc-chain-canary`:
//!   a nested call is not held to the ceiling, the inflated one is queued and
//!   the test is `not ok`.
//! * `ipc_late_answer_says_so`: a server that answers after the deadline of the
//!   call gives its caller `MSG_LATE` and writes one `call-admission` record
//!   (verdict Admit, kind ALT_LATE); an answer in time carries neither.
//!   Canary `canary=ipc-late-canary`: no answer is late, `not ok`.
//! * `ipc_chain_server_death_ends_the_warrant`: a server dies holding the
//!   warrant of a deadline call: the caller gets `-EPEERDIED` and the dead
//!   server holds no live warrant.

use core::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};

use azos_abi::error::Errno;
use azos_abi::ipc_msg::{MsgDesc, MSG_LATE, MSG_VERSION};
use azos_abi::syscall_nr::{SYS_IPC_ACCEPT, SYS_IPC_CALL, SYS_IPC_REPLY};
use azos_ipc::cap::CapPerms;
use azos_syscall::SyscallOut;

const PRIO: u32 = 12;
const NOT_YET: i64 = i64::MIN;

fn dispatch(num: u64, a: [u64; 6], out: &mut SyscallOut) -> i64 {
    let regs = azos_sched::UserRegs::default();
    azos_syscall::syscall_dispatch_out(num, a[0], a[1], a[2], a[3], a[4], a[5], 0, 0, &regs, out)
}

fn now_ns() -> u64 {
    azos_abi::time::ticks_to_ns(azos_drv_sys::timebase::now(), azos_drv_sys::timebase::TIMER_FREQ)
}

fn client_cap(name: &[u8]) -> Option<u64> {
    let me = azos_sched::current_task_tid();
    azos_ipc::endpoint::endpoint_named_cap(me, CapPerms::WRITE, name).map(|c| c.raw().0 as u64)
}

fn serve(name: &[u8]) -> bool {
    let me = azos_sched::current_task_tid();
    azos_ipc::endpoint::endpoint_named_cap(me, CapPerms::READ, name).is_some()
}

// ── Three hops under one deadline ───────────────────────────────────────────

const HOPS: usize = 3;
const CH_EPS: [&[u8]; HOPS] = [b"r1.s1", b"r1.s2", b"r1.s3"];
/// How far past its ceiling an inflating server asks.
const INFLATE_NS: u64 = 5_000_000_000;

static CH_READY: [AtomicBool; HOPS] = [const { AtomicBool::new(false) }; HOPS];
/// The deadline each server read in the descriptor it accepted.
static CH_SEEN: [AtomicU64; HOPS] = [const { AtomicU64::new(0) }; HOPS];
/// What the inflated nested call of each server but the last returned, the
/// kind word and the deadline of the descriptor it read back, and its receipt.
static CH_INFL_RC: [AtomicI64; HOPS] = [const { AtomicI64::new(NOT_YET) }; HOPS];
static CH_INFL_KIND: [AtomicU64; HOPS] = [const { AtomicU64::new(0) }; HOPS];
static CH_INFL_DL: [AtomicU64; HOPS] = [const { AtomicU64::new(0) }; HOPS];
static CH_INFL_RECEIPT: [AtomicU64; HOPS] = [const { AtomicU64::new(0) }; HOPS];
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
    let mut m = MsgDesc::default();
    let mut out = SyscallOut::new();
    let h = dispatch(SYS_IPC_ACCEPT, [&mut m as *mut MsgDesc as u64, 0, 0, 0, 0, 0], &mut out);
    if h < 0 {
        return;
    }
    CH_SEEN[k].store(m.deadline, Ordering::Release);
    if k + 1 < HOPS {
        match client_cap(CH_EPS[k + 1]) {
            None => {
                CH_INFL_RC[k].store(-12345, Ordering::Release);
            }
            Some(ep) => {
                let mut n = desc(0xBAD, m.deadline + INFLATE_NS);
                let rc = dispatch(SYS_IPC_CALL, [ep, &mut n as *mut MsgDesc as u64, 0, 0, 0, 0], &mut out);
                CH_INFL_KIND[k].store(n.words[1], Ordering::Relaxed);
                CH_INFL_DL[k].store(n.deadline, Ordering::Relaxed);
                CH_INFL_RECEIPT[k].store(n.words[0], Ordering::Relaxed);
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
        CH_CLIENT_RC.store(-12345, Ordering::Release);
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
            if CH_INFL_RC[k].load(Ordering::Acquire) != Errno::EADMIT.to_syscall_ret() {
                return Err("a nested call past the ceiling was not refused with -EADMIT");
            }
            if CH_INFL_KIND[k].load(Ordering::Relaxed) != azos_syscall::ipc_deadline::ALT_CEILING
                || CH_INFL_DL[k].load(Ordering::Relaxed) != d
            {
                return Err("the refusal did not offer the ceiling");
            }
            let Some(r) = azos_decision::get(CH_INFL_RECEIPT[k].load(Ordering::Relaxed)) else {
                return Err("the receipt names no record");
            };
            if r.rule != azos_decision::Rule::CallAdmission as u8
                || r.verdict != azos_decision::Verdict::Refuse as u8
                || r.n[0] != d + INFLATE_NS
                || r.n[1] != d
            {
                return Err("the receipt does not carry the asked deadline and the ceiling");
            }
            if CH_INH_RC[k].load(Ordering::Acquire) != 0 || CH_INH_ANS[k].load(Ordering::Relaxed) != 0x100 + k as u64 + 1 {
                return Err("the nested call with no deadline was not answered by the next server");
            }
        }
        Ok(())
    }
}

// ── A late answer ───────────────────────────────────────────────────────────

const LATE_EP: &[u8] = b"r1.late";
/// How long past its deadline the slow answer is given.
const LATE_SLEEP_MS: u64 = 60;
/// The deadline each call gets, from the moment it is made.
const LATE_WINDOW_NS: u64 = 20_000_000;

static LATE_READY: AtomicBool = AtomicBool::new(false);
static LATE_SERVER_DONE: AtomicBool = AtomicBool::new(false);
static LATE_RC: [AtomicI64; 2] = [const { AtomicI64::new(NOT_YET) }; 2];
static LATE_FLAGS: [AtomicU64; 2] = [const { AtomicU64::new(0) }; 2];
static LATE_DEADLINE: [AtomicU64; 2] = [const { AtomicU64::new(0) }; 2];
static LATE_CALLER: AtomicU64 = AtomicU64::new(0);

fn sleep_ms(ms: u64) {
    let per_ms = (azos_drv_sys::timebase::TIMER_FREQ / 1000).max(1);
    let due = azos_drv_sys::timebase::now() + ms * per_ms;
    azos_sched::task_block(azos_sched::WaitReason::Timer(due));
}

/// Answers two calls: the first after `LATE_SLEEP_MS` (past its deadline), the
/// second at once.
fn late_server(_: usize) {
    if !serve(LATE_EP) {
        return;
    }
    LATE_READY.store(true, Ordering::Release);
    let mut out = SyscallOut::new();
    for n in 0..2 {
        let mut m = MsgDesc::default();
        let h = dispatch(SYS_IPC_ACCEPT, [&mut m as *mut MsgDesc as u64, 0, 0, 0, 0, 0], &mut out);
        if h < 0 {
            return;
        }
        if n == 0 {
            sleep_ms(LATE_SLEEP_MS);
        }
        let r = desc(0x200 + n, 0);
        dispatch(SYS_IPC_REPLY, [h as u64, &r as *const MsgDesc as u64, 0, 0, 0, 0], &mut out);
    }
    LATE_SERVER_DONE.store(true, Ordering::Release);
}

fn late_client(_: usize) {
    let Some(ep) = client_cap(LATE_EP) else {
        LATE_RC[0].store(-12345, Ordering::Release);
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
        LATE_RC[n].store(rc, Ordering::Release);
    }
}

azos_ktest::ktest_late! {
    fn ipc_late_answer_says_so() {
        let records_before = late_records();
        azos_sched::task_create_affinity("r1-late-srv", late_server, 0, PRIO, -1);
        crate::ktest::wait("the server never claimed its endpoint", || LATE_READY.load(Ordering::Acquire))?;
        azos_sched::task_create_affinity("r1-late-cli", late_client, 0, PRIO, -1);
        crate::ktest::wait("the calls were never answered", || LATE_RC.iter().all(|r| r.load(Ordering::Acquire) != NOT_YET))?;
        crate::ktest::wait("the server never finished", || LATE_SERVER_DONE.load(Ordering::Acquire))?;
        if LATE_RC.iter().any(|r| r.load(Ordering::Acquire) != 0) {
            return Err("a call was not answered");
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

/// Admit records of kind `ALT_LATE` in the ring.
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

// ── A server that dies holding the warrant ──────────────────────────────────

const DIE_EP: &[u8] = b"r1.die";
static DIE_READY: AtomicBool = AtomicBool::new(false);
static DIE_SLOT: AtomicU64 = AtomicU64::new(u64::MAX);
static DIE_TID: AtomicU64 = AtomicU64::new(0);
static DIE_HELD: AtomicBool = AtomicBool::new(false);
static DIE_RC: AtomicI64 = AtomicI64::new(NOT_YET);

/// Takes a deadline call, notes that it works under its warrant, and exits
/// without answering.
fn die_server(_: usize) {
    if !serve(DIE_EP) {
        return;
    }
    DIE_READY.store(true, Ordering::Release);
    let mut m = MsgDesc::default();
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
        DIE_RC.store(-12345, Ordering::Release);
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
        if DIE_RC.load(Ordering::Acquire) != Errno::EPEERDIED.to_syscall_ret() {
            return Err("the caller of a server that died did not get -EPEERDIED");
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
