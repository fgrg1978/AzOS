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

use core::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};

use azos_abi::error::Errno;
use azos_abi::ipc_msg::{MsgDesc, MSG_VERSION};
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
