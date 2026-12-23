// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A reply moves no more capabilities than its caller's descriptor declared (`MsgDesc::reply_caps`).

use core::sync::atomic::{AtomicBool, AtomicI64, Ordering};

use azos_abi::error::Status;
use azos_abi::ipc_msg::{CapDesc, MsgDesc, CAP_MODE_MOVE, CAP_MODE_SAME_RIGHTS, MSG_VERSION};
use azos_abi::syscall_nr::{SYS_IPC_ACCEPT, SYS_IPC_CALL, SYS_IPC_REPLY};
use azos_caps::cap::CapPerms;
use azos_caps::cap_store;
use azos_syscall::SyscallOut;

const PRIO: u32 = 12;
const EP: &[u8] = b"rcaps";
const NOT_YET: i64 = i64::MIN;

static READY: AtomicBool = AtomicBool::new(false);
static SERVER: AtomicI64 = AtomicI64::new(NOT_YET);
static CLIENT: AtomicI64 = AtomicI64::new(NOT_YET);

fn dispatch(num: u64, a: [u64; 6]) -> i64 {
    let regs = azos_sched::UserRegs::default();
    azos_syscall::syscall_dispatch_out(num, a[0], a[1], a[2], a[3], a[4], a[5], 0, 0, &regs, &mut SyscallOut::new())
}

fn with_msg(num: u64, a: u64, msg: &mut MsgDesc) -> i64 {
    dispatch(num, [a, msg as *mut MsgDesc as u64, 0, 0, 0, 0])
}

/// Answer one call with a capability, and with words alone when that is refused: what the first reply returned.
fn answer_with_cap(me: u32) -> Result<i64, i64> {
    let mut req = MsgDesc { version: MSG_VERSION, ..MsgDesc::default() };
    let h = dispatch(SYS_IPC_ACCEPT, [&mut req as *mut MsgDesc as u64, 0, 0, 0, 0, 0]);
    if h < 0 {
        return Err(21);
    }
    let (c, _) = super::ipc_endpoint::object_to_send(me).ok_or(22)?;
    let held = cap_store::occupied(me);
    let mut rep = MsgDesc { version: MSG_VERSION, n_words: 1, n_caps: 1, ..MsgDesc::default() };
    rep.caps[0] = CapDesc { handle: azos_syscall::caps::seal_handle(me, c.raw()), mode: CAP_MODE_MOVE | CAP_MODE_SAME_RIGHTS, ..CapDesc::default() };
    let rc = with_msg(SYS_IPC_REPLY, h as u64, &mut rep);
    if rc != 0 {
        if cap_store::occupied(me) != held {
            return Err(23);
        }
        let mut words = MsgDesc { version: MSG_VERSION, n_words: 1, ..MsgDesc::default() };
        if with_msg(SYS_IPC_REPLY, h as u64, &mut words) != 0 {
            return Err(24);
        }
    }
    Ok(rc)
}

fn serve_two(me: u32) -> Result<(), i64> {
    azos_ipc::endpoint::endpoint_named_cap(me, CapPerms::READ, EP).ok_or(20)?;
    READY.store(true, Ordering::Release);
    if answer_with_cap(me)? != Status::MsgForm.to_syscall_ret() {
        return Err(25);
    }
    if answer_with_cap(me)? != 0 {
        return Err(26);
    }
    Ok(())
}

fn server(_: usize) {
    let step = serve_two(azos_sched::current_task_tid());
    SERVER.store(step.err().unwrap_or(1), Ordering::Release);
}

fn call_twice(me: u32) -> Result<(), i64> {
    let ep = azos_ipc::endpoint::endpoint_named_cap(me, CapPerms::WRITE, EP).ok_or(30)?;
    let ep = azos_syscall::caps::seal_handle(me, ep.raw());
    let held = cap_store::occupied(me);
    for reply_caps in [0u8, 1] {
        let mut m = MsgDesc { version: MSG_VERSION, n_words: 1, reply_caps, ..MsgDesc::default() };
        if with_msg(SYS_IPC_CALL, ep, &mut m) != 0 {
            return Err(31);
        }
        if m.n_caps != reply_caps || cap_store::occupied(me) != held + usize::from(reply_caps) {
            return Err(32);
        }
    }
    Ok(())
}

fn client(_: usize) {
    let step = call_twice(azos_sched::current_task_tid());
    CLIENT.store(step.err().unwrap_or(1), Ordering::Release);
}

azos_ktest::ktest_late! {
    fn undeclared_reply_cap_is_refused() {
        if azos_limits::IPC_MSG_MAX_CAPS == 0 {
            return Ok(());
        }
        azos_sched::task_create_affinity("rcaps-srv", server, 0, PRIO, -1);
        crate::ktest::wait("the server never claimed its endpoint", || READY.load(Ordering::Acquire))?;
        azos_sched::task_create_affinity("rcaps-cli", client, 0, PRIO, -1);
        crate::ktest::wait("the caller never returned", || CLIENT.load(Ordering::Acquire) != NOT_YET)?;
        crate::ktest::wait("the server never finished", || SERVER.load(Ordering::Acquire) != NOT_YET)?;
        match (SERVER.load(Ordering::Acquire), CLIENT.load(Ordering::Acquire)) {
            (1, 1) => Ok(()),
            (25, _) => Err("a reply moved a capability its caller did not declare"),
            (26, _) => Err("a reply inside what its caller declared was refused"),
            (_, 32) => Err("the caller's table holds something other than what it declared"),
            (23, _) => Err("the refused reply kept the server's capability"),
            _ => Err("the exchange did not run"),
        }
    }
}
