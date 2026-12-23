// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Phase L: a revoke that answers "done" has ended the mapping another process made of the lent memory.
//!
//! The borrower serves an endpoint and forks the lender. The lender shares a region with its first call, revokes the share once
//! the borrower has mapped and read it, and says so with its second call. Only then does the borrower load again: that load
//! must end it. It posts what it saw before the load, since after it there is nobody to post.
//!
//! Canary: boot argument `canary=shm-revoke-skip` (the kernel's unmap of a revoked share does nothing): the load is served.

use super::*;
use azos_abi::exit_note::code::FAULT_ACCESS;
use core::sync::atomic::Ordering;
use sys::caps::Revoked;

const LEND: u64 = 0x0056_0000;
const REVOKED: u64 = 0x0056_0001;
const WORD: u32 = 0x5EED_1234;
/// The borrower read the lender's word through its own mapping.
const READ: u32 = 1;
/// The lender's revoke answered that every unmap it owed has run.
const DONE: u32 = 2;
/// Exit code of a borrower whose load after the revoke was served; one more when it read something else.
const SURVIVED: i32 = 9;
const REVOKE_RETRIES: usize = 8;

/// The next call for this server within [`WAIT_MS`], answered with nothing once `take` has read it.
fn serve_one(caps: u8, take: impl FnOnce(&MsgDesc)) {
    let deadline = ms_deadline(WAIT_MS);
    while (sys::uptime() as isize) < deadline {
        let mut req = MsgDesc::default();
        if let Ok(Some(call)) = sys::ipc::accept_msg_taking(&mut req, caps) {
            take(&req);
            let _ = sys::ipc::reply_msg(call, &mut MsgDesc { version: sys::ipc_msg_abi::MSG_VERSION, n_words: 1, ..MsgDesc::default() });
            return;
        }
        sys::sleep(1);
    }
}

pub(super) fn borrower() -> ! {
    let ep = sys::ipc::create_endpoint();
    note_own_endpoint(answer(&ep, |e| e.raw() as isize));
    if ep.is_err() || spawn(ROLE_L_LENDER, 0) < 0 {
        post(TAG_L, 0);
        sys::exit(0);
    }
    let mut seen = 0;
    let mut lent = None;
    serve_one(1, |req| {
        if req.words[0] == LEND && req.n_caps == 1 {
            lent = sys::mem::map(req.caps[0].handle_word().unwrap_or(0)).ok().map(|at| Page(at.as_ptr() as usize));
        }
        if lent.as_ref().is_some_and(|p| p.word(0).load(Ordering::Acquire) == WORD) {
            seen |= READ;
        }
    });
    serve_one(0, |req| {
        if req.words[0] == REVOKED {
            seen |= DONE;
        }
    });
    post(TAG_L, seen);
    if let Some(p) = lent.filter(|_| seen == READ | DONE) {
        // The fault of this load is what the phase looks for.
        sys::exit(if p.word(0).load(Ordering::SeqCst) == WORD { SURVIVED } else { SURVIVED + 1 });
    }
    sys::exit(0)
}

pub(super) fn lender() -> ! {
    let Some(ep) = ep_ref(inherited_endpoint_handle()) else { sys::exit(3) };
    let Ok((mut shm, base)) = sys::mem::create_mapped(1, sys::SHM_RW) else { sys::exit(4) };
    Page(base.as_ptr() as usize).word(0).store(WORD, Ordering::Release);
    if sys::ipc::call_sharing(ep, [LEND, 0, 0, 0], shm.as_ref()).is_err() {
        sys::exit(5);
    }
    let mut revoked = sys::caps::revoke(&mut shm);
    for _ in 0..REVOKE_RETRIES {
        if revoked != Ok(Revoked::Pending) {
            break;
        }
        revoked = sys::caps::revoke(&mut shm);
    }
    let mut msg = MsgDesc { version: sys::ipc_msg_abi::MSG_VERSION, n_words: 1, ..MsgDesc::default() };
    msg.words[0] = if revoked == Ok(Revoked::Done) { REVOKED } else { 0 };
    let _ = sys::ipc::call_msg(ep, &mut msg);
    sys::exit(0)
}

pub(super) fn phase() {
    sys::println(b"[IPCTEST] L: a revoke ends the mapping another process made of the lent memory");
    let borrower = spawn(ROLE_L_BORROWER, 0);
    if borrower < 0 {
        expect_pos(b"L/start the borrower", borrower);
        return;
    }
    let seen = wait_tag(TAG_L, WAIT_MS);
    let rc = seen.map_or(-1, |s| s as isize);
    expect_true(b"L/the borrower read the lent memory", seen.is_some_and(|s| s & READ != 0), rc);
    expect_true(b"L/the lender's revoke is done", seen.is_some_and(|s| s & DONE != 0), rc);
    let end = reap_within(borrower as u32, WAIT_MS);
    expect_eq(b"L/a load after the revoke ends the borrower [fault]", end.map_or(-1, |c| c as isize), FAULT_ACCESS as isize);
}
