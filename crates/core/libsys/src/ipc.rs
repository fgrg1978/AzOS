// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Calls through endpoints, typed: the register form (four words each way,
//! the IPC fast path), the descriptor form (a [`MsgDesc`], capabilities
//! moved or lent), and the server's side of both (accept, reply, reply and
//! accept in one trap, hand the reply to another thread).
//!
//! A call is one trap; a failure is decoded once, out of line, into
//! [`IpcError`]. The register form's first reply word and its error share one
//! register: success is a non-negative word, so a server keeps reply word 0
//! below `1 << 63`.

use azos_abi::call_error::IpcError;
use azos_abi::cap::targets::{Endpoint, Thread};
use azos_abi::cap::{Cap, CapRef, CapTarget};
use azos_abi::invoke::{DOMAIN_CREATE_ENDPOINT, DOMAIN_SELF};
use azos_abi::ipc_msg::{CapDesc, MsgDesc, CAP_MODE_DUP, CAP_MODE_MOVE, MSG_VERSION};
use azos_abi::syscall_nr::{
    IPC_ACCEPT_F_POLL, SYS_IPC_ACCEPT, SYS_IPC_CALL, SYS_IPC_REPLY, SYS_IPC_REPLY_DELEGATE,
};

use super::{fast_accept_regs, fast_call_regs, fast_reply_accept_regs, invoke, syscall2, syscall6, FAST_ACCEPT_SENTINEL};

/// Words of a register-form message, each way.
pub const WORDS: usize = 4;

/// A register-form message.
pub type Words = [u64; WORDS];

/// The range of [`Request::slot`]: a handle's low six bits, for logging only.
/// The handle's low bits name the caller's call record, so the six bits are
/// the record itself only on a profile of at most 64 tasks.
pub const HANDLE_LOG_SLOTS: usize = 64;

/// The bits of a handle [`Request::slot`] shows.
pub const HANDLE_LOG_MASK: u64 = (HANDLE_LOG_SLOTS as u64) - 1;

/// One accepted register-form request, as the server sees it.
#[derive(Clone, Copy, Debug)]
pub struct Request {
    /// The opaque handle [`reply`] takes, exactly as received: the kernel
    /// tags it with a per-record generation, so a handle kept from a finished
    /// exchange cannot land on the record's next call. Never mask it or
    /// rebuild it from [`Request::slot`].
    pub handle: u64,
    /// The handle's low bits ([`HANDLE_LOG_MASK`]), for logging and the
    /// server's bookkeeping; never a handle.
    pub slot: usize,
    /// The task that called.
    pub caller_tid: u32,
    /// The four request words.
    pub words: Words,
    /// The handle a capability moved with the request took in this task's
    /// table, or 0. The move already happened: ignoring it leaks the
    /// authority rather than declining it.
    pub moved_cap: u32,
    /// The kernel delivered the caller and the words. `false` means they are
    /// meaningless: not zero, not stale, undelivered.
    pub delivered: bool,
}

#[inline(always)]
fn request(handle: u64, caller: u64, words: Words, moved: u64) -> Request {
    Request {
        handle,
        slot: (handle & HANDLE_LOG_MASK) as usize,
        caller_tid: caller as u32,
        words,
        moved_cap: moved as u32,
        delivered: caller != FAST_ACCEPT_SENTINEL,
    }
}

/// A new endpoint owned by this task, and its handle (`READ | WRITE`). Nobody
/// else reaches it until a handle with `WRITE` is moved or lent to them.
#[inline(always)]
pub fn create_endpoint() -> Result<Cap<Endpoint>, IpcError> {
    let r = invoke(DOMAIN_SELF.as_raw(), DOMAIN_CREATE_ENDPOINT, [0; 4]).0;
    if r > 0 {
        Ok(unsafe { Cap::from_raw_unchecked(r as u32) })
    } else {
        Err(ipc_error(r))
    }
}

/// Call `ep` (needs `WRITE`) with `words` in registers and block until the
/// reply's four words come back. The kernel touches no user memory. A handle
/// that does not resolve, an endpoint nobody serves yet and a refusal under
/// containment are one answer, `Refused`, so a failure reports nothing about
/// handles the caller does not hold; `PeerDied` and `Revoked` say the server
/// died or the endpoint went away with the call queued or in service;
/// `Deadlock` says the caller, lent to its server, would wait behind a cycle
/// of owners or more than the build's `PI_MAX_DEPTH` of them.
#[inline(always)]
pub fn call(ep: CapRef<'_, Endpoint>, words: Words) -> Result<Words, IpcError> {
    let (r, reply) = fast_call_regs(ep.raw(), words);
    if r >= 0 {
        Ok(reply)
    } else {
        Err(ipc_error(r))
    }
}

/// [`call`] that moves `moving` to the server, which takes it with a
/// descriptor-form accept. On success the caller's handle is gone; on a
/// failure it comes back with the error (a word the server took before the
/// call failed is stale, and closing it answers so).
#[inline(always)]
pub fn call_moving<T: CapTarget>(
    ep: CapRef<'_, Endpoint>,
    words: Words,
    moving: Cap<T>,
) -> Result<Words, (IpcError, Cap<T>)> {
    match call_carrying(ep, words, moving.raw(), CAP_MODE_MOVE) {
        Ok(w) => {
            let _moved = moving.into_raw();
            Ok(w)
        }
        Err(e) => Err((e, moving)),
    }
}

/// [`call`] that lends `sharing` to the server: it gets a derived copy, the
/// caller keeps its handle and, for a `Cap<Shm>`, its mapping.
#[inline(always)]
pub fn call_sharing<T: CapTarget>(
    ep: CapRef<'_, Endpoint>,
    words: Words,
    sharing: CapRef<'_, T>,
) -> Result<Words, IpcError> {
    call_carrying(ep, words, sharing.raw(), CAP_MODE_DUP)
}

#[inline(always)]
fn call_carrying(ep: CapRef<'_, Endpoint>, words: Words, cap: u32, mode: u8) -> Result<Words, IpcError> {
    let mut d = MsgDesc { version: MSG_VERSION, n_words: WORDS as u8, n_caps: 1, ..MsgDesc::default() };
    d.words[..WORDS].copy_from_slice(&words);
    d.caps[0] = CapDesc { handle: cap, mode, _pad: 0, rights: 0, expiry_ns: 0 };
    call_msg(ep, &mut d)?;
    let mut out = [0u64; WORDS];
    out.copy_from_slice(&d.words[..WORDS]);
    Ok(out)
}

/// The descriptor-form call: call `ep` with the request in `*msg`, block
/// until it is answered, and find the answer written over `*msg`.
#[inline(always)]
pub fn call_msg(ep: CapRef<'_, Endpoint>, msg: &mut MsgDesc) -> Result<(), IpcError> {
    done(unsafe { syscall2(SYS_IPC_CALL, ep.raw() as u64, msg as *mut MsgDesc as u64) })
}

/// Block until a register-form call reaches an endpoint this task serves and
/// take it: `None` when the accept's bounded wait ended with nothing.
#[inline(always)]
pub fn accept() -> Option<Request> {
    let (r, caller, words, moved) = fast_accept_regs();
    // A handle is never negative (bit 63 is clear), so the sign alone
    // separates it from the refusal.
    (r >= 0).then(|| request(r as u64, caller, words, moved))
}

/// Answer the register-form call `handle` with `words` (non-blocking). `Over`
/// when its exchange is gone (answered, abandoned, the record reused);
/// `Refused` when this task is not the one that accepted it: the replier is
/// the scheduler's current task, never a register, so no task answers in
/// another's name.
#[inline(always)]
pub fn reply(handle: u64, words: Words) -> Result<(), IpcError> {
    done(unsafe { syscall6(SYS_IPC_REPLY, handle, 0, words[0], words[1], words[2], words[3]) })
}

/// [`reply`] and [`accept`] in one trap: `Ok(Some)` the next request, `Ok(None)`
/// the reply was delivered and nothing arrived in the accept's bounded wait.
/// `Err(Over)` or `Err(NotHolder)`: the reply reached no one and nothing was
/// accepted; the caller still holds its answer.
#[inline(always)]
pub fn reply_accept(handle: u64, words: Words) -> Result<Option<Request>, IpcError> {
    let (r, caller, w, moved) = fast_reply_accept_regs(handle, words);
    match r {
        r if r >= 0 => Ok(Some(request(r as u64, caller, w, moved))),
        -1 => Ok(None),
        e => Err(ipc_error(e)),
    }
}

/// The descriptor-form accept: the next call on an endpoint this task serves,
/// written into `*msg` (with the caller's badge), and its handle; `None` when
/// the bounded wait ended with nothing. `*msg`'s header is set to this ABI's
/// first: the kernel writes no more than the size it names.
#[inline(always)]
pub fn accept_msg(msg: &mut MsgDesc) -> Result<Option<u64>, IpcError> {
    msg.version = MSG_VERSION;
    match unsafe { syscall2(SYS_IPC_ACCEPT, msg as *mut MsgDesc as u64, 0) } {
        h if h >= 0 => Ok(Some(h as u64)),
        -1 => Ok(None),
        e => Err(ipc_error(e)),
    }
}

/// [`accept_msg`] that never blocks: `None` when no call is queued.
/// `MSG_MORE` in `msg.flags`: another call is queued behind this one.
#[inline(always)]
pub fn accept_msg_poll(msg: &mut MsgDesc) -> Result<Option<u64>, IpcError> {
    msg.version = MSG_VERSION;
    match unsafe { syscall2(SYS_IPC_ACCEPT, msg as *mut MsgDesc as u64, IPC_ACCEPT_F_POLL) } {
        h if h >= 0 => Ok(Some(h as u64)),
        e if e == -(azos_abi::error::Status::Again as isize) => Ok(None),
        e => Err(ipc_error(e)),
    }
}

/// Answer the descriptor-form call `handle`, as the holder of its reply
/// warrant, with `*msg`. `Over` when the call is gone, `NotHolder` when this
/// thread does not hold its warrant.
#[inline(always)]
pub fn reply_msg(handle: u64, msg: &MsgDesc) -> Result<(), IpcError> {
    done(unsafe { syscall2(SYS_IPC_REPLY, handle, msg as *const MsgDesc as u64) })
}

/// Hand the reply warrant of call `handle` to the thread `to` names (the
/// handle [`super::thread::create`] gave): from then on only that thread
/// answers it. `Cap(Stale)` when the thread has ended, `PeerDied` when it
/// ended during the move.
#[inline(always)]
pub fn reply_delegate(handle: u64, to: CapRef<'_, Thread>) -> Result<(), IpcError> {
    done(unsafe { syscall2(SYS_IPC_REPLY_DELEGATE, handle, u64::from(to.raw())) })
}

#[inline(always)]
fn done(r: isize) -> Result<(), IpcError> {
    if r == 0 {
        Ok(())
    } else {
        Err(ipc_error(r))
    }
}

#[cold]
#[inline(never)]
fn ipc_error(w: isize) -> IpcError {
    IpcError::from_word(w)
}
