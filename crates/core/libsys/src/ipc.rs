// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A call is one trap; a failure is decoded once, out of line, into [`IpcError`]. The status has a register of its own: a reply word may hold any value.

use azos_abi::call_error::IpcError;
use azos_abi::cap::targets::{Endpoint, Thread};
use azos_abi::cap::{Cap, CapError, CapHandle, CapRef, CapTarget};
use azos_abi::invoke::{DOMAIN_CREATE_ENDPOINT, DOMAIN_SELF, ENDPOINT_JOIN};
use azos_abi::ipc_msg::{CapDesc, MsgDesc, CAP_MODE_DUP, CAP_MODE_MOVE, CAP_MODE_SAME_RIGHTS, MSG_VERSION};
use azos_abi::syscall_nr::{
    IPC_ACCEPT_F_POLL, SYS_IPC_ACCEPT, SYS_IPC_CALL, SYS_IPC_REPLY, SYS_IPC_REPLY_DELEGATE,
};

use super::{fast_accept_regs, fast_call_regs, fast_reply_accept_regs, invoke_values, syscall2, syscall6};

pub const WORDS: usize = 4;

pub type Words = [u64; WORDS];

/// The range of [`Request::slot`]: a handle's low six bits, for logging only.
/// The handle's low bits name the caller's call record, so the six bits are the record itself only on a profile of at most 64 tasks.
pub const HANDLE_LOG_SLOTS: usize = 64;

pub const HANDLE_LOG_MASK: u64 = (HANDLE_LOG_SLOTS as u64) - 1;

#[derive(Clone, Copy, Debug)]
pub struct Request {
    /// The opaque handle [`reply`] takes, exactly as received. The kernel tags it with a per-record generation, so a handle kept from a finished exchange cannot land on the record's next call.
    /// Never mask it or rebuild it from [`Request::slot`].
    pub handle: u64,
    /// The handle's low bits ([`HANDLE_LOG_MASK`]), for logging and the server's bookkeeping; never a handle.
    pub slot: usize,
    /// The endpoint the call came through (`azos_abi::ipc_msg::endpoint_word`); [`super::served_endpoint`] gives the word of one this task serves. The caller itself is not named: a server that tells its clients apart badges what they hold and takes the descriptor form.
    pub endpoint: u64,
    pub words: Words,
    /// The handle a capability moved with the request took in this task's table, or 0. The move already happened: ignoring it leaks the authority rather than declining it.
    pub moved_cap: azos_abi::cap::HandleWord,
    /// The kernel wrote the endpoint and the words: `a1`, zero on entry, came back set. `false` means the words are meaningless.
    pub delivered: bool,
}

#[inline(always)]
fn request(handle: u64, endpoint: u64, words: Words, moved: u64) -> Request {
    Request {
        handle,
        slot: (handle & HANDLE_LOG_MASK) as usize,
        endpoint,
        words,
        moved_cap: moved as azos_abi::cap::HandleWord,
        delivered: endpoint != 0,
    }
}

/// A new endpoint owned by this task, and its handle (`READ | WRITE`). Nobody else reaches it until a handle with `WRITE` is moved or lent to them.
/// May sleep up to about `RCU_STALL_TIMEOUT_MS` for a destroyed endpoint's slot to come back: a real-time task creates its endpoints before its loop.
#[inline(always)]
pub fn create_endpoint() -> Result<Cap<Endpoint>, IpcError> {
    let r = invoke_values::<DOMAIN_CREATE_ENDPOINT>(DOMAIN_SELF.to_word(), [0; 4]).0;
    if r > 0 {
        Ok(unsafe { Cap::from_raw_unchecked(r as azos_abi::cap::HandleWord) })
    } else {
        Err(ipc_error(r))
    }
}

/// Serve `ep` beside the thread that serves it: this one's accepts take its calls too. How many serve it now.
/// `ep` needs `READ` and `CLASS_SERVE` in its `OP_MASK` (`Cap(MissingPerms)`). [`create_endpoint`]'s handle has no mask: its holder makes such a copy with [`super::caps::derive_with`] and keeps it open, as the group lasts while the process holds one.
/// `Refused` when nobody serves it, `Quota` when it has all the servers the kernel allows (one, unless it was built for more).
#[inline(always)]
pub fn join(ep: CapRef<'_, Endpoint>) -> Result<usize, IpcError> {
    let r = invoke_values::<ENDPOINT_JOIN>(ep.raw(), [0; 4]).0;
    if r > 0 { Ok(r as usize) } else { Err(ipc_error(r)) }
}

/// Call `ep` (needs `WRITE`) with `words` in registers and block until the reply's four words come back. The kernel touches no user memory.
/// A handle that does not resolve, an endpoint nobody serves yet and a refusal under containment are one answer, `Refused`, so a failure reports nothing about handles the caller does not hold. `PeerDied` and `Revoked` say the server died or the endpoint went away with the call queued or in service. `Deadlock` says the caller, lent to its server, would wait behind a cycle of owners or more than the build's `PI_MAX_DEPTH` of them.
#[inline(always)]
pub fn call(ep: CapRef<'_, Endpoint>, words: Words) -> Result<Words, IpcError> {
    let (r, reply) = fast_call_regs(ep.raw(), words);
    done(r).map(|()| reply)
}

/// [`call`] that moves `moving` to the server, which takes it with a descriptor-form accept. On success the caller's handle is gone; on a failure the capability comes back with the error, under the handle it has now.
/// One the server took before the call failed is gone: its handle is stale, and closing it answers so.
#[inline(always)]
pub fn call_moving<T: CapTarget>(
    ep: CapRef<'_, Endpoint>,
    words: Words,
    moving: Cap<T>,
) -> Result<Words, (IpcError, Cap<T>)> {
    let mut d = carrying(words, moving.raw(), CAP_MODE_MOVE);
    match call_msg(ep, &mut d) {
        Ok(()) => {
            let _moved = moving.into_raw();
            Ok(first_words(&d))
        }
        // A refused admission leaves its counter-offer there instead, with no handle: nothing moved.
        Err(e) => match d.caps[0].handle_word().and_then(Cap::from_raw) {
            Some(back) => {
                let _sent = moving.into_raw();
                Err((e, back))
            }
            None => Err((e, moving)),
        },
    }
}

/// [`call`] that lends `sharing` to the server: it gets a derived copy, the caller keeps its handle and, for a `Cap<Shm>`, its mapping.
#[inline(always)]
pub fn call_sharing<T: CapTarget>(
    ep: CapRef<'_, Endpoint>,
    words: Words,
    sharing: CapRef<'_, T>,
) -> Result<Words, IpcError> {
    let mut d = carrying(words, sharing.raw(), CAP_MODE_DUP);
    call_msg(ep, &mut d).map(|()| first_words(&d))
}

#[inline(always)]
fn carrying(words: Words, cap: azos_abi::cap::HandleWord, mode: u8) -> MsgDesc {
    let mut d = MsgDesc { version: MSG_VERSION, n_words: WORDS as u8, n_caps: 1, ..MsgDesc::default() };
    d.words[..WORDS].copy_from_slice(&words);
    d.caps[0] = CapDesc { handle: CapHandle::from_wire((cap) as u64).unwrap_or(azos_abi::cap::CAP_NULL).to_wire(), mode: mode | CAP_MODE_SAME_RIGHTS, _pad: 0, rights: 0, _pad2: 0, expiry_ns: 0 };
    d
}

#[inline(always)]
fn first_words(d: &MsgDesc) -> Words {
    let mut out = [0u64; WORDS];
    out.copy_from_slice(&d.words[..WORDS]);
    out
}

/// The descriptor-form call: call `ep` with the request in `*msg`, block until it is answered, and find the answer written over `*msg`.
/// A capability a failed call gave back has a new handle, written over its entry.
#[inline(always)]
pub fn call_msg(ep: CapRef<'_, Endpoint>, msg: &mut MsgDesc) -> Result<(), IpcError> {
    done(unsafe { syscall2(SYS_IPC_CALL, ep.raw() as u64, msg as *mut MsgDesc as u64) })
}

/// [`call_msg`] on a raw endpoint word; a word that names no endpoint is `Cap(WrongKind)`.
pub fn call_word(ep: azos_abi::cap::HandleWord, msg: &mut MsgDesc) -> Result<(), IpcError> {
    match CapRef::<Endpoint>::from_raw(ep) {
        Some(ep) => call_msg(ep, msg),
        None => Err(IpcError::Cap(CapError::WrongKind)),
    }
}

/// Block until a register-form call reaches an endpoint this task serves and take it. `None` when the accept's bounded wait ended with nothing.
#[inline(always)]
pub fn accept() -> Option<Request> {
    let (r, endpoint, words, moved) = fast_accept_regs();
    // A handle is never negative (bit 63 is clear), so the sign alone separates it from the refusal.
    (r >= 0).then(|| request(r as u64, endpoint, words, moved))
}

/// Answer the register-form call `handle` with `words` (non-blocking). `Over` when its exchange is gone (answered, abandoned, the record reused).
/// `Refused` when this task is not the one that accepted it: the replier is the scheduler's current task, never a register, so no task answers in another's name.
#[inline(always)]
pub fn reply(handle: u64, words: Words) -> Result<(), IpcError> {
    done(unsafe { syscall6(SYS_IPC_REPLY, handle, 0, words[0], words[1], words[2], words[3]) })
}

/// [`reply`] and [`accept`] in one trap: `Ok(Some)` the next request, `Ok(None)` the reply was delivered and nothing arrived in the accept's bounded wait.
/// `Err(Over)` or `Err(NotHolder)`: the reply reached no one and nothing was accepted; the caller still holds its answer.
#[inline(always)]
pub fn reply_accept(handle: u64, words: Words) -> Result<Option<Request>, IpcError> {
    let (r, endpoint, w, moved) = fast_reply_accept_regs(handle, words);
    match r {
        r if r >= 0 => Ok(Some(request(r as u64, endpoint, w, moved))),
        -1 => Ok(None),
        e => Err(ipc_error(e)),
    }
}

/// The descriptor-form accept: the next call on an endpoint this task serves, written into `*msg` (with the caller's badge and the endpoint it came through), and its handle. `None` when the bounded wait ended with nothing.
/// `*msg` is cleared first, whatever a last request left there: the kernel refuses an accept that sets a field it does not take.
#[inline(always)]
pub fn accept_msg(msg: &mut MsgDesc) -> Result<Option<u64>, IpcError> {
    accept_msg_taking(msg, 0)
}

/// [`accept_msg`] for a server whose interface takes capabilities: up to `caps` with one message
/// (`<Name>Idl::REQ_CAPS_MAX`). The kernel refuses a call that moves more (`Form` to its caller), and they stay with the caller.
#[inline(always)]
pub fn accept_msg_taking(msg: &mut MsgDesc, caps: u8) -> Result<Option<u64>, IpcError> {
    *msg = MsgDesc { version: MSG_VERSION, n_caps: caps, ..MsgDesc::default() };
    match unsafe { syscall2(SYS_IPC_ACCEPT, msg as *mut MsgDesc as u64, 0) } {
        h if h >= 0 => Ok(Some(h as u64)),
        -1 => Ok(None),
        e => Err(ipc_error(e)),
    }
}

/// [`accept_msg`] that never blocks: `None` when no call is queued. `MSG_MORE` in `msg.flags`: another call is queued behind this one.
#[inline(always)]
pub fn accept_msg_poll(msg: &mut MsgDesc) -> Result<Option<u64>, IpcError> {
    accept_msg_poll_taking(msg, 0)
}

/// [`accept_msg_poll`] with the declaration of [`accept_msg_taking`].
#[inline(always)]
pub fn accept_msg_poll_taking(msg: &mut MsgDesc, caps: u8) -> Result<Option<u64>, IpcError> {
    *msg = MsgDesc { version: MSG_VERSION, n_caps: caps, ..MsgDesc::default() };
    match unsafe { syscall2(SYS_IPC_ACCEPT, msg as *mut MsgDesc as u64, IPC_ACCEPT_F_POLL) } {
        h if h >= 0 => Ok(Some(h as u64)),
        e if e == -(azos_abi::error::Status::Again as isize) => Ok(None),
        e => Err(ipc_error(e)),
    }
}

/// Answer the descriptor-form call `handle`, as the holder of its reply warrant, with `*msg`. `NotHolder` when this thread does not hold the warrant of an unanswered call, a call already over included; `Over` when the call ended while it was answered.
/// A capability a refused reply gave back has a new handle, written over its entry; `Fault` when that could not be written, and the capability is closed.
#[inline(always)]
pub fn reply_msg(handle: u64, msg: &mut MsgDesc) -> Result<(), IpcError> {
    done(unsafe { syscall2(SYS_IPC_REPLY, handle, msg as *mut MsgDesc as u64) })
}

/// Hand the reply warrant of call `handle` to the thread `to` names (the handle [`super::thread::create`] gave): from then on only that thread answers it.
/// `Cap(Stale)` when the thread has ended, `PeerDied` when it ended during the move.
#[inline(always)]
pub fn reply_delegate(handle: u64, to: CapRef<'_, Thread>) -> Result<(), IpcError> {
    done(unsafe { syscall2(SYS_IPC_REPLY_DELEGATE, handle, to.raw() as u64) })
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
