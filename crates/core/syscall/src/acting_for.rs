// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Whose work a message is: the launch id its server may read, and the number of the request it belongs to.
//!
//! The kernel writes the origin, from the caller's Domain or, for a call made for another ([`MSG_FOR`]), from the call the sender has in
//! service. So nobody can name a launch, and a chain of servers keeps the first caller. It attributes and never authorises: the call is
//! checked as the sender's, and the label of the call it is made for goes along, which only restricts.

use azos_abi::error::Status;
use azos_abi::ipc_msg::{MsgDesc, MSG_FOR};
use azos_caps::cap_store::domain_key_of;
use azos_ipc::{endpoint::label, fastcall};
use azos_sched::domain;

/// What a call takes along beside its words.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct Carried {
    pub origin: u64,
    pub request: u64,
    /// The label of the call it is made for, 0 for none.
    pub label: u32,
}

/// The launch the Domain of `tid` is, 0 for a task of the kernel.
fn launch_of(tid: u32) -> u64 {
    domain::launch_id(domain_key_of(tid))
}

/// What the call `d` of `tid` takes along. `NotOwner` when it names no call `tid` has in service, `Invalid` when it gives the work
/// another number than that call has.
pub(crate) fn carried(tid: u32, d: &MsgDesc) -> Result<Carried, i64> {
    if d.flags & MSG_FOR == 0 {
        return Ok(Carried { origin: launch_of(tid), request: d.request, label: 0 });
    }
    let call = fastcall::served(d.origin, tid).ok_or(Status::NotOwner.to_syscall_ret())?;
    let (origin, request, label) = match call.told {
        Some(t) => (t.origin, t.request, t.label),
        None => (launch_of(call.caller), 0, label::outgoing(call.caller, 0)),
    };
    if d.request != 0 && d.request != request {
        return Err(Status::Invalid.to_syscall_ret());
    }
    Ok(Carried { origin, request, label })
}

/// The call `d` as an interface the kernel hosts reads it, held to the deadline `eff`; `None` when that is `d` itself. It is told no origin:
/// it knows its caller, and none asks whose work the call is.
pub(crate) fn hosted(d: &MsgDesc, eff: u64, with: Carried) -> Option<MsgDesc> {
    (eff != d.deadline || d.flags & MSG_FOR != 0)
        .then(|| MsgDesc { deadline: eff, flags: d.flags & !MSG_FOR, origin: 0, request: with.request, ..*d })
}

/// The origin the server `tid` reads of a call of `caller`: `told`, what a descriptor-form one took along. 0 unless its row says that it
/// sees it.
pub(crate) fn seen_by(tid: u32, caller: u32, told: Option<u64>) -> u64 {
    if !domain::sees_origin(domain_key_of(tid)) {
        return 0;
    }
    told.unwrap_or_else(|| launch_of(caller))
}
