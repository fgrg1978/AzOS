// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A kernel task calls a ring-3 endpoint through `SYS_IPC_CALL`'s own body.
//! The call refuses, without queueing, when the context may not block. A spinlock held across it stalls every CPU waiting on that lock.

use core::sync::atomic::{AtomicU32, Ordering};

use azos_abi::cap::{ty, CapHandle, CapPerms};
use azos_abi::error::Status;
use azos_abi::ipc_msg::MsgDesc;
use azos_idl::{IdlError, Result as IdlResult, Transport};

static ATOMIC_REFUSED: AtomicU32 = AtomicU32::new(0);

pub fn atomic_refusals() -> u32 {
    ATOMIC_REFUSED.load(Ordering::Relaxed)
}

/// Gate canary `kcall-atomic-canary` (never in a real build): always, so a call from inside `with_table` goes through.
#[inline]
fn may_call() -> bool {
    cfg!(feature = "kcall-atomic-canary") || azos_sync::preempt::may_block()
}

/// `Busy` before anything is queued, when the context may not block.
pub fn admit_blocking() -> Result<(), i64> {
    if may_call() {
        Ok(())
    } else {
        ATOMIC_REFUSED.fetch_add(1, Ordering::Relaxed);
        Err(Status::Busy.to_syscall_ret())
    }
}

/// `ep` is a handle in the running task's table. The answer replaces `*msg`. `Busy` when the context may not block.
pub fn call(ep: azos_abi::cap::HandleWord, msg: &mut MsgDesc) -> Result<(), i64> {
    admit_blocking()?;
    let tid = azos_sched::current_task_tid();
    let mut req = *msg;
    for c in req.caps.iter_mut().take(req.n_caps as usize) {
        let raw = c.handle_word().ok_or(Status::CapStale.to_syscall_ret())?;
        c.handle = crate::caps::seal_handle(tid, CapHandle::from_word(raw).ok_or(Status::CapStale.to_syscall_ret())?);
    }
    let ep = crate::caps::seal_handle(tid, CapHandle::from_word(ep).ok_or(Status::CapStale.to_syscall_ret())?);
    let mut out = MsgDesc::default();
    let r = crate::ipc_v2::call_v2(ep, &req, &mut out);
    if crate::ipc_v2::writes_back(r, &out) {
        *msg = out;
        open_reply_caps(tid, msg)?;
    }
    if r == 0 { Ok(()) } else { Err(r) }
}

/// How containment treats a call by name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Purpose {
    /// Read only. Served under containment.
    Observe,
    /// Refused under containment, like a `WRITE`.
    Act,
}

/// Call `name` with no capability of the running task, so that task gains no handle.
/// Under containment only [`Purpose::Observe`] is sent. Unbadged, moves no capability.
pub fn call_named(name: &[u8], purpose: Purpose, msg: &mut MsgDesc) -> Result<(), i64> {
    call_named_badged(name, purpose, 0, msg)
}

/// [`call_named`] with the badge a server reads the kernel's rights from (0: none).
pub fn call_named_badged(name: &[u8], purpose: Purpose, badge: u32, msg: &mut MsgDesc) -> Result<(), i64> {
    admit_blocking()?;
    let r = azos_ipc::endpoint::endpoint_ref_by_name(name).ok_or(Status::Refused.to_syscall_ret())?;
    let req = *msg;
    match crate::ipc_v2::call_v2_kernel(r, purpose == Purpose::Observe, badge, &req, msg) {
        0 => open_reply_caps(azos_sched::current_task_tid(), msg),
        e => Err(e),
    }
}

fn open_reply_caps(tid: u32, msg: &mut MsgDesc) -> Result<(), i64> {
    for c in msg.caps.iter_mut().take(msg.n_caps as usize) {
        c.handle = crate::caps::open_handle(tid, c.handle)?.to_word() as u64;
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KernelNamed(pub &'static [u8], pub Purpose);

impl Transport for KernelNamed {
    fn call(&self, msg: &mut MsgDesc) -> IdlResult {
        call_named(self.0, self.1, msg).map_err(|e| IdlError::Transport(e as isize))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KernelEndpoint(pub azos_abi::cap::HandleWord);

impl Transport for KernelEndpoint {
    fn call(&self, msg: &mut MsgDesc) -> IdlResult {
        call(self.0, msg).map_err(|e| IdlError::Transport(e as isize))
    }
}

/// The running task's `WRITE` handle, or one the kernel mints. Do not call this with a cap-table lock held.
pub fn endpoint_handle(name: &[u8]) -> Option<azos_abi::cap::HandleWord> {
    endpoint_handle_badged(name, 0)
}

/// Same endpoint and badge, or a new capability. A non-zero badge is this component's identity.
/// `None` also when `CAP_SLOT_EXT` is off.
pub fn endpoint_handle_badged(name: &[u8], badge: u32) -> Option<azos_abi::cap::HandleWord> {
    let tid = azos_sched::current_task_tid();
    if let Some(r) = azos_ipc::endpoint::endpoint_ref_by_name(name) {
        let held = azos_caps::cap_store::read_table(tid, |t| {
            t.usable_where(ty::ENDPOINT, |res, b, perms| res == r && b == badge && perms.contains(CapPerms::WRITE))
        })
        .flatten();
        if let Some(h) = held {
            return Some(h.to_word());
        }
    }
    let cap = if badge == 0 {
        azos_ipc::endpoint::endpoint_named_cap(tid, CapPerms::WRITE, name)
    } else {
        azos_ipc::endpoint::endpoint_named_cap_badged(tid, CapPerms::WRITE, name, badge)
    };
    cap.map(|c| c.raw().to_word())
}
