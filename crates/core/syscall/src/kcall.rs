// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A kernel task calls a ring-3 endpoint through `SYS_IPC_CALL`'s own body.
//! The call refuses, without queueing, when the context may not block. A spinlock held across it stalls every CPU waiting on that lock.

use core::sync::atomic::{AtomicU32, Ordering};

use azos_abi::cap::{ty, CapPerms};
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
pub fn call(ep: u32, msg: &mut MsgDesc) -> Result<(), i64> {
    admit_blocking()?;
    let req = *msg;
    match crate::ipc_v2::call_v2(ep as u64, &req, msg) {
        0 => Ok(()),
        e => Err(e),
    }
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
    admit_blocking()?;
    let r = azos_ipc::endpoint::endpoint_ref_by_name(name).ok_or(Status::Refused.to_syscall_ret())?;
    let req = *msg;
    match crate::ipc_v2::call_v2_kernel(r, purpose == Purpose::Observe, &req, msg) {
        0 => Ok(()),
        e => Err(e),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KernelNamed(pub &'static [u8], pub Purpose);

impl Transport for KernelNamed {
    fn call(&self, msg: &mut MsgDesc) -> IdlResult {
        call_named(self.0, self.1, msg).map_err(|e| IdlError::Transport(e as isize))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KernelEndpoint(pub u32);

impl Transport for KernelEndpoint {
    fn call(&self, msg: &mut MsgDesc) -> IdlResult {
        call(self.0, msg).map_err(|e| IdlError::Transport(e as isize))
    }
}

/// The running task's `WRITE` handle, or one the kernel mints. Do not call this with a cap-table lock held.
pub fn endpoint_handle(name: &[u8]) -> Option<u32> {
    endpoint_handle_badged(name, 0)
}

/// Same endpoint and badge, or a new capability. A non-zero badge is this component's identity.
/// `None` also when `CAP_SLOT_EXT` is off.
pub fn endpoint_handle_badged(name: &[u8], badge: u32) -> Option<u32> {
    let tid = azos_sched::current_task_tid();
    if let Some(r) = azos_ipc::endpoint::endpoint_ref_by_name(name) {
        let held = azos_caps::cap_store::read_table(tid, |t| {
            t.lookup_where(ty::ENDPOINT, |res, b, perms| res == r && b == badge && perms.contains(CapPerms::WRITE))
        })
        .flatten();
        if let Some(h) = held {
            return Some(h.0);
        }
    }
    let cap = if badge == 0 {
        azos_ipc::endpoint::endpoint_named_cap(tid, CapPerms::WRITE, name)
    } else {
        azos_ipc::endpoint::endpoint_named_cap_badged(tid, CapPerms::WRITE, name, badge)
    };
    cap.map(|c| c.raw().0)
}
