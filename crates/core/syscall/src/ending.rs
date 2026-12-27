// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The end of an open file or a socket whose capability was taken back, and the answer when one was made and got none.

use azos_abi::cap::{ty, CapError, CapType};
use azos_abi::error::Status;
use azos_caps::cap_store::EndHook;

/// The kernel's [`EndHook`].
pub static END: EndHook = EndHook { owns, take, close };

/// Has the task `tid` begun to end? Nothing is stamped with its number from then on: what its exit no longer closes would be the next
/// task's with that number. Asked with the table of the thing locked, where the exit looks for its own after it was marked. Takes no lock.
pub fn owner_ended(tid: u32) -> bool {
    azos_sched::live_idx_for_tid(tid).is_none()
}

/// One of a task that exited is closed by its exit, and one of the kernel's by the kernel.
fn owns(socket: u32, key: u32) -> bool {
    azos_net::socket::socket_owner(socket as i32).and_then(azos_sched::tid_domain) == Some(key)
}

fn take(kind: CapType, resource: u32) -> bool {
    match kind {
        ty::FILE => crate::file_ops::file_ops().is_some_and(|ops| ops.withdraw(resource as i32)),
        _ => {
            azos_net::socket::socket_close(resource as i32);
            false
        }
    }
}

fn close(_: CapType, at: u32) -> bool {
    crate::file_ops::file_ops().is_none_or(|ops| ops.close_withdrawn(at))
}

/// Canary `not-made-folds-canary`: every refusal but `Stale` and `TooDeep` reads as a full table.
const FOLDS: bool = cfg!(feature = "not-made-folds-canary");

/// The answer of a call whose object got no capability ([`azos_caps::cap_store::grant_under`]), each refusal its own word:
/// `CapStale` when what it was made through went meanwhile, `Quota` for a share or a window the caller spent, `CapPerms` or
/// `Contained` for a right it lacks or may not use now, `TooDeep` when it takes no more links, `TableFull` only without room.
pub(crate) fn not_made(e: CapError) -> i64 {
    if FOLDS && !matches!(e, CapError::Stale | CapError::TooDeep) {
        return Status::TableFull.to_syscall_ret();
    }
    crate::invoke::errno_cap(e)
}
