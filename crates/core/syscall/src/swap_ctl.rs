// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `NODE_SWAP_ON` and `NODE_SWAP_OFF` on a `Cap<Swap>`. The capability's resource is the `[swap.NAME]` row it was granted for (`azos_caps::swap_cap`); the ops carry no name, so a caller reaches that row and no other. The kernel's hook does the work and checks the row's own state.

use azos_abi::cap::{swap_name, ty, CapPerms};
use azos_abi::error::Status;
use azos_abi::invoke::{NODE_SWAP_OFF, NODE_SWAP_ON};
use azos_caps::cap::{targets, Cap, CapError};

use crate::invoke::{errno_cap, Call, UNKNOWN_OP};

/// Why the kernel did not swap on or off.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Refused {
    /// The kernel is built without swap on extents.
    Off,
    /// The topology has no such row, or its volume is gone.
    NoRow,
    /// Another call runs, or an area is attached.
    Busy,
    /// The volume gave no fixed extents, or the area was refused.
    Refused,
    /// No area of this row is attached.
    NotAttached,
    /// A page still lives on the area.
    InUse,
}

azos_common::ro_hook! {
    /// What swaps the row on (`true`) or off (`false`), installed by the kernel at boot. A hook because the volume and the pager sit above this crate. Returns the slots of the area on `true`.
    static SWAP_HOOK: fn(bool, &[u8]) -> Result<usize, Refused>;
}

/// Install the swap controller. Called once at boot.
pub fn set_swap_hook(f: fn(bool, &[u8]) -> Result<usize, Refused>) {
    SWAP_HOOK.set(f);
}

fn status_of(r: Refused) -> Status {
    match r {
        Refused::Off => Status::Unsupported,
        Refused::NoRow => Status::NotFound,
        Refused::Busy => if cfg!(feature = "swap-busy-as-refused-canary") { Status::Refused } else { Status::Busy },
        Refused::Refused => Status::Refused,
        Refused::NotAttached => Status::Invalid,
        Refused::InUse => Status::Again,
    }
}

/// `NODE_SWAP_ON` and `NODE_SWAP_OFF`, once the dispatcher has judged the op's words.
pub(crate) fn swap_op(c: &mut Call) -> i64 {
    control(c.tid, c.word, c.op)
}

/// The capability is judged first, so a caller without one learns nothing of the rows or of the kernel's build.
pub(crate) fn control(tid: u32, word: u64, op: u16) -> i64 {
    let on = match op {
        NODE_SWAP_ON => true,
        NODE_SWAP_OFF => false,
        _ => return UNKNOWN_OP,
    };
    let Some(handle) = crate::caps::peek_handle(tid, word) else {
        crate::handlers::note_typed_denial_for(tid, ty::SWAP, CapError::Stale);
        return Status::CapStale.to_syscall_ret();
    };
    let cap: Cap<targets::Swap> = Cap::from_raw(handle);
    let need = if cfg!(feature = "swap-write-not-needed-canary") { CapPerms::READ } else { CapPerms::WRITE };
    let resource = match azos_caps::cap_store::read_table(tid, |t| t.get_op(cap, need, op)).unwrap_or(Err(CapError::Stale)) {
        Ok(r) => r,
        Err(e) => {
            crate::handlers::note_typed_denial_for(tid, ty::SWAP, e);
            return errno_cap(e);
        }
    };
    let mut row = [0u8; swap_name::MAX];
    // Canary `swap-any-row-canary`: the first row the table knows, whatever the capability names.
    let named = if cfg!(feature = "swap-any-row-canary") { 0 } else { resource };
    let Some(n) = azos_caps::swap_cap::swap_row(named, &mut row) else {
        return Status::NotFound.to_syscall_ret();
    };
    let Some(hook) = SWAP_HOOK.get() else {
        return Status::Unsupported.to_syscall_ret();
    };
    match hook(on, &row[..n]) {
        Ok(slots) => slots as i64,
        Err(e) => status_of(e).to_syscall_ret(),
    }
}

/// `SYS_CAP_INFO` with `CAP_INFO_SWAP`: the caller's handle on the row named at `name_ptr` (`len` bytes). `NotFound` when it holds none, and for a row no grant ever named; `Invalid` for a spelling no row has; `Fault`.
pub fn sys_lookup(name_ptr: u64, len: u64) -> i64 {
    if len == 0 || len > swap_name::MAX as u64 {
        return Status::Invalid.to_syscall_ret();
    }
    let mut buf = [0u8; swap_name::MAX];
    let name = &mut buf[..len as usize];
    if azos_sched::UserSlice::<u8>::new(name_ptr, name.len()).read_into(name).is_err() {
        return Status::Fault.to_syscall_ret();
    }
    if !swap_name::is_valid(name) {
        return Status::Invalid.to_syscall_ret();
    }
    match azos_caps::swap_cap::swap_resource_of(name) {
        Some(r) => crate::handlers::cap_lookup_in_own_table(ty::SWAP, r),
        None => Status::NotFound.to_syscall_ret(),
    }
}
