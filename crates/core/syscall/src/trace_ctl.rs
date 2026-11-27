// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `LOG_TRACE_*` on the tracer's `Log` handle. Authority is `Cap<Trace>`: `READ` for the geometry and the class mask, `WRITE` to change the mask, both to map the rings. The capability is checked first. A refusal is recorded (`SAFETY_CAP_DENIED_TYPED`) and printed only when that record was handed to the recorder.
//! The map reuses `SYS_MO_MAP` on the tracer's kernel-owned region. It is booked to the task and torn down with it. The producer reads nothing from the region but the tail, as a number.

use azos_abi::cap::ty;
use azos_abi::cap::{CapHandle, CapPerms};
use azos_abi::error::Status;
use azos_abi::invoke::{LOG_TRACE_GET_MASK, LOG_TRACE_INFO, LOG_TRACE_MAP, LOG_TRACE_REGION_BYTES, LOG_TRACE_SET_MASK};
use azos_caps::cap::{targets::Trace, Cap, CapError};

fn errno_for(e: CapError) -> i64 {
    match e {
        CapError::Stale | CapError::Revoked => Status::CapStale.to_syscall_ret(),
        CapError::WrongKind => Status::CapKind.to_syscall_ret(),
        CapError::MissingPerms => Status::CapPerms.to_syscall_ret(),
        CapError::Contained => crate::handlers::E_CONTAINED,
        CapError::NoSpace => Status::TableFull.to_syscall_ret(),
    }
}

/// The permissions operation `op` needs, or `None` for an operation the
/// call does not have.
fn op_perms(op: u16) -> Option<CapPerms> {
    match op {
        LOG_TRACE_INFO | LOG_TRACE_GET_MASK | LOG_TRACE_REGION_BYTES => Some(CapPerms::READ),
        LOG_TRACE_SET_MASK => Some(CapPerms::WRITE),
        LOG_TRACE_MAP => Some(CapPerms::RW),
        _ => None,
    }
}

/// A tracer op: `cap_raw` the `Log` handle of the tracer, `op` one of the
/// `LOG_TRACE_*`, `arg` its argument.
pub fn trace_op(cap_raw: u64, op: u16, arg: u64) -> i64 {
    let Some(perms) = op_perms(op) else {
        return crate::invoke::UNKNOWN_OP;
    };
    // The capability FIRST: a caller without it learns nothing, not even
    // whether the tracer is compiled in.
    let cap: Cap<Trace> = Cap::from_raw(CapHandle::from_raw(cap_raw as u32));
    let tid = azos_sched::current_task_tid();
    if let Err(e) = azos_caps::cap_store::read_table(tid, |t| t.get_op(cap, perms, op)).unwrap_or(Err(azos_caps::cap::CapError::Stale)) {
        if crate::handlers::note_typed_denial_recorded(tid, ty::TRACE, e) {
            azos_records::kwarn!(
                "[TRACE] op {:#06x} REFUSED: tid {} (ring 3) lacks Cap<Trace> {} (recorded)",
                op, tid, if perms == CapPerms::READ { "READ" } else if perms == CapPerms::WRITE { "WRITE" } else { "READ|WRITE" });
        }
        return errno_for(e);
    }
    if op != LOG_TRACE_SET_MASK && arg != 0 {
        return Status::Invalid.to_syscall_ret();
    }
    let Some((region, bytes)) = azos_ipc::trace::region_ref() else {
        return Status::Unsupported.to_syscall_ret();
    };
    match op {
        LOG_TRACE_INFO => azos_trace::CLASSES as i64,
        LOG_TRACE_GET_MASK => azos_trace::mask() as i64,
        LOG_TRACE_REGION_BYTES => bytes as i64,
        LOG_TRACE_SET_MASK => {
            if arg > u32::MAX as u64 {
                return Status::Invalid.to_syscall_ret();
            }
            azos_ipc::trace::set_mask(arg as u32) as i64
        }
        // Booked to the process, as every shared-memory mapping is.
        LOG_TRACE_MAP => crate::ipc_handlers::map_region_ref(azos_sched::current_proc_tid(), region, true, true),
        _ => crate::invoke::UNKNOWN_OP,
    }
}
