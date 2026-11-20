// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The call side of lazy start (Kconfig `LAZY_START`).
//!
//! A row that says `start = "lazy"` is not running until something reaches an
//! endpoint it serves. A call that finds the endpoint unserved, which for any
//! other endpoint is a plain refusal, is for a lazy row's the wake: it posts
//! the manager's event (`azos_ipc::lazy_wake`), then sleeps until the server
//! claims the endpoint, its own deadline passes (`Deadline`) or it is stopped,
//! and goes on with the call. The name server's lend of a capability to such an
//! endpoint ([`note_lend`]) wakes the row too, so an importer's first call
//! finds it starting.
//!
//! Only the descriptor-form call can wait: the register form carries no
//! deadline, and a lazy route requires one so that no caller waits forever on a
//! service that never starts. A call without a deadline is refused as for any
//! unserved endpoint and wakes nothing.
//!
//! Nothing here runs for a served endpoint: [`await_server`] is the refusal
//! arm of the resolve in `ipc_v2::call_v2`.

use azos_abi::error::Status;
use azos_abi::time::ns_to_ticks_ceil;
use azos_ipc::lazy_wake::{self, Step};
use azos_sched::WaitReason;
use azos_time::{now, TIMER_FREQ};
use azos_topology::types::LazyGate;

/// Wait until the server of the lazy row's endpoint that `ep_raw` names has
/// claimed it, and the call can be made; else the refusal to return. Called when
/// the resolve found no server.
pub(crate) fn await_server(caller_idx: usize, caller_tid: u32, ep_raw: u64, deadline_ns: u64) -> Result<(), i64> {
    const REFUSED: i64 = Status::Refused.to_syscall_ret();
    if !azos_limits::LAZY_START {
        return Err(REFUSED);
    }
    let raw = u32::try_from(ep_raw).map_err(|_| REFUSED)?;
    let (ep, name, n) = azos_ipc::endpoint::unserved_name(caller_tid, raw).ok_or(REFUSED)?;
    let topo = azos_topology::get().ok_or(REFUSED)?;
    let LazyGate::Wake(row) = topo.lazy_call_gate(&name[..n], deadline_ns) else { return Err(REFUSED) };
    let deadline = ns_to_ticks_ceil(deadline_ns, TIMER_FREQ);
    if !lazy_wake::register(ep, caller_tid) {
        return Err(Status::Busy.to_syscall_ret());
    }
    let out = loop {
        lazy_wake::request(ep, row);
        let served = crate::handlers::endpoint_dest_at(caller_idx, caller_tid, raw).is_some();
        let stop = crate::ushell::stop_requested() || azos_sched::current_task_killed();
        match lazy_wake::step(served, now(), deadline, stop) {
            Step::Go => break Ok(()),
            Step::Expired => break Err(Status::Deadline.to_syscall_ret()),
            Step::Interrupted => break Err(Status::Interrupted.to_syscall_ret()),
            Step::Sleep => {
                if azos_sched::task_block_outcome(WaitReason::Timer(deadline)) == azos_sched::BlockOutcome::Refused {
                    core::hint::spin_loop();
                }
            }
        }
    };
    lazy_wake::unregister(caller_tid);
    out
}

/// The sender `tid` lends the capability `handle` (a copy of its own) to
/// another task: when it is the call right on a dormant lazy row's endpoint,
/// wake the row. The name server lends one for a lookup.
pub(crate) fn note_lend(tid: u32, handle: u32) {
    if !azos_limits::LAZY_START {
        return;
    }
    let Some((ep, name, n)) = azos_ipc::endpoint::unserved_name(tid, handle) else { return };
    if let Some(row) = azos_topology::get().and_then(|t| t.lazy_row_serving(&name[..n])) {
        lazy_wake::request(ep, row);
    }
}
