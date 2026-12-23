// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A lazy row wakes on an unserved call, then the caller sleeps until the server claims the endpoint, the deadline passes, or it is stopped.
//! The register form has no deadline, so it is refused and wakes nothing. [`await_server`] runs only on the resolve's refusal arm.

use azos_abi::error::Status;
use azos_abi::time::ns_to_ticks_ceil;
use azos_ipc::lazy_wake::{self, Step};
use azos_sched::WaitReason;
use azos_time::{now, TIMER_FREQ};
use azos_topology::types::LazyGate;

pub(crate) fn await_server(caller_idx: usize, caller_tid: u32, ep_raw: u64, deadline_ns: u64) -> Result<(), i64> {
    const REFUSED: i64 = Status::Refused.to_syscall_ret();
    if !azos_limits::LAZY_START {
        return Err(REFUSED);
    }
    let raw = crate::caps::open_handle(caller_tid, ep_raw).map_err(|_| REFUSED)?.to_word();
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
pub(crate) fn note_lend(tid: u32, handle: azos_abi::cap::HandleWord) {
    if !azos_limits::LAZY_START {
        return;
    }
    let Some((ep, name, n)) = azos_ipc::endpoint::unserved_name(tid, handle) else { return };
    if let Some(row) = azos_topology::get().and_then(|t| t.lazy_row_serving(&name[..n])) {
        lazy_wake::request(ep, row);
    }
}
