// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The call side of lazy start (Kconfig `LAZY_START`).
//!
//! A row that says `start = "lazy"` is not running until a call reaches an
//! endpoint it serves. That call finds the endpoint unserved, which for any
//! other endpoint is a plain refusal. For the endpoint of a lazy row it is the
//! wake: the call tells the component manager (the hook, which counts it in the
//! manager's view), then waits for the server to claim the endpoint and goes
//! on with the call, or answers `Deadline` when its own deadline passes first.
//!
//! Only the descriptor-form call can wait: the register form carries no
//! deadline, and a lazy route requires one so that no caller can wait forever
//! on a service that never starts. A call without a deadline is refused as for
//! any unserved endpoint and wakes nothing, so a task cannot start a service by
//! calling it without a bound it would have to meet.
//!
//! Nothing here runs for a served endpoint: [`await_server`] is the refusal
//! arm of the resolve in `ipc_v2::call_v2`.

use azos_abi::error::Status;
use azos_abi::time::ns_to_ticks_ceil;
use azos_time::{now, TIMER_FREQ};
use azos_topology::types::LazyGate;

azos_common::ro_hook! {
    /// Told, on each look of a waiting call, the number of the topology row
    /// whose endpoint the call found unserved. Installed by the kernel's
    /// inspect views, which count it where the component manager reads it
    /// (`components/<n>/wanted`); `None` without them, and then nothing wakes.
    static LAZY_CALL_HOOK: fn(usize);
}

/// Install the count of calls that reached a lazy row's endpoint. Called once
/// at boot, with the views.
pub fn set_lazy_call_hook(f: fn(row: usize)) {
    LAZY_CALL_HOOK.set(f);
}

/// Wait until the server of the lazy row's endpoint that `ep_raw` names has
/// claimed it, and the call can be made; else the refusal to return. Called when
/// the resolve found no server.
pub(crate) fn await_server(caller_idx: usize, caller_tid: u32, ep_raw: u64, deadline_ns: u64) -> Result<(), i64> {
    const REFUSED: i64 = Status::Refused.to_syscall_ret();
    if !azos_limits::LAZY_START {
        return Err(REFUSED);
    }
    let raw = u32::try_from(ep_raw).map_err(|_| REFUSED)?;
    let (name, n) = azos_ipc::endpoint::unserved_name(caller_tid, raw).ok_or(REFUSED)?;
    let topo = azos_topology::get().ok_or(REFUSED)?;
    let LazyGate::Wake(row) = topo.lazy_call_gate(&name[..n], deadline_ns) else { return Err(REFUSED) };
    let ticks = |ns: u64| ns_to_ticks_ceil(ns, TIMER_FREQ);
    let step = ticks(azos_limits::LAZY_START_STEP_US as u64 * 1_000);
    let deadline = ticks(deadline_ns);
    loop {
        if let Some(wake) = LAZY_CALL_HOOK.get() {
            wake(row);
        }
        crate::sleep::sleep_until_tick(now().saturating_add(step).min(deadline));
        if crate::handlers::endpoint_dest_at(caller_idx, caller_tid, raw).is_some() {
            return Ok(());
        }
        if crate::ushell::stop_requested() || azos_sched::current_task_killed() {
            return Err(Status::Interrupted.to_syscall_ret());
        }
        if now() >= deadline {
            return Err(Status::Deadline.to_syscall_ret());
        }
    }
}
