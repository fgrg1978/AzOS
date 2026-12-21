// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A real-time task may hold sockets and queue on them. The network is served
//! by `net-poll` at fair class, so the one thing that voids a guarantee is the
//! task waiting for it: that wait is recorded, never refused.

use crate::denial_record::{record_denial_decision, running_tid};
use crate::handlers::admit_denial_record_for;
use azos_abi::cap::ty;

/// The `reason` of the `cap-denial` record of a task with a guarantee that
/// waits on a socket, after [`crate::ipc_deadline::DENIAL_REALTIME_ON_PROXY`].
/// The wait went ahead.
pub const DENIAL_REALTIME_SOCKET_WAIT: u64 = 8;

/// One `cap-denial` record under the per-task denial bound when `tid` holds a
/// reservation or a declared budget ([`azos_sched::thread_has_guarantee`]).
/// Canary `rt-socket-wait-unrecorded-canary`: no record.
fn note_socket_wait(tid: u32) {
    if cfg!(feature = "rt-socket-wait-unrecorded-canary") || !azos_sched::thread_has_guarantee(tid) {
        return;
    }
    let kind = ty::SOCKET.denial_code();
    if admit_denial_record_for(tid, kind) {
        record_denial_decision(tid, kind, DENIAL_REALTIME_SOCKET_WAIT);
    }
}

/// `wait`, noting the caller's first wait of the call ([`note_socket_wait`]).
/// A wait the socket never needed (a cached peer, a datagram) is not noted.
pub(crate) fn noting_wait(mut wait: impl FnMut()) -> impl FnMut() {
    let tid = running_tid();
    let mut noted = false;
    move || {
        if !noted {
            noted = true;
            note_socket_wait(tid);
        }
        wait();
    }
}

/// Canary `rt-socket-open-canary`: refuse a real-time task's socket op with
/// `RtProxy`, which the contract does not do. Every socket entry asks it.
pub(crate) fn rt_socket_open(tid: u32) -> Result<(), i64> {
    if cfg!(feature = "rt-socket-open-canary") && azos_sched::thread_is_realtime(tid) {
        return Err(azos_abi::error::Status::RtProxy.to_syscall_ret());
    }
    Ok(())
}

/// [`rt_socket_open`] for an io_ring net op of the ring owned by `owner_tid`.
pub(crate) fn rt_ring_socket_open(owner_tid: u32) -> Result<(), i32> {
    rt_socket_open(owner_tid).map_err(|e| e as i32)
}
