// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Where a hosted op's capability refusal is recorded.
//!
//! The record and its per-task bound are the dispatcher's
//! (`azos_syscall::handlers::note_typed_denial_recorded` and
//! `record_cap_denial`): the bound's window table and the flight recorder's
//! hook live there, above this crate. The kernel installs both here before
//! ring 3 starts and before the hooks are sealed (a boot ktest checks it).
//! Only a refusal reaches them: an admitted op never loads the hook. Until
//! they are installed a refusal still refuses, but leaves no record.

use azos_abi::cap::CapType;
use azos_caps::cap::CapError;

azos_common::ro_hook! {
    /// The recorder of a typed capability refusal: `true` when a record was
    /// handed to the flight recorder or written as a decision.
    static SINK: fn(u32, CapType, CapError) -> bool;
}

azos_common::ro_hook! {
    /// The recorder of an untyped capability refusal: the kind, the resource
    /// and whether the op wrote.
    static UNTYPED: fn(CapType, u32, bool);
}

/// Install the untyped recorder. Called once at boot.
pub fn set_untyped_sink(f: fn(kind: CapType, resource: u32, need_write: bool)) {
    UNTYPED.set(f);
}

/// Record a refusal of `kind` on `resource` (a block partition's badge) for
/// the running task.
pub fn untyped(kind: CapType, resource: u32, need_write: bool) {
    if let Some(f) = UNTYPED.get() {
        f(kind, resource, need_write)
    }
}

/// Install the recorder. Called once at boot.
pub fn set_sink(f: fn(tid: u32, kind: CapType, e: CapError) -> bool) {
    SINK.set(f);
}

/// Record task `tid`'s refusal `e` on a capability of kind `kind`; `false`
/// when nothing was recorded (no recorder yet, not a denial, or past the
/// task's bound). Out of line: inlined, the hook's load and call would grow
/// every server's admitted path around its refusal branch.
#[inline(never)]
pub fn recorded(tid: u32, kind: CapType, e: CapError) -> bool {
    if cfg!(feature = "denial-sink-ignored-canary") {
        return false;
    }
    SINK.get().is_some_and(|f| f(tid, kind, e))
}

/// Are both recorders installed?
pub fn installed() -> bool {
    SINK.is_set() && UNTYPED.is_set()
}

/// Forget the installed recorders (host suites).
#[cfg(test)]
pub fn __clear_for_tests() {
    SINK.clear_for_tests();
    UNTYPED.clear_for_tests();
}

/// The durable bucket of a task's caller-paced records: its Domain's key (the
/// threads of one process share one), the TID only when the task is gone.
/// `#[inline]`: the dispatcher's record sites, another crate, take it in.
#[inline]
pub fn durable_bucket(tid: u32) -> u32 {
    let dom = azos_sched::idx_for_tid(tid).map_or(0, azos_sched::task_domain);
    if dom != 0 { dom } else { tid }
}

/// The receipt of `tid` for its refusal `seq` (`azos_sched::domain::hand_out`).
pub fn receipt(tid: u32, seq: u64) -> u64 {
    let dom = azos_sched::idx_for_tid(tid).map_or(azos_sched::domain::NONE, azos_sched::task_domain);
    azos_sched::domain::hand_out(dom, tid, seq)
}

/// [`recorded`], for a caller that does not report whether it was.
#[inline(never)]
pub fn note(tid: u32, kind: CapType, e: CapError) {
    let _ = recorded(tid, kind, e);
}
