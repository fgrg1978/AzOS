// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Where a hosted op's capability refusal is recorded.
//!
//! The record and its per-task bound are the dispatcher's
//! (`azos_syscall::handlers::note_typed_denial_recorded`), which sits above
//! this crate. The kernel installs it here before ring 3 starts. Only a
//! refusal reaches it: an admitted op never loads the hook.

use azos_abi::cap::CapType;
use azos_ipc::cap::CapError;

azos_common::ro_hook! {
    /// The recorder of a typed capability refusal: `true` when a record was
    /// handed to the flight recorder or written as a decision.
    static SINK: fn(u32, CapType, CapError) -> bool;
}

/// Install the recorder. Called once at boot.
pub fn set_sink(f: fn(tid: u32, kind: CapType, e: CapError) -> bool) {
    SINK.set(f);
}

/// Record task `tid`'s refusal `e` on a capability of kind `kind`; `false`
/// when nothing was recorded (no recorder yet, not a denial, or past the
/// task's bound).
pub fn recorded(tid: u32, kind: CapType, e: CapError) -> bool {
    SINK.get().is_some_and(|f| f(tid, kind, e))
}

/// [`recorded`], for a caller that does not report whether it was.
pub fn note(tid: u32, kind: CapType, e: CapError) {
    let _ = recorded(tid, kind, e);
}
