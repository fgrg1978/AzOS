// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Per-command authority for the recovery console.
//!
//! The console is a kernel task, and `handlers::cap_check` lets every kernel
//! task through (`current_user_pt() == 0`). This module calls what that
//! bypass skips: the console's `CapTable` (`azos_caps::cap_store`) and the
//! endpoint predicates. Which row is enforced lives in `authority_policy.rs`;
//! only the lookup is here.
//!
//! `reboot` and `shutdown` are checked on every build. `ota rollback` and
//! `config set watchdog_ms` are checked under `CONSOLE_LOCKDOWN`, where this
//! console is absent; the rows stay for a build that gives it a signed one.
//! Ring-3 `power`, `ota` and `config` are checked on the caller's capability.
//!
//! [`seed_console_authority`] mints `authority_policy::console_seed_ifaces`
//! through the topology's minter.

use azos_abi::cap::{CapKind, CapPerms};
use azos_caps::cap::CapError;
use azos_caps::cap_store;
use azos_ipc::endpoint;

use crate::authority_policy as policy;

/// The production console lockdown switch (Kconfig `CONSOLE_LOCKDOWN`).
pub const LOCKDOWN: bool = azos_limits::CONSOLE_LOCKDOWN;

/// Is `row` checked on this build?
pub fn row_enforced(row: &policy::AuthorityRow) -> bool {
    policy::enforced(row, LOCKDOWN)
}

/// Seed the console's capability table once, before the command loop.
///
/// Mints `authority_policy::console_seed_ifaces(LOCKDOWN)`: nothing under
/// lockdown, so every checked command is refused, `reboot` and `shutdown`
/// included. No task view: no command lists tasks.
pub fn seed_console_authority() {
    let tid = azos_sched::current_task_tid();
    let ifaces = policy::console_seed_ifaces(LOCKDOWN);
    if ifaces.is_empty() {
        azos_records::kwarn!(
            "[AUTHORITY] console lockdown: the power, config and ota endpoints \
             withheld — reboot, shutdown and the lockdown rows are refused");
    }
    // WRITE on the endpoints of the irreversible commands this console still offers.
    for &iface in ifaces {
        let _ = endpoint::kernel_endpoint_cap(tid, CapPerms::WRITE, iface, 0);
    }
}

/// One `SAFETY_CAP_DENIED_TYPED` record and a refusal line. The printed
/// "AUTHORITY ... REFUSED" appears only on failure, so a gate can grep it.
fn record_denial(cmd: &str) {
    azos_records::kconsoleln!(
        "[AUTHORITY] {} REFUSED: console lacks the endpoint right WRITE", cmd);
    let _ = azos_actuation::logger::log_safety_violation_durable(
        azos_actuation::logger::SAFETY_CAP_DENIED_TYPED,
        CapKind::Endpoint.denial_code(),
        CapError::MissingPerms.code(),
    );
}

/// Does the console currently hold `WRITE` on the endpoint the kernel hosts
/// under `iface`?
fn console_holds_write(iface: u16) -> bool {
    let tid = azos_sched::current_task_tid();
    cap_store::with_table(tid, |t| endpoint::table_holds_host_right(t, iface, CapPerms::WRITE)).unwrap_or(false)
}

/// Endpoint `WRITE` gate for a table row. An always-checked row looks the
/// capability up; a lockdown-only row does not, off the lockdown. `true`
/// when the command may proceed.
pub fn check_power_row(cmd: &'static str) -> bool {
    // Look up only when the row is enforced: off lockdown, not even a table read.
    let row = policy::row(cmd);
    let enforced = row.map(row_enforced).unwrap_or(false);
    let holds = enforced && row.is_some_and(|r| console_holds_write(r.iface));
    if policy::may_proceed(cmd, LOCKDOWN, holds) {
        true
    } else {
        record_denial(cmd);
        false
    }
}

// No `#[cfg(test)]` here: `azos_sched`, `azos_ipc` and `azos_drv_*` do not
// host-compile. Which row is enforced is host-tested via `authority_policy.rs`;
// the lookup is the QEMU canary — comment out `seed_console_authority` in
// `recovery_run`, and `reboot` must print `[AUTHORITY] reboot REFUSED` and
// not `System reboot...`.
//
// `table_holds_host_right` is the contained predicate, so during containment
// it looks like a missing grant. `record_denial` then writes
// `SAFETY_CAP_DENIED_TYPED` with `MissingPerms`, which other paths never do
// for `CapError::Contained` (`is_denial()` filters it). These predicates
// return `bool`, so absent and contained are the same answer here.
