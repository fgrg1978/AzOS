// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Recovery-console authority. The console is a kernel task, which the file gates let through (`current_user_pt() == 0`), so this consults the console's `CapTable`. `reboot`, `shutdown`, `config set`, `ota rollback`, `ota recv` and `ota keys apply` are checked on every build. Ring-3 `power`, `ota` and `config` use the caller's capability.

use azos_abi::cap::{CapKind, CapPerms};
use azos_caps::cap::CapError;
use azos_caps::cap_store;
use azos_ipc::endpoint;

use crate::authority_policy as policy;

pub const LOCKDOWN: bool = azos_limits::CONSOLE_LOCKDOWN;

pub fn row_enforced(row: &policy::AuthorityRow) -> bool {
    policy::enforced(row, LOCKDOWN)
}

/// Seed the console's capability table once, before the command loop. Lockdown mints nothing, so every checked command is refused, `reboot` and `shutdown` included; a `held` start that a person opened is no part of it. No task view: no command lists tasks.
pub fn seed_console_authority(held: bool) {
    let tid = azos_sched::current_task_tid();
    let ifaces = if held { policy::HELD_SEED_IFACES } else { policy::console_seed_ifaces(LOCKDOWN) };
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

/// One `SAFETY_CAP_DENIED_TYPED` record. The printed "AUTHORITY ... REFUSED" appears only on failure, so a gate can grep it.
fn record_denial(cmd: &str) {
    azos_records::kconsoleln!(
        "[AUTHORITY] {} REFUSED: console lacks the endpoint right WRITE", cmd);
    let _ = azos_actuation::logger::log_safety_violation_durable(
        azos_actuation::logger::SAFETY_CAP_DENIED_TYPED,
        CapKind::Endpoint.denial_code(),
        CapError::MissingPerms.code(),
    );
}

fn console_holds_write(iface: u16) -> bool {
    let tid = azos_sched::current_task_tid();
    cap_store::with_table(tid, |t| endpoint::table_holds_host_right(t, iface, CapPerms::WRITE)).unwrap_or(false)
}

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

// No `#[cfg(test)]` here: `azos_sched`, `azos_ipc` and `azos_drv_*` do not host-compile. The lookup is the QEMU canary: comment out `seed_console_authority` in `recovery_run`, and `reboot` must print `[AUTHORITY] reboot REFUSED` and not `System reboot...`.
// `table_holds_host_right` during containment looks like a missing grant. `record_denial` writes `SAFETY_CAP_DENIED_TYPED` with `MissingPerms`, which other paths never do for `CapError::Contained` (`is_denial()` filters it). Absent and contained are the same `bool`.
