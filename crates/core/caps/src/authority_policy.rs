// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Shared rows for consequential commands. Callers supply the lockdown switch and whether a table holds `WRITE`.

use azos_devif::key;

pub struct AuthorityRow {
    pub cmd: &'static str,
    pub iface: u16,
    pub need_write: bool,
    /// Checked on every build. `false` waits for the lockdown switch.
    pub always: bool,
}

pub const CMD_CONFIG_SET: &str = "config set";
pub const CMD_OTA_ROLLBACK: &str = "ota rollback";
pub const CMD_OTA_RECV: &str = "ota recv";
pub const CMD_OTA_KEYS_APPLY: &str = "ota keys apply";
pub const CMD_OTA_BOOTMETA_REPAIR: &str = "ota bootmeta repair";

pub const AUTHORITY_TABLE: &[AuthorityRow] = &[
    AuthorityRow { cmd: CMD_CONFIG_SET, iface: key::CONFIG, need_write: true, always: !cfg!(feature = "console-authority-canary") },
    AuthorityRow { cmd: CMD_OTA_ROLLBACK, iface: key::OTA, need_write: true, always: !cfg!(feature = "console-authority-canary") },
    AuthorityRow { cmd: CMD_OTA_RECV, iface: key::OTA, need_write: true, always: !cfg!(feature = "console-authority-canary") },
    AuthorityRow { cmd: CMD_OTA_KEYS_APPLY, iface: key::OTA, need_write: true, always: !cfg!(feature = "console-authority-canary") },
    AuthorityRow { cmd: CMD_OTA_BOOTMETA_REPAIR, iface: key::OTA, need_write: true, always: true },
    AuthorityRow { cmd: CMD_REBOOT, iface: key::POWER, need_write: true, always: true },
    AuthorityRow { cmd: CMD_SHUTDOWN, iface: key::POWER, need_write: true, always: true },
];

pub fn row(cmd: &str) -> Option<&'static AuthorityRow> {
    AUTHORITY_TABLE.iter().find(|r| r.cmd == cmd)
}

pub fn enforced(row: &AuthorityRow, lockdown: bool) -> bool {
    row.always || lockdown
}

/// Endpoints seeded onto the console at boot, `WRITE` on each. Empty under lockdown, so the console holds nothing irreversible. No task-list interface: the kernel has no `/proc`.
pub const fn console_seed_ifaces(lockdown: bool) -> &'static [u16] {
    if lockdown {
        &[]
    } else {
        &[key::POWER, key::CONFIG, key::OTA]
    }
}

/// What the console of a held start gets, under the lockdown too: a person at the machine opened it. Its orders are fewer
/// (`azos_recovery`'s `held_orders`), and no setting is among them.
pub const HELD_SEED_IFACES: &[u16] = &[key::POWER, key::OTA];

/// `holds` is `WRITE` on the row's endpoint. A command the table does not name is refused.
pub fn may_proceed(cmd: &str, lockdown: bool, holds: bool) -> bool {
    match row(cmd) {
        Some(r) => !enforced(r, lockdown) || holds,
        None => cfg!(feature = "console-unlisted-proceeds-canary"),
    }
}

pub const CMD_REBOOT: &str = "reboot";
pub const CMD_SHUTDOWN: &str = "shutdown";
