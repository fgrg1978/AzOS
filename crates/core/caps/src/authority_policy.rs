// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Decisions over the consequential-command authority table.
//!
//! The recovery console and the ring-3 power/flight/config/OTA paths share
//! these rows: same command, endpoint, and right. Callers supply only what
//! this file cannot see — the lockdown switch, and whether a table holds
//! `WRITE` on the endpoint.

use azos_devif::key;

/// Which endpoint (`azos_devif::key`) a consequential command needs `WRITE`
/// on, and whether that check runs on every build or only under
/// `CONFIG_CONSOLE_LOCKDOWN`. Every row of the table is checked on every build.
pub struct AuthorityRow {
    pub cmd: &'static str,
    /// The host key of the endpoint the command acts through.
    pub iface: u16,
    pub need_write: bool,
    /// Checked on every build. `false`: checked only under the lockdown.
    pub always: bool,
}

/// Row beside [`CMD_REBOOT`]: `config set`, whatever the key, as ring 3 checks it.
pub const CMD_CONFIG_SET: &str = "config set";
/// See [`CMD_CONFIG_SET`].
pub const CMD_OTA_ROLLBACK: &str = "ota rollback";
/// Receiving an update image over the network.
pub const CMD_OTA_RECV: &str = "ota recv";
/// Applying a record to the update key set.
pub const CMD_OTA_KEYS_APPLY: &str = "ota keys apply";
/// The rewrite of a refused BOOTMETA from the recovery image: checked on every build.
pub const CMD_OTA_BOOTMETA_REPAIR: &str = "ota bootmeta repair";

/// Every consequential shell command, with the endpoint its action maps to.
pub const AUTHORITY_TABLE: &[AuthorityRow] = &[
    AuthorityRow { cmd: CMD_CONFIG_SET, iface: key::CONFIG, need_write: true, always: !cfg!(feature = "console-authority-canary") },
    AuthorityRow { cmd: CMD_OTA_ROLLBACK, iface: key::OTA, need_write: true, always: !cfg!(feature = "console-authority-canary") },
    AuthorityRow { cmd: CMD_OTA_RECV, iface: key::OTA, need_write: true, always: !cfg!(feature = "console-authority-canary") },
    AuthorityRow { cmd: CMD_OTA_KEYS_APPLY, iface: key::OTA, need_write: true, always: !cfg!(feature = "console-authority-canary") },
    AuthorityRow { cmd: CMD_OTA_BOOTMETA_REPAIR, iface: key::OTA, need_write: true, always: true },
    AuthorityRow { cmd: CMD_REBOOT, iface: key::POWER, need_write: true, always: true },
    AuthorityRow { cmd: CMD_SHUTDOWN, iface: key::POWER, need_write: true, always: true },
];

/// The row for `cmd`, if the table names it.
pub fn row(cmd: &str) -> Option<&'static AuthorityRow> {
    AUTHORITY_TABLE.iter().find(|r| r.cmd == cmd)
}

/// Is `row`'s endpoint right checked on a build whose lockdown switch is `lockdown`?
pub fn enforced(row: &AuthorityRow, lockdown: bool) -> bool {
    row.always || lockdown
}

/// Endpoints seeded onto the console at boot, `WRITE` on each. Empty under
/// lockdown, so the console holds no irreversible authority and every checked
/// row is refused. No task-list interface: the kernel has no `/proc`.
pub const fn console_seed_ifaces(lockdown: bool) -> &'static [u16] {
    if lockdown {
        &[]
    } else {
        &[key::POWER, key::CONFIG, key::OTA]
    }
}

/// May the command proceed? `holds`: the console holds `WRITE` on `row.iface`.
/// A command the table does not name is not a consequential one: it proceeds.
pub fn may_proceed(cmd: &str, lockdown: bool, holds: bool) -> bool {
    match row(cmd) {
        Some(r) => !enforced(r, lockdown) || holds,
        None => true,
    }
}

/// Orderly reboot. Checked on every build; needs `WRITE` on `power`.
pub const CMD_REBOOT: &str = "reboot";
/// Orderly power-off. See [`CMD_REBOOT`].
pub const CMD_SHUTDOWN: &str = "shutdown";
