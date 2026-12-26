// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Console per-command authority. `authority_policy.rs` is included by `#[path]` because `azos_recovery` and `azos_ipc` do not build for the host.
//! Canary: `console-authority-canary` (gate row) checks `ota rollback` and `config set watchdog_ms` only under the lockdown again.

#[path = "../../../../crates/core/caps/src/authority_policy.rs"]
pub mod authority_policy;

#[cfg(test)]
mod tests {
    use super::authority_policy::*;
    use azos_devif::key;

    const WATCHED: [&str; 4] = [CMD_CONFIG_SET, CMD_OTA_ROLLBACK, CMD_OTA_RECV, CMD_OTA_KEYS_APPLY];
    const ALWAYS: [&str; 3] = [CMD_REBOOT, CMD_SHUTDOWN, CMD_OTA_BOOTMETA_REPAIR];

    #[test]
    fn the_table_names_seven_commands_and_each_once() {
        assert_eq!(AUTHORITY_TABLE.len(), 7);
        for cmd in WATCHED.iter().chain(ALWAYS.iter()) {
            assert_eq!(AUTHORITY_TABLE.iter().filter(|r| r.cmd == *cmd).count(), 1, "{cmd}");
        }
    }

    #[test]
    fn every_row_needs_write_on_its_interfaces_endpoint() {
        for (cmd, iface) in [
            (CMD_CONFIG_SET, key::CONFIG),
            (CMD_OTA_ROLLBACK, key::OTA),
            (CMD_OTA_RECV, key::OTA),
            (CMD_OTA_KEYS_APPLY, key::OTA),
            (CMD_OTA_BOOTMETA_REPAIR, key::OTA),
            (CMD_REBOOT, key::POWER),
            (CMD_SHUTDOWN, key::POWER),
        ] {
            let r = row(cmd).unwrap();
            assert_eq!(r.iface, iface, "{cmd}");
            assert!(r.need_write, "{cmd}");
        }
    }

    /// No grant: cannot roll the OTA slot back or change the watchdog, lockdown on or off.
    /// **Canary.** `console-authority-canary`: the two rows are checked only under the lockdown, so the lockdown-off assertions go red.
    #[test]
    fn console_rows_need_grant_always() {
        for lockdown in [false, true] {
            for cmd in WATCHED {
                assert!(enforced(row(cmd).unwrap(), lockdown), "{cmd} lockdown={lockdown}");
                assert!(!may_proceed(cmd, lockdown, false), "{cmd} proceeded without the endpoint's WRITE (lockdown={lockdown})");
                assert!(may_proceed(cmd, lockdown, true), "{cmd} refused although the console holds it");
            }
        }
        assert!(AUTHORITY_TABLE.iter().all(|r| r.always), "a row is checked only under the lockdown");
    }

    /// **Canary (by hand).** Delete the `CMD_REBOOT` row from `AUTHORITY_TABLE`: red here on "reboot is not a table row" (and on the table-length test); set its `always` to `false`: red on "a default console reboots without the capability".
    #[test]
    fn reboot_and_shutdown_need_the_power_endpoint_on_every_build() {
        for cmd in [CMD_REBOOT, CMD_SHUTDOWN] {
            let r = row(cmd).unwrap_or_else(|| panic!("{cmd} is not a table row"));
            assert_eq!((r.iface, r.need_write, r.always), (key::POWER, true, true), "{cmd}");
            assert!(!may_proceed(cmd, false, false), "a default console {cmd}s without the capability");
            assert!(may_proceed(cmd, false, true), "{cmd} refused although the console holds it");
        }
    }

    #[test]
    fn reboot_and_shutdown_are_checked_either_way() {
        for lockdown in [false, true] {
            for cmd in ALWAYS {
                assert!(enforced(row(cmd).unwrap(), lockdown), "{cmd} lockdown={lockdown}");
                assert!(!may_proceed(cmd, lockdown, false), "{cmd} lockdown={lockdown}");
                assert!(may_proceed(cmd, lockdown, true), "{cmd} lockdown={lockdown}");
            }
        }
    }

    /// Off the lockdown it gets every endpoint a row names, and nothing else (no task view).
    /// **Canary (by hand).** Make `console_seed_ifaces` ignore `lockdown`: red on "the lockdown seeded the console".
    #[test]
    fn under_the_lockdown_the_console_is_seeded_with_nothing() {
        assert!(console_seed_ifaces(true).is_empty(), "the lockdown seeded the console");
        let open = console_seed_ifaces(false);
        for r in AUTHORITY_TABLE {
            assert!(open.contains(&r.iface), "{} needs endpoint {}, which the default seed lacks", r.cmd, r.iface);
            let holds = console_seed_ifaces(true).contains(&r.iface);
            assert!(!may_proceed(r.cmd, true, holds), "{} proceeds under the lockdown", r.cmd);
        }
        let mut named: Vec<u16> = AUTHORITY_TABLE.iter().map(|r| r.iface).collect();
        named.sort_unstable();
        named.dedup();
        assert_eq!(open.len(), named.len(), "the console is seeded with an endpoint no row names");
    }

    /// The console of a held start switches the power and the installed systems, under the lockdown too, and changes no setting.
    /// Mutants `held-seed-settings`, `held-seed-no-power`.
    #[test]
    fn held_console_changes_no_setting() {
        for r in AUTHORITY_TABLE {
            let proceeds = may_proceed(r.cmd, true, HELD_SEED_IFACES.contains(&r.iface));
            assert_eq!(proceeds, r.cmd != CMD_CONFIG_SET, "{}", r.cmd);
        }
    }

    /// **Canary.** `console-unlisted-proceeds-canary`: a command with no row proceeds.
    #[test]
    fn unlisted_command_is_refused() {
        assert!(row("help").is_none());
        for lockdown in [false, true] {
            for holds in [false, true] {
                assert!(!may_proceed("help", lockdown, holds), "lockdown={lockdown} holds={holds}");
            }
        }
    }

    /// Every command the recovery console puts behind `check_power_row` names a constant of the table, and the table has its row.
    ///
    /// **Canary (by hand).** Delete a row of `AUTHORITY_TABLE`, or call `check_power_row` with a string of no row: red.
    #[test]
    fn guarded_commands_all_have_rows() {
        let policy = include_str!("../../../../crates/core/caps/src/authority_policy.rs");
        let consts: Vec<(&str, &str)> = policy
            .lines()
            .filter_map(|l| l.strip_prefix("pub const CMD_")?.split_once(": &str = \""))
            .filter_map(|(name, rest)| Some((name, rest.split_once('"')?.0)))
            .collect();
        assert_eq!(consts.len(), AUTHORITY_TABLE.len(), "a command constant without a row, or a row without a constant");
        let mut calls = 0;
        let dir = format!("{}/../../../crates/core/recovery/src", env!("CARGO_MANIFEST_DIR"));
        for entry in std::fs::read_dir(&dir).unwrap_or_else(|e| panic!("{dir}: {e}")) {
            let path = entry.unwrap().path();
            if path.extension().is_none_or(|x| x != "rs") {
                continue;
            }
            let file = path.file_name().unwrap().to_string_lossy().into_owned();
            let src = std::fs::read_to_string(&path).unwrap();
            for site in src.split("check_power_row(").skip(1) {
                let arg = site.split(')').next().unwrap().trim();
                if arg == "cmd: &'static str" {
                    continue;
                }
                let name = arg.rsplit("::").next().unwrap().strip_prefix("CMD_").unwrap_or_else(|| panic!("{file} guards `{arg}`, not a CMD_ constant of the table"));
                let (_, cmd) = consts.iter().find(|(n, _)| *n == name).unwrap_or_else(|| panic!("{file} guards CMD_{name}, which the policy does not declare"));
                assert!(row(cmd).is_some(), "`{cmd}` reaches check_power_row and has no authority row");
                calls += 1;
            }
        }
        assert_eq!(calls, 7, "the console guards seven commands, one call site each");
    }

    /// The boot count saturates.
    #[test]
    fn the_ota_status_word_round_trips() {
        use azos_abi::families::{ota_status_pack, ota_status_running, ota_status_unpack, ota_status_with_running};
        assert_eq!(ota_status_unpack(ota_status_pack(1, 0, 3, 0b10)), (1, 0, 3, 0b10));
        assert_eq!(ota_status_unpack(ota_status_pack(2, 1, 1 << 20, 0)).2, u16::MAX);
        let word = ota_status_pack(1, 0, 3, u8::MAX);
        assert_eq!(ota_status_running(word), None, "an older kernel does not say it");
        for running in [Some(0), Some(1), Some(2), None] {
            let said = ota_status_with_running(ota_status_with_running(word, Some(2)), running);
            assert_eq!(ota_status_running(said), running);
            assert_eq!(ota_status_unpack(said), (1, 0, 3, u8::MAX), "the other fields stay");
            assert!(said as i64 >= 0, "no slot makes the word a refusal");
        }
    }
}
