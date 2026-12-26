// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What a person may tell the recovery console in a start that was held without a seed.

#[path = "../../../../crates/core/recovery/src/held_orders.rs"]
mod held_orders;

use held_orders::{allows, HELP};

fn allowed(line: &str) -> bool {
    allows(&line.split(' ').map(str::as_bytes).collect::<Vec<_>>())
}

/// **Mutants** `held-orders-install-refused`, `held-orders-reboot-refused`, `held-orders-crash-log-refused`: red.
#[test]
fn held_console_repairs() {
    for line in ["help", "mem", "uptime", "security", "estop", "crash", "crash log", "why", "why 7", "ota status", "ota verify", "ota rollback",
                 "ota bootmeta repair", "ota install /usb/KERN_A.BIN /usb/KERN_A.SIG", "shutdown", "reboot"] {
        assert!(allowed(line), "{line}");
        let words: Vec<&str> = line.split(' ').take(2).filter(|w| w.parse::<u8>().is_err()).collect();
        assert!(HELP.iter().any(|h| words.iter().all(|w| h.contains(w))), "{line} is not in the help");
    }
}

/// No order makes, adds or changes a key, a user or a setting, uses the network, or shows a file.
/// **Mutants** `held-orders-keys-allowed`, `held-orders-config-allowed`, `held-orders-files-shown`, `held-orders-crash-cleared`: red.
#[test]
fn held_console_makes_no_key() {
    for line in ["ota keys apply /usb/NEW.KEY", "ota keys status", "ota recv 4444", "ota", "ota install", "ota install /usb/KERN_A.BIN", "ota bootmeta",
                 "config", "config set watchdog_ms 0", "config save", "config defaults", "dhcp", "ifconfig", "ls /fat", "cat /fat/USERS", "crash clear",
                 "swap", "wcet", "bench", "sh", "REBOOT", ""] {
        assert!(!allowed(line), "{line}");
    }
    assert!(!allows(&[]));
}
