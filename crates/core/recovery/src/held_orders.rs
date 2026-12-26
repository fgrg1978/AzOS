// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The orders of the recovery console in a start that was held without a seed and that a person opened: they read logs, repair or
//! replace the installed system and switch the power. None makes, adds or changes a key, a user or a setting, none uses the network,
//! and none shows a file of the caller's choice, for secrets are files too: an install reads one, and says no more than whether it is signed.

pub const HELP: &[&str] = &[
    "  help, mem, uptime, security, estop - this text and the state of the machine",
    "  crash [log]                        - the last crash",
    "  why [id]                           - the decisions of this start",
    "  ota status, ota verify             - the installed systems",
    "  ota rollback                       - start the last good system next",
    "  ota install <image> <signature>    - a signed kernel from a stick (/usb), then reboot",
    "  ota bootmeta repair                - write a lost boot record again (recovery system only)",
    "  shutdown, reboot",
];

/// May `args`, the command and what follows it, run in such a start?
pub fn allows(args: &[&[u8]]) -> bool {
    match args {
        [b"help" | b"mem" | b"uptime" | b"security" | b"estop" | b"why" | b"shutdown" | b"reboot", ..] => true,
        [b"crash"] | [b"crash", b"log"] => true,
        [b"ota", b"status" | b"verify" | b"rollback", ..] => true,
        [b"ota", b"bootmeta", b"repair"] | [b"ota", b"install", _, _] => true,
        _ => false,
    }
}
