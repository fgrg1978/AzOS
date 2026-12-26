// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The orders an administrator gives over SSH, and no other. The kernel judges each start by [`judge`]; the SSH server reads the
//! same list only to know when to ask for the passphrase.

/// What the build allows beside the key (Kconfig).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Options {
    /// `SSHD_ADMIN_PASSPHRASE`: an order that changes what the machine runs needs the passphrase.
    pub passphrase: bool,
    /// `SSHD_ADMIN_PKG_REMOVE`: `azpkg remove` is taken.
    pub remove: bool,
    /// `SSHD_ADMIN_PKG_ADMIT`: `azpkg admit` is taken.
    pub admit: bool,
}

/// What an order needs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Judged {
    /// Not from there.
    Refused,
    /// The key is enough.
    Taken,
    /// The key and the administrator's passphrase.
    WithPassphrase,
}

/// `image` asked to run with `words`, its own name left out. With none the power tool stays as the service that owns the clocks,
/// and its other orders are for whoever can go and wake the machine.
pub fn judge(options: Options, image: &[u8], words: &[&[u8]]) -> Judged {
    let changes = if options.passphrase { Judged::WithPassphrase } else { Judged::Taken };
    match (image, words) {
        (b"POWER.ELF", [b"shutdown" | b"reboot"]) => Judged::Taken,
        (b"OTA.ELF", [b"status"]) => Judged::Taken,
        (b"OTA.ELF", [b"rollback" | b"switch"]) => changes,
        (b"AZPKG.ELF", [b"list" | b"outdated"]) => Judged::Taken,
        (b"AZPKG.ELF", [b"install" | b"update" | b"upgrade", _]) => changes,
        (b"AZPKG.ELF", [b"remove", _]) if options.remove => changes,
        (b"AZPKG.ELF", [b"admit", _]) if options.admit => changes,
        (b"AZPKG.ELF", [b"fetch" | b"fetch-update" | b"upgrade"]) => changes,
        _ => Judged::Refused,
    }
}
