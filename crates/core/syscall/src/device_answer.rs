// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Who may answer for a USB device no signed row lists (Kconfig `USB_APPROVE`): an administrator whose passphrase the kernel just checked, at the console or, with Kconfig `SSHD_USB_APPROVE`, over SSH. The device itself is the USB host's (`azos_usb::usbcore`).

use azos_crypto::keystore::Backend;
use azos_decision::numbers::{record_usb, UsbWhy, OVER_SSH};
use azos_decision::Verdict;
use azos_devif::{outcome, Out};
use azos_sched::domain::LoginOrigin;

use crate::keys::{account_held, proves_owner, root_for, take_grant, LoginRows};

/// `(device, by, yes)`: the outcome. `by` is the account's `[login.NAME]` row from 1, or 0 for the user the device made, and
/// [`OVER_SSH`] with it when the answer came over SSH.
pub type Answer = fn(u64, u32, bool) -> u32;

azos_common::ro_hook! {
    static ANSWER: Answer;
}

/// Called once by the boot of a build with a USB host that asks.
pub fn install(answer: Answer) {
    ANSWER.set(answer);
}

/// The administrator `owner` is, as [`Answer`] takes it. `Err` has the row of a user who is none.
pub(crate) fn administrator(rows: LoginRows<'_>, owner: u64) -> Result<u32, u32> {
    let id = u32::try_from(owner).ok().filter(|id| *id != 0).ok_or(0u32)?;
    let rows = rows.ok_or(0u32)?;
    if let Some(at) = rows.iter().position(|r| r.id == id && account_held(r)) {
        let row = at as u32 + 1;
        return if rows[at].admin { Ok(row) } else { Err(row) };
    }
    // Rows that list somebody say who administers the machine.
    let made = rows.is_empty() && root_for(Backend::Boot).as_ref().and_then(crate::first_user::held).is_some_and(|u| u.id == id);
    if made { Ok(0) } else { Err(0) }
}

/// [`Keys::device_answer`](azos_devif::Keys::device_answer). The caller checks the right and wipes `cred`. The grant is spent whatever the answer.
/// Only a console login checked the passphrase itself. For every other grant it is `cred`, checked now; `ssh_too` is Kconfig `SSHD_USB_APPROVE`.
pub(crate) fn answer_in(ssh_too: bool, rows: LoginRows<'_>, tid: u32, device: u64, yes: u32, cred: &[u8; 32]) -> Out<()> {
    let grant = take_grant(tid);
    let Some(answer) = ANSWER.get() else { return Out::err(outcome::UNSUPPORTED) };
    if yes > 1 {
        return Out::err(outcome::BAD_ARGUMENT);
    }
    let refuse = |why, by, code| {
        record_usb(Verdict::Refuse, 0, 0, 0, why, by);
        Out::err(code)
    };
    let Some(grant) = grant else { return refuse(UsbWhy::NotAdministrator, 0, outcome::DENIED) };
    let from = if matches!(grant.origin, LoginOrigin::Ssh | LoginOrigin::SshConfirmed(_)) { OVER_SSH } else { 0 };
    let by = match administrator(rows, grant.root) {
        Ok(by) => by | from,
        Err(by) => return refuse(UsbWhy::NotAdministrator, by | from, outcome::DENIED),
    };
    if grant.origin != LoginOrigin::Console && !(ssh_too && proves_owner(rows, grant.root, cred)) {
        return refuse(UsbWhy::NoPassphrase, by, outcome::REFUSED);
    }
    // A no keeps a device out. Read after the passphrase, which takes long to check.
    if yes == 1 && azos_caps::cap::degraded_active() {
        return refuse(UsbWhy::Contained, by, outcome::NOT_READY);
    }
    match answer(device, by, yes == 1) {
        outcome::OK => Out::ok(()),
        // An answer that counts has its record. Nothing else would say that this passphrase was tried and is right.
        code => refuse(UsbWhy::NotWaiting, by, code),
    }
}

#[cfg(test)]
pub fn clear_for_tests() {
    ANSWER.clear_for_tests();
}
