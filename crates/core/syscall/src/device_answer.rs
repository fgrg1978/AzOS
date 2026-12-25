// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Who may answer for a USB device no signed row lists (Kconfig `USB_APPROVE`): an administrator whose passphrase the kernel just checked. The device itself is the USB host's (`azos_usb::usbcore`).

use azos_crypto::keystore::Backend;
use azos_decision::numbers::{record_usb, UsbWhy};
use azos_decision::Verdict;
use azos_devif::{outcome, Out};

use crate::keys::{account_held, root_for, take_login_grant, LoginRows};

/// `(device, by, yes)`: the outcome. `by` is the account's `[login.NAME]` row from 1, or 0 for the user the device made.
pub type Answer = fn(u64, u32, bool) -> u32;

azos_common::ro_hook! {
    static ANSWER: Answer;
}

/// Called once by the boot of a build with a USB host that asks.
pub fn install(answer: Answer) {
    ANSWER.set(answer);
}

/// The administrator `owner` is, as [`Answer`] takes it. `Err` has the row of a user who is none.
fn administrator(rows: LoginRows<'_>, owner: u64) -> Result<u32, u32> {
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

/// [`Keys::device_answer`](azos_devif::Keys::device_answer). The caller checks the right. The grant is spent whatever the answer.
pub(crate) fn answer_in(rows: LoginRows<'_>, tid: u32, device: u64, yes: u32) -> Out<()> {
    let grant = take_login_grant(tid);
    let Some(answer) = ANSWER.get() else { return Out::err(outcome::UNSUPPORTED) };
    if yes > 1 {
        return Out::err(outcome::BAD_ARGUMENT);
    }
    let Some(owner) = grant else {
        record_usb(Verdict::Refuse, 0, 0, 0, UsbWhy::NotAdministrator, 0);
        return Out::err(outcome::DENIED);
    };
    match administrator(rows, owner) {
        Ok(by) => match answer(device, by, yes == 1) {
            outcome::OK => Out::ok(()),
            code => Out::err(code),
        },
        Err(by) => {
            record_usb(Verdict::Refuse, 0, 0, 0, UsbWhy::NotAdministrator, by);
            Out::err(outcome::DENIED)
        }
    }
}

#[cfg(test)]
pub fn clear_for_tests() {
    ANSWER.clear_for_tests();
}
