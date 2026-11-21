// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The `Volume` interface the kernel hosts: a mounted volume's check, run by
//! hand (`azos_devif::volume`). The badge names the volume. The check is the
//! filesystem's, installed with [`set_check_hook`]; without it every check is
//! `UNSUPPORTED`.

use azos_abi::cap::CapPerms;
use azos_devif::volume::{Report, VOLUMES};
use azos_devif::{outcome, Out};

use crate::caller::Caller;

azos_common::ro_hook! {
    /// Check volume `n` (0 the boot volume, `p` the row on partition `p`).
    /// `scrub` also reads the data against its checksums. The report, or the
    /// outcome code to answer.
    static CHECK_HOOK: fn(u32, bool) -> Result<Report, u32>;
}

/// Install the check. Called once at boot.
pub fn set_check_hook(f: fn(u32, bool) -> Result<Report, u32>) {
    CHECK_HOOK.set(f);
}

/// The `Volume` interface served for one caller.
pub struct Server(pub Caller);

impl azos_devif::Volume for Server {
    /// `WRITE`, then the volume the badge names, then the hook.
    fn check(&mut self, scrub: bool) -> Out<Report> {
        if let Err(e) = self.0.gate::<Report>(CapPerms::WRITE) {
            return e;
        }
        let Some(n) = self.0.badge.checked_sub(1).filter(|&n| n < VOLUMES) else {
            return Out::err(outcome::NO_RESOURCE);
        };
        let Some(check) = CHECK_HOOK.get() else { return Out::err(outcome::UNSUPPORTED) };
        match check(n, scrub) {
            Ok(r) => Out::ok(r),
            Err(code) => Out::err(code),
        }
    }
}

/// The row of `Volume` in the kernel's endpoint table.
pub const ROW: crate::row::Hosted = crate::hosted!(azos_devif::key::VOLUME, azos_devif::VolumeIdl, Server);
