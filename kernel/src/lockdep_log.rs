// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
use azos_records::kprintln;

pub(crate) fn reports(prefix: &str) {
    azos_sync::lockdep::drain(|r| kprintln!("{}{}", prefix, r));
}

#[cfg_attr(not(feature = "ktest"), allow(dead_code))]
pub(crate) fn holds(prefix: &str) {
    azos_sync::lockdep::hold_top(azos_sync::lockdep::HOLD_TOP, |c| {
        kprintln!("{}{}", prefix, azos_sync::lockdep::HoldLine(c));
    });
}

pub(crate) fn drain() {
    reports("");
}
