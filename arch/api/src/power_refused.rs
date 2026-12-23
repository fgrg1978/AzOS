// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What runs when the firmware returns from a power-off, before the CPU parks with the machine on.

azos_common::ro_hook! {
    /// The kernel arms the hardware watchdog again. Unset: the CPU parks at once.
    static POWER_OFF_REFUSED: fn();
}

/// Once, at boot.
pub fn set_power_off_refused(f: fn()) {
    POWER_OFF_REFUSED.set(f);
}

/// Each ISA's [`crate::Boot::shutdown`], after the firmware call.
pub fn power_off_refused() {
    if let Some(f) = POWER_OFF_REFUSED.get() {
        f();
    }
}
