// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

//! A configured `estop_gpio_pin` on an image with no kill switch is read by nobody. It is reported and recorded, so a configured switch is not missing in silence.

use crate::logger;

pub const NO_PIN: u32 = 255;
pub const PIN_NO_KILL_SWITCH: u8 = 1; // action of SAFETY_ESTOP_PIN_INVALID when the image has no kill switch (the switch writes 0 for a pin out of range)

/// `true` when a pin was configured, and so reported and recorded. `false` for [`NO_PIN`].
pub fn report_without_kill_switch(pin: u32) -> bool {
    if pin == NO_PIN {
        return false;
    }
    azos_records::kwarn!(
        "[SAFETY] e-stop pin configured but NOT armed: no kill switch in this image (estop_gpio_pin={}, Kconfig BOARD_IO off)",
        pin);
    logger::log_safety_violation(logger::SAFETY_ESTOP_PIN_INVALID, PIN_NO_KILL_SWITCH, pin);
    true
}

/// The pin the kill-switch task reads now. `named` is CONFIG.INI's, `kept` the last one the controller took. While the machine is live it is the one it armed with, whatever the setting says by now and by whatever way it changed.
pub fn wanted(named: u32, kept: Option<u32>, live: bool) -> u32 {
    match kept {
        Some(pin) if live => pin,
        _ => named,
    }
}
