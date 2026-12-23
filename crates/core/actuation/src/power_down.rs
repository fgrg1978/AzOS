// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What an orderly power-off or reboot asks of the actuators before anything else goes down.

use crate::{estop, fault_stop};

/// `false` refuses the power-off or reboot: a vehicle armed for flight falls when its kernel stops, so it lands and is
/// disarmed first. A held latch already took its ESCs, and refuses nothing.
/// Otherwise every actuator is at rest from here on, and no arm is granted. The stop is not written to the recorder: the
/// next boot starts released.
#[must_use = "a refused power-off must not go on"]
pub fn begin() -> bool {
    fault_stop::unless_flying(|| estop::estop_stop(estop::ESTOP_ACTION_POWER_DOWN, 0)).is_some()
}

/// The machine cannot stay on, and [`begin`] refused: the vehicle is asked to land. Asked again, `begin` is granted once it is down.
pub fn bring_down() {
    let _ = fault_stop::stop(fault_stop::Fault {
        source: estop::ESTOP_ACTION_POWER_DOWN, detail: 0, durable: false,
    });
}
