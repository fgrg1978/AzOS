// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What the machine does when the component manager stays down, and in which order (Kconfig `MANAGER_LOST_*`).

/// The machine's half: `kernel/src/boot/manager_lost.rs`.
pub trait Machine {
    /// Every actuator to its safe state, held there. `false`: a vehicle in the air was asked to land, and is stopped once it is down.
    fn stop_actuators(&mut self) -> bool;
    /// This boot counts as failed, whatever ends it and whether it was confirmed. `false`: nothing recorded it.
    fn count_failed_boot(&mut self) -> bool;
    fn enter_safe_mode(&mut self);
    /// Does not return on a real machine.
    fn reset(&mut self);
}

/// How the boot's one start of the manager went.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FirstStart {
    Started,
    /// Its image cannot be read, or the spawn was refused.
    Refused,
    /// There is no image to start.
    NoImage,
}

impl FirstStart {
    /// Is the manager lost before it ever ran? A development build may boot a volume made without one.
    pub fn lost(self, dev_build: bool) -> bool {
        match self {
            FirstStart::Started => false,
            FirstStart::Refused => true,
            FirstStart::NoImage => !dev_build,
        }
    }
}

/// The manager never started or its restarts are spent. A reset that no boot counter bounds would repeat for ever, so
/// without one the machine stays up in safe mode. Safe mode has no further state to fall to, so there nothing happens.
/// `false`: the vehicle is still in the air and the kernel must go on flying it. Ask again.
#[must_use = "the machine is neither reset nor in safe mode yet"]
pub fn manager_lost(m: &mut impl Machine, in_safe_mode: bool, reset: bool) -> bool {
    if in_safe_mode || cfg!(feature = "manager-lost-ignored-canary") {
        return true;
    }
    if !m.stop_actuators() {
        return false;
    }
    let counted = m.count_failed_boot();
    if reset && counted {
        m.reset();
    } else {
        m.enter_safe_mode();
    }
    true
}
