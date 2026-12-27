// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A control machine whose actuation code is not finished. Every start says so; on a real board it starts with the latch
//! held for the whole boot unless the builder accepted it (Kconfig `CONTROL_UNFINISHED_ACCEPTED`).

/// What a start does with it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Start {
    /// Not a control machine: nothing is said.
    Silent,
    /// Said, and nothing else changes: QEMU, or a real board the builder accepted.
    Told,
    /// Said, and the latch is held for this boot.
    Held,
}

pub const fn start(control: bool, qemu: bool, accepted: bool) -> Start {
    match (control, qemu || accepted) {
        (false, _) => Start::Silent,
        (true, true) => Start::Told,
        (true, false) => Start::Held,
    }
}

/// After the recorder's replay and before any actuator exists.
pub fn boot() {
    apply(start(azos_limits::CONTROL_DOMAIN, azos_limits::BOARD_QEMU, azos_limits::CONTROL_UNFINISHED_ACCEPTED));
}

pub fn apply(s: Start) {
    if s == Start::Silent {
        return;
    }
    azos_records::kwarn!("[SAFETY] this kind of machine is not finished: the code that moves its actuators is not done");
    if s == Start::Told {
        return;
    }
    crate::estop::hold_unfinished();
    azos_records::kwarn!("[SAFETY] ESTOP held for this boot: an unfinished machine on a real board takes no release \
                          (Kconfig CONTROL_UNFINISHED_ACCEPTED)");
    crate::logger::log_safety_violation(crate::logger::SAFETY_ESTOP, crate::estop::ESTOP_ACTION_UNFINISHED, 0);
}
