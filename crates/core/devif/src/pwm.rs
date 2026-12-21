// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The endpoint badge is the channel (`endpoint = "pwm.4"`). Every op needs `WRITE`. A motor channel is refused (its duty arrives below the actuation gate), as is a control write that reaches one (a shared control register changes the other channel's timing). Both answer [`outcome::REFUSED`](crate::outcome::REFUSED).

use crate::outcome::Out;
use azos_idl::azos_interface;

pub const PWM_ID: u32 = 0x5057_4D20;

/// ABI maximum. The server refuses channels the board's PWM domain does not have.
pub const CHANNELS: u32 = 8;

#[azos_interface(id = 0x5057_4D20, level = 1, words = 4)]
pub trait Pwm {
    fn enable(&mut self) -> Out<()>;
    fn disable(&mut self) -> Out<()>;
    /// Period in nanoseconds. 0, or shorter than the duty, is `BAD_ARGUMENT`.
    fn set_period(&mut self, ns: u32) -> Out<()>;
    /// Duty in nanoseconds of the period. More than the period is `BAD_ARGUMENT`.
    fn set_duty(&mut self, ns: u32) -> Out<()>;
    /// Duty as a percentage of the period. More than 100 is `BAD_ARGUMENT`.
    fn set_duty_pct(&mut self, pct: u32) -> Out<()>;
}
