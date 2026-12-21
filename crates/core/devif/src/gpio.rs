// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Badge is `controller << 8 | pin` ([`badge`]): `"gpio.20"` is pin 20 of controller 0, so an expander pin cannot name the SoC pin of the same number. An unbound controller is `NO_RESOURCE`. A pin past the last is `BAD_ARGUMENT`.
//! `READ` returns the level, or `FAULT` when the driver has none. `WRITE` drives (`0` or `1`) or sets [`DIR_INPUT`] / [`DIR_OUTPUT`]. Anything else is `BAD_ARGUMENT`. A motor H-bridge pin is `REFUSED`. [`BOARD_PINS`] is controller 0, and a topology row past it is refused when read.

use crate::outcome::Out;
use azos_idl::azos_interface;

pub const GPIO_ID: u32 = 0x4750_494F;

pub const BOARD_PINS: u32 = 64;

#[cfg(not(feature = "badge-without-controller-canary"))]
pub const fn badge(ctrl: u8, pin: u8) -> u32 {
    ((ctrl as u32) << 8) | pin as u32
}

/// Canary: the badge omits the controller, so every capability names controller 0.
#[cfg(feature = "badge-without-controller-canary")]
pub const fn badge(_ctrl: u8, pin: u8) -> u32 {
    pin as u32
}

pub const fn unbadge(badge: u32) -> (u8, u8) {
    ((badge >> 8) as u8, badge as u8)
}

pub const DIR_INPUT: u32 = 0;
pub const DIR_OUTPUT: u32 = 1;

#[azos_interface(id = 0x4750_494F, level = 1, words = 4)]
pub trait Gpio {
    #[idempotent]
    fn read(&self) -> Out<u32>;
    fn write(&mut self, level: u32) -> Out<()>;
    fn set_dir(&mut self, dir: u32) -> Out<()>;
}
