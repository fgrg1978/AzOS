// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Badge is `controller << 8 | pin` ([`badge`]): `"gpio.20"` is pin 20 of controller 0, so an expander pin cannot name the SoC pin of the same number. An unbound controller is `NO_RESOURCE`. A pin past the last is `BAD_ARGUMENT`.
//! `READ` returns the level, or `FAULT` when the driver has none. `WRITE` drives (`0` or `1`) or sets [`DIR_INPUT`] / [`DIR_OUTPUT`]. Anything else is `BAD_ARGUMENT`. A motor H-bridge pin is `REFUSED`.
//! `"gpio.1.4-7"` names four neighbouring lines as one resource ([`range`]): `read` returns and `write` takes one bit a line, the first line in bit 0, and the levels change together, in one access of the controller. A controller that cannot do that answers `FAULT`. `set_dir` turns them one by one. An acting op is `REFUSED` if any of the lines is held. [`BOARD_PINS`] is controller 0, and a topology row past it is refused when read.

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

/// The most lines one badge names: a level word.
pub const RANGE_MAX: u32 = 32;
const COUNT_SHIFT: u32 = 16;

/// Lines `first..=last` of `ctrl`. One line has the badge [`badge`] gives it. `None` for an empty or too wide range.
pub const fn range(ctrl: u8, first: u8, last: u8) -> Option<u32> {
    if last < first || (last - first) as u32 >= RANGE_MAX {
        return None;
    }
    Some(badge(ctrl, first) | ((last - first) as u32) << COUNT_SHIFT)
}

/// Controller, first line and count. `None` when a bit no badge of ours sets is set.
pub const fn lines(badge: u32) -> Option<(u8, u32, u32)> {
    let more = badge >> COUNT_SHIFT;
    if more >= RANGE_MAX {
        return None;
    }
    let (ctrl, first) = unbadge(badge);
    Some((ctrl, first as u32, more + 1))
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
