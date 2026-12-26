// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! In every build, gate or not (`EFFECT_WRITE_AHEAD`).
//! `Safe` is never refused. `Irreversible` (unlink, cut, rename-over, snapshot drop, OTA switch) needs a durable record first, and only with Kconfig `EFFECT_IRREVERSIBLE_DURABLE` (`class_of` never returns it otherwise).

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Class {
    Safe = 0,
    Reversible = 1,
    Irreversible = 2,
}

pub const KIND_MOTOR: u8 = 1;

// Numbers match `azos_soc::effect::KIND_*` (`kernel/src/boot/soc.rs` asserts it). `subject` is provider index (high) and op (low); `a0` the id; `a1` the new value saturated to 32 bits.
pub const KIND_CLOCK: u8 = 2;
pub const KIND_RESET: u8 = 3;
pub const KIND_REGULATOR: u8 = 4;
pub const KIND_PINCTRL: u8 = 5;
pub const KIND_POWER_DOMAIN: u8 = 6;

pub const KIND_STORAGE_DELETE: u8 = 7;
pub const KIND_NET_EGRESS: u8 = 8;

pub const KIND_CONFIG_WRITE: u8 = 9;
pub const KIND_OTA_APPLY: u8 = 10;
pub const KIND_RT_TIME: u8 = 11;

pub const KIND_PAYLOAD: u8 = 12;
pub const KIND_ESC: u8 = 13;

pub const KIND_OS_FIRST: u8 = 14;
pub const KIND_OS_LAST: u8 = 21;

/// A pin, a PWM channel or a bus device the signed topology marks as an actuator. `subject` is the interface's host key,
/// `a0` the badge, `a1` how far from its rest the op drives it, in percent.
pub const KIND_OUTPUT: u8 = 22;

/// The machine is switched off, started again or suspended for a caller. `subject` is `azos_common::envelope::PowerOp`.
pub const KIND_MACHINE_POWER: u8 = 23;

const _: () = assert!(KIND_ESC + 1 == KIND_OS_FIRST && KIND_OS_LAST - KIND_OS_FIRST == 7 && KIND_OS_LAST < KIND_OUTPUT && KIND_OUTPUT + 1 == KIND_MACHINE_POWER);
