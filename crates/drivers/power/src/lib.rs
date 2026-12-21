// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! System suspend, and the Raspberry Pi PM block (watchdog, reboot, power-off).

#![no_std]
#![forbid(unsafe_code)]

pub mod bcm2835_pm;
pub mod pm;
