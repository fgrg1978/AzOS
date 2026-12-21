// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Drivers only the robot domain uses: ESC PWM for brushless motors, and the SBUS / PPM receiver.

#![no_std]
#![forbid(unsafe_code)]

pub mod esc;

pub mod rc;
