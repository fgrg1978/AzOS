// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! PWM, the motor velocity loop, and which host holds the piezo buzzer's
//! channel. The buzzer's kernel host is `azos_devhost::buzzer_host`.

#![no_std]

pub mod pwm;

/// K1 PWM registers and the period arithmetic. The kernel half is `pwm::k1`.
/// Built for the K1 only. Host tests pull the file in with `#[path]`.
#[cfg(feature = "spacemit")]
pub mod pwm_k1;

/// Which channels one PWM control-register write reaches. Kept out of `pwm.rs`
/// so `tests/host/drivers-tests` can pull it with `#[path]`.
pub mod pwm_domain;

/// Channels a kernel service keeps for itself (a fan). No `Pwm` endpoint
/// reaches them.
pub mod pwm_claim;

/// Period and duty range for the backends that store both
/// (`pwm_range::OUT_OF_RANGE`).
pub mod pwm_range;

/// Channels the kernel's stop holds, for the simulated PWM and the VF2 module.
#[cfg(any(feature = "starfive", not(feature = "spacemit")))]
pub mod pwm_hold;

// Velocity loop for the wheel motors.
pub mod motor_pid;

// Which of the buzzer's two hosts may write its PWM channel.
pub mod buzzer_channel;
