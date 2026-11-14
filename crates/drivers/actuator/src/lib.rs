// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Actuators: PWM (and which channels a write reaches, `pwm_domain`), the motor
//! PID loop, and who holds the piezo buzzer's channel, each with its `Driver`
//! registration where one exists. The buzzer's kernel host is
//! `azos_devhost::buzzer_host`.

#![no_std]

pub mod pwm;

/// The SpacemiT K1 PWM's registers and period arithmetic over a trait
/// (`pwm.rs`'s `k1` module is the kernel half). Compiled for the K1 only; the
/// host suite pulls the file in with `#[path]`.
#[cfg(feature = "spacemit")]
pub mod pwm_k1;

/// Which channels one PWM control-register write actually reaches. Kept out
/// of `pwm.rs` so `tests/host/drivers-tests` can pull it with `#[path]` — see the
/// module docs.
pub mod pwm_domain;

/// The channels a kernel service holds for itself (a fan's): no `Pwm`
/// endpoint reaches them.
pub mod pwm_claim;

/// The range a channel's period and duty keep (`pwm_range::OUT_OF_RANGE`).
pub mod pwm_range;

/// The channels the kernel's stop holds (the simulated and VF2 `pwm`).
#[cfg(any(feature = "starfive", not(feature = "spacemit")))]
pub mod pwm_hold;

// PID velocity controller for wheeled robots (4WD differential drive).
pub mod motor_pid;

// Which of the buzzer's two hosts holds its PWM channel.
pub mod buzzer_channel;
