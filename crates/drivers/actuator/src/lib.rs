// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

#![no_std]

pub mod pwm;

#[cfg(feature = "spacemit")]
pub mod pwm_k1;

pub mod pwm_domain;

/// Channels a kernel service keeps for itself (a fan). No `Pwm` endpoint reaches them.
pub mod pwm_claim;

pub mod pwm_range;

#[cfg(feature = "starfive")]
pub mod pwm_cfg;

#[cfg(any(feature = "starfive", not(feature = "spacemit")))]
pub mod pwm_hold;

pub mod motor_pid;

pub mod buzzer_channel;
