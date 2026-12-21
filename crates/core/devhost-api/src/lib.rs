// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The `DeviceHost` contract both hosts of a driver compile (`Documentation/contracts/devhost.md`).
//! [`Who`] and [`HostLock`] are each host's own types, so this crate names no kernel type and a ring-3 build links no part of the kernel.
#![no_std]
#![forbid(unsafe_code)]

pub mod host;
pub use host::{DeviceHost, HostError, HostLock, Who};

/// The buzzer as a `DeviceHost`, over any PWM channel and any lock.
pub mod buzzer;
/// The real-time clock chip as a `DeviceHost`, over any chip driver and any lock.
pub mod rtc;
/// The endpoint loop every ring-3 host runs (feature `ring3`).
#[cfg(feature = "ring3")]
pub mod ring3;
