// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! An x86_64 probe that finds no sensor builds no zone. The framework stays idle (invariant I4).

#![cfg_attr(target_os = "none", no_std)]
#![deny(missing_docs)]
#![forbid(unsafe_code)]

pub mod dt;
#[cfg(feature = "fake")]
pub mod fake;
pub mod jh7110;
pub mod k1;
pub mod k1_soc;
pub mod rpi;
pub mod runtime;
pub mod sensor;
pub mod soc;
pub mod x86;
pub mod x86_sensor;
