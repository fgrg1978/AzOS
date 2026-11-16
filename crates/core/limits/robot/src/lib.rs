// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
#![no_std]
#![forbid(unsafe_code)]

pub use azos_limits_drivers::*;

include!(concat!(env!("OUT_DIR"), "/generated.rs"));
