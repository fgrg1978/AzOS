// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
#![no_std]
#![forbid(unsafe_code)]

// The automatic grouping can leave one parent with no symbol of its own in a
// given config, and its glob then only repeats the core the other one brings.
#[allow(unused_imports)]
pub use azos_limits_drivers::*;
#[allow(unused_imports)]
pub use azos_limits_sys::*;
