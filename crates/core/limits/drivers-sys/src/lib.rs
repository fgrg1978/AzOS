// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
#![no_std]
#![forbid(unsafe_code)]

// One parent can have no symbol of its own, so its glob only repeats what the other `use` already brought.
#[allow(unused_imports)]
pub use azos_limits_drivers::*;
#[allow(unused_imports)]
pub use azos_limits_sys::*;
