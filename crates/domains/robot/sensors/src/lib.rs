// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
#![no_std]
#![forbid(unsafe_code)]

//! Sensors at the topology's `sensor.<n>` instance numbers (`azos_abi::sensor_sample::instance`). Without this extension those numbers stay reserved and a read answers `NOT_READY`.
//! That `NOT_READY` is what a capability on one was granted for. The power monitor (instance 9) is the board's I/O.

mod set;
pub use set::*;
