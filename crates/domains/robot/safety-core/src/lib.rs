// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
#![no_std]
#![forbid(unsafe_code)]


pub mod actuation;
pub mod console;
pub mod enforce;
pub mod esc_rule;
#[cfg(feature = "estop-ingress")]
pub mod estop_in;
pub mod frames;
pub mod flight_ctrl;
pub mod rt_motor;
pub mod sensor_tasks;
pub mod txn;
pub mod txn_rule;

// Boot-latch replay, kill switch, system watchdog, and the tick, heartbeat, and WDT feed live in the common actuation crate. Re-exported so `azos_safety_core::<module>` paths still resolve.
pub use azos_actuation::{boot_latch, sys_wdt, watchdog};
