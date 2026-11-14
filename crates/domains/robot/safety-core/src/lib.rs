// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
#![no_std]
#![forbid(unsafe_code)]

//! The safety path of the actuation authority: the code that
//! moves or stops a motor and used to live in `kernel/src/main.rs`.
//!
//! The kernel stays the composition root. It creates every task (name,
//! priority, hart), calls the ISR-side functions from its trap handler, calls
//! `txn::txn_try_rollback` from each ISA's trap entry, and installs the hook for
//! the one scaffolding call this path makes (the OTA boot-good mark).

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

// Moved to `azos_actuation` (DOMAIN): the boot latch replay, the
// kill switch, the system watchdog task and the tick/heartbeat/WDT feed are
// not robot-specific. Re-exported so `azos_safety_core::<module>` paths
// keep resolving for robot code.
pub use azos_actuation::{boot_latch, sys_wdt, watchdog};
