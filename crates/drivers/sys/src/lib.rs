// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The old paths of the system devices, kept while the callers move to the
//! crate that owns each: the console (`azos_console`), the clock
//! (`azos_time`), the watchdog (`azos_wdt`), the WCET points (`azos_wcet`)
//! and the board's `ON_QEMU` and MSI host (`azos_drv_base`).

#![no_std]

pub use azos_console::{console_defer, console_rx, klog, ratelimit, uart, Uart};
pub use azos_records::{__klog, kconsole, kconsoleln, kdebug, kerr, kinfo, kprint, kprintln, kwarn};
pub use azos_drv_base::{kit_irq, ON_QEMU};
pub use azos_time::{clockdisc, timer_arm};
pub use azos_wcet as wcet;
pub use azos_wdt as wdt;
#[cfg(feature = "wdt-sbsa")]
pub use azos_wdt::wdt_sbsa;
#[cfg(feature = "wdt-sp5100")]
pub use azos_wdt::wdt_sp5100;

pub mod timebase {
    pub use azos_console::klog::stamp_flags;
    pub use azos_time::*;
}
