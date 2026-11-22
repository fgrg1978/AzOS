// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Kernel console: the UART, the path `kprintln!` and `kconsole!` take, lines
//! deferred while ring 3 owns the console, console input, and the structured
//! record each log line leaves.
//!
//! One writer at a time per line, and the line is formatted before the lock.
//! A log line is a record first and console bytes second. The clock comes
//! from `azos_time`, and the stranded-residual flag the idle tick needs is
//! published there, so this crate does not call up into the scheduler. A line
//! is one direct call: format into a stack buffer, then one lock hold that
//! copies those bytes.

#![no_std]

pub mod uart;

/// Structured kernel log. `uart::kernel_log` pushes the record. Ring 3 reads
/// it (`userspace/services/logd`, the toolbox `log`).
pub mod klog;

/// Ring 3's hold on the console, and the kernel lines parked while it has it.
pub mod console_defer;

// The one owner of console input.
pub mod console_rx;

/// Rate limit for a console report, Linux `printk_ratelimit`'s shape. No
/// hardware, so `tests/host/drivers-tests` can run it.
pub mod ratelimit;

impl ratelimit::RateLimit {
    /// [`check_at`](ratelimit::RateLimit::check_at) at this board's `azos_time::now`.
    pub fn check(&self) -> Option<u32> {
        self.check_at(azos_time::now(), azos_time::TIMER_FREQ)
    }
}

// `azos_wcet`'s interrupt-context report writes through this.
pub use uart::Uart;
