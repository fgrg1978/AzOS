// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The kernel console: the UART driver, the line path every `kprintln!` and
//! `kconsole!` takes, the lines deferred while ring 3 owns the console,
//! console input, and the structured kernel-log record each log line leaves.
//! Contract: one writer at a time per line (the console lock), formatting
//! before the lock, and a log line is a record first and console bytes second.
//! It reads the clock from `azos_time` and publishes the one fact the idle tick
//! needs (a stranded residual) there, so nothing below calls up into it.
//! Cost: a line is one direct call, one format into a stack buffer and one
//! lock hold that copies at most the pre-formatted bytes.

#![no_std]

pub mod uart;

/// The structured kernel log: the ring `uart::kernel_log` pushes into and ring
/// 3 reads (`userspace/services/logd`, the toolbox's `log`).
pub mod klog;

/// Ring-3 console ownership and deferred kernel lines; see
/// `uart::console_write_ring3`.
pub mod console_defer;

// The one owner of console input.
pub mod console_rx;

/// Rate limit for a console report (`printk_ratelimit`'s shape), with no
/// hardware in it (host-tested in `tests/host/drivers-tests`).
pub mod ratelimit;

impl ratelimit::RateLimit {
    /// [`check_at`](ratelimit::RateLimit::check_at) now, on this board's
    /// timebase.
    pub fn check(&self) -> Option<u32> {
        self.check_at(azos_time::now(), azos_time::TIMER_FREQ)
    }
}

// Re-export Uart at crate root: `azos_wcet`'s interrupt-context report writes
// through it.
pub use uart::Uart;
