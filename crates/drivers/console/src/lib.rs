// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! One writer at a time. Format into a stack buffer, then copy those bytes under one lock hold. The record goes out before the console bytes. Kernel lines wait while ring 3 holds the console. `console_rx` is the only owner of input. The clock and the stranded-residual flag come from `azos_time`, so this crate never calls the scheduler.

#![no_std]

pub mod uart;

pub mod klog;

pub mod console_defer;

pub mod console_rx;

mod hold;

mod rx_queue;

mod tx_ring;

pub mod ratelimit;

impl ratelimit::RateLimit {
    pub fn check(&self) -> Option<u32> {
        self.check_at(azos_time::now(), azos_time::TIMER_FREQ)
    }
}
