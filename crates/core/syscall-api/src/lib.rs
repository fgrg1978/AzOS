// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

#![no_std]
#![forbid(unsafe_code)]

pub mod services;

pub type Milliseconds = u64;

pub type Tick = u64;

pub trait KernelSleep {
    fn sleep_ms(ms: Milliseconds);

    fn ms_to_ticks(ms: Milliseconds) -> Tick;
}
