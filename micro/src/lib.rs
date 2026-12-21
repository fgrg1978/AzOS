// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! MCU kernel: riscv32imac, M-mode, PMP, no MMU.
//! A task starts only by `SYS_SPAWN_EX` under a launch capability.
//! `hw` and `trap` exist only on riscv32.

#![no_std]

pub use azos_sched_core::{pi_attr, rt_core, sc};

pub mod captable;
pub mod ceiling;
pub mod chip;
pub mod config;
pub mod domain;
pub mod grant;
pub mod kernel;
pub mod pmp_core;
pub mod sched;

#[cfg(target_arch = "riscv32")]
pub mod hw;
#[cfg(target_arch = "riscv32")]
pub mod trap;
