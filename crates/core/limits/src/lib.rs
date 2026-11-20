// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Generated compile-time constants from the Kconfig `.config`.
//! Every numeric, bool, and string option is a `pub const`.
//!
//! `build.rs` emits them. Do not hand-edit the generated constants: change
//! values with `make menuconfig` or `make defconfig-<profile>` and rebuild.

#![no_std]
#![forbid(unsafe_code)]
// Every Kconfig symbol is a const here; each consumer imports the ones it reads.
#![allow(unused)]

include!(concat!(env!("OUT_DIR"), "/generated.rs"));

pub use azos_limits_core::nospec;
