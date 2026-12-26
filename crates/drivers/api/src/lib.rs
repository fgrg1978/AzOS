// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! No RISC-V in this crate, so host `cargo test` (`--target aarch64-apple-darwin`) can build the traits.
//! Impls sit in `azos_drv_<class>` and pull RISC-V asm through `azos_arch`. Other classes are `azos_devif` interfaces.

#![no_std]
#![forbid(unsafe_code)]


pub const API_LEVEL: u16 = 13;

pub mod block;
pub mod console;
pub mod net;
pub mod partition;
pub mod recovery;
