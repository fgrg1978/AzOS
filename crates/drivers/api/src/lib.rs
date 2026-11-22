// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Driver class traits, with no RISC-V in the crate, so host `cargo test`
//! (`--target aarch64-apple-darwin`) can build them.
//!
//! The impls are `azos_drv_<class>` under `crates/drivers/<class>`, one crate
//! per class. They pull RISC-V asm through `azos_arch` and do not compile on
//! the host, which is why the traits and types live here.
//!
//! [`block`], [`console`], and [`net`] are the classes with a trait.
//! [`recovery`] is what a block or network driver does when its device stops
//! answering. The other classes are IDL interfaces (`azos_devif`), served by
//! a kernel host or on an endpoint.

#![no_std]
#![forbid(unsafe_code)]

pub const API_LEVEL: u16 = 1;

pub mod block;
pub mod console;
pub mod net;
pub mod partition;
pub mod recovery;
