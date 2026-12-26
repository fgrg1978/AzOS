// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
#![no_std]

mod chunk;
pub mod engine;
mod table;
pub mod tcache;

pub use azos_rt_core::lock;

#[cfg(all(target_os = "azos", not(azos_std)))]
mod native;
#[cfg(all(target_os = "azos", not(azos_std)))]
pub use native::{NativeSys, UserAlloc};
