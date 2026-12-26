// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! AzOS port of Rust `std`, on the native capability ABI. The platform overlay lives in `sdk/std`.
#![no_std]
#![deny(unsafe_op_in_unsafe_fn)]
#![cfg_attr(target_os = "azos", feature(linkage))]

#[path = "../../libsys/src/pure.rs"]
pub mod pure;

pub use azos_abi::cap::HandleWord;
pub use azos_abi::error::Status;

pub mod entropy;

#[cfg(target_os = "azos")]
#[path = "../../libsys/src/rand.rs"]
pub mod rand;
#[cfg(target_os = "azos")]
use azos_abi::vdso::user_base as vdso_user_base;
#[cfg(target_os = "azos")]
use time::vdso_layout_version;

#[cfg(target_os = "azos")]
mod dev {
    pub(super) mod key {
        pub use crate::entropy::ENTROPY_KEY as ENTROPY;
    }
    pub(super) mod outcome {
        pub use crate::entropy::NOT_READY;
    }

    pub(super) fn lookup(key: u16, badge: u32) -> Option<azos_abi::cap::HandleWord> {
        crate::start::cap_lookup_host(key, badge)
    }

    pub(super) fn entropy_read(ep: azos_abi::cap::HandleWord, key: &mut [u8]) -> Result<(), u32> {
        crate::entropy::fill(&mut |m| crate::sys::ipc_call(ep, m), key)
    }
}

pub mod fspure;
pub mod stopped;
pub mod terminal;
pub mod netpure;
pub mod tls;

#[cfg(target_os = "azos")]
pub mod alloc;
#[cfg(target_os = "azos")]
pub mod console;
#[cfg(target_os = "azos")]
pub mod fs;
#[cfg(target_os = "azos")]
pub mod futex;
#[cfg(target_os = "azos")]
pub mod identity;
#[cfg(target_os = "azos")]
pub mod mem;
#[cfg(target_os = "azos")]
pub mod native;
#[cfg(target_os = "azos")]
pub mod net;
#[cfg(target_os = "azos")]
pub mod start;
#[cfg(target_os = "azos")]
pub mod sys;
#[cfg(target_os = "azos")]
pub mod thread;
#[cfg(target_os = "azos")]
mod tp;
#[cfg(target_os = "azos")]
pub mod time;
#[cfg(target_os = "azos")]
mod config;
