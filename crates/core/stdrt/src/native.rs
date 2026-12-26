// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What `std::process`, `std::io::pipe` and a pipe lent as a stream stand on: the typed calls of `azos_libsys`, compiled from its own files. That crate itself names proc-macro crates, which the std graph cannot build.

use crate::pure::has_nul;
use azos_rt_core::page::size as page_size;
use azos_rt_core::{invoke, invoke_args, invoke_desc_values, invoke_values, invoke_writes, syscall1, syscall2, syscall3, syscall4, syscall5, syscall_replies};

/// `azos_libsys` leaves these items out on riscv32, which std does not build for.
macro_rules! word64 {
    ($($item:item)*) => { $( $item )* };
}

#[path = "../../libsys/src/caps.rs"]
pub mod caps;
#[path = "../../libsys/src/domain.rs"]
pub mod domain;
#[path = "../../libsys/src/lock.rs"]
mod lock;
#[path = "../../libsys/src/mem.rs"]
pub mod mem;
#[path = "../../libsys/src/pipe.rs"]
pub mod pipe;
#[path = "../../libsys/src/spawn.rs"]
pub mod spawn;

pub mod lend;
pub mod process;

pub use lock::Lock;

fn yield_now() {
    // SAFETY: a plain call.
    unsafe { azos_rt_core::syscall0(azos_abi::syscall_nr::SYS_YIELD) };
}

/// The close a dropped `Cap` makes. Weak: a program that also names `azos_libsys` brings that crate's definition, the same call.
#[linkage = "weak"]
#[no_mangle]
pub extern "Rust" fn azos_cap_close(raw: azos_abi::cap::HandleWord) {
    // SAFETY: the kernel checks the word.
    unsafe { syscall1(azos_abi::syscall_nr::SYS_CAP_CLOSE, raw as u64) };
}
