// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The native runtime core of ring 3: what `azos_libsys` and `azos_stdrt` both stand on. One trap per ISA, the page size of the running kernel, the startup block read once before `main`, the roles the spawner lent, and the process id kept once. It carries no errno and no POSIX shape, and depends on `azos_abi` alone.
#![no_std]
#![deny(unsafe_op_in_unsafe_fn)]
#![cfg_attr(feature = "rustc-dep-of-std", feature(linkage))]

mod checked;
pub mod futex;
pub mod identity;
pub mod lock;
pub mod page;
pub mod pipe_end;
pub mod startup;
pub mod trap;

pub use checked::{invoke_args, invoke_desc_values, invoke_name, invoke_reads, invoke_values, invoke_writes, Name};
pub use trap::{invoke, syscall0, syscall1, syscall2, syscall3, syscall4, syscall5, syscall6, syscall_replies, syscall_registers, trap};
