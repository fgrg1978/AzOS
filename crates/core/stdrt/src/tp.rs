// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The thread pointer register as a thread's identity cell (see [`crate::tls`]).

mod aarch64;
mod riscv64;
mod x86_64;

/// Each ISA's file gives it `read` (`None` where ring 3 cannot: the stack pointer decides then) and `write` (`false` where it could not be
/// read back, or the kernel refused).
pub(crate) enum Tp {}
