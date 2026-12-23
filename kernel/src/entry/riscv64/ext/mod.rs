// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! riscv64-only boot extras with no counterpart on the other ISAs.

pub(crate) mod zicboz;
pub(crate) mod hv;
#[cfg(feature = "ktest")]
pub(crate) mod sum_entry;
#[cfg(feature = "ktest")]
mod sum_switch;
#[cfg(all(feature = "ktest", feature = "rvv"))]
mod rvv_matmul_ktest;
