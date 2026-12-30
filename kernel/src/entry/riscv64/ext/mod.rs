// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! riscv64-only boot extras with no counterpart on the other ISAs.

pub(crate) mod zicboz;
pub(crate) mod hv;
#[cfg(feature = "ktest")]
#[path = "../../../boot/clock_ktests.rs"]
mod clock_ktests;
#[cfg(feature = "ktest")]
pub(crate) mod sum_entry;
#[cfg(feature = "ktest")]
mod sum_switch;
#[cfg(feature = "ktest")]
pub(crate) mod fs_entry;
#[cfg(feature = "ktest")]
mod svadu;
#[cfg(feature = "ktest")]
mod misaligned;
#[cfg(feature = "ktest")]
mod imsic_files;
#[cfg(feature = "ktest")]
mod ipi;
#[cfg(all(feature = "ktest", feature = "hv"))]
mod hv_exit_ktest;
#[cfg(all(feature = "ktest", feature = "rvv"))]
mod rvv_matmul_ktest;
#[cfg(all(feature = "rvv", any(feature = "boot-selftests", feature = "rvv-isolation-probe")))]
pub(crate) mod rvv_selftest;
