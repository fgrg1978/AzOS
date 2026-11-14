// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! This build's implementer of [`IrqChip`](crate::IrqChip), chosen by the
//! target: the PLIC or the APLIC+IMSIC pair on riscv64, the GIC on aarch64,
//! the IOAPIC and LAPIC on x86_64, and on a host build the recording fake.

#[cfg(all(target_arch = "riscv64", target_os = "none"))]
mod riscv64;
#[cfg(all(target_arch = "riscv64", target_os = "none"))]
pub use riscv64::Plic as Chip;

#[cfg(all(target_arch = "aarch64", target_os = "none"))]
mod aarch64;
#[cfg(all(target_arch = "aarch64", target_os = "none"))]
pub use aarch64::Gic as Chip;

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
mod x86_64;
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub use x86_64::Apic as Chip;

#[cfg(not(target_os = "none"))]
pub use crate::fake::FakeChip as Chip;

#[cfg(all(target_os = "none", not(any(target_arch = "riscv64", target_arch = "aarch64", target_arch = "x86_64"))))]
compile_error!("no IrqChip implementer for this ISA");

/// This build's controller.
pub const CHIP: Chip = Chip::NEW;
