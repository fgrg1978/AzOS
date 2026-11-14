// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! This build's implementer of the interrupt controller contract
//! (`azos_irq::IrqChip`), chosen by the target: the PLIC or the APLIC+IMSIC
//! pair on riscv64, the GIC on aarch64, the IOAPIC and LAPIC on x86_64, and on
//! a host build the contract crate's recording fake. Only crates that may name
//! a driver (the syscall layer, the kernel) name [`CHIP`]; the line table and
//! IPC below them take it as a parameter.

pub use azos_irq::IrqChip;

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
pub use azos_irq::fake::FakeChip as Chip;

#[cfg(all(target_os = "none", not(any(target_arch = "riscv64", target_arch = "aarch64", target_arch = "x86_64"))))]
compile_error!("no IrqChip implementer for this ISA");

/// This build's controller.
pub const CHIP: Chip = Chip::NEW;
