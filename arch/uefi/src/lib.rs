// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Shared by the UEFI applications that carry the kernel. Pure functions over byte slices, and the firmware's tables.
//! The x86_64 kernel reads its ACPI root through [`acpi`] too.
#![no_std]

pub mod acpi;
pub mod app;
pub mod arm;
pub mod describe;
pub mod disk;
pub mod fdt;
pub mod iort;
pub mod map;
pub mod pci;
pub mod riscv;
pub mod screen;
#[cfg(feature = "seed")]
pub mod seed;
pub mod tables;
