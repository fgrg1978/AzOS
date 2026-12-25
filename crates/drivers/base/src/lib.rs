// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

#![no_std]
#![forbid(unsafe_code)]

/// Simulated sensor values are allowed only on QEMU, never as measurements from a real board.
pub const ON_QEMU: bool = cfg!(feature = "qemu");

pub mod platform;

pub mod window;

/// Only an x86_64 build asks for the feature: no other ISA has I/O ports.
#[cfg(feature = "pc-ports")]
pub mod ports;

pub mod instances;

pub mod sensors;

pub mod kit_irq;
