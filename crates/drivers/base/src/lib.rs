// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Driver base: the board description (`platform::hw`).
//!
//! No MMIO access of its own ([`window`] only keeps the base a bound driver was
//! handed). Every driver class crate builds on it; it
//! depends on no driver crate.

#![no_std]
#![forbid(unsafe_code)]

/// Is this the QEMU machine (Kconfig `BOARD_QEMU`, the `qemu` feature)? The one
/// place a driver may answer from a simulation: a sensor with no hardware
/// behind it reports what a test set, which a real board must never serve as
/// a measurement.
pub const ON_QEMU: bool = cfg!(feature = "qemu");

pub mod platform;

pub mod window;

pub mod instances;

pub mod sensors;

/// `azos_drvkit::Irq` over a message-signalled vector.
pub mod kit_irq;
