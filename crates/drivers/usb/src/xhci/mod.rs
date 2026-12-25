// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Host controller driver for xHCI 1.2.

pub mod context;
pub mod controller;
pub mod dbc;
pub mod regs;
pub mod ring;
pub mod stream;
pub mod trb;
pub mod vector;

pub use controller::{quiesce, Done, Error, EpSpec, Fault, HcEvent, Owner, PortStatus, TdKind, TdSpec, Xhci, STOP_WORST_US};
pub use regs::{Caps, Speed};

/// PCI class code of an xHCI function: serial bus, USB, xHCI.
pub const PCI_CLASS: u32 = 0x0c_0330;
