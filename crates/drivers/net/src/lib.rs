// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

#![no_std]

pub mod net_queue;

#[cfg(any(feature = "e1000e", feature = "igc"))]
pub mod e1000e;

#[cfg(any(feature = "e1000e", feature = "igc"))]
pub mod pci_nic;

#[cfg(feature = "igc")]
pub mod igc;

pub mod dwmac;
