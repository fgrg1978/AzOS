// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! NIC selection (`net_queue`) and the Ethernet MAC drivers.

#![no_std]

/// NIC queue pairs and the shared doorbell rule.
pub mod net_queue;

// igc reuses this wire format, so `DRV_IGC` compiles the module too.
#[cfg(any(feature = "e1000e", feature = "igc"))]
pub mod e1000e;

// Rings, paths, MSI and bring-up shared by e1000e and igc.
#[cfg(any(feature = "e1000e", feature = "igc"))]
pub mod pci_nic;

// Intel I225/I226.
#[cfg(feature = "igc")]
pub mod igc;

// Generic over the window and DMA domain; `board` is the VF2 statics.
pub mod dwmac;
