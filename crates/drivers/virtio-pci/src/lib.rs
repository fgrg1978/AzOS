// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The virtio-pci transport, for the kernel's drivers and a ring-3 one. Host suites mount `transport.rs` for its test helpers.
#![no_std]
#![forbid(unsafe_code)]

mod transport;

pub use transport::*;
