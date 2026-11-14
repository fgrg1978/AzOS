// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A USB network function as a NIC of the network device table (Kconfig
//! `USB_CDC` / `USB_SMSC95XX`); the adapter is [`usb_net`].

#![no_std]
#![forbid(unsafe_code)]

pub mod usb_net;

pub use usb_net::{Event, NicClass, UsbNic};
