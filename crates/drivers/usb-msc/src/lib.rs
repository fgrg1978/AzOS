// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A USB mass-storage disk on the block request layer (Kconfig `USB_STORAGE`); the adapter is [`usb_msc`].

#![no_std]

pub mod usb_msc;

pub use usb_msc::{enable_sleep, serve_here, share, text, DiskClass, Event, UsbDisk};
