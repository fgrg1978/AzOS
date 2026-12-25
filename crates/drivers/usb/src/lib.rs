// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Native USB host (Kconfig `USB_HOST`). This crate allocates nothing and takes no locks.
#![no_std]

pub mod admit;
pub mod backlog;
pub mod class;
pub mod confirm;
#[cfg(feature = "dwc2")]
pub mod dwc2;
pub mod dwc3;
pub mod usbcore;
pub mod event;
pub mod hw;
pub mod listing;
pub mod rest;
pub mod ring3;
pub mod seats;
pub mod xhci;

pub use class::{Claim, Match, Registry, Scope, UsbClass, UsbDevice};
pub use event::{EventKind, UsbEvent, EVENT_DEPTH};

pub const MAX_DEVICES: usize = azos_limits::USB_MAX_DEVICES as usize;
pub const MAX_PIPES: usize = azos_limits::USB_MAX_PIPES as usize;
/// Controllers driven at once.
pub const HC_MAX: usize = azos_limits::USB_HC_MAX as usize;
pub const PIPE_DEPTH: usize = azos_limits::USB_PIPE_DEPTH as usize;
/// Class drivers that can be registered together: lister, HID, MSC, two CDC, UVC, LAN95xx, and one spare.
pub const MAX_CLASS_DRIVERS: usize = 9 + azos_limits::USB_MSC_MAX as usize;

const _: () = assert!(PIPE_DEPTH.is_power_of_two(), "USB_PIPE_DEPTH must be a power of two");
const _: () = assert!(HC_MAX * MAX_PIPES <= 256, "a pipe number is one byte: lower USB_HC_MAX or USB_MAX_PIPES");
const _: () = assert!(MAX_DEVICES <= 127, "slot ids are 7 bits in a claim");
