// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Native USB host (Kconfig `USB_HOST`): [`xhci`] and [`dwc2`]/[`dwc3`] behind
//! [`hw`], enumeration and pipes in [`usbcore`], class drivers in [`class`]
//! (kernel or [`ring3`]), and the [`listing`] watcher. No allocation or locks
//! of its own; the kernel half is `kernel/src/boot/usb.rs`.
#![no_std]

pub mod admit;
pub mod class;
#[cfg(feature = "dwc2")]
pub mod dwc2;
pub mod dwc3;
pub mod usbcore;
pub mod event;
pub mod hw;
pub mod listing;
pub mod ring3;
pub mod xhci;

pub use class::{Claim, Match, Registry, Scope, UsbClass, UsbDevice};
pub use event::{EventKind, UsbEvent, EVENT_DEPTH};

/// Devices the core tracks (Kconfig `USB_MAX_DEVICES`).
pub const MAX_DEVICES: usize = azos_limits::USB_MAX_DEVICES as usize;
/// Pipes open at once (Kconfig `USB_MAX_PIPES`).
pub const MAX_PIPES: usize = azos_limits::USB_MAX_PIPES as usize;
/// Entries of each ring of a pipe (Kconfig `USB_PIPE_DEPTH`).
pub const PIPE_DEPTH: usize = azos_limits::USB_PIPE_DEPTH as usize;
/// Class drivers registered at once (lister, HID, MSC, two CDC, UVC, LAN95xx, one spare).
pub const MAX_CLASS_DRIVERS: usize = 10;

const _: () = assert!(PIPE_DEPTH.is_power_of_two(), "USB_PIPE_DEPTH must be a power of two");
const _: () = assert!(MAX_DEVICES <= 127, "slot ids are 7 bits in a claim");
