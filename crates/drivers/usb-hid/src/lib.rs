// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The USB HID class driver for keyboards and mice (Kconfig `USB_HID`): [`report`] parses a
//! report descriptor, [`decode`] turns reports into events (with the autorepeat a USB keyboard
//! lacks), [`boot`] is the fallback for a device whose descriptor cannot be had, [`authorize`]
//! decides whether a device may bind at all, and [`driver`] is [`HidClass`], whose [`Sink`] ends
//! where the PS/2 and virtio-input drivers do. [`ring3`] is what a placement in ring 3 adds. The
//! kernel half is kernel/src/boot/usb_hid.rs.
#![no_std]
#![forbid(unsafe_code)]

pub mod authorize;
pub mod boot;
pub mod decode;
pub mod driver;
pub mod report;
pub mod ring3;
pub mod usage;

pub use authorize::{Facts, Policy, Reason};
pub use decode::{Decoder, Repeat};
pub use driver::{HidClass, Sink, State};
pub use report::{Control, Kind, Layout, ParseError};
