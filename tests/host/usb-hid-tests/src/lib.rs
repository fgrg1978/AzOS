// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Host tests for the USB HID class driver (crates/drivers/usb-hid).
//!
//! The parser and the decoder run on transcribed report descriptors
//! ([`fixtures`]); the class driver runs over the xHCI mock of
//! tests/host/usb-tests, a fake controller with fake devices behind it, so a
//! test plugs a keyboard in, injects a report on its interrupt endpoint and
//! reads the events that come out of the sink. The events go through the real
//! `azos_drv_input::keymap` (pulled in with `#[path]`, as drivers-tests does)
//! to show what the console would read.
//!
//! Every behaviour that has a mutant (tools/test/mutants.tsv, `usb-hid-*`) is
//! covered by a test that goes red with it. The canaries of azos_usb this suite
//! runs (`canary-admit-all`, `canary-ep0-close-no-abort`) are still features.

pub mod fixtures;

/// The console's keymap, as the kernel compiles it.
#[cfg(test)]
#[path = "../../../../crates/drivers/input/src/keymap.rs"]
pub mod keymap;

#[cfg(test)]
mod decoder;
#[cfg(test)]
mod driver;
#[cfg(test)]
mod parser;
#[cfg(test)]
mod ring3;
