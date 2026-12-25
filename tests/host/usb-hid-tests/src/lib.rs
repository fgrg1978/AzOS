// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The canaries of azos_usb this suite runs (`canary-admit-all`, `canary-ep0-close-no-abort`) are still features.

pub mod fixtures;
#[cfg(any(test, fuzzing))]
pub mod fuzz_entry;

/// The console's keymap, as the kernel compiles it.
#[cfg(test)]
#[path = "../../../../crates/drivers/input/src/keymap.rs"]
pub mod keymap;

/// The digits accepted keyboards type, as the kernel compiles it.
#[cfg(test)]
#[path = "../../../../crates/drivers/input/src/vouch.rs"]
pub mod vouch;

#[cfg(test)]
mod confirm;
#[cfg(test)]
mod decoder;
#[cfg(test)]
mod driver;
#[cfg(test)]
mod parser;
#[cfg(test)]
mod ring3;
