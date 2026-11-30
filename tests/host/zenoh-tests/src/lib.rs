// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Host tests of the Zenoh wire codec (`userspace/lib/zenoh`).
#![cfg(test)]

mod keyexpr;
mod network;
mod transport;
mod vle;

/// `"41 09 32"` -> bytes.
pub fn hex(s: &str) -> Vec<u8> {
    s.split_whitespace().map(|t| u8::from_str_radix(t, 16).unwrap()).collect()
}
