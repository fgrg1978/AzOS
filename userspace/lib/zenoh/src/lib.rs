// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Codec of the Zenoh 1.x wire protocol zenoh-pico 1.x and zenohd speak, from spec.zenoh.io 1.0.0. No socket, clock, or session state. A decoded message points into the input buffer; keep the buffer alive while the message is used. Nothing is allocated to decode.
//! A VLE is seven bits per byte, low group first, bit 7 for "more". A `u64` takes at most nine bytes, the ninth carrying all eight of its bits (this is what zenoh-rust and zenoh-pico do, and it matters: an NTP64 timestamp has bit 63 set). The specification's prose says plain LEB128 in one place and nine bytes in another; the implementations settle it.
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod codec;
pub mod keyexpr;
pub mod network;
pub mod transport;

pub use codec::{Error, Reader, Result, Writer, Zid};
