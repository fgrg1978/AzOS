// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Console bytes go into the UART RX ring. Everything else is a packed event.
//! With `INPUTD`, both reach the console only while it holds the focus.

#![no_std]

pub mod events;
pub mod i8042;
pub mod keymap;
pub mod mouse;
pub mod ps2;
pub mod scancode;
pub mod stream;
pub mod vouch;
