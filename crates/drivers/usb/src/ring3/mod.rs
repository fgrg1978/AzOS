// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A class driver in ring 3, over one shared region per driver (`MemObj
//! usb.<class>`). Requests, events and per-pipe transfers are rings; a transfer
//! names a window offset, and [`Bridge`] checks every claim, pipe and offset.
//! Both sides compile [`Layout`].

mod bridge;
mod layout;
mod port;
mod wire;

pub use bridge::{Bridge, Pump, Window, MAX_HELD};
pub use layout::{DoorSleep, Layout, View, ALIGN, MAGIC, VERSION};
pub use port::{Port, RingSession, Sys, WindowMemory};
pub use wire::{Event, Op, Reply, Request};
