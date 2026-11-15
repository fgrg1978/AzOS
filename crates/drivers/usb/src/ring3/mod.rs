// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A class driver in ring 3.
//!
//! The class logic of `crates/drivers/usb-*` is one source. Placed in the
//! kernel it is registered with the core as a `UsbClass` and holds the core's
//! pipes; placed in ring 3 it runs in a program that sees the core through one
//! shared region, which the kernel creates once per placed driver and the
//! driver's topology row grants (`MemObj usb.<class>`). Nothing in the region is
//! a call: calls carry authority, rings carry data, and the one authority a
//! class driver has is its claims.
//!
//! ```text
//!   ring 3                          region                         kernel
//!   class logic                                                    usb core
//!     |  UsbDevice ops   req ring  ----------------------->  [Bridge] session(claim)
//!     |  <---------------  rep ring  <---------------------
//!     |  attach/detach   evt ring  <-----------------------  offered claims
//!     |  Transfer          sub ring (per pipe) ------------>  PipeEnd.sq   (offset -> bus)
//!     |  Completion  <---- comp ring (per pipe)  <----------  PipeEnd.cq
//!     |  buffers           window (DMA, kernel-mapped)         controller
//! ```
//!
//! The driver holds no bus address, device handle or controller mapping: a
//! transfer names a window offset, and [`Bridge`] checks it, every claim and
//! every pipe before they mean anything. The region is a contract both sides
//! compile ([`Layout`]).

mod bridge;
mod layout;
mod port;
mod wire;

pub use bridge::{Bridge, Pump, Window, MAX_HELD};
pub use layout::{DoorSleep, Layout, View, ALIGN, MAGIC, VERSION};
pub use port::{Port, RingSession, Sys, WindowMemory};
pub use wire::{Event, Op, Reply, Request};
