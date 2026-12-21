// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Pixel engine for the compositor server
//! (`userspace/services/compositor`), linked as a ring-3 image. The server
//! claims a connector through `azos_devif::display`, builds surfaces out of
//! bands, and each frame calls [`Compositor::frame`] with a [`Sink`] over the
//! surface and [`Sources`] over client buffers. The [`Damage`] from that call
//! goes to `Display::present`. Nothing else calls this crate.
//!
//! * [`Compositor`]: z-ordered [`Layer`]s, the [`Damage`] each change records,
//!   and a software cursor drawn last.
//! * [`Damage`]: at most `display::DAMAGE_MAX` rectangles, already a `Present`.
//! * [`blit`]: fill, nearest-neighbour copy and scale, XRGB8888 and RGB565.
//!   [`Format::from_display`] refuses the other two Display formats.
//! * [`Source`], [`Sink`]: one row at a time, so a banded surface and a plain
//!   slice ([`Image`], [`ImageMut`]) look the same.
//!
//! No syscall, no allocation, no clock. It only reads and writes the bytes it
//! is given, so the golden images in the host tests are enough to check it.
//! Input routing, window policy, and the cursor's shape stay in the server.

#![no_std]
#![forbid(unsafe_code)]

pub mod blit;
mod compositor;
pub mod damage;
pub mod geom;
pub mod image;
pub mod pixel;

pub use compositor::{Compositor, Error, Frame, Layer, Output, Sources, CURSOR_MAX, SCALE_MAX};
pub use damage::Damage;
pub use image::{Image, ImageMut, Sink, Source};
pub use pixel::Format;
