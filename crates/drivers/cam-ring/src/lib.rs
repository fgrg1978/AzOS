// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A single camera producer writes through [`FrameSink`]. Multiple readers borrow buffers from the pool.

#![no_std]

pub mod pixels;
pub mod pool;
pub mod sink;
pub use pixels::{jpeg_size, yuyv_luma};
pub use pool::{Claimed, FrameId, FramePool, FrameRef, NoRoom, Policy};
pub use sink::{FrameFormat, FrameInfo, FrameSink};

/// Capture size of the camera path: a compressed frame of it fits the 115200-baud UART bridge.
pub const JPEG_CAP_W: usize = 160;
pub const JPEG_CAP_H: usize = 120;
/// Largest JPEG the capture path writes into a frame.
pub const JPEG_MAX_SIZE: usize = 320 * 240 / 4;
