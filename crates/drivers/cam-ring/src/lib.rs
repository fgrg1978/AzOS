// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A single camera producer writes through [`FrameSink`]. Multiple readers borrow buffers from the pool.

#![no_std]

pub mod pixels;
pub mod pool;
pub mod sink;
pub use pixels::{jpeg_size, yuyv_luma};
pub use pool::{FrameId, FramePool, FrameRef, NoRoom, Policy};
pub use sink::{FrameFormat, FrameInfo, FrameSink};
