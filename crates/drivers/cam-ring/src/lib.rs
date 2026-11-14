// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The frame class's pool: one producer, many readers, buffers lent and not owned; a camera
//! driver writes into it through [`FrameSink`].

#![no_std]

pub mod pixels;
pub mod pool;
pub mod sink;
pub use pixels::{jpeg_size, yuyv_luma};
pub use pool::{FrameId, FramePool, FrameRef, NoRoom, Policy};
pub use sink::{FrameFormat, FrameInfo, FrameSink};
