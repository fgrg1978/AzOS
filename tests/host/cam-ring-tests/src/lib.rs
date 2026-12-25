// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Host tests for `azos_cam_ring`.
//!
//! A reader cannot write a frame. Its bytes are a shared slice, so this must not compile.
//!
//! ```compile_fail,E0594
//! use azos_cam_ring::{FramePool, Policy};
//! let pool = FramePool::<4, 8, 1>::new(Policy::OverwriteOldest);
//! let f = pool.acquire_latest(0).unwrap();
//! f.bytes()[0] = 1;
//! ```
//!
//! Nor can it keep a frame past its reference. The frame borrows the pool and ends with the read.
//!
//! ```compile_fail,E0597
//! use azos_cam_ring::{FramePool, Policy};
//! let pool = FramePool::<4, 8, 1>::new(Policy::OverwriteOldest);
//! let bytes = {
//!     let f = pool.acquire_latest(0).unwrap();
//!     f.bytes()
//! };
//! let _ = bytes;
//! ```
//!
//! A producer cannot write a frame it has committed: not through bytes it took before.
//!
//! ```compile_fail,E0505
//! use azos_cam_ring::{FramePool, Policy};
//! let pool = FramePool::<4, 8, 1>::new(Policy::OverwriteOldest);
//! let mut slot = pool.claim().unwrap();
//! let bytes = slot.bytes();
//! slot.commit(8, 0);
//! bytes[0] = 1;
//! ```
//!
//! nor through the claim, which the commit consumed.
//!
//! ```compile_fail,E0382
//! use azos_cam_ring::{FramePool, Policy};
//! let pool = FramePool::<4, 8, 1>::new(Policy::OverwriteOldest);
//! let mut slot = pool.claim().unwrap();
//! slot.commit(8, 0);
//! slot.bytes()[0] = 1;
//! ```
//!
//! The pool takes memory its owner gives up for good. An address is none.
//!
//! ```compile_fail,E0271
//! use azos_cam_ring::{FramePool, Policy};
//! let pool = FramePool::<4, 8, 1>::new(Policy::OverwriteOldest);
//! let _ = pool.install([0x1000usize; 4].into_iter());
//! ```
//!
//! Nor is a buffer that ends before the pool may.
//!
//! ```compile_fail,E0597
//! use azos_cam_ring::{FramePool, Policy};
//! let pool = FramePool::<4, 8, 1>::new(Policy::OverwriteOldest);
//! let mut buffers = [[0u8; 8]; 4];
//! let _ = pool.install(buffers.iter_mut());
//! ```
//!
//! The same calls in the right order build, in a crate without unsafe code.
//!
//! ```
//! #![forbid(unsafe_code)]
//! use azos_cam_ring::{FramePool, Policy};
//! let pool = FramePool::<4, 8, 1>::new(Policy::OverwriteOldest);
//! assert!(pool.acquire_latest(0).is_none());
//! pool.install((0..4).map(|_| Box::leak(Box::new([0u8; 8])))).unwrap();
//! pool.attach(0);
//! let mut slot = pool.claim().unwrap();
//! slot.bytes()[0] = 7;
//! slot.commit(8, 0);
//! assert_eq!(pool.acquire_latest(0).map(|f| f.bytes()[0]), Some(7));
//! ```

#[cfg(test)]
mod pixel_tests;
#[cfg(test)]
mod pool_tests;
#[cfg(test)]
mod race_tests;
