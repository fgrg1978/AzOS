// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Zeroed memory handed from the allocator to a crate that cannot see it. What makes the bytes zero and unshared is said once, where they are made.

use core::ptr::NonNull;

/// All zero, reached by nobody else, never given back.
pub struct Zeroed(&'static mut [u8]);

impl Zeroed {
    /// # Safety
    /// `p..p + len` is zeroed memory that nothing else reaches, now or later.
    pub unsafe fn new(p: NonNull<u8>, len: usize) -> Self {
        // SAFETY: the caller's contract.
        Self(unsafe { NonNull::slice_from_raw_parts(p, len).as_mut() })
    }

    pub fn into_bytes(self) -> &'static mut [u8] {
        self.0
    }
}
