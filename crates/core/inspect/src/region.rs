// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use crate::format::Error;
use core::sync::atomic::AtomicU64;

/// A kernel writer and read-only readers share a region of aligned 64-bit atomics.
#[derive(Clone, Copy)]
pub struct Region<'a> {
    pub(crate) w: &'a [AtomicU64],
}

impl<'a> Region<'a> {
    pub fn from_atomics(w: &'a [AtomicU64]) -> Region<'a> {
        Region { w }
    }

    /// # Safety
    /// `base..base+len` must stay mapped for `'a` and be accessed only as aligned 64-bit atomics.
    /// Readers only load, so a read-only mapping suffices.
    pub unsafe fn from_raw(base: *const u8, len: usize) -> Result<Region<'a>, Error> {
        if base.is_null() || base as usize % 8 != 0 || len < 8 {
            return Err(Error::BadRegion);
        }
        // SAFETY: The caller ensures atomic access; `AtomicU64` matches `u64` in size and alignment.
        // The `len / 8` words fit in the mapped range.
        Ok(Region { w: unsafe { core::slice::from_raw_parts(base as *const AtomicU64, len / 8) } })
    }

    pub fn len(&self) -> usize {
        self.w.len() * 8
    }

    pub fn is_empty(&self) -> bool {
        self.w.is_empty()
    }
}
