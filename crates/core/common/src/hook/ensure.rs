// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
use super::{AtomicFn, Hook, SetError};
use core::sync::atomic::Ordering;

impl<F: Copy> Hook<F> {
    /// Like [`Hook::try_set`], but a hook that already holds `f` stays `Ok` after the seal, since nothing is written. A rebind that wires the same function again relies on it.
    pub fn ensure(&self, f: F) -> Result<(), SetError> {
        if self.slot.raw.load(Ordering::Acquire) == AtomicFn::word(f) {
            return Ok(());
        }
        self.try_set(f)
    }
}
