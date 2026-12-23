// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The id this process asked the kernel for once and keeps, and the notice that it changed.
//!
//! A lock word records its owner so the kernel can open one a dying process held. The child of a copied process holds the parent's id until whoever copied it says the identity changed.

use core::sync::atomic::{AtomicU32, Ordering};

/// The kept id; 0: not asked yet.
static KEPT: AtomicU32 = AtomicU32::new(0);

/// The kept id, asking `ask` once. An id of 0 is not kept.
pub fn cached(ask: impl FnOnce() -> u32) -> u32 {
    let id = KEPT.load(Ordering::Relaxed);
    if id != 0 {
        return id;
    }
    let id = ask();
    KEPT.store(id, Ordering::Relaxed);
    id
}

/// This process is another one now: the next [`cached`] asks again.
pub fn changed() {
    KEPT.store(0, Ordering::Relaxed);
}
