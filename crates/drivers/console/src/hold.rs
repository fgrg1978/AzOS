// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Taking the UART lock, and when a writer stops waiting for it.

use core::sync::atomic::{AtomicBool, Ordering};

/// Take `lock` if it is free. Interrupts are masked. Until it is `shared` one hart runs, so a load and a store are enough, and
/// an atomic read-modify-write may not work yet with the MMU off (aarch64).
#[inline]
pub fn take(lock: &AtomicBool, shared: bool) -> bool {
    if shared {
        return lock.compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed).is_ok();
    }
    if lock.load(Ordering::Relaxed) {
        return false;
    }
    lock.store(true, Ordering::Relaxed);
    true
}

/// Take the lock, with one `turn` after each failed try. False if it is busy and a hart has `panicked`: the holder may be the
/// code that panic interrupted, which never releases it.
#[inline]
pub fn wait(take: impl Fn() -> bool, panicked: impl Fn() -> bool, turn: impl Fn()) -> bool {
    while !take() {
        if panicked() {
            return false;
        }
        turn();
    }
    true
}
