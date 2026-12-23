// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The key set's floors in a second home beside BOOTMETA's (Kconfig `OTA_FLOOR_TPM_NV` with `KEY_ROTATION`), as
//! [`crate::floor`] keeps the epoch floor. No I/O of its own; `tests/host/ota-tests` includes this file.

use core::sync::atomic::{AtomicU32, Ordering};

/// Update key epoch, module key epoch, record sequence.
pub type KeyFloors = [u32; 3];

pub struct KeyBackend {
    /// Raise floor `i` to `to` if that is higher; the value in force afterwards, `None` when the hardware failed.
    pub raise: fn(i: usize, to: u32) -> Option<u32>,
    /// The highest value the backend can hold.
    pub max: u32,
}

azos_common::ro_hook! {
    static KEY_BACKEND: &'static KeyBackend;
}
static KEYS_KNOWN: [AtomicU32; 3] = [const { AtomicU32::new(0) }; 3];

/// A hardware backend holds the key set's floors; otherwise BOOTMETA alone does.
#[must_use]
pub fn keys_active() -> bool {
    KEY_BACKEND.is_set()
}

/// Install the key floors' backend; `current` is what the caller just read from it. Once, at boot.
pub fn install_keys(backend: &'static KeyBackend, current: KeyFloors) {
    for (k, v) in KEYS_KNOWN.iter().zip(current) {
        k.store(v, Ordering::Release);
    }
    KEY_BACKEND.set(backend);
}

/// What the backend holds; zeros with no backend. A replay takes the higher of these and BOOTMETA's, so a volume
/// written back with lower floors does not lower them.
#[must_use]
pub fn keys() -> KeyFloors {
    KEYS_KNOWN.each_ref().map(|k| k.load(Ordering::Acquire))
}

/// Can the backend hold `floors`? A record that would leave them above it is refused, so a revocation never
/// rests on BOOTMETA alone.
#[must_use]
pub fn keys_fit(floors: KeyFloors) -> bool {
    KEY_BACKEND.get().is_none_or(|b| floors.iter().all(|&f| f <= b.max))
}

/// Raise the backend to `proven`: floors the chain and the backend vouch for (`trust::replay_held`), never
/// BOOTMETA's own, so a forged volume cannot ratchet a floor that only goes up.
pub fn commit_keys(proven: KeyFloors) {
    if let Some(b) = KEY_BACKEND.get() {
        for (i, (known, to)) in KEYS_KNOWN.iter().zip(proven).enumerate() {
            crate::floor::raise(known, to, |to| (b.raise)(i, to));
        }
    }
}
