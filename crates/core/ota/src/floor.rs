// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Second home for the anti-rollback floor (Kconfig `OTA_FLOOR_TPM_NV`). `BootMeta::min_sec_epoch` sits on the FAT volume, so anyone who can rewrite the card can roll it back. A TPM NV index holds the same number where the volume cannot reach. The floor in force is the higher of the two ([`lift`]).
//! The backend is read once, at [`install`], and raised only from boot confirmation ([`commit`]), and only when the new value is higher. A failed raise is counted and tried again next time. BOOTMETA holds the floor until then. The backend reads before it writes (`azos_tpm::tpm::Tpm::floor_raise`).
//! No backend (no TPM, or provisioning failed) leaves BOOTMETA as the only floor. [`commit`] is given the epoch the running slot was verified with at boot, never the volume's `min_sec_epoch`, so a forged floor cannot be ratcheted into a TPM index that only goes up.
//! No I/O of its own. `tests/host/ota-tests` includes this file.

use core::sync::atomic::{AtomicU32, Ordering};

/// A second home for the floor.
pub struct Backend {
    /// Raise the stored floor to `to` if that is higher than what it holds. The floor in force afterwards, `None` when the hardware failed.
    pub raise: fn(to: u32) -> Option<u32>,
}

azos_common::ro_hook! {
    static BACKEND: &'static Backend;
}
/// The floor the backend is known to hold.
static KNOWN: AtomicU32 = AtomicU32::new(0);
/// Raises the backend refused or could not do.
static RAISE_FAILURES: AtomicU32 = AtomicU32::new(0);

/// Password of the floor's NV index (`index` is its number). The index is a bit field the TPM only lets grow, so this value can raise the floor and cannot lower it.
/// Derived from public inputs. It keeps out software that does not know the scheme. It does not stop someone who has read this file. The driver's policy is empty, so it is not bound to PCRs.
#[must_use]
pub fn nv_auth(index: u32) -> [u8; 32] {
    const TAG: &[u8; 17] = b"azos/ota-floor/v1";
    let mut m = [0u8; 21];
    m[..17].copy_from_slice(TAG);
    m[17..].copy_from_slice(&index.to_be_bytes());
    azos_crypto::sha256::sha256(&m)
}

/// Install `backend`. `current` is what the caller just read, so a backend that cannot be read is never installed. Once, at boot.
pub fn install(backend: &'static Backend, current: u32) {
    KNOWN.store(current, Ordering::Release);
    BACKEND.set(backend);
}

/// A backend was installed this boot.
#[must_use]
pub fn active() -> bool {
    BACKEND.is_set()
}

// REQ-014
/// The floor in force: BOOTMETA's `stored`, or the backend's if that is higher.
#[must_use]
pub fn lift(stored: u32) -> u32 {
    if active() { stored.max(KNOWN.load(Ordering::Acquire)) } else { stored }
}

// REQ-014
/// Floor a consumer may trust, or `None` when nothing raises it. `stored` is BOOTMETA's value, lifted when `raised` (the A/B slots, the only caller of [`commit`]).
/// A floor nobody raises is not a floor. The volume says whatever was written, and an unraised backend stays where it was provisioned, so an older signed blob would pass.
#[must_use]
pub fn trusted(stored: u32, raised: bool) -> Option<u32> {
    raised.then(|| lift(stored))
}

// REQ-014
/// Raise the backend to `floor`, the epoch the slot just confirmed was verified with at boot (never the volume's `min_sec_epoch`). Hardware is not asked for a value at or below the known floor.
pub fn commit(floor: u32) {
    if let Some(b) = BACKEND.get() {
        raise(&KNOWN, floor, b.raise);
    }
}

/// Ask `hw` for `to` when it is above `known`; a failure is counted in [`raise_failures`].
pub(crate) fn raise(known: &AtomicU32, to: u32, hw: impl FnOnce(u32) -> Option<u32>) {
    if to <= known.load(Ordering::Acquire) {
        return;
    }
    match hw(to) {
        Some(now) => {
            known.fetch_max(now, Ordering::AcqRel);
        }
        None => {
            RAISE_FAILURES.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// Raises that failed since boot.
#[must_use]
pub fn raise_failures() -> u32 {
    RAISE_FAILURES.load(Ordering::Relaxed)
}
