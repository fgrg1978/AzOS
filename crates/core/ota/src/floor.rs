// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Second home for the anti-rollback floor (Kconfig `OTA_FLOOR_TPM_NV`). `BootMeta::min_sec_epoch` sits on the FAT volume, so anyone who can rewrite the card can roll it back. A TPM NV index holds the same number where the volume cannot reach. The floor in force is the higher of the two ([`lift`]).
//! The backend is read once, at [`install`], and raised only from boot confirmation ([`commit`]), and only when the new value is higher. A failed raise is counted and tried again next time. BOOTMETA holds the floor until then. The backend reads before it writes and reads the floor back after (`azos_tpm::salted::Sealed::floor_raise`).
//! No backend (no TPM, no loader measurement in the bound PCRs, or provisioning failed) leaves BOOTMETA as the only floor. [`commit`] is given the epoch the running slot was verified with at boot, never the volume's `min_sec_epoch`, so a forged floor cannot be ratcheted into a TPM index that only goes up.
//! No I/O of its own. `tests/host/ota-tests` includes this file.

use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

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

/// What a boot does when hardware its floors count on is not there: no TPM (Kconfig `TPM_ABSENT`), or a floor index that
/// cannot be read (`OTA_FLOOR_UNREADABLE`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum OnLoss {
    GoOn,
    Record,
    RefuseUpdates,
}

static UPDATES_REFUSED: AtomicBool = AtomicBool::new(false);

impl OnLoss {
    /// What a machine with no TPM does. `floor`: the answer to a floor that cannot be read, where the image keeps one in the
    /// TPM. A TPM taken out never costs less than one that is broken.
    #[must_use]
    pub fn without_tpm(self, floor: Option<OnLoss>) -> OnLoss {
        floor.map_or(self, |f| f.max(self))
    }

    /// Put it in force for this boot. `true` when the loss is to be recorded.
    #[must_use]
    pub fn apply(self) -> bool {
        if self == OnLoss::RefuseUpdates {
            UPDATES_REFUSED.store(true, Ordering::Release);
        }
        self != OnLoss::GoOn
    }
}

/// No system update, kernel image or key record is taken this boot ([`OnLoss::RefuseUpdates`]).
#[must_use]
pub fn updates_refused() -> bool {
    UPDATES_REFUSED.load(Ordering::Acquire)
}

#[cfg(not(target_os = "none"))]
pub fn allow_updates_for_test() {
    UPDATES_REFUSED.store(false, Ordering::Release);
}

/// Raises that failed since boot.
#[must_use]
pub fn raise_failures() -> u32 {
    RAISE_FAILURES.load(Ordering::Relaxed)
}
