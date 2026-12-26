// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Second home for the anti-rollback floor (Kconfig `OTA_FLOOR_TPM_NV`). `BootMeta::min_sec_epoch` sits on the FAT volume, so anyone who can rewrite the card can roll it back. A TPM NV index holds the same number where the volume cannot reach. The floor in force is the higher of the two ([`lift`]).
//! The backend is read once, at [`install`], and raised only from boot confirmation ([`commit`]), and only when the new value is higher. A failed raise is counted and tried again next time. BOOTMETA holds the floor until then. The backend reads before it writes and reads the floor back after (`azos_tpm::salted::Sealed::floor_raise`).
//! No backend (no TPM, no loader measurement in the bound PCRs, or provisioning failed) leaves BOOTMETA as the only floor. [`commit`] is given the epoch the running slot was verified with at boot, never the volume's `min_sec_epoch`, so a forged floor cannot be ratcheted into a TPM index that only goes up.
//! No I/O of its own. `tests/host/ota-tests` includes this file.

use core::sync::atomic::{AtomicU32, AtomicU8, Ordering};

pub struct Backend {
    /// Raise the stored floor to `to` if that is higher than what it holds. The floor in force afterwards, `None` when the hardware failed.
    pub raise: fn(to: u32) -> Option<u32>,
}

azos_common::ro_hook! {
    static BACKEND: &'static Backend;
}
/// The floor the backend is known to hold.
static KNOWN: AtomicU32 = AtomicU32::new(0);
static RAISE_FAILURES: AtomicU32 = AtomicU32::new(0);

/// Install `backend`. `current` is what the caller just read, so a backend that cannot be read is never installed. Once, at boot.
pub fn install(backend: &'static Backend, current: u32) {
    KNOWN.store(current, Ordering::Release);
    BACKEND.set(backend);
}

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

/// What a boot does when hardware its floors count on is lost (Kconfig `TPM_ABSENT`, `OTA_FLOOR_UNREADABLE`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum OnLoss {
    GoOn,
    Record,
    /// No update but the one a person at the machine says yes to ([`person_agrees_to`]).
    AskPerson,
    RefuseUpdates,
    Halt,
}

const ASKS: u8 = OnLoss::AskPerson.bit();
const REFUSES: u8 = OnLoss::RefuseUpdates.bit();
const HALTS: u8 = OnLoss::Halt.bit();

/// The answers this boot applied, a bit each.
static IN_FORCE: AtomicU8 = AtomicU8::new(0);

impl OnLoss {
    const fn bit(self) -> u8 {
        1 << self as u8
    }

    /// With no TPM. `floor`: the answer to an unreadable floor, if the TPM keeps one. Taking it out never costs less.
    #[must_use]
    pub fn without_tpm(self, floor: Option<OnLoss>) -> OnLoss {
        floor.map_or(self, |f| f.max(self))
    }

    /// Put it in force for this boot. `true` when the loss is to be recorded.
    #[must_use]
    pub fn apply(self) -> bool {
        IN_FORCE.fetch_or(self.bit(), Ordering::AcqRel);
        if self == OnLoss::AskPerson {
            AGREED[0].store(0, Ordering::Release);
        }
        self != OnLoss::GoOn
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum Kind {
    Kernel = 1,
    System,
    KeyRecord,
}

/// An update whose signature was verified, by numbers the signature covers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Update {
    pub kind: Kind,
    /// What the person is shown: the firmware version, or the record's number in its chain.
    pub version: u32,
    pub id: u64,
}

impl Update {
    #[must_use]
    pub fn system(version: u32, id: u64) -> Self {
        Update { kind: Kind::System, version, id }
    }

    #[must_use]
    pub fn kernel(version: u32, size: u32, crc: u32) -> Self {
        Update { kind: Kind::Kernel, version, id: u64::from(size) << 32 | u64::from(crc) }
    }

    fn words(&self) -> [u32; 4] {
        [self.kind as u32, self.version, (self.id >> 32) as u32, self.id as u32]
    }
}

/// The update a person said yes to, as [`Update::words`]. The first word is 0 with none.
static AGREED: [AtomicU32; 4] = [const { AtomicU32::new(0) }; 4];

/// No system update, kernel image or key record is taken now, but for one that a person agreed to.
#[must_use]
pub fn updates_refused() -> bool {
    IN_FORCE.load(Ordering::Acquire) & (ASKS | REFUSES | HALTS) != 0
}

/// No update is taken in this boot, whatever a person says: there is no use in receiving one.
#[must_use]
pub fn takes_none() -> bool {
    updates_refused() && !waits_for_person()
}

/// Updates are refused, and a person at the machine may allow one.
#[must_use]
pub fn waits_for_person() -> bool {
    IN_FORCE.load(Ordering::Acquire) & (ASKS | REFUSES | HALTS) == ASKS
}

azos_common::ro_hook! {
    /// Puts the question before whoever is at the machine. It does not wait for the answer.
    static ASK: fn(&Update);
}

pub fn set_ask(ask: fn(&Update)) {
    ASK.set(ask);
}

fn agreed(update: &Update) -> bool {
    let words = update.words();
    waits_for_person() && AGREED.iter().zip(words).all(|(a, w)| a.load(Ordering::Acquire) == w)
}

/// It asks nobody.
#[must_use]
pub fn refuses(update: &Update) -> bool {
    updates_refused() && !agreed(update)
}

/// [`refuses`], and asks where a person may allow it. Only for a verified signature, or anybody could ask. No lock held.
#[must_use]
pub fn refuses_update(update: &Update) -> bool {
    let refused = refuses(update);
    if refused && waits_for_person() {
        if let Some(ask) = ASK.get() {
            ask(update);
        }
    }
    refused
}

/// The yes holds until `update` is [`taken`] and ends the one before it. `false`, and nothing changes, as in [`put_back`].
pub fn person_agrees_to(update: &Update) -> bool {
    if !waits_for_person() {
        return false;
    }
    let [kind, rest @ ..] = update.words();
    AGREED[0].store(0, Ordering::Release);
    for (a, w) in AGREED[1..].iter().zip(rest) {
        a.store(w, Ordering::Release);
    }
    AGREED[0].store(kind, Ordering::Release);
    true
}

/// Every floor is in the hardware again, after a person's yes. `false`, and nothing changes, where that is not theirs to give.
pub fn put_back() -> bool {
    waits_for_person() && IN_FORCE.fetch_and(!ASKS, Ordering::AcqRel) & ASKS != 0
}

/// `update` is installed: the yes to it is used up.
pub fn taken(update: &Update) {
    if agreed(update) {
        AGREED[0].store(0, Ordering::Release);
    }
}

/// This start ends for its floor, unless it is recovery's.
#[must_use]
pub fn halts() -> bool {
    IN_FORCE.load(Ordering::Acquire) & HALTS != 0
}

/// Does the start end here? Asked once. Recovery starts, for the repair, and takes an update only after a person's yes.
#[must_use]
pub fn ends_boot(recovery: bool) -> bool {
    let halts = halts();
    if halts && recovery {
        IN_FORCE.fetch_or(ASKS, Ordering::AcqRel);
        IN_FORCE.fetch_and(!HALTS, Ordering::AcqRel);
    }
    halts && !recovery
}

#[cfg(not(target_os = "none"))]
pub fn allow_updates_for_test() {
    IN_FORCE.store(0, Ordering::Release);
    AGREED[0].store(0, Ordering::Release);
}

#[must_use]
pub fn raise_failures() -> u32 {
    RAISE_FAILURES.load(Ordering::Relaxed)
}
