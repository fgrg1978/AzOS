// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The change of the key that releases the emergency stop. The robot obeys the key it pinned; the signed topology may name another one
//! only with a change the pinned key signed or, when that key is lost, one the topology key answers for. The new key signs it too.
//!
//! 1. [`choose`], at boot: compares the two records of the pin (the flight recorder's and the one beside the topology floor), judges the
//!    change and names the key to install. For an accepted change that is still the old key.
//! 2. [`confirm`], once the boot is confirmed: stores the new pin, then installs the new key. A trial slot that fails leaves the pin the
//!    slot before it knows.
//!
//! At every moment one of the two keys releases the stop. Every change and every refusal leaves a receipt.

use azos_crypto::key_handover::{Proof, Rotation};
use azos_decision::Verdict;
use azos_sync::SpinLock;

use crate::estop::{operator_key_fp, operator_key_pin, operator_key_pin_seed, operator_key_replace, release_device_id};
use crate::logger::OperatorPin;

/// `Rule::EstopRelease` cause: the robot obeys another key. Admitted; the subject says who answered ([`By`]), the two numbers are the
/// leading words of the old and the new fingerprint.
pub const RELEASE_CAUSE_KEY_ROTATED: u64 = 9;
/// `Rule::EstopRelease` cause: a change of key was refused. The numbers are the [`Refused`] reason and the leading word of the offered
/// key's fingerprint.
pub const RELEASE_CAUSE_ROTATION_REFUSED: u64 = 10;

/// Who answered for a change of key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum By {
    /// The old key signed it.
    OldKey = 1,
    /// The old key is lost and the topology key signed the file that says so.
    TopologyKey = 2,
    /// An earlier boot stored it and was cut before it could say so.
    EarlierBoot = 3,
}

/// Why a change of key did not happen.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u64)]
pub enum Refused {
    /// It does not start from the key this robot obeys.
    OtherPrevious = 1,
    /// Its sequence is not above the last one: an old change played again.
    Replayed = 2,
    /// The signatures name a device, and this one has no record of its id.
    NoDevice = 3,
    /// The old key did not sign this change for this device.
    BadHandover = 4,
    /// The new key did not sign this change for this device: nobody has shown to hold it.
    NotAccepted = 5,
    /// The new pin could not be stored. The old key stays; a later boot tries again.
    NotStored = 6,
    /// The record beside the floor is damaged and the recorder has no pin: nobody knows whom this robot obeys.
    RecordDamaged = 7,
    /// The two records name different keys for one sequence.
    RecordsDisagree = 8,
}

/// What the record beside the topology floor says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stored {
    /// Never written, or this machine has no such store.
    Absent,
    Damaged,
    Pin(OperatorPin),
}

/// The key to install at boot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Choice {
    /// The key the topology names, by the ordinary rules of `operator_key::provision`.
    Topology,
    /// The old key: the change is accepted and takes effect at [`confirm`].
    Until([u8; 32]),
    /// The old key: the change is refused, recorded.
    Kept([u8; 32], Refused),
    /// No key, recorded. Every release is refused.
    Nobody(Refused),
}

/// What [`confirm`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Confirmed {
    /// No signed key was installed.
    Nothing,
    /// The key did not change. False: its record beside the floor could not be written.
    Same(bool),
    /// The new key releases the stop from now on, and the old one no longer does.
    Changed(By),
    /// The new pin could not be stored: the old key stays, recorded.
    NotStored,
}

#[derive(Clone, Copy)]
struct Pending {
    key: [u8; 32],
    pin: OperatorPin,
    change: Option<By>,
}

static PENDING: SpinLock<Option<Pending>> = SpinLock::new(None);

fn word(fp: &[u8; crate::logger::OPERATOR_KEY_FP_BYTES]) -> u64 {
    u64::from_le_bytes([fp[0], fp[1], fp[2], fp[3], fp[4], fp[5], fp[6], fp[7]])
}

fn receipt(verdict: Verdict, by: u32, n: [u64; 3]) {
    azos_decision::record_receipt(azos_decision::Rule::EstopRelease, verdict, by, n);
}

fn refuse(why: Refused, offered: &OperatorPin) -> Refused {
    receipt(Verdict::Refuse, 0, [RELEASE_CAUSE_ROTATION_REFUSED, why as u64, word(&offered.fp)]);
    why
}

/// The newer of the two records.
fn newest(stored: Stored, logged: Option<OperatorPin>) -> Result<Option<OperatorPin>, Refused> {
    match (stored, logged) {
        (Stored::Damaged, None) => Err(Refused::RecordDamaged),
        (Stored::Damaged | Stored::Absent, l) => Ok(l),
        (Stored::Pin(s), Some(l)) if s.sequence == l.sequence && s.fp != l.fp => Err(Refused::RecordsDisagree),
        (Stored::Pin(s), Some(l)) if l.sequence > s.sequence => Ok(Some(l)),
        (Stored::Pin(s), _) => Ok(Some(s)),
    }
}

fn judge(pin: &OperatorPin, new: &[u8; 32], r: &Rotation) -> Result<By, Refused> {
    if operator_key_fp(&r.previous) != pin.fp {
        return Err(Refused::OtherPrevious);
    }
    // **Canary** `operator-handover-replay-canary`: the sequence is not compared.
    if r.sequence <= pin.sequence && !cfg!(feature = "operator-handover-replay-canary") {
        return Err(Refused::Replayed);
    }
    let device = release_device_id().ok_or(Refused::NoDevice)?;
    // **Canary** `operator-key-unaccepted-canary`: a key nobody holds is installed.
    if !r.accepted_by(&device, new) && !cfg!(feature = "operator-key-unaccepted-canary") {
        return Err(Refused::NotAccepted);
    }
    if r.proof == Proof::Lost {
        return Ok(By::TopologyKey);
    }
    // **Canary** `operator-handover-unsigned-canary`: the topology's word is enough for a handover.
    if r.handed_over(&device, new) || cfg!(feature = "operator-handover-unsigned-canary") {
        Ok(By::OldKey)
    } else {
        Err(Refused::BadHandover)
    }
}

/// Whether the holder of `new` signed this number for this device.
fn accepted(new: &[u8; 32], r: &Rotation) -> Result<(), Refused> {
    // **Canary** `operator-sequence-unsigned-canary`: the topology alone raises the number.
    if cfg!(feature = "operator-sequence-unsigned-canary") {
        return Ok(());
    }
    let device = release_device_id().ok_or(Refused::NoDevice)?;
    r.accepted_by(&device, new).then_some(()).ok_or(Refused::NotAccepted)
}

/// Which key the boot installs. `signed` is the topology's `[operator]` key, all zeros when it has none; `rotation` the change it declares,
/// given only when the topology key signed the installed topology. After the recorder's replay seeded its pin, before `provision`.
pub fn choose(stored: Stored, signed: &[u8; 32], rotation: Option<&Rotation>) -> Choice {
    let logged = operator_key_pin();
    let offered = OperatorPin { fp: operator_key_fp(signed), sequence: rotation.map_or(0, |r| r.sequence) };
    let pin = match newest(stored, logged) {
        Ok(p) => p,
        Err(why) => return Choice::Nobody(refuse(why, &offered)),
    };
    operator_key_pin_seed(pin);
    if let (Some(p), Some(l)) = (pin, logged) {
        if p.fp != l.fp {
            receipt(Verdict::Admit, By::EarlierBoot as u32, [RELEASE_CAUSE_KEY_ROTATED, word(&l.fp), word(&p.fp)]);
        }
    }
    if signed.iter().all(|&b| b == 0) {
        return Choice::Topology;
    }
    let mut next = Pending { key: *signed, pin: offered, change: None };
    let choice = match (pin, rotation) {
        (Some(p), Some(r)) if p.fp != offered.fp => match judge(&p, signed, r) {
            Ok(by) => {
                next.change = Some(by);
                Choice::Until(r.previous)
            }
            Err(why) => {
                refuse(why, &offered);
                return if why == Refused::OtherPrevious { Choice::Nobody(why) } else { Choice::Kept(r.previous, why) };
            }
        },
        // `provision` refuses and records it.
        (Some(p), None) if p.fp != offered.fp => return Choice::Topology,
        (p, r) => {
            next.pin.sequence = p.map_or(0, |p| p.sequence);
            // The key stays, so nothing judges the change; its number counts only with the word of the key's holder. Without it, a topology
            // that names the highest number would end every later change.
            if let Some(r) = r.filter(|r| r.sequence > next.pin.sequence) {
                match accepted(signed, r) {
                    Ok(()) => next.pin.sequence = r.sequence,
                    Err(why) => { refuse(why, &offered); }
                }
            }
            Choice::Topology
        }
    };
    *PENDING.lock() = Some(next);
    choice
}

/// The boot is confirmed. `store` writes the pin beside the topology floor, in both copies, and says whether it is there.
pub fn confirm(store: impl FnOnce(&OperatorPin) -> bool) -> Confirmed {
    let Some(p) = PENDING.lock().take() else { return Confirmed::Nothing };
    let held = operator_key_pin();
    let Some(by) = p.change else {
        // Without a recorder the key is installed unpinned, and stays so.
        if held.is_none_or(|h| h.fp != p.pin.fp) {
            return Confirmed::Nothing;
        }
        let kept = store(&p.pin);
        if kept && held != Some(p.pin) {
            operator_key_pin_seed(Some(p.pin));
            log(&p.pin);
        }
        return Confirmed::Same(kept);
    };
    // **Canary** `operator-rotation-unstored-canary`: the new key is installed whatever became of its record.
    if !store(&p.pin) && !cfg!(feature = "operator-rotation-unstored-canary") {
        refuse(Refused::NotStored, &p.pin);
        return Confirmed::NotStored;
    }
    log(&p.pin);
    operator_key_replace(&p.key, p.pin);
    receipt(Verdict::Admit, by as u32, [RELEASE_CAUSE_KEY_ROTATED, held.map_or(0, |h| word(&h.fp)), word(&p.pin.fp)]);
    Confirmed::Changed(by)
}

/// The recorder's copy. The stored one already counts, so a refused write is made good by the next boot.
fn log(pin: &OperatorPin) {
    if crate::logger::logger_active() {
        crate::logger::logger_carry_key_pin(pin);
        // security-result: the stored copy already counts, and the next boot writes this one again.
        let _ = crate::logger::log_operator_key_pin_durable(pin);
    }
}

/// Test-only: forget what [`choose`] left for [`confirm`].
#[cfg(test)]
pub fn test_reset() {
    *PENDING.lock() = None;
}
