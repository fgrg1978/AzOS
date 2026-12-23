// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Which key may release the emergency stop this boot. The kernel calls [`provision`] with the installed topology's key; the volume's
//! unsigned key is read only when a development build has no signed one and nothing says it should have, and leaves a record.

use crate::estop::{
    operator_authority_init, operator_key_fp, operator_key_pin_install, operator_key_pinned, operator_key_source, KeyPin,
    OperatorKeySource,
};

/// `Rule::EstopRelease` cause: the volume's unsigned key. Admitted: it may release the stop this boot, and the second number is the leading
/// word of its fingerprint. Refused: it was not read, and the third number is the [`Barred`] reason. The causes before it are in `estop.rs`.
pub const RELEASE_CAUSE_UNSIGNED_KEY: u64 = 8;

/// What `/fat/OPERATOR.PUB` held.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VolumeKey {
    /// No such file.
    Absent,
    /// Not 32 bytes.
    Malformed,
    Key([u8; 32]),
}

/// Why a development build with no signed key does not read the volume's: whoever writes the volume can spoil the signed topology, and
/// must not become the operator by it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u64)]
pub enum Barred {
    /// This robot pinned a signed key in an earlier boot.
    Pinned = 1,
    /// The volume carries a signed topology and this boot refused it.
    SetRefused = 2,
}

/// The release authority after [`provision`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Provision {
    /// The topology's signed key, and what the pin of earlier boots said of it.
    Signed(KeyPin),
    /// Development build: the volume's unsigned key, recorded.
    Unsigned,
    /// Development build: the volume's key is not read, recorded. Every release is refused.
    Barred(Barred),
    /// Development build: the volume's file is no key. Every release is refused.
    BadVolumeKey,
    /// Development build: neither the topology nor the volume has a key. Every release is refused.
    NoVolumeKey,
    /// No signed key, and the build takes no other. Every release is refused.
    Nothing,
}

/// Install the one key that may release the stop. `signed` is the installed topology's `[operator]` key, all zeros when it declares none.
/// `set_refused`: the volume's signed topology did not verify or was not admitted, so the installed one is the fallback.
/// `volume_key` is asked only when its answer may be used.
pub fn provision(signed: &[u8; 32], dev_build: bool, set_refused: bool, volume_key: impl FnOnce() -> VolumeKey) -> Provision {
    let has_signed = signed.iter().any(|&b| b != 0);
    // **Canary** `operator-unsigned-key-canary`: every build takes the volume's key.
    match operator_key_source(has_signed, dev_build || cfg!(feature = "operator-unsigned-key-canary")) {
        OperatorKeySource::SignedTopology => Provision::Signed(operator_key_pin_install(signed)),
        OperatorKeySource::None => Provision::Nothing,
        OperatorKeySource::UnsignedFatDevOnly => {
            if let Some(why) = barred(set_refused) {
                receipt(azos_decision::Verdict::Refuse, [RELEASE_CAUSE_UNSIGNED_KEY, 0, why as u64]);
                return Provision::Barred(why);
            }
            match volume_key() {
                VolumeKey::Absent => Provision::NoVolumeKey,
                VolumeKey::Key(k) if operator_authority_init(&k) => {
                    record_unsigned(&k);
                    Provision::Unsigned
                }
                VolumeKey::Key(_) | VolumeKey::Malformed => Provision::BadVolumeKey,
            }
        }
    }
}

fn barred(set_refused: bool) -> Option<Barred> {
    // **Canary** `operator-volume-key-unbarred-canary`: a spoiled signature is enough to use the volume's key.
    if cfg!(feature = "operator-volume-key-unbarred-canary") {
        return None;
    }
    if operator_key_pinned() {
        return Some(Barred::Pinned);
    }
    set_refused.then_some(Barred::SetRefused)
}

fn receipt(verdict: azos_decision::Verdict, n: [u64; 3]) {
    azos_decision::record_receipt(azos_decision::Rule::EstopRelease, verdict, 0, n);
}

fn record_unsigned(key: &[u8; 32]) {
    // **Canary** `operator-unsigned-key-silent-canary`: the unsigned key leaves no record.
    if cfg!(feature = "operator-unsigned-key-silent-canary") {
        return;
    }
    let fp = operator_key_fp(key);
    let word = u64::from_le_bytes([fp[0], fp[1], fp[2], fp[3], fp[4], fp[5], fp[6], fp[7]]);
    receipt(azos_decision::Verdict::Admit, [RELEASE_CAUSE_UNSIGNED_KEY, word, 0]);
}
