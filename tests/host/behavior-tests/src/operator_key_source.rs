// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The loose `/fat/OPERATOR.PUB` is unsigned: anyone who can write the FAT could install a key and release a latched e-stop.

use super::estop::{operator_authority_provisioned, operator_key_fp, operator_key_pin_seed, operator_key_source, test_reset_operator_authority, KeyPin, OperatorKeySource};
use super::operator_key::{provision, Barred, Provision, VolumeKey, RELEASE_CAUSE_UNSIGNED_KEY};

/// Any 32 bytes but zeros are a key to these functions: no signature is checked here.
const SIGNED: [u8; 32] = [0x51; 32];
const LOOSE: [u8; 32] = [0x4C; 32];
const NONE: [u8; 32] = [0; 32];

/// The recorder inactive, no key, no pin.
fn fresh() -> super::flight_recorder::RecorderGuard {
    let g = super::flight_recorder::begin(0);
    test_reset_operator_authority();
    g
}

fn pinned(key: &[u8; 32]) -> super::logger::OperatorPin {
    super::logger::OperatorPin { fp: operator_key_fp(key), sequence: 0 }
}

fn unasked() -> VolumeKey {
    panic!("the volume's key was asked for")
}

#[test]
fn a_signed_key_wins_in_every_build() {
    assert_eq!(operator_key_source(true, false), OperatorKeySource::SignedTopology);
    assert_eq!(operator_key_source(true, true), OperatorKeySource::SignedTopology);
}

#[test]
fn a_release_build_never_reads_the_unsigned_fat_key() {
    assert_eq!(operator_key_source(false, false), OperatorKeySource::None);
}

#[test]
fn a_dev_build_without_a_signed_key_may_read_the_fat_key() {
    assert_eq!(operator_key_source(false, true), OperatorKeySource::UnsignedFatDevOnly);
}

#[test]
fn signed_key_is_provisioned() {
    for dev in [false, true] {
        let _g = fresh();
        assert_eq!(provision(&SIGNED, dev, false, unasked), Provision::Signed(KeyPin::Installed));
        assert!(operator_authority_provisioned());
        test_reset_operator_authority();
    }
}

/// **Canary.** `operator-unsigned-key-canary`: the volume is asked and its key would release the stop.
#[test]
fn release_build_never_asks_volume() {
    let _g = fresh();
    assert_eq!(provision(&NONE, false, false, unasked), Provision::Nothing);
    assert!(!operator_authority_provisioned());
}

/// **Canary.** `operator-unsigned-key-silent-canary`: the key is taken and nothing says so.
#[test]
fn unsigned_key_leaves_a_record() {
    let _g = fresh();
    let before = azos_decision::total();
    assert_eq!(provision(&NONE, true, false, || VolumeKey::Key(LOOSE)), Provision::Unsigned);
    assert!(operator_authority_provisioned());
    assert_eq!(azos_decision::total(), before + 1, "one record");
    let r = azos_decision::get(before + 1).expect("the record");
    assert_eq!((r.rule, r.verdict), (azos_decision::Rule::EstopRelease as u8, azos_decision::Verdict::Admit as u8));
    let fp = u64::from_le_bytes(operator_key_fp(&LOOSE)[..8].try_into().unwrap());
    assert_eq!(r.n, [RELEASE_CAUSE_UNSIGNED_KEY, fp, 0]);
    test_reset_operator_authority();
}

#[test]
fn bad_volume_key_provisions_nothing() {
    for (held, want) in [
        (VolumeKey::Absent, Provision::NoVolumeKey),
        (VolumeKey::Malformed, Provision::BadVolumeKey),
        (VolumeKey::Key(NONE), Provision::BadVolumeKey),
    ] {
        let _g = fresh();
        let before = azos_decision::total();
        assert_eq!(provision(&NONE, true, false, || held), want);
        assert!(!operator_authority_provisioned());
        assert_eq!(azos_decision::total(), before, "no key, no record of one");
    }
}

/// **A spoiled signature does not make the volume's writer the operator.** A robot that pinned a signed key, or whose volume carries a
/// signed topology this boot refused, does not read the volume's key, even one equal to the pinned; it says so on the record.
///
/// **Canary.** `operator-volume-key-unbarred-canary`: the volume is asked in both cases.
#[test]
fn spoiled_topology_bars_volume_key() {
    for (pin, refused, why) in [
        (Some(pinned(&SIGNED)), true, Barred::Pinned),
        (Some(pinned(&SIGNED)), false, Barred::Pinned),
        (Some(pinned(&LOOSE)), false, Barred::Pinned),
        (None, true, Barred::SetRefused),
    ] {
        let _g = fresh();
        operator_key_pin_seed(pin);
        let before = azos_decision::total();
        assert_eq!(provision(&NONE, true, refused, unasked), Provision::Barred(why));
        assert!(!operator_authority_provisioned());
        assert_eq!(azos_decision::total(), before + 1, "one record");
        let r = azos_decision::get(before + 1).expect("the record");
        assert_eq!((r.rule, r.verdict), (azos_decision::Rule::EstopRelease as u8, azos_decision::Verdict::Refuse as u8));
        assert_eq!(r.n, [RELEASE_CAUSE_UNSIGNED_KEY, 0, why as u64]);
        test_reset_operator_authority();
    }
}

/// The signed key itself is not barred: a pin of it is the ordinary boot.
#[test]
fn pinned_signed_key_still_installs() {
    let _g = fresh();
    operator_key_pin_seed(Some(pinned(&SIGNED)));
    assert_eq!(provision(&SIGNED, true, false, unasked), Provision::Signed(KeyPin::Installed));
    test_reset_operator_authority();
}
