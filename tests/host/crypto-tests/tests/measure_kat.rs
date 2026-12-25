// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use azos_crypto::dice::MeasureEvent;
use azos_crypto::measure::{digest_prefix, extended, log_digest, pcr_after, pcr_closed};

mod common;
use common::hex;

const EVENTS: [MeasureEvent; 3] = [
    MeasureEvent { stage: 1, digest: [0xa0; 32], how: 2 },
    MeasureEvent { stage: 2, digest: [0xb0; 32], how: 0 },
    MeasureEvent { stage: 3, digest: [0xc1; 32], how: 1 },
];

// Python reference (hashlib.sha256):
// h = sha256(b"azos-dice log v1"); per event: h.update(bytes([stage]) + digest + struct.pack("<Q", how))
// extended = digest if stage == 1 and how == 2 else sha256(digest)
// pcr = sha256(bytes(32) + extended)
const LOG: &str = "31f434a4a2c966f6d38654b30cb4499898226ff8041a776f3f1fcaf4c2322add";
const EXTENDED: [&str; 3] = [
    "a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0",
    "a8ce11a1a4bb9bcba783d9ab4791defe480b0fdbfb256ac88fd80abd21992177",
    "56d2617ec4deb8c5b71b3549b853c844e5ea57a8a8780711e0322a1cc84825e2",
];
const PCR: [&str; 3] = [
    "043092ee46f38e800b6fd7d97a9a46e0a76a3fa4f7ad0dd6439a240d0040bb41",
    "95366c411f9152c1f3fc4c307a1f50ded131194c51859df8304a502099efd2da",
    "e6f319593e3a3b072a91bc1c7b6777b3bf264d1fe6cb8e37c99f5279b816cf20",
];

/// `PCR`, each extended with SHA-256 of the four zero bytes of the TCG separator (Python hashlib).
const CLOSED: [&str; 3] = [
    "39b3caa1018e35f6b49891a50617892f7f6391add7fbdc307ef84dbb7516997e",
    "8bf3faf440ed863002adc2088927efc83d588f606efb51aabbae5ffcc858b4b5",
    "27770a035bf37fd7d9993ea87faf43d42a2c27e8bd55582fff6b6e2c67cdbbb4",
];

#[test]
fn log_digest_matches_the_reference() {
    assert_eq!(hex(&log_digest(&EVENTS)), LOG);
    assert_eq!(digest_prefix(&log_digest(&EVENTS)), 0x31f4_34a4_a2c9_66f6);
}

#[test]
fn extended_and_pcr_match_reference() {
    for (i, e) in EVENTS.iter().enumerate() {
        assert_eq!(hex(&extended(e)), EXTENDED[i], "stage {}", e.stage);
        assert_eq!(hex(&pcr_after(&extended(e))), PCR[i], "stage {}", e.stage);
        assert_eq!(hex(&pcr_closed(&pcr_after(&extended(e)))), CLOSED[i], "stage {}", e.stage);
    }
}

#[test]
fn image_id_skips_the_hash() {
    let image = MeasureEvent { stage: 1, digest: [7; 32], how: 2 };
    assert_eq!(extended(&image), image.digest);
    assert_ne!(extended(&MeasureEvent { how: 0, ..image }), image.digest);
    assert_ne!(extended(&MeasureEvent { stage: 2, ..image }), image.digest);
}

#[test]
fn digest_follows_order_and_method() {
    let swapped = [EVENTS[1], EVENTS[0], EVENTS[2]];
    let other_how = [MeasureEvent { how: 0, ..EVENTS[0] }, EVENTS[1], EVENTS[2]];
    assert_ne!(log_digest(&swapped), log_digest(&EVENTS));
    assert_ne!(log_digest(&other_how), log_digest(&EVENTS));
    assert_ne!(log_digest(&EVENTS[..2]), log_digest(&EVENTS));
}
