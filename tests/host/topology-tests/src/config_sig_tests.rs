// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use azos_topology::device_record::{DeviceRecord, DEVICE_RECORD_LEN};
use azos_topology::{verify_config_sig, ConfigSigError};

const FIXTURE_PUBKEY: [u8; 32] = [
    0x21, 0x52, 0xf8, 0xd1, 0x9b, 0x79, 0x1d, 0x24, 0x45, 0x32, 0x42, 0xe1, 0x5f, 0x2e, 0xab, 0x6c,
    0xb7, 0xcf, 0xfa, 0x7b, 0x6a, 0x5e, 0xd3, 0x00, 0x97, 0x96, 0x0e, 0x06, 0x98, 0x81, 0xdb, 0x12,
];

const INI: &[u8] = b"sched_hz=42\nlink_encrypt=1\n";
const DEVICE: [u8; 16] = [
    0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
];
const SIDECAR_HEX: &str = "4b4346470100010000112233445566778899aabbccddeeff0300000000000000\
        7f4bf4d223ef284e4fe140be5feecb4123b8d0ac62f845a4b1ac79eb5fb07a39\
        8f6632c9b9e79e8eb4c84243903f1e02d30baf76acf72c177e94a059683d3604";
const RECORD_HEX: &str = "4b4445560100112233445566778899aabbccddeeff07000000000000007fd24d44";

fn hex(s: &str) -> Vec<u8> {
    let s: String = s.split_whitespace().collect();
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

/// The tool's sidecar verifies for its device and yields its counter.
#[test]
fn a_tool_signed_v2_sidecar_verifies_and_yields_its_counter() {
    let sig = hex(SIDECAR_HEX);
    assert_eq!(sig.len(), 96);
    assert_eq!(verify_config_sig(INI, &sig, &DEVICE, &FIXTURE_PUBKEY), Ok(3));
}

/// Another device's id is refused before the signature is checked, and the
/// signature is checked over OUR id: rewriting the id field in the sidecar
/// to ours does not make another device's signature verify.
#[test]
fn a_sidecar_for_another_device_is_refused() {
    let sig = hex(SIDECAR_HEX);
    let mut other = DEVICE;
    other[15] ^= 1;
    assert_eq!(verify_config_sig(INI, &sig, &other, &FIXTURE_PUBKEY), Err(ConfigSigError::WrongDevice));
    let mut forged = sig.clone();
    forged[8 + 15] ^= 1;
    assert_eq!(verify_config_sig(INI, &forged, &other, &FIXTURE_PUBKEY), Err(ConfigSigError::InvalidSignature));
}

/// The counter, the file and the signature are all covered: change any one
/// and it no longer verifies. (A replay to an OLDER counter needs a
/// signature for it; a counter field rewritten in place has none.)
#[test]
fn the_counter_the_file_and_the_signature_are_all_signed() {
    let sig = hex(SIDECAR_HEX);
    let mut c = sig.clone();
    c[24] = 2;
    assert_eq!(verify_config_sig(INI, &c, &DEVICE, &FIXTURE_PUBKEY), Err(ConfigSigError::InvalidSignature));
    let mut ini = INI.to_vec();
    ini[9] ^= 1;
    assert_eq!(verify_config_sig(&ini, &sig, &DEVICE, &FIXTURE_PUBKEY), Err(ConfigSigError::InvalidSignature));
    let mut s = sig.clone();
    s[40] ^= 1;
    assert_eq!(verify_config_sig(INI, &s, &DEVICE, &FIXTURE_PUBKEY), Err(ConfigSigError::InvalidSignature));
}

/// The v1 format (a bare 64-byte signature) is refused by its own error,
/// as are a wrong length, magic, version, padding and counter 0.
#[test]
fn v1_and_malformed_sidecars_are_refused() {
    let sig = hex(SIDECAR_HEX);
    assert_eq!(verify_config_sig(INI, &sig[32..], &DEVICE, &FIXTURE_PUBKEY), Err(ConfigSigError::BareSignature));
    assert_eq!(verify_config_sig(INI, &sig[..95], &DEVICE, &FIXTURE_PUBKEY), Err(ConfigSigError::BadFormat));
    // Magic, version, padding, the algorithm id (ML-DSA-65's, none, one
    // that is two bytes wide), the counter.
    for (at, v) in [(0usize, b'X'), (4, 2), (5, 1), (6, 2), (6, 0), (7, 1), (24, 0)] {
        let mut m = sig.clone();
        m[at] = v;
        if at == 24 {
            m[25..32].fill(0);
        }
        assert_eq!(verify_config_sig(INI, &m, &DEVICE, &FIXTURE_PUBKEY), Err(ConfigSigError::BadFormat), "byte {at}");
    }
}

/// The device record round-trips, matches the provisioning tool byte for
/// byte, and a corrupt, foreign or empty sector decodes to nothing.
#[test]
fn the_device_record_matches_the_tool_and_rejects_garbage() {
    let rec = DeviceRecord { device_id: DEVICE, floor: 7 };
    assert_eq!(rec.encode().to_vec(), hex(RECORD_HEX));
    let mut sector = [0u8; 512];
    sector[..DEVICE_RECORD_LEN].copy_from_slice(&rec.encode());
    assert_eq!(DeviceRecord::decode(&sector), Some(rec));
    assert_eq!(DeviceRecord::decode(&[0u8; 512]), None);
    let mut torn = sector;
    torn[21] ^= 1; // the floor changed without the tag
    assert_eq!(DeviceRecord::decode(&torn), None);
    let mut seed = sector;
    seed[..4].copy_from_slice(b"SEED");
    assert_eq!(DeviceRecord::decode(&seed), None);
    assert_eq!(DeviceRecord::decode(&sector[..DEVICE_RECORD_LEN - 1]), None);
}

/// **The boot counter lives beside the device record and neither disturbs
/// the other:** it round-trips, a torn or absent one reads as none, and
/// raising the floor (a rewrite of the record) keeps the count.
///
/// **Canary** (`boot-count-wipe-canary`): the record's writer clears the
/// rest of the sector and the count is gone.
#[test]
fn the_boot_counter_survives_a_rewrite_of_the_device_record() {
    use azos_topology::device_record::{boot_count_get, bump_boot_count, device_sector, BOOT_COUNT_AT};
    let blank = [0u8; 512];
    assert_eq!(boot_count_get(&blank), None);
    let s = bump_boot_count(&blank, 41);
    assert_eq!(boot_count_get(&s), Some(41));
    assert_eq!(DeviceRecord::decode(&s), None, "the record is not the counter");
    let rec = DeviceRecord { device_id: DEVICE, floor: 7 };
    let s = device_sector(&s, &rec);
    assert_eq!(DeviceRecord::decode(&s), Some(rec));
    assert_eq!(boot_count_get(&s), Some(41), "the floor was raised, the count stays");
    let s = bump_boot_count(&s, 42);
    assert_eq!(DeviceRecord::decode(&s), Some(rec), "a boot leaves the record");
    let mut torn = s;
    torn[BOOT_COUNT_AT + 4] ^= 1;
    assert_eq!(boot_count_get(&torn), None);
}

/// **A torn boot counter is not started again at 1:** the boot after one that
/// kept count 41 takes 42, a sector that never kept one takes 1, and a torn
/// count takes none.
///
/// **Canary** (`boot-count-torn-canary`): the torn count reads as absent and the
/// next boot is number 1.
#[test]
fn a_torn_boot_counter_is_not_restarted_at_one() {
    use azos_topology::device_record::{bump_boot_count, next_boot_count, BOOT_COUNT_AT};
    let blank = [0u8; 512];
    assert_eq!(next_boot_count(&blank), Some(1));
    let s = bump_boot_count(&blank, 41);
    assert_eq!(next_boot_count(&s), Some(42));
    let mut torn = s;
    torn[BOOT_COUNT_AT + 5] ^= 1;
    assert_eq!(next_boot_count(&torn), None, "a torn count is kept by nobody");
    assert_eq!(next_boot_count(&bump_boot_count(&blank, u64::MAX)), None);
}

/// **A floor write whose sector read failed is refused**, so it cannot clear
/// the boot count beside the record; with the sector read, the count stays.
///
/// **Canary** (`floor-write-blind-canary`): the sector is rebuilt from zeros and
/// written.
#[test]
fn a_floor_write_that_could_not_read_the_sector_is_refused() {
    use azos_topology::device_record::{boot_count_get, bump_boot_count, floor_sector};
    let rec = DeviceRecord { device_id: DEVICE, floor: 9 };
    assert!(floor_sector(None, &rec).is_none(), "no sector read, no write");
    let s = floor_sector(Some(&bump_boot_count(&[0u8; 512], 7)), &rec).unwrap();
    assert_eq!((DeviceRecord::decode(&s), boot_count_get(&s)), (Some(rec), Some(7)));
}
