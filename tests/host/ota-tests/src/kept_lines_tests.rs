// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The lines of a boot record this build does not know, across a rewrite by it.

use crate::pure::{
    crc32, ota_new_volume_pure, parse_boot_meta_record, read_boot_meta_file, serialize_boot_meta, serialize_boot_meta_record, BootMeta,
    BootMetaRecord, FileRead, MetaFile, META_KEPT_MAX, META_RECORD_MAX_BYTES, MOD_FLOORS_MAX, SLOT_B,
};

/// A record file: this build's own fields, then `extra`, then the CRC over both.
fn newer_record(meta: BootMeta, extra: &str) -> Vec<u8> {
    let mut buf = [0u8; META_RECORD_MAX_BYTES];
    let n = serialize_boot_meta(&meta, b"", &mut buf);
    let mut v = buf[..n].to_vec();
    v.extend_from_slice(b"seq=7\n");
    v.extend_from_slice(extra.as_bytes());
    let crc = crc32(&v);
    v.extend_from_slice(format!("crc=0x{crc:08x}\n").as_bytes());
    v
}

/// `current` rewritten by this build with `boot_count` one higher: the record file and the plain one.
fn rewrite(current: &[u8]) -> (String, String) {
    let mut rec = parse_boot_meta_record(current).expect("a record");
    rec.meta.boot_count += 1;
    rec.seq += 1;
    let mut buf = [0u8; META_RECORD_MAX_BYTES];
    let n = serialize_boot_meta_record(&rec, current, &mut buf);
    let file = String::from_utf8(buf[..n].to_vec()).unwrap();
    assert_eq!(parse_boot_meta_record(file.as_bytes()), Some(rec), "{file}");
    let n = serialize_boot_meta(&rec.meta, current, &mut buf);
    (file, String::from_utf8(buf[..n].to_vec()).unwrap())
}

/// An older slot counts its boots in a record a newer one wrote: the floor it has no field for is still there.
/// **Canary:** `update-canary-kept-dropped`.
#[test]
fn unknown_key_survives_rewrite() {
    let mut file = newer_record(BootMeta::default(), "min_wall=1893456000\nnew.text=a b=c\n");
    for _ in 0..3 {
        let (record, plain) = rewrite(&file);
        for text in [&record, &plain] {
            for line in ["\nmin_wall=1893456000\n", "\nnew.text=a b=c\n"] {
                assert_eq!(text.matches(line).count(), 1, "{line:?} in {text}");
            }
        }
        file = record.into_bytes();
    }
}

/// A module floor past this build's table is a line it does not know: kept, and the module has no floor of 0.
#[test]
fn module_floor_past_table_survives() {
    let floors: String = (0..=MOD_FLOORS_MAX).map(|i| format!("azfloor.MOD{i}=5\n")).collect();
    let (record, _) = rewrite(&newer_record(BootMeta::default(), &(floors + "azfloor.LONGERNAME=6\n")));
    for line in [format!("\nazfloor.MOD{MOD_FLOORS_MAX}=5\n"), "\nazfloor.LONGERNAME=6\n".to_string()] {
        assert_eq!(record.matches(&line).count(), 1, "{line:?} in {record}");
    }
    let past = format!("MOD{MOD_FLOORS_MAX}");
    assert_eq!(parse_boot_meta_record(record.as_bytes()).unwrap().meta.mod_floor(past.as_bytes()), None);
}

/// A record with more unknown lines than this build has room for is refused, never cut. So is a file longer than it reads.
/// **Canary:** `update-canary-kept-overflow`.
#[test]
fn unknown_keys_past_room_refused() {
    let with = |len: usize| newer_record(BootMeta::default(), &format!("k={}\n", "7".repeat(len - "k=\n".len())));
    assert!(matches!(read_boot_meta_file(&with(META_KEPT_MAX)), MetaFile::Record(_)));
    assert_eq!(read_boot_meta_file(&with(META_KEPT_MAX + 1)), MetaFile::Refused);
    let long = with(META_RECORD_MAX_BYTES);
    assert_eq!(read_boot_meta_file(&long[..META_RECORD_MAX_BYTES]), MetaFile::Refused, "its end was not read");
    assert_eq!(read_boot_meta_file(&long[..META_RECORD_MAX_BYTES - 1]), MetaFile::Unusable, "a torn one");
}

/// No line this build has a field for, or reads elsewhere, is copied.
#[test]
fn known_keys_are_not_kept() {
    let meta = BootMeta { active_slot: SLOT_B, min_sec_epoch: 9, ..BootMeta::default() };
    let (record, plain) = rewrite(&newer_record(meta, "min_sec_epoch=9\n crc=0x00000000\nfactory=1\nseq=900\nformat=2\n"));
    for key in ["min_sec_epoch=", "crc=", "seq=", "format="] {
        let lines = record.lines().filter(|l| l.starts_with(key)).count();
        assert_eq!(lines, 1, "{key} in {record}");
    }
    assert!(!record.contains("factory="));
    assert_eq!(ota_new_volume_pure(FileRead::Read(plain.len()), plain.as_bytes(), true), None, "a used volume is no new one");
}

/// Lines are taken only from what the CRC covers.
#[test]
fn torn_record_gives_no_lines() {
    let mut torn = newer_record(BootMeta::default(), "min_wall=5\n");
    torn[10] ^= 1;
    let mut trailing = newer_record(BootMeta::default(), "");
    trailing.extend_from_slice(b"min_wall=5\n");
    let mut buf = [0u8; META_RECORD_MAX_BYTES];
    for current in [torn, trailing] {
        let n = serialize_boot_meta_record(&BootMetaRecord::default(), &current, &mut buf);
        assert!(!String::from_utf8_lossy(&buf[..n]).contains("min_wall"));
    }
}
