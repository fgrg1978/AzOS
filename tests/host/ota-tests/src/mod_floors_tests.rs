// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The rollback floors of native driver modules in BOOTMETA (`pure.rs`
//! `BootMeta::mod_floor`, `raise_mod_floor`): one line per name, raise-only,
//! kept across a write and a read, and a store that is full says so.

use crate::pure::{parse_boot_meta, parse_boot_meta_record, serialize_boot_meta, serialize_boot_meta_record, BootMeta, BootMetaRecord, ModFloorsFull, MOD_FLOORS_MAX};

/// A newer epoch raises a name's floor, an older one leaves it, and the
/// floor survives BOOTMETA's write and read. **Canary:**
/// `update-canary-mod-floor`.
#[test]
fn a_module_floor_only_rises() {
    let mut m = BootMeta::default();
    assert_eq!(m.mod_floor(b"INA219"), Some(0));
    assert_eq!(m.raise_mod_floor(b"INA219", 3), Ok(true));
    assert_eq!(m.raise_mod_floor(b"INA219", 2), Ok(false));
    assert_eq!(m.raise_mod_floor(b"OTHER", 1), Ok(true));
    assert_eq!((m.mod_floor(b"INA219"), m.mod_floor(b"OTHER"), m.mod_floor(b"NEW")), (Some(3), Some(1), Some(0)));
    let mut buf = [0u8; 1024];
    let n = serialize_boot_meta(&m, &mut buf);
    let text = String::from_utf8_lossy(&buf[..n]).into_owned();
    assert!(text.contains("azfloor.INA219=3\n") && text.contains("azfloor.OTHER=1\n"), "{text}");
    assert_eq!(parse_boot_meta(&buf[..n]), m);
    let n = serialize_boot_meta(&BootMeta::default(), &mut buf);
    assert!(!String::from_utf8_lossy(&buf[..n]).contains("azfloor"), "no floor, no line");
}

/// Every entry taken: a new name has no floor to keep and is refused, the
/// names held still rise, and a full record fits BOOTMETA's buffer.
#[test]
fn a_full_floor_store_refuses() {
    let mut m = BootMeta::default();
    for i in 0..MOD_FLOORS_MAX {
        assert_eq!(m.raise_mod_floor(format!("MODNAME{i}").as_bytes(), u32::MAX), Ok(true));
    }
    assert_eq!(m.mod_floor(b"NEWCOMER"), None);
    assert_eq!(m.raise_mod_floor(b"NEWCOMER", 1), Err(ModFloorsFull));
    assert_eq!(m.raise_mod_floor(b"NEWCOMER", 0), Ok(false), "epoch 0 needs no floor");
    assert_eq!(m.raise_mod_floor(b"bad=name", 1), Err(ModFloorsFull));
    assert_eq!(m.raise_mod_floor(b"TOOLONGNAME", 1), Err(ModFloorsFull));
    let mut full = BootMeta { min_sec_epoch: u32::MAX, min_key_epoch: u32::MAX, min_key_seq: u32::MAX, min_mod_key_epoch: u32::MAX, ..m };
    full.boot_count = u32::MAX;
    let mut buf = [0u8; crate::pure::META_RECORD_MAX_BYTES];
    let n = serialize_boot_meta_record(&BootMetaRecord { meta: full, seq: u32::MAX }, &mut buf);
    assert_eq!(parse_boot_meta_record(&buf[..n]).map(|r| r.meta.mod_floors), Some(full.mod_floors), "the whole record fits");
}
