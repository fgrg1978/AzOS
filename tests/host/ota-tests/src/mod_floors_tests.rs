// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Native-driver rollback floors in BOOTMETA: one per name, raise-only,
//! kept across a write and a read; a full store says so.

use crate::pure::{raise_held_mod_floors, ModFloorGate, ModFloorStep, parse_boot_meta, parse_boot_meta_record, serialize_boot_meta, serialize_boot_meta_record, BootMeta, BootMetaRecord, ModFloorsFull, MOD_FLOORS_MAX};

/// Survives a BOOTMETA write and read. **Canary:** `update-canary-mod-floor`.
#[test]
fn a_module_floor_only_rises() {
    let mut m = BootMeta::default();
    assert_eq!(m.mod_floor(b"INA219"), Some(0));
    assert_eq!(m.raise_mod_floor(b"INA219", 3), Ok(true));
    assert_eq!(m.raise_mod_floor(b"INA219", 2), Ok(false));
    assert_eq!(m.raise_mod_floor(b"OTHER", 1), Ok(true));
    assert_eq!((m.mod_floor(b"INA219"), m.mod_floor(b"OTHER"), m.mod_floor(b"NEW")), (Some(3), Some(1), Some(0)));
    let mut buf = [0u8; 1024];
    let n = serialize_boot_meta(&m, b"", &mut buf);
    let text = String::from_utf8_lossy(&buf[..n]).into_owned();
    assert!(text.contains("azfloor.INA219=3\n") && text.contains("azfloor.OTHER=1\n"), "{text}");
    assert_eq!(parse_boot_meta(&buf[..n]), m);
    let n = serialize_boot_meta(&BootMeta::default(), b"", &mut buf);
    assert!(!String::from_utf8_lossy(&buf[..n]).contains("azfloor"), "no floor, no line");
}

/// A full table can raise an existing floor. A new positive floor needs a free entry.
#[test]
fn a_full_floor_store_refuses() {
    let mut m = BootMeta::default();
    assert_eq!(m.raise_mod_floor(b"bad=name", 1), Err(ModFloorsFull));
    assert_eq!(m.raise_mod_floor(&[b'A'; crate::pure::MOD_FLOOR_NAME_MAX + 1], 1), Err(ModFloorsFull));
    for i in 0..MOD_FLOORS_MAX {
        assert_eq!(m.raise_mod_floor(format!("MODNAME{i}").as_bytes(), u32::MAX - 1), Ok(true));
    }
    assert_eq!(m.raise_mod_floor(b"MODNAME0", u32::MAX), Ok(true));
    assert_eq!(m.mod_floor(b"MODNAME0"), Some(u32::MAX));
    assert_eq!(m.mod_floor(b"NEWCOMER"), None);
    assert_eq!(m.raise_mod_floor(b"NEWCOMER", 1), Err(ModFloorsFull));
    assert_eq!(m.raise_mod_floor(b"NEWCOMER", 0), Ok(false), "epoch 0 needs no floor");
    let mut full = BootMeta { min_sec_epoch: u32::MAX, min_key_epoch: u32::MAX, min_key_seq: u32::MAX, min_mod_key_epoch: u32::MAX, ..m };
    full.boot_count = u32::MAX;
    let mut buf = [0u8; crate::pure::META_RECORD_MAX_BYTES];
    let n = serialize_boot_meta_record(&BootMetaRecord { meta: full, seq: u32::MAX }, b"", &mut buf);
    assert_eq!(parse_boot_meta_record(&buf[..n]).map(|r| r.meta.mod_floors), Some(full.mod_floors), "the whole record fits");
}

fn stored() -> BootMeta {
    let mut m = BootMeta::default();
    assert_eq!(m.raise_mod_floor(b"INA219", 2), Ok(true));
    m
}

/// **A module floor waits for the boot-good mark** and rises in the one write that mark makes.
///
/// **Canary.** `mod-floor-early-canary`: the floor is raised at admission.
#[test]
fn module_floor_waits_boot_good() {
    let (mut gate, mut meta) = (ModFloorGate::NEW, stored());
    assert_eq!(gate.admit(b"INA219", 5), ModFloorStep::Held);
    assert_eq!(gate.admit(b"OTHER", 1), ModFloorStep::Held);
    assert_eq!(meta.mod_floor(b"INA219"), Some(2), "the floor rose before boot-good");
    let held = gate.on_boot_mark(true);
    assert_eq!(raise_held_mod_floors(&mut meta, &held), (2, false));
    assert_eq!((meta.mod_floor(b"INA219"), meta.mod_floor(b"OTHER")), (Some(5), Some(1)));
    assert_eq!(raise_held_mod_floors(&mut meta, &gate.on_boot_mark(true)), (0, false), "a second mark raised them again");
}

/// **A refused mark raises nothing** and the floors stay held for a granted one.
///
/// **Canary.** `mod-floor-refused-commit-canary`: a refused mark releases them.
#[test]
fn refused_mark_holds_module_floors() {
    let (mut gate, mut meta) = (ModFloorGate::NEW, stored());
    assert_eq!(gate.admit(b"INA219", 5), ModFloorStep::Held);
    assert_eq!(raise_held_mod_floors(&mut meta, &gate.on_boot_mark(false)), (0, false));
    assert_eq!(meta.mod_floor(b"INA219"), Some(2));
    assert_eq!(raise_held_mod_floors(&mut meta, &gate.on_boot_mark(true)), (1, false), "the refused mark dropped them");
    assert_eq!(meta.mod_floor(b"INA219"), Some(5));
}

/// **After the confirmed boot a floor rises at admission**; a held name keeps its highest epoch.
#[test]
fn late_module_raises_at_once() {
    let mut gate = ModFloorGate::NEW;
    assert_eq!(gate.admit(b"INA219", 3), ModFloorStep::Held);
    assert_eq!(gate.admit(b"INA219", 2), ModFloorStep::Held);
    let held = gate.on_boot_mark(true);
    assert_eq!(held.iter().map(|f| f.epoch).max(), Some(3));
    assert_eq!(gate.admit(b"LATE", 4), ModFloorStep::RaiseNow);
}

/// **Only what fits is held**: an unfit name, and a ninth name, cannot be kept; epoch 0 needs no floor.
#[test]
fn held_floors_are_bounded() {
    let mut gate = ModFloorGate::NEW;
    assert_eq!(gate.admit(b"bad=name", 1), ModFloorStep::Full);
    assert_eq!(gate.admit(b"ZERO", 0), ModFloorStep::Held);
    for i in 0..MOD_FLOORS_MAX {
        assert_eq!(gate.admit(format!("MOD{i}").as_bytes(), 1), ModFloorStep::Held);
    }
    assert_eq!(gate.admit(b"NINTH", 1), ModFloorStep::Full);
    assert_eq!(gate.admit(b"MOD0", 9), ModFloorStep::Held, "a held name raises in place");
    let mut meta = BootMeta::default();
    for i in 0..MOD_FLOORS_MAX {
        meta.raise_mod_floor(format!("STORED{i}").as_bytes(), 1).unwrap();
    }
    let held = gate.on_boot_mark(true);
    assert_eq!(raise_held_mod_floors(&mut meta, &held), (0, true), "a store with no entry left reports it");
}
