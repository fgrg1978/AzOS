// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The rollback floor of a module rises only after its entry returned success; a floor that could not be kept stops the module or leaves a mark.
//! A ring-3 host also requires the defences its own build has.

use super::*;
use azos_azmod::starting::Starting;

const NAME: &[u8] = b"INA219";

fn epoch(name: &str, e: u32) -> Vec<u8> {
    sign(&payload(&module(name)), RsigKind::Module, e)
}

fn floor(h: &Host<Fake>) -> Option<u32> {
    h.platform.floors.get(NAME).copied()
}

/// **Discriminates.** The floor is not raised while the entry runs, and is raised once it returned success.
/// **Canary** `floor-before-entry-canary`: the floor is raised first.
#[test]
fn floor_rises_after_the_entry() {
    for (name, isa) in ISAS {
        let mut h = host(isa);
        h.load(&epoch(name, 3), b"INA219.AZ", &EXPORTS).unwrap();
        assert_eq!(h.platform.floor_at_entry, None, "{name}: the entry ran under the old floor");
        assert_eq!(floor(&h), Some(3), "{name}");
    }
}

/// **Discriminates.** An entry that fails leaves the floor as it was, for a load and for a replace.
/// **Canary** `floor-before-entry-canary`.
#[test]
fn failed_entry_keeps_floor() {
    for (name, isa) in ISAS {
        let mut h = host(isa);
        h.platform.entry_returns = 1;
        assert_eq!(h.load(&epoch(name, 3), b"INA219.AZ", &EXPORTS).err(), Some(Refusal::Entry), "{name}");
        assert_eq!(floor(&h), None, "{name}: a failed first load");
        h.platform.entry_returns = 0;
        h.load(&epoch(name, 2), b"INA219.AZ", &EXPORTS).unwrap();
        h.platform.entry_returns = 1;
        assert_eq!(h.replace(&epoch(name, 5), b"INA219.AZ", &EXPORTS).err(), Some(Refusal::Entry), "{name}");
        assert_eq!(floor(&h), Some(2), "{name}: a failed replace");
    }
}

/// **Discriminates.** A module that started and then ended keeps the floor it raised.
#[test]
fn ended_module_keeps_its_floor() {
    for (name, isa) in ISAS {
        let mut h = host(isa);
        h.load(&epoch(name, 4), b"INA219.AZ", &EXPORTS).unwrap();
        h.unload().unwrap();
        assert_eq!(floor(&h), Some(4), "{name}");
        assert_eq!(h.load(&epoch(name, 3), b"INA219.AZ", &EXPORTS).err(), Some(Refusal::KernelRefused), "{name}: no way back");
    }
}

/// **Discriminates.** With the strict posture a floor that could not be kept stops the module: refused, nothing mapped or bound.
/// **Canary** `unkept-floor-ignored-canary`: the module runs on.
#[test]
fn strict_posture_stops_unkept() {
    for (name, isa) in ISAS {
        let mut h = host(isa);
        h.platform.store_fails = true;
        h.platform.strict = true;
        assert_eq!(h.load(&epoch(name, 3), b"INA219.AZ", &EXPORTS).err(), Some(Refusal::Floor), "{name}");
        assert!(h.running().is_none() && h.platform.mapped().is_empty() && h.platform.bound == 0, "{name}: nothing left");
        assert!(!h.floor_unkept(), "{name}: stopped, not marked");
    }
}

/// **Discriminates.** Without it the module runs, the host is marked, and the mark outlives an unload.
/// **Canary** `unkept-floor-ignored-canary`: no mark.
#[test]
fn lax_posture_runs_and_marks() {
    for (name, isa) in ISAS {
        let mut h = host(isa);
        h.platform.store_fails = true;
        h.load(&epoch(name, 3), b"INA219.AZ", &EXPORTS).unwrap();
        assert!(h.floor_unkept() && h.running().is_some(), "{name}");
        assert_eq!(floor(&h), None, "{name}");
        h.unload().unwrap();
        assert!(h.floor_unkept(), "{name}: sticky");
    }
}

/// **Discriminates.** A ring-3 host refuses a module that lacks a defence its own build has, writing nothing; a host built without defences takes any module.
/// **Canary** `hardening-ignored-canary`.
#[test]
fn ring3_refuses_weaker_module() {
    for (name, isa) in ISAS {
        let file = module(name);
        let mut h = host(isa);
        h.platform.hardening = az::hardening::ALL;
        let missing = az::hardening::ALL & !built_hardening(isa);
        assert_eq!(h.load(&file, b"INA219.AZ", &EXPORTS).err(), Some(Refusal::Hardening(missing)), "{name}");
        assert!(h.platform.mapped().is_empty() && h.platform.entered.is_empty(), "{name}: nothing mapped");
        h.platform.hardening = built_hardening(isa);
        assert!(h.load(&file, b"INA219.AZ", &EXPORTS).is_ok(), "{name}: a host with the module's own defences");
    }
}

/// **Discriminates.** A riscv64 host with landing pads (Zicfilp not `n`) refuses every riscv64 module, which has none; with the option `n` it loads.
/// **Canary** `hardening-ignored-canary`.
#[test]
fn riscv64_ring3_needs_the_option() {
    let file = module("riscv64");
    let mut h = host(Isa::Riscv64);
    h.platform.hardening = azos_azmod::defences(true, false, false);
    assert_eq!(h.load(&file, b"INA219.AZ", &EXPORTS).err(), Some(Refusal::Hardening(az::hardening::LANDING_PADS)));
    assert!(h.platform.mapped().is_empty() && h.platform.entered.is_empty());
    h.platform.hardening = azos_azmod::defences(false, false, false);
    assert!(h.load(&file, b"INA219.AZ", &EXPORTS).is_ok());
}

/// **Discriminates.** The bits follow the build: pads, signed returns and retpolines are each their own bit, and none is the empty set.
#[test]
fn defences_are_their_own_bits() {
    use az::hardening::{ALL, INDIRECT_THUNK, LANDING_PADS, RETURN_SIGNED};
    assert_eq!(azos_azmod::defences(false, false, false), 0);
    assert_eq!(azos_azmod::defences(true, false, false), LANDING_PADS);
    assert_eq!(azos_azmod::defences(false, true, false), RETURN_SIGNED);
    assert_eq!(azos_azmod::defences(false, false, true), INDIRECT_THUNK);
    assert_eq!(azos_azmod::defences(true, true, true), ALL);
}

/// **Discriminates.** What a ring-3 host waits on is confirmed once, by the task and text that made it executable; a task that exits takes its entries along.
/// **Canary** `starting-keeps-canary`: a confirmed start confirms again.
#[test]
fn a_start_confirms_once() {
    let mut s = Starting::<4>::new();
    assert!(s.arm(7, 0x4000_0000, b"INA219", 3));
    assert_eq!(s.take(8, 0x4000_0000), None, "another task");
    assert_eq!(s.take(7, 0x4000_1000), None, "another text");
    let (n, len, e) = s.take(7, 0x4000_0000).unwrap();
    assert_eq!((&n[..len], e), (&b"INA219"[..], 3));
    assert_eq!(s.take(7, 0x4000_0000), None, "once");
    assert!(s.arm(7, 0x4000_0000, b"INA219", 3));
    assert_eq!(s.release(7).map(|w| w.2), Some(3));
    assert_eq!(s.take(7, 0x4000_0000), None, "a host that exited confirms nothing");
}

#[test]
fn an_exit_names_every_start() {
    let mut s = Starting::<4>::new();
    assert!(s.arm(7, 0x1000, b"INA219", 3) && s.arm(8, 0x1000, b"BMP280", 4) && s.arm(7, 0x2000, b"MPU6050", 5));
    let mut left = Vec::new();
    while let Some((n, len, e)) = s.release(7) {
        left.push((n[..len].to_vec(), e));
        assert!(left.len() <= 2, "a start is handed out once");
    }
    assert_eq!(left, [(b"INA219".to_vec(), 3), (b"MPU6050".to_vec(), 5)]);
    assert_eq!(s.take(8, 0x1000).map(|w| w.2), Some(4), "another host still waits");
}

/// **Discriminates.** Two hosts of one name wait side by side with their own epochs; a full table refuses a new entry and a name too long.
#[test]
fn two_starts_do_not_mix() {
    let mut s = Starting::<2>::new();
    assert!(s.arm(1, 0x1000, b"INA219", 2) && s.arm(2, 0x2000, b"INA219", 5));
    assert!(!s.arm(3, 0x3000, b"INA219", 9), "full");
    assert_eq!(s.take(2, 0x2000).map(|w| w.2), Some(5));
    assert_eq!(s.take(1, 0x1000).map(|w| w.2), Some(2));
    assert!(!s.arm(1, 0x1000, &[b'x'; azos_azmod::binding::NAME_MAX + 1], 1), "a name longer than a record's");
    assert!(s.arm(1, 0x1000, b"A", 1) && s.arm(1, 0x1000, b"B", 2), "the same text replaces itself");
    assert_eq!(s.take(1, 0x1000).map(|w| w.2), Some(2));
}
