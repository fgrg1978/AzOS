// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The boot fails closed behind a unit in every posture (`false` below is its canary), and never leaves a function in pass-through: each path that used to fail open ends in Block.

use crate::common::TestMem;
use crate::domain::FakeUnit;
use azos_iommu::domain::IoDomain;
use azos_iommu::pgtable::PtKind;
use azos_iommu::{
    enable_noting, place, settle, settle_function, start_function, AttachLog, Attached, DomainMode, Flavour, Placement,
    Settled, Started, Why,
};

/// The boot's loop over the functions of a machine: `drivers[i]` is `None` for a function no driver binds, else whether
/// its driver declares it maps all its DMA. Only `pool` functions get a domain.
fn boot(drivers: &[Option<bool>], pool: usize, fail_closed: bool) -> (&'static FakeUnit, AttachLog<32>) {
    let (unit, log, _) = boot_started(drivers, pool, fail_closed);
    (unit, log)
}

fn boot_started(drivers: &[Option<bool>], pool: usize, fail_closed: bool) -> (&'static FakeUnit, AttachLog<32>, Vec<Started>) {
    let mut started = Vec::new();
    let unit = FakeUnit::leak(PtKind::RiscvSv, 3);
    let mut log: AttachLog<32> = AttachLog::new();
    let mut left = pool;
    for (i, &driver) in drivers.iter().enumerate() {
        let rid = 0x10 + 8 * i as u32;
        let start = start_function(
            unit,
            rid,
            place(false, false, driver),
            || match left.checked_sub(1) {
                Some(l) => {
                    left = l;
                    Ok(())
                }
                None => Err(Why::PoolExhausted),
            },
            fail_closed,
            &mut |how| {
                log.note(rid, how);
            },
        );
        start.attached.unwrap();
        started.push(start);
    }
    (unit, log, started)
}

fn mode_of(unit: &FakeUnit, rid: u32) -> Option<DomainMode> {
    unit.attached.lock().unwrap().iter().rev().find(|(r, _)| *r == rid).map(|&(_, m)| m)
}

/// Pool exhausted, a function past `IOMMU_DOMAINS` and a driver that hands the device physical addresses: all blocked
/// when failing closed, all passed through when failing open. Canary: `fail-closed-ignored-canary`.
#[test]
fn unconfined_starts_blocked() {
    let drivers = [Some(true), Some(true), Some(true), Some(false), None];
    let (unit, log) = boot(&drivers, 2, true);
    for rid in [0x10 + 8 * 2, 0x10 + 8 * 3] {
        assert_eq!(mode_of(unit, rid), Some(DomainMode::Block), "{rid:#x}: past the pool, or physical addresses");
        assert_eq!(log.get(rid), Some(Attached::Block));
    }
    assert_eq!(mode_of(unit, 0x10 + 8 * 4), Some(DomainMode::Block), "no driver");

    let (unit, _) = boot(&drivers, 2, false);
    assert_eq!(mode_of(unit, 0x10 + 8 * 2), Some(DomainMode::Bypass), "failing open keeps the pass-through");
    assert_eq!(mode_of(unit, 0x10 + 8 * 3), Some(DomainMode::Bypass));
    assert_eq!(mode_of(unit, 0x10 + 8 * 4), Some(DomainMode::Block), "no driver is blocked either way");
}

/// A function with a domain starts blocked and stays so until its driver enables the domain, which is the only way
/// it reaches memory. Canary: `translate-starts-open-canary` starts it in pass-through.
#[test]
fn a_domain_starts_blocked() {
    let (unit, mut log) = boot(&[Some(true)], 1, true);
    assert_eq!(unit.attached.lock().unwrap().as_slice(), &[(0x10, DomainMode::Block)], "blocked at iommu_init");
    assert_eq!(log.get(0x10), Some(Attached::Block));
    assert!(log.confines(0x10));

    let mem = TestMem::leak();
    let mut d = IoDomain::<8>::new(0x10, Flavour::Riscv, unit.fmt, unit, mem, true).unwrap();
    enable_noting(&mut d, &mut |how| {
        log.note(0x10, how);
    })
    .unwrap();
    assert!(matches!(mode_of(unit, 0x10), Some(DomainMode::Translate { .. })), "translating once enabled");
    assert_eq!(log.get(0x10), Some(Attached::Translate));

    let (unit, _) = boot(&[Some(true)], 1, false);
    assert_eq!(unit.attached.lock().unwrap().as_slice(), &[(0x10, DomainMode::Bypass)], "failing open: pass-through until enable");
}

/// A bound function whose driver never enabled its domain is blocked at settle; one that did, translates.
#[test]
fn an_unenabled_domain_is_blocked() {
    assert_eq!(settle(true, false, true), Settled::Blocked);
    assert_eq!(settle(true, true, true), Settled::Translating);
    assert_eq!(settle(true, false, false), Settled::PassThrough);
    let (unit, mut log) = boot(&[Some(true)], 1, true);
    settle_function(unit, 0x10, settle(true, false, true), &mut |how| {
        log.note(0x10, how);
    })
    .unwrap();
    assert_eq!(mode_of(unit, 0x10), Some(DomainMode::Block));
    assert_eq!(log.get(0x10), Some(Attached::Block));
}

/// The five paths of one boot, together: nothing ends in pass-through.
#[test]
fn fail_closed_never_bypasses() {
    let drivers = [Some(true), Some(true), Some(false), None, Some(true)];
    let (unit, log) = boot(&drivers, 3, true);
    for (i, _) in drivers.iter().enumerate() {
        let rid = 0x10 + 8 * i as u32;
        assert_eq!(mode_of(unit, rid), Some(DomainMode::Block), "{rid:#x}");
        assert!(log.confines(rid));
    }
    assert!(unit.attached.lock().unwrap().iter().all(|&(_, m)| m != DomainMode::Bypass));
    assert_eq!(place(false, false, Some(true)), Placement::Translate);
}

/// Every function the unit holds in Block says why, for its decision record: a function with a domain until its driver
/// enables it, one past the pool, a driver that hands out physical addresses, and one with no driver. A function that
/// is not blocked has no reason.
#[test]
fn every_block_has_a_reason() {
    let drivers = [Some(true), Some(true), Some(false), None];
    let (_, _, blocked) = boot_started(&drivers, 1, true);
    let why: Vec<_> = blocked.iter().map(|s| s.block_why().map(Why::code)).collect();
    assert_eq!(why, [Some(6), Some(3), Some(2), Some(1)], "until enabled, no domain left, physical addresses, no driver");

    let (_, _, open) = boot_started(&drivers, 1, false);
    assert_eq!(open.iter().map(|s| s.block_why().map(Why::code)).collect::<Vec<_>>(), [None, None, None, Some(1)],
        "failing open: only a function with no driver is blocked");

    assert_eq!(settle(true, false, true).why(true), Some(Why::NotEnabled), "bound, never enabled");
    assert_eq!(settle(false, false, true).why(false), Some(Why::NotBound), "no driver took it");
    assert_eq!(settle(true, true, true).why(true), None, "translating");
}

/// The numbers are the `why` word of `Rule::DmaGate` (Documentation/observability.md): they do not move.
#[test]
fn reason_codes_stay_documented() {
    let all = [
        Why::NoDriver, Why::PhysicalAddresses, Why::PoolExhausted, Why::NoPageTableMemory, Why::RegistryFull,
        Why::UntilEnabled, Why::NotEnabled, Why::NotBound, Why::AttachRefused, Why::Uncovered,
        Why::KeptMemory,
    ];
    assert_eq!(all.map(Why::code), [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11]);
}

/// An alias id no function owns is held in Block, and one the unit refuses is reported, not counted.
#[test]
fn alias_ids_are_blocked() {
    let unit = FakeUnit::leak(PtKind::RiscvSv, 3);
    unit.refuse_attach.lock().unwrap().push(0x300);
    let mut refused = Vec::new();
    let held = azos_iommu::block_aliases(unit, &[0x200, 0x300], &mut |id, _| refused.push(id));
    assert_eq!((held, refused), (1, vec![0x300]));
    assert_eq!(mode_of(unit, 0x200), Some(DomainMode::Block));
    assert_eq!(mode_of(unit, 0x300), None);
}

/// A signed allowance answers for a function held for want of a unit or of a domain of its own, and for no other reason.
/// **Mutant** `iommu-unconfinable-any-why`: red.
#[test]
fn unconfinable_is_no_other_reason() {
    use azos_iommu::IommuError;
    let held = |why, attached| Started { placed: Placement::Unconfined, why, mode: DomainMode::Block, attached };
    let refused = || Err(IommuError::Unsupported("refused"));
    for why in [Why::PhysicalAddresses, Why::PoolExhausted] {
        assert!(held(Some(why), Ok(())).unconfinable(true), "{why:?}");
        assert!(!held(Some(why), refused()).unconfinable(true), "{why:?}: its unit refused the attach");
    }
    assert!(held(Some(Why::Uncovered), refused()).unconfinable(false), "no unit takes an order for it");
    for why in [Why::NoDriver, Why::NoPageTableMemory, Why::RegistryFull, Why::KeptMemory] {
        assert!(!held(Some(why), Ok(())).unconfinable(true), "{why:?}");
    }
    assert!(!held(None, Ok(())).unconfinable(true), "it has a domain");
    let open = Started { mode: DomainMode::Bypass, ..held(Some(Why::PoolExhausted), Ok(())) };
    assert!(!open.unconfinable(true), "it is not held");
}
