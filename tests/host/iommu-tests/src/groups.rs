// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! One domain serves every member of an isolation group: one table, each member's own unit entry.

use crate::common::TestMem;
use crate::domain::FakeUnit;
use azos_dma::{Direction, DmaError, DomainOps};
use azos_iommu::domain::{IoDomain, MAX_RIDS};
use azos_iommu::pgtable::PtKind;
use azos_iommu::{DomainMode, Flavour};

fn group(unit: &'static FakeUnit, mem: &'static TestMem, rids: &[u32]) -> Result<IoDomain<4>, DmaError> {
    IoDomain::new(rids[0], Flavour::Riscv, unit.fmt, unit, mem, true)?.with_members(rids)
}

fn rig() -> (&'static TestMem, &'static FakeUnit) {
    (TestMem::leak(), FakeUnit::leak(PtKind::RiscvSv, 3))
}

/// **Mutation.** Attaching only the lead leaves the other members blocked or open.
#[test]
fn enable_attaches_every_member() {
    let (mem, unit) = rig();
    let mut d = group(unit, mem, &[0x10, 0x11, 0x12]).unwrap();
    d.enable().unwrap();
    let at = unit.attached.lock().unwrap().clone();
    assert_eq!(at.iter().map(|a| a.0).collect::<Vec<_>>(), [0x10, 0x11, 0x12]);
    assert!(at.iter().all(|a| a.1 == at[0].1 && matches!(a.1, DomainMode::Translate { .. })), "one table for all");
}

/// **Mutation.** Flushing only the lead leaves a member's cached translation of an unmapped page.
#[test]
fn flush_reaches_every_member() {
    let (mem, unit) = rig();
    let mut d = group(unit, mem, &[0x10, 0x11]).unwrap();
    d.map(0x8000_0000, 0x100, Direction::ToDevice).unwrap();
    assert_eq!(*unit.flushes.lock().unwrap(), [0x10, 0x11]);
}

/// **Mutation.** Dropping the rollback leaves the members attached before the refusal translating.
#[test]
fn refused_member_rolls_back() {
    let (mem, unit) = rig();
    let mut d = group(unit, mem, &[0x10, 0x11, 0x12]).unwrap();
    unit.refuse_attach.lock().unwrap().push(0x12);
    assert_eq!(d.enable(), Err(DmaError::Iommu));
    assert!(!d.enabled());
    let at = unit.attached.lock().unwrap().clone();
    for rid in [0x10, 0x11] {
        assert_eq!(at.iter().rev().find(|a| a.0 == rid).map(|a| a.1), Some(DomainMode::Block), "{rid:#x}");
    }
}

/// **Mutation.** Dropping the bound check overruns the member array.
#[test]
fn members_are_unique_and_capped() {
    let (mem, unit) = rig();
    let d = group(unit, mem, &[1, 1, 2]).unwrap();
    assert_eq!((d.dev(), d.members()), (1, &[1, 2][..]));
    let many: Vec<u32> = (0..MAX_RIDS as u32 + 1).collect();
    assert!(matches!(group(unit, mem, &many), Err(DmaError::TableFull)));
}

/// **Mutation.** Ignoring a refused rollback reports a plain refusal while a member still translates.
#[test]
fn stuck_rollback_is_reported() {
    let (mem, unit) = rig();
    let mut d = group(unit, mem, &[0x10, 0x11, 0x12]).unwrap();
    unit.refuse_attach.lock().unwrap().push(0x12);
    unit.refuse_block.lock().unwrap().push(0x11);
    assert_eq!(d.enable(), Err(DmaError::MaybeMapped));
}
