// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A domain that comes to nothing gives its table back, and one a unit may still walk never does.

use crate::common::TestMem;
use crate::domain::FakeUnit;
use azos_dma::{Direction, DmaError, DomainOps};
use azos_iommu::domain::{IoDomain, Region};
use azos_iommu::pgtable::{Perm, PtKind};
use azos_iommu::{DomainMode, Flavour};

const DEV: u32 = 0x10;

fn domain(unit: &'static FakeUnit, mem: &'static TestMem, rids: &[u32]) -> IoDomain<4> {
    let mut d = IoDomain::new(DEV, Flavour::Riscv, unit.fmt, unit, mem, true).unwrap().with_members(rids).unwrap();
    d.map(0x8000_0000, 0x2000, Direction::ToDevice).unwrap();
    d.map(0x4000_0000, 0x1000, Direction::FromDevice).unwrap();
    d
}

/// Refused by the registry, or by what the firmware keeps: no unit ever heard of the table.
///
/// **Mutant** `iommu-refused-table-leaks`: the pages of each refused domain stay taken for the life of the boot.
#[test]
fn unwalked_table_goes_back() {
    for (kind, levels) in [(PtKind::RiscvSv, 3), (PtKind::ArmLpae, 4), (PtKind::Vtd, 4), (PtKind::AmdVi, 6)] {
        let (mem, unit) = (TestMem::leak(), FakeUnit::leak(kind, levels));
        let kept = Region { pa: 0x9000_0000, len: 0x1000, perm: Perm::RW };
        let d = domain(unit, mem, &[DEV]).with_kept([kept].into_iter()).unwrap();
        assert!(mem.count() > levels as usize && mem.live() == mem.count(), "{kind:?}: a table of several branches");
        drop(d);
        assert_eq!(mem.live(), 0, "{kind:?}");
    }
    let (mem, unit) = (TestMem::leak(), FakeUnit::leak(PtKind::RiscvSv, 3));
    mem.set_limit(2);
    let mut d: IoDomain<4> = IoDomain::new(DEV, Flavour::Riscv, unit.fmt, unit, mem, true).unwrap();
    assert_eq!(d.map(0x8000_0000, 0x1000, Direction::ToDevice), Err(DmaError::NoMemory));
    drop(d);
    assert_eq!((mem.count(), mem.live()), (2, 0), "a table that ran out of memory half way");
}

/// A refused attach may have written the entry before it failed, so the function is taken back to Block before its table goes.
#[test]
fn refused_table_goes_back_after_block() {
    let (mem, unit) = (TestMem::leak(), FakeUnit::leak(PtKind::RiscvSv, 3));
    let mut d = domain(unit, mem, &[DEV, DEV + 1]);
    unit.refuse_translate.lock().unwrap().push(DEV + 1);
    assert_eq!(d.enable(), Err(DmaError::Iommu));
    let last = |rid| unit.attached.lock().unwrap().iter().rev().find(|a| a.0 == rid).map(|a| a.1);
    assert_eq!([last(DEV), last(DEV + 1)], [Some(DomainMode::Block); 2]);
    drop(d);
    assert_eq!(mem.live(), 0);
}

/// **Mutants** `iommu-refused-entry-assumed-clear` and `iommu-reenable-forgets-members`: the pages go back while a unit still walks them,
/// and the next owner's bytes are read as a page table.
#[test]
fn walked_table_stays() {
    let after = |refuse: &dyn Fn(&FakeUnit), live: bool| {
        let (mem, unit) = (TestMem::leak(), FakeUnit::leak(PtKind::RiscvSv, 3));
        let mut d = domain(unit, mem, &[DEV, DEV + 1]);
        if live {
            d.enable().unwrap();
        }
        refuse(unit);
        let r = d.enable();
        drop(d);
        assert_eq!(mem.live(), mem.count());
        r
    };
    assert_eq!(after(&|_| {}, false), Ok(()));
    assert_eq!(after(&|u| u.refuse_attach.lock().unwrap().push(DEV + 1), false), Err(DmaError::Iommu), "it takes no Block either");
    let stuck = |u: &FakeUnit| {
        u.refuse_translate.lock().unwrap().push(DEV + 1);
        u.refuse_block.lock().unwrap().push(DEV);
    };
    assert_eq!(after(&stuck, false), Err(DmaError::MaybeMapped));
    assert_eq!(after(&|u| u.refuse_translate.lock().unwrap().push(DEV), true), Err(DmaError::Iommu), "the other member translates");
}
