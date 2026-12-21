// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use crate::common::TestMem;
use crate::domain::{walk, FakeUnit};
use azos_dma::{Direction, DmaAddr, DmaError, DomainOps};
use azos_iommu::domain::IoDomain;
use azos_iommu::pgtable::PtKind;
use azos_iommu::{Flavour, Invalidation};

const BATCH: usize = 16;
const FLUSH_MS: u64 = 10;
pub(crate) const LAZY: Invalidation = Invalidation::Lazy { batch: BATCH as u8, flush_ms: FLUSH_MS };

fn domain(unit: &'static FakeUnit, mem: &'static TestMem, strict: bool) -> IoDomain<BATCH> {
    let inv = Invalidation::of(strict, BATCH as u8, FLUSH_MS);
    IoDomain::new(0x18, Flavour::Riscv, unit.fmt, unit, mem, true).unwrap().with_invalidation(inv)
}

fn map_pages(d: &mut IoDomain<BATCH>, n: usize) -> Vec<DmaAddr> {
    (0..n).map(|i| d.map(0x8000_0000 + i as u64 * 0x1000, 0x1000, Direction::ToDevice).unwrap()).collect()
}

/// **Canary.** `lazy-always-canary` makes a strict domain defer.
#[test]
fn strict_unmap_flushes_at_once() {
    let (mem, unit) = (TestMem::leak(), FakeUnit::leak(PtKind::RiscvSv, 3));
    let mut d = domain(unit, mem, true);
    let bus = map_pages(&mut d, 1)[0];
    assert_eq!(unit.flushed(), 1);
    d.unmap(bus, 0x1000).unwrap();
    assert_eq!(unit.flushed(), 2, "the unit still holds the translation of an unmapped page");
    assert_eq!(walk(mem, unit.fmt, 0x8000_0000), None);
}

#[test]
fn lazy_batch_flushes_when_full() {
    let (mem, unit) = (TestMem::leak(), FakeUnit::leak(PtKind::RiscvSv, 3));
    let mut d = domain(unit, mem, false);
    let bus = map_pages(&mut d, BATCH);
    assert_eq!(unit.flushed(), BATCH, "one flush per fresh page mapped");
    for (i, b) in bus.iter().enumerate().take(BATCH - 1) {
        d.unmap(*b, 0x1000).unwrap();
        assert_eq!(unit.flushed(), BATCH, "unmap {i} is owed, not flushed");
        assert_eq!(walk(mem, unit.fmt, b.0), None, "the table drops the page at once");
    }
    d.unmap(bus[BATCH - 1], 0x1000).unwrap();
    assert_eq!(unit.flushed(), BATCH + 1, "the last unmap of the batch pays for all of them");
    assert!(d.is_empty());
}

/// **Mutation.** Ignoring `batch` (a fixed 16) leaves the second unmap of a batch of 2 owed.
#[test]
fn batch_is_the_configured_one() {
    let (mem, unit) = (TestMem::leak(), FakeUnit::leak(PtKind::RiscvSv, 3));
    let mut d: IoDomain<BATCH> = IoDomain::new(0x18, Flavour::Riscv, unit.fmt, unit, mem, true)
        .unwrap()
        .with_invalidation(Invalidation::Lazy { batch: 2, flush_ms: FLUSH_MS });
    let bus = map_pages(&mut d, 2);
    let before = unit.flushed();
    d.unmap(bus[0], 0x1000).unwrap();
    assert_eq!(unit.flushed(), before, "the first unmap is owed");
    d.unmap(bus[1], 0x1000).unwrap();
    assert_eq!((unit.flushed(), d.is_empty()), (before + 1, true), "a full batch of 2 is paid");
}

#[test]
fn owed_flush_blocks_empty() {
    let (mem, unit) = (TestMem::leak(), FakeUnit::leak(PtKind::RiscvSv, 3));
    let mut d = domain(unit, mem, false);
    for b in map_pages(&mut d, 2) {
        d.unmap(b, 0x1000).unwrap();
    }
    assert!(!d.is_empty(), "ring 3 would get a domain whose device still reaches freed pages");
    *unit.fail_flush.lock().unwrap() = true;
    assert_eq!(d.flush_deferred(), Err(DmaError::Iommu));
    assert!(!d.is_empty(), "a refused flush pays nothing");
    *unit.fail_flush.lock().unwrap() = false;
    let before = unit.flushed();
    d.flush_deferred().unwrap();
    assert_eq!((unit.flushed(), d.is_empty()), (before + 1, true));
    d.flush_deferred().unwrap();
    assert_eq!(unit.flushed(), before + 1, "nothing owed, nothing flushed");
}

#[test]
fn next_map_pays_owed_flush() {
    let (mem, unit) = (TestMem::leak(), FakeUnit::leak(PtKind::RiscvSv, 3));
    let mut d = domain(unit, mem, false);
    let bus = map_pages(&mut d, 1)[0];
    d.unmap(bus, 0x1000).unwrap();
    assert_eq!(unit.flushed(), 1);
    let again = d.map(0x8000_0000, 0x1000, Direction::ToDevice).unwrap();
    assert_eq!(unit.flushed(), 2);
    d.flush_deferred().unwrap();
    assert_eq!(unit.flushed(), 2, "the map's flush paid the debt");
    d.unmap(again, 0x1000).unwrap();
    assert!(!d.is_empty(), "the unmap after the payment is owed again");
}

/// **Mutation.** Flushing only when the map changed a leaf leaves the debt owed after a map of already-mapped pages.
#[test]
fn unchanged_map_pays_owed_flush() {
    let (mem, unit) = (TestMem::leak(), FakeUnit::leak(PtKind::RiscvSv, 3));
    let mut d = domain(unit, mem, false);
    let bus = map_pages(&mut d, 2);
    d.unmap(bus[1], 0x1000).unwrap();
    assert_eq!(unit.flushed(), 2);
    d.map(bus[0].0, 0x1000, Direction::ToDevice).unwrap();
    assert_eq!(unit.flushed(), 3, "a map that changed no leaf still pays the owed flush");
    d.flush_deferred().unwrap();
    assert_eq!(unit.flushed(), 3, "nothing is owed after that map");
}

#[test]
fn domain_defaults_to_strict() {
    let (mem, unit) = (TestMem::leak(), FakeUnit::leak(PtKind::RiscvSv, 3));
    let mut d: IoDomain<1> = IoDomain::new(0x18, Flavour::Riscv, unit.fmt, unit, mem, true).unwrap();
    let bus = d.map(0x8000_0000, 0x1000, Direction::ToDevice).unwrap();
    d.unmap(bus, 0x1000).unwrap();
    assert_eq!(unit.flushed(), 2);
}

/// **Mutation.** Dropping the `Strict` assignment in `require_strict` leaves the second unmap owed.
#[test]
fn require_strict_pays_then_flushes() {
    let (mem, unit) = (TestMem::leak(), FakeUnit::leak(PtKind::RiscvSv, 3));
    let mut d = domain(unit, mem, false);
    let bus = map_pages(&mut d, 2);
    d.unmap(bus[0], 0x1000).unwrap();
    let before = unit.flushed();
    d.require_strict().unwrap();
    assert_eq!(unit.flushed(), before + 1, "the owed unmap was not paid");
    d.unmap(bus[1], 0x1000).unwrap();
    assert_eq!(unit.flushed(), before + 2, "a strict domain still defers");
    assert!(d.is_empty());
}

#[test]
fn refused_strict_keeps_debt() {
    let (mem, unit) = (TestMem::leak(), FakeUnit::leak(PtKind::RiscvSv, 3));
    let mut d = domain(unit, mem, false);
    let bus = map_pages(&mut d, 1)[0];
    d.unmap(bus, 0x1000).unwrap();
    *unit.fail_flush.lock().unwrap() = true;
    assert_eq!(d.require_strict(), Err(DmaError::Iommu));
    assert!(!d.is_empty(), "a refused flush must leave the debt");
}

/// `settle` is what `bind::release` and `unmap_and_free` call before the frames go back.
#[test]
fn settle_pays_the_owed_flush() {
    let (mem, unit) = (TestMem::leak(), FakeUnit::leak(PtKind::RiscvSv, 3));
    let mut d = domain(unit, mem, false);
    let bus = map_pages(&mut d, 1)[0];
    d.unmap(bus, 0x1000).unwrap();
    let before = unit.flushed();
    d.settle().unwrap();
    assert_eq!((unit.flushed(), d.is_empty()), (before + 1, true));
}

/// A lazy build wakes at least every `flush_ms`; strict keeps the fault poll's own period.
#[test]
fn lazy_sweep_is_time_bounded() {
    assert_eq!(LAZY.sweep_period_ms(100), FLUSH_MS);
    assert_eq!(Invalidation::Lazy { batch: 4, flush_ms: 3 }.sweep_period_ms(100), 3);
    assert_eq!(LAZY.sweep_period_ms(5), 5);
    assert_eq!(Invalidation::Strict.sweep_period_ms(100), 100);
}
