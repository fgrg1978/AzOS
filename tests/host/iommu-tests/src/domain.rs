// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use crate::common::{read64, write64, TestMem};
use azos_dma::{Direction, DmaAddr, DmaError, DomainKind, DomainOps};
use azos_iommu::domain::{IoDomain, KeptList, Region, MAX_KEPT};
use azos_iommu::pgtable::{Perm, PtFormat, PtKind};
use azos_iommu::{DomainMode, Flavour, IommuError, Invalidation, UnitHandle};
use std::sync::Mutex;

pub(crate) struct FakeUnit {
    pub(crate) fmt: PtFormat,
    pub(crate) attached: Mutex<Vec<(u32, DomainMode)>>,
    pub(crate) flushes: Mutex<Vec<u32>>,
    pub(crate) fail_flush: Mutex<bool>,
    pub(crate) fail_flushes: Mutex<u32>,
    pub(crate) refuse_attach: Mutex<Vec<u32>>,
    pub(crate) refuse_block: Mutex<Vec<u32>>,
    pub(crate) refuse_translate: Mutex<Vec<u32>>,
}

impl FakeUnit {
    pub(crate) fn leak(kind: PtKind, levels: u8) -> &'static FakeUnit {
        Box::leak(Box::new(FakeUnit {
            fmt: PtFormat::new(kind, levels),
            attached: Mutex::new(vec![]),
            flushes: Mutex::new(vec![]),
            fail_flush: Mutex::new(false),
            fail_flushes: Mutex::new(0),
            refuse_attach: Mutex::new(vec![]),
            refuse_block: Mutex::new(vec![]),
            refuse_translate: Mutex::new(vec![]),
        }))
    }
    pub(crate) fn flushed(&self) -> usize {
        self.flushes.lock().unwrap().len()
    }
}

impl UnitHandle for FakeUnit {
    fn attach(&self, dev: u32, mode: DomainMode) -> Result<(), IommuError> {
        if self.refuse_attach.lock().unwrap().contains(&dev)
            || (mode == DomainMode::Block && self.refuse_block.lock().unwrap().contains(&dev))
            || (matches!(mode, DomainMode::Translate { .. }) && self.refuse_translate.lock().unwrap().contains(&dev))
        {
            return Err(IommuError::Timeout("fake"));
        }
        self.attached.lock().unwrap().push((dev, mode));
        Ok(())
    }
    fn poll_faults(&self, _sink: &mut dyn FnMut(azos_iommu::DmaFault)) -> usize {
        0
    }
    fn flush(&self, dev: u32) -> Result<(), IommuError> {
        let mut left = self.fail_flushes.lock().unwrap();
        if *self.fail_flush.lock().unwrap() || *left > 0 {
            *left = left.saturating_sub(1);
            return Err(IommuError::Timeout("fake"));
        }
        self.flushes.lock().unwrap().push(dev);
        Ok(())
    }
}

const RO: Perm = Perm { read: true, write: false };
const WO: Perm = Perm { read: false, write: true };
const RW: Perm = Perm { read: true, write: true };
/// Sv39 cannot express write-only, so the doorbell reads back read-write.
const WO_OR_RW: Perm = RW;

/// Read permissions at `iova` via public format accessors, independent of the mapping code.
/// The first allocated page is the translation root.
pub(crate) fn walk(mem: &TestMem, fmt: PtFormat, iova: u64) -> Option<(u64, Perm)> {
    let mut table = mem.page(0);
    for level in (0..fmt.levels).rev() {
        let e = read64(table, ((iova >> (12 + 9 * level as u32)) & 0x1ff) as usize);
        if !fmt.is_present(e) {
            return None;
        }
        if level == 0 {
            return Some((fmt.entry_pa(e), fmt.leaf_perm(e)));
        }
        table = fmt.entry_pa(e);
    }
    None
}

fn domain<const N: usize>(unit: &'static FakeUnit, mem: &'static TestMem) -> IoDomain<N> {
    IoDomain::new(0x18, Flavour::Riscv, unit.fmt, unit, mem, true).unwrap()
}

#[test]
fn enable_points_the_device_at_the_tables_root() {
    let (mem, unit) = (TestMem::leak(), FakeUnit::leak(PtKind::RiscvSv, 3));
    let mut d: IoDomain<4> = domain(unit, mem);
    assert!(unit.attached.lock().unwrap().is_empty(), "nothing is attached before enable()");
    d.enable().unwrap();
    assert_eq!(*unit.attached.lock().unwrap(), vec![(0x18, DomainMode::Translate { root_pa: mem.page(0) })]);
    assert_eq!(DomainOps::kind(&d), DomainKind::Iommu("riscv-iommu"));
}

#[test]
fn an_interrupt_doorbell_is_one_writable_page_opened_once() {
    let (mem, unit) = (TestMem::leak(), FakeUnit::leak(PtKind::RiscvSv, 3));
    let mut d: IoDomain<1> = domain(unit, mem);
    // The IMSIC file of hart 0 on QEMU virt: an MMIO page, not RAM.
    d.allow_msi(0x2800_0010).unwrap();
    assert_eq!(walk(mem, unit.fmt, 0x2800_0000), Some((0x2800_0000, WO_OR_RW)));
    assert_eq!(walk(mem, unit.fmt, 0x2800_1000), None, "only that page");
    d.allow_msi(0x2800_0010).unwrap();
    d.allow_msi(0x2800_0ff8).unwrap();
}

#[test]
fn map_reaches_exactly_the_pages_of_the_buffer_with_the_direction_s_permission() {
    let (mem, unit) = (TestMem::leak(), FakeUnit::leak(PtKind::RiscvSv, 3));
    let mut d: IoDomain<4> = domain(unit, mem);
    // 0x8000_0f00 + 0x300 straddles two pages.
    let bus = d.map(0x8000_0f00, 0x300, Direction::ToDevice).unwrap();
    assert_eq!(bus, DmaAddr(0x8000_0f00), "IOVA == physical");
    assert_eq!(walk(mem, unit.fmt, 0x8000_0000), Some((0x8000_0000, RO)));
    assert_eq!(walk(mem, unit.fmt, 0x8000_1000), Some((0x8000_1000, RO)));
    assert_eq!(walk(mem, unit.fmt, 0x7fff_f000), None, "the page before is not reachable");
    assert_eq!(walk(mem, unit.fmt, 0x8000_2000), None, "nor the page after");
    assert_eq!(unit.flushed(), 1, "one flush for the whole mapping, though it changed two pages");
}

#[test]
fn unmap_removes_the_pages_and_flushes() {
    let (mem, unit) = (TestMem::leak(), FakeUnit::leak(PtKind::Vtd, 4));
    let mut d: IoDomain<4> = domain(unit, mem);
    let bus = d.map(0x8000_0000, 0x2000, Direction::FromDevice).unwrap();
    assert_eq!(walk(mem, unit.fmt, 0x8000_0000), Some((0x8000_0000, WO)));
    d.unmap(bus, 0x2000).unwrap();
    assert_eq!(walk(mem, unit.fmt, 0x8000_0000), None);
    assert_eq!(walk(mem, unit.fmt, 0x8000_1000), None);
    assert_eq!(unit.flushed(), 2, "the mapping and the unmapping");
    assert_eq!(d.unmap(bus, 0x2000), Err(DmaError::NotMapped), "double unmap");
    assert_eq!(unit.flushed(), 2, "a refused unmap flushes nothing");
}

#[test]
fn a_shared_page_stays_until_the_last_mapping_and_takes_the_union_of_permissions() {
    let (mem, unit) = (TestMem::leak(), FakeUnit::leak(PtKind::Vtd, 4));
    let mut d: IoDomain<4> = domain(unit, mem);
    // Two buffers in one page: one the device reads, one it writes.
    let a = d.map(0x8000_0000, 0x100, Direction::ToDevice).unwrap();
    assert_eq!(walk(mem, unit.fmt, 0x8000_0000), Some((0x8000_0000, RO)));
    let b = d.map(0x8000_0800, 0x100, Direction::FromDevice).unwrap();
    assert_eq!(walk(mem, unit.fmt, 0x8000_0000), Some((0x8000_0000, RW)), "union");
    assert_eq!(unit.flushed(), 2, "the permission of a present page changed");
    d.unmap(a, 0x100).unwrap();
    assert_eq!(walk(mem, unit.fmt, 0x8000_0000), Some((0x8000_0000, WO)), "the reader went, the writer stays");
    assert_eq!(unit.flushed(), 3);
    d.unmap(b, 0x100).unwrap();
    assert_eq!(walk(mem, unit.fmt, 0x8000_0000), None);
}

#[test]
fn mapping_the_same_buffer_twice_changes_nothing_the_unit_could_have_cached() {
    let (mem, unit) = (TestMem::leak(), FakeUnit::leak(PtKind::ArmLpae, 4));
    let mut d: IoDomain<2> = domain(unit, mem);
    d.map(0x8000_0000, 0x1000, Direction::Bidirectional).unwrap();
    assert_eq!(unit.flushed(), 1);
    d.map(0x8000_0000, 0x1000, Direction::Bidirectional).unwrap();
    assert_eq!(unit.flushed(), 1, "the entry did not change");
    assert_eq!(d.map(0x8000_4000, 0x1000, Direction::ToDevice), Err(DmaError::TableFull));
}

#[test]
fn a_page_that_was_not_present_is_flushed_when_it_becomes_present() {
    // First mappings invalidate cached "not present" entries (VT-d CAP.CM, AMD-Vi NpCache).
    for (kind, levels) in [(PtKind::Vtd, 4), (PtKind::AmdVi, 4), (PtKind::RiscvSv, 3), (PtKind::ArmLpae, 4)] {
        let (mem, unit) = (TestMem::leak(), FakeUnit::leak(kind, levels));
        let mut d: IoDomain<4> = domain(unit, mem);
        d.map(0x8000_0000, 0x1000, Direction::ToDevice).unwrap();
        assert_eq!(unit.flushed(), 1, "{kind:?}");
        d.map(0x9000_0000, 0x1000, Direction::ToDevice).unwrap();
        assert_eq!(unit.flushed(), 2, "{kind:?} a second fresh page");
    }
}

#[test]
fn table_full_and_bad_ranges_are_reported() {
    let (mem, unit) = (TestMem::leak(), FakeUnit::leak(PtKind::RiscvSv, 3));
    let mut d: IoDomain<2> = domain(unit, mem);
    assert_eq!(d.map(0x8000_0000, 0, Direction::ToDevice), Err(DmaError::BadRange));
    assert_eq!(d.map(u64::MAX - 8, 64, Direction::ToDevice), Err(DmaError::BadRange));
    d.map(0x8000_0000, 8, Direction::ToDevice).unwrap();
    d.map(0x8000_1000, 8, Direction::ToDevice).unwrap();
    assert_eq!(d.map(0x8000_2000, 8, Direction::ToDevice), Err(DmaError::TableFull));
    assert_eq!(walk(mem, unit.fmt, 0x8000_2000), None, "the refused mapping left nothing behind");
}

#[test]
fn a_domain_s_records_are_not_carried_on_the_stack_it_is_built_on() {
    let one = core::mem::size_of::<IoDomain<1>>();
    assert_eq!(core::mem::size_of::<IoDomain<1024>>(), one, "records inline: a ring-3 driver's first map overflows its stack");
    assert!(one <= 512, "a domain is {one} bytes");
    let (mem, unit) = (TestMem::leak(), FakeUnit::leak(PtKind::RiscvSv, 3));
    let mut d: IoDomain<64> = domain(unit, mem);
    for i in 0..64u64 {
        d.map(0x8000_0000 + i * 0x1000, 8, Direction::ToDevice).unwrap();
    }
    assert_eq!(d.map(0x8010_0000, 8, Direction::ToDevice), Err(DmaError::TableFull), "N records, no more");
}

#[test]
fn an_address_the_table_cannot_cover_is_refused_and_leaves_no_entry() {
    let (mem, unit) = (TestMem::leak(), FakeUnit::leak(PtKind::RiscvSv, 3));
    let mut d: IoDomain<1> = domain(unit, mem);
    assert_eq!(d.map(1 << 40, 0x1000, Direction::ToDevice), Err(DmaError::OutsideRam));
    assert_eq!(d.map(0x8000_0000, 0x1000, Direction::ToDevice), Ok(DmaAddr(0x8000_0000)));
}

#[test]
fn running_out_of_table_memory_rolls_the_mapping_back() {
    let (mem, unit) = (TestMem::leak(), FakeUnit::leak(PtKind::RiscvSv, 3));
    let mut d: IoDomain<2> = domain(unit, mem);
    d.map(0x8000_0000, 0x1000, Direction::ToDevice).unwrap(); // root + 2 tables
    mem.set_limit(mem.count());
    // A buffer in another 1 GiB region needs new tables.
    assert_eq!(d.map(0xc000_0000, 0x1000, Direction::ToDevice), Err(DmaError::NoMemory));
    assert_eq!(d.map(0x8000_2000, 0x1000, Direction::ToDevice), Ok(DmaAddr(0x8000_2000)), "the failed mapping is not recorded");
    assert_eq!(walk(mem, unit.fmt, 0xc000_0000), None);
    assert_eq!(walk(mem, unit.fmt, 0x8000_0000), Some((0x8000_0000, RO)), "the earlier mapping is intact");
}

#[test]
fn a_unit_that_will_not_flush_fails_the_unmap_loudly() {
    let (mem, unit) = (TestMem::leak(), FakeUnit::leak(PtKind::RiscvSv, 3));
    let mut d: IoDomain<2> = domain(unit, mem);
    let bus = d.map(0x8000_0000, 0x1000, Direction::ToDevice).unwrap();
    *unit.fail_flush.lock().unwrap() = true;
    assert_eq!(d.unmap(bus, 0x1000), Err(DmaError::Iommu));
}

#[test]
fn a_flush_is_due_when_any_page_changed_not_only_the_last() {
    let (mem, unit) = (TestMem::leak(), FakeUnit::leak(PtKind::Vtd, 4));
    let mut d: IoDomain<4> = domain(unit, mem);
    // X covers two pages, Y re-covers the second with the same permission.
    let x = d.map(0x8000_0000, 0x2000, Direction::ToDevice).unwrap();
    d.map(0x8000_1000, 0x1000, Direction::ToDevice).unwrap();
    assert_eq!(unit.flushed(), 1, "only the first mapping changed anything");
    // Dropping X removes the first page and leaves the second as it was.
    d.unmap(x, 0x2000).unwrap();
    assert_eq!(walk(mem, unit.fmt, 0x8000_0000), None);
    assert_eq!(walk(mem, unit.fmt, 0x8000_1000), Some((0x8000_1000, RO)));
    assert_eq!(unit.flushed(), 2, "the first page's translation went away");
}

#[test]
fn a_function_translates_only_once_its_driver_enabled_its_domain() {
    let unit = FakeUnit::leak(PtKind::RiscvSv, 3);
    let mem = TestMem::leak();
    let mut d = IoDomain::<8>::new(0x18, Flavour::Riscv, unit.fmt, unit, mem, true).unwrap();
    assert!(!d.enabled());
    assert_eq!(azos_iommu::settle(true, d.enabled(), false), azos_iommu::Settled::PassThrough);
    assert_eq!(azos_iommu::settle(false, d.enabled(), false), azos_iommu::Settled::Blocked);
    d.enable().unwrap();
    assert!(d.enabled());
    assert_eq!(azos_iommu::settle(true, d.enabled(), false), azos_iommu::Settled::Translating);
    // A driver that gave up after enabling is no driver.
    assert_eq!(azos_iommu::settle(false, d.enabled(), false), azos_iommu::Settled::Blocked);
}

#[test]
fn a_flush_that_failed_is_reported_by_unmap() {
    let (mem, unit) = (TestMem::leak(), FakeUnit::leak(PtKind::RiscvSv, 3));
    let mut d = IoDomain::<8>::new(0x18, Flavour::Riscv, unit.fmt, unit, mem, true).unwrap();
    let bus = d.map(0x8000_0000, 4096, Direction::Bidirectional).unwrap();
    *unit.fail_flush.lock().unwrap() = true;
    assert_eq!(d.unmap(bus, 4096), Err(DmaError::Iommu));
}

#[test]
fn an_unmap_that_fails_midway_keeps_the_domain_non_empty() {
    let (mem, unit) = (TestMem::leak(), FakeUnit::leak(PtKind::RiscvSv, 3));
    let mut d: IoDomain<2> = domain(unit, mem);
    let bus = d.map(0x801f_f000, 0x2000, Direction::ToDevice).unwrap();
    let l1 = unit.fmt.entry_pa(read64(mem.page(0), 2));
    write64(l1, 1, 0x7);
    assert_eq!(d.unmap(bus, 0x2000), Err(DmaError::Iommu));
    assert!(!d.is_empty(), "the first page is unmapped but the second may still be reachable");
    assert_eq!(d.unmap(bus, 0x2000), Err(DmaError::Iommu), "the buffer stays recorded so the unmap can be retried");
}

#[test]
fn lazy_unmap_retry_forces_flush() {
    let (mem, unit) = (TestMem::leak(), FakeUnit::leak(PtKind::RiscvSv, 3));
    let mut d: IoDomain<2> = domain(unit, mem).with_invalidation(Invalidation::Lazy { batch: 8, flush_ms: 10 });
    let bus = d.map(0x801f_f000, 0x2000, Direction::ToDevice).unwrap();
    let l1 = unit.fmt.entry_pa(read64(mem.page(0), 2));
    let good = read64(l1, 1);
    write64(l1, 1, 0x7);
    assert_eq!(d.unmap(bus, 0x2000), Err(DmaError::Iommu));
    assert_eq!(unit.flushed(), 1, "the failed unmap flushed nothing");
    write64(l1, 1, good);
    d.unmap(bus, 0x2000).unwrap();
    assert_eq!(unit.flushed(), 2, "the page the failed unmap dropped may still be cached");
    assert!(d.is_empty());
}

mod storage {
    use super::{domain, walk, FakeUnit, RW};
    use crate::common::TestMem;
    use azos_dma::owned::MapLog;
    use azos_dma::{Direction, DmaAddr, DmaDomain, DmaError, DomainKind, DomainOps};
    use azos_iommu::domain::IoDomain;
    use azos_iommu::pgtable::PtKind;
    use std::sync::Mutex;

    /// The `&self` domain a driver holds, as the kernel locks it.
    struct Locked(Mutex<IoDomain<16>>);

    impl DmaDomain for Locked {
        fn map(&self, pa: u64, len: usize, dir: Direction) -> Result<DmaAddr, DmaError> {
            self.0.lock().unwrap().map(pa, len, dir)
        }
        fn unmap(&self, bus: DmaAddr, len: usize) -> Result<(), DmaError> {
            self.0.lock().unwrap().unmap(bus, len)
        }
        fn settle(&self) -> Result<(), DmaError> {
            self.0.lock().unwrap().settle()
        }
        fn coherent(&self) -> bool {
            true
        }
        fn kind(&self) -> DomainKind {
            self.0.lock().unwrap().kind()
        }
        fn enable(&self) -> Result<(), DmaError> {
            self.0.lock().unwrap().enable()
        }
        fn allow_msi(&self, doorbell: u64) -> Result<(), DmaError> {
            self.0.lock().unwrap().allow_msi(doorbell)
        }
    }

    /// A driver that declares it maps all its DMA gets a domain of its own; one that does not hands the device
    /// physical addresses and stays unconfined; no driver blocks; an opt-out or the unit's own function passes.
    /// Canary: `declared-dma-ignored-canary` places a declaring driver as a physical-address one.
    #[test]
    fn only_declared_drivers_get_domains() {
        use azos_iommu::{place, Placement};
        assert_eq!(place(false, false, Some(true)), Placement::Translate);
        assert_eq!(place(false, false, Some(false)), Placement::Unconfined, "a driver that hands physical addresses");
        assert_eq!(place(false, false, None), Placement::Block, "no kernel driver");
        assert_eq!(place(true, false, Some(true)), Placement::Bypass, "IOMMU_BYPASS wins");
        assert_eq!(place(false, true, None), Placement::Bypass, "the unit's own function");
    }

    /// Map queue and staging pages before enabling the domain. A failed bring-up must unwind the mapped pages.
    /// Test that an unmapped PRP2 stays unreachable.
    #[test]
    fn controller_reaches_only_mapped_pages() {
        let (mem, unit) = (TestMem::leak(), FakeUnit::leak(PtKind::RiscvSv, 3));
        let dom = Locked(Mutex::new(domain::<16>(unit, mem)));
        let mut log: MapLog<8> = MapLog::new();
        let (sq, cq, data) = (0x8000_0000u64, 0x8000_1000u64, 0x8000_2000u64);
        let sq_bus = log.map(&dom, sq, 0x1000, Direction::ToDevice).unwrap();
        let cq_bus = log.map(&dom, cq, 0x1000, Direction::FromDevice).unwrap();
        let data_bus = log.map(&dom, data, 0x1000, Direction::Bidirectional).unwrap();
        dom.enable().unwrap();
        assert_eq!(unit.attached.lock().unwrap().len(), 1, "the unit is pointed at the table");
        for (bus, pa) in [(sq_bus, sq), (cq_bus, cq), (data_bus, data)] {
            assert_eq!(walk(mem, unit.fmt, bus.0).map(|(p, _)| p), Some(pa));
        }
        assert_eq!(walk(mem, unit.fmt, data_bus.0).map(|(_, p)| p), Some(RW));
        let unmapped = 0x8000_3000u64;
        assert_eq!(walk(mem, unit.fmt, unmapped), None, "a PRP naming a page nobody mapped is refused");

        assert_eq!(log.unmap_all(&dom), 0);
        for bus in [sq_bus, cq_bus, data_bus] {
            assert_eq!(walk(mem, unit.fmt, bus.0), None, "after a failed bring-up the pages are not reachable");
        }
    }
}

/// What the firmware keeps: a picture that is read, and a page that is read and written.
const PICTURE: Region = Region { pa: 0x8000_0800, len: 0x1800, perm: RO };
const SHARED: Region = Region { pa: 0x9000_0000, len: 0x1000, perm: RW };

/// Canary `kept-region-unmapped`: a domain without what the firmware keeps for its device.
#[test]
fn kept_memory_outlives_driver_maps() {
    let (mem, unit) = (TestMem::leak(), FakeUnit::leak(PtKind::RiscvSv, 3));
    let mut d: IoDomain<4> = domain(unit, mem).with_kept([PICTURE, SHARED, SHARED].into_iter()).unwrap();
    let at = |iova| walk(mem, unit.fmt, iova);
    let kept = |d: &IoDomain<4>| {
        assert!(d.is_empty(), "it is no mapping of a driver's");
        assert_eq!([0x8000_0000, 0x8000_1000, 0x9000_0000].map(at), [Some((0x8000_0000, RO)), Some((0x8000_1000, RO)), Some((0x9000_0000, RW))]);
        assert_eq!([0, 0x7fff_f000, 0x8000_2000, 0x9000_1000].map(at), [None; 4], "and nothing else");
    };
    kept(&d);
    let bus = d.map(0x8000_1000, 0x2000, Direction::Bidirectional).unwrap();
    assert_eq!((at(0x8000_1000), at(0x8000_2000)), (Some((0x8000_1000, RW)), Some((0x8000_2000, RW))));
    d.unmap(bus, 0x2000).unwrap();
    kept(&d);
}

/// Canary `kept-memory-unbounded`: a table that lies gives a device all of memory.
#[test]
fn kept_memory_is_bounded() {
    let mem = TestMem::leak();
    let unit = FakeUnit::leak(PtKind::RiscvSv, 3);
    let made = |kept: &[Region]| domain::<4>(unit, mem).with_kept(kept.iter().copied()).err();
    let at = |pa, len| Region { pa, len, perm: RO };
    assert_eq!(made(&[at(0, (1 << 30) + 1)]), Some(DmaError::BadRange));
    assert_eq!(made(&[at(0, 0x1000), at(1 << 30, 1 << 30)]), Some(DmaError::BadRange), "together");
    assert_eq!(made(&[at(u64::MAX - 0xfff, 0x1000)]), Some(DmaError::BadRange), "off the end");
    assert_eq!(made(&[at(0x1000, 0)]), Some(DmaError::BadRange));
    let many: Vec<Region> = (0..=MAX_KEPT as u64).map(|i| at(i << 12, 0x1000)).collect();
    assert_eq!((made(&many[1..]), made(&many)), (None, Some(DmaError::TableFull)));
}

/// Canary `kept-function-to-ring3`: a ring-3 driver's device writes memory the firmware reads.
#[test]
fn kept_function_stays_kernel() {
    static ALL: [(u32, Option<Region>); 3] = [(0x10, Some(PICTURE)), (0xa0, None), (0x10, Some(SHARED))];
    let list = KeptList::new(&ALL);
    assert_eq!([0x10, 0xa0, 0x300].map(|r| list.open_to_ring3(r)), [false, false, true], "also one whose region was not opened");
    assert_eq!([0x10, 0xa0, 0x300].map(|r| list.of(r).collect::<Vec<_>>()), [vec![PICTURE, SHARED], vec![], vec![]]);
}
