// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use azos_iommu::idmap::{Behind, IdMap, Route};
use azos_iommu::pgtable::{PtFormat, PtKind};
use azos_iommu::{DmaFault, DomainMode, FaultKind, Flavour, IommuError, IommuUnit};

const SMMU: u32 = 7;
const OTHER: u32 = 9;

fn cells(rows: &[[u32; 4]]) -> Vec<u8> {
    rows.iter().flatten().flat_map(|c| c.to_be_bytes()).collect()
}

fn map(rows: &[[u32; 4]]) -> IdMap {
    IdMap::parse(&cells(rows), u32::MAX, Some(SMMU)).unwrap()
}

#[test]
fn a_map_row_translates() {
    let identity = map(&[[0, SMMU, 0, 0x1_0000]]);
    assert_eq!(identity.route(0x0100), Route::Unit(0x0100));
    // Two root buses, the second at an offset: 01:00.0 is stream 0x1100.
    let m = map(&[[0, SMMU, 0x400, 0x100], [0x100, SMMU, 0x1100, 0x100]]);
    assert_eq!([m.route(0x18), m.route(0x0100), m.route(0x01ff)], [Route::Unit(0x418), Route::Unit(0x1100), Route::Unit(0x11ff)]);
    assert_eq!(m.route(0x0200), Route::Direct, "past both rows");
    assert_eq!(m.max_id([0x18, 0x0100, 0x0200].into_iter()), 0x1100);
    assert_eq!(IdMap::NONE.route(0), Route::Direct);
}

/// QEMU riscv `virt` with the unit at 00:01.0: its own function is left out.
#[test]
fn a_hole_is_direct() {
    let m = map(&[[0, SMMU, 0, 8], [9, SMMU, 9, 0xffff - 8]]);
    assert_eq!([m.route(7), m.route(8), m.route(9)], [Route::Unit(7), Route::Direct, Route::Unit(9)]);
}

#[test]
fn foreign_rows_left_out() {
    let rows = [[0, SMMU, 0, 0x100], [0x100, OTHER, 0, 0x100]];
    assert_eq!(map(&rows).route(0x0100), Route::Direct);
    let unnamed = |rows: &[[u32; 4]]| IdMap::parse(&cells(rows), u32::MAX, None);
    assert_eq!(unnamed(&rows), None, "which one is driven is not known");
    assert_eq!(unnamed(&rows[..1]).unwrap().route(3), Route::Unit(3));
}

#[test]
fn a_damaged_map_is_refused() {
    let bad = |rows: &[[u32; 4]], mask| assert_eq!(IdMap::parse(&cells(rows), mask, Some(SMMU)), None, "{rows:x?}");
    bad(&[[0, SMMU, 0, 0]], u32::MAX);
    bad(&[[0, SMMU, u32::MAX, 2]], u32::MAX);
    bad(&[[u32::MAX, SMMU, 0, 2]], u32::MAX);
    bad(&[[0, SMMU, 0, 0x10], [0xf, SMMU, 0x100, 1]], u32::MAX);
    bad(&[[0, SMMU, 0, 0x10], [0, OTHER, 0x100, 1]], u32::MAX);
    bad(&[[0x101, SMMU, 0, 1]], 0xff00);
    bad(&[[0, SMMU, 0, 1]; 17], u32::MAX);
    assert_eq!(IdMap::parse(&cells(&[[0, SMMU, 0, 1]])[..15], u32::MAX, Some(SMMU)), None);
}

/// A mask that drops the function bits gives the functions of one device one stream: neither can be confined alone.
#[test]
fn shared_id_is_no_route() {
    let m = IdMap::parse(&cells(&[[0, SMMU, 0, 0x1_0000]]), 0xfff8, Some(SMMU)).unwrap();
    let m = m.with_functions([0x18, 0x19, 0x20].into_iter());
    assert_eq!([m.route(0x18), m.route(0x19), m.route(0x20)], [Route::Shared, Route::Shared, Route::Unit(0x20)]);
    // More shared ids than the map notes: none is trusted.
    let many = m.with_functions((0..32).flat_map(|d| [d << 3, d << 3 | 1]));
    assert_eq!(many.route(31 << 3), Route::Shared);
}

#[derive(Default)]
struct Log {
    attached: Vec<(u32, DomainMode)>,
    flushed: Vec<u32>,
}

impl IommuUnit for &mut Log {
    fn flavour(&self) -> Flavour {
        Flavour::Smmuv3
    }
    fn pt_format(&self) -> PtFormat {
        PtFormat::new(PtKind::ArmLpae, 4)
    }
    fn attach(&mut self, dev: u32, mode: DomainMode) -> Result<(), IommuError> {
        self.attached.push((dev, mode));
        Ok(())
    }
    fn flush(&mut self, dev: u32) -> Result<(), IommuError> {
        self.flushed.push(dev);
        Ok(())
    }
    fn poll_faults(&mut self, sink: &mut dyn FnMut(DmaFault)) -> usize {
        for device_id in [0x1118, 0x5000] {
            sink(DmaFault { device_id, fault_addr: 0x1000, kind: FaultKind::UnmappedIova });
        }
        2
    }
}

#[test]
fn the_unit_sees_device_ids() {
    let mut log = Log::default();
    let mut unit = Behind::new(&mut log, map(&[[0x100, SMMU, 0x1100, 0x100]]));
    unit.attach(0x0118, DomainMode::Block).unwrap();
    unit.flush(0x0118).unwrap();
    let mut faults = vec![];
    assert_eq!(unit.poll_faults(&mut |f| faults.push(f.device_id)), 2);
    assert_eq!(faults, [0x0118, 0x5000], "a fault names the function; an id of no row stays as it is");
    assert_eq!((log.attached, log.flushed), (vec![(0x1118, DomainMode::Block)], vec![0x1118]));
}

#[test]
fn past_the_unit_not_confined() {
    let mut log = Log::default();
    let mut unit = Behind::new(&mut log, map(&[[0x100, SMMU, 0x1100, 0x100]]));
    assert_eq!(unit.attach(0x18, DomainMode::Bypass), Ok(()));
    for mode in [DomainMode::Block, DomainMode::Translate { root_pa: 0x8000_0000 }] {
        assert!(matches!(unit.attach(0x18, mode), Err(IommuError::Unsupported(_))), "{mode:?}");
    }
    assert!(log.attached.is_empty());
}
