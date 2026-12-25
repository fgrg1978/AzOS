// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! One unit driven among several: what it can say of a function behind another.

use azos_iommu::cover::Covers;
use azos_iommu::idmap::{Behind, Route};
use azos_iommu::pgtable::{PtFormat, PtKind};
use azos_iommu::{attach_noting, AttachLog, DmaFault, DomainMode, Flavour, IntrMsi, IommuError, IommuUnit, UnitHandle};
use std::sync::Mutex;

/// The integrated graphics of a PC, 00:02.0, which has a unit of its own.
const GRAPHICS: u32 = 0x10;
const NIC: u32 = 0x300;

/// The catch-all unit of a machine that gives the graphics another.
fn catch_all() -> Covers {
    let mut c = Covers::NONE;
    c.add(false, (GRAPHICS as u16, GRAPHICS as u16));
    c.or_rest(true)
}

/// A unit that takes every order.
#[derive(Default)]
struct Willing {
    attached: Vec<u32>,
    routed: Vec<u32>,
}

impl IommuUnit for Willing {
    fn flavour(&self) -> Flavour {
        Flavour::Vtd
    }
    fn pt_format(&self) -> PtFormat {
        PtFormat::new(PtKind::ArmLpae, 4)
    }
    fn attach(&mut self, dev: u32, _: DomainMode) -> Result<(), IommuError> {
        self.attached.push(dev);
        Ok(())
    }
    fn flush(&mut self, _: u32) -> Result<(), IommuError> {
        Ok(())
    }
    fn poll_faults(&mut self, _: &mut dyn FnMut(DmaFault)) -> usize {
        0
    }
    fn intr_route(&mut self, rid: u32, _: u8, _: u32) -> Result<IntrMsi, IommuError> {
        self.routed.push(rid);
        Ok(IntrMsi { address: 0, data: 0 })
    }
}

struct Handle(Mutex<Behind<Willing, Covers>>);

impl UnitHandle for Handle {
    fn attach(&self, dev: u32, mode: DomainMode) -> Result<(), IommuError> {
        self.0.lock().unwrap().attach(dev, mode)
    }
    fn flush(&self, dev: u32) -> Result<(), IommuError> {
        self.0.lock().unwrap().flush(dev)
    }
    fn poll_faults(&self, sink: &mut dyn FnMut(DmaFault)) -> usize {
        self.0.lock().unwrap().poll_faults(sink)
    }
}

/// Canary `iommu-other-unit-held`: a function behind a unit nobody drives reads as confined, so ring 3 drives it and its DMA
/// reaches every page.
#[test]
fn other_unit_not_held() {
    let unit = Handle(Mutex::new(Behind::new(Willing::default(), catch_all())));
    let mut log = AttachLog::<8>::new();
    for (rid, held) in [(GRAPHICS, false), (NIC, true)] {
        let done = attach_noting(&unit, rid, DomainMode::Block, &mut |how| assert!(log.note(rid, how)));
        assert_eq!((done.is_ok(), log.confines(rid)), (held, held), "{rid:#x}");
        assert!(unit.attach(rid, DomainMode::Bypass).is_ok(), "pass-through is what it has");
    }
    // Two units that claim one function: neither is believed.
    let mut c = catch_all();
    c.add(true, (0, 0x1f));
    assert_eq!([c.route(GRAPHICS), c.route(0x11)], [Route::Direct, Route::Unit(0x11)]);
    assert_eq!(c.route(0x1_0000 | NIC), Route::Direct, "no requester id of this segment");
}

#[test]
fn only_named_functions_without_rest() {
    let mut c = Covers::NONE;
    assert_eq!(c.route(NIC), Route::Direct);
    c.add(true, (0x300, 0x3ff));
    assert_eq!([c.route(0x2ff), c.route(0x300), c.route(0x3ff), c.route(0x400)], [Route::Direct, Route::Unit(0x300), Route::Unit(0x3ff), Route::Direct]);
}

/// A scope of another unit leads through a bridge that is not there: a function that comes later may be the one it names.
#[test]
fn later_function_not_held() {
    let mut c = Covers::NONE;
    c.add(false, (GRAPHICS as u16, GRAPHICS as u16));
    c.add(true, (0x500, 0x5ff));
    let c = c.or_known([0u32, 8, 9, 10, GRAPHICS, NIC, 0x510].into_iter());
    assert_eq!([0, 8, 10, NIC, 0x5ff].map(|r| c.holds(r)), [true; 5]);
    assert_eq!([1, 7, 11, GRAPHICS, 0x301].map(|r| c.holds(r)), [false; 5]);
}

/// Canary `iommu-cover-overflow`: the range that did not fit may be the other unit's.
#[test]
fn range_too_many_holds_nothing() {
    for own in [false, true] {
        let mut c = Covers::NONE;
        for i in 0..200u16 {
            c.add(own, (0x1000 + i, 0x1000 + i));
        }
        let mut c = c.or_rest(true);
        c.add(true, (NIC as u16, NIC as u16));
        assert_eq!([c.route(NIC), c.route(0x1000)], [Route::Direct; 2]);
    }
}

/// Canary `iommu-intr-past-unit`: an interrupt sent through this unit's table by a function behind another is lost there.
#[test]
fn past_unit_gets_no_entry() {
    let mut unit = Behind::new(Willing::default(), catch_all());
    assert!(unit.intr_route(GRAPHICS, 0x40, 0).is_err());
    assert!(unit.intr_route(NIC, 0x41, 0).is_ok());
}
