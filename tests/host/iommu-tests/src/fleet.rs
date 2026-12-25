// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Several units driven at once: each function's orders go to its own, and to no other.

use crate::common::{FakeMmio, TestMem};
use azos_iommu::cover::Covers;
use azos_iommu::fleet::{Down, Driven, Fleet};
use azos_iommu::idmap::Behind;
use azos_iommu::pgtable::{PtFormat, PtKind};
use azos_iommu::{ApicIds, DmaFault, DomainMode, FaultKind, Flavour, IntrMsi, IommuError, UnitHandle};
use std::sync::Mutex;

const FMT: PtFormat = PtFormat { kind: PtKind::Vtd, levels: 3 };
const GRAPHICS: u32 = 0x10;
const NIC: u32 = 0x300;
const DISK: u32 = 0x308;

/// A unit that takes every order and says which came.
struct Fake {
    orders: Mutex<Vec<(&'static str, u32)>>,
    /// It has an interrupt table, and it takes the seal.
    remaps: bool,
    seals: bool,
    fault: u32,
}

impl Fake {
    fn leak(remaps: bool, seals: bool, fault: u32) -> &'static Fake {
        Box::leak(Box::new(Fake { orders: Mutex::new(vec![]), remaps, seals, fault }))
    }
    fn note(&self, what: &'static str, rid: u32) {
        self.orders.lock().unwrap().push((what, rid));
    }
    fn taken(&self) -> Vec<(&'static str, u32)> {
        std::mem::take(&mut self.orders.lock().unwrap())
    }
}

const NO: IommuError = IommuError::Unsupported("the fake says no");

impl UnitHandle for Fake {
    fn attach(&self, dev: u32, _: DomainMode) -> Result<(), IommuError> {
        self.note("attach", dev);
        Ok(())
    }
    fn flush(&self, dev: u32) -> Result<(), IommuError> {
        self.note("flush", dev);
        Ok(())
    }
    fn poll_faults(&self, sink: &mut dyn FnMut(DmaFault)) -> usize {
        sink(DmaFault { device_id: self.fault, fault_addr: 0, kind: FaultKind::UnmappedIova });
        1
    }
    fn intr_remap_enable(&self, _: ApicIds) -> Result<(), IommuError> {
        if self.remaps { Ok(()) } else { Err(NO) }
    }
    fn intr_remap_seal(&self) -> Result<(), IommuError> {
        self.note("seal", 0);
        if self.seals { Ok(()) } else { Err(NO) }
    }
    fn intr_route(&self, rid: u32, _: u8, _: u32) -> Result<IntrMsi, IommuError> {
        self.note("route", rid);
        Ok(IntrMsi { address: 0, data: 0 })
    }
    fn intr_unroute(&self, rid: u32, _: IntrMsi) -> Result<(), IommuError> {
        self.note("unroute", rid);
        Ok(())
    }
}

/// A PC: the graphics behind `a`, everything else behind `b`. 00:00.2 is unit `b` itself.
fn pc(a: &'static Fake, b: &'static Fake) -> Fleet<Covers> {
    let (mut one, mut rest) = (Covers::NONE, Covers::NONE);
    one.add(true, (GRAPHICS as u16, GRAPHICS as u16));
    rest.add(false, (GRAPHICS as u16, GRAPHICS as u16));
    let unit = |u, own, ids| Driven::new(u, Flavour::Vtd, FMT, true, own, ids);
    Fleet::new(vec![unit(a as &dyn UnitHandle, None, one), unit(b as &dyn UnitHandle, Some(2), rest.or_rest(true))].leak(), 0)
}

/// Canary `fleet-first-unit`: a function told to another's unit is held by nothing.
#[test]
fn orders_reach_own_unit() {
    let (a, b) = (Fake::leak(true, true, GRAPHICS), Fake::leak(true, true, NIC));
    let f = pc(a, b);
    for rid in [GRAPHICS, NIC] {
        f.attach(rid, DomainMode::Block).unwrap();
        f.flush(rid).unwrap();
        let msi = f.intr_route(rid, 0x40, 0).unwrap();
        f.intr_unroute(rid, msi).unwrap();
    }
    let of = |rid| vec![("attach", rid), ("flush", rid), ("route", rid), ("unroute", rid)];
    assert_eq!((a.taken(), b.taken()), (of(GRAPHICS), of(NIC)));
    let mut faults = vec![];
    assert_eq!(f.poll_faults(&mut |d| faults.push(d.device_id)), 2);
    assert_eq!(faults, [GRAPHICS, NIC], "every unit is asked");
    assert_eq!((f.is_own(2), f.is_own(NIC)), (true, false));
}

#[test]
fn past_every_unit_refused() {
    let a = Fake::leak(true, true, 0);
    let mut one = Covers::NONE;
    one.add(true, (0x10, 0x10));
    let f = Fleet::new(vec![Driven::new(a as &dyn UnitHandle, Flavour::Vtd, FMT, true, None, one)].leak(), 0);
    assert!(!f.covers(NIC) && f.of(NIC).is_none());
    assert!(f.attach(NIC, DomainMode::Block).is_err() && f.intr_route(NIC, 0x40, 0).is_err());
    assert_eq!((f.attach(NIC, DomainMode::Bypass), f.flush(NIC)), (Ok(()), Ok(())));
    assert!(a.taken().is_empty());
}

/// Canary `fleet-group-across`: one table cannot serve functions two units read.
#[test]
fn one_unit_per_domain() {
    let f = pc(Fake::leak(true, true, 0), Fake::leak(true, true, 0));
    assert!(f.share_a_unit(&[NIC, DISK]) && f.share_a_unit(&[GRAPHICS]));
    assert!(!f.share_a_unit(&[NIC, GRAPHICS]) && !f.share_a_unit(&[]) && !f.share_a_unit(&[0x1_0000, NIC]));
}

/// Canary `fleet-remap-assumed`: the interrupts of a function behind a unit without a table reach any CPU.
#[test]
fn remapping_is_per_unit() {
    let (a, b) = (Fake::leak(false, true, 0), Fake::leak(true, true, 0));
    let f = pc(a, b);
    assert!(!f.remaps(NIC), "not until it is on");
    assert_eq!(f.intr_remap_enable(ApicIds::default()), Ok(()));
    assert_eq!((f.remaps(GRAPHICS), f.remaps(NIC)), (false, true));
    assert_eq!(f.intr_remap_seal(), Ok(()));
    assert!(!a.taken().contains(&("seal", 0)), "there is nothing to seal in it");
    // One that will not refuse the old format does not confine either.
    let f = pc(Fake::leak(true, false, 0), Fake::leak(true, true, 0));
    f.intr_remap_enable(ApicIds::default()).unwrap();
    f.intr_remap_seal().unwrap();
    assert_eq!((f.remaps(GRAPHICS), f.remaps(NIC)), (false, true));
    let none = pc(Fake::leak(false, true, 0), Fake::leak(false, true, 0));
    assert_eq!((none.intr_remap_enable(ApicIds::default()), none.remaps(NIC)), (Err(NO), false));
}

/// Canary `unit-down-absent`: a unit that did not start read as no IOMMU, which lets the functions behind it run unconfined.
#[test]
fn unit_down_is_present() {
    let (none, down) = (Fleet::<Covers>::new(Vec::new().leak(), 0), Fleet::<Covers>::new(Vec::new().leak(), 1));
    assert_eq!((none.present(), down.present()), (false, true));
    assert!(pc(Fake::leak(true, true, 0), Fake::leak(true, true, 0)).present());
    assert!(!down.covers(NIC) && down.attach(NIC, DomainMode::Block).is_err(), "it holds nothing");
    assert_eq!([Down::Registers as u8, Down::Start as u8], [1, 2], "the numbers of the record");
}

/// Two real VT-d units on their own registers: what one is told does not show in the other's table.
#[test]
fn units_keep_their_own_tables() {
    use azos_iommu::vtd::Vtd;
    struct Real(Mutex<Behind<Vtd<FakeMmio>, Covers>>);
    impl UnitHandle for Real {
        fn attach(&self, dev: u32, mode: DomainMode) -> Result<(), IommuError> {
            use azos_iommu::IommuUnit;
            self.0.lock().unwrap().attach(dev, mode)
        }
        fn flush(&self, _: u32) -> Result<(), IommuError> {
            Ok(())
        }
        fn poll_faults(&self, _: &mut dyn FnMut(DmaFault)) -> usize {
            0
        }
    }
    let (mut one, mut rest) = (Covers::NONE, Covers::NONE);
    one.add(true, (GRAPHICS as u16, GRAPHICS as u16));
    rest.add(false, (GRAPHICS as u16, GRAPHICS as u16));
    let make = |ids: Covers| {
        let mem = TestMem::leak();
        let unit = Vtd::new(crate::units::vtd_model(crate::units::VTD_CAP, crate::units::VTD_ECAP), mem, 0x1_0000).unwrap();
        let handle: &'static Real = Box::leak(Box::new(Real(Mutex::new(Behind::new(unit, ids)))));
        (mem, Driven::new(handle as &dyn UnitHandle, Flavour::Vtd, FMT, true, None, ids))
    };
    let ((ma, a), (mb, b)) = (make(one), make(rest.or_rest(true)));
    let f = Fleet::new(vec![a, b].leak(), 0);
    f.attach(GRAPHICS, DomainMode::Translate { root_pa: 0x5000 }).unwrap();
    // The root table is each unit's first page; bus 0's entry is its first two words.
    let bus0 = |m: &TestMem| crate::common::read64(m.page(0), 0) & 1;
    assert_eq!((bus0(ma), bus0(mb)), (1, 0));
}
