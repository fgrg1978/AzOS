// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The partition contract (`azos_arch_api::qos`): a tag that does not fit is
//! refused, isolation needs a tag, a controller and a slice of the plan, and
//! the plan's slices are disjoint and cover the bitmask.

use azos_arch_api::qos::{self, Controller, Kind, MmioControllers, Plan, Refusal};

const RDT: Controller = Controller { kind: Kind::Rdt, tag_max: 15, alloc_max: 15, cbm_width: 11 };
const TAG_ONLY: Controller = Controller { kind: Kind::None, tag_max: 4095, alloc_max: 0, cbm_width: 0 };

#[test]
fn unfit_tag_is_refused() {
    assert_eq!(qos::tag(0, 0), Ok(0), "the default partition always fits");
    assert_eq!(qos::tag(3, 0), Err(Refusal::NoController));
    assert_eq!(qos::tag(15, 15), Ok(15));
    assert_eq!(qos::tag(16, 15), Err(Refusal::AboveMax), "masked, 16 would alias partition 0");
    assert_eq!(qos::tag(0x1F, 0xF), Err(Refusal::AboveMax));
}

#[test]
fn isolation_needs_controller_and_slice() {
    assert_eq!(qos::isolation(0, Controller::NONE, None), Ok(()));
    assert_eq!(qos::isolation(1, Controller::NONE, Some((1, 2))), Err(Refusal::NoController));
    assert_eq!(qos::isolation(1, TAG_ONLY, Some((1, 2))), Err(Refusal::TagOnly));
    assert_eq!(qos::isolation(16, RDT, Some((1, 2))), Err(Refusal::AboveMax));
    assert_eq!(qos::isolation(3, RDT, None), Err(Refusal::PlanFull), "an id the boot did not plan");
    assert_eq!(qos::isolation(3, RDT, Some((1, 2))), Ok(()));
    let narrow = Controller { cbm_width: 2, ..RDT };
    assert_eq!(qos::isolation(3, narrow, Some((2, 3))), Err(Refusal::PlanFull), "two bits for three slices");
    assert!(!TAG_ONLY.isolates() && RDT.isolates());
    assert_eq!(Refusal::TagOnly.code(), 2);
}

#[test]
fn plan_slices_are_disjoint() {
    for width in 1u8..=64 {
        for count in 1..=width as usize {
            let mut seen = 0u64;
            for rank in 0..count {
                let m = qos::cbm(width, rank, count).expect("a slice for each rank");
                assert_eq!(seen & m, 0, "slices {width}/{count} overlap at {rank}");
                assert_eq!(m >> m.trailing_zeros() & (m >> m.trailing_zeros()).wrapping_add(1), 0, "not contiguous");
                seen |= m;
            }
            let all = if width == 64 { u64::MAX } else { (1u64 << width) - 1 };
            assert_eq!(seen, all, "slices {width}/{count} do not cover the mask");
        }
    }
    assert_eq!(qos::cbm(4, 0, 5), None);
    assert_eq!(qos::cbm(11, 2, 2), None);
    assert_eq!(qos::cbm(11, 0, 3), Some(0b111));
    assert_eq!(qos::cbm(11, 2, 3), Some(0b111_1100_0000));
}

#[test]
fn plan_sorts_and_bounds_ids() {
    let p = Plan::new();
    let g0 = p.gen();
    assert_eq!(p.publish([5, 0, 3, 5, 9]), 3);
    assert!(p.gen() != g0, "a publish moves the generation");
    assert_eq!(p.rank(0), Some((0, 4)));
    assert_eq!(p.rank(3), Some((1, 4)));
    assert_eq!(p.rank(9), Some((3, 4)));
    assert_eq!(p.rank(7), None);
    let mut seen = Vec::new();
    p.for_each(|id, rank, count| seen.push((id, rank, count)));
    assert_eq!(seen, [(0, 0, 4), (3, 1, 4), (5, 2, 4), (9, 3, 4)]);
    let many: Vec<u16> = (1..=(qos::MAX_PARTITIONS as u16 + 5)).rev().collect();
    assert_eq!(p.publish(many), qos::MAX_PARTITIONS);
    assert_eq!(p.id(0), 1, "the lowest ids are kept");
    assert_eq!(p.rank(qos::MAX_PARTITIONS as u16 + 1), None);
}

#[test]
fn dropped_controller_isolates_nothing() {
    let c = MmioControllers::new();
    assert_eq!(c.common(), (0, 0));
    assert!(c.add(0x1000, 16, 7));
    assert!(c.add(0x2000, 12, 31));
    assert_eq!(c.common(), (12, 7), "the smallest of each");
    c.invalidate();
    assert_eq!(c.common(), (0, 0));
    let full = MmioControllers::new();
    for i in 0..qos::MAX_CONTROLLERS {
        assert!(full.add(i, 8, 3));
    }
    assert!(!full.add(0, 8, 3));
    assert_eq!(full.common(), (0, 0), "one left out keeps its whole cache");
}

#[test]
fn bandwidth_share_never_zero() {
    assert_eq!(qos::share_of(50, 90), 45);
    assert_eq!(qos::share_of(1, 10), 1);
    assert_eq!(qos::share_of(100, 10), 10);
    assert_eq!(qos::share_of(5, 0), 0);
}
