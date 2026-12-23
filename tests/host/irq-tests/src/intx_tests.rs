// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Host tests of the shared-line mediator on a fake PCI 2.3 function table.

use azos_irq::intx::{Ack, Mediator, Pci2, Policy, Refuse, UNCLAIMED_MAX};
use std::cell::RefCell;
use std::collections::HashMap;

#[derive(Clone, Copy, Default)]
struct Func {
    raised: bool,
    off: bool,
    readable: bool,
    sticks: bool,
}

#[derive(Default)]
struct Bus(RefCell<HashMap<u32, Func>>);

impl Bus {
    fn add(&self, f: u32, readable: bool, sticks: bool) {
        self.0.borrow_mut().insert(f, Func { readable, sticks, ..Func::default() });
    }
    fn raise(&self, f: u32) {
        self.0.borrow_mut().get_mut(&f).unwrap().raised = true;
    }
    fn silent(&self, f: u32) -> bool {
        self.0.borrow()[&f].off
    }
}

impl Pci2 for Bus {
    fn interrupt_status(&self, f: u32) -> Option<bool> {
        let b = self.0.borrow();
        let s = b.get(&f)?;
        s.readable.then_some(s.raised)
    }
    fn interrupt_disable(&self, f: u32, off: bool) -> Option<bool> {
        let mut b = self.0.borrow_mut();
        let s = b.get_mut(&f)?;
        if s.sticks {
            s.off = off;
        }
        Some(s.off)
    }
}

const POLICY: Policy = Policy { share: true, budget: 4 };
type M = Mediator<2, 4>;

/// Two sharers on line 5; the numbers of their places.
fn two(bus: &Bus, m: &mut M) -> (u32, u32) {
    bus.add(10, true, true);
    bus.add(11, true, true);
    let a = m.join(5, 10, 1, true, bus, POLICY).unwrap();
    let b = m.join(5, 11, 2, true, bus, POLICY).unwrap();
    assert!(a.1 && b.1 && a.0 != b.0);
    (a.0, b.0)
}

/// Only the sharer whose function raised the line is delivered to.
///
/// Mutation: deliver to every sharer (`intx-mediator-deliver-all-canary`): the other owner is named.
#[test]
fn only_the_raiser_is_delivered() {
    let (bus, mut m) = (Bus::default(), M::new());
    let (_, pb) = two(&bus, &mut m);
    bus.raise(11);
    let d = m.deliver(5, &bus);
    assert_eq!(d.functions, [None, Some((11, pb)), None, None]);
    assert!(bus.silent(11) && !bus.silent(10), "the raiser is held silent until its answer");
}

/// A function that cannot be silenced, read, or listed does not share.
///
/// Mutation: skip the probe in `join`: the first two cases are admitted.
#[test]
fn unsafe_sharers_are_refused() {
    let (bus, mut m) = (Bus::default(), M::new());
    bus.add(20, true, false);
    bus.add(21, false, true);
    bus.add(22, true, true);
    assert_eq!(m.join(5, 20, 3, true, &bus, POLICY), Err(Refuse::NoMasking));
    assert_eq!(m.join(5, 21, 3, true, &bus, POLICY), Err(Refuse::NoStatus));
    assert_eq!(m.join(5, 22, 3, false, &bus, POLICY), Err(Refuse::NotListed));
    assert_eq!(m.join(5, 22, 3, true, &bus, Policy { share: false, ..POLICY }), Err(Refuse::Off));
    assert_eq!(m.sharers(5), 0);
    assert!(!bus.silent(20), "a refused function is left as it was");
}

/// An owner that answers without a delivery loses its place, and the other sharer is untouched.
///
/// Mutation: keep the place after the false claim (`intx-false-claim-keeps-line-canary`): the second answer is a claim again, not unknown.
#[test]
fn false_claim_loses_the_line() {
    let (bus, mut m) = (Bus::default(), M::new());
    let (pa, pb) = two(&bus, &mut m);
    assert_eq!(m.ack(10, pa, &bus), Ack::FalseClaim);
    assert_eq!(m.ack(10, pa, &bus), Ack::Unknown);
    assert_eq!(m.ejected(), 1);
    assert!(bus.silent(10));
    bus.raise(11);
    assert_eq!(m.deliver(5, &bus).functions[1], Some((11, pb)));
}

/// A storming sharer is cut off at its own function and the line stays open for the other.
///
/// Mutation: never decrement the budget in `deliver`: the storm gets every interrupt.
#[test]
fn storm_is_bounded_per_sharer() {
    let (bus, mut m) = (Bus::default(), M::new());
    let (pa, pb) = two(&bus, &mut m);
    let mut stormed = 0u32;
    for _ in 0..1_000_000 {
        bus.raise(10);
        let d = m.deliver(5, &bus);
        if d.functions[0].is_some() {
            stormed += 1;
            assert_eq!(m.ack(10, pa, &bus), Ack::Done);
        }
        assert!(!d.mask_line);
    }
    assert_eq!(stormed, POLICY.budget);
    assert!(bus.silent(10));
    bus.raise(11);
    assert_eq!(m.deliver(5, &bus).functions[1], Some((11, pb)), "the other sharer is still served");
    m.replenish(&bus, POLICY);
    assert!(!bus.silent(10));
    bus.raise(10);
    assert_eq!(m.deliver(5, &bus).functions[0], Some((10, pa)));
}

/// A line that nobody raised for long enough is masked by the kernel.
///
/// Mutation: never count the unclaimed run: the line stays open.
#[test]
fn unclaimed_line_is_masked() {
    let (bus, mut m) = (Bus::default(), M::new());
    let _ = two(&bus, &mut m);
    for _ in 0..UNCLAIMED_MAX - 1 {
        assert!(!m.deliver(5, &bus).mask_line);
    }
    assert!(m.deliver(5, &bus).mask_line);
}

/// An unbinding owner leaves its function silent and the line when it was the last.
///
/// Mutation: leave the place after `leave`: the sharer count stays.
#[test]
fn leaving_silences_and_frees() {
    let (bus, mut m) = (Bus::default(), M::new());
    let (pa, pb) = two(&bus, &mut m);
    assert!(m.leave(10, pa, &bus));
    assert!(bus.silent(10));
    assert_eq!(m.sharers(5), 1);
    assert!(m.leave(11, pb, &bus));
    assert_eq!(m.sharers(5), 0);
    assert!(!m.leave(11, pb, &bus));
}

/// A task asking for its own place again keeps it; another one is refused.
///
/// Mutation: refuse the same owner (`join` answers `Taken` to it): the first assert fails.
#[test]
fn same_owner_keeps_one_place() {
    let (bus, mut m) = (Bus::default(), M::new());
    let (pa, _) = two(&bus, &mut m);
    assert_eq!(m.join(5, 10, 1, true, &bus, POLICY), Ok((pa, false)));
    assert_eq!(m.join(5, 10, 9, true, &bus, POLICY), Err(Refuse::Taken));
    assert_eq!(m.sharers(5), 2);
}

/// An answer for another place than the one holding the function touches nothing: the real delivery is still open.
///
/// Mutation: ignore the place (`intx-ack-ignores-owner-canary`): the stranger's answer closes the delivery.
#[test]
fn stranger_answer_is_unknown() {
    let (bus, mut m) = (Bus::default(), M::new());
    let (_, pb) = two(&bus, &mut m);
    bus.raise(11);
    assert_eq!(m.deliver(5, &bus).functions[1], Some((11, pb)));
    assert_eq!(m.ack(11, pb + 100, &bus), Ack::Unknown);
    assert!(bus.silent(11), "the delivery to the owner is still open");
    assert!(!m.leave(11, pb + 100, &bus), "a stranger cannot free the place");
    assert_eq!(m.sharers(5), 2);
    assert_eq!(m.ack(11, pb, &bus), Ack::Done);
}

/// A delivery that could not be queued is given back without a verdict on the sharer, even when its answer came first.
///
/// Mutation: answer instead of giving back (`ack`): the sharer is ejected.
#[test]
fn undelivered_is_not_a_claim() {
    let (bus, mut m) = (Bus::default(), M::new());
    let (pa, pb) = two(&bus, &mut m);
    bus.raise(10);
    assert_eq!(m.deliver(5, &bus).functions[0], Some((10, pa)));
    assert_eq!(m.ack(10, pa, &bus), Ack::Done);
    m.undeliver(10, pa, &bus);
    assert_eq!(m.sharers(5), 2, "the place stays");
    assert!(m.holds(10, pa) && !m.holds(10, pb));
    assert_eq!(m.deliver(5, &bus).functions[0], Some((10, pa)));
    m.undeliver(10, pa, &bus);
    assert!(!bus.silent(10), "a delivery given back opens the function");
    assert_eq!(m.deliver(5, &bus).functions[0], Some((10, pa)), "and no answer is owed for it");
}

/// A place that went and came back is a new place: the number of the old one frees nothing of the new one.
///
/// Mutation: leave by function only (`intx-ack-ignores-owner-canary`): the old number removes the new place.
#[test]
fn old_place_cannot_free_new() {
    let (bus, mut m) = (Bus::default(), M::new());
    bus.add(10, true, true);
    let (first, made) = m.join(5, 10, 1, true, &bus, POLICY).unwrap();
    assert!(made && m.leave(10, first, &bus));
    let (second, made) = m.join(5, 10, 1, true, &bus, POLICY).unwrap();
    assert!(made && second != first);
    assert!(!m.leave(10, first, &bus));
    assert!(m.holds(10, second) && !m.holds(10, first));
}
