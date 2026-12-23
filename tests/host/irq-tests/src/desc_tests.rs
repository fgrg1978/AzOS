// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Host tests of the interrupt descriptor table.

use azos_irq::desc::{index_in, Ack, BindError, DescTable, Delivery, Spec, Step, LPI_INTID_FIRST};
use std::cell::Cell;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

const N: usize = 16;

fn spec(owner: u32) -> Spec {
    Spec { owner, port: owner * 2, epoch: owner * 3, key: owner as u64 * 5, cpu: owner % 4, budgeted: false, edge: true }
}

fn now(_at: u64) -> bool {
    true
}

fn level(owner: u32) -> Spec {
    Spec { edge: false, ..spec(owner) }
}

/// A number nobody holds, and one past the table, are counted and queue nothing.
///
/// Mutation: index the table unchecked, or drop the `miss` count in `DescTable::deliver`: a panic, or the count stays 0.
#[test]
fn unknown_hwirq_counts_spurious() {
    let t = DescTable::<N>::new();
    assert_eq!(t.deliver(5), Delivery::Spurious);
    assert_eq!(t.deliver(N as u32 + 100), Delivery::Spurious);
    assert_eq!(t.spurious(), 2);
    assert_eq!(t.read(5), None);
    assert_eq!(t.bind(N as u32, spec(1), now), Err(BindError::Range));
    assert!(!t.unbind(N as u32, 1, 0) && !t.throttle(N as u32) && !t.move_cpu(N as u32, 1, || {}));
}

/// A bound line is delivered once, then reads busy until its owner ACKs.
///
/// Mutation: drop the `IN_SERVICE` test in `DescTable::deliver`: the second delivery is `Taken` again.
#[test]
fn delivery_marks_in_service() {
    let t = DescTable::<N>::new();
    t.bind(7, spec(3), now).expect("bound");
    assert_eq!(t.deliver(7), Delivery::Taken(spec(3)));
    assert_eq!(t.deliver(7), Delivery::Busy);
    assert_eq!(t.delivered(7), 1);
    let mut unmasked = 0;
    assert_eq!(t.ack(7, 3, || panic!("a delivery is waiting")), Ack::Replay(spec(3)));
    assert_eq!(t.ack(7, 3, || unmasked += 1), Ack::Unmask);
    assert_eq!(unmasked, 1);
    assert_eq!(t.deliver(7), Delivery::Taken(spec(3)));
}

/// A message that comes while the line is in service is not lost: the ACK answers it with a replay, once, and only then unmasks.
///
/// Mutation: leave no mark in the `Busy` arm of `DescTable::deliver` (canary `irq-desc-pending-lost-canary`): the ACK unmasks and the
/// second message is gone. Clear `IN_SERVICE` on a replaying ACK: the replay's own ACK reads idle.
#[test]
fn edge_in_service_is_replayed() {
    let t = DescTable::<N>::new();
    t.bind(7, spec(3), now).expect("bound");
    assert_eq!(t.deliver(7), Delivery::Taken(spec(3)));
    assert_eq!(t.deliver(7), Delivery::Busy);
    assert_eq!(t.deliver(7), Delivery::Busy, "two arrivals are one replay");
    assert_eq!(t.ack(7, 3, || panic!("masked by the replay")), Ack::Replay(spec(3)));
    assert_eq!(t.delivered(7), 2);
    assert_eq!(t.deliver(7), Delivery::Busy, "the replay is in service");
    assert_eq!(t.ack(7, 3, || {}), Ack::Replay(spec(3)));
    let mut unmasked = 0;
    assert_eq!(t.ack(7, 3, || unmasked += 1), Ack::Unmask);
    assert_eq!((unmasked, t.delivered(7)), (1, 3));
    assert_eq!(t.ack(7, 3, || panic!("idle")), Ack::Idle);
}

/// A pending mark belongs to the binding that was delivered: the next owner does not replay it.
///
/// Mutation: keep `state` across `DescTable::bind`: the new owner's first ACK replays an event that was never its own.
#[test]
fn pending_dies_with_the_binding() {
    let t = DescTable::<N>::new();
    t.bind(7, spec(3), now).expect("bound");
    assert_eq!(t.deliver(7), Delivery::Taken(spec(3)));
    assert_eq!(t.deliver(7), Delivery::Busy);
    assert!(t.unbind(7, 3, 0));
    t.bind(7, spec(4), now).expect("rebound");
    assert_eq!(t.deliver(7), Delivery::Taken(spec(4)));
    assert_eq!(t.ack(7, 4, || {}), Ack::Unmask);
}

/// An ACK from another owner, or for an idle line, unmasks nothing. The unmask runs inside the descriptor's hold.
///
/// Mutation: call `unmask` after the hold drops in `DescTable::ack`: the closure finds the hold free. Skip the owner test: the stranger unmasks.
#[test]
fn ack_unmasks_inside_hold() {
    let t = DescTable::<N>::new();
    t.bind(7, spec(3), now).expect("bound");
    assert_eq!(t.ack(7, 3, || panic!("nothing was delivered")), Ack::Idle);
    assert_eq!(t.deliver(7), Delivery::Taken(spec(3)));
    assert_eq!(t.ack(7, 4, || panic!("not the owner")), Ack::NotBound);
    assert_eq!(t.ack(8, 3, || panic!("unbound")), Ack::NotBound);
    let inside = Cell::new(false);
    assert_eq!(t.ack(7, 3, || inside.set(t.locked(7))), Ack::Unmask);
    assert!(inside.get(), "the unmask ran outside the hold");
    assert!(!t.locked(7));
}

/// A line the budget holds stays masked at its ACK, and comes back at the replenishment only if nobody is serving it.
///
/// Mutation: ignore `HELD` in `DescTable::ack`: the ACK unmasks a line whose budget is spent.
#[test]
fn held_line_stays_masked() {
    let t = DescTable::<N>::new();
    t.bind(7, spec(3), now).expect("bound");
    assert_eq!(t.deliver(7), Delivery::Taken(spec(3)));
    assert!(t.throttle(7));
    assert_eq!(t.ack(7, 3, || panic!("held")), Ack::Held);
    let mut unmasked = 0;
    assert!(t.replenish(7, || unmasked += 1), "it was held");
    assert_eq!(unmasked, 1);
    assert!(!t.replenish(7, || panic!("not held")));
    assert_eq!(t.deliver(7), Delivery::Taken(spec(3)));
    assert!(t.throttle(7));
    assert!(t.replenish(7, || panic!("in service: the ACK unmasks")));
    assert_eq!(t.ack(7, 3, || unmasked += 1), Ack::Unmask);
}

/// A move enables a line nobody serves, and never one in service or held: that waits for its ACK.
///
/// Mutation: call `enable` unconditionally in `DescTable::move_cpu`: the in-service line is enabled on the new CPU.
#[test]
fn move_keeps_service_line_masked() {
    let t = DescTable::<N>::new();
    t.bind(7, spec(3), now).expect("bound");
    let mut enabled = 0;
    assert!(t.move_cpu(7, 2, || enabled += 1));
    assert_eq!((enabled, t.read(7).map(|s| s.cpu)), (1, Some(2)));
    assert_eq!(t.deliver(7), Delivery::Taken(Spec { cpu: 2, ..spec(3) }));
    assert!(t.move_cpu(7, 1, || panic!("in service")));
    assert_eq!(t.read(7).map(|s| s.cpu), Some(1), "the route still moves");
    assert_eq!(t.ack(7, 3, || enabled += 1), Ack::Unmask);
    assert!(t.throttle(7));
    assert!(t.move_cpu(7, 0, || panic!("held")));
    assert!(!t.move_cpu(9, 0, || panic!("unbound")));
}

/// Another owner cannot take a bound line, and the line's service state is its owner's until it lets go.
///
/// Mutation: let `DescTable::bind` overwrite a bound descriptor: the second bind succeeds and the in-service line is Taken again.
#[test]
fn owner_change_is_refused() {
    let t = DescTable::<N>::new();
    t.bind(7, spec(3), now).expect("bound");
    assert_eq!(t.deliver(7), Delivery::Taken(spec(3)));
    assert_eq!(t.bind(7, spec(4), now), Err(BindError::Taken));
    assert_eq!(t.bind(7, spec(3), now), Err(BindError::Taken));
    assert_eq!(t.deliver(7), Delivery::Busy);
    assert!(!t.unbind(7, 4, 0), "not the owner");
    assert!(t.unbind(7, 3, 0));
    t.bind(7, spec(4), now).expect("free again");
    assert_eq!(t.deliver(7), Delivery::Taken(spec(4)), "the old owner's service state went with it");
    assert_eq!(t.ack(7, 3, || panic!("the old owner")), Ack::NotBound);
    assert_eq!(t.delivered(7), 1);
}

/// An unbound descriptor is not reused while a reader of its old contents may still hold them.
///
/// Mutation: ignore `grace` in `DescTable::bind` (canary `irq-desc-stale-read-canary`): the rebind succeeds inside the grace period.
#[test]
fn rebind_waits_for_grace() {
    let t = DescTable::<N>::new();
    t.bind(7, spec(3), now).expect("bound");
    assert!(t.unbind(7, 3, 10));
    assert_eq!(t.read(7), None);
    assert_eq!(t.bind(7, spec(4), |at| at < 10), Err(BindError::Retiring));
    assert_eq!(t.bind(7, spec(4), |at| at < 11), Ok(()));
    assert_eq!(t.read(7), Some(spec(4)));
    t.bind(8, spec(5), |_| false).expect("a descriptor never used has nothing to wait for");
}

/// A delivery that read one binding and finds another in its place marks the new one, once, and hands it its own contents.
///
/// Mutation: mark without the generation test in `DescTable::deliver_at` (canary `irq-desc-stale-mark-canary`): the old owner's contents come back.
#[test]
fn mark_follows_the_binding() {
    let t = DescTable::<N>::new();
    t.bind(7, spec(3), now).expect("bound");
    let mut once = true;
    let got = t.deliver_at(7, |_| {
        if std::mem::take(&mut once) {
            assert!(t.unbind(7, 3, 0));
            t.bind(7, spec(4), now).expect("rebound");
        }
    });
    assert_eq!(got, Delivery::Taken(spec(4)));
    assert_eq!(t.deliver(7), Delivery::Busy, "marked once");
    assert_eq!(t.delivered(7), 1);
    let mut once = true;
    let gone = t.deliver_at(7, |_| {
        if std::mem::take(&mut once) {
            assert!(t.unbind(7, 4, 0));
        }
    });
    assert_eq!(gone, Delivery::Spurious, "unbound under the delivery");
}

/// Readers racing a writer that binds and unbinds the same line see a whole binding or none, never a mix of two.
///
/// Mutation: drop the odd step of `seq` in `Desc::write`: a reader copies fields of two owners.
#[test]
fn readers_see_whole_bindings() {
    let t = Arc::new(DescTable::<N>::new());
    let stop = Arc::new(AtomicBool::new(false));
    let readers: Vec<_> = (0..3)
        .map(|_| {
            let (t, stop) = (t.clone(), stop.clone());
            std::thread::spawn(move || {
                let mut seen = 0u64;
                while !stop.load(Ordering::Acquire) {
                    if let Some(s) = t.read(3) {
                        assert_eq!(s, spec(s.owner), "a torn binding");
                        seen += 1;
                    }
                    if let Delivery::Taken(s) = t.deliver(3) {
                        assert_eq!(s, spec(s.owner), "a torn delivery");
                    }
                }
                seen
            })
        })
        .collect();
    for i in 1..20_000u32 {
        t.bind(3, spec(i), |_| true).expect("grace over");
        assert!(t.unbind(3, i, 0));
    }
    stop.store(true, Ordering::Release);
    for r in readers {
        r.join().expect("reader");
    }
}

/// An ACK that lands between a delivery reading the state and writing it is neither lost nor doubled: the delivery re-reads and is
/// taken, or the mark it made is the ACK's replay.
///
/// Mutation: write the mark with a plain store in `DescTable::deliver_at` instead of the compare-and-swap: the ACK's clear is undone
/// and the line reads in service for ever.
#[test]
fn ack_between_read_and_mark() {
    let t = DescTable::<N>::new();
    t.bind(7, spec(3), now).expect("bound");
    assert_eq!(t.deliver(7), Delivery::Taken(spec(3)));
    let mut once = true;
    let got = t.deliver_at(7, |step| {
        if step == Step::Loaded && std::mem::take(&mut once) {
            assert_eq!(t.ack(7, 3, || {}), Ack::Unmask);
        }
    });
    assert_eq!(got, Delivery::Taken(spec(3)), "the line was free when the mark landed");
    assert_eq!(t.ack(7, 3, || {}), Ack::Unmask);
    assert_eq!(t.delivered(7), 2);
}

/// A delivery that marks pending just before the ACK is answered by that ACK; one that comes just after is a new delivery.
///
/// Mutation: let `DescTable::ack` clear `IN_SERVICE` without looking at `PENDING`: the first message after the ACK's read is dropped.
#[test]
fn mark_races_the_ack() {
    let t = DescTable::<N>::new();
    t.bind(7, spec(3), now).expect("bound");
    assert_eq!(t.deliver(7), Delivery::Taken(spec(3)));
    let mut once = true;
    let got = t.deliver_at(7, |step| {
        if step == Step::Loaded && std::mem::take(&mut once) {
            assert_eq!(t.ack(7, 3, || {}), Ack::Unmask);
            assert_eq!(t.deliver(7), Delivery::Taken(spec(3)));
        }
    });
    assert_eq!(got, Delivery::Busy, "the state changed under the stale read: marked pending, not lost");
    assert_eq!(t.ack(7, 3, || {}), Ack::Replay(spec(3)));
    assert_eq!(t.ack(7, 3, || {}), Ack::Unmask);
}

/// A level line is masked while it is in service, so a delivery that finds it so is not a second message: nothing is marked and the
/// ACK only unmasks. A held edge line replays at its ACK all the same.
///
/// Mutation: mark pending whatever `Spec::edge` says (the `!spec.edge` test in `DescTable::deliver_at`): the level line replays.
#[test]
fn level_line_has_no_pending() {
    let t = DescTable::<N>::new();
    t.bind(6, level(3), now).expect("bound");
    assert_eq!(t.deliver(6), Delivery::Taken(level(3)));
    assert_eq!(t.deliver(6), Delivery::Busy);
    let mut unmasked = 0;
    assert_eq!(t.ack(6, 3, || unmasked += 1), Ack::Unmask);
    assert_eq!(unmasked, 1);
    t.bind(7, spec(3), now).expect("bound");
    assert_eq!(t.deliver(7), Delivery::Taken(spec(3)));
    assert!(t.throttle(7));
    assert_eq!(t.deliver(7), Delivery::Busy);
    assert_eq!(t.ack(7, 3, || panic!("held")), Ack::Replay(spec(3)));
    assert_eq!(t.ack(7, 3, || panic!("held")), Ack::Held);
}

/// A wired number is its own index and an LPI INTID is its distance from the first LPI, after the wired descriptors; the gap between, and
/// both ends, have none.
///
/// Mutation: index an LPI by its INTID (`8192` against 1024 wired descriptors answers `None`), or let the wired test use `<=`: the end rows go red.
#[test]
fn lpi_follows_wired_descs() {
    assert_eq!(index_in(0, 1024, 256), Some(0));
    assert_eq!(index_in(1023, 1024, 256), Some(1023));
    assert_eq!(index_in(1024, 1024, 256), None, "past the wired ones");
    assert_eq!(index_in(LPI_INTID_FIRST - 1, 1024, 256), None, "the gap");
    assert_eq!(index_in(LPI_INTID_FIRST, 1024, 256), Some(1024));
    assert_eq!(index_in(LPI_INTID_FIRST + 255, 1024, 256), Some(1279));
    assert_eq!(index_in(LPI_INTID_FIRST + 256, 1024, 256), None, "past the LPI ones");
    assert_eq!(index_in(LPI_INTID_FIRST, 1024, 0), None, "no LPI descriptors off aarch64");
}

/// A bind reports the era it took, and a wrap of the part a capability keeps only once the descriptor has been bound before.
///
/// Mutation: drop the `USED` test in `bind_era`: the first bind near the mask reports a wrap. Compare `era & mask` with another value: no
/// wrap is reported.
#[test]
fn era_wrap_is_reported() {
    const MASK: u32 = (1 << 21) - 1;
    let t = DescTable::<N>::new();
    t.set_era_for_host_tests(3, MASK - 1);
    assert_eq!(t.bind_era(3, spec(1), now, MASK), Ok((MASK, false)), "never bound before: nothing to sweep");
    assert!(t.unbind(3, 1, 0));
    assert_eq!(t.era(3), None, "unbound");
    assert_eq!(t.bind_era(3, spec(2), now, MASK), Ok(((MASK + 2), true)), "round to the first generation again");
    assert_eq!(t.era(3), Some(MASK + 2));
    assert!(t.unbind(3, 2, 0));
    assert_eq!(t.bind_era(3, spec(2), now, MASK), Ok((MASK + 4, false)));
}

/// The ACK answers a pending edge before the entry got to mask the line: the line is not masked, or nobody would open it again.
///
/// Mutation: mask whatever the state says (`irq-edge-mask-unchecked-canary`).
#[test]
fn answered_edge_is_not_masked() {
    let t = DescTable::<N>::new();
    t.bind(7, spec(3), now).expect("bound");
    assert_eq!(t.deliver(7), Delivery::Taken(spec(3)));
    assert_eq!(t.deliver(7), Delivery::Busy);
    let mut masks = 0;
    t.while_pending(7, || masks += 1);
    assert_eq!(masks, 1);
    assert_eq!(t.ack(7, 3, || {}), Ack::Replay(spec(3)));
    assert_eq!(t.ack(7, 3, || {}), Ack::Unmask);
    t.while_pending(7, || masks += 1);
    assert_eq!(masks, 1, "masked after its ACK");
}
