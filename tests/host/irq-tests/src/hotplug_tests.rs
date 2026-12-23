// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What a CPU that stops leaves behind: no interrupt of its own, or it does not stop.

use crate::tests::{bind, binding, setup};
use azos_irq::fake::{self, FakeChip};
use azos_irq::hotplug::{come_back, leave};
use azos_irq::lines::{self, Ack, StoreError};
use azos_irq::managed::{self, Vector};
use azos_irq::shared;
use azos_irq::IrqChip;
use std::sync::atomic::{AtomicU32, Ordering};

const CHIP: FakeChip = FakeChip::NEW;
const OWNER: u32 = 61;
const LINE: u32 = 9;

fn cpu_of(line: u32) -> Option<u32> {
    lines::irq_binding_cpu(line)
}

/// Where the test's queue vector points.
static POINTED: AtomicU32 = AtomicU32::new(0);

fn point(_arg: u32, cpu: Option<u32>) -> bool {
    POINTED.store(cpu.unwrap_or(u32::MAX), Ordering::Relaxed);
    true
}

fn four_online() {
    managed::reset_for_host_tests();
    azos_percpu::set_possible(&azos_percpu::CpuMask::first_n(4));
    (0..4).for_each(|c| assert!(azos_percpu::set_cpu_online(c, true)));
}

/// One line the controller refuses keeps the CPU, and what had moved is back: the other line, the queue's vector, and where a bind lands.
///
/// Mutants `offline-refused-move-goes-on`, `offline-refusal-keeps-moves`.
#[test]
fn refused_move_keeps_the_cpu() {
    let _g = setup();
    four_online();
    for home in [0, 1] {
        assert!(managed::manage(Vector { desc: 0, device: 1, home, arg: home, point: if home == 1 { point } else { |_, _| true } }, home));
    }
    POINTED.store(1, Ordering::Relaxed);
    bind(LINE, OWNER, 1, false);
    bind(LINE + 1, OWNER, 1, false);
    fake::refuse(LINE + 1);
    let kept = leave(&CHIP, 1, 0).expect_err("the CPU may stop with a line on it");
    assert_eq!((kept.lines, kept.failed, kept.stuck), (1, 1, Some(LINE + 1)));
    assert_eq!((cpu_of(LINE), cpu_of(LINE + 1)), (Some(1), Some(1)), "the CPU stayed without its line");
    assert_eq!(POINTED.load(Ordering::Relaxed), 1, "the CPU stayed without its queue's vector");
    bind(LINE + 2, OWNER, 1, false);
    assert_eq!(cpu_of(LINE + 2), Some(1), "a CPU that stayed takes no bind");
    managed::reset_for_host_tests();
}

/// A controller that takes a CPU for the line on its own takes the one that leaves: the line did not move.
///
/// Mutant `offline-counts-where-asked`.
#[test]
fn line_kept_by_chip_stays() {
    struct Sticky;
    impl IrqChip for Sticky {
        const LPI_DESCS: usize = 0;

        fn line_limit(&self) -> u32 { u32::MAX }

        fn open_cpu(&self, _cpu: u32, _lines: u32) -> bool { true }

        fn ipi_work(&self) {}
        fn claim(&self, cpu: u32) -> Option<u32> {
            CHIP.claim(cpu)
        }
        fn complete(&self, cpu: u32, line: u32) {
            CHIP.complete(cpu, line)
        }
        fn mask(&self, line: u32) {
            CHIP.mask(line)
        }
        fn unmask(&self, line: u32) {
            CHIP.unmask(line)
        }
        fn bindable(&self, line: u32) -> bool {
            CHIP.bindable(line)
        }
        fn owned(&self, line: u32) -> bool {
            CHIP.owned(line)
        }
        fn route_user(&self, line: u32, _cpu: u32) -> Option<u32> {
            CHIP.route_user(line, 1)
        }
        fn release_user(&self, line: u32) {
            CHIP.release_user(line)
        }
        fn loses_masked_edge(&self, line: u32) -> bool {
            CHIP.loses_masked_edge(line)
        }
        fn move_kernel(&self, line: u32, from: u32, to: u32) -> bool {
            CHIP.move_kernel(line, from, to)
        }
        fn retrigger(&self, line: u32, cpu: u32) {
            CHIP.retrigger(line, cpu)
        }
    }
    let _g = setup();
    bind(LINE, OWNER, 1, false);
    assert_eq!(leave(&Sticky, 1, 0).map_err(|m| m.stuck), Err(Some(LINE)));
    unbind(LINE);
    assert_eq!(shared::route(&CHIP, LINE + 1, 1), Some(1));
    assert_eq!(leave(&Sticky, 1, 0).map_err(|m| m.stuck), Err(Some(LINE + 1)));
}

#[test]
fn late_sharer_follows_takeover() {
    let _g = setup();
    leave(&CHIP, 2, 1).unwrap();
    assert_eq!(shared::route(&CHIP, LINE, 2), Some(1));
    assert!(fake::take_log().contains(&fake::Op::Route(LINE, 1)));
    assert_eq!(come_back(&CHIP, 2, true).lines, 1);
    assert_eq!(shared::cpu_of(LINE), Some(2));
}

#[test]
fn refused_shared_line_is_named() {
    let _g = setup();
    assert_eq!(shared::route(&CHIP, LINE, 1), Some(1));
    bind(LINE + 1, OWNER, 1, false);
    fake::refuse(LINE);
    let kept = leave(&CHIP, 1, 0).unwrap_err();
    assert_eq!((kept.failed, kept.stuck), (1, Some(LINE)));
    assert_eq!((shared::cpu_of(LINE), cpu_of(LINE + 1)), (Some(1), Some(1)));
}

#[test]
fn budgeted_sharer_allows_offline() {
    let _g = setup();
    assert_eq!(shared::route(&CHIP, LINE, 0), Some(0));
    // A second sharer stored its binding but has yet to learn the line's CPU.
    let sharer = lines::IrqBinding { msi: true, shared: true, hw: LINE, ..binding(0x8000_8001, OWNER, 1, true) };
    lines::store_with_wrap(sharer, |_| panic!("unexpected wrap"), |_| true, |_| {}).unwrap();
    assert_eq!(leave(&CHIP, 1, 0).unwrap().lines, 0);
    assert_eq!(shared::route(&CHIP, LINE, 1), Some(0));
}

/// A bind that chose the CPU before it left and stores after lands where the others went, and goes home with them.
///
/// Mutants `bind-lands-on-a-gone-cpu`, `cpu-back-still-away`.
#[test]
fn late_bind_follows_the_others() {
    let _g = setup();
    assert!(leave(&CHIP, 1, 0).is_ok());
    let chosen_before = binding(LINE, OWNER, 1, false);
    lines::store_with_wrap(chosen_before, |_| panic!("unexpected wrap"), |_| true, |_| {}).expect("stored");
    assert_eq!(cpu_of(LINE), Some(0), "the line is on a stopped CPU");
    assert_eq!(come_back(&CHIP, 1, true).lines, 1);
    assert_eq!(cpu_of(LINE), Some(1), "the line did not come home");
    bind(LINE + 1, OWNER, 1, false);
    assert_eq!(cpu_of(LINE + 1), Some(1));
}

/// A budgeted line belongs on its reservation's CPU: while it is bound there the CPU does not stop, and once the CPU has left a bind of one
/// is refused and pays nothing. A message, which names its CPU already, is refused too.
///
/// Mutants `offline-skips-budgeted`, `bind-budgeted-moves`, `bind-gone-cpu-keeps-charge`.
#[test]
fn budgeted_line_keeps_its_cpu() {
    let _g = setup();
    bind(LINE, OWNER, 1, true);
    assert_eq!(leave(&CHIP, 1, 0).map_err(|m| m.stuck), Err(Some(LINE)));
    assert_eq!(cpu_of(LINE), Some(1));

    assert!(leave(&CHIP, 2, 0).is_ok());
    let mut message = binding(0x8000_0003, OWNER, 2, false);
    message.msi = true;
    for late in [binding(LINE + 1, OWNER, 2, true), message] {
        let held = std::cell::Cell::new(0);
        let r = lines::store_with_wrap(late, |_| panic!("unexpected wrap"), |_| { held.set(held.get() + 1); true }, |_| held.set(held.get() - 1));
        assert_eq!(r.err(), Some(StoreError::CpuGone));
        assert_eq!((held.get(), cpu_of(late.irq)), (0, None));
    }
}

/// The refusals of `line` on record, by owner.
fn stranded(line: u32) -> Vec<u32> {
    use azos_decision::{numbers::LineWhy, Rule, Verdict};
    let mut v = Vec::new();
    azos_decision::for_each(|r| {
        if r.rule == Rule::LineGrant as u8 && r.verdict == Verdict::Deny as u8 && r.n == [u64::from(line), 0, LineWhy::CpuGone.code()] {
            v.push(r.subject);
        }
    });
    v
}

/// A line in service when its CPU left moves at its acknowledgement. If the controller refuses then, the line and its owner are named; it
/// stays open for the CPU's return. On a CPU that is there a refusal loses nothing and is not recorded.
///
/// Mutant `offline-stranded-unnamed`.
#[test]
fn stranded_line_is_named() {
    const HERE: u32 = LINE + 10;
    const GONE: u32 = LINE + 11;
    let _g = setup();
    for line in [HERE, GONE] {
        bind(line, OWNER, 1, false);
        fake::raise(line);
        assert_eq!(CHIP.claim(1), Some(line));
        CHIP.mask(line);
        assert!(lines::deliver(&CHIP, line).is_some());
    }
    lines::irq_move_cpu(&CHIP, 1, 2, false);
    fake::refuse(HERE);
    assert_eq!(lines::ack_unmask(&CHIP, HERE, OWNER), Ack::Unmask);
    assert_eq!(stranded(HERE), Vec::<u32>::new(), "a line whose CPU is there was given up");
    assert!(leave(&CHIP, 1, 0).is_err(), "the line that stayed keeps the CPU");

    unbind(HERE);
    assert!(leave(&CHIP, 1, 0).is_ok(), "a line in service moves later");
    fake::refuse(GONE);
    assert_eq!(lines::ack_unmask(&CHIP, GONE, OWNER), Ack::Unmask);
    assert_eq!(stranded(GONE), [OWNER]);
    assert!(!fake::is_masked(GONE), "the line stays shut when its CPU is back");
}

fn unbind(line: u32) {
    let mut table = lines::IRQ_BINDINGS.lock_irqsave();
    let i = table.position_of(line, |_| true).expect("bound");
    table.clear(i);
}

/// A vector the table of managed ones has no room for is moved by nobody, so its CPU stays.
///
/// Mutant `offline-ignores-fixed-vector`.
#[test]
fn unmanaged_vector_keeps_its_cpu() {
    let _g = setup();
    four_online();
    let vector = |home| Vector { desc: 0, device: 1, home, arg: 0, point: |_, _| true };
    while managed::manage(vector(0), 0) {}
    assert!(leave(&CHIP, 3, 0).is_ok(), "nothing is on it");
    assert!(!managed::manage(vector(2), 2));
    assert_eq!(leave(&CHIP, 2, 0).map_err(|m| (m.failed, m.stuck)), Err((1, None)));
    managed::reset_for_host_tests();
}
