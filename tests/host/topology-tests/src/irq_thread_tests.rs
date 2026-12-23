// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The `[irq_thread.CLASS]` rows: which kernel lines have a thread of their own, and the share admission books for it.

use azos_decision::Verdict;
use azos_topology::boot_admission::{deadline_step_threaded, DeadlineOutcome};
use azos_topology::deadline::{Booking, LevelOrder};
use azos_topology::parser::IRQ_THREAD_MINOR;
use azos_topology::{AdmissionError, DeadlineRefusal, IrqLineClass, ParseError, RowKind, Topology, MAX_IRQ_THREADS};

use crate::topo_rows::{parse_with, round_trip, SCHED};

const DISK: &str = "[irq_thread.disk]\ncpu = 1\npriority = 4\nruntime_us = 200\nperiod_us = 1000\n";
const NET: &str = "[irq_thread.net]\ncpu = 0\npriority = 7\nruntime_us = 300\nperiod_us = 1000\n";

fn parse(minor: u16, body: &str) -> (Box<Topology<'static>>, Result<(), ParseError>) {
    let text: &'static str = Box::leak(format!("format = \"1.{minor}\"\n{body}").into_boxed_str());
    parse_with(SCHED, text)
}

fn rows(body: &str) -> Box<Topology<'static>> {
    let (t, r) = parse(IRQ_THREAD_MINOR, body);
    assert_eq!(r, Ok(()));
    t
}

/// A disk's line does not wait behind the network's: each class with a row has its own thread, the others share the first.
///
/// **Canary.** `irq-thread-shared-canary`: every class answers 0.
#[test]
fn class_has_its_thread() {
    let t = rows(&format!("{DISK}{NET}"));
    assert_eq!(t.irq_thread_of(IrqLineClass::Disk), 1);
    assert_eq!(t.irq_thread_of(IrqLineClass::Net), 2);
    assert_eq!(t.irq_thread_of(IrqLineClass::Console), 0);
    let disk = t.irq_threads()[0].booking();
    assert_eq!(disk, Booking { cpu: 1, runtime_us: 200, period_us: 1000, level: 4, band: true });
    assert_eq!(round_trip(&t), None, "the emitter writes the rows back");
    assert!(MAX_IRQ_THREADS >= 2, "the default build has room for both");
}

fn step(t: &Topology<'_>, cpus: usize, threaded: bool) -> azos_topology::boot_admission::DeadlineStep {
    let shared = Booking { cpu: 0, runtime_us: 100, period_us: 1000, level: 9, band: true };
    deadline_step_threaded(t, cpus, LevelOrder::Edf, &[], Some(shared), threaded)
}

/// The share of each row is in its CPU's load beside the shared thread's, and threads that together do not fit a CPU refuse the boot.
///
/// **Canary.** `irq-book-skipped-canary`: no load is booked.
#[test]
fn thread_share_is_booked() {
    let t = rows(&format!("{DISK}{NET}"));
    match step(&t, 2, true).outcome {
        DeadlineOutcome::Admitted(r) => assert_eq!(r.cpu_load_ppm[..2], [400_000, 200_000]),
        o => panic!("{o:?}"),
    }
    let over = rows(&NET.replace("runtime_us = 300", "runtime_us = 1000"));
    let refused = step(&over, 2, true);
    assert!(matches!(refused.outcome, DeadlineOutcome::Refused(AdmissionError::Deadline(DeadlineRefusal::KernelShare { cpu: 0 }))), "{:?}", refused.outcome);
}

/// A row this machine cannot honour stops the boot: a CPU it does not have, or a kernel that does not thread its lines.
///
/// Mutation: drop either half of the test in `deadline_step_threaded`.
#[test]
fn unserved_thread_row_is_refused() {
    let t = rows(DISK);
    for (cpus, threaded) in [(1, true), (2, false)] {
        let s = step(&t, cpus, threaded);
        assert!(matches!(s.outcome, DeadlineOutcome::Refused(AdmissionError::BadRow(RowKind::IrqThread))), "{:?}", s.outcome);
        assert_eq!(s.receipts().next().map(|r| (r.verdict, r.numbers[0])), Some((Verdict::Refuse, 0)));
    }
    assert!(matches!(step(&t, 2, true).outcome, DeadlineOutcome::Admitted(_)));
    assert!(matches!(step(&rows(""), 1, false).outcome, DeadlineOutcome::Admitted(_)), "no row, nothing asked");
}

/// Mutation: drop one comparison of `push_irq_thread`, or the minor's arm in the parser.
#[test]
fn bad_thread_rows_are_refused() {
    let with = |a: &str, b: &str| parse(IRQ_THREAD_MINOR, &DISK.replace(a, b)).1;
    let bad = Err(ParseError::Admission(AdmissionError::BadRow(RowKind::IrqThread)));
    assert_eq!(with("priority = 4", "priority = 0"), bad);
    assert_eq!(with("priority = 4", "priority = 12"), bad, "outside the real-time band");
    assert_eq!(with("runtime_us = 200", "runtime_us = 0"), bad);
    assert_eq!(with("runtime_us = 200", "runtime_us = 1001"), bad);
    assert_eq!(with("period_us = 1000", "period_us = 199"), bad);
    assert_eq!(with("period_us = 1000", "period_us = 100001"), bad);
    assert_eq!(with("cpu = 1", "cpu = 64"), Err(ParseError::BadValue));
    assert_eq!(with("cpu = 1\n", ""), Err(ParseError::MissingField));
    assert_eq!(with("[irq_thread.disk]", "[irq_thread.gps]"), Err(ParseError::UnknownSection));
    let twice = parse(IRQ_THREAD_MINOR, &format!("{DISK}{DISK}")).1;
    assert_eq!(twice, Err(ParseError::Admission(AdmissionError::DuplicateRow(RowKind::IrqThread))));
    assert_eq!(parse(IRQ_THREAD_MINOR - 1, DISK).1, Err(ParseError::UnknownSection), "an older file says it");
}
