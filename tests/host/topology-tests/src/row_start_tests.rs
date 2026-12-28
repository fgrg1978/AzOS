// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `crates/core/syscall/src/row_start.rs`, the real file, over the real rows and labels: what a spawn and the autorun loader give
//! the task that starts from a row.

use std::cell::RefCell;

use azos_abi::ipc_msg::{LABEL_AGENT, LABEL_REMOTE};
use azos_sched::class::SchedClass;
use azos_sched::rt::Reservation;
use azos_topology::{parse_caps, parse_sched, MaybeStr, PrincipalKind, Topology};

use crate::endpoint::label;
use crate::row_start::{apply, judge, may_start, Refusal, Scheduler, Start, TopoSched, MIN_TASK_PRIORITY};

const ROW: &str = "ROW.ELF";
const STARTER: u32 = 61_000;
const TASK: u32 = 61_001;
const RESERVED: Reservation = Reservation { runtime_us: 1_000, period_us: 10_000, deadline_us: 0, cpu_mask: 0, band: true, level: 5 };

/// The row `ROW.ELF`, which names itself an agent, in `class`. `warp` is a class no kernel schedules.
fn topo(class: &'static [u8]) -> Box<Topology<'static>> {
    const SCHED: &[u8] = b"\
[class.hard_rt]
cpu_budget_min_pct  = 50
cpu_budget_max_pct  = 100
policy              = \"fair\"
priority_range      = [4, 23]

[class.warp]
cpu_budget_min_pct  = 50
cpu_budget_max_pct  = 100
policy              = \"fair\"
priority_range      = [16, 23]

";
    let mut t = Box::new(Topology::empty());
    parse_sched(SCHED, &mut t).expect("the classes parse");
    t.push_task(MaybeStr::from_bytes(ROW.as_bytes()), MaybeStr::from_bytes(class), 5, &[]).expect("the row");
    assert!(t.set_last_task_principal(Some(PrincipalKind::Agent)));
    t
}

/// Two live tasks nobody has labelled. The caller holds the serial lock.
fn tasks() {
    label::__reset_for_tests();
    azos_sched::shim_bind(STARTER, azos_sched::task::MAX_TASKS - 2);
    azos_sched::shim_bind(TASK, azos_sched::task::MAX_TASKS - 1);
}

#[derive(Debug, PartialEq)]
enum Did {
    /// With the principal the task had then.
    Reserve { principal: u32 },
    Settle { priority: u32, class: SchedClass, reserved: bool },
    Refused(Refusal),
    Unpin,
}

struct Fake {
    admits: bool,
    did: RefCell<Vec<Did>>,
}

impl Scheduler for Fake {
    fn reserve(&self, r: Reservation) -> bool {
        assert_eq!(r, RESERVED);
        self.did.borrow_mut().push(Did::Reserve { principal: label::principal_of(TASK) });
        self.admits
    }
    fn unpin(&self) {
        self.did.borrow_mut().push(Did::Unpin);
    }
    fn settle(&self, priority: u32, class: SchedClass, reserved: bool) {
        self.did.borrow_mut().push(Did::Settle { priority, class, reserved });
    }
    fn refused(&self, what: Refusal) {
        self.did.borrow_mut().push(Did::Refused(what));
    }
}

/// `TASK` starts from the row of `t`, which has a reservation if `rt` says so.
fn start(t: &Topology<'_>, start: Start, rt: Option<Reservation>, admits: bool) -> (TopoSched, Vec<Did>) {
    let on = Fake { admits, did: RefCell::default() };
    let sched = judge(t.row_sched(ROW.as_bytes()), || rt);
    let applied = apply(Some(t), TASK, ROW, sched, start, &on);
    (applied, on.did.into_inner())
}

const STARTS: [Start; 2] = [Start::Autorun, Start::Spawn { by: STARTER }];

/// A row in a class this kernel does not schedule still says who its task is, however the task starts.
/// Mutant `row-principal-needs-class`.
#[test]
fn unknown_class_keeps_principal() {
    let _g = crate::harness::serial();
    for from in STARTS {
        tasks();
        let (applied, did) = start(&topo(b"warp"), from, None, true);
        assert_eq!((applied, did), (TopoSched::Refused, vec![Did::Refused(Refusal::Class)]), "{from:?}");
        if label::ENABLED {
            assert_eq!(label::principal_of(TASK), LABEL_AGENT, "{from:?}");
        }
    }
    label::__reset_for_tests();
}

/// The reservation is asked for a task that is already who its row says. Mutant `row-reserved-before-principal`.
#[test]
fn reservation_judged_on_principal() {
    let _g = crate::harness::serial();
    for from in STARTS {
        tasks();
        let (applied, did) = start(&topo(b"hard_rt"), from, Some(RESERVED), true);
        let class = SchedClass::HardRT;
        assert_eq!(applied, TopoSched::Apply { priority: 5, class, declared: 5, floored: false, rt: Some(RESERVED) });
        let principal = if label::ENABLED { LABEL_AGENT } else { 0 };
        assert_eq!(did, vec![Did::Reserve { principal }, Did::Settle { priority: 5, class, reserved: true }], "{from:?}");
    }
    label::__reset_for_tests();
}

/// A row whose reservation is refused, and one that has none, run at the ring-3 floor, and the raise is recorded.
/// The CPU the lost reservation named goes with it. Mutants `row-lost-reservation-keeps-band`, `row-lost-reservation-keeps-pin`.
#[test]
fn refused_reservation_takes_floor() {
    let _g = crate::harness::serial();
    let class = SchedClass::HardRT;
    for from in STARTS {
        tasks();
        let (applied, did) = start(&topo(b"hard_rt"), from, Some(RESERVED), false);
        assert_eq!(applied, TopoSched::Apply { priority: MIN_TASK_PRIORITY, class, declared: 5, floored: true, rt: None });
        let floor = Did::Settle { priority: MIN_TASK_PRIORITY, class, reserved: false };
        assert_eq!(did[1..], [Did::Refused(Refusal::Reservation), Did::Unpin, floor, Did::Refused(Refusal::Floor)], "{from:?}");
    }

    let (_, did) = start(&topo(b"hard_rt"), Start::Autorun, None, true);
    let floor = Did::Settle { priority: MIN_TASK_PRIORITY, class, reserved: false };
    assert_eq!(did, [floor, Did::Refused(Refusal::Floor)]);
    label::__reset_for_tests();
}

/// A child holds what its starter had read. The autorun program has no starter, and nothing of the task that had its slot.
/// Mutant `spawn-starter-untold`.
#[test]
fn starter_labels_reach_child() {
    host_needs!(label::ENABLED, "CONFIG_IPC_LABELS=y");
    let _g = crate::harness::serial();
    tasks();
    label::keep(STARTER, LABEL_REMOTE);
    start(&topo(b"warp"), Start::Spawn { by: STARTER }, None, true);
    assert_eq!(label::effective(TASK) & LABEL_REMOTE, LABEL_REMOTE);
    start(&topo(b"warp"), Start::Autorun, None, true);
    assert_eq!(label::effective(TASK), LABEL_AGENT);
    label::__reset_for_tests();
}

/// Nothing starts from a row that would enter the real-time band with memory that is not locked. A locked one, one outside the band,
/// one without a profile and a name with no row may start. Mutant `row-unlocked-band-starts`.
#[test]
fn unlocked_band_row_never_starts() {
    const SCHED: &[u8] = b"\
[class.rt]
cpu_budget_min_pct  = 10
cpu_budget_max_pct  = 100
priority_range      = [0, 31]
policy              = \"edf\"
admission_control   = true
";
    let profile = "period_us = 10000\nruntime_us = 1000\ncpu_mask = 1";
    let row = |name: &str, priority: u8, rest: &str| format!("[task.{name}]\nclass = \"rt\"\npriority = {priority}\n{rest}\ncaps = []\n\n");
    let caps = row("demand", 4, profile) + &row("locked", 4, &format!("mem = \"locked\"\nmem_pages = 1\n{profile}"))
        + &row("slow", 20, profile) + &row("plain", 4, "");
    let mut t = Box::new(Topology::empty());
    parse_sched(SCHED, &mut t).expect("the class parses");
    parse_caps(caps.as_bytes(), &mut t).expect("the rows parse");
    assert!(!may_start(&t, "demand"));
    for name in ["locked", "slow", "plain", "nobody"] {
        assert!(may_start(&t, name), "{name}");
    }
}
