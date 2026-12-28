// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `DeadlineAdmission` is subject = CPUs and `[placed, rows, 0]` (`placed` 0 on a refusal). `RtBandCap` is `[placed, RT_BAND_CAP_PCT, 0]` only when something was placed.

use azos_decision::{Rule, Verdict};
use azos_topology::boot_admission::{
    deadline_step, deadline_step_booked, irq_booking_if, irq_inline, undeclared_row_receipt, neverallow_receipt, rt_rows, DeadlineOutcome, InlineCause, Receipt,
};
use azos_topology::deadline::LevelOrder;
use azos_topology::{parse_caps, parse_sched, AdmissionError, DeadlineRefusal, Topology};

/// One class that may take a whole CPU, under admission control, whose
/// default priority range reaches into the real-time band.
const SCHED: &[u8] = b"\
[class.rt]
cpu_budget_min_pct  = 10
cpu_budget_max_pct  = 100
policy              = \"edf\"
admission_control   = true

[class.best_effort]
cpu_budget_min_pct  = 5
cpu_budget_max_pct  = 100
policy              = \"fair\"
";

fn topo(caps: String) -> Topology<'static> {
    let caps: &'static str = Box::leak(caps.into_boxed_str());
    let mut t = Topology::empty();
    parse_sched(SCHED, &mut t).unwrap();
    parse_caps(caps.as_bytes(), &mut t).unwrap();
    t
}

/// A locked band row (priority 5) with `runtime_us` of every 10 ms on the
/// CPUs of `mask`.
fn row(name: &str, runtime_us: u32, mask: u32) -> String {
    format!(
        "[task.{name}]\nclass = \"rt\"\npriority = 5\nmem = \"locked\"\nmem_pages = 1\n\
         period_us = 10000\nruntime_us = {runtime_us}\ncpu_mask = {mask}\ncaps = []\n\n"
    )
}

/// A best-effort row with no profile.
fn plain(name: &str) -> String {
    format!("[task.{name}]\nclass = \"best_effort\"\npriority = 20\ncaps = []\n\n")
}

fn receipts(t: &Topology<'_>, ncpus: usize) -> Vec<Receipt> {
    deadline_step(t, ncpus, LevelOrder::Edf, &[]).receipts().copied().collect()
}

fn rc(rule: Rule, verdict: Verdict, subject: u32, numbers: [u64; 3]) -> Receipt {
    Receipt { rule, verdict, subject, numbers }
}

/// Two 60 % rows on two CPUs: one each. Admitted, two placed of three rows,
/// and the band under the cap.
#[test]
fn an_admitted_set_writes_placed_rows_then_the_band() {
    let t = topo(row("a", 6000, 3) + &row("b", 6000, 3) + &plain("c"));
    let cap = azos_limits::RT_BAND_CAP_PCT as u64;
    assert_eq!(receipts(&t, 2), [
        rc(Rule::DeadlineAdmission, Verdict::Admit, 2, [2, 3, 0]),
        rc(Rule::RtBandCap, Verdict::Admit, 2, [2, cap, 0]),
    ]);
    assert!(matches!(deadline_step(&t, 2, LevelOrder::Edf, &[]).outcome, DeadlineOutcome::Admitted(r) if r.placed == 2));
}

/// The same set on one CPU: refused, `placed` 0, the first row refused
/// (`record_row`: row 1 plus one) as the third number, and no band record.
#[test]
fn a_refused_set_writes_one_record_with_nothing_placed() {
    let t = topo(row("a", 6000, 3) + &row("b", 6000, 3) + &plain("c"));
    assert_eq!(receipts(&t, 1), [rc(Rule::DeadlineAdmission, Verdict::Refuse, 1, [0, 3, 2])]);
    assert!(matches!(
        deadline_step(&t, 1, LevelOrder::Edf, &[]).outcome,
        DeadlineOutcome::Refused(AdmissionError::Deadline(DeadlineRefusal::NoCpuFits { task: 1 }))
    ));
}

/// No profiled row: admitted with nothing placed, and the band is not asked.
#[test]
fn nothing_profiled_writes_no_band_record() {
    let t = topo(plain("a") + &plain("b"));
    assert_eq!(receipts(&t, 4), [rc(Rule::DeadlineAdmission, Verdict::Admit, 4, [0, 2, 0])]);
}

/// A row that fits its CPU's density cap but not the band cap: the
/// deadline record admits, the band record refuses and names the row (row 0
/// plus one).
#[test]
fn a_row_over_the_band_cap_is_admitted_by_deadline_and_refused_by_the_band() {
    let cap = azos_limits::RT_BAND_CAP_PCT as u32;
    // At the CPU's own cap or above, that cap refuses first: no band budget to exceed.
    host_needs!(cap < azos_limits::RT_DL_CAP_PCT as u32, "CONFIG_RT_BAND_CAP_PCT=90");
    let t = topo(row("a", (cap + 1) * 100, 1));
    assert_eq!(receipts(&t, 1), [
        rc(Rule::DeadlineAdmission, Verdict::Admit, 1, [1, 1, 0]),
        rc(Rule::RtBandCap, Verdict::Refuse, 1, [1, cap as u64, 1]),
    ]);
    assert!(matches!(deadline_step(&t, 1, LevelOrder::Edf, &[]).outcome, DeadlineOutcome::BandRefused(_, DeadlineRefusal::BandCap { task: 0 })));
}

/// The install-time records: a `neverallow` refusal names the row, rule, kind
/// and grant; an isolated row without a CPU and a `hard_rt` row without a profile name the row plus one.
#[test]
fn install_refusals_write_the_records_the_kernel_wrote() {
    let nv = AdmissionError::Neverallow(azos_topology::neverallow::NeverallowRefusal { rule: 2, row: 7, kind: 3, grant: 1 });
    assert_eq!(neverallow_receipt(&nv), Some(rc(Rule::Neverallow, Verdict::Refuse, 7, [2, 3, 1])));
    assert_eq!(undeclared_row_receipt(&nv, 4), None);
    let iso = AdmissionError::Deadline(DeadlineRefusal::IsolatedWithoutCpu { task: 5 });
    assert_eq!(undeclared_row_receipt(&iso, 4), Some(rc(Rule::DeadlineAdmission, Verdict::Refuse, 4, [0, 0, 6])));
    assert_eq!(neverallow_receipt(&iso), None);
    let bare = AdmissionError::Deadline(DeadlineRefusal::EdfWithoutProfile { task: 5 });
    assert_eq!(undeclared_row_receipt(&bare, 4), undeclared_row_receipt(&iso, 4));
}

/// The dry boot of the built-in topology this suite was built for (the
/// `KCONFIG_CONFIG` and topology features of the run): install, then the
/// deadline step on 1, 2 and 4 CPUs, printed as `why list` prints a record
/// (`cargo test dry_boot -- --nocapture`). The records are the ones the
/// kernel's own derivation gives: `deadline_admission` placed, the row count.
#[test]
fn dry_boot_of_the_builtin_topology() {
    let t = azos_topology::default_minimal();
    t.admission_check().expect("the built-in topology installs");
    let rows = t.tasks().len() as u64;
    for ncpus in [1usize, 2, 4] {
        let got = receipts(&t, ncpus);
        let first = match t.deadline_admission(ncpus, LevelOrder::Edf) {
            Ok(r) => rc(Rule::DeadlineAdmission, Verdict::Admit, ncpus as u32, [r.placed as u64, rows, 0]),
            Err(e) => {
                let row = if let AdmissionError::Deadline(d) = &e { d.record_row() } else { 0 };
                rc(Rule::DeadlineAdmission, Verdict::Refuse, ncpus as u32, [0, rows, row])
            }
        };
        assert_eq!(got[0], first, "{ncpus} CPU(s)");
        for (i, r) in got.iter().enumerate() {
            let mut line = String::new();
            r.provenance(i as u64 + 1).write_line(&mut line).unwrap();
            println!("dry boot, {ncpus} CPU(s): {}", line.trim_end());
        }
    }
}

/// `row` with the core class its budget was measured on.
fn typed_row(name: &str, runtime_us: u32, mask: u32, class: u32) -> String {
    row(name, runtime_us, mask).replace("caps = []", &format!("core_class = {class}\ncaps = []"))
}

/// CPUs 0-1 are class 0 (big), 2-3 class 1: a budget is admitted on the class
/// it declares and refused, with the row named, on any other or on none.
#[test]
fn a_budget_is_admitted_only_on_the_core_class_it_was_measured_on() {
    let classes = [0u8, 0, 1, 1];
    let step = |t: &Topology<'_>, cl: &[u8]| deadline_step(t, 4, LevelOrder::Edf, cl);
    let refused = |t: &Topology<'_>, cl: &[u8]| matches!(step(t, cl).outcome,
        DeadlineOutcome::Refused(AdmissionError::Deadline(DeadlineRefusal::CoreClass { task: 0 })));

    let on_big = topo(typed_row("a", 2000, 0b0011, 0));
    assert!(matches!(step(&on_big, &classes).outcome, DeadlineOutcome::Admitted(_)));
    // The row's mask reaches a little CPU; the class is the declared one.
    assert!(refused(&topo(typed_row("a", 2000, 0b0110, 0)), &classes), "mask crosses classes");
    // Declared the little class, pinned to the big CPUs.
    assert!(refused(&topo(typed_row("a", 2000, 0b0011, 1)), &classes), "wrong class");
    // Any CPU is not a class.
    assert!(refused(&topo(typed_row("a", 2000, 0, 0)), &classes), "no mask");
    // No declaration where the CPUs differ.
    assert!(refused(&topo(row("a", 2000, 0b0011)), &classes), "no class");
    // The refusal is a record with the row plus one, nothing placed.
    assert_eq!(step(&topo(row("a", 2000, 0b0011)), &classes).receipts().copied().collect::<Vec<_>>(),
        [rc(Rule::DeadlineAdmission, Verdict::Refuse, 4, [0, 1, 1])]);
    // Equal CPUs, or a build that does not tell them apart: the declaration is not read.
    assert!(matches!(step(&topo(row("a", 2000, 0b0011)), &[0, 0, 0, 0]).outcome, DeadlineOutcome::Admitted(_)));
    assert!(matches!(step(&topo(row("a", 2000, 0b0011)), &[]).outcome, DeadlineOutcome::Admitted(_)));
}

/// The built-in rows name no class: tied to the biggest one, on its CPUs when
/// they name none, they are admitted where the CPUs differ; a row that names a
/// little CPU keeps it and is refused.
#[test]
fn built_in_rows_are_tied_to_the_biggest_class() {
    let classes = [0u8, 0, 1, 1];
    let step = |t: &Topology<'_>| deadline_step(t, 4, LevelOrder::Edf, &classes);
    let mut any = topo(row("a", 2000, 0));
    assert!(matches!(step(&any).outcome, DeadlineOutcome::Refused(_)), "untied, no class");
    assert_eq!(any.tie_profiled_rows_to_class(0, 0b0011), 1);
    assert!(matches!(step(&any).outcome, DeadlineOutcome::Admitted(_)));
    let mut little = topo(row("a", 2000, 0b0100));
    little.tie_profiled_rows_to_class(0, 0b0011);
    assert!(matches!(step(&little).outcome, DeadlineOutcome::Refused(_)), "a little CPU stays refused");
}

/// A refused effect lease leaves the device-admission record with its reason;
/// no other refusal does.
#[cfg(feature = "effect-leases")]
#[test]
fn a_refused_lease_has_its_record() {
    use azos_topology::boot_admission::{lease_receipt, BUS_DEVICE_ROW};
    use azos_topology::LeaseRefusal;
    for (r, why) in [(LeaseRefusal::CoastOnGravity, 7), (LeaseRefusal::Incomplete, 8), (LeaseRefusal::NoPeriod, 9)] {
        assert_eq!(
            lease_receipt(&AdmissionError::Lease(r)),
            Some(Receipt { rule: Rule::DeviceAdmission, verdict: Verdict::Refuse, subject: 0, numbers: [BUS_DEVICE_ROW, 0, why] })
        );
    }
    assert_eq!(lease_receipt(&AdmissionError::BadDevice), None);
}

/// The `irq-inline` records on CPU `cpu` so far, as receipts.
fn inline_records(cpu: u32) -> Vec<Receipt> {
    let mut v = Vec::new();
    azos_decision::for_each(|r| {
        if r.rule == Rule::IrqInline as u8 && r.subject == cpu {
            let verdict = if r.verdict == Verdict::Refuse as u8 { Verdict::Refuse } else { Verdict::Admit };
            v.push(rc(Rule::IrqInline, verdict, cpu, r.n));
        }
    });
    v
}

/// With Kconfig `IRQ_INLINE_REFUSES_RT` and a real-time row, a refused IRQ
/// thread (its reservation, its port, its task slot, or a line's bind at its start) refuses
/// the boot, with an `irq-inline` record that says so.
///
/// **Canary.** `irq-inline-runs-rt-canary`: the boot goes on beside the rows.
#[test]
fn inline_lines_refuse_rt_boot() {
    let t = topo(row("a", 2000, 1) + &plain("b"));
    assert_eq!(rt_rows(&t), 1, "the profiled row only");
    let cpu = 31;
    let before = inline_records(cpu).len();
    for (cause, code) in [(InlineCause::Reservation(2), 1 << 32 | 2), (InlineCause::NoPort, 2 << 32), (InlineCause::Bind(10), 3 << 32 | 10), (InlineCause::NoSpawn, 7 << 32)] {
        assert!(irq_inline(cpu, 3, cause, rt_rows(&t), true), "{cause:?} left the lines unbudgeted beside the row");
        crate::assert_recorded(inline_records(cpu).last(), Some(&rc(Rule::IrqInline, Verdict::Refuse, cpu, [3, code, 1])), "the refusal");
    }
    crate::assert_recorded(inline_records(cpu).len(), before + 4, "one record each");
}

/// Without the option, without real-time rows, for a line registered after
/// the boot and on an ISA that threads none, the boot goes on and the
/// fallback is a record (Admit), not only a console line.
///
/// **Canary.** `irq-inline-unrecorded-canary`: the fallback leaves no record.
#[test]
fn inline_lines_are_recorded_elsewhere() {
    let rt = topo(row("a", 2000, 1));
    let none = topo(plain("b"));
    assert_eq!(rt_rows(&none), 0);
    let cpu = 32;
    let before = inline_records(cpu).len();
    let cases = [
        (InlineCause::Reservation(1), rt_rows(&rt), false, [2, 1 << 32 | 1, 1]),
        (InlineCause::NoPort, rt_rows(&none), true, [2, 2 << 32, 0]),
        (InlineCause::LateBind(9), rt_rows(&rt), true, [2, 4 << 32 | 9, 1]),
        (InlineCause::NoThread, rt_rows(&rt), true, [2, 5 << 32, 1]),
    ];
    for (cause, rows, option, n) in cases {
        assert!(!irq_inline(cpu, 2, cause, rows, option), "{cause:?} refused the boot");
        crate::assert_recorded(inline_records(cpu).last(), Some(&rc(Rule::IrqInline, Verdict::Admit, cpu, n)), &format!("{cause:?}"));
    }
    crate::assert_recorded(inline_records(cpu).len(), before + cases.len(), "one record each");
}

/// Runtime (us, of a 10 ms period) of a row that fills what the CPU's cap
/// leaves beside the IRQ thread's share, plus `extra_us`.
fn room_us(share_ppm: u32, extra_us: u32) -> u32 {
    (azos_topology::deadline::DL_CAP_PPM - share_ppm) / 100 + extra_us
}

/// With the thread's share booked, a row set that fits beside it is admitted
/// with the share in the CPU's load (so the thread's run-time reservation
/// finds its room); one more percent is refused at admission, with an
/// `irq-inline` record (cause `Booking`) naming the share; without the
/// booking (the option off) the same set is admitted.
///
/// **Canary.** `irq-book-skipped-canary`: the booking is dropped, the
/// overfull set is admitted.
#[test]
fn irq_share_overfull_refused() {
    let book = irq_booking_if(0, true).expect("on");
    let share = book.density_ppm();
    let fits = topo(row("a", room_us(share, 0), 1));
    let over = topo(row("a", room_us(share, 100), 1));
    let step = |t: &Topology<'_>, b| deadline_step_booked(t, 1, LevelOrder::Edf, &[], b);

    match step(&fits, Some(book)).outcome {
        DeadlineOutcome::Admitted(r) => assert!(r.cpu_load_ppm[0] >= share && r.cpu_load_ppm[0] <= azos_topology::deadline::DL_CAP_PPM),
        o => panic!("{o:?}"),
    }
    let refused = step(&over, Some(book));
    assert!(matches!(refused.outcome, DeadlineOutcome::Refused(AdmissionError::Deadline(DeadlineRefusal::NoCpuFits { task: 0 }))));
    let rcs: Vec<_> = refused.receipts().copied().collect();
    assert_eq!(rcs, [
        rc(Rule::DeadlineAdmission, Verdict::Refuse, 1, [0, 1, 1]),
        rc(Rule::IrqInline, Verdict::Refuse, 0, [0, 6 << 32, 1]),
    ]);
    assert!(matches!(step(&over, irq_booking_if(0, false)).outcome, DeadlineOutcome::Admitted(_)), "option off: nothing booked");
    assert_eq!(step(&over, None).receipts().count(), 2);
}

/// The verdict and the load do not depend on the order of the rows, for a set
/// that fits beside the share and for one that does not.
///
/// **Canary.** `irq-book-skipped-canary`: the overfull set is admitted.
#[test]
fn irq_share_any_row_order() {
    let book = irq_booking_if(0, true).expect("on");
    let share = book.density_ppm();
    let total = room_us(share, 0);
    let parts = [total / 2, total / 3, total - total / 2 - total / 3];
    let perms = [[0, 1, 2], [0, 2, 1], [1, 0, 2], [1, 2, 0], [2, 0, 1], [2, 1, 0]];
    let build = |extra: u32, p: [usize; 3]| {
        let mut caps = String::new();
        for (n, i) in p.iter().enumerate() {
            caps += &row(&format!("r{n}"), parts[*i] + if *i == 2 { extra } else { 0 }, 1);
        }
        topo(caps)
    };
    let mut loads = Vec::new();
    for p in perms {
        match deadline_step_booked(&build(0, p), 1, LevelOrder::Edf, &[], Some(book)).outcome {
            DeadlineOutcome::Admitted(r) => loads.push(r.cpu_load_ppm[0]),
            o => panic!("{p:?}: {o:?}"),
        }
        let step = deadline_step_booked(&build(100, p), 1, LevelOrder::Edf, &[], Some(book));
        assert!(matches!(step.outcome, DeadlineOutcome::Refused(_)), "{p:?}");
        assert_eq!(step.receipts().last().map(|r| (r.rule, r.verdict, r.numbers[1])), Some((Rule::IrqInline, Verdict::Refuse, 6 << 32)));
    }
    assert!(loads.windows(2).all(|w| w[0] == w[1]), "{loads:?}");
}

/// Partitioned rows `A` (id 3) and `B` (id 5) and an ordinary row between.
fn partitioned() -> Topology<'static> {
    topo("[task.A.ELF]\nsecurity_boundary = true\npartition_id = 3\ncaps = []\n\
          [task.N.ELF]\ncaps = []\n\
          [task.B.ELF]\nsecurity_boundary = true\npartition_id = 5\ncaps = []\n"
        .to_string())
}

fn partition_records(t: &Topology<'_>, c: azos_arch_api::qos::Controller, refuse: bool) -> (Vec<Receipt>, Result<(), (usize, u8)>) {
    use azos_arch_api::qos::{isolation, Plan, Refusal};
    use azos_topology::boot_admission::{partition_ids, partition_step};
    let plan = Plan::new();
    plan.publish(partition_ids(t));
    let mut v = Vec::new();
    let iso = |id| isolation(id, c, plan.rank(id)).map_err(Refusal::code);
    let r = partition_step(t, iso, (c.kind as u64) << 16 | c.alloc_max as u64, refuse, |rc| v.push(*rc));
    (v, r)
}

#[test]
fn partition_without_hardware_not_isolated() {
    use azos_arch_api::qos::{Controller, Refusal};
    let t = partitioned();
    let (v, r) = partition_records(&t, Controller::NONE, false);
    assert_eq!(r, Ok(()), "without QOS_PARTITION_REFUSE the rows run");
    let rc = |row: u32, id: u64| Receipt { rule: Rule::Partition, verdict: Verdict::Place, subject: row, numbers: [id, 0, 1] };
    assert_eq!(v, [rc(1, 3), rc(3, 5)], "one record per partitioned row, why 1: no tag");
    let (v, r) = partition_records(&t, Controller::NONE, true);
    assert_eq!(r, Err((0, Refusal::NoController.code())), "the first row refuses the topology");
    assert!(v.iter().all(|r| r.verdict == Verdict::Refuse));
}

#[test]
fn partition_isolated_with_a_controller() {
    use azos_arch_api::qos::{Controller, Kind, Refusal};
    let t = partitioned();
    let rdt = Controller { kind: Kind::Rdt, tag_max: 15, alloc_max: 15, cbm_width: 11 };
    let (v, r) = partition_records(&t, rdt, true);
    assert_eq!(r, Ok(()));
    assert_eq!(v.iter().map(|r| (r.verdict, r.numbers)).collect::<Vec<_>>(),
        [(Verdict::Admit, [3, 3 << 16 | 15, 0]), (Verdict::Admit, [5, 3 << 16 | 15, 0])]);
    let tag_only = Controller { kind: Kind::None, tag_max: 4095, alloc_max: 0, cbm_width: 0 };
    let (v, r) = partition_records(&t, tag_only, true);
    assert_eq!(r, Err((0, Refusal::TagOnly.code())), "a tag with nothing behind it isolates nothing");
    assert_eq!(v[0].numbers[2], 2);
    let narrow = Controller { cbm_width: 2, ..rdt };
    assert_eq!(partition_records(&t, narrow, true).1, Err((0, Refusal::PlanFull.code())), "two ways for three slices");
}

/// The shipped topology boots on one, two and four CPUs, with the interrupt thread's share booked: no built-in row names a CPU.
///
/// **Canary.** Mutant `builtin-row-names-cpu-3`: refused on one and two.
#[test]
fn builtin_rows_fit_few_cpus() {
    let t = azos_topology::default_minimal();
    let profiled = t.tasks().iter().filter(|r| r.profile.is_declared()).count();
    assert!(profiled >= azos_topology::builder::INADRV_ROW as usize);
    for ncpus in [1, 2, 4] {
        for irq in [None, irq_booking_if(0, true)] {
            match deadline_step_booked(&t, ncpus, LevelOrder::Edf, &[], irq).outcome {
                DeadlineOutcome::Admitted(r) => assert_eq!(usize::from(r.placed), profiled, "{ncpus} CPU(s)"),
                o => panic!("{ncpus} CPU(s): {o:?}"),
            }
        }
    }
}

/// A row that names CPU 3, as the gate's `captest-row` does, is refused by name with one or two CPUs and admitted with four.
#[test]
fn row_needs_cpu_it_names() {
    let t = topo(row("a", 1000, 1 << 3));
    for ncpus in [1, 2] {
        let o = deadline_step(&t, ncpus, LevelOrder::Edf, &[]).outcome;
        assert!(matches!(o, DeadlineOutcome::Refused(AdmissionError::Deadline(DeadlineRefusal::Invalid {
            task: 0, fault: azos_topology::deadline::ProfileFault::NoCpuInMask }))), "{ncpus}: {o:?}");
    }
    assert!(matches!(deadline_step(&t, 4, LevelOrder::Edf, &[]).outcome, DeadlineOutcome::Admitted(_)));
}

/// A live update holds one more instance of the component manager, at the most it may grow to. A topology without it holds nothing.
/// Mutants `swap-pages-at-base`, `swap-pages-uncounted`.
#[test]
fn live_update_is_counted_whole() {
    use azos_topology::boot_admission::live_update_pages;
    let t = topo("[task.COMPMGR.ELF]\nmem_pages = 30\nmem_pages_max = 50\ncaps = []\n[task.B.ELF]\nmem_pages = 90\ncaps = []\n".into());
    assert_eq!(live_update_pages(&t, 7), 50);
    let t = topo("[task.COMPMGR.ELF]\ncaps = []\n".into());
    assert_eq!(live_update_pages(&t, 7), 7, "a row that declares nothing runs under the default");
    assert_eq!(live_update_pages(&topo("[task.B.ELF]\ncaps = []\n".into()), 7), 0);
    let admit = include_str!("../../../../kernel/src/boot/topology.rs");
    assert!(admit.contains("ba::kernel_reserve_pages() + update\n") && admit.contains("    let reserve = reserve_pages(topo);\n"));
}
