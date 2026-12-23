// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! An admitted reservation costs the fair class its density, not the hart: balancing, the misfit targets and energy-aware placement ask
//! `band_here`; hotplug and the profiler still ask `rt_cpu`.

const FAIRQ: &str = include_str!("../../../../crates/core/sched/src/fairq.rs");
const WAKE: &str = include_str!("../../../../crates/core/sched/src/scheduler/wake.rs");
const LIFECYCLE: &str = include_str!("../../../../crates/core/sched/src/scheduler/lifecycle.rs");
const RT: &str = include_str!("../../../../crates/core/sched/src/rt.rs");
const DECLARE: &str = include_str!("../../../../crates/core/sched/src/rt/declare.rs");
const ENERGY: &str = include_str!("../../../../crates/core/sched/src/energy.rs");

fn body(src: &'static str, name: &str) -> &'static str {
    let at = src.find(name).unwrap_or_else(|| panic!("{name} is gone"));
    let open = at + src[at..].find('{').unwrap();
    let mut depth = 0usize;
    for (i, ch) in src[open..].char_indices() {
        match ch {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    return &src[open..open + i + 1];
                }
            }
            _ => {}
        }
    }
    panic!("{name} does not end")
}

#[test]
fn band_here_ignores_admission() {
    let b = body(FAIRQ, "fn band_here(");
    assert!(b.contains("rt::busy(cpu)"), "band_here does not ask the running state");
    assert!(!b.contains("rt::active"), "an admission puts the hart in the band");
    assert!(b.contains("LEVELS_BAND") && b.contains("RT_PRIORITY_THRESHOLD"), "a queued or running band task no longer counts");
}

#[test]
fn rt_cpu_keeps_admission() {
    let b = body(FAIRQ, "fn rt_cpu(");
    assert!(b.contains("rt::active(cpu)") && b.contains("band_here(cpu)"));
}

#[test]
fn busy_reads_only_running_state() {
    let b = body(RT, "fn busy(");
    assert!(b.contains("OWNER_BITS") && b.contains("CANARY_RESV_OUT_OF_BALANCE"));
    assert!(!b.contains("F_RESV") && !b.contains("F_FP)"), "busy reads an admission flag");
}

#[test]
fn callers_ask_band_here() {
    for (src, name) in [(FAIRQ, "unsafe fn balance_pass("), (FAIRQ, "unsafe fn misfit_look(")] {
        let b = body(src, name);
        assert!(b.contains("band_here(c)"), "{name} does not ask band_here");
        assert!(!b.contains("rt_cpu("), "{name} asks rt_cpu");
    }
    let b = body(WAKE, "unsafe fn eas_wake_cpu(");
    assert!(b.contains("fairq::band_here(c)") && !b.contains("fairq::rt_cpu"), "EAS candidates ask rt_cpu");
}

#[test]
fn hotplug_keeps_the_reservation() {
    let b = body(LIFECYCLE, "pub(crate) fn cpu_has_rt_state(");
    assert!(b.contains("fairq::rt_cpu(cpu)") && !b.contains("band_here"));
}

#[test]
fn queues_read_density_once() {
    let n = body(FAIRQ, "fn new(me: usize, online: usize)");
    assert!(n.contains("rt::ADMITTED_PPM"), "the pass reads no density");
    let l = body(FAIRQ, "fn load(&mut self, cpu: usize) -> Load");
    assert!(l.contains("self.reserved") && l.contains("balance::fair_capacity("), "the load is not scaled by the density");
    assert!(!l.contains("ADMITTED_PPM"), "a comparison reads the density again");
    for name in ["unsafe fn balance_pass(", "unsafe fn misfit_look("] {
        assert!(body(FAIRQ, name).contains("Queues::new("), "{name} builds no snapshot");
    }
}

#[test]
fn density_word_outside_energy() {
    for src in [RT, DECLARE] {
        let lines: Vec<&str> = src.lines().collect();
        for (i, l) in lines.iter().enumerate() {
            if l.contains("ADMITTED_PPM") && i > 0 {
                assert!(!lines[i - 1].contains("feature = \"energy\""), "ADMITTED_PPM behind energy: {l}");
            }
        }
    }
    assert_eq!(RT.matches("ADMITTED_PPM[cpu].store(").count(), 3, "admit, release and release of a declaration");
    assert_eq!(DECLARE.matches("ADMITTED_PPM[cpu].store(").count(), 1);
}

#[test]
fn eas_counts_the_density() {
    assert!(body(ENERGY, "pub fn eas_place(").contains("reserved_util(c)"));
    assert!(body(ENERGY, "fn reserved_util(").contains("ADMITTED_PPM"));
}

#[test]
fn eas_excludes_task_from_prev() {
    let place = body(ENERGY, "pub fn eas_place(");
    let task = place.find("let task = invariant_util(task_util(idx)").expect("the task's own utilisation");
    let lp = place.find("for (c, u) in util.iter_mut()").expect("the per-CPU signal loop");
    assert!(task < lp, "the task is read after the loop that needs it");
    assert!(place.contains("if c == prev_cpu { busy.saturating_sub(task) } else { busy }"), "the previous CPU's signal still holds the task");
}
