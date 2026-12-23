// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The misfit move of `fairq.rs`: a fair task that stays on a small CPU is counted on every tick, whatever else is ready there, and leaves once the window is full.

#[path = "../../../../crates/core/sched/src/misfit_rule.rs"]
mod subject;

use subject::{advance, after_switch, tick_yields};

type Set = azos_percpu::CpuSet<2, 128>;

fn eligible(cpu: usize, online: usize, isolated: u64, rt: u64, reserve_running: bool) -> Option<u64> {
    subject::eligible(cpu, online, Set::from_low(isolated), Set::from_low(rt), reserve_running).map(|m| m.low_word())
}

const WINDOW: u32 = 4;
const HOG: usize = 5;
const BAND: usize = 9;

/// The tick of `fairq.rs` on one small CPU: `better_class` is a band task taking the CPU at this tick.
struct Cpu {
    run: u64,
    counted: u32,
}

impl Cpu {
    fn new() -> Cpu {
        Cpu { run: 0, counted: 0 }
    }

    fn tick(&mut self, cur: usize, better_class: bool) -> (bool, bool) {
        let mut full = false;
        let yields = tick_yields(better_class, || {
            let (run, f) = advance(self.run, cur, WINDOW);
            self.run = run;
            self.counted += 1;
            full = f;
            f
        });
        (yields, full)
    }
}

#[test]
fn band_preemption_keeps_counting() {
    let mut cpu = Cpu::new();
    for n in 1..WINDOW {
        assert_eq!(cpu.tick(HOG, true), (true, false), "tick {n}");
    }
    assert_eq!(cpu.counted, WINDOW - 1);
    assert_eq!(cpu.tick(HOG, true), (true, true), "the window is full on its last tick");
}

#[test]
fn count_runs_with_better_class() {
    for better in [false, true] {
        let mut cpu = Cpu::new();
        for _ in 0..WINDOW {
            cpu.tick(HOG, better);
        }
        assert_eq!(cpu.counted, WINDOW, "better_class {better}");
    }
}

#[test]
fn better_class_yields_early_tick() {
    let mut cpu = Cpu::new();
    assert_eq!(cpu.tick(HOG, true), (true, false));
    assert_eq!(cpu.tick(HOG, false), (false, false));
}

#[test]
fn band_block_keeps_hog_run() {
    let mut cpu = Cpu::new();
    cpu.tick(HOG, false);
    cpu.tick(HOG, false);
    let before = cpu.run;
    assert_eq!(after_switch(cpu.run, BAND, true), before);
    cpu.run = after_switch(cpu.run, BAND, true);
    cpu.tick(HOG, false);
    assert_eq!(cpu.tick(HOG, false), (true, true), "four ticks of the hog in all, one band task in between");
}

#[test]
fn tracked_yield_ends_run() {
    let mut cpu = Cpu::new();
    cpu.tick(HOG, false);
    let run = cpu.run;
    assert_eq!(after_switch(run, HOG, true), 0);
    assert_eq!(after_switch(run, HOG, false), run, "preempted, still its run");
    assert_eq!(after_switch(0, HOG, true), 0);
}

#[test]
fn other_task_restarts_count() {
    let mut cpu = Cpu::new();
    cpu.tick(HOG, false);
    cpu.tick(HOG, false);
    cpu.tick(BAND, false);
    assert_eq!(cpu.run as u32, 1);
    assert_eq!(advance(0, HOG, 1), (((HOG as u64 + 1) << 32), true), "a window of one fires at once");
}

#[test]
fn ready_band_task_no_veto() {
    let band_here_and_on_3 = 1 << 2 | 1 << 3;
    assert_eq!(eligible(2, 4, 0, band_here_and_on_3, false), Some(0b0111));
}

#[test]
fn band_cpu_not_target() {
    let m = eligible(1, 4, 0, 1 << 0 | 1 << 1, false).unwrap();
    assert_eq!(m, 0b1110);
}

#[test]
fn running_reservation_vetoes_source() {
    assert_eq!(eligible(2, 4, 0, 0, true), None);
}

#[test]
fn isolated_cpus_refused() {
    assert_eq!(eligible(2, 4, 1 << 2, 0, false), None);
    assert_eq!(eligible(2, 4, 1 << 0, 0, false), Some(0b1110));
}

#[test]
fn only_online_cpus_are_targets() {
    assert_eq!(eligible(1, 2, 0, 0, false), Some(0b11));
}

const FAIRQ: &str = include_str!("../../../../crates/core/sched/src/fairq.rs");

fn body(name: &str) -> &'static str {
    let at = FAIRQ.find(name).unwrap_or_else(|| panic!("{name} is gone"));
    let open = at + FAIRQ[at..].find('{').unwrap();
    let mut depth = 0usize;
    for (i, ch) in FAIRQ[open..].char_indices() {
        match ch {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    return &FAIRQ[open..open + i + 1];
                }
            }
            _ => {}
        }
    }
    panic!("{name} does not end")
}

#[test]
fn fairq_counts_before_answer() {
    let tick = body("pub(super) unsafe fn tick(");
    assert!(tick.contains("misfit_rule::tick_yields(better_class,"), "the tick does not count before the better-class return");
    assert!(!tick.contains("if better_class"), "a better-class return ahead of the count");
}

#[test]
fn fairq_uses_misfit_rule() {
    assert!(body("unsafe fn misfit_tick(").contains("misfit_rule::advance("));
    assert!(body("pub(super) unsafe fn misfit_take(").contains("misfit_rule::after_switch("));
    let look = body("unsafe fn misfit_look(");
    assert!(look.contains("misfit_rule::eligible("));
    assert!(look.contains("rt::busy(cpu)"), "the source is vetoed only by a reservation that runs or is charged");
    assert!(!look.contains("rt::active(cpu)"), "a held, idle reservation vetoes the source: it costs capacity, not the CPU");
    assert!(!look.contains("rt_cpu(cpu)"), "the source is vetoed by a ready band task");
}

#[test]
fn misfit_goes_past_a_word() {
    let m = subject::eligible(64, 128, Set::of(127), Set::of(100), false).unwrap();
    assert!(m.test(64) && m.test(126) && !m.test(127) && !m.test(100));
    assert_eq!(subject::eligible(64, 128, Set::of(64), Set::EMPTY, false), None);
}
