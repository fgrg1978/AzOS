// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Fair load balance on a model of N CPUs. `take` refuses a task the receiver may not run, a locked sender is `Busy`, and the scan budget is charged per entry.

#[path = "../../../../crates/core/sched/src/scheduler/balance.rs"]
mod subject;

use subject::*;

/// Two words, wider than any `NR_CPUS`: a CPU past 63 is a CPU.
type Mask = azos_percpu::CpuSet<2, 128>;
type Ring = subject::Ring<2, 128>;

fn set(cpus: &[usize]) -> Mask {
    let mut m = Mask::EMPTY;
    for &c in cpus {
        assert!(m.set(c));
    }
    m
}

/// Bit `n` of `bits` is CPU `n`.
fn bits(bits: u64) -> Mask {
    Mask::from_low(bits)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct T {
    id: u32,
    w: u32,
    allowed: Mask,
}

struct Model {
    run: Vec<u32>,
    q: Vec<Vec<T>>,
    cap: Vec<u16>,
    locked: Mask,
    log: Vec<(u32, usize, usize)>,
    looked: u32,
}

const ANY: Mask = Mask::first_n(128);

impl Model {
    fn new(n: usize) -> Model {
        Model { run: vec![0; n], q: vec![vec![]; n], cap: vec![1024; n], locked: Mask::EMPTY, log: vec![], looked: 0 }
    }

    fn n(&self) -> usize {
        self.run.len()
    }

    fn add(&mut self, cpu: usize, id: u32, w: u32, allowed: Mask) {
        self.q[cpu].push(T { id, w, allowed });
    }

    fn weight(&self, cpu: usize) -> u32 {
        self.run[cpu] + self.q[cpu].iter().map(|t| t.w).sum::<u32>()
    }

    fn cpu_of(&self, id: u32) -> usize {
        (0..self.n()).find(|&c| self.q[c].iter().any(|t| t.id == id)).expect("task lost")
    }

    fn ids(&self, cpu: usize) -> Vec<u32> {
        self.q[cpu].iter().map(|t| t.id).collect()
    }

    fn total(&self) -> usize {
        self.q.iter().map(|q| q.len()).sum()
    }

    /// Scaled loads, largest first. Each move lowers this vector. Sum of squares is not enough once capacities differ.
    fn key(&self) -> Vec<u64> {
        let mut v: Vec<u64> = (0..self.n()).map(|c| Load { weight: self.weight(c), capacity: self.cap[c] }.scaled(0)).collect();
        v.sort_unstable_by(|a, b| b.cmp(a));
        v
    }
}

impl Rq for Model {
    type Task = (T, usize);

    fn load(&mut self, cpu: usize) -> Load {
        Load { weight: self.weight(cpu), capacity: self.cap[cpu] }
    }

    fn take(&mut self, src: usize, dst: usize, scan: &mut u32, want: &mut dyn FnMut(u32) -> bool) -> Take<(T, usize)> {
        if self.locked.test(src) {
            return Take::Busy;
        }
        for i in 0..self.q[src].len() {
            if *scan == 0 {
                return Take::Nothing;
            }
            *scan -= 1;
            self.looked += 1;
            let t = self.q[src][i];
            if !t.allowed.test(dst) || !want(t.w) {
                continue;
            }
            self.q[src].remove(i);
            return Take::Got((t, src));
        }
        Take::Nothing
    }

    fn give(&mut self, dst: usize, (t, src): (T, usize)) {
        self.log.push((t.id, src, dst));
        self.q[dst].push(t);
    }
}

const P: Params = Params { moves: 2, scan: 16 };

fn two_llcs(n: usize) -> impl Fn(usize) -> Vec<Ring> {
    move |cpu| {
        let half = n / 2;
        let all = Mask::first_n(n);
        let llc = if cpu < half { Mask::first_n(half) } else { all & !Mask::first_n(half) };
        let mut out = [Ring::default(); 3];
        let k = distinct_levels(&[llc, all, all], all, &mut out);
        out[..k].to_vec()
    }
}

fn all(n: usize) -> Mask {
    Mask::first_n(n)
}

fn round(m: &mut Model, lv: &impl Fn(usize) -> Vec<Ring>, eligible: Mask, p: &Params) -> u32 {
    let mut moved = 0;
    for cpu in 0..m.n() {
        let l = lv(cpu);
        let r = if m.weight(cpu) == 0 {
            pull(m, cpu, &l, eligible, p)
        } else if !m.q[cpu].is_empty() {
            push(m, cpu, &l, eligible, p)
        } else {
            Moved::default()
        };
        assert!(r.moved <= p.moves, "a pass moved {} with a budget of {}", r.moved, p.moves);
        moved += r.moved;
    }
    moved
}

fn settle(m: &mut Model, lv: &impl Fn(usize) -> Vec<Ring>, eligible: Mask, p: &Params, cap: u32) -> u32 {
    for r in 0..cap {
        let before = m.key();
        let moved = round(m, lv, eligible, p);
        assert!(m.key() <= before, "a round raised the loads");
        if moved == 0 {
            return r;
        }
    }
    panic!("no fixed point in {cap} rounds");
}

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

fn load(w: u32, cap: u16) -> Load {
    Load { weight: w, capacity: cap }
}

#[test]
fn a_misfit_goes_to_the_biggest_idle_cpu_only() {
    let mut m = Model::new(4);
    m.cap = vec![512, 512, 800, 1024];
    assert_eq!(misfit_target(&mut m, 0, all(4)), Some(3), "the biggest of the idle bigger CPUs");
    m.add(3, 1, 100, ANY);
    assert_eq!(misfit_target(&mut m, 0, all(4)), Some(2), "a busy CPU is not a target");
    assert_eq!(misfit_target(&mut m, 2, all(4)), None, "nothing idle is bigger");
    assert_eq!(misfit_target(&mut m, 0, all(4) & !set(&[2])), None, "an ineligible CPU is not a target");
    assert_eq!(misfit_target(&mut m, 0, all(4) & !Mask::of(0)), None, "a CPU out of the set sends nothing");
    assert_eq!(misfit_target(&mut m, 1, set(&[1])), None, "an equal CPU never qualifies");
    let mut same = Model::new(2);
    assert_eq!(misfit_target(&mut same, 0, all(2)), None, "equal capacities: no misfit");
}

#[test]
fn a_move_needs_a_gap_that_survives_it() {
    let big = load(2048, 1024);
    assert!(improves(&big, &load(0, 1024), 1024, 0));
    assert!(!improves(&load(1024, 1024), &load(0, 1024), 1024, 0));
    assert!(!improves(&big, &load(1024, 1024), 1024, 0));
    // A level further out costs one more task.
    assert!(!improves(&load(3072, 1024), &load(1024, 1024), 1024, 1));
    assert!(improves(&load(4096, 1024), &load(1024, 1024), 1024, 1));
}

#[test]
fn the_reverse_of_a_move_never_improves() {
    // The reverse must not qualify at any hop, or the pair would bounce.
    let mut rng = Rng(7);
    for _ in 0..20_000 {
        let (cs, cd) = ([256u16, 512, 1024][rng.below(3) as usize], [256u16, 512, 1024][rng.below(3) as usize]);
        let (s, d, w) = (rng.below(4000) as u32, rng.below(4000) as u32, 1 + rng.below(500) as u32);
        let hop = rng.below(3) as u32;
        if s < w || !improves(&load(s, cs), &load(d, cd), w, hop) {
            continue;
        }
        let (s2, d2) = (load(s - w, cs), load(d + w, cd));
        for h2 in 0..3 {
            assert!(!improves(&d2, &s2, w, h2), "{s}/{cs} -> {d}/{cd} by {w} bounces at hop {h2}");
        }
    }
}

#[test]
fn an_imbalance_converges_and_stays() {
    let n = 8;
    let lv = two_llcs(n);
    let mut m = Model::new(n);
    for i in 0..16 {
        m.add(0, i, 1024, ANY);
    }
    m.run[0] = 1024;
    let rounds = settle(&mut m, &lv, all(n), &P, 64);
    // Within a cache the spread is at most one task. Across caches the far level costs one more.
    for llc in [0..4, 4..8] {
        let ws: Vec<u32> = llc.map(|c| m.weight(c) / 1024).collect();
        assert!(ws.iter().max().unwrap() - ws.iter().min().unwrap() <= 1, "within a cache: {ws:?}");
    }
    let ws: Vec<u32> = (0..n).map(|c| m.weight(c) / 1024).collect();
    assert!(ws.iter().max().unwrap() - ws.iter().min().unwrap() <= 2, "across caches: {ws:?}");
    assert_eq!(m.total(), 16, "no task lost or duplicated");
    assert_eq!(round(&mut m, &lv, all(n), &P), 0);
    assert!(rounds > 0);
}

#[test]
fn random_imbalances_converge_with_every_task_kept() {
    let mut rng = Rng(0x9E3779B97F4A7C15);
    for case in 0..300 {
        let n = [2usize, 3, 4, 6, 8, 16][rng.below(6) as usize];
        let lv = two_llcs(n & !1);
        let n = n & !1;
        let mut m = Model::new(n);
        for c in 0..n {
            m.cap[c] = [256u16, 512, 1024][rng.below(3) as usize];
            m.run[c] = if rng.below(2) == 0 { 0 } else { 1 + rng.below(8) as u32 * 128 };
        }
        let tasks = rng.below(40) as u32;
        for id in 0..tasks {
            let allowed = if rng.below(4) == 0 { set(&[rng.below(n as u64) as usize]) } else { ANY };
            let at = if allowed == ANY { rng.below(n as u64) as usize } else { allowed.first().unwrap() };
            m.add(at, id, 1 + rng.below(12) as u32 * 64, allowed);
        }
        let p = Params { moves: 1 + rng.below(4) as u32, scan: 1 + rng.below(40) as u32 };
        settle(&mut m, &lv, all(n), &p, 4000);
        assert_eq!(m.total(), tasks as usize, "case {case}: tasks lost");
        for c in 0..n {
            for t in &m.q[c] {
                assert!(t.allowed.test(c), "case {case}: task {} on CPU {c} outside {:?}", t.id, t.allowed);
            }
        }
    }
}

#[test]
fn every_move_lowers_the_load_vector() {
    let mut rng = Rng(42);
    for _ in 0..200 {
        let n = 8;
        let lv = two_llcs(n);
        let mut m = Model::new(n);
        for c in 0..n {
            m.cap[c] = [512u16, 1024][rng.below(2) as usize];
        }
        for id in 0..30 {
            m.add(rng.below(n as u64) as usize, id, 64 + rng.below(8) as u32 * 64, ANY);
        }
        let one = Params { moves: 1, scan: 64 };
        for _ in 0..400 {
            let before = m.key();
            let logged = m.log.len();
            let cpu = rng.below(n as u64) as usize;
            let l = lv(cpu);
            if rng.below(2) == 0 { pull(&mut m, cpu, &l, all(n), &one); } else { push(&mut m, cpu, &l, all(n), &one); }
            if m.log.len() > logged {
                assert!(m.key() < before, "a move did not lower the load vector");
            }
        }
    }
}

#[test]
fn a_capacity_skew_gets_work_in_proportion() {
    let n = 8;
    let mut m = Model::new(n);
    for c in 4..8 {
        m.cap[c] = 256;
    }
    for i in 0..40 {
        m.add(4, i, 256, ANY);
    }
    let lv = |_c: usize| vec![Ring { mask: all(n), level: 0 }];
    settle(&mut m, &lv, all(n), &P, 200);
    let big: u32 = (0..4).map(|c| m.weight(c)).sum();
    let little: u32 = (4..8).map(|c| m.weight(c)).sum();
    assert!(big > 2 * little, "big CPUs hold {big}, little ones {little}");
}

#[test]
fn a_pinned_or_masked_task_never_moves_off_its_cpus() {
    let n = 8;
    let lv = two_llcs(n);
    let mut m = Model::new(n);
    for i in 0..8 {
        m.add(0, i, 1024, Mask::of(0));
    }
    for i in 8..16 {
        m.add(0, i, 1024, set(&[0, 5]));
    }
    for i in 16..24 {
        m.add(0, i, 1024, ANY);
    }
    settle(&mut m, &lv, all(n), &P, 200);
    for i in 0..8 {
        assert_eq!(m.cpu_of(i), 0, "task {i} is pinned to CPU 0");
    }
    for i in 8..16 {
        assert!([0, 5].contains(&m.cpu_of(i)), "task {i} left its mask");
    }
    assert!(m.log.iter().all(|&(id, _, _)| id >= 8), "a pinned task was moved");
    assert!((1..8).any(|c| m.weight(c) > 0));
}

#[test]
fn isolated_cpus_are_neither_sender_nor_receiver() {
    let n = 8;
    let lv = two_llcs(n);
    let iso = set(&[6, 7]);
    let eligible = all(n) & !iso;
    let mut m = Model::new(n);
    for i in 0..10 {
        m.add(0, i, 1024, ANY);
    }
    for i in 100..106 {
        m.add(6, i, 1024, ANY);
    }
    let (before6, before7) = (m.ids(6), m.ids(7));
    settle(&mut m, &lv, eligible, &P, 200);
    assert_eq!(m.ids(6), before6, "work left or joined an isolated CPU");
    assert_eq!(m.ids(7), before7);
    assert!(m.log.iter().all(|&(_, from, to)| !iso.test(from) && !iso.test(to)));
    for cpu in [6usize, 7] {
        let l = lv(cpu);
        assert_eq!(pull(&mut m, cpu, &l, eligible, &P), Moved::default());
        assert_eq!(push(&mut m, cpu, &l, eligible, &P), Moved::default());
    }
    assert_eq!(m.ids(6), before6);
}

#[test]
fn nothing_is_taken_from_a_cpu_with_one_task() {
    let n = 4;
    let lv = two_llcs(n);
    let mut m = Model::new(n);
    m.run[0] = 1024;
    assert_eq!(pull(&mut m, 1, &lv(1), all(n), &P).moved, 0);
    m.add(0, 1, 1024, ANY);
    assert_eq!(pull(&mut m, 1, &lv(1), all(n), &P).moved, 1);
    assert_eq!(pull(&mut m, 0, &lv(0), all(n), &P).moved, 0);
    assert_eq!(push(&mut m, 1, &lv(1), all(n), &P).moved, 0);
}

#[test]
fn a_pass_is_bounded_whatever_the_machine() {
    let n = 64;
    let lv = |_c: usize| vec![Ring { mask: all(n), level: 0 }];
    let mut m = Model::new(n);
    for i in 0..2000 {
        m.add(0, i, 1024, ANY);
    }
    for (moves, scan) in [(1, 1), (2, 4), (3, 7), (16, 256)] {
        let p = Params { moves, scan };
        let looked = m.looked;
        let r = pull(&mut m, 33, &lv(33), all(n), &p);
        assert!(r.moved <= moves, "{} moves, budget {moves}", r.moved);
        assert!(m.looked - looked <= scan, "{} entries looked at, budget {scan}", m.looked - looked);
        assert_eq!(r.scanned, m.looked - looked);
        let looked = m.looked;
        let r = push(&mut m, 0, &lv(0), all(n), &p);
        assert!(r.moved <= moves);
        assert!(m.looked - looked <= scan);
    }
    assert_eq!(m.total(), 2000);
}

#[test]
fn a_queue_longer_than_the_scan_budget_is_not_searched_to_its_end() {
    let n = 2;
    let mut m = Model::new(n);
    for i in 0..40 {
        m.add(0, i, 1024, Mask::of(0));
    }
    m.add(0, 99, 1024, ANY);
    let lv = |_c: usize| vec![Ring { mask: all(n), level: 0 }];
    let r = pull(&mut m, 1, &lv(1), all(n), &Params { moves: 1, scan: 16 });
    assert_eq!((r.moved, r.scanned), (0, 16));
    let r = pull(&mut m, 1, &lv(1), all(n), &Params { moves: 1, scan: 64 });
    assert_eq!(r.moved, 1);
    assert_eq!(m.cpu_of(99), 1);
}

#[test]
fn a_pull_takes_from_the_nearest_level_that_has_work() {
    let n = 8;
    let lv = two_llcs(n);
    let mut m = Model::new(n);
    for i in 0..2 {
        m.add(3, i, 1024, ANY);
    }
    for i in 10..16 {
        m.add(6, i, 1024, ANY);
    }
    let r = pull(&mut m, 1, &lv(1), all(n), &Params { moves: 1, scan: 16 });
    assert_eq!((r.moved, r.hop), (1, 0));
    assert_eq!(m.log[0].1, 3, "taken from the cache, not from the busier far CPU");
    let mut m = Model::new(n);
    for i in 10..16 {
        m.add(6, i, 1024, ANY);
    }
    let r = pull(&mut m, 1, &lv(1), all(n), &Params { moves: 1, scan: 16 });
    assert_eq!((r.moved, r.hop), (1, 1));
    assert_eq!(m.log[0].1, 6);
}

#[test]
fn a_pull_stops_at_the_level_that_gave() {
    let n = 8;
    let lv = two_llcs(n);
    let mut m = Model::new(n);
    m.add(3, 0, 1024, ANY);
    m.run[3] = 1024;
    for i in 10..20 {
        m.add(6, i, 1024, ANY);
    }
    let r = pull(&mut m, 1, &lv(1), all(n), &Params { moves: 4, scan: 64 });
    assert_eq!(r.moved, 1, "the far level is left alone once the near one gave");
    assert_eq!(r.hop, 0);
}

#[test]
fn a_push_goes_to_the_least_loaded_cpu_of_the_nearest_level() {
    let n = 8;
    let lv = two_llcs(n);
    let mut m = Model::new(n);
    for i in 0..6 {
        m.add(0, i, 1024, ANY);
    }
    m.run[1] = 2048;
    m.run[2] = 1024;
    m.run[3] = 2048;
    let r = push(&mut m, 0, &lv(0), all(n), &Params { moves: 1, scan: 16 });
    assert_eq!(r.moved, 1);
    assert_eq!(m.log[0].2, 2);
}

#[test]
fn a_busy_sender_is_skipped_and_counted() {
    let n = 4;
    let lv = two_llcs(n);
    let mut m = Model::new(n);
    for i in 0..4 {
        m.add(0, i, 1024, ANY);
    }
    for i in 10..14 {
        m.add(1, i, 1024, ANY);
    }
    m.locked = set(&[0]); // CPU 0's lock is held, and it is the busiest by id
    let r = pull(&mut m, 3, &lv(3), all(n), &P);
    assert!(r.busy >= 1);
    assert!(r.moved >= 1, "the next sender is tried");
    assert!(m.log.iter().all(|&(_, from, _)| from == 1));
}

#[test]
fn distinct_levels_drops_a_repeat_and_clips_to_the_online_cpus() {
    let mut out = [Ring::default(); 3];
    let r = |mask, level| Ring { mask: bits(mask), level };
    let k = distinct_levels(&[bits(0b1111), bits(0xFF), bits(0xFF)], bits(0xFF), &mut out);
    assert_eq!((k, out[0], out[1]), (2, r(0b1111, 0), r(0xFF, 1)));
    let k = distinct_levels(&[bits(0b1111), bits(0xFF), bits(0xFF)], bits(0b11_1111), &mut out);
    assert_eq!((k, out[0], out[1]), (2, r(0b1111, 0), r(0b11_1111, 1)));
    let k = distinct_levels(&[bits(0xFF), bits(0xFF), bits(0xFF)], bits(0xFF), &mut out);
    assert_eq!((k, out[0]), (1, r(0xFF, 0)));
    let k = distinct_levels(&[bits(0b1), bits(0xFF), bits(0xFF)], bits(0xFF), &mut out);
    assert_eq!(k, 2);
    // The package keeps level 2.
    let k = distinct_levels(&[bits(0b1111), bits(0b1111), bits(0xFF)], bits(0xFF), &mut out);
    assert_eq!((k, out[0], out[1]), (2, r(0b1111, 0), r(0xFF, 2)));
    let k = distinct_levels(&[bits(0b1), bits(0b1111), bits(0b1111)], bits(0xFF), &mut out);
    assert_eq!((k, out[1]), (2, r(0b1111, 1)));
}

#[test]
fn a_move_reports_the_true_topology_level_and_charges_it() {
    let n = 8;
    let mut lv = [Ring::default(); 3];
    let k = distinct_levels(&[bits(0xF0), bits(0xF0), bits(0xFF)], all(n), &mut lv);
    let mut m = Model::new(n);
    m.run[0] = 1024;
    for id in 0..4 {
        m.add(0, id, 1024, ANY);
    }
    let r = pull(&mut m, 4, &lv[..k], all(n), &Params { moves: 1, scan: 16 });
    assert_eq!((r.moved, r.hop), (1, 2), "package level, not the renumbered 1");
}

#[test]
fn fair_capacity_cuts_the_density() {
    assert_eq!(fair_capacity(1024, 0), 1024);
    assert_eq!(fair_capacity(1024, 50_000), 972);
    assert_eq!(fair_capacity(1024, 500_000), 512);
    assert_eq!(fair_capacity(512, 250_000), 384);
    assert_eq!(fair_capacity(1024, 1_000_000), 1, "never zero");
    assert_eq!(fair_capacity(1024, u32::MAX), 1, "an overbooked hart does not wrap");
}

#[test]
fn five_percent_reservation_receives() {
    let mut m = Model::new(2);
    m.cap = vec![1024, fair_capacity(1024, 50_000)];
    for id in 0..4 {
        m.add(0, id, 1024, ANY);
    }
    let lv = |_: usize| vec![Ring { mask: all(2), level: 0 }];
    settle(&mut m, &lv, all(2), &P, 16);
    assert!(m.weight(1) > 0, "a hart with 5% admitted got nothing");
    assert_eq!(m.weight(0) + m.weight(1), 4 * 1024);
}

#[test]
fn a_dense_reservation_receives_less() {
    let split = |ppm: u32| {
        let mut m = Model::new(2);
        m.cap = vec![1024, fair_capacity(1024, ppm)];
        for id in 0..6 {
            m.add(0, id, 1024, ANY);
        }
        let lv = |_: usize| vec![Ring { mask: all(2), level: 0 }];
        settle(&mut m, &lv, all(2), &P, 16);
        m.weight(1)
    };
    assert!(split(0) > split(500_000), "half the hart admitted took as much fair load as a free one");
    assert!(split(500_000) > split(900_000));
}

#[test]
fn eligibility_keeps_a_reservation_hart() {
    let mut m = Model::new(2);
    m.cap = vec![1024, fair_capacity(1024, 100_000)];
    for id in 0..3 {
        m.add(0, id, 1024, ANY);
    }
    let lv = |_: usize| vec![Ring { mask: all(2), level: 0 }];
    assert!(pull(&mut m, 1, &lv(1), all(2), &P).moved > 0, "the reservation hart's own pull moved nothing");
    let mut out = Model::new(2);
    for id in 0..3 {
        out.add(0, id, 1024, ANY);
    }
    assert_eq!(pull(&mut out, 1, &lv(1), all(2) & !set(&[1]), &P).moved, 0, "a hart out of the eligible set pulls");
}

/// CPUs 63, 64 and 127: the word a CPU's bit is in changes nothing. Canary `cpumask-one-word`: a set drops every CPU past 63.
#[test]
fn work_crosses_the_word_boundary() {
    let ring = |cpus: &[usize]| [Ring { mask: set(cpus), level: 0 }];
    for (busy, idle) in [(63, 64), (64, 63), (127, 0), (0, 127), (64, 127)] {
        let mut m = Model::new(128);
        for id in 0..3 {
            m.add(busy, id, 1024, set(&[busy, idle]));
        }
        let lv = ring(&[busy, idle]);
        assert_eq!(pull(&mut m, idle, &lv, set(&[busy, idle]), &Params { moves: 1, scan: 16 }).moved, 1, "{busy} to {idle}");
        assert_eq!(push(&mut m, busy, &lv, set(&[busy]), &P).moved, 0, "{idle} is not eligible");
        let mut idle_big = Model::new(128);
        idle_big.cap[busy] = 512;
        idle_big.run[busy] = 1024;
        assert_eq!(misfit_target(&mut idle_big, busy, set(&[busy, idle])), Some(idle));
    }
}
