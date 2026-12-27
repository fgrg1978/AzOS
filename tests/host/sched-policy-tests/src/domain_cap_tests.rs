// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The CPU ceiling of a Domain: the server alone, then on the group level of the fair class.

use super::domain_cbs::{Draw, Pool, Slice};
use super::eevdf_core::*;
use super::eevdf_groups::TOP;
use super::eevdf_groups_tests::*;

const Q: u64 = 25_000;
const T: u64 = 100_000;

fn pool() -> Pool {
    let p = Pool::new();
    p.set(Q, T);
    p
}

#[test]
fn budget_returns_at_the_deadline() {
    let p = pool();
    assert_eq!(p.draw(1000, 20_000, 0, false), Draw::Granted(20_000));
    assert_eq!(p.draw(21_000, 20_000, 0, true), Draw::Granted(5_000), "no more than what is left");
    assert_eq!(p.draw(26_000, 20_000, 0, true), Draw::Until(101_000));
    assert_eq!(p.draw(100_999, 20_000, 0, false), Draw::Until(101_000));
    assert_eq!(p.draw(101_000, 20_000, 0, false), Draw::Granted(20_000));
}

#[test]
fn debt_comes_off_next_period() {
    let p = pool();
    assert_eq!(p.draw(0, Q, 0, false), Draw::Granted(Q));
    assert_eq!(p.draw(50_000, Q, 10_000, true), Draw::Until(T), "ran 10 ms past its slice");
    assert_eq!(p.draw(T, Q, 0, false), Draw::Granted(Q - 10_000));
}

/// Idle until just before the deadline, then busy: a budget kept for the old deadline and a new one after it would run back to back.
#[test]
fn idle_server_buys_no_burst() {
    let p = pool();
    assert_eq!(p.draw(0, 1000, 0, false), Draw::Granted(1000));
    p.give(1000, 0, true);
    let wake = T - 5_000;
    let mut ran = 0;
    let mut now = wake;
    let mut holds = false;
    while now < wake + T {
        match p.draw(now, 5_000, 0, holds) {
            Draw::Granted(n) => {
                ran += n;
                now += n;
                holds = true;
            }
            Draw::Until(t) => {
                now = t;
                holds = false;
            }
        }
    }
    assert!(ran <= Q, "{ran} in one period");
}

#[test]
fn returned_slice_is_drawn_again() {
    let p = pool();
    let (a, b) = (Slice::new(), Slice::new());
    assert!(a.fund(&p, 1, 0, Q).is_ok());
    assert_eq!(b.fund(&p, 1, 0, Q), Err(T), "the other CPU holds it all");
    a.spend(5_000);
    a.give_back(&p, 5_000);
    assert!(b.fund(&p, 1, 5_000, Q).is_ok());
    assert_eq!(b.left(), Q - 5_000);
    // A slice kept past the deadline is worth nothing: the period it came from is over.
    b.give_back(&p, T);
    assert!(a.fund(&p, 1, T, 2 * Q).is_ok());
    assert_eq!(a.left(), Q);
    // The slot's next holder does not inherit it.
    let fresh = pool();
    assert!(a.fund(&fresh, 2, T, 1_000).is_ok());
    assert_eq!(a.left(), 1_000);
}

#[test]
fn no_ceiling_draws_nothing() {
    let p = Pool::new();
    let s = Slice::new();
    s.spend(1_000_000);
    assert!(s.fund(&p, 1, 0, 1).is_ok());
}

/// `cpu` for `total`, group `g` under `pool`: charge, fund or hold back, pick, as `fairq.rs` does. Returns the longest `g` waited.
fn run_capped(c: &mut Cpu, g: usize, pool: &Pool, total: u64) -> u64 {
    let slice = Slice::new();
    let (mut refill, mut last, mut longest) = (u64::MAX, 0, 0);
    let mut now = 0;
    while now < total {
        now += TICK;
        let running = c.cur;
        if let Some(i) = running {
            charge(&mut c.t[i].e, TICK);
            c.t[i].ran += TICK;
            group_ctx!(c).charge(c.t[i].group, TICK);
            if c.t[i].group == g {
                slice.spend(TICK);
                longest = longest.max(now - last);
                last = now;
            }
        }
        let cur = c.running();
        let ctx = group_ctx!(c);
        if now >= refill {
            refill = u64::MAX;
            c.q.release(&ctx, g, cur.as_ref());
        }
        if !c.q.is_held(g) && slice.left() == 0 {
            if let Err(t) = slice.fund(pool, 1, now, 5_000) {
                refill = t;
                c.q.hold_back(&ctx, g, cur.as_ref());
            }
        }
        let stays = cur.filter(|r| !c.q.is_held(r.group));
        let next = match c.q.pick(&ctx, stays.as_ref()) {
            Choice::Cur => continue,
            Choice::Empty => None,
            Choice::Task(n) => {
                c.q.while_picking(true);
                c.q.unlink(&ctx, n, stays.as_ref());
                c.q.while_picking(false);
                Some(n)
            }
        };
        if let Some(o) = running {
            assert!(c.q.insert(&ctx, o, &c.t[o].e, 0, c.t[o].group, stays.as_ref()));
        }
        c.cur = next;
        let new = next.map(|i| super::eevdf_groups::Cur { idx: i, ent: c.t[i].e, group: c.t[i].group, behind: 0 });
        c.q.settle(&ctx, new.as_ref().map_or(TOP, |r| r.group), new.as_ref());
        c.q.check(&ctx).unwrap();
    }
    longest
}

#[test]
fn capped_group_gets_its_ceiling() {
    let mut c = Cpu::new([1024; 3], &[0, 0, 0, 0, 1]);
    let longest = run_capped(&mut c, 0, &pool(), 4_000_000);
    near(c.shares()[0], 25.0);
    near(c.shares()[1], 75.0);
    assert!(longest <= T, "a ceiling is never a wait of more than a period ({longest})");
}

#[test]
fn capped_group_leaves_cpu_idle() {
    let mut c = Cpu::new([1024; 3], &[0, 0]);
    let p = pool();
    run_capped(&mut c, 0, &p, 4_000_000);
    let ran: u64 = c.t.iter().map(|t| t.ran).sum();
    near(ran as f64 * 100.0 / 4_000_000.0, 25.0);
}

#[test]
fn ceiling_above_share_adds_nothing() {
    let mut c = Cpu::new([1024; 3], &[0, 1]);
    let p = Pool::new();
    p.set(80_000, T);
    run_capped(&mut c, 0, &p, 4_000_000);
    near(c.shares()[0], 50.0);
}

/// A slice is spent, drawn and timed under the same condition: one of them alone leaves a timer one count ahead at every dispatch.
///
/// Mutant `cap-spent-not-drawn`.
#[test]
fn one_condition_turns_ceilings_off() {
    let fair = crate::tid_lookup::strip(include_str!("../../../../crates/core/sched/src/fairq.rs"));
    let gate = crate::tid_lookup::body(&fair, "fn any_capped(");
    assert!(gate.contains("cpu_share::any_capped() && !CANARY_CAP_OFF.load(Relaxed)"));
    assert_eq!(fair.matches("cpu_share::any_capped()").count(), 1, "a step asks for ceilings around `any_capped`");
    assert_eq!(fair.matches("CANARY_CAP_OFF.load(").count(), 1, "a step has the canary to itself");
    for f in ["fn charge_ran(", "fn out_of_budget(", "fn budget_instant(", "fn give_back("] {
        assert!(crate::tid_lookup::body(&fair, f).contains("any_capped()"), "{f} no longer asks");
    }
}
