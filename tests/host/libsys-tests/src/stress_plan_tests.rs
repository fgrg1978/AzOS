// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `STRESS.ELF`'s arguments and seed: a run named by a log line is the run that is made.

use crate::stress_plan::{sum, Books, CHANGES_MAX, Ledger, Look, Others, Plan, Quiet, Rng, ALL, QUIET_MS};

const IMAGE: Plan = Plan { phases: ALL, seconds: 40, seed: 1 };

fn parse(args: &[&str]) -> Option<Plan> {
    Plan::parse(args.iter().map(|a| a.as_bytes()), IMAGE)
}

/// Mutation `stress-unknown-phase-ignored`: a phase nobody has runs as none, and the run passes having checked less.
#[test]
fn stress_arguments_name_the_run() {
    assert_eq!(parse(&[]), Some(IMAGE));
    assert_eq!(parse(&["all", "3600", "9"]), Some(Plan { phases: ALL, seconds: 3600, seed: 9 }));
    assert_eq!(parse(&["map,ring"]), Some(Plan { phases: 0b01001, ..IMAGE }));
    for bad in [&["rng"][..], &["map,"], &[""], &["all", "0"], &["all", "x"], &["all", "1", "-1"], &["all", "99999999999999999999"]] {
        assert_eq!(parse(bad), None, "{bad:?}");
    }
    assert_eq!(IMAGE.share_ms(), 8_000);
    assert_eq!(parse(&["life", "2"]).map(|p| (p.has(2), p.has(0), p.share_ms())), Some((true, false, 2_000)));
}

/// Mutation `stress-seed-ignored`: every run makes one and the same choice.
#[test]
fn stress_seed_replays_its_choices() {
    let run = |seed, stream| {
        let mut r = Rng::new(seed, stream);
        [(); 16].map(|()| r.below(1 << 20))
    };
    assert_eq!(run(7, 0), run(7, 0));
    assert_ne!(run(7, 0), run(8, 0));
    assert_ne!(run(7, 0), run(7, 1));
    let mut r = Rng::new(0, 0);
    assert!((0..1_000).all(|_| r.below(3) < 3) && r.below(0) == 0);
    assert_ne!(sum(b"ab"), sum(b"ba"));
}

const OWN: &[u8] = b"STRESS.ELF";
const SLACK: u64 = 256;

fn running(tasks: &[(&str, u64)]) -> Others {
    let mut others = Others::default();
    for (name, tid) in tasks {
        others.add(name.as_bytes(), *tid, OWN);
    }
    others
}

fn judged(looks: &[Look]) -> Books {
    let mut ledger = Ledger::open(looks[0]);
    for look in &looks[1..] {
        ledger.enter(*look);
    }
    assert_eq!((ledger.first(), ledger.last()), (&looks[0], &looks[looks.len() - 1]));
    ledger.balance(SLACK)
}

/// A service that starts under a phase holds its own pages and Domain (715 pages, one Domain): no leak of the run. The same
/// difference with the same programs is a leak, and so is a child this run left running.
/// Mutations `stress-others-ignored`, `stress-own-child-excused`.
#[test]
fn stress_books_skip_other_programs() {
    let quiet = running(&[("STRESS.ELF", 24), ("SH.ELF", 44), ("idle/0", 1)]);
    let service = running(&[("PKGD.ELF", 88), ("SH.ELF", 44), ("STRESS.ELF", 24)]);
    let left = running(&[("STRESS.ELF", 24), ("SH.ELF", 44), ("STRESS.ELF", 299), ("thread", 300), ("reaper", 301)]);
    assert_eq!((quiet.count, service.count), (1, 2));
    assert_eq!(quiet, left, "what this run left is taken for another program");
    assert_ne!(service, running(&[("PKGD.ELF", 89), ("SH.ELF", 44)]), "a service that ended and began again is not seen");

    let before = Look { free: 124_635, domains: 26, others: quiet };
    let after = |others| Look { free: 123_920, domains: 27, others };
    assert_eq!(judged(&[before, after(service)]), Books::Even);
    assert_eq!(judged(&[before, after(left)]), Books::Short);
    assert_eq!(judged(&[before, after(service), before]), Books::Even);
    assert_eq!(judged(&[before, Look { free: 124_379, ..before }]), Books::Even);
    assert_eq!(judged(&[before, Look { free: 124_378, ..before }]), Books::Short);
    assert_eq!(judged(&[before, Look { domains: 27, ..before }]), Books::Short);
}

const ROUNDS: usize = 12;

/// The looks of a phase that loses `pages` a round and, in round `domain`, a Domain, while a service begins after round
/// `begins` and ends after round `ends`; past the last round it stays.
fn phase(pages: u64, domain: usize, begins: usize, ends: usize) -> Vec<Look> {
    let mut looks = Vec::new();
    for n in 0..=ROUNDS {
        // The books after `n` rounds, and again if the service then begins or ends.
        let look = |up: bool| Look {
            free: 124_635 - pages * n as u64 - 715 * u64::from(up),
            domains: 26 + u64::from(n >= domain) + u64::from(up),
            others: if up { running(&[("SH.ELF", 44), ("PKGD.ELF", 88)]) } else { running(&[("SH.ELF", 44)]) },
        };
        let up = |round: usize| begins < round && round <= ends;
        looks.push(look(up(n)));
        if up(n + 1) != up(n) {
            looks.push(look(up(n + 1)));
        }
    }
    looks
}

/// A leak shows wherever other programs begin and end around it, and their own pages and Domains never do.
/// Mutations `stress-change-forgives-pages`, `stress-change-forgives-domains`.
#[test]
fn stress_changes_forgive_no_leak() {
    const NEVER: usize = usize::MAX;
    for begins in 0..=ROUNDS {
        for ends in begins..=ROUNDS + 1 {
            let at = format!("a service from round {begins} to {ends}");
            assert_eq!(judged(&phase(0, NEVER, begins, ends)), Books::Even, "{at}: its own are held against the run");
            assert_eq!(judged(&phase(SLACK / ROUNDS as u64, NEVER, begins, ends)), Books::Even, "{at}: the slack is gone");
            assert_eq!(judged(&phase(SLACK / ROUNDS as u64 + 1, NEVER, begins, ends)), Books::Short, "{at}: a leak of pages is forgiven");
            for lost in 1..=ROUNDS {
                assert_eq!(judged(&phase(0, lost, begins, ends)), Books::Short, "{at}: a Domain lost in round {lost} is forgiven");
            }
        }
    }
}

/// Pages a CPU's cache holds at one change and has given back by a later one are missing once.
/// Mutation `stress-change-clamps-carry`.
#[test]
fn stress_cached_pages_count_once() {
    let service = [running(&[("SH.ELF", 44)]), running(&[("SH.ELF", 44), ("PKGD.ELF", 88)])];
    let look = |out: u64, up: usize| Look { free: 124_635 - out - 715 * up as u64, domains: 26 + up as u64, others: service[up] };
    let cached = [look(0, 0), look(200, 0), look(200, 1), look(0, 1), look(0, 0), look(200, 0)];
    assert_eq!(judged(&cached), Books::Even);
    // The same with as much lost for good in each part.
    let lost = [look(0, 0), look(200, 0), look(200, 1), look(400, 1), look(400, 0), look(600, 0)];
    assert_eq!(judged(&lost), Books::Short);
}

/// A program that starts again at every look hides each page lost in between, so too many changes are no pass.
/// Mutation `stress-changes-unbounded`.
#[test]
fn stress_restless_books_fail() {
    let phase = |rounds: u64, pages: u64| -> Vec<Look> {
        let others = |n| running(&[("SH.ELF", 44), ("PKGD.ELF", 100 + n)]);
        (0..=rounds).map(|n| Look { free: 124_635 - pages * n, domains: 27, others: others(n) }).collect()
    };
    assert_eq!(judged(&phase(12, 30)), Books::Short, "a leak behind a change in each round");
    assert_eq!(judged(&phase(u64::from(CHANGES_MAX), 0)), Books::Even);
    assert_eq!(judged(&phase(u64::from(CHANGES_MAX) + 1, 0)), Books::Short);
}

/// Six services start at boot, one each 300 ms after the run: the first look waits for them, and the healthy phase that
/// follows sees no change. Opened on the first of them, the same phase counts five and goes red.
/// Mutation `stress-quiet-ignored`.
#[test]
fn stress_first_look_awaits_boot() {
    let boot = |n: u64| running(&(0..n).map(|i| ("SVC.ELF", 200 + i)).collect::<Vec<_>>());
    let mut quiet = Quiet::new();
    let mut opened = None;
    for ms in (0..10_000).step_by(100) {
        let now = boot((ms / 300).min(6));
        if quiet.see(now, ms) {
            opened = Some((ms, now));
            break;
        }
    }
    let (at, first) = opened.expect("the services stood still and the look never came");
    assert!(at >= 1_800 + QUIET_MS, "the first look came at {at} ms, before the last service started");
    assert_eq!(first, boot(6));
    let phase = |others: &[Others]| -> Vec<Look> { others.iter().map(|&o| Look { free: 120_000, domains: 30, others: o }).collect() };
    assert_eq!(judged(&phase(&[first; 8])), Books::Even);
    let early: Vec<Others> = (1..=6).map(boot).collect();
    assert_eq!(judged(&phase(&early)), Books::Short, "the burst alone must be past CHANGES_MAX, or this test shows nothing");
    assert!(!quiet.see(boot(5), at + 100), "a program that ended is a change too");
}

/// A program that starts is seen in parts: its Domain, its place in the list, its pages. No two looks before the last agree.
/// Mutation `stress-half-started-settles`.
#[test]
fn stress_looks_settle_when_started() {
    let (without, with) = (running(&[("SH.ELF", 44)]), running(&[("SH.ELF", 44), ("PKGD.ELF", 88)]));
    let start = [
        Look { free: 124_635, domains: 26, others: without },
        Look { free: 124_620, domains: 27, others: without },
        Look { free: 124_610, domains: 27, others: with },
        Look { free: 124_300, domains: 27, others: with },
        Look { free: 123_920, domains: 27, others: with },
        Look { free: 123_912, domains: 27, others: with },
    ];
    let settled = start.windows(2).position(|w| w[1].agrees(&w[0], 32));
    assert_eq!(settled, Some(4));
}
