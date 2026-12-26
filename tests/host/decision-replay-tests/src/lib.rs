// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Decision replay (`tools/forensic/decision_replay`) and the slack the decision layer stores (Kconfig `DECISION_SLACK`).
#![cfg(test)]

use azos_decision::rederive as rd;
use azos_decision::slack::unit;
use azos_decision::{ProvenanceRecord, Rule, Slack, Verdict, PRESENT_SLACK, PROVENANCE_SIZE};
use decision_replay::rt_core::{refusal_numbers, Ask, HartLoad, Refusal};
use decision_replay::{parse, render, replay, replay_log, summarize, Outcome};
use std::sync::Mutex;

static GUARD: Mutex<()> = Mutex::new(());
fn guard() -> std::sync::MutexGuard<'static, ()> {
    GUARD.lock().unwrap_or_else(|e| e.into_inner())
}

fn rec(rule: Rule, verdict: Verdict, subject: u32, n: [u64; 3]) -> ProvenanceRecord {
    ProvenanceRecord::new(rule as u8, verdict as u8, subject, n)
}

fn with_slack(mut p: ProvenanceRecord, u: u8, margin: u64) -> ProvenanceRecord {
    let s = Slack::new(u, margin);
    p.set_slack(s.unit, s.margin);
    p
}

/// The numbers a refused run-time reservation writes: a hart at 80 % asked for 50 % of its period.
fn rt_no_room() -> [u64; 3] {
    let ask = Ask { runtime_us: 5000, period_us: 10_000, deadline_us: 0, band: false };
    let loads = [HartLoad { total_ppm: 800_000, band_ppm: 0 }];
    refusal_numbers(Refusal::NoRoom, ask, &loads, 1, 0)
}

/// What [`rt_no_room`]'s hart has left of the 10 ms period under the admission cap
/// (Kconfig `RT_DL_CAP_PCT`): the cap less its 80 % load.
/// **Canary** `canary-cap-pinned`: the cap is the default's, as when the expectation was a literal, so it is wrong at any other value.
fn rt_no_room_available_us() -> u64 {
    let cap = if cfg!(feature = "canary-cap-pinned") { 95 } else { azos_limits::RT_DL_CAP_PCT as u64 };
    10_000 * cap.saturating_sub(80) / 100
}

/// How far [`rt_no_room`]'s 5 ms ask is past what is available.
fn rt_no_room_short_us() -> u64 {
    5000 - rt_no_room_available_us()
}

/// The log: one record per kind of outcome, as the kernel's sites write them.
fn fixture() -> Vec<ProvenanceRecord> {
    let mut v = vec![
        // kmem-charge: 4096 B on 1_000_000 of 1_002_000: 2096 B over.
        with_slack(rec(Rule::KmemCharge, Verdict::Refuse, 3, [4096, 1_000_000, 1_002_000]), unit::BYTES, 2096),
        rec(Rule::KmemCharge, Verdict::Admit, 3, [4096, 1_000_000, 2_000_000]),
        // deadline-expired: missed by 180 us.
        with_slack(rec(Rule::DeadlineExpired, Verdict::Refuse, 9, [1_000_000, 1_180_000, 1]), unit::NS, 180_000),
        rec(Rule::MemoryAdmission, Verdict::Admit, 4, [900, 1000, 64]),
        with_slack(rec(Rule::MemoryAdmission, Verdict::Refuse, 4, [1200, 1000, 64]), unit::PAGES, 200),
        // The DMA pool's refusal, `[pool, free, 0]`, and a structural one.
        rec(Rule::MemoryAdmission, Verdict::Refuse, 4, [512, 1000, 0]),
        rec(Rule::MemoryAdmission, Verdict::Refuse, 4, [0, 1000, 64]),
        // deadline-admission, run time: no room (short of the cap), malformed, levels.
        with_slack(rec(Rule::DeadlineAdmission, Verdict::Refuse, 12, rt_no_room()), unit::US, rt_no_room_short_us()),
        rec(Rule::DeadlineAdmission, Verdict::Refuse, 12, [0, 10_000, (Refusal::Malformed.code() as u64) << 32]),
        rec(Rule::DeadlineAdmission, Verdict::Refuse, 12, [1000, 10_000, (Refusal::Levels.code() as u64) << 32 | 4000]),
        // deadline-admission, boot: the topology is the input.
        rec(Rule::DeadlineAdmission, Verdict::Admit, 2, [2, 3, 0]),
        rec(Rule::BudgetGrow, Verdict::Admit, 5, [64, 192, 256]),
        rec(Rule::EffectDeadline, Verdict::Refuse, 6, [1 << 8 | 1, 5000, 7000]),
        rec(Rule::CapDenial, Verdict::Deny, 7, [1, 3, 0]),
        // A grant within the limit that crosses the base with 40 pages stored: the Domain has no ceiling.
        rec(Rule::BudgetGrow, Verdict::Admit, 5, [40 << 32 | 64, 192, 0]),
    ];
    for (i, p) in v.iter_mut().enumerate() {
        p.seq = i as u64 + 1;
    }
    v
}

fn log(v: &[ProvenanceRecord]) -> Vec<u8> {
    v.iter().flat_map(|p| p.to_bytes()).collect()
}

fn outcome(p: &ProvenanceRecord) -> Outcome {
    replay(p).outcome
}

fn is_mismatch(p: &ProvenanceRecord) -> bool {
    matches!(outcome(p), Outcome::Mismatch(_))
}

/// The log as a file, rewritten from [`fixture`] each run. Refusal numbers and slack follow
/// the admission cap (Kconfig `RT_DL_CAP_PCT`), so a committed copy would go stale.
fn fixture_file() -> Vec<u8> {
    let path = std::env::temp_dir().join(format!("azos_decisions_{}.log", std::process::id()));
    std::fs::write(&path, log(&fixture())).unwrap();
    let bytes = std::fs::read(&path).unwrap();
    let _ = std::fs::remove_file(&path);
    bytes
}

#[test]
fn the_recorded_fixture_replays_with_no_mismatch() {
    let rs = replay_log(&fixture_file()).unwrap();
    let mut text = String::new();
    rs.iter().for_each(|r| render(r, &mut text));
    let s = summarize(&rs);
    assert_eq!(s.mismatched, 0, "{text}");
    // match: kmem x2, expired, mem admit and overcommit, malformed.
    // consistent: no-room, budget-grow x2, effect-deadline. not derivable: dma pool, structural, levels, boot admission, cap denial.
    assert_eq!((s.matched, s.consistent, s.not_derivable, s.records), (6, 4, 5, 15), "{text}");
    assert!(text.contains("kmem-charge refuse: match [slack 2096B]"), "{text}");
    assert!(text.contains("deadline-expired refuse: match [slack 180000ns]"), "{text}");
}

/// **Canary** `canary-trust-verdict`: the replay believes the recorded verdict and slack.
/// Every mutation below is a match, red.
#[test]
fn a_mutated_record_is_a_mismatch() {
    let f = fixture();
    // The refused charge fits once `used` is lowered.
    let mut p = f[0];
    p.n[1] = 10;
    assert!(is_mismatch(&p), "{:?}", outcome(&p));
    // The verdict flipped on an honest record, both ways.
    let mut p = f[0];
    p.verdict = Verdict::Admit as u8;
    assert!(is_mismatch(&p));
    let mut p = f[1];
    p.verdict = Verdict::Refuse as u8;
    assert!(is_mismatch(&p));
    // An expiry whose deadline is moved past `now`.
    let mut p = f[2];
    p.n[0] = p.n[1] + 1;
    assert!(is_mismatch(&p));
    // An admission whose need is raised past the free pages.
    let mut p = f[3];
    p.n[0] = p.n[1] + 1;
    assert!(is_mismatch(&p));
    // An overcommit that fits after the edit.
    let mut p = f[4];
    p.n[1] = 5000;
    assert!(is_mismatch(&p));
    // A refusal for density whose budget asked is lowered to what is available.
    let mut p = f[7];
    p.n[0] = rd::rt_available_us(p.n[2]);
    assert!(is_mismatch(&p));
    // A reason code no refusal has.
    let mut p = f[7];
    p.n[2] = 42u64 << 32;
    assert!(is_mismatch(&p));
    // A stored slack that is not the one the numbers give, or has no unit.
    let mut p = f[0];
    p.slack += 1;
    assert!(is_mismatch(&p));
    let mut p = f[0];
    p.slack_unit = 0;
    assert!(is_mismatch(&p));
    let mut p = f[0];
    p.present &= !PRESENT_SLACK;
    assert!(is_mismatch(&p), "a slack stored without its present bit");
    // The untouched records are still not mismatches.
    assert!(f.iter().all(|p| !is_mismatch(p)));
}

/// **Canary** `canary-guess-missing`: a record that lacks an input is called a match, red.
#[test]
fn a_missing_input_is_reported_not_guessed() {
    let f = fixture();
    let missing = |p: &ProvenanceRecord, what: &str| match outcome(p) {
        Outcome::NotDerivable(m) => assert!(m.contains(what), "{m}"),
        o => panic!("{o:?}"),
    };
    missing(&f[5], "DMA-pool");
    missing(&f[6], "topology rows");
    missing(&f[9], "levels booked");
    missing(&f[10], "signed topology");
    missing(&f[13], "capability table");
    // A malformed reason with a plausible budget needs the deadline.
    let p = rec(Rule::DeadlineAdmission, Verdict::Refuse, 1, [5000, 10_000, (Refusal::Malformed.code() as u64) << 32]);
    missing(&p, "deadline_us");
    // A rule the replay was not written for.
    missing(&rec(Rule::Neverallow, Verdict::Refuse, 1, [1, 2, 3]), "not covered");
}

#[test]
fn the_text_names_the_missing_input() {
    let f = fixture();
    let mut s = String::new();
    render(&replay(&f[13]), &mut s);
    assert!(s.contains("not re-derivable: missing input: the capability table"), "{s}");
}

#[test]
fn the_reason_codes_are_the_schedulers() {
    assert_eq!(rd::RT_NO_ROOM, Refusal::NoRoom.code());
    assert_eq!(rd::RT_BAND_CAP, Refusal::BandCap.code());
    let n = rt_no_room();
    assert_eq!(rd::rt_reason(n[2]), Refusal::NoRoom.code());
    assert_eq!(rd::rt_available_us(n[2]), rt_no_room_available_us());
    assert_eq!(rd::rt_short_by_us(n), Some(rt_no_room_short_us()));
    for (i, name) in azos_decision::REFUSAL_REASONS.iter().enumerate().skip(1) {
        let r = [Refusal::Malformed, Refusal::NoRoom, Refusal::BandCap, Refusal::Busy, Refusal::Levels, Refusal::ClassOff,
            Refusal::Envelope, Refusal::CoreClass, Refusal::Unschedulable, Refusal::RunAhead][i - 1];
        assert_eq!((r.code() as usize, r.name()), (i, *name));
    }
}

#[test]
fn the_shared_comparisons_hold_at_their_edges() {
    assert!(!rd::kmem_refuses(10, 5, 15) && rd::kmem_refuses(10, 6, 15));
    assert!(!rd::kmem_refuses(u64::MAX, 1, 0), "no limit refuses nothing");
    assert!(!rd::kmem_refuses(100, 0, 10), "a charge of nothing is never refused");
    assert!(rd::kmem_refuses(u64::MAX, 2, 5), "the sum saturates, it does not wrap");
    assert!(rd::expired(10, 10) && !rd::expired(11, 10) && !rd::expired(0, 10));
    assert_eq!(rd::deadline_room_ns(0, 5), u64::MAX);
    assert!(rd::mem_overcommits(11, 10) && !rd::mem_overcommits(10, 10));
}

#[test]
fn a_log_of_another_version_or_length_is_refused() {
    assert_eq!(parse(&log(&fixture()[..2])).unwrap().len(), 2);
    let mut other = log(&fixture()[..2]);
    other[PROVENANCE_SIZE + 2] = 9;
    let e = parse(&other).unwrap_err();
    assert_eq!((e.index, e.why), (1, azos_decision::ProvError::Version { form: "decision/full", reader: (1, 1), record: (9, 0) }));
    let mut cut = log(&fixture()[..2]);
    cut.pop();
    assert_eq!(parse(&cut).unwrap_err().index, 1);
}

#[test]
fn a_refusal_written_through_the_decision_layer_replays() {
    let _g = guard();
    let id = azos_decision::record_slack(
        Rule::KmemCharge,
        Verdict::Refuse,
        77,
        77,
        [8192, 90_000, 96_000],
        Slack::of(unit::BYTES, rd::kmem_over_by(90_000, 8192, 96_000)),
    );
    let p = azos_decision::lookup(id).expect("a refusal is journaled");
    let r = replay(&ProvenanceRecord::from_bytes(&p.to_bytes()).unwrap());
    assert_eq!(r.outcome, Outcome::Match, "{r:?}");
    assert_eq!(r.slack, Some(Slack::new(unit::BYTES, 2192)));
}

/// With DECISION_SLACK the margin is in the record and is the one the replay recomputes.
/// Without it the record has none and the replay does not ask for one.
/// **Canary** `canary-slack-dropped` (built with `slack`): the journal drops it, red.
#[test]
fn slack_a_refusal_carries_its_margin_only_when_built_in() {
    let _g = guard();
    let sites = [
        (Rule::KmemCharge, [8192, 90_000, 96_000], unit::BYTES, 2192),
        (Rule::DeadlineExpired, [1_000, 1_180_000, 1], unit::NS, 1_179_000),
        (Rule::DeadlineAdmission, rt_no_room(), unit::US, rt_no_room_short_us()),
        (Rule::MemoryAdmission, [1200, 1000, 64], unit::PAGES, 200),
    ];
    for (rule, n, u, margin) in sites {
        let id = azos_decision::record_slack(rule, Verdict::Refuse, 78, 78, n, Slack::of(u, margin));
        let p = azos_decision::lookup(id).expect("journaled");
        if cfg!(feature = "slack") {
            assert_eq!((p.slack_unit, p.slack, p.present & PRESENT_SLACK), (u, margin, PRESENT_SLACK), "{rule:?}");
        } else {
            assert_eq!((p.slack_unit, p.slack, p.present & PRESENT_SLACK), (0, 0, 0), "{rule:?}: a build without DECISION_SLACK stores none");
        }
        let r = replay(&p);
        assert!(!r.is_mismatch(), "{rule:?}: {r:?}");
        assert_eq!(r.slack, Some(Slack::new(u, margin)), "{rule:?}: the replay recomputes it either way");
    }
}

#[test]
fn slack_survives_both_wire_forms() {
    let p = with_slack(rec(Rule::KmemCharge, Verdict::Refuse, 1, [1, 2, 3]), unit::BYTES, 123_456);
    assert_eq!(ProvenanceRecord::from_words(&p.to_words()), p);
    assert_eq!(ProvenanceRecord::from_bytes(&p.to_bytes()), Ok(p));
    let mut s = String::new();
    p.write_line(&mut s).unwrap();
    assert!(s.contains(" slack=123456B"), "{s}");
}

#[test]
fn deadline_matches_only_expired_refusal() {
    for (verdict, now) in [(Verdict::Admit, 100), (Verdict::Admit, 300), (Verdict::Refuse, 100)] {
        let record = rec(Rule::DeadlineExpired, verdict, 9, [200, now, 0]);
        assert!(matches!(replay(&record).outcome, Outcome::Mismatch(_)));
    }
    let record = rec(Rule::DeadlineExpired, Verdict::Refuse, 9, [200, 300, 0]);
    assert!(matches!(replay(&record).outcome, Outcome::Match));
}
