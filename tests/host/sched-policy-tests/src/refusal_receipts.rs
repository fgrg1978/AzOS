// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use super::rt_core::*;
use super::rt_receipt::{held_by_row, record_refusal};
use std::sync::Mutex;

static GUARD: Mutex<()> = Mutex::new(());
static GOT: Mutex<Vec<(u8, u8, u32, [u64; 3])>> = Mutex::new(Vec::new());

fn sink(p: &azos_decision::ProvenanceRecord) {
    GOT.lock().unwrap().push((p.rule, p.verdict, p.subject, p.n));
}

const LIMIT: u32 = 700_000;
const ASK: Ask = Ask { runtime_us: 300_000, period_us: 1_000_000, deadline_us: 0, band: false };

/// Density, first fit, and on a refusal the one `record_refusal` call. Returns the sink's records and the ring total.
fn reserve_model(tid: u32, ask: Ask, loads: &[HartLoad], mask: u64) -> (Result<usize, Refusal>, Vec<(u8, u8, u32, [u64; 3])>, u64) {
    azos_decision::set_durable_sink(sink);
    GOT.lock().unwrap().clear();
    let before = azos_decision::total();
    let res = density_ppm(ask.runtime_us, ask.period_us, ask.deadline_us)
        .and_then(|d| first_fit(loads, mask, d, ask.band, LIMIT));
    if let Err(why) = res {
        record_refusal(tid, why, ask, loads, mask, LIMIT);
    }
    let got = GOT.lock().unwrap().clone();
    (res, got, azos_decision::total() - before)
}

fn expect_one(got: &[(u8, u8, u32, [u64; 3])], tid: u32, n: [u64; 3]) {
    assert_eq!(got.len(), 1, "exactly one durable record per refusal: {got:?}");
    let rule = azos_decision::Rule::DeadlineAdmission as u8;
    let refuse = azos_decision::Verdict::Refuse as u8;
    assert_eq!(got[0], (rule, refuse, tid, n));
}

/// A reservation that does not fit leaves one record: budget and period asked, best room left (200 ms of the 1 s window: 800 000 ppm taken), reason no-room = 2 above bit 32.
#[test]
fn a_refused_reserve_leaves_exactly_one_durable_record() {
    let _g = GUARD.lock().unwrap();
    let loads = [HartLoad { total_ppm: DL_CAP_PPM as u32 - 200_000, band_ppm: 0 }, HartLoad { total_ppm: DL_CAP_PPM as u32 - 100_000, band_ppm: 0 }];
    let (res, got, _) = reserve_model(41, ASK, &loads, 0b11);
    assert_eq!(res, Err(Refusal::NoRoom));
    expect_one(&got, 41, [300_000, 1_000_000, 200_000 | 2 << 32]);
}

/// The band cap is the tighter room: 200 000 ppm under the cap although 400 000 ppm are free, reason band-cap = 3.
#[test]
fn a_band_refusal_names_the_band_room() {
    let _g = GUARD.lock().unwrap();
    let loads = [HartLoad { total_ppm: 600_000, band_ppm: 500_000 }];
    let ask = Ask { band: true, ..ASK };
    let (res, got, _) = reserve_model(42, ask, &loads, 0b1);
    assert_eq!(res, Err(Refusal::BandCap));
    expect_one(&got, 42, [300_000, 1_000_000, 200_000 | 3 << 32]);
}

#[test]
fn an_admitted_reserve_leaves_none() {
    let _g = GUARD.lock().unwrap();
    let loads = [HartLoad { total_ppm: 500_000, band_ppm: 0 }];
    let (res, got, ring) = reserve_model(43, ASK, &loads, 0b1);
    assert_eq!(res, Ok(0));
    assert!(got.is_empty(), "an admitted reservation was recorded: {got:?}");
    assert_eq!(ring, 0);
    // An admission or a placement does not reach the sink. A denial does, under its rate limit.
    use azos_decision::{record, Rule, Verdict};
    for v in [Verdict::Admit, Verdict::Place] {
        record(Rule::DeadlineAdmission, v, 43, [1, 2, 3]);
    }
    assert!(GOT.lock().unwrap().is_empty(), "a verdict that is neither a refusal nor a denial reached the durable sink");
}

/// With the ring off (`DECISION_RECORDS_DEV=n`) the durable receipt is still written. With it on, the ring has the same refusal once.
#[test]
fn the_receipt_does_not_depend_on_the_ring() {
    let _g = GUARD.lock().unwrap();
    let loads = [HartLoad { total_ppm: 1_000_000, band_ppm: 0 }];
    let (res, got, ring) = reserve_model(44, ASK, &loads, 0b1);
    assert_eq!(res, Err(Refusal::NoRoom));
    expect_one(&got, 44, [300_000, 1_000_000, 2 << 32]);
    assert_eq!(azos_decision::ON, cfg!(feature = "decision-dev"));
    assert!(azos_decision::DURABLE);
    // One id claimed either way; the ring holds it only when it is built.
    assert_eq!(ring, 1, "ids claimed");
    assert_eq!(azos_decision::get(azos_decision::total()).is_some(), azos_decision::ON);
}

/// A malformed ask (no CPU in the mask, zero runtime) is a refusal, with nothing available and reason malformed = 1.
#[test]
fn a_malformed_ask_leaves_a_receipt() {
    let _g = GUARD.lock().unwrap();
    let ask = Ask { runtime_us: 0, ..ASK };
    let (res, got, _) = reserve_model(45, ask, &[HartLoad::default()], 0);
    assert_eq!(res, Err(Refusal::Malformed));
    expect_one(&got, 45, [0, 1_000_000, 1 << 32]);
}

/// Found by its id and by a filter on rule, verdict and subject. Its chain names the rule, the numbers and the reason.
#[test]
fn a_refused_reserve_resolves_through_the_query() {
    use azos_decision::{Filter, Rule, Verdict};
    let _g = GUARD.lock().unwrap();
    let loads = [HartLoad { total_ppm: DL_CAP_PPM as u32 - 200_000, band_ppm: 0 }];
    let before = azos_decision::total();
    let (res, _, _) = reserve_model(46, ASK, &loads, 0b1);
    assert_eq!(res, Err(Refusal::NoRoom));
    let mut ids = [0u64; 4];
    let f = Filter { rule: Some(Rule::DeadlineAdmission as u8), verdict: Some(Verdict::Refuse as u8), subject: Some(46), after: before };
    assert_eq!(azos_decision::query(&f, &mut ids), 1, "one refusal, one id");
    let p = azos_decision::lookup(ids[0]).expect("the id resolves");
    assert_eq!((p.rule, p.verdict, p.subject, p.n), (Rule::DeadlineAdmission as u8, Verdict::Refuse as u8, 46, [300_000, 1_000_000, 200_000 | 2 << 32]));
    let mut chain = String::new();
    p.write_chain(&mut chain).unwrap();
    assert!(chain.contains("numbers   runtime_us=300000 period_us=1000000 available_us=200000 reason=2(no-room)"), "{chain}");
}

/// [`REFUSAL_REASONS`] is in the order `Refusal::code` numbers them.
#[test]
fn the_decision_crate_names_every_refusal_reason() {
    for r in [Refusal::Malformed, Refusal::NoRoom, Refusal::BandCap, Refusal::Busy, Refusal::Levels, Refusal::ClassOff, Refusal::Envelope, Refusal::Unschedulable, Refusal::RunAhead] {
        assert_eq!(azos_decision::REFUSAL_REASONS[r.code() as usize], r.name());
    }
    assert_eq!(azos_decision::REFUSAL_REASONS.len(), 11);
}

/// Task `HELD_TID` sits in a Domain whose `rt_time` row caps one reservation at `ROW_CAP_PPM`. Any other task is in a `full` one. A no writes `Rule::EnvelopeRtTime`.
const HELD_TID: u32 = 0xE1_0001;
const FREE_TID: u32 = 0xE1_0002;
const ROW_CAP_PPM: u32 = 200_000;
static ASKED: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

fn row_gate(a: azos_common::envelope::Ask) -> bool {
    use azos_common::envelope::Ask as A;
    ASKED.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    match a {
        A::RtTimeDry { tid, density_ppm } => tid != HELD_TID || density_ppm <= ROW_CAP_PPM,
        A::RtTime { tid, density_ppm } if tid == HELD_TID && density_ppm > ROW_CAP_PPM => {
            azos_decision::record(
                azos_decision::Rule::EnvelopeRtTime,
                azos_decision::Verdict::Refuse,
                tid,
                [density_ppm as u64, ROW_CAP_PPM as u64, 1],
            );
            false
        }
        _ => true,
    }
}

/// Ask the row first and refuse as it says if it holds, else admit. On a refusal, one `record_refusal`.
fn reserve_with_row(tid: u32, ask: Ask, loads: &[HartLoad], beside: u32, owes: u32) -> (Result<usize, Refusal>, Vec<(u8, u8, u32, [u64; 3])>, u64) {
    azos_decision::set_durable_sink(sink);
    GOT.lock().unwrap().clear();
    let before = azos_decision::total();
    let res = if let Some(why) = held_by_row(tid, ask.runtime_us, ask.period_us, ask.deadline_us, beside, owes) {
        Err(why)
    } else {
        density_ppm(ask.runtime_us, ask.period_us, ask.deadline_us)
            .and_then(|d| first_fit(loads, 0b1, d, ask.band, LIMIT))
    };
    if let Err(why) = res {
        record_refusal(tid, why, ask, loads, 0b1, LIMIT);
    }
    let got = GOT.lock().unwrap().clone();
    (res, got, azos_decision::total() - before)
}

/// A reservation the Domain's `rt_time` row holds is refused with `Refusal::Envelope` (reason 7, `envelope`): one gate record `Rule::EnvelopeRtTime`, none of `Rule::DeadlineAdmission`.
/// **Canary.** `--features rt-envelope-canary` (`held_by_row` never asks): the held reservation is admitted, red.
#[test]
fn a_reservation_the_row_holds_is_refused_and_leaves_one_record() {
    let _g = GUARD.lock().unwrap();
    azos_common::envelope::set_ask_gate(row_gate);
    let loads = [HartLoad { total_ppm: 0, band_ppm: 0 }];
    ASKED.store(0, std::sync::atomic::Ordering::SeqCst);
    let (res, got, ring) = reserve_with_row(HELD_TID, ASK, &loads, 0, 0);
    azos_common::envelope::clear_ask_gate_for_test();
    let Err(why) = res else { panic!("a reservation of 300000 ppm went through a row that caps one at {ROW_CAP_PPM}") };
    assert_eq!(why, Refusal::Envelope);
    assert_eq!((why.status(), why.code(), why.name()), (azos_abi::error::Status::Denied, 7, "envelope"));
    assert_eq!(ASKED.load(std::sync::atomic::Ordering::SeqCst), 1, "one question per reservation");
    assert_eq!(ring, 1, "one refusal, one record");
    assert_eq!(got.len(), 1, "{got:?}");
    assert_eq!(got[0].0, azos_decision::Rule::EnvelopeRtTime as u8, "the gate's record, not the admission's");
    assert_eq!(got[0].1, azos_decision::Verdict::Refuse as u8);
    assert!(got.iter().all(|r| r.0 != azos_decision::Rule::DeadlineAdmission as u8));

    // The same shape for a Domain of a `full` row is admitted, and asks once.
    azos_common::envelope::set_ask_gate(row_gate);
    ASKED.store(0, std::sync::atomic::Ordering::SeqCst);
    let (res, got, ring) = reserve_with_row(FREE_TID, ASK, &loads, 0, 0);
    azos_common::envelope::clear_ask_gate_for_test();
    assert_eq!(res, Ok(0));
    assert_eq!(ASKED.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert!((got.is_empty(), ring) == (true, 0), "an admitted reservation left a record: {got:?}");
}

/// What the Domain owes for threads that are gone is `RunAhead` only if the request fits without it, and either way one record is left.
/// Mutants `rt-row-debt-is-denied`, `rt-row-debt-any-refusal`.
#[test]
fn debt_refusal_leaves_one_record() {
    use azos_decision::Rule::{DeadlineAdmission, EnvelopeRtTime};
    let _g = GUARD.lock().unwrap();
    let ask = Ask { runtime_us: 150_000, ..ASK };
    let mut seen = Vec::new();
    for (beside, owes) in [(0, 50_000), (0, 50_001), (50_001, 1), (100_000, 0)] {
        azos_common::envelope::set_ask_gate(row_gate);
        let (res, got, ring) = reserve_with_row(HELD_TID, ask, &[HartLoad::default()], beside, owes);
        azos_common::envelope::clear_ask_gate_for_test();
        assert_eq!(ring as usize, got.len());
        seen.push((res, got.iter().map(|r| (r.0, r.3[0])).collect::<Vec<_>>()));
    }
    assert_eq!(seen, [
        (Ok(0), vec![]),
        (Err(Refusal::RunAhead), vec![(DeadlineAdmission as u8, 150_000)]),
        (Err(Refusal::Envelope), vec![(EnvelopeRtTime as u8, 200_002)]),
        (Err(Refusal::Envelope), vec![(EnvelopeRtTime as u8, 250_000)]),
    ]);
}

/// A gate that refuses for a reason of its own (its queue is full) is no debt.
#[test]
fn full_queue_is_no_debt() {
    fn full(a: azos_common::envelope::Ask) -> bool {
        matches!(a, azos_common::envelope::Ask::RtTimeDry { .. })
    }
    let _g = GUARD.lock().unwrap();
    azos_common::envelope::set_ask_gate(full);
    let r = held_by_row(HELD_TID, 1, 1_000_000, 0, 0, 1);
    azos_common::envelope::clear_ask_gate_for_test();
    assert_eq!(r, Some(Refusal::Envelope));
}

/// A shape with no density is not asked. A build with no gate holds nothing. A reservation at the row's cap is let through.
#[test]
fn the_row_is_not_asked_about_a_malformed_shape_and_not_held_without_a_gate() {
    let _g = GUARD.lock().unwrap();
    azos_common::envelope::set_ask_gate(row_gate);
    ASKED.store(0, std::sync::atomic::Ordering::SeqCst);
    assert_eq!(held_by_row(HELD_TID, 0, 1_000_000, 0, 0, 0), None, "a zero runtime");
    assert_eq!(held_by_row(HELD_TID, 2_000_000, 1_000_000, 0, 0, 0), None, "a runtime above the period");
    assert_eq!(ASKED.load(std::sync::atomic::Ordering::SeqCst), 0, "asked about a malformed shape");
    assert_eq!(held_by_row(HELD_TID, 200_000, 1_000_000, 0, 0, 0), None, "exactly the cap");
    assert_eq!(held_by_row(HELD_TID, 200_001, 1_000_000, 0, 0, 0), Some(Refusal::Envelope), "one ppm past the cap");
    azos_common::envelope::clear_ask_gate_for_test();
    assert_eq!(held_by_row(HELD_TID, 900_000, 1_000_000, 0, 0, 0), None, "no gate installed");
}

/// `record_refusal` for `Refusal::Envelope` writes none. The same call for another reason still writes the admission's.
#[test]
fn record_refusal_leaves_the_envelope_refusal_to_the_gate() {
    let _g = GUARD.lock().unwrap();
    azos_decision::set_durable_sink(sink);
    GOT.lock().unwrap().clear();
    let before = azos_decision::total();
    record_refusal(60, Refusal::Envelope, ASK, &[HartLoad::default()], 0b1, LIMIT);
    assert!(GOT.lock().unwrap().is_empty(), "the envelope refusal was recorded twice");
    assert_eq!(azos_decision::total(), before);
    record_refusal(60, Refusal::NoRoom, ASK, &[HartLoad::default()], 0b1, LIMIT);
    assert_eq!(GOT.lock().unwrap().len(), 1);
}

/// Both classes ask the row once, in `Asked::new`, before the critical section and the admission lock, and its refusal is the first step
/// of the admission. Whitespace stripped so a reformat does not move the match.
#[test]
fn row_asked_once_before_locks() {
    let src = |s: &str| -> String { s.split_whitespace().collect() };
    let rt = src(include_str!("../../../../crates/core/sched/src/rt.rs"));
    let declare = src(include_str!("../../../../crates/core/sched/src/rt/declare.rs"));
    let row = src(include_str!("../../../../crates/core/sched/src/rt/row.rs"));
    assert_eq!(row.matches("held_by_row(").count(), 1, "one question per request");
    assert!(!rt.contains("held_by_row(") && !declare.contains("held_by_row("), "a request is asked for twice");
    assert!(row.contains("ifwas_booked||idx>=MAX_TASKS{None}"), "a bad slot is asked about");
    assert!(rt.contains("{reserve_asked(idx,r,&Asked::new(idx,r.runtime_us,r.period_us,r.deadline_us))}"));
    assert!(declare.contains("declare_booked(idx,level,runtime_us,period_us,false,&Asked::new(idx,runtime_us,period_us,0))"));
    for (s, open) in [(&rt, "fnreserve_asked("), (&declare, "fndeclare_booked(")] {
        let body = &s[s.find(open).expect(open)..];
        let at = |t: &str| body.find(t).unwrap_or_else(|| panic!("{open} lost `{t}`"));
        assert!(at("critical_section()") < at("letres_=(||{"));
        assert!(at("letres_=(||{ifletSome(why)=asked.held{returnErr(why);}") < at("admit_fit("), "something runs before the row's refusal");
    }
}

/// `reserve` calls `record_refusal` once, in the refusal arm, after the `ADMIT` lock is released.
#[test]
fn reserve_calls_record_refusal_once_from_its_refusal_arm() {
    let src = include_str!("../../../../crates/core/sched/src/rt.rs");
    let body = &src[src.find("fn reserve_asked(").expect("reserve")..];
    let body = &body[..body.find("\n}\n").expect("end of reserve")];
    assert_eq!(body.matches("record_refusal(").count(), 1, "reserve must record each refusal once");
    let call = body.find("record_refusal(").unwrap();
    let closure_end = body.find("})();").expect("the admission closure");
    let ok_arm = body.find("Ok((cpu, density, load)) =>").expect("the admitted arm");
    let err_arm = body.find("Err(why) =>").expect("the refusal arm");
    let line = body.find("admission REFUSED").expect("the refusal line");
    assert!(closure_end < ok_arm && ok_arm < err_arm, "arms out of order");
    assert!(err_arm < line && line < call, "the record is not in the refusal arm after its line");
}
