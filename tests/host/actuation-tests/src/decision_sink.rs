// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The durable decision sink (`logger::decision_refusal_sink`) against a full
//! recorder queue: a refusal the recorder cannot take is counted by rule and
//! reported by a later record, and the receipt of a safety refusal finds a slot
//! in the reserve where an ordinary one does not.

use crate::effect_gate::{self, Class, Effect, Timing, KIND_MOTOR};
use crate::logger::*;
use crate::medium;
use crate::tests::fresh;
use azos_decision::{ProvenanceRecord, Rule, Verdict, LIMITED_BY_RECORDER};

fn rt_yes() -> bool {
    true
}
fn rt_no() -> bool {
    false
}

/// A queue at its ordinary limit, as a burst of effect records leaves it.
fn fill_to_the_ordinary_limit() {
    for i in 0..ORDINARY_QUEUE_LIMIT as u32 {
        let e = Effect { kind: KIND_MOTOR, class: Class::Reversible, subject: 1, tid: 7, a0: i, a1: 50 };
        effect_gate::issue(&e, &Timing::NONE, || ((), true)).expect("under the limit");
    }
}

/// The receipts on the medium, decoded: `(rule, verdict, n)` of each whole one.
fn receipts_on_the_medium() -> Vec<(u8, u8, [u64; 3])> {
    let mut parts: Vec<Vec<u8>> = Vec::new();
    for f in medium::durable() {
        for rec in f.get(LOG_FILE_HEADER_BYTES..).unwrap_or(&[]).chunks_exact(LOG_RECORD_SIZE) {
            let r = LogRecord::decode(rec.try_into().unwrap());
            if r.kind == LOG_EVT_SAFETY_VIOLATION && matches!(r.payload[0], SAFETY_DECISION_REFUSED | SAFETY_DECISION_PROVENANCE) {
                parts.push(r.payload.to_vec());
            }
        }
    }
    let mut out = Vec::new();
    let mut keys: Vec<_> = parts.iter().filter_map(|p| azos_decision::compact_key(p).map(|(k, _)| k)).collect();
    keys.sort();
    keys.dedup();
    for k in keys {
        let mine: Vec<&[u8]> =
            parts.iter().filter(|p| azos_decision::compact_key(p).map(|(kk, _)| kk) == Some(k)).map(|p| &p[..]).collect();
        if let Ok(p) = ProvenanceRecord::from_compact(&mine) {
            out.push((p.rule, p.verdict, p.n));
        }
    }
    out
}

/// **The drop is counted and reported.** A real-time caller (it may not flush)
/// refuses something at a recorder queue at its ordinary limit: the receipt is
/// not queued, but the loss is counted under the rule, and the next refusal the
/// recorder does take writes a `RefusalLimited` record naming the rule and the
/// count, in the decision log and on the medium.
///
/// **Canary** `decision-sink-drop-silent`: the sink drops the refusal without
/// counting it (`let _ =`), so the count is 0 and no report follows.
#[test]
fn a_refusal_the_recorder_cannot_take_is_counted_and_reported() {
    let _g = fresh();
    azos_decision::set_durable_sink(decision_refusal_sink);
    fill_to_the_ordinary_limit();
    let lost0 = decision_lost_total();
    logger_set_rt_probe(rt_yes);
    let rule = Rule::DeadlineExpired as u8;
    decision_refusal_sink(&ProvenanceRecord::new(rule, Verdict::Refuse as u8, 7, [1 << 40, (1 << 40) + 5, 2]));
    decision_refusal_sink(&ProvenanceRecord::new(rule, Verdict::Refuse as u8, 7, [1 << 40, (1 << 40) + 6, 2]));
    assert_eq!(decision_lost(rule), 2, "the loss was not counted under its rule");
    assert_eq!(decision_lost_total() - lost0, 2);

    // The recorder drains; the next refusal is taken and says what was lost.
    logger_set_rt_probe(rt_no);
    logger_flush().expect("flush");
    let before = azos_decision::total();
    decision_refusal_sink(&ProvenanceRecord::new(Rule::DeadlineAdmission as u8, Verdict::Refuse as u8, 2, [0, 5, 0]));
    assert_eq!(decision_lost(rule), 0, "the report did not clear the count");
    let report = azos_decision::lookup(azos_decision::total()).expect("a report in the decision log");
    assert_eq!(report.rule, Rule::RefusalLimited as u8);
    assert_eq!(report.n, [rule as u64, 2, LIMITED_BY_RECORDER], "the report names the rule and the count");
    assert!(azos_decision::total() > before);
    logger_flush().expect("flush");
    let on_disk = receipts_on_the_medium();
    assert!(
        on_disk.contains(&(Rule::RefusalLimited as u8, Verdict::Refuse as u8, [rule as u64, 2, LIMITED_BY_RECORDER])),
        "the report is not on the medium: {on_disk:?}"
    );
    azos_decision::set_durable_sink(|_| {});
}

/// **A safety refusal finds a slot an ordinary one does not.** The same full
/// queue, the same caller that may not flush: an `EffectDeadline` receipt is
/// queued whole (one unit, no half), a `DeadlineExpired` one is the loss above.
///
/// **Canary** `decision-refusal-ordinary-canary`: every receipt is admitted as
/// an ordinary record, so the safety receipt is lost too.
#[test]
fn a_safety_refusal_uses_the_reserve_with_the_queue_at_its_limit() {
    let _g = fresh();
    fill_to_the_ordinary_limit();
    logger_set_rt_probe(rt_yes);
    let queued = logger_ring_len();
    let lost0 = decision_lost_total();
    decision_refusal_sink(&ProvenanceRecord::new(Rule::EffectDeadline as u8, Verdict::Refuse as u8, 7, [1 << 36, 1 << 37, 3]));
    assert_eq!(decision_lost_total(), lost0, "the safety refusal was lost with room in the reserve");
    assert_eq!(logger_ring_len() - queued, 4, "the receipt is its four parts, queued together");
    logger_set_rt_probe(rt_no);
    logger_flush().expect("flush");
    assert!(receipts_on_the_medium().iter().any(|r| r.0 == Rule::EffectDeadline as u8 && r.2 == [1 << 36, 1 << 37, 3]));
}

/// **A refusal flood cannot cost a stop its record.** With the queue at its
/// ordinary limit, a loop of safety refusals from a caller that may not flush
/// takes at most one receipt past it on the home queue; the record of a stop
/// that follows is kept (stops are never refused).
///
/// **Canary** `refusal-shares-stop-band-canary`: the receipts take the stop's
/// band and the stop's record is lost.
#[test]
fn a_refusal_flood_does_not_cost_a_stop_its_record() {
    let _g = fresh();
    // Every queue at its ordinary limit, so a receipt cannot spill to a free one.
    for cpu in 0..LOG_QUEUES {
        cpu_for_test(Some(cpu));
        fill_to_the_ordinary_limit();
    }
    cpu_for_test(Some(0));
    logger_set_rt_probe(rt_yes);
    for i in 0..6 {
        decision_refusal_sink(&ProvenanceRecord::new(Rule::EffectDeadline as u8, Verdict::Refuse as u8, 7, [i, 2, 3]));
    }
    let dropped = logger_analytics().events_dropped;
    let e = Effect { kind: KIND_MOTOR, class: Class::Safe, subject: 1, tid: 7, a0: 0, a1: 0 };
    effect_gate::issue(&e, &Timing::NONE, || ((), true)).expect("a stop is never refused");
    assert_eq!(logger_analytics().events_dropped, dropped, "the stop's record was lost behind the refusal flood");
    logger_set_rt_probe(rt_no);
    cpu_for_test(None);
}

/// **A report the recorder cannot take is not a new loss and is not lost.** With
/// the queue full, a failed `RefusalLimited` report of the recorder's own losses
/// adds nothing to the total (those refusals were counted when they were lost), and
/// a failed window report keeps its count under its denial kind and is written
/// again, whole, once the recorder takes a record.
///
/// **Canary** `decision-report-loss-miscount-canary`: the total counts the report
/// again and the window report lands in the `RefusalLimited` slot, unreported.
#[test]
fn a_failed_report_is_neither_recounted_nor_lost() {
    let _g = fresh();
    azos_decision::set_durable_sink(decision_refusal_sink);
    fill_to_the_ordinary_limit();
    logger_set_rt_probe(rt_yes);
    let total0 = decision_lost_total();
    let rule = Rule::DeadlineExpired as u8;
    let loss = ProvenanceRecord::new(Rule::RefusalLimited as u8, Verdict::Refuse as u8, 0, [rule as u64, 5, LIMITED_BY_RECORDER]);
    decision_refusal_sink(&loss);
    assert_eq!(decision_lost_total(), total0, "a failed report was counted as a new loss");
    assert_eq!(decision_lost(rule), 5, "a failed report did not keep its count");
    let kind = 3u8;
    let window = ProvenanceRecord::new(
        Rule::RefusalLimited as u8, Verdict::Refuse as u8, kind as u32, [Rule::CapDenial as u64, 7, azos_decision::LIMITED_BY_WINDOW],
    );
    decision_refusal_sink(&window);
    assert_eq!(decision_lost_window(kind), 7, "a failed window report was not kept under its kind");
    logger_set_rt_probe(rt_no);
    logger_flush().expect("flush");
    decision_refusal_sink(&ProvenanceRecord::new(Rule::DeadlineAdmission as u8, Verdict::Refuse as u8, 2, [0, 5, 0]));
    assert_eq!(decision_lost_window(kind), 0);
    let mut seen = Vec::new();
    azos_decision::for_each(|r| {
        if r.rule == Rule::RefusalLimited as u8 && r.n[2] == azos_decision::LIMITED_BY_WINDOW {
            seen.push((r.subject, r.n));
        }
    });
    assert!(seen.contains(&(kind as u32, [Rule::CapDenial as u64, 7, azos_decision::LIMITED_BY_WINDOW])), "{seen:?}");
    azos_decision::set_durable_sink(|_| {});
}
