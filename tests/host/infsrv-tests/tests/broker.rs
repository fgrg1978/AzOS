// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

use azos_decision::{Rule, Verdict};
use azos_decisions::{Filter, Source};
use azos_devif::outcome::{BUSY, REFUSED, UNSUPPORTED};
use azos_infsrv_tests::*;
use infsrv::broker::{reason, Admitted, Broker, Limits, Refusal, Request};
use infsrv::config::{CONTEXTS, JOURNAL_ENTRIES};
use infsrv::load::{Arena, Model};

const T0: u64 = 5_000_000_000;

fn model_of(file: &[u8], k: [u8; 32]) -> Model {
    let mut buf = vec![0u8; 64 * 1024];
    load_with(file, k, &mut Arena::new(&mut buf), 512).unwrap().model
}

fn broker(lim: Limits) -> (Broker, u64) {
    let (file, k) = three();
    let m = model_of(&file, k);
    let mut b = Broker::new(lim, records());
    b.add(m).unwrap();
    (b, m.model_ref)
}

fn req(model_ref: u64, badge: u32, budget_us: Option<u32>) -> Request {
    Request { badge, model_ref, low_energy: false, budget_us, now_ns: T0 }
}

fn ok(r: Result<Admitted, Option<Refusal>>) -> Admitted {
    r.unwrap_or_else(|e| panic!("refused: {e:?}"))
}

fn refused(r: Result<Admitted, Option<Refusal>>) -> Refusal {
    match r {
        Err(Some(f)) => f,
        other => panic!("expected a refusal, got {other:?}"),
    }
}

/// **Canary.** Compare `wcet_us` with `>=` in `admit`: the 800 us row (a worst
/// case of exactly the budget) is red.
#[test]
fn the_first_variant_whose_worst_case_fits_the_deadline_runs() {
    let (mut b, m) = broker(limits());
    for (budget, want) in [(None, 1), (Some(5000), 1), (Some(2000), 1), (Some(1999), 2), (Some(800), 2), (Some(799), 3), (Some(300), 3)] {
        assert_eq!(ok(b.admit(&req(m, 1, budget))).slot.v.id, want, "budget {budget:?}");
    }
}

/// **Canary.** Return `reason::ENERGY` for the deadline refusal: the reason
/// row is red.
#[test]
fn a_call_that_cannot_make_its_deadline_is_refused_with_a_receipt() {
    let (mut b, m) = broker(limits());
    for budget in [299, 100, 0] {
        let f = refused(b.admit(&req(m, 41, Some(budget))));
        assert_eq!((f.code, f.reason), (REFUSED, reason::DEADLINE), "budget {budget}");
        assert!(f.receipt != 0);
        let rec = b.journal.view(Some(41)).lookup(f.receipt).expect("the receipt reads back");
        assert_eq!((rec.rule, rec.verdict, rec.subject), (Rule::AccelAdmission as u8, Verdict::Refuse as u8, 41));
        assert_eq!(rec.seq, f.receipt);
        assert_eq!(rec.image_hash_prefix, m, "the model");
        assert_eq!(f.candidate, Some((1, 1)));
        assert_eq!(rec.n, [1 << 63 | 1 << 32 | 1, 8, 16 | (reason::DEADLINE as u64) << 32]);
        assert_eq!(rec.clock_ns, T0);
    }
}

/// **Canary.** Ignore `low_energy` in `admit`: the first row takes id 1.
#[test]
fn the_low_energy_hint_takes_the_cheapest_variant_that_fits() {
    let (mut b, m) = broker(limits());
    let low = |budget| Request { low_energy: true, ..req(m, 1, budget) };
    assert_eq!(ok(b.admit(&low(None))).slot.v.id, 3);
    assert_eq!(ok(b.admit(&low(Some(1000)))).slot.v.id, 3);
    assert_eq!(refused(b.admit(&low(Some(100)))).reason, reason::DEADLINE);
    let (file, k) = bundle("tie", &[gguf(5, 500, 50, 1024), gguf(6, 300, 50, 1024)], None);
    let mut b = Broker::new(limits(), records());
    let model = model_of(&file, k);
    b.add(model).unwrap();
    let r = Request { low_energy: true, ..req(model.model_ref, 1, None) };
    assert_eq!(ok(b.admit(&r)).slot.v.id, 5);
}

#[test]
fn a_variant_that_needs_more_memory_than_a_run_may_use_is_passed_over() {
    let (mut b, m) = broker(Limits { work_bytes: 2048, ..limits() });
    assert_eq!(ok(b.admit(&req(m, 1, None))).slot.v.id, 3);
    let (mut b, m) = broker(Limits { work_bytes: 512, ..limits() });
    let f = refused(b.admit(&req(m, 1, None)));
    assert_eq!((f.code, f.reason), (BUSY, reason::NO_MEMORY));
    let rec = b.journal.view(Some(1)).lookup(f.receipt).unwrap();
    assert_eq!(rec.n[2], 0 | (reason::NO_MEMORY as u64) << 32, "free_kib 0 at 512 bytes, then the reason");
}

#[test]
fn a_model_with_no_runnable_variant_is_unsupported() {
    let spirv = Var { backend: "spirv", id: 7, blob: vec![1; 64], wcet_us: 100, energy_uj: 10, mem_bytes: 1024 };
    let (file, k) = bundle("gpu-only", &[spirv], None);
    let model = model_of(&file, k);
    let mut b = Broker::new(limits(), records());
    b.add(model).unwrap();
    for budget in [None, Some(1_000_000)] {
        let f = refused(b.admit(&req(model.model_ref, 1, budget)));
        assert_eq!((f.code, f.reason), (UNSUPPORTED, reason::NO_BACKEND));
        assert!(f.receipt != 0);
    }
}

#[test]
fn an_unknown_model_is_no_decision() {
    let (mut b, m) = broker(limits());
    assert_eq!(b.admit(&req(m ^ 1, 1, None)).unwrap_err(), None);
    assert_eq!(b.journal.total(), 0);
}

/// **Canary.** Reserve nothing in `admit` (drop the `charge`): the third call
/// still takes id 1, the degrade row is red.
#[test]
fn a_contexts_energy_quota_degrades_then_refuses_then_renews() {
    let (mut b, m) = broker(Limits { quota_uj: 1000, ..limits() });
    let mut got = vec![];
    for _ in 0..5 {
        got.push(ok(b.admit(&req(m, 7, None))).slot.v.id);
    }
    assert_eq!(got, [1, 1, 2, 3, 3]);
    let f = refused(b.admit(&req(m, 7, None)));
    assert_eq!((f.code, f.reason), (REFUSED, reason::ENERGY));
    let rec = b.journal.view(Some(7)).lookup(f.receipt).unwrap();
    assert_eq!(rec.n[0], 1 << 63 | 1 << 32 | 1, "the publisher's first choice: the first to get as far as the energy check");

    let verdicts: Vec<u8> = (1..=b.journal.total()).map(|i| b.journal.view(Some(7)).lookup(i).unwrap().verdict).collect();
    let a = Verdict::Admit as u8;
    assert_eq!(verdicts, [a, a, a, Verdict::Refuse as u8]);

    let later = Request { now_ns: T0 + 1_000_000_000, ..req(m, 7, None) };
    assert_eq!(ok(b.admit(&later)).slot.v.id, 1);
    assert_eq!(b.journal.total(), 5);
}

/// **Canary.** Let `slot_of` match any live slot instead of the badge's: the
/// second context is refused.
#[test]
fn contexts_do_not_share_a_quota() {
    let (mut b, m) = broker(Limits { quota_uj: 400, ..limits() });
    assert_eq!(ok(b.admit(&req(m, 1, None))).slot.v.id, 1);
    assert_eq!(refused(b.admit(&req(m, 1, None))).reason, reason::ENERGY);
    let a = ok(b.admit(&req(m, 2, None)));
    assert_eq!(a.slot.v.id, 1);
    assert_eq!(b.context(1, T0), b.context(1, T0));
    assert!(b.context(1, T0) != b.context(2, T0));
}

/// **Canary.** Return `extra = 0` from `settle`: the overrun row reports 120
/// uJ and the second call takes id 2 instead of id 3.
#[test]
fn an_overrun_is_charged_back() {
    let (mut b, m) = broker(Limits { quota_uj: 300, ..limits() });
    let r = Request { low_energy: false, ..req(m, 1, Some(1000)) };
    let a = ok(b.admit(&r));
    assert_eq!(a.slot.v.id, 2);
    let s = b.settle(&a, true, 500_000);
    assert_eq!((s.latency_us, s.overrun_us, s.energy_uj), (500, 0, 120));
    let a = ok(b.admit(&r));
    let s = b.settle(&a, true, 800_001);
    assert_eq!((s.latency_us, s.overrun_us, s.energy_uj), (801, 1, 120));
    let (mut b, m) = broker(Limits { quota_uj: 300, ..limits() });
    let r = req(m, 1, Some(1000));
    let a = ok(b.admit(&r));
    let s = b.settle(&a, true, 1_600_000);
    assert_eq!((s.latency_us, s.overrun_us, s.energy_uj), (1600, 800, 240));
    assert_eq!(ok(b.admit(&r)).slot.v.id, 3);
}

/// **Canary.** Skip the refund in `settle`: the second admission is refused.
#[test]
fn a_run_that_failed_costs_nothing() {
    let (mut b, m) = broker(Limits { quota_uj: 400, ..limits() });
    let r = req(m, 1, None);
    let a = ok(b.admit(&r));
    assert_eq!(a.slot.v.id, 1);
    let s = b.settle(&a, false, 123_456);
    assert_eq!((s.latency_us, s.energy_uj, s.overrun_us), (0, 0, 0));
    assert_eq!(ok(b.admit(&r)).slot.v.id, 1, "the 400 uJ are back");
}

/// **Canary.** Let `slot_of` match any live slot: a new badge shares an old
/// one's account instead of being refused, and the refusal row is red.
#[test]
fn a_full_context_table_refuses_a_new_badge_and_keeps_the_others() {
    let (mut b, m) = broker(limits());
    for badge in 0..CONTEXTS as u32 {
        ok(b.admit(&req(m, 100 + badge, None)));
    }
    let f = refused(b.admit(&req(m, 999, None)));
    assert_eq!((f.code, f.reason, f.ctx), (BUSY, reason::CONTEXTS, None));
    assert!(f.receipt != 0);
    for badge in 0..CONTEXTS as u32 {
        ok(b.admit(&req(m, 100 + badge, None)));
    }
}

fn at(model_ref: u64, badge: u32, now_ns: u64) -> Request {
    Request { now_ns, ..req(model_ref, badge, None) }
}

/// Clients that ended make no more calls: their contexts serve as many new clients again, the longest unused first.
/// **Canary.** Look for a free slot only: the table stays full and the first new badge is refused.
#[test]
fn unused_contexts_serve_new_clients() {
    let (mut b, m) = broker(limits());
    let idle = limits().idle_ns;
    let n = CONTEXTS as u64;
    let slots: Vec<usize> = (0..n).map(|i| ok(b.admit(&at(m, i as u32, T0 + i))).ctx).collect();
    assert_eq!(refused(b.admit(&at(m, 900, T0 + idle - 1))).reason, reason::CONTEXTS, "every context is still held");
    assert_eq!(b.take_reused(), None);
    for i in 0..n {
        assert_eq!(ok(b.admit(&at(m, 1000 + i as u32, T0 + idle + i))).ctx, slots[i as usize]);
        assert_eq!(b.take_reused(), Some(slots[i as usize]), "the old client's log has to go");
    }
    assert_eq!(refused(b.admit(&at(m, 0, T0 + idle + n))).reason, reason::CONTEXTS);
}

/// A client that keeps calling keeps its context, however old it is.
/// **Canary.** Set the hold only when the slot is given out: the caller's context goes to the new badge.
#[test]
fn context_in_use_kept() {
    let (mut b, m) = broker(limits());
    let idle = limits().idle_ns;
    let mine = ok(b.admit(&at(m, 7, T0))).ctx;
    for i in 1..CONTEXTS as u32 {
        ok(b.admit(&at(m, 100 + i, T0 + 1)));
    }
    ok(b.admit(&at(m, 7, T0 + idle - 1)));
    for i in 1..CONTEXTS as u32 {
        assert_ne!(ok(b.admit(&at(m, 200 + i, T0 + idle + 1))).ctx, mine);
    }
    assert_eq!(refused(b.admit(&at(m, 300, T0 + idle + 1))).reason, reason::CONTEXTS);
    assert_eq!(ok(b.admit(&at(m, 7, T0 + idle + 1))).ctx, mine);
}

/// **Canary.** Hold a context for `idle_ns` alone: a new badge takes an account whose window still counts, and the old one comes back with a new quota.
#[test]
fn counting_account_not_taken() {
    let lim = Limits { quota_uj: 400, idle_ns: 1, ..limits() };
    let (mut b, m) = broker(lim);
    for i in 0..CONTEXTS as u32 {
        ok(b.admit(&at(m, i, T0)));
    }
    assert_eq!(refused(b.admit(&at(m, 900, T0 + lim.window_ns - 1))).reason, reason::CONTEXTS);
    assert_eq!(refused(b.admit(&at(m, 0, T0 + lim.window_ns - 1))).reason, reason::ENERGY);
    ok(b.admit(&at(m, 900, T0 + lim.window_ns)));
}

/// **Canary.** Free the slot in `release` whatever it spent: the badge that comes back is served from a new quota.
#[test]
fn released_context_keeps_spent() {
    let lim = Limits { quota_uj: 400, ..limits() };
    let (mut b, m) = broker(lim);
    for i in 0..CONTEXTS as u32 {
        ok(b.admit(&at(m, i, T0)));
    }
    let slot = b.release(0).expect("it had a context");
    assert_eq!(refused(b.admit(&at(m, 900, T0))).reason, reason::CONTEXTS);
    let end = T0 + lim.window_ns;
    assert_eq!(ok(b.admit(&at(m, 900, end))).ctx, slot, "its window is over, long before the idle time");
    assert_eq!(refused(b.admit(&at(m, 901, end))).reason, reason::CONTEXTS, "the others are still held");

    let (mut b, m) = broker(lim);
    ok(b.admit(&at(m, 1, T0)));
    b.release(1);
    assert_eq!(refused(b.admit(&at(m, 1, T0))).reason, reason::ENERGY);
    assert_eq!(b.release(2), None, "a badge with no context has nothing to release");
}

/// **Canary.** Index the ring by `id` instead of `id - 1`: the first record
/// held after a wrap is the wrong one.
#[test]
fn the_journal_keeps_the_last_records_and_answers_queries() {
    let (mut b, m) = broker(limits());
    let n = JOURNAL_ENTRIES + 3;
    for _ in 0..n {
        refused(b.admit(&req(m, 1, Some(0))));
    }
    assert_eq!(b.journal.total(), n as u64);
    let j = b.journal.view(Some(1));
    assert_eq!(j.total(), JOURNAL_ENTRIES as u64, "the view counts the records held");
    assert!(j.lookup(0).is_none() && j.lookup(1).is_none() && j.lookup(3).is_none());
    assert_eq!(j.lookup(4).unwrap().seq, 4);
    assert_eq!(j.lookup(n as u64).unwrap().seq, n as u64);
    assert!(j.lookup(n as u64 + 1).is_none());

    let mut ids = [0u64; 5];
    let k = j.query(&Filter { rule: Some(Rule::AccelAdmission as u8), ..Filter::ANY }, &mut ids);
    assert_eq!((k, ids[..k].to_vec()), (5, vec![4, 5, 6, 7, 8]), "oldest held first");
    let k = j.query(&Filter { after: 10, verdict: Some(Verdict::Refuse as u8), ..Filter::ANY }, &mut ids);
    assert_eq!(ids[..k].to_vec(), vec![11, 12, 13, 14, 15]);
    let k = j.query(&Filter { verdict: Some(Verdict::Admit as u8), ..Filter::ANY }, &mut ids);
    assert_eq!(k, 0);
}
