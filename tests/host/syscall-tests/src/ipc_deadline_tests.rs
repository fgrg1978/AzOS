// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
// A call whose deadline has passed is refused before it is queued, with a decision record. A clock the kernel does not serve is refused. Each case reads the ring back under a tid no other test uses.

use super::harness::serial;
use crate::ipc_deadline::{
    admit, admit_rule, budget_record, chain, check, for_hosted, held_chain, held_chain_soft, for_kernel, hosted_left, hosted_scope, check_caps, check_proxy, effective, is_late, late, refused_desc, Alt, Chain, Lent,
    Refused, ServerSc, ALT_BUDGET, ALT_CEILING, ALT_DEADLINE, ALT_LATE, REFUSED_WORDS,
};
use azos_abi::error::Status;
use azos_abi::ipc_msg::{CapDesc, MsgDesc, CAP_MODE_DUP, MSG_VERSION};
use azos_abi::time::ClockId;
use azos_decision::{Rule, Verdict};

const NOW: u64 = 1_000_000;

fn desc(deadline: u64, clock: ClockId) -> MsgDesc {
    MsgDesc { version: MSG_VERSION, deadline, clock_id: clock.raw(), ..MsgDesc::default() }
}

/// Records of the deadline rule written for `tid`, oldest first.
fn records_for(tid: u32) -> Vec<azos_decision::Record> {
    let mut v = Vec::new();
    azos_decision::for_each(|r| {
        if r.rule == Rule::DeadlineExpired as u8 && r.subject == tid {
            v.push(*r);
        }
    });
    v
}

#[test]
fn the_ring_is_live_in_this_suite() {
    let _g = serial();
    let before = azos_decision::total();
    azos_decision::record(Rule::DeadlineExpired, Verdict::Refuse, 0xD0_0000, [0; 3]);
    assert_eq!(azos_decision::total(), before + 1, "decision `on` is not enabled: the record tests would be vacuous");
}

#[test]
fn an_expired_deadline_is_refused_and_recorded() {
    let _g = serial();
    let tid = 0xD1_0001;
    let r = check(&desc(NOW - 1, ClockId::MONO), NOW, tid);
    assert_eq!(r, Err(Status::Deadline.to_syscall_ret()));
    let rs = records_for(tid);
    assert_eq!(rs.len(), 1, "one record per refused call");
    assert_eq!(rs[0].verdict, Verdict::Refuse as u8);
    assert_eq!(rs[0].n, [NOW - 1, NOW, 0]);
    assert_eq!(rs[0].rule_info().map(|i| i.name), Some("deadline-expired"));
}

#[test]
fn a_deadline_equal_to_now_has_passed() {
    let _g = serial();
    let tid = 0xD1_0002;
    assert_eq!(check(&desc(NOW, ClockId::MONO), NOW, tid), Err(Status::Deadline.to_syscall_ret()));
    assert_eq!(records_for(tid).len(), 1);
}

#[test]
fn a_future_deadline_and_no_deadline_proceed_and_write_nothing() {
    let _g = serial();
    let tid = 0xD1_0003;
    assert_eq!(check(&desc(NOW + 1, ClockId::MONO), NOW, tid), Ok(()));
    assert_eq!(check(&desc(0, ClockId::MONO), NOW, tid), Ok(()), "0 = none, even when now is 0 or large");
    assert_eq!(check(&desc(0, ClockId::MONO), u64::MAX, tid), Ok(()));
    assert!(records_for(tid).is_empty());
}

#[test]
fn a_clock_other_than_mono_is_refused_as_unsupported_whatever_the_deadline() {
    let _g = serial();
    let tid = 0xD1_0004;
    let einval = Err(Status::Invalid.to_syscall_ret());
    for c in [ClockId::REAL, ClockId::TSC_RAW, ClockId::new(ClockId::KIND_RETIRED, 0), ClockId::tsn_domain(2), ClockId::vcpu(1)] {
        assert_eq!(check(&desc(NOW + 1, c), NOW, tid), einval, "{c:?}, future deadline");
        assert_eq!(check(&desc(0, c), NOW, tid), einval, "{c:?}, no deadline");
        assert_eq!(check(&desc(NOW - 1, c), NOW, tid), einval, "{c:?}, past deadline: the clock is refused first");
    }
    assert!(records_for(tid).is_empty(), "an unsupported clock is not an expired deadline");
}

#[test]
fn a_reserved_label_bit_is_refused() {
    let _g = serial();
    let mut d = desc(NOW + 1, ClockId::MONO);
    d.label = 1 << 5;
    assert_eq!(check(&d, NOW, 0xD1_0005), Err(Status::Invalid.to_syscall_ret()));
}

/// A descriptor carrying `n` capability entries, entry `i` expiring at `exp[i]`.
fn with_caps(exp: &[u64]) -> MsgDesc {
    let mut d = MsgDesc { version: MSG_VERSION, n_caps: exp.len() as u8, ..MsgDesc::default() };
    for (i, e) in exp.iter().enumerate() {
        d.caps[i] = CapDesc { handle: u64::from(0x40 + i as u32), mode: CAP_MODE_DUP, _pad: 0, rights: 2, _pad2: 0, expiry_ns: *e };
    }
    d
}

/// **A copy born expired is refused, and recorded with the entry's handle.**
///
/// Canaries: compare with `<` instead of `<=` and the equal-to-now case goes
/// red; read `d.caps` without `take(n_caps)` and the stale entry past the
/// counted ones is wrongly refused; skip the `record` and the ring assertion
/// goes red.
#[test]
fn a_capability_entry_born_expired_is_refused_and_recorded() {
    let _g = serial();
    let tid = 0xD1_0006;
    let r = check_caps(&with_caps(&[0, NOW - 1]), NOW, tid);
    assert_eq!(r, Err(Status::Deadline.to_syscall_ret()));
    let rs = records_for(tid);
    assert_eq!(rs.len(), 1);
    assert_eq!(rs[0].verdict, Verdict::Refuse as u8);
    assert_eq!(rs[0].n, [NOW - 1, NOW, azos_decision::numbers::expired_handle(0x41)], "the entry that was late, not the first");
    assert_eq!(check_caps(&with_caps(&[NOW]), NOW, tid), Err(Status::Deadline.to_syscall_ret()), "equal to now has passed");
}

#[test]
fn a_later_or_absent_entry_deadline_proceeds_and_writes_nothing() {
    let _g = serial();
    let tid = 0xD1_0007;
    assert_eq!(check_caps(&with_caps(&[NOW + 1, 0, u64::MAX]), NOW, tid), Ok(()));
    assert_eq!(check_caps(&with_caps(&[]), NOW, tid), Ok(()));
    // An entry past the counted ones is not read.
    let mut d = with_caps(&[0]);
    d.caps[1] = CapDesc { handle: 9, mode: CAP_MODE_DUP, _pad: 0, rights: 2, _pad2: 0, expiry_ns: 1 };
    assert_eq!(check_caps(&d, NOW, tid), Ok(()));
    assert!(records_for(tid).is_empty());
}

/// Records of the cap-denial rule written for `tid`.
fn denials_for(tid: u32) -> Vec<azos_decision::Record> {
    let mut v = Vec::new();
    azos_decision::for_each(|r| {
        if r.rule == Rule::CapDenial as u8 && r.subject == tid {
            v.push(*r);
        }
    });
    v
}

/// **A real-time caller is refused on a proxy endpoint, with a record; an
/// ordinary caller on a proxy, and anyone on an ordinary endpoint, is not.**
///
/// **Canaries.** Make `check_proxy` ignore `is_proxy`: the "ordinary
/// endpoint" assertion goes red. Compare with `<` instead of `<=`: the soft
/// real-time (class 2) row goes red. Delete the `record` call: the record
/// assertions go red.
#[test]
fn a_realtime_caller_is_refused_on_a_proxy_endpoint() {
    let _g = serial();
    let tid = 0xD0_0010;
    let want = Err(Status::RtProxy.to_syscall_ret());
    // Safety-critical (0), hard real-time (1) and soft real-time (2).
    for (i, class) in [0u8, 1, 2].into_iter().enumerate() {
        assert_eq!(check_proxy(true, || class, tid), want, "class {class}");
        let d = denials_for(tid);
        assert_eq!(d.len(), i + 1, "one record per refusal");
        let r = d.last().unwrap();
        assert_eq!((r.verdict, r.n[0], r.n[1]), (Verdict::Deny as u8, azos_abi::cap::CapKind::Endpoint.denial_code() as u64, azos_decision::numbers::DenialWhy::RealtimeOnProxy.code()));
    }
    // Best effort (3) and idle (4) may call a proxy.
    assert_eq!(check_proxy(true, || 3, tid), Ok(()));
    assert_eq!(check_proxy(true, || 4, tid), Ok(()));
    // Nobody is refused on an ordinary endpoint.
    assert_eq!(check_proxy(false, || panic!("the class of a caller of an ordinary endpoint is not read"), tid), Ok(()));
    assert_eq!(denials_for(tid).len(), 3, "an admitted call leaves no record");
}

// ── Rule 4: the server's scheduling context admits the time left ───────────

const MS: u64 = 1_000_000;

/// Records of the call-admission rule written for `tid`.
fn admissions_for(tid: u32) -> Vec<azos_decision::Record> {
    let mut v = Vec::new();
    azos_decision::for_each(|r| {
        if r.rule == Rule::CallAdmission as u8 && r.subject == tid {
            v.push(*r);
        }
    });
    v
}

/// **A two-hop call is refused, with a counter-offer receipt, at the hop
/// that cannot finish in the time left.**
///
/// A (a deadline task, 2 ms of budget left in a server period that ends at
/// 5 ms) calls B with a deadline of 10 ms. B is a passive server (no
/// reservation, 1 ms per call): it runs on A's reservation, which has the
/// budget and ends before the call's deadline, so hop 1 is admitted. B works
/// 3 ms (on A's budget, 1 ms of it, and on its own priority after) and calls
/// C with the deadline it was given. C is an active server: its own
/// reservation serves a call within 8 ms of a release, more than the 7 ms
/// left. Hop 2 is refused: `Refused { receipt, alt: Deadline(3 + 8 ms) }`,
/// the record the receipt names says the same, and the descriptor B reads
/// back carries the offer.
///
/// **Canary** `ipc-admit-canary` (`cargo test --features ipc-admit-canary`):
/// every call is admitted and this test goes red at hop 2. The other canaries:
/// compare `d < left` (a deadline that just fits, `exactly_fitting_*`, goes
/// red); drop the record (the ring assertions go red).
/// `tid` in a Domain of its own, as every task is.
fn in_domain(tid: u32) -> azos_sched::domain::Key {
    let dom = azos_sched::domain::create().expect("a free Domain");
    azos_sched::shim_bind_domain(tid, dom);
    dom
}

fn out_of_domain(tid: u32, dom: azos_sched::domain::Key) {
    azos_sched::shim_unbind_domain(tid);
    azos_sched::domain::leave(dom);
}

/// The record a refusal's receipt names: the receipt is the Domain's first,
/// never the record's own id, and resolves for its task. With Kconfig
/// `DECISION_OWN_IDS` off there is no receipt, and the record is the newest of
/// `tid`'s.
fn receipt_record(tid: u32, receipt: u64) -> azos_decision::Record {
    if !azos_decision::OWN_IDS {
        assert_eq!(receipt, 0, "off: no receipt");
        return *admissions_for(tid).last().expect("the refusal is recorded");
    }
    assert_eq!(receipt, 1, "the receipt is the Domain's own count");
    let seq = azos_decision::owned::resolve(tid, receipt).expect("the receipt is kept for its task");
    assert_ne!(seq, receipt, "not the record's id");
    azos_decision::get(seq).expect("the receipt names a record in the ring")
}

#[test]
fn a_two_hop_call_is_refused_at_the_hop_that_cannot_finish() {
    let _g = serial();
    let (a, b, c) = (0xD2_0001u32, 0xD2_0002u32, 0xD2_0003u32);
    let t0 = 100 * MS;
    let deadline = t0 + 10 * MS;
    let lent_by_a = Lent { budget: 2 * MS, deadline: t0 + 5 * MS };
    let passive_b = ServerSc::Passive { call_budget: MS };
    let active_c = ServerSc::Reserved { budget: 2 * MS, deadline: 8 * MS };

    // Hop 1: A -> B, admitted, nothing written.
    assert_eq!(admit(t0, deadline, passive_b, Some(lent_by_a), a, b), Ok(()));
    assert!(admissions_for(a).is_empty(), "an admitted call writes no record");

    // Hop 2: B -> C at t0 + 3 ms, B still on A's reservation (1 ms left).
    let t1 = t0 + 3 * MS;
    let lent_on_b = Lent { budget: MS, deadline: lent_by_a.deadline };
    let dom = in_domain(b);
    let r = admit(t1, deadline, active_c, Some(lent_on_b), b, c);
    let Err(Refused { receipt, alt }) = r else { panic!("hop 2 admitted: {r:?}") };
    assert_eq!(alt, Alt::Deadline(t1 + 8 * MS), "the nearest deadline C admits");
    let rec = receipt_record(b, receipt);
    out_of_domain(b, dom);
    assert_eq!((rec.rule, rec.verdict, rec.subject), (Rule::CallAdmission as u8, Verdict::Refuse as u8, b));
    assert_eq!(rec.n, [deadline, t1 + 8 * MS, ALT_DEADLINE << 32 | c as u64]);
    assert_eq!(rec.rule_info().map(|i| i.name), Some("call-admission"));
    assert_eq!(admissions_for(b).len(), 1, "one record per refusal");

    // What B reads back: the receipt and the offer, the offered deadline in
    // the descriptor's own field, no capability.
    let req = desc(deadline, ClockId::MONO);
    let out = refused_desc(&req, Refused { receipt, alt });
    assert_eq!((out.n_words, out.n_caps), (REFUSED_WORDS, 0));
    assert_eq!(&out.words[..3], &[receipt, ALT_DEADLINE, t1 + 8 * MS]);
    assert_eq!(out.deadline, t1 + 8 * MS);

    // B accepts the offer for its own answer: a deadline that late is
    // admitted by C (and is then A's to accept or refuse, at hop 1).
    assert_eq!(admit_rule(t1, t1 + 8 * MS, active_c, Some(lent_on_b)), Ok(()));
}

#[test]
fn exactly_fitting_deadlines_and_budgets_are_admitted() {
    let _g = serial();
    let now = 10 * MS;
    assert_eq!(admit_rule(now, now + 8 * MS, ServerSc::Reserved { budget: MS, deadline: 8 * MS }, None), Ok(()));
    let l = Lent { budget: MS, deadline: now + 4 * MS };
    assert_eq!(admit_rule(now, now + 4 * MS, ServerSc::Passive { call_budget: MS }, Some(l)), Ok(()));
}

/// **A passive server is refused what the lent reservation cannot carry.**
/// Each refusal names the alternative that would be admitted.
#[test]
fn a_passive_server_is_admitted_against_the_lent_reservation() {
    let _g = serial();
    let now = 10 * MS;
    let p = ServerSc::Passive { call_budget: 2 * MS };
    // Not enough budget left: the offer is the budget the call needs.
    let thin = Lent { budget: MS, deadline: now + 4 * MS };
    assert_eq!(admit_rule(now, now + 9 * MS, p, Some(thin)), Err(Alt::Budget(2 * MS)));
    let tid = 0xD2_0010;
    let Err(r) = admit(now, now + 9 * MS, p, Some(thin), tid, 7) else { panic!("admitted") };
    let out = refused_desc(&desc(now + 9 * MS, ClockId::MONO), r);
    assert_eq!(&out.words[1..3], &[ALT_BUDGET, 2_000], "a budget offer is in microseconds");
    assert_eq!(out.deadline, now + 9 * MS, "a budget offer keeps the call's deadline");
    // The reservation's period ends after the call's deadline: its budget is
    // promised only by then, so that is the offer.
    let late = Lent { budget: 3 * MS, deadline: now + 12 * MS };
    assert_eq!(admit_rule(now, now + 9 * MS, p, Some(late)), Err(Alt::Deadline(now + 12 * MS)));
    // The work does not fit the time left at all.
    assert_eq!(admit_rule(now, now + MS, p, None), Err(Alt::Deadline(now + 2 * MS)));
    // A caller with no reservation lends nothing: only the time is checked.
    assert_eq!(admit_rule(now, now + 9 * MS, p, None), Ok(()));
    assert_eq!(admissions_for(tid).len(), 1);
}

/// No deadline, or a server that promises nothing: never refused, never
/// recorded (the call path does not even ask without a deadline).
#[test]
fn no_deadline_or_no_promise_is_admitted_without_a_record() {
    let _g = serial();
    let tid = 0xD2_0020;
    let tight = ServerSc::Reserved { budget: MS, deadline: 50 * MS };
    assert_eq!(admit(10 * MS, 0, tight, None, tid, 1), Ok(()));
    assert_eq!(admit(10 * MS, 11 * MS, ServerSc::None, None, tid, 1), Ok(()));
    assert!(admissions_for(tid).is_empty());
}

/// The kernel's power read waits `PROXY_REPLY_TIMEOUT_MS` from its post and is
/// admitted a little later: the INA219 host's reservation must still fit the
/// time left then. Lag 0 is left out: an equal deadline passes and hides it.
#[test]
fn power_read_fits_ina219_reservation() {
    let _g = serial();
    let p = azos_topology::builder::INADRV_RT;
    let d_ns = (if p.deadline_us == 0 { p.period_us } else { p.deadline_us }) as u64 * 1_000;
    let server = ServerSc::Reserved { budget: p.runtime_us as u64 * 1_000, deadline: d_ns };
    let wait = azos_limits::PROXY_REPLY_TIMEOUT_MS * MS;
    let t_post = 10 * MS;
    for lag in [1_000, MS, wait / 4, wait / 2 - 1_000] {
        assert_eq!(admit_rule(t_post + lag, t_post + wait, server, None), Ok(()), "power read admitted {lag} ns after its post");
    }
    assert!(d_ns < wait, "the INA219 reservation promises {d_ns} ns, which a caller waiting {wait} ns cannot outwait");
}

// ── The deadline chain: a call made under a ceiling ───────────────────────

/// **A server that inflates the deadline of a call it makes is refused**,
/// before anything is queued, with the ceiling as the counter-offer and a
/// receipt that says so.
///
/// The server holds a warrant whose call is held to 10 ms; it calls on asking
/// 12 ms. The call is refused (`Alt::Ceiling(10 ms)`), one `call-admission`
/// record names the asked deadline, the ceiling and the server, and the
/// descriptor the server reads back carries kind [`ALT_CEILING`], the ceiling
/// in the value word and in the deadline field: a server that takes the offer
/// calls again with it, and is let through.
///
/// **Canary** `ipc-chain-canary`: the ceiling is ignored, the inflated
/// deadline passes and this goes red.
#[test]
fn a_nested_call_past_the_ceiling_is_refused() {
    let _g = serial();
    let (s1, s2) = (0xD3_0001u32, 0xD3_0002u32);
    let (now, ceiling) = (100 * MS, 110 * MS);
    assert_eq!(effective(112 * MS, ceiling), Err(Alt::Ceiling(ceiling)));
    let dom = in_domain(s1);
    let r = chain(now, 112 * MS, ceiling, s1, s2);
    let Err(Chain::Over(Refused { receipt, alt })) = r else { panic!("inflated deadline passed: {r:?}") };
    assert_eq!(alt, Alt::Ceiling(ceiling));
    let rec = receipt_record(s1, receipt);
    out_of_domain(s1, dom);
    assert_eq!((rec.rule, rec.verdict, rec.subject), (Rule::CallAdmission as u8, Verdict::Refuse as u8, s1));
    assert_eq!(rec.n, [112 * MS, ceiling, ALT_CEILING << 32 | s2 as u64]);
    assert_eq!(admissions_for(s1).len(), 1, "one record per refusal");
    let out = refused_desc(&desc(112 * MS, ClockId::MONO), Refused { receipt, alt });
    assert_eq!(&out.words[..3], &[receipt, ALT_CEILING, ceiling]);
    assert_eq!(out.deadline, ceiling, "the offer is in the descriptor's own field");
    assert_eq!(chain(now, ceiling, ceiling, s1, s2), Ok(ceiling), "taking the offer is let through");
    assert_eq!(admissions_for(s1).len(), 1, "an admitted hop writes nothing");
}

/// **A server that makes a call with no deadline inherits the ceiling**, and
/// one that asks for less keeps it: tighter is the server's right.
///
/// **Canary** `ipc-chain-canary`: the call keeps whatever it asked, so the
/// chain's tail runs with no deadline and the first assertion goes red.
#[test]
fn a_nested_call_without_a_deadline_takes_the_ceiling() {
    let _g = serial();
    let ceiling = 110 * MS;
    assert_eq!(effective(0, ceiling), Ok(ceiling));
    assert_eq!(effective(105 * MS, ceiling), Ok(105 * MS));
    assert_eq!(effective(ceiling, ceiling), Ok(ceiling), "exactly the ceiling");
    assert_eq!(chain(100 * MS, 0, ceiling, 0xD3_0010, 0xD3_0011), Ok(ceiling));
}

/// No ceiling is no constraint: a task that holds no live warrant is a root.
#[test]
fn a_zero_ceiling_holds_nothing() {
    let _g = serial();
    assert_eq!(effective(0, 0), Ok(0));
    assert_eq!(effective(7 * MS, 0), Ok(7 * MS));
}

/// **A ceiling at or before now ends the chain with `Deadline`, not with a
/// counter-offer**: no offer could fit, and checking the ceiling first means a
/// hop that asks nothing (and would inherit a past deadline) and one that asks
/// too much both get the same answer in one call, instead of an offer that
/// points past the ceiling.
#[test]
fn a_ceiling_already_past_is_deadline_expired_for_every_nested_call() {
    let _g = serial();
    let (s1, s2) = (0xD3_0020u32, 0xD3_0021u32);
    let (now, ceiling) = (100 * MS, 99 * MS);
    for asked in [0, 98 * MS, 150 * MS] {
        assert_eq!(chain(now, asked, ceiling, s1, s2), Err(Chain::Expired), "asked {asked}");
    }
    assert_eq!(chain(now, 0, now, s1, s2), Err(Chain::Expired), "a ceiling equal to now has passed");
    let mut rs = Vec::new();
    azos_decision::for_each(|r| {
        if r.rule == Rule::DeadlineExpired as u8 && r.subject == s1 {
            rs.push(*r);
        }
    });
    assert_eq!(rs.len(), 4);
    assert_eq!(rs[0].n, [ceiling, now, 0]);
    assert!(admissions_for(s1).is_empty(), "no counter-offer was made");
}

/// **The ceiling and the server's own admission compose**: a hop is held to
/// the earlier of the two. The ceiling gives the deadline, rule 4 asks the
/// next server's scheduling context about it; when that server's offer is later
/// than the ceiling, taking it is refused by the ceiling, so the chain ends at
/// that hop with the receipt it was given.
#[test]
fn the_ceiling_and_rule_4_compose() {
    let _g = serial();
    let (s1, s2) = (0xD3_0030u32, 0xD3_0031u32);
    let now = 100 * MS;
    let ceiling = now + 2 * MS;
    let passive = ServerSc::Passive { call_budget: 4 * MS };
    // No deadline asked: inherits the ceiling, which the next server cannot meet.
    let eff = chain(now, 0, ceiling, s1, s2).unwrap();
    assert_eq!(eff, ceiling);
    let Err(offer) = admit_rule(now, eff, passive, None) else { panic!("admitted") };
    assert_eq!(offer, Alt::Deadline(now + 4 * MS), "the server's own offer");
    // Taking the offer asks past the ceiling: the chain stops here.
    let Alt::Deadline(took) = offer else { unreachable!() };
    assert!(matches!(chain(now, took, ceiling, s1, s2), Err(Chain::Over(_))));
    // A server that can meet the ceiling is admitted.
    assert_eq!(admit_rule(now, eff, ServerSc::Passive { call_budget: MS }, None), Ok(()));
}

// ── The reply side: a late answer ─────────────────────────────────────────

/// **An answer given after the ceiling of its call is late, and says so with
/// one record**: the instant of the ceiling itself is in time, a call that
/// carried no deadline has no ceiling to miss, and the record (verdict
/// Admit: the call was admitted and answered) names the ceiling, the instant
/// and the server.
///
/// **Canary** `ipc-late-canary`: no answer is late and this goes red.
#[test]
fn an_answer_after_the_ceiling_is_late_and_recorded() {
    let _g = serial();
    let (caller, server) = (0xD4_0001u32, 0xD4_0002u32);
    let ceiling = 110 * MS;
    assert!(!is_late(ceiling - 1, ceiling));
    assert!(!is_late(ceiling, ceiling), "the instant of the ceiling is in time");
    assert!(is_late(ceiling + 1, ceiling), "a nanosecond after is late");
    assert!(!is_late(999 * MS, 0), "a call with no deadline has no ceiling to miss");
    let id = late(ceiling + 3 * MS, ceiling, caller, server);
    let rec = azos_decision::get(id).expect("the receipt names a record in the ring");
    assert_eq!((rec.rule, rec.verdict, rec.subject), (Rule::CallAdmission as u8, Verdict::Admit as u8, caller));
    assert_eq!(rec.n, [ceiling, ceiling + 3 * MS, ALT_LATE << 32 | server as u64]);
    assert_eq!(admissions_for(caller).len(), 1, "one record per late answer");
}

// ── A call that used up its server's budget ───────────────────────────────

/// **A call that used up its server's per-call budget writes one record**,
/// verdict Admit (nothing is refused), subject the caller of the call, with the
/// budget and the time spent in microseconds and the server.
#[test]
fn a_call_over_its_servers_budget_is_recorded_once() {
    let _g = serial();
    let (caller, server) = (0xD5_0001u32, 0xD5_0002u32);
    let id = budget_record(caller, server, 200, 214);
    let rec = azos_decision::get(id).expect("the receipt names a record in the ring");
    assert_eq!((rec.rule, rec.verdict, rec.subject), (Rule::CallAdmission as u8, Verdict::Admit as u8, caller));
    assert_eq!(rec.n, [200, 214, ALT_BUDGET << 32 | server as u64]);
    assert_eq!(admissions_for(caller).len(), 1);
}

// ── A hosted call's deadline reaches its effect; a ring pass's deadline ─────

/// **A hosted call's deadline is the task's while the scope lives, and only
/// then**: the time left is read at the instant asked, nested scopes put the
/// outer one back, a task that serves no hosted call has none, and one slot's
/// deadline is not another's.
#[test]
fn a_hosted_calls_deadline_is_the_tasks_for_the_length_of_its_scope() {
    let _g = serial();
    let (a, b) = (9usize, 10usize);
    assert_eq!(hosted_left(a, 100 * MS), None, "no hosted call, no deadline");
    {
        let _s = hosted_scope(a, 110 * MS);
        assert_eq!(hosted_left(a, 100 * MS), Some(10 * MS));
        assert_eq!(hosted_left(a, 109 * MS), Some(MS), "read at the instant asked");
        assert_eq!(hosted_left(a, 120 * MS), Some(0), "past: nothing left, still a deadline");
        assert_eq!(hosted_left(b, 100 * MS), None, "another task's slot");
        {
            let _inner = hosted_scope(a, 105 * MS);
            assert_eq!(hosted_left(a, 100 * MS), Some(5 * MS));
        }
        assert_eq!(hosted_left(a, 100 * MS), Some(10 * MS), "the outer scope is back");
    }
    assert_eq!(hosted_left(a, 100 * MS), None, "the scope ended");
}

/// **A call to a kernel-hosted interface, or the kernel's own call by name, is
/// never refused by the chain**: under an expired ceiling the hosted call carries the
/// ceiling (so the gate sees nothing left, refuses an effect, lands a stop), an
/// inflated deadline is cut to it, and the kernel's call binds to a live ceiling and
/// to none that has passed. Canary `ipc-hosted-chain-canary`: both are refused.
#[test]
fn a_hosted_or_kernel_call_is_never_refused_by_the_chain() {
    let _g = serial();
    let (c, srv, now) = (0xD7_0001u32, 0xD7_0002u32, 100 * MS);
    let past = 99 * MS;
    assert_eq!(for_hosted(now, 0, past, c, srv), Ok(past), "an expired ceiling travels to the gate");
    assert_eq!(for_hosted(now, 150 * MS, 110 * MS, c, srv), Ok(110 * MS), "an inflated deadline is cut, not refused");
    assert_eq!(for_hosted(now, 105 * MS, 110 * MS, c, srv), Ok(105 * MS));
    assert_eq!(for_kernel(now, 0, past, c, srv), Ok(0), "a ceiling already past binds no kernel call");
    assert_eq!(for_kernel(now, 0, 110 * MS, c, srv), Ok(110 * MS));
    assert_eq!(for_kernel(now, 150 * MS, 110 * MS, c, srv), Ok(110 * MS));
    assert!(records_for(c).is_empty() && admissions_for(c).is_empty(), "nothing was refused, so nothing is recorded");
}

/// **A stop under a chain with nothing left carries no deadline (the gate never
/// refuses it); a drive is held to 1 ns, which its placement and commit cannot
/// meet.** The timing a motor op reaches the gate with is `MotorTiming::under_chain`.
///
/// **Canary** (by hand): return the timing unchanged for `Some(0)`: the drive keeps
/// its 2 ms and the last assertion goes red.
#[test]
fn a_stop_under_a_spent_chain_has_no_deadline_and_a_drive_one_ns() {
    use crate::motor_host::MotorTiming;
    let drive = MotorTiming { deadline_ns: 2 * MS, placement_ns: 200_000, commit_ns: 500_000, safe_op: 1, compensate_op: 0 };
    assert_eq!(MotorTiming::NONE.under_chain(Some(0)), MotorTiming::NONE, "a stop is never held to a deadline");
    assert_eq!(drive.under_chain(Some(0)).deadline_ns, 1);
    assert_eq!(drive.under_chain(None).deadline_ns, 2 * MS);
    assert_eq!(drive.under_chain(Some(600_000)).deadline_ns, 600_000);
}

/// A call its caller withdrew leaves the server its ceiling: a nested call under an expired one is `Deadline` with a record of the ceiling and the instant, a hosted call carries it to the gate, and the sooner of it and a live warrant binds. Canary: leave `retained_ceiling` out of `held_ceiling` and the refusals go red.
#[test]
fn withdrawn_ceiling_binds_server() {
    let _g = serial();
    let (slot, tid, next, now) = (21usize, 0xD9_0001u32, 0xD9_0002u32, 100 * MS);
    let past = 99 * MS;
    azos_ipc::fastcall::shim_unhold_all();
    assert_eq!(held_chain(now, 0, slot, tid, next), Ok(0), "nothing held, nothing kept: the call is the first of its chain");
    azos_ipc::fastcall::shim_retain(slot, tid, past);
    assert_eq!(held_chain(now, 0, slot, tid, next), Err(Chain::Expired), "the kept ceiling has passed");
    assert_eq!(held_chain(now, 98 * MS, slot, tid, next), Err(Chain::Expired), "asking less does not help");
    let rs = records_for(tid);
    assert_eq!(rs.last().map(|r| r.n), Some([past, now, 0]), "the refusal names the ceiling and the instant");
    assert_eq!(held_chain_soft(now, 0, slot, tid, next, true), Ok(past), "a hosted call carries it to the gate");
    assert_eq!(held_chain(now, 0, slot, tid + 100, next), Ok(0), "another task of the slot keeps nothing");
    assert_eq!(held_chain(now, 0, slot + 1, tid, next), Ok(0), "another slot keeps nothing");
    azos_ipc::fastcall::shim_hold(slot, tid, 90 * MS);
    assert_eq!(held_chain_soft(now, 0, slot, tid, next, true), Ok(90 * MS), "the sooner of the kept and the live ceiling binds");
    azos_ipc::fastcall::shim_unhold_all();
    assert_eq!(held_chain(now, 0, slot, tid, next), Ok(0), "the kept ceiling ended");
}
