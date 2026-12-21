// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A reversible effect is held to the meet of every principal kind in the data's label.
//! **Canary.** Delete the `within` test in `issue`: the refusals below go red. Make `within` compare against the issuer's own level (`level 0`): the planner-through-the-companion test goes red while the plain ones stay green.
//! `agent-bare-canary`: an agent's effect on a `full` row is not recorded, and the two agent tests at the end go red.

use crate::effect_gate::{self, Class, Effect, Timing, Why, KIND_CLOCK, KIND_MOTOR};
use crate::logger::*;
use crate::tests::fresh;
use azos_decision::{Rule, Verdict};
use std::sync::atomic::{AtomicU32, Ordering};

const SERVICE: u32 = 1 << 1;
const AGENT: u32 = 1 << 3;
const SLOW: u8 = 2;

/// A wheel and a clock no other suite uses. The receipt index and the held mask are process state.
const WHEEL: u16 = 30;
const CLOCK: u16 = 31;

const PLANNER: u32 = 0xB4_0001;
const PLAIN: u32 = 0xB4_0002;
const COMPANION: u32 = 0xB4_0003;

/// Model of `endpoint::label::provenance_of`: a label per task, an envelope per kind (service `full`, agent `slow`).
fn probe(tid: u32) -> (u32, u8) {
    let label = match tid {
        PLANNER => SERVICE | AGENT,
        PLAIN => SERVICE,
        COMPANION => AGENT,
        _ => 0,
    };
    let level = |bit: u32| if bit & AGENT != 0 { SLOW } else { 0 };
    let meet = [SERVICE, AGENT].iter().filter(|b| label & **b != 0).map(|b| level(*b)).max().unwrap_or(0);
    (label, meet)
}

fn motor(tid: u32, class: Class, duty: u32) -> Effect {
    Effect { kind: KIND_MOTOR, class, subject: WHEEL, tid, a0: 1, a1: duty }
}

fn run(e: &Effect, ran: &AtomicU32) -> Result<(), effect_gate::Refusal> {
    effect_gate::issue(e, &Timing::NONE, || { ran.fetch_add(1, Ordering::SeqCst); ((), true) })
}

// REQ: SC-GATE-005
#[test]
fn a_fully_rated_planner_is_held_to_the_companions_slow_envelope() {
    let _g = fresh();
    effect_gate::set_provenance_probe(probe);
    let base = azos_decision::total();
    let queued = logger_ring_len();
    let ran = AtomicU32::new(0);

    let Err(refusal) = run(&motor(PLANNER, Class::Reversible, 80), &ran) else {
        panic!("the planner's 80 % passed the slow envelope of the companion's data")
    };
    assert_eq!(refusal.why, Why::Provenance);
    assert_eq!(ran.load(Ordering::SeqCst), 0, "a refused effect reached the device");
    assert_eq!(logger_ring_len(), queued, "a refused effect left a record on the ring");
    let rec = azos_decision::lookup(refusal.receipt).expect("the receipt is a decision record");
    assert_eq!((rec.rule, rec.verdict, rec.subject), (Rule::ProvenanceMeet as u8, Verdict::Refuse as u8, PLANNER));
    assert_eq!(rec.n, [2, (SERVICE | AGENT) as u64, SLOW as u64], "two contributors, their label, the meet");

    run(&motor(PLANNER, Class::Reversible, 30), &ran).expect("30 % fits the slow envelope");
    assert!(run(&motor(PLANNER, Class::Reversible, 31), &ran).is_err());
    assert_eq!(ran.load(Ordering::SeqCst), 1);

    run(&motor(PLAIN, Class::Reversible, 80), &ran).expect("a service alone is `full`");
    assert_eq!(ran.load(Ordering::SeqCst), 2);

    let mut n = 0;
    azos_decision::for_each(|r| n += (r.seq > base && r.rule == Rule::ProvenanceMeet as u8) as u32);
    assert_eq!(n, 2, "one record per refusal, none for what went through");
}

#[test]
fn the_agent_alone_is_held_to_its_own_envelope() {
    let _g = fresh();
    effect_gate::set_provenance_probe(probe);
    let ran = AtomicU32::new(0);
    assert!(run(&motor(COMPANION, Class::Reversible, 80), &ran).is_err());
    run(&motor(COMPANION, Class::Reversible, 20), &ran).expect("20 % fits");
}

// REQ: SC-GATE-001 SC-GATE-005
/// A task entitled to drive must always be able to stop.
/// **Canary.** Check provenance before the class match in `issue`: the brake at 100 % is refused, red.
#[test]
fn a_stop_is_never_refused_by_provenance() {
    let _g = fresh();
    fn contained(tid: u32) -> (u32, u8) {
        if tid == 0xB4_0010 { (AGENT, 3) } else { probe(tid) }
    }
    effect_gate::set_provenance_probe(probe);
    let ran = AtomicU32::new(0);
    run(&motor(PLANNER, Class::Safe, 100), &ran).expect("a full brake under the slow envelope");
    effect_gate::set_provenance_probe(contained);
    run(&motor(0xB4_0010, Class::Safe, 100), &ran).expect("a full brake under containment");
    effect_gate::set_provenance_probe(probe);
    assert_eq!(ran.load(Ordering::SeqCst), 2);
}

#[test]
fn a_kind_without_a_duty_passes_slow_and_not_contained() {
    let _g = fresh();
    fn contained(tid: u32) -> (u32, u8) {
        if tid == 0xB4_0010 { (AGENT, 3) } else { probe(tid) }
    }
    effect_gate::set_provenance_probe(probe);
    let ran = AtomicU32::new(0);
    let clock = |tid| Effect { kind: KIND_CLOCK, class: Class::Reversible, subject: CLOCK, tid, a0: 7, a1: 1_000_000 };
    run(&clock(COMPANION), &ran).expect("slow has no ceiling for a clock");
    effect_gate::set_provenance_probe(contained);
    assert_eq!(run(&clock(0xB4_0010), &ran).err().map(|r| r.why), Some(Why::Provenance));
    // The motor at `contained` takes no duty at all. 0 is a coast, within the 0 ceiling.
    assert!(run(&motor(0xB4_0010, Class::Reversible, 1), &ran).is_err());
    run(&motor(0xB4_0010, Class::Reversible, 0), &ran).expect("a duty of 0 is within a ceiling of 0");
    effect_gate::set_provenance_probe(probe);
}

#[test]
fn an_unlabelled_effect_is_not_held() {
    let _g = fresh();
    effect_gate::set_provenance_probe(probe);
    let ran = AtomicU32::new(0);
    run(&motor(0xB4_0099, Class::Reversible, 100), &ran).expect("no label, no meet");
}

/// Pinned here, not in `azos_behavior`, so the dependency points from a test at both and not from a domain at the core.
/// **Canary.** Change one of `ENVELOPE_DUTY_CAP_PCT`: its level goes red.
#[test]
fn the_gates_duty_ceilings_are_the_degrade_policys_speed_ceilings() {
    use azos_degrade_policy::{
        DEGRADE_SPEED_CAP_CAUTIOUS_PCT, DEGRADE_SPEED_CAP_CONTAINED_PCT, DEGRADE_SPEED_CAP_FULL_PCT,
        DEGRADE_SPEED_CAP_SLOW_PCT,
    };
    let policy = [
        DEGRADE_SPEED_CAP_FULL_PCT,
        DEGRADE_SPEED_CAP_CAUTIOUS_PCT,
        DEGRADE_SPEED_CAP_SLOW_PCT,
        DEGRADE_SPEED_CAP_CONTAINED_PCT,
    ];
    for (level, (gate, want)) in effect_gate::ENVELOPE_DUTY_CAP_PCT.iter().zip(policy).enumerate() {
        assert_eq!(*gate as i32, want, "envelope level {level}");
    }
}

/// The `match` has no wildcard, so a third class does not compile until someone decides which side of the meet it is on.
/// **Canary.** Check the meet before the class match in `issue`: the `Safe` row is refused, red.
#[test]
fn only_the_reversible_class_is_in_the_meet() {
    let _g = fresh();
    fn contained(tid: u32) -> (u32, u8) {
        if tid == 0xB4_0020 { (AGENT, 3) } else { (0, 0) }
    }
    effect_gate::set_provenance_probe(contained);
    let ran = AtomicU32::new(0);
    for class in [Class::Safe, Class::Reversible, Class::Irreversible] {
        let in_the_meet = match class {
            Class::Safe => false,
            Class::Reversible | Class::Irreversible => true,
        };
        for kind in [KIND_MOTOR, KIND_CLOCK] {
            let e = Effect { kind, class, subject: if kind == KIND_MOTOR { WHEEL } else { CLOCK }, tid: 0xB4_0020, a0: 1, a1: 50 };
            let got = run(&e, &ran);
            if in_the_meet {
                assert_eq!(got.err().map(|r| r.why), Some(Why::Provenance), "{class:?} kind {kind}");
            } else {
                assert!(got.is_ok(), "{class:?} kind {kind} was held by provenance");
            }
        }
    }
    effect_gate::set_provenance_probe(probe);
}

const AGENT_FULL: u32 = 0xB4_0010;
const SERVICE_FULL: u32 = 0xB4_0011;

fn full_rated(tid: u32) -> (u32, u8) {
    match tid {
        AGENT_FULL => (AGENT, 0),
        SERVICE_FULL => (SERVICE, 0),
        _ => (0, 0),
    }
}

fn egress(tid: u32) -> Effect {
    Effect { kind: effect_gate::KIND_NET_EGRESS, class: Class::Reversible, subject: 443, tid, a0: 0x0A00_0001, a1: 0 }
}

#[test]
fn agent_effects_are_never_bare() {
    let _g = fresh();
    effect_gate::clear_envelope_probe_for_test();
    effect_gate::set_provenance_probe(full_rated);
    let ran = AtomicU32::new(0);
    let queued = logger_ring_len();
    let route = effect_gate::dry_run(&egress(AGENT_FULL), &Timing::NONE).numbers[1];
    let agent = run(&egress(AGENT_FULL), &ran);
    let after_agent = logger_ring_len();
    let service = run(&egress(SERVICE_FULL), &ran);
    let after_service = logger_ring_len();
    effect_gate::set_provenance_probe(probe);
    assert!(agent.is_ok() && service.is_ok());
    assert_eq!(ran.load(Ordering::SeqCst), 2);
    assert_eq!(after_agent, queued + 1, "the agent's effect left no record");
    assert_eq!(after_service, after_agent, "a service's effect on a full row stays bare");
    assert_eq!(route, 2, "the dry run's route is recorded");
}

#[test]
fn full_queue_refuses_agent_egress() {
    let _g = fresh();
    effect_gate::clear_envelope_probe_for_test();
    let ran = AtomicU32::new(0);
    let mut k = 0;
    while run(&crate::tests::effect(Class::Reversible, k), &ran).is_ok() {
        k += 1;
    }
    effect_gate::set_provenance_probe(full_rated);
    let before = ran.load(Ordering::SeqCst);
    let agent = run(&egress(AGENT_FULL), &ran);
    let after_agent = ran.load(Ordering::SeqCst);
    let service = run(&egress(SERVICE_FULL), &ran);
    effect_gate::set_provenance_probe(probe);
    assert_eq!(agent.as_ref().map_err(|f| f.why), Err(Why::RingFull));
    assert_ne!(agent.unwrap_err().receipt, 0, "the refusal has a receipt");
    assert_eq!(after_agent, before, "the agent's effect ran with no record");
    assert!(service.is_ok(), "a service's effect on a full row is not refused");
}
