// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The kernel's reclaim sources cannot be built on the host, so the source is read: every one asks the one pin predicate
//! (`boot::swap::pins_memory`, a locked row or a task in a real-time class), none the locked row alone.
//! Canary: a source turned back to `domain::mem_locked(key)`.

const RECLAIM: &str = include_str!("../../../../kernel/src/tasks/reclaim.rs");
const TRAP: &str = include_str!("../../../../kernel/src/trap/kernel.rs");
const BUDGET: &str = include_str!("../../../../crates/core/sched/src/scheduler/budget.rs");
const SUPERVISOR: &str = include_str!("../../../../kernel/src/drv_supervisor.rs");
const SWAP: &str = include_str!("../../../../kernel/src/boot/swap.rs");
const DOMAIN_CAP: &str = include_str!("../../../../crates/core/syscall/src/domain_cap.rs");
const VICTIM_CAP: &str = include_str!("../../../../crates/core/syscall/src/victim_cap.rs");

fn code(src: &str) -> String {
    src.lines().filter(|l| !l.trim_start().starts_with("//")).collect::<Vec<_>>().join("\n")
}

fn body<'a>(src: &'a str, head: &str) -> &'a str {
    let rest = src.split(head).nth(1).unwrap_or_else(|| panic!("no `{head}`"));
    let open = rest.find('{').expect("a body");
    let mut depth = 0;
    for (i, c) in rest[open..].char_indices() {
        depth += match c {
            '{' => 1,
            '}' => -1,
            _ => 0,
        };
        if depth == 0 {
            return &rest[open..open + i + 1];
        }
    }
    panic!("`{head}` never closes");
}

#[test]
fn sources_ask_the_pin_predicate() {
    let r = code(RECLAIM);
    assert!(!r.contains("mem_locked("), "a source asks the locked row alone");
    for (what, head) in [("compress", "fn storm("), ("age", "fn age_all("), ("purge", "fn purge(")] {
        assert!(body(&r, head).contains("pins_memory"), "{what} does not ask the pin predicate");
    }
    let swap = body(&r, "fn swap(&mut self)");
    assert!(swap.contains("note_pinned_domains()"), "swap is not told which Domains are pinned before it picks");
    assert!(body(&r, "fn note_pinned_domains(").contains("note_pins"), "the swap answer is never refreshed");
}

#[test]
fn pin_covers_rt_and_swap() {
    let s = code(SWAP);
    let p = body(&s, "fn pins_memory(");
    assert!(p.contains("mem_locked(") && p.contains("domain_pinning_task("), "{p}");
    assert!(body(&s, "fn pinned(").contains("slot_pinned("), "swap reads only the locked row");
    assert!(body(&s, "fn slot_pinned(").contains("RT_PINNED"), "the slot answer ignores the refreshed table");
}

/// Nobody pays while the machine has frames, and a program that waits has a bound also where the pass is refused.
/// Mutants `looks-after-rt-refusal`, `free-frames-no-matter`.
#[test]
fn looks_run_on_every_round() {
    let r = code(RECLAIM);
    let task = body(&r, "fn reclaim_task(");
    let at = |what: &str| task.find(what).unwrap_or_else(|| panic!("no `{what}` in the round"));
    let refused = at("if on_rt_cpu()");
    assert!(at("shortage_look(") < refused && at("last_resort_look(") < refused, "a round on a real-time CPU skips the looks");
    let look = body(&r, "fn shortage_look(");
    let floor = look.find("at_floor()").expect("the free frames are not asked");
    assert!(floor < look.find("end_domain(").expect("an end"), "somebody ends before the free frames are asked");
    assert!(body(&r, "fn wait_for_memory(").contains("at_floor()"), "a wait does not know whether the machine is dry");
}

/// Whoever ends a Domain for memory tells the others, and both looks wait for it.
/// Mutants `service-end-not-told`, `last-resort-end-not-told`.
#[test]
fn every_end_is_told() {
    let r = code(RECLAIM);
    for head in ["fn last_resort_look(", "fn shortage_look("] {
        let b = body(&r, head);
        assert!(b.contains("ended_busy("), "{head} does not wait for the one that ends");
        assert!(b.contains("note_ended("), "{head} ends somebody and tells nobody");
    }
    assert!(body(&r, "fn end_domain(").contains("note_ended("));
    assert!(body(&code(DOMAIN_CAP), "fn sys_stop(").contains("note_if_service(me, Some(("), "the service's stop is not told");
    assert!(body(&code(VICTIM_CAP), "fn note_if_service(").contains("note_ended("));
}

/// Every CPU but a real-time one is interrupted for its cache, and serves the request there.
/// Mutants `rt-cpu-interrupted`, `cache-request-unserved`.
#[test]
fn caches_are_asked_by_interrupt() {
    let r = code(RECLAIM);
    let ask = body(&r, "fn take_caches_back(");
    let wanted = ask.find("want_cache(").expect("nobody is asked");
    assert!(ask.contains("!cpu_in_mask(rt, c)"), "a real-time CPU is interrupted");
    assert!(wanted < ask.find("send_ipi(").expect("an idle CPU hears nothing"), "the interrupt can come before the request");
    assert!(body(&r, "fn shortage_look(").contains("Relief::Caches => take_caches_back()"));
    assert!(body(&code(TRAP), "pub fn ipi_work(").contains("serve_cache_want()"), "no interrupt serves the request");
}

/// The end is noted before the program is picked: one that finds its page at once takes a note back that is there.
/// Mutant `picked-before-noted`.
#[test]
fn end_noted_before_pick() {
    let r = code(RECLAIM);
    let look = body(&r, "fn shortage_look(");
    let pick = look.find(".pick(who)").expect("a pick");
    assert!(look.find("note_ended(").is_some_and(|note| note < pick), "the note comes too late");
    let wait = body(&r, "fn wait_for_memory(");
    assert!(wait.contains("note_ended("), "a wait that ends by itself is not told");
}

/// Who ends is found by TID: the slot may be another program's by then, and one that ended is not waited for.
/// Mutants `waiter-billed-by-slot`, `gone-waiter-is-noted`.
#[test]
fn waiter_is_named_by_tid() {
    let r = code(RECLAIM);
    let look = body(&r, "fn shortage_look(");
    let asked = look.find("domain_of_tid(who.tid)").expect("the slot's Domain is noted, whoever has the slot");
    let gone = look.find("if key == domain::NONE {").expect("a waiter that ended is picked");
    assert!(asked < gone && gone < look.find("note_ended(").expect("a note"));
    assert!(look[gone..].split('}').next().is_some_and(|b| b.contains("return;")));
}

/// A restored page is in its space's bill only when the Domain that will give it back is the one that paid.
/// Mutant `restore-billed-by-slot`.
#[test]
fn restore_bills_who_paid() {
    let r = code(RECLAIM);
    let restore = body(&r, "fn charge_restore(");
    assert!(restore.contains("let own = azos_sched::scheduler::current_domain().map(domain::index);"));
    assert!(restore.contains("b.is_some() && own == Some(owner)\n"), "{restore}");
}

/// A storm gives back in the name of the Domain it began for, so none runs while the last task of that Domain joins another.
/// Its rings go before it does.
/// Mutants `join-beside-storm`, `late-storm-goes-on`, `rings-billed-backwards`.
#[test]
fn join_waits_for_storms() {
    let ordered = |b: &str, steps: &[&str]| {
        let at: Vec<_> = steps.iter().map(|s| b.find(s).unwrap_or_else(|| panic!("no `{s}`"))).collect();
        assert!(at.is_sorted(), "{steps:?} at {at:?}");
    };
    let r = code(RECLAIM);
    ordered(body(&r, "fn storm("), &["b.storm_begin(", "begun.and_then(", "domain_spaces(key", "zpool::drive("]);
    let s = code(SUPERVISOR);
    let steps = ["hold_storms(own)", "if storms.is_none() {", "io_ring_rekey(new, own, joined)", "task_adopt_domain(", "drop(rings);", "drop(storms);", "a.tell();"];
    ordered(body(&s, "\nfn join_domain("), &steps);
}

/// Mutant `within-grant-untold`.
#[test]
fn grants_tell_stored_pages() {
    let b = code(BUDGET);
    let told = body(&b, "fn note_granted(");
    assert!(told.contains("note_grant(") && told.contains("stored_pages("));
    assert_eq!(b.matches("note_granted(").count(), 3, "both ways to charge a request, and the function");
}
