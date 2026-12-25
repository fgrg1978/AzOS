// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A refused charge, reservation or claim reaches the caller, and what was built before it is undone.
//! Fork, spawn and exec cannot run on the host, so these read the sources of the crate, comments stripped.

use crate::tid_lookup::{body, strip};
use std::path::Path;

/// Calls whose refusal changes quota, memory or authority: their result is never thrown away.
const GUARDED: &[&str] = &[
    "set_task_mem(",
    "pager::reserve(",
    "domain::charge(",
    "charge_request(",
    "row_claim(",
    "row_claim_for_fork(",
    "admit_domain_lock(",
];

fn walk(dir: &Path, out: &mut Vec<(String, String)>) {
    for e in std::fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            walk(&p, out);
        } else if p.extension().is_some_and(|x| x == "rs") {
            out.push((p.display().to_string(), strip(&std::fs::read_to_string(&p).unwrap())));
        }
    }
}

/// The statement drops the result of `name`: `let _ = ..name(..)`, or `name(..).ok()` bound to nothing.
fn drops(st: &str, name: &str) -> bool {
    let Some(at) = st.find(name) else { return false };
    let line = st[..at].rsplit('\n').next().unwrap_or("");
    line.contains("let _ =") || (st.trim_end().ends_with(".ok()") && !line.contains('='))
}

fn dropped_in(code: &str) -> Vec<String> {
    code.split(';')
        .flat_map(|st| GUARDED.iter().filter(move |n| drops(st, n)).map(move |n| format!("{n} in `{}`", st.trim())))
        .collect()
}

fn process() -> String {
    strip(include_str!("../../../../crates/core/sched/src/process.rs"))
}

#[test]
fn sweep_sees_dropped_result() {
    assert_eq!(dropped_in("    let _ = crate::scheduler::set_task_mem(i, 0, 0, false, 1);").len(), 1);
    assert_eq!(dropped_in("\n    azos_mm::pager::reserve(s, a, b, true).ok();").len(), 1);
    assert!(dropped_in("    let ok = crate::domain::charge(k, 1).ok();").is_empty());
    assert!(dropped_in("    if let Err(w) = azos_mm::pager::reserve(s, a, b, true) {").is_empty());
}

#[test]
fn no_refusal_is_thrown_away() {
    let mut files = Vec::new();
    walk(&Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../crates/core/sched/src"), &mut files);
    assert!(files.len() > 50, "the sweep read {} files", files.len());
    let bad: Vec<String> = files.iter().flat_map(|(f, c)| dropped_in(c).into_iter().map(move |d| format!("{f}: {d}"))).collect();
    assert!(bad.is_empty(), "results thrown away: {bad:#?}");
}

#[test]
fn set_task_mem_says_why() {
    let b = strip(include_str!("../../../../crates/core/sched/src/scheduler/budget.rs"));
    let f = body(&b, "pub fn set_task_mem(");
    assert!(b.contains("frames: u32) -> Result<(), MemRefusal>"), "`set_task_mem` no longer returns its refusal");
    let over = f.find("Err(MemRefusal::OverBudget)").expect("an over-budget charge is not refused");
    assert!(over < f.find("install_domain_mem(").unwrap(), "the charge is installed before the limit check");
}

#[test]
fn overcharged_fork_abandons_child() {
    let p = process();
    let f = body(&p, "fn fork_hooked_inner(");
    let charge = f.find("set_task_mem(child_idx").expect("the child is not charged");
    let gate = f.find("charged.and_then(|()| before_release(child_tid))").expect("a refused charge does not stop the child");
    let abandon = f.find("task_abandon_unstarted(child_tid)").unwrap();
    assert!(charge < gate && gate < abandon);
    assert!(f[charge..gate].contains("MemRefusal::OverBudget => ForkRefusalSite::MemBudget"));
}

/// The old space of an exec and the space of an exit go in the books of the Domain that ran there; the undo of an exec, a spawn or a
/// fork in the kernel's, as every `destroy` that names nobody.
#[test]
fn teardowns_name_their_books() {
    let p = process();
    let handoff = body(&p, "fn take_current_task_exec_ctx_slow(");
    assert!(handoff.contains("destroy_user_address_space(old, azos_mm::pmm::Books::of(crate::scheduler::current_domain()))"));
    assert!(body(&p, "pub fn destroy_user_address_space(").contains("aspace::destroy_of(space, books)"));
    let l = strip(include_str!("../../../../crates/core/sched/src/scheduler/lifecycle.rs"));
    let exit = body(&l, "unsafe fn release_address_space_at_exit(");
    assert!(exit.contains("reclaim_stale_spaces(space, exec_old, azos_mm::pmm::Books::of(Some(task.domain())))"));
    for undo in ["pub fn exec_abort(", "fn exec_admit(", "fn fork_hooked_inner("] {
        let b = body(&p, undo);
        assert!(b.contains("aspace::destroy(") && !b.contains("destroy_of("), "{undo} blames a program that never ran the image");
    }
}

/// The objects of a program go with it when it execs another, after its share is a new one.
#[test]
fn exec_moves_its_share() {
    let p = process();
    let commit = body(&p, "pub fn exec_commit(");
    let alone = commit.find("count_objects_alone(d)").expect("an exec keeps the share of the copies");
    assert!(alone < commit.find("memobj_share_moved(d)").expect("the objects stay in the old share"));
    assert!(commit.find("if row_change").unwrap() < alone, "the same program again gets no new share");
}

#[test]
fn exec_without_stack_is_refused() {
    let p = process();
    let f = body(&p, "fn exec_admit(");
    let reserve = f.find("if let Err(why) = azos_mm::pager::reserve(space").expect("the stack reservation is not checked");
    let refused = &f[reserve..];
    let destroy = refused.find("aspace::destroy(space)").expect("a refused stack keeps its space");
    assert!(destroy < refused.find("return None").unwrap());
    assert!(reserve < f.find("row_claim(spec.row").unwrap(), "the row is claimed before the stack: a refusal would keep it");
}

#[test]
fn overcharged_spawn_returns_row() {
    let s = strip(include_str!("../../../../crates/core/sched/src/spawn.rs"));
    let f = body(&s, "pub fn spawn_prepare(");
    let charge = f.find("if let Err(why) = crate::scheduler::set_task_mem(idx").expect("the spawn charge is not checked");
    let refused = &f[charge..];
    let release = refused.find("row_release(mem.row)").expect("a refused charge keeps the row");
    assert!(release < refused.find("return Err(").unwrap());
    assert!(refused.find("return Err(").unwrap() < refused.find("set_task_mem_row(idx").unwrap(), "the row is on the slot before the charge");
}

#[test]
fn adoption_charge_precedes_swap() {
    let b = strip(include_str!("../../../../crates/core/sched/src/scheduler/adopt.rs"));
    let f = body(&b, "pub fn task_adopt_domain(");
    let charge = f.find("domain::charge(key, used).is_none()").expect("a refused adoption charge is ignored");
    let refused = &f[charge..];
    let leave = refused.find("domain::leave(key)").expect("a refused charge keeps the joined domain");
    assert!(leave < refused.find("return false").unwrap());
    assert!(charge < f.find(".domain.swap(key").unwrap(), "the task moves before its pages are charged");
}

/// A guard of `mm_lock` stands for a held lock, so the one with the mutex goes last or the machine stops: the look comes
/// before the mutex is let go. Mutant `mm-outer-guard-first`.
#[test]
fn mm_lock_outer_goes_last() {
    let g = strip(include_str!("../../../../crates/core/sched/src/group.rs"));
    let b = body(&g[g.find("impl Drop for MmGuard").expect("the guard's end")..], "fn drop(");
    let look = b.find("assert!(self.held.is_none() || inner.unwrap_or(0) == 0").expect("an outer guard goes before an inner one");
    assert!(look < b.find("self.held.take()").expect("the mutex goes"), "looked at once the mutex is free");
    assert!(g.contains("unsafe impl azos_mm::pager::MmLock for MmGuard"));
}
