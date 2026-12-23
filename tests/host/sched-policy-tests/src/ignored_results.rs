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
