// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The token of `CPU_LOCKS[cpu]` in `fairq.rs`: the only way to a CPU's fair queue, minted from a lock guard or assumed by an entry that
//! states the caller's lock in its own `unsafe` contract. The scheduler cannot run on the host, so these rules are pinned in the source.

use crate::tid_lookup::{body, strip};

fn fair() -> String {
    strip(include_str!("../../../../crates/core/sched/src/fairq.rs"))
}

/// The function whose body holds byte `at`: the nearest item signature above it.
fn enclosing(code: &str, at: usize) -> &str {
    code[..at]
        .lines()
        .rev()
        .find(|l| {
            let t = l.trim_start();
            let t = ["pub(super) ", "pub(crate) ", "pub "].iter().find_map(|p| t.strip_prefix(p)).unwrap_or(t);
            t.starts_with("fn ") || t.starts_with("unsafe fn ")
        })
        .expect("a call outside any function")
}

/// Mutant: `queue` takes the CPU index again, or a second path reads `QUEUES`.
#[test]
fn queue_is_reached_only_with_a_token() {
    let f = fair();
    assert!(!f.contains("unsafe fn queue("), "the queue is reached by an unsafe index again");
    let q = body(&f, "fn queue<'q>(h: &'q mut CpuHeld<'_>) -> &'q mut Groups<GROUPS>");
    assert_eq!((f.matches("QUEUES[").count(), q.matches("QUEUES[h.cpu()]").count()), (1, 1), "a path to a queue without the token");
}

/// Mutant: a token built anywhere but from a guard, a lend or an assumption.
#[test]
fn tokens_are_minted_only_from_a_guard() {
    let f = fair();
    let held: Vec<&str> = f.match_indices("fn held(&mut self) -> CpuHeld<'_>").map(|(at, _)| body(&f[at..], "fn held(")).collect();
    assert_eq!(held.len(), 2, "both lock guards mint a token");
    assert!(held.iter().all(|b| b.contains("cpu: self.cpu()")), "a guard mints a token of another CPU");
    let minted = held.iter().map(|b| b.matches("CpuHeld {").count()).sum::<usize>()
        + body(&f, "fn re(&mut self) -> CpuHeld<'_>").matches("CpuHeld {").count()
        + body(&f, "unsafe fn assume<'g>(cpu: usize) -> CpuHeld<'g>").matches("CpuHeld {").count();
    assert_eq!((minted, f.matches("CpuHeld {").count()), (4, 4), "a token is built outside the guards, the lend and the assumption");
}

/// Mutant: a safe function assumes the lock, so its callers no longer promise it.
#[test]
fn only_unsafe_entries_assume_the_lock() {
    let f = fair();
    let calls: Vec<usize> = f.match_indices("CpuHeld::assume(").map(|(at, _)| at).collect();
    assert!(calls.len() >= 5, "the entries scheduler/ calls with the lock held assume it");
    for at in calls {
        let sig = enclosing(&f, at);
        assert!(sig.contains("unsafe fn "), "a safe function assumes the lock: {sig}");
    }
}

/// Mutants: the balance walk spins on or tries the raw lock word; the ktest stops reading the count of tokens without a lock.
#[test]
fn every_lock_in_the_fair_class_mints_its_token() {
    let f = fair();
    assert!(!f.contains("cpu_lock_try") && !f.contains("cpu_lock_free"), "a raw lock word outside the guards");
    assert!(body(&f, "fn take(\n        &mut self,").contains("CpuLockGuard::try_acquire(src)"));
    assert!(body(&f, "unsafe fn assume<'g>(").contains("CPU_LOCKS[cpu].load(Relaxed) == 0"));
    assert!(body(&f, "pub fn ktest_lists(").contains("UNHELD.load(Relaxed) != 0"), "the ktest no longer reads the count");
}
