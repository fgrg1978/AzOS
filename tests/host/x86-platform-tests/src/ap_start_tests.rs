// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The secondaries share one INIT wait, read on the shipped sources: nothing here sends an IPI.

const SMP: &str = include_str!("../../../../arch/x86_64/src/smp.rs");
const SCHED: &str = include_str!("../../../../crates/core/sched/src/smp.rs");

fn body<'a>(src: &'a str, head: &str) -> &'a str {
    let at = src.find(head).unwrap_or_else(|| panic!("`{head}` is gone"));
    &src[at..at + src[at..].find("\n}\n").expect("the function closes")]
}

fn before(src: &str, first: &str, second: &str) {
    let at = |s: &str| src.find(s).unwrap_or_else(|| panic!("no `{s}`"));
    assert!(at(first) < at(second), "`{first}` before `{second}`");
}

/// With one wait per CPU, 64 CPUs cost 640 ms before the scheduler starts.
/// **Mutation.** Wait inside the loop, or send an INIT to a CPU already waiting for its STARTUP: red.
#[test]
fn one_init_wait_for_all() {
    let all = body(SMP, "pub fn prepare_starts(");
    assert_eq!(all.matches("udelay(").count(), 1);
    before(all, "\n    }\n    if any {", "udelay(");
    let one = body(SMP, "pub fn hart_start(");
    before(one, "r.swap(false, Ordering::Relaxed)", "send_init(apic_id)");
    before(one, "publish(entry, arg);", "send_raw(apic_id, sipi)");
    before(body(SCHED, "pub unsafe fn wake_harts("), "prepare_starts(", "wake_hart(hart_id)");
}

/// The CPUs share one parameter block and one stack: the next STARTUP waits until this one was read.
#[test]
fn startups_are_one_at_a_time() {
    let one = body(SMP, "pub fn hart_start(");
    before(one, "send_raw(apic_id, sipi)", "wait_ack(");
    assert!(!body(SMP, "pub fn prepare_starts(").contains("icr_sipi"));
}
