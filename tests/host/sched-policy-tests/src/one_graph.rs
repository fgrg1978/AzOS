// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The wait graph is the only priority inheritance: no counted donation, no lent set, one write of the live priority.

const SOURCES: [(&str, &str); 8] = [
    ("donation.rs", include_str!("../../../../crates/core/sched/src/donation.rs")),
    ("classes.rs", include_str!("../../../../crates/core/sched/src/classes.rs")),
    ("task.rs", include_str!("../../../../crates/core/sched/src/task.rs")),
    ("rt.rs", include_str!("../../../../crates/core/sched/src/rt.rs")),
    ("lib.rs", include_str!("../../../../crates/core/sched/src/lib.rs")),
    ("scheduler/mod.rs", include_str!("../../../../crates/core/sched/src/scheduler/mod.rs")),
    ("scheduler/donation.rs", include_str!("../../../../crates/core/sched/src/scheduler/donation.rs")),
    ("scheduler/lifecycle.rs", include_str!("../../../../crates/core/sched/src/scheduler/lifecycle.rs")),
];

fn code(src: &str) -> String {
    src.lines().filter(|l| !l.trim_start().starts_with("//")).collect::<Vec<_>>().join("\n")
}

#[test]
fn counted_donation_is_gone() {
    for (file, src) in SOURCES {
        let c = code(src);
        for gone in [
            "boost_locked", "restore_locked", "boost_step", "return_step", "Lenders", "LEND_LEVELS", "donation_count",
            "boost_ready_task", "restore_ready_task", "lend_ready_task", "unlend_ready_task", "lent_floor", "lent_add",
        ] {
            assert!(!c.contains(gone), "{file} still has `{gone}`");
        }
    }
}

#[test]
fn base_reads_only_the_floor() {
    let c = code(SOURCES[6].1);
    let at = c.find("fn base(&self)").expect("the slot's base");
    let b = &c[at..at + c[at..].find("fn apply_prio").expect("the next fn")];
    assert!(b.contains("pi_floor"), "the base no longer reads the graph's floor");
    assert!(!b.contains("lent"), "the base reads a lent set again");
}
