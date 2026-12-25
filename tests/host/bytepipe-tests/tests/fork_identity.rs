// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A byte pipe's lock word names its owner by the id the process kept. The child of a foreign fork is a new process: it asks again, and the parent does not.

use azos_lx_sys::fork_returned;
use azos_rt_core::identity::cached;
use std::cell::Cell;

const PIPE: &str = include_str!("../../../../crates/core/libsys/src/pipe.rs");

/// **Canary.** Drop the `identity::changed()` in `fork_returned`: the child keeps the parent's id and this fails.
#[test]
fn child_asks_again() {
    let asks = Cell::new(0);
    let ask = |id| {
        asks.set(asks.get() + 1);
        id
    };
    assert_eq!(cached(|| ask(7)), 7);
    assert_eq!(cached(|| ask(9)), 7, "kept: the kernel is not asked twice");
    assert_eq!(asks.get(), 1);
    assert_eq!(fork_returned(12), 12);
    assert_eq!(cached(|| ask(9)), 7, "the parent's answer is the child's id: nothing changed for it");
    assert_eq!(fork_returned(-1), -1);
    assert_eq!(cached(|| ask(9)), 7, "a refused copy changed nothing");
    assert_eq!(fork_returned(0), 0);
    assert_eq!(cached(|| ask(9)), 9, "the child is another process: it asks again");
    assert_eq!(cached(|| ask(5)), 9);
}

/// libsys keeps no id of its own: the one in the runtime core is the one `fork_returned` clears.
#[test]
fn pipes_keep_the_core_id() {
    let code: String = PIPE.lines().filter(|l| !l.trim_start().starts_with("//")).collect::<Vec<_>>().join("\n");
    assert!(code.contains("azos_rt_core::identity::cached("));
    assert!(!code.contains("AtomicU32::new"), "a copy of the cache would outlive the notice");
}
