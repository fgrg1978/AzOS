// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A try in interrupt context gives up on a lock the interrupted task holds, so it is no wait. A wait for the same class still is one, and so
//! is a wait for another lock under one that a try took.

use super::*;

const WAITS: bool = true;
const TRIES: bool = false;

#[test]
fn irq_inference_needs_both_contexts() {
    let t = Cl::new();
    let c = class(Kind::Spin);
    let i = t.slot(&held(&c, 1));
    assert_ne!(i, NO_CLASS);
    assert_eq!(t.slot(&held(&c, 2)), i, "one class, one slot, whatever the instance");
    assert!(t.infer(i, true, false, false, 0x10).is_none(), "task context, interrupts off: neither");
    assert!(t.infer(i, true, true, false, 0x20).is_none(), "interrupt context alone: IRQ-safe, fine");
    assert!(t.infer(i, true, true, false, 0x21).is_none());
    assert_eq!(t.infer(i, true, false, true, 0x30), Some((0x20, 0x30)),
               "then task context with interrupts on: the inversion, first sites kept");
    let d = class(Kind::Spin);
    let j = t.slot(&held(&d, 3));
    assert!(t.infer(j, true, false, true, 0x40).is_none(), "interrupts on alone: IRQ-unsafe, fine");
    assert_eq!(t.infer(j, true, true, false, 0x50), Some((0x50, 0x40)), "either order");
}

/// Interrupt context, then task context with interrupts on.
fn both(in_irq: bool, in_task: bool) -> [Option<(usize, usize)>; 2] {
    let t = Cl::new();
    let c = class(Kind::Spin);
    let i = t.slot(&held(&c, 1));
    let first = t.infer(i, in_irq, true, false, 0x10);
    let then = t.infer(i, in_task, false, true, 0x20);
    let after = t.infer(i, in_irq, true, false, 0x11);
    assert_eq!(first, None, "one context alone");
    [then, after]
}

/// Mutant `lockdep-irq-try-waits`.
#[test]
fn irq_try_is_no_wait() {
    assert_eq!(both(TRIES, WAITS), [None, None]);
    assert_eq!(both(WAITS, WAITS), [Some((0x10, 0x20)); 2]);
}

/// Mutant `lockdep-task-try-unheld`.
#[test]
fn held_try_blocks_interrupts() {
    assert_eq!(both(WAITS, TRIES), [Some((0x10, 0x20)); 2], "an interrupt waits for a lock the task under it got by a try");
    assert_eq!(both(TRIES, TRIES), [None, None]);
}

/// Mutant `lockdep-irq-holds-ignored`.
#[test]
fn wait_under_irq_try_ordered() {
    let g = G::new();
    let (ca, cb) = (class(Kind::Spin), class(Kind::Spin));
    let (a, b) = (held(&ca, 1), held(&cb, 2));
    let in_irq = |h: Held| Held { irq_ctx: true, ..h };
    // The handler got A by a try, which checks nothing, and waits for B.
    assert!(g.check(&[in_irq(a)], &in_irq(b), &mut Search::<64>::new()).is_none());
    assert!(g.edge(ca.key(), cb.key()).is_some(), "the order was not recorded");
    let r = g.check(&[b], &a, &mut Search::<64>::new()).expect("a task holds B and waits for A");
    assert_eq!(r.what, What::Inversion);
}

/// The kernel's own calls: what a try records is no wait, and what a loop over tries checks first is one.
///
/// Mutants `lockdep-try-told-as-wait`, `lockdep-try-loop-silent`.
#[test]
fn irq_use_told_per_call() {
    let code = include_str!("../../../../../crates/core/sync/src/lockdep.rs");
    let body = |f: &str| {
        let at = code.find(f).unwrap_or_else(|| panic!("{f} is gone"));
        code[at..].split("\n}\n").next().unwrap()
    };
    assert!(body("pub fn check(").contains("infer_irq_use(&new, true, false)"));
    assert!(body("fn acquire_full(").contains("infer_irq_use(&new, check, irqs_on)"));
    for (f, waits) in [("pub fn acquire(", "site, true)"), ("pub fn acquired(", "site, false)")] {
        assert!(body(f).contains(waits), "{f}");
    }
}
