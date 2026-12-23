// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Every order of the steps of a few threads. Each order replays from a fresh state, so a failure prints the exact order.

/// One atomic step. `false`: it cannot run yet (a held lock) and changed nothing.
pub type Step<S> = fn(&S) -> bool;

/// Runs every order of `threads` and calls `check` with the final state and the order. Returns how many orders ran to the end.
pub fn every_order<S>(new: impl Fn() -> S, threads: &[&[Step<S>]], check: impl Fn(&S, &[usize])) -> usize {
    fn go<S>(new: &dyn Fn() -> S, threads: &[&[Step<S>]], order: &mut Vec<usize>, check: &dyn Fn(&S, &[usize])) -> usize {
        let state = new();
        let mut at = vec![0; threads.len()];
        for &t in order.iter() {
            assert!(threads[t][at[t]](&state), "a replayed step ran before");
            at[t] += 1;
        }
        if at.iter().zip(threads).all(|(&n, steps)| n == steps.len()) {
            check(&state, order);
            return 1;
        }
        let (mut done, mut moved) = (0, false);
        for t in 0..threads.len() {
            if at[t] == threads[t].len() {
                continue;
            }
            // The step is tried on a state of its own: it may be the one that cannot run.
            let probe = new();
            let mut n = vec![0; threads.len()];
            for &o in order.iter() {
                threads[o][n[o]](&probe);
                n[o] += 1;
            }
            if threads[t][at[t]](&probe) {
                moved = true;
                order.push(t);
                done += go(new, threads, order, check);
                order.pop();
            }
        }
        assert!(moved, "no thread can run after {order:?}");
        done
    }
    go(&new, threads, &mut Vec::new(), &check)
}

#[test]
fn explorer_visits_every_order() {
    use std::cell::Cell;
    let two: &[Step<Cell<u32>>] = &[|c| { c.set(c.get() + 1); true }, |c| { c.set(c.get() + 1); true }];
    let seen = every_order(|| Cell::new(0), &[two, two], |c, order| {
        assert_eq!((c.get(), order.len()), (4, 4));
    });
    assert_eq!(seen, 6);
}
