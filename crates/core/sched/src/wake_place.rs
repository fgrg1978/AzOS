// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Where a woken fair task goes. No scheduler state: the caller says what each CPU is doing.

/// What a CPU is doing now, best first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Look {
    /// Nothing runs or waits there.
    Idle,
    /// Fair tasks run or wait: the sum of their weights. A task that sleeps there does not count.
    Fair(u32),
    /// Real-time work runs or waits, or the CPU is closed to fair tasks.
    Band,
}

/// The CPU a woken fair task goes to: `prev`, where its cache is, when it is idle. Else the first idle CPU among those `near` it (its
/// last-level cache), looking on from `prev` so that no CPU is favoured by its number. Else the least loaded of the ones looked at,
/// `prev` on a tie.
///
/// At most `scan` CPUs are looked at, `prev` included, whatever `online` is: each look reads lines another CPU writes.
/// `None`: every one of them has real-time work, behind which a fair task could wait for good.
pub fn fair_wake(prev: usize, online: usize, scan: usize, near: impl Fn(usize) -> bool, mut look: impl FnMut(usize) -> Look) -> Option<usize> {
    if online == 0 || scan == 0 {
        return None;
    }
    let prev = prev % online;
    let mut best = (look(prev), prev);
    let others = (prev + 1..online).chain(0..prev).filter(|&c| near(c));
    for c in others.take(scan - 1) {
        if best.0 == Look::Idle {
            break;
        }
        let l = look(c);
        if l < best.0 {
            best = (l, c);
        }
    }
    (best.0 != Look::Band).then_some(best.1)
}
