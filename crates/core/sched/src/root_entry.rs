// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The root word a task enters user mode under, and how a CPU leaves the root of a task that ends. No hardware here: `tests/host/sched-wake-tests` runs this file.

/// `word` was read while the task could still be switched out. A rollover since then gave its space another ASID, and a CPU
/// that loads the old one holds translations no shootdown of the space names. So the last look is `install`'s, after `mask`
/// has turned interrupts off, and they stay off until the task is in user mode. Answers the word now loaded; 0 keeps the root.
pub fn settle(word: usize, mask: impl FnOnce(), install: impl FnOnce(usize) -> usize) -> usize {
    mask();
    if word == 0 { 0 } else { install(word) }
}

/// `to_kernel` takes this CPU off the root of the running task, which ends: it writes the CPU's root register and the root it
/// publishes. A task switched out in between goes on elsewhere and writes the second for the CPU it has left, which then
/// publishes a root it does not run, so a shootdown skips it. Hence one masked window around both.
pub fn leave<S>(mask: impl FnOnce() -> S, to_kernel: impl FnOnce(), unmask: impl FnOnce(S)) {
    let held = mask();
    to_kernel();
    unmask(held);
}
