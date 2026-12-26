// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What the `rt_time` row of a task's Domain answers to a real-time request. The answer is the same on every CPU, so a request is asked
//! for once, however many CPUs it is then tried on. All it needs comes through `super`: the host suite includes this file.

use super::*;

/// What each Domain has booked. A booking is kept and ended under [`ADMIT`].
pub(super) static SHARES: share::Shares<{ domain::DOMAINS_MAX }, MAX_TASKS> = share::Shares::new();

type Claim = share::Claim<'static, { domain::DOMAINS_MAX }, MAX_TASKS>;

/// A request its Domain's row has answered. It counts in the Domain's sum until it is dropped, or for as long as it is booked.
pub(super) struct Asked {
    /// The Domain whose row it is.
    key: domain::Key,
    claim: Claim,
    /// The task has a booking already: it is `Busy`, and its row was not asked.
    pub(super) was_booked: bool,
    /// Why the row holds the request.
    pub(super) held: Option<Refusal>,
}

impl Asked {
    /// Before admission takes a lock or masks anything: a refusal queues the gate's own receipt.
    pub(super) fn new(idx: usize, runtime_us: u64, period_us: u64, deadline_us: u64) -> Self {
        let key = task_domain(idx);
        let claim = SHARES.claim(key, rt_core::density_ppm(runtime_us, period_us, deadline_us).unwrap_or(0));
        // Read once: a task that has a booking is `Busy` and its row is not asked, also if the booking ends before the admission.
        let was_booked = booked_anywhere(idx);
        let held = if was_booked || idx >= MAX_TASKS {
            None
        } else {
            // After the claim: a booking that ends in between is counted twice and never missed.
            let owes = ADMIT.lock_irqsave().owes(key, now());
            held_by_row(tid_of(idx), runtime_us, period_us, deadline_us, claim.beside(), owes)
        };
        Self { key, claim, was_booked, held }
    }

    /// `idx` is in another Domain than the one whose row was asked: the request is not to be booked, on any CPU. Asked under [`ADMIT`]
    /// before the booking, so a change of Domain is either seen here or finds the booking ([`domain_changed`]).
    pub(super) fn has_moved(&self, idx: usize) -> bool {
        task_domain(idx) != self.key
    }

    /// `idx` is about to be booked with the request.
    pub(super) fn keep(&self, idx: usize) {
        self.claim.keep(idx);
    }
}

/// Task `idx`'s booking on `cpu` is over and leaves `debt`, in the row of the Domain it was booked for: a thread that exits has left it by
/// now. Under [`ADMIT`].
pub(super) fn owe(load: &mut Ledger<MAX_CPUS>, cpu: usize, idx: usize, debt: Debt, at: u64) {
    let key = SHARES.end(idx);
    if !CANARY_ENDED_OWES_NOTHING.load(Ordering::Relaxed) {
        load.leave(cpu, key, debt, at);
    }
}

/// Task `idx` is in the Domain `key` now, and its Domain word says so already: what it booked goes with it. The lock comes before the
/// look: an admission that read the word before the change has booked by then.
#[cfg(any(test, feature = "driver-swap"))]
pub fn domain_changed(idx: usize, key: domain::Key) {
    let _held = ADMIT.lock_irqsave();
    SHARES.follow(idx, key);
}
