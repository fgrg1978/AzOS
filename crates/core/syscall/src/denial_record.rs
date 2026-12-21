// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The `cap-denial` decision record and the task it is booked against.

use crate::handlers::durable_bucket;

/// One `cap-denial` decision record of task `tid`: capability kind `kind_code`,
/// `reason` as `CapError::code` or one of the `DENIAL_*` words.
pub(crate) fn record_denial_decision(tid: u32, kind_code: u8, reason: u64) {
    azos_decision::record_keyed(
        azos_decision::Rule::CapDenial,
        azos_decision::Verdict::Deny,
        tid,
        durable_bucket(tid),
        [u64::from(kind_code), reason, 0],
    );
}

/// The task running on this CPU.
pub(crate) fn running_tid() -> u32 {
    azos_sched::current_task_tid()
}
