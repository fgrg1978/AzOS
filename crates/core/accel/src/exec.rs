// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! One job from slot to completion, the same for every backend.

use crate::backend::Backend;
use crate::job::{code, Completion, Job, JobError};
use crate::ledger::Slice;

/// Serve one popped slot. A past deadline or a worst case the slice cannot hold is refused before the device is touched.
/// A job that ran longer than it declared is a timeout: the device is reset, its outcome is not trusted, and the
/// Domain's slice is charged the time it really took. A job declaring no worst case is refused. `now_ns` is monotonic.
pub fn serve_one<B: Backend>(
    backend: &mut B,
    slice: &mut Slice,
    max_dim: u32,
    arena: &mut [u8],
    slot: &[u64; crate::SLOT_WORDS],
    mut now_ns: impl FnMut() -> u64,
) -> Completion {
    let fail = |tag, e: JobError| Completion { tag, code: e.code(), latency_us: 0, charged_us: 0 };
    let Some(job) = Job::from_slot(slot) else { return fail(slot[0], JobError::BadArgument) };
    let ext = match job.check(arena.len() as u64, max_dim) {
        Ok(e) if backend.supports(job.op) => e,
        Ok(_) => return fail(job.tag, JobError::Unsupported),
        Err(e) => return fail(job.tag, e),
    };
    let start = now_ns();
    if job.deadline_ns != 0 && start >= job.deadline_ns {
        return fail(job.tag, JobError::Refused);
    }
    let Ok(charged) = slice.charge(start, job.wcet_us) else { return fail(job.tag, JobError::Refused) };
    let result = backend.run(&job, ext, arena);
    let used_us = (now_ns().saturating_sub(start) / 1000).min(u32::MAX as u64) as u32;
    let over = used_us > job.wcet_us;
    let outcome = match result {
        _ if over => {
            backend.reset();
            code::TIMEOUT
        }
        Ok(()) => code::OK,
        Err(e) => {
            backend.reset();
            e.code()
        }
    };
    match used_us.checked_sub(charged) {
        Some(extra) => slice.overcharge(extra),
        None => slice.refund(charged - used_us),
    }
    Completion { tag: job.tag, code: outcome, latency_us: used_us, charged_us: used_us }
}
