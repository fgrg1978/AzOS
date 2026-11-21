// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What a device implements. A driver is generic over its backend, so a job
//! reaches the device through static dispatch.

use crate::class::Class;
use crate::job::{Extent, Job, JobError};

/// One accelerator device.
pub trait Backend {
    /// The id the admission record names it by (`class::backend_id`).
    const ID: u32;
    const CLASS: Class;

    /// Device memory this backend can hold in reservations, bytes.
    fn memory_bytes(&self) -> u64;

    /// Whether the device runs `op`.
    fn supports(&self, op: u32) -> bool;

    /// Run a job whose offsets [`Job::check`] accepted against `arena`; `ext`
    /// is its extent. The backend reads and writes only inside it.
    fn run(&mut self, job: &Job, ext: Extent, arena: &mut [u8]) -> Result<(), JobError>;

    /// Return the device to a state with no job in it, after a job overran its
    /// time or failed.
    fn reset(&mut self);
}
