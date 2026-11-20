// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

/// The task on this CPU, read where the scheduler keeps it. The implementer (`azos_sched::Current`) has no value, so a crate below the scheduler takes it as a type parameter and the read is inlined.
pub trait CurrentTask {
    /// Its TID; 0 when no task runs here.
    fn tid() -> u32;
}
