// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

/// The task running on this CPU, read where the scheduler keeps it, on this
/// CPU, with no call through a hook. The implementer is a type with no value
/// (`azos_sched::Current`), so a crate below the scheduler takes it as a type
/// parameter and the read is inlined at the call site.
pub trait CurrentTask {
    /// Its TID; 0 when no task runs here.
    fn tid() -> u32;
}
