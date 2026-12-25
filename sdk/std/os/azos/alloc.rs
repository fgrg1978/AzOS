// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What a long-running program tells the system allocator (`azos_stdrt::alloc`).

/// `probe` says whether the program is short of memory now. The allocator asks it where it is about to take memory from
/// the system, with its lock held: it must not allocate. True makes it reuse the chunks it holds in quarantine first.
pub fn watch_pressure(probe: fn() -> bool) {
    azos_stdrt::alloc::watch_pressure(probe);
}
