// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

/// `foreign-fork` mode: how it went, one bit for each promise that did not hold, by [`FORK_PROMISES`].
pub const FORK_STEPS: i32 = 0x80;
/// The kernel is built without the foreign calls.
pub const FORK_NO_PERSONALITY: i32 = 10;
pub const FORK_PROMISES: [&[u8]; 5] = [
    b"fork: the parent's kept register survives the call",
    b"fork: the copy has the parent's kept register",
    b"fork: a port of the parent is stale in its copy",
    b"fork: an unmapped region of the parent is stale in its copy",
    b"fork: the parent's port still answers",
];
