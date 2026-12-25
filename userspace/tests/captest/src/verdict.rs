// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Judgements over a device's answer, with no call of their own (`tests/host/libsys-tests`, `verdict_tests`).

/// The word of a driver that has no sample yet.
pub const NO_SAMPLE: isize = -1;

/// Whether `rc` is a whole record of `len` bytes. `may_wait`: this stream has none before its first event or without
/// its part, and says so.
pub fn sampled(rc: isize, len: usize, may_wait: bool) -> bool {
    rc == len as isize || may_wait && rc == NO_SAMPLE
}
