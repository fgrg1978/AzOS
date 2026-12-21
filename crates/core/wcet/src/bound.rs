// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

pub(super) fn exceeded(elapsed: u64, cycles_per_us: u64, bound_us: u64) -> bool {
    elapsed > bound_us.saturating_mul(cycles_per_us)
}
