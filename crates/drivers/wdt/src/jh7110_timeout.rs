// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

pub(super) const fn program(timeout_ms: u32, clk_hz: u64) -> (u32, u32) {
    let ticks = (timeout_ms as u64).saturating_mul(clk_hz) / 1000;
    let count = if ticks > u32::MAX as u64 { u32::MAX } else { ticks as u32 };
    (count, (count as u64 * 1000 / clk_hz) as u32)
}
