// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! `Power` policy ops. A value under a hard floor is refused and recorded as a `POLICY_REFUSED_*` code.

pub const POWER_OP_POLICY_GOVERNOR: u64 = 6;
pub const POWER_OP_POLICY_OPP_RANGE: u64 = 7;
pub const POWER_OP_POLICY_HEADROOM: u64 = 8;
pub const POWER_OP_POLICY_RATE_LIMIT: u64 = 9;
/// 0 = `wfi` only.
pub const POWER_OP_POLICY_IDLE_DEPTH: u64 = 10;
pub const POWER_OP_POLICY_STATE: u64 = 11;
pub const POWER_OP_POLICY_STATS: u64 = 12;
pub const POWER_OP_POLICY_POWER_CAP: u64 = 13;
pub const POWER_OP_POLICY_PARK: u64 = 14;
pub const POWER_OP_POLICY_QOS_DOMAINS: u64 = 15;
pub const POWER_OP_POLICY_BATTERY: u64 = 16;

pub const POLICY_GOV_FIXED: u64 = 0;
/// 1 is bare schedutil and is always refused. It cannot honour the real-time floor.
pub const POLICY_GOV_DEADLINE_FLOOR: u64 = 2;

pub const POLICY_REFUSED_NO_MODEL: u32 = 1;
pub const POLICY_REFUSED_GOVERNOR: u32 = 2;
pub const POLICY_REFUSED_DOMAIN: u32 = 3;
pub const POLICY_REFUSED_RANGE: u32 = 4;
/// Below the domain's WCET reference frequency. The safety path is never throttled.
pub const POLICY_REFUSED_SAFETY_FLOOR: u32 = 5;
pub const POLICY_REFUSED_DEADLINE_FLOOR: u32 = 6;
pub const POLICY_REFUSED_HEADROOM: u32 = 7;
pub const POLICY_REFUSED_RATE_LIMIT: u32 = 8;
pub const POLICY_REFUSED_IDLE_DEPTH: u32 = 9;
/// CPU 0 (the watchdog), a CPU outside the model, or the last unparked CPU of its domain.
pub const POLICY_REFUSED_PARK: u32 = 10;
pub const POLICY_REFUSED_QOS: u32 = 11;
pub const POLICY_REFUSED_BATTERY: u32 = 12;
pub const POLICY_REFUSED_COUNT: usize = 13;

pub const POLICY_HEADROOM_MIN_PCT: u32 = 10;
pub const POLICY_HEADROOM_MAX_PCT: u32 = 100;
pub const POLICY_RATE_LIMIT_MIN_US: u32 = 1_000;
pub const POLICY_RATE_LIMIT_MAX_US: u32 = 1_000_000;

pub const POLICY_STATE_MODE: u64 = 0;
pub const POLICY_STATE_GOVERNOR: u64 = 1;
pub const POLICY_STATE_DOMAINS: u64 = 2;
pub const POLICY_STATE_HEADROOM: u64 = 3;
pub const POLICY_STATE_RATE_LIMIT: u64 = 4;
pub const POLICY_STATE_IDLE_DEPTH: u64 = 5;
pub const POLICY_STATE_PARKED: u64 = 6;
/// `soc_pct | level << 8 | reserve_held << 16 | rows << 24 | stale << 32 | reserve_pct << 40`. `soc_pct` is 255 until a report.
pub const POLICY_STATE_BATTERY: u64 = 7;
pub const POLICY_STATE_BATTERY_ROW_BASE: u64 = 0x80;
pub const POLICY_STATE_QOS_BASE: u64 = 0xC0;
pub const POLICY_STATE_POWER_CAP_BASE: u64 = 0xE0;
pub const POLICY_STATE_CPUS_BASE: u64 = 0xF0;
/// `+ d * 16 + i` is OPP `i` of domain `d`: `power_mw | capacity << 32` (1024 = fastest CPU at its fastest OPP).
pub const POLICY_STATE_OPP_BASE: u64 = 0x200;
pub const POLICY_STATE_OPP_STRIDE: u64 = 16;
/// `+ d` is domain `d`: `n_opps | cur_opp << 8 | min << 16 | max << 24 | safety_floor << 32 | n_idle << 40`. `cur_opp` 255 before the first decision, `max` 255 for no cap.
pub const POLICY_STATE_DOMAIN_BASE: u64 = 0x100;
pub const POLICY_IDLE_UNLIMITED: u32 = 255;

pub const POLICY_STATS_EVALS: u64 = 0;
pub const POLICY_STATS_CHANGES: u64 = 1;
pub const POLICY_STATS_APPLIED: u64 = 2;
pub const POLICY_STATS_REFUSED: u64 = 3;
pub const POLICY_STATS_FLOOR_WINS: u64 = 4;
pub const POLICY_STATS_DEGRADES: u64 = 5;
pub const POLICY_STATS_RESERVE_ENTRIES: u64 = 6;
pub const POLICY_STATS_STALE_ENTRIES: u64 = 7;
pub const POLICY_STATS_OPP_REACHED: u64 = 8;
pub const POLICY_STATS_OPP_CAPPED: u64 = 9;
pub const POLICY_STATS_OPP_UNAPPLIED: u64 = 10;
/// Choices no apply step answered by the deadline, on a domain the board can move. Must stay 0.
pub const POLICY_STATS_OPP_OVERDUE: u64 = 11;
/// `+ i` is the `i`-th most recent refusal: `op << 56 | reason << 48 | seq << 32 | arg`.
pub const POLICY_STATS_LOG_BASE: u64 = 0x10;
pub const POLICY_STATS_BY_REASON_BASE: u64 = 0x20;
pub const POLICY_STATS_LOG_HI_BASE: u64 = 0x40;

pub const POLICY_SOC_UNKNOWN: u32 = 255;
pub const POLICY_DEGRADE_ROWS_MAX: usize = 3;

pub const POWER_SCHED_HZ_MIN: u64 = 10;
pub const POWER_SCHED_HZ_MAX: u64 = 10_000;
