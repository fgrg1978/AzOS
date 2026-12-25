// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The signed topology supplies the thresholds. A row is entered at or below `battery_pct` and dropped above `clear_pct`.
//! The gap between them keeps the level from flapping when charge jitters on one edge.

use azos_power::*;

use super::battery::Estimator;
use azos_devif::powermon::Record;

pub const MAX_ROWS: usize = POLICY_DEGRADE_ROWS_MAX;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Row {
    /// Level this row enters: 1 cautious, 2 slow, 3 contained.
    pub level: u8,
    /// Charge, in percent, at or below which the row is entered.
    pub battery_pct: u8,
    /// Charge, in percent, above which the row is left.
    pub clear_pct: u8,
}

impl Row {
    pub const fn of(w: u64) -> Row {
        Row { level: w as u8, battery_pct: (w >> 8) as u8, clear_pct: (w >> 16) as u8 }
    }
}

/// Topology rows, kept in file order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rows {
    rows: [Row; MAX_ROWS],
    n: usize,
}

impl Rows {
    /// Empty. The machine declared no battery, so nothing degrades.
    pub const NONE: Rows = Rows { rows: [Row { level: 0, battery_pct: 0, clear_pct: 0 }; MAX_ROWS], n: 0 };

    /// Keep at most [`MAX_ROWS`] rows. Anything past that is dropped.
    pub fn new(rows: &[Row]) -> Rows {
        let mut r = Rows::NONE;
        for (slot, row) in r.rows.iter_mut().zip(rows) {
            *slot = *row;
            r.n += 1;
        }
        r
    }

    pub fn rows(&self) -> &[Row] {
        &self.rows[..self.n]
    }

    /// Rows the kernel is holding. `None` when a read fails.
    pub fn load<P: PowerPolicy + ?Sized>(p: &P) -> Option<Rows> {
        let head = p.state(POLICY_STATE_BATTERY as u32);
        if head == WORD_ERR {
            return None;
        }
        let n = ((head >> 24 & 0xFF) as usize).min(MAX_ROWS);
        let mut rows = [Row { level: 0, battery_pct: 0, clear_pct: 0 }; MAX_ROWS];
        for (i, slot) in rows.iter_mut().enumerate().take(n) {
            match p.state(policy_sel(POLICY_SEL_BATTERY_ROW, i as u32, 0)) {
                WORD_ERR => return None,
                w => *slot = Row::of(w),
            }
        }
        Some(Rows::new(&rows[..n]))
    }
}

/// Kernel reserve, percent (`ENERGY_BATTERY_RESERVE_PCT`). `None` when the read fails.
/// At or below this, clocks stay on the lowest legal OPP.
pub fn reserve_pct<P: PowerPolicy + ?Sized>(p: &P) -> Option<u8> {
    match p.state(POLICY_STATE_BATTERY as u32) {
        WORD_ERR => None,
        w => Some((w >> 40) as u8),
    }
}

/// Strictest row that is entered or still held. 0 when none applies.
/// A held row lasts only while charge is at or below `clear_pct`, and its level stays within `current`.
pub fn select(rows: &Rows, soc_pct: u8, current: u8) -> u8 {
    rows.rows()
        .iter()
        .filter(|r| {
            soc_pct <= r.battery_pct
                || (r.level <= current && soc_pct <= r.clear_pct && !cfg!(feature = "pw-degrade-canary"))
        })
        .map(|r| r.level)
        .max()
        .unwrap_or(0)
}

/// What to report with no reading to believe, once the kernel finds the last report too old: the charge it still has (0 if
/// there never was one) at the strictest row. Said once: the silence after it keeps the kernel's reserve hold.
fn blind<P: PowerPolicy + ?Sized>(p: &P, rows: &Rows, level: u8) -> Option<(u8, u8)> {
    let strictest = rows.rows().iter().map(|r| r.level).max()?;
    let w = p.state(POLICY_STATE_BATTERY as u32);
    if level == strictest || w == WORD_ERR || (w >> 32) & 1 == 0 {
        return None;
    }
    let last = w as u8;
    Some((if u32::from(last) == POLICY_SOC_UNKNOWN { 0 } else { last }, strictest))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Watch {
    pub level: u8,
    /// Estimated charge, percent. `None` when this pass had no sample.
    pub soc: Option<u8>,
    /// What the kernel said about the report. `None` when nothing was sent.
    pub verdict: Option<Verdict>,
}

/// `level` stays put when there are no rows or the kernel rejects the report. With no sample it waits for the kernel's own
/// limit on a report's age (Kconfig `ENERGY_BATTERY_REPORT_TIMEOUT_MS`), then goes to the strictest row.
pub fn watch<P: PowerPolicy + ?Sized>(
    p: &mut P,
    rows: &Rows,
    est: &mut Estimator,
    level: u8,
    sample: Option<Record>,
) -> Watch {
    let decided = match sample {
        _ if rows.rows().is_empty() => None,
        Some(s) => {
            let soc = est.update(s);
            Some((soc, select(rows, soc, level)))
        }
        None => blind(p, rows, level),
    };
    let Some((soc, next)) = decided else {
        return Watch { level, soc: None, verdict: None };
    };
    let verdict = Verdict::of(p.report_battery(soc as u32, next as u32));
    let level = if verdict == Verdict::Applied { next } else { level };
    Watch { level, soc: Some(soc), verdict: Some(verdict) }
}
