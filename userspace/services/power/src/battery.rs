// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Charge starts at the load-corrected voltage, then moves by what the power monitor counts: down under load, up while the pack charges.
//! Voltage moves the estimate only after `REST_SAMPLES` readings under `REST_MA`, either way.

use azos_devif::powermon::Record;

/// Series cells in the 2S3P pack. Pack voltage is split by this to reach the per-cell curve.
pub const CELLS: u32 = 2;
/// Nominal pack capacity, mAh.
pub const NOMINAL_MAH: i64 = 3_600;
/// Pack resistance, milliohms. Estimated.
pub const R_INT_MOHM: i64 = 100;
/// Below this many milliamps, a sample counts as rest.
pub const REST_MA: u32 = 50;
/// Rest samples in a row before voltage is allowed to move the estimate.
pub const REST_SAMPLES: u32 = 5;
/// Each rested sample closes 1/`REST_PULL` of the gap to the voltage reading.
pub const REST_PULL: i32 = 8;

/// The oldest a reading may be. The monitor samples ten times a second, so one this old comes from a monitor that stopped.
pub const MAX_AGE_NS: u64 = 1_000_000_000;

/// Generic Li-ion open-circuit curve. Cell millivolts map to charge in tenths of a percent.
const OCV: [(u32, i32); 11] = [
    (3_000, 0),
    (3_300, 50),
    (3_500, 100),
    (3_600, 200),
    (3_700, 400),
    (3_800, 550),
    (3_900, 700),
    (4_000, 820),
    (4_100, 920),
    (4_150, 970),
    (4_200, 1_000),
];

/// Resting cell voltage, turned into charge in tenths of a percent.
pub const fn ocv_tenths(cell_mv: u32) -> i32 {
    if cell_mv <= OCV[0].0 {
        return 0;
    }
    let mut i = 1;
    while i < OCV.len() {
        let (v1, c1) = OCV[i];
        if cell_mv <= v1 {
            let (v0, c0) = OCV[i - 1];
            return c0 + ((cell_mv - v0) as i32 * (c1 - c0)) / (v1 - v0) as i32;
        }
        i += 1;
    }
    1_000
}

/// Tenths of a percent from pack voltage, after taking the resistive drop back out: a load pulls the voltage down, a charger
/// pushes it up.
pub fn pack_tenths(voltage_mv: u32, current_ma: i32) -> i32 {
    let rest_mv = voltage_mv as i64 + current_ma as i64 * R_INT_MOHM / 1_000;
    ocv_tenths(u32::try_from(rest_mv.max(0)).unwrap_or(u32::MAX) / CELLS)
}

/// The charge the monitor's count is measured from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Anchor {
    tenths: i32,
    charge_mah: i32,
    epoch: u32,
    /// Charge flowed that the count missed: the estimate is too high until the voltage at rest replaces it.
    undercounted: bool,
}

impl Anchor {
    /// Charge now, tenths of a percent, not held to the pack's range. The whole count since the anchor is divided once:
    /// a tenth is more than one mAh, so dividing each step would lose every small one.
    fn tenths_at(&self, charge_mah: i32) -> i32 {
        let drawn = charge_mah as i64 - self.charge_mah as i64;
        (self.tenths as i64 - drawn * 1_000 / NOMINAL_MAH).clamp(i32::MIN as i64, i32::MAX as i64) as i32
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Estimator {
    /// `None` until the first sample lands.
    anchor: Option<Anchor>,
    rest: u32,
}

impl Estimator {
    pub const fn new() -> Self {
        Estimator { anchor: None, rest: 0 }
    }

    /// Fold in one sample. Charge now, percent, held to 0..=100. A sample over the monitor's range counts what its count
    /// says, the least that was drawn, and the next rest takes the voltage whole instead of a step towards it.
    pub fn update(&mut self, s: Record) -> u8 {
        let by_voltage = pack_tenths(s.voltage_mv, s.current_ma);
        let mut a = match self.anchor {
            Some(a) if a.epoch == s.epoch => a,
            // No estimate yet, or the monitor began another count: take the corrected voltage.
            _ => {
                self.rest = 0;
                Anchor { tenths: by_voltage, charge_mah: s.charge_mah, epoch: s.epoch, undercounted: false }
            }
        };
        a.undercounted |= s.overrange;
        let mut soc = a.tenths_at(s.charge_mah);
        if !s.overrange && s.current_ma.unsigned_abs() < REST_MA {
            self.rest = self.rest.saturating_add(1);
            if self.rest >= REST_SAMPLES {
                let pull = (by_voltage - soc) / if a.undercounted { 1 } else { REST_PULL };
                a.undercounted = false;
                a.tenths += pull;
                soc += pull;
            }
        } else {
            self.rest = 0;
        }
        // Past either end the count goes on from the end, so an hour on a full charger does not hide the next discharge.
        let held = soc.clamp(0, 1_000);
        if held != soc {
            a = Anchor { tenths: held, charge_mah: s.charge_mah, ..a };
        }
        self.anchor = Some(a);
        pct(held)
    }
}

fn pct(tenths: i32) -> u8 {
    ((tenths + 5) / 10).clamp(0, 100) as u8
}
