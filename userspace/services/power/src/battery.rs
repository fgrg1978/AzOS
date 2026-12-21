// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Charge starts at the load-corrected voltage, then drops by what the INA219 has counted out.
//! The current sample has no sign. Voltage may raise the estimate only after `REST_SAMPLES` readings under `REST_MA`.

/// Series cells in the 2S3P pack. Pack voltage is split by this to reach the per-cell curve.
pub const CELLS: u32 = 2;
/// Nominal pack capacity, mAh. Same number as `azos_ina219::chip::BATTERY_NOMINAL_MAH`.
pub const NOMINAL_MAH: u32 = 3_600;
/// Pack resistance, milliohms. Estimated.
pub const R_INT_MOHM: u32 = 100;
/// Below this many milliamps, a sample counts as rest.
pub const REST_MA: u32 = 50;
/// Rest samples in a row before voltage is allowed to move the estimate.
pub const REST_SAMPLES: u32 = 5;
/// Each rested sample closes 1/`REST_PULL` of the gap to the voltage reading.
pub const REST_PULL: i32 = 8;
/// Length of the monitor's `SENSOR_TYPE_POWER` record, in bytes.
pub const RECORD_BYTES: usize = 12;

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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sample {
    /// Pack voltage, millivolts.
    pub voltage_mv: u32,
    /// Current magnitude, milliamps. The wire format has no charge or discharge sign.
    pub current_ma: u32,
    /// Charge drawn since the monitor started, mAh. It grows until the counter rolls back.
    pub mah_used: u32,
}

impl Sample {
    /// Little-endian `SENSOR_TYPE_POWER` body: voltage mV (`u16`), current mA (`u16`), cumulative draw mAh (`u32`).
    pub fn parse(rec: &[u8]) -> Option<Sample> {
        if rec.len() < 8 {
            return None;
        }
        Some(Sample {
            voltage_mv: u16::from_le_bytes([rec[0], rec[1]]) as u32,
            current_ma: u16::from_le_bytes([rec[2], rec[3]]) as u32,
            mah_used: u32::from_le_bytes([rec[4], rec[5], rec[6], rec[7]]),
        })
    }
}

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

/// Tenths of a percent from pack voltage, after adding the resistive drop back in.
pub const fn pack_tenths(voltage_mv: u32, current_ma: u32) -> i32 {
    let drop_mv = current_ma * R_INT_MOHM / 1_000;
    ocv_tenths((voltage_mv + drop_mv) / CELLS)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Estimator {
    /// Tenths of a percent. `None` until the first sample lands.
    soc: Option<i32>,
    last_mah: u32,
    rest: u32,
}

impl Estimator {
    pub const fn new() -> Self {
        Estimator { soc: None, last_mah: 0, rest: 0 }
    }

    /// Fold in one sample. Charge now, percent, held to 0..=100.
    pub fn update(&mut self, s: Sample) -> u8 {
        let anchor = pack_tenths(s.voltage_mv, s.current_ma);
        let mut soc = match self.soc {
            // No estimate yet, or the mAh counter went backwards: take the corrected voltage.
            None => anchor,
            Some(_) if s.mah_used < self.last_mah => {
                self.rest = 0;
                anchor
            }
            Some(soc) => {
                let drawn = (s.mah_used - self.last_mah) as i64 * 1_000 / NOMINAL_MAH as i64;
                (soc as i64 - drawn).max(0) as i32
            }
        };
        self.last_mah = s.mah_used;
        if s.current_ma < REST_MA {
            self.rest = self.rest.saturating_add(1);
            if self.rest >= REST_SAMPLES {
                soc += (anchor - soc) / REST_PULL;
            }
        } else {
            self.rest = 0;
        }
        let soc = soc.clamp(0, 1_000);
        self.soc = Some(soc);
        pct(soc)
    }
}

fn pct(tenths: i32) -> u8 {
    ((tenths + 5) / 10).clamp(0, 100) as u8
}
