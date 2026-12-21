// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A failed read is never a pressure. The estimate stays where the last real reading put it, and the reference is a real reading, never a standard atmosphere: a substituted 101 325 Pa made the altitude jump to sea level on every barometer fault.

#[derive(Clone, Copy)]
pub struct BaroAltitude {
    ref_pa: Option<u32>,
    alt_cm: i32,
}

impl BaroAltitude {
    pub const fn new() -> Self {
        BaroAltitude { ref_pa: None, alt_cm: 0 }
    }

    pub fn set_reference(&mut self, pa: u32) {
        self.ref_pa = Some(pa);
    }

    pub fn update(&mut self, pa: Option<u32>) -> i32 {
        if let Some(pa) = pa {
            let reference = *self.ref_pa.get_or_insert(pa);
            // Linear approximation near sea level: 8.3 cm per Pa.
            self.alt_cm = (reference as i32 - pa as i32) * 83 / 10;
        }
        self.alt_cm
    }
}
