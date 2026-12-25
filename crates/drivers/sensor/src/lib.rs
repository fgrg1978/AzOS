// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

#![no_std]
#![forbid(unsafe_code)]

pub mod rangefinder;

pub mod csi;

pub mod ads1115;

// `DRV_INA219_PLACEMENT` picks the ring-3 endpoint or the in-kernel host. The kernel API is the same either way.
pub mod ina219;

