// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

pub mod clk;
pub mod p1;

pub use clk::{K1Clk, APMU_COMPATIBLE, PLL_COMPATIBLE};
pub use p1::{P1Buck, P1_COMPATIBLE};
