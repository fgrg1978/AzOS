// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

pub mod clk;
pub mod iomux;
pub mod pll;
pub mod pmu;
pub mod rst;

pub use clk::{Jh7110Clk, SYSCRG_COMPATIBLE};
pub use pll::{Jh7110Pll, PLL_COMPATIBLE};
pub use iomux::{Jh7110Iomux, PadWords, AON_IOMUX_COMPATIBLE, SYS_IOMUX_COMPATIBLE};
pub use pmu::{Jh7110Pmu, PMU_COMPATIBLE};
pub use rst::Jh7110Reset;
