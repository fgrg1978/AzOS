// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! aarch64-only extras with no counterpart on the other ISAs.

pub mod board_map;
#[cfg(any(feature = "boot-selftests", feature = "hyp-monitor", feature = "hyp-cost-probe"))]
pub mod boot_checks;
pub mod callee_saved;
pub mod hv;
pub mod mitigations;
pub mod qos;
pub mod sha2_ce;
pub mod tlbi_range;
pub mod wfxt;
