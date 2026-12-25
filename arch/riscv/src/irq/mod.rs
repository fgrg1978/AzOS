// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! PLIC, the AIA pair (APLIC, IMSIC), and the `clint` timer. `azos_irq::irqchip` picks from the device tree.

pub mod aplic;
pub mod clint;
pub mod imsic;
pub mod plic;
pub mod plic_map;

/// `mhartid` of logical CPU `cpu`. A CPU the map lacks keeps its logical id.
pub(crate) fn hw_hart(cpu: u32) -> u32 {
    azos_percpu::hw_id(cpu as usize).map_or(cpu, |h| h as u32)
}

/// The supervisor IMSIC file of logical CPU `cpu`.
pub fn imsic_file(cpu: u32) -> Option<imsic::File> {
    imsic::file_of_hart(hw_hart(cpu))
}
