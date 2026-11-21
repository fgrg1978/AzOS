// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! PLIC, the AIA pair (APLIC for wired sources, IMSIC for MSIs), and the
//! timer comparator (`clint`). Which of PLIC and AIA boots is
//! `azos_irq::irqchip`'s decision from the device tree.

pub mod aplic;
pub mod clint;
pub mod imsic;
pub mod plic;
/// Each CPU's PLIC supervisor context (pure; host-tested).
pub mod plic_map;

/// The hardware hart id (`mhartid`) of logical CPU `cpu`: how the AIA names a
/// hart (the APLIC target's hart index, the IMSIC file index). The kernel's
/// `hart` arguments are logical ids (`tp`); `azos_percpu` holds the map the
/// boot built from the device tree. A CPU the map lacks (nothing installed
/// yet) keeps its logical id.
pub(crate) fn hw_hart(cpu: u32) -> u32 {
    azos_percpu::hw_id(cpu as usize).map_or(cpu, |h| h as u32)
}
