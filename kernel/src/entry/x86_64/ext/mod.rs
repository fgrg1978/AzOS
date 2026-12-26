// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
pub(crate) mod acpi_service;
#[cfg(feature = "pci")]
pub(crate) mod apic_route;
pub(crate) mod cpu_init;
pub(crate) mod hybrid;
pub(crate) mod hv;
pub(crate) mod mca;
pub(crate) mod power_key;
pub(crate) mod pv;
pub(crate) mod shstk;
pub(crate) mod ucode;
#[cfg(all(any(feature = "energy", feature = "thermal"), not(feature = "thermal-watch-smoke")))]
pub(crate) mod thermal_hw;
#[cfg(feature = "x86-limine")]
pub(crate) mod limine;
pub(crate) mod tsc_watchdog;
