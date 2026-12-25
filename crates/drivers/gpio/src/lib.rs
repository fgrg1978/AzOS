// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez

#![no_std]

pub mod gpio;

pub mod chips;

pub(crate) use azos_drv_base::instances;

#[cfg(feature = "soft-expander")]
pub mod expander;

pub mod debounce;

pub mod edges;

#[cfg(feature = "starfive")]
pub mod gpio_jh7110_irq;
#[cfg(feature = "starfive")]
pub mod gpio_jh7110_out;

/// Pins a kernel service reserves (fan supply, tachometer). `Gpio` ops skip them.
pub mod claim;

/// Pins the kernel stop holds. Every `gpio` backend shares this.
pub mod hold;

#[cfg(feature = "spacemit")]
pub mod gpio_k1;

#[cfg(feature = "pl061")]
pub mod pl061;
