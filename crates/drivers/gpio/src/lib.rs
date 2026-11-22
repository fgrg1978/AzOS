// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Pin controller, and the `Driver` that registers it.

#![no_std]

pub mod gpio;

/// Controllers the `Gpio` interface serves, by controller number.
pub mod chips;

pub(crate) use azos_drv_base::instances;

/// Second controller for development kernels (Kconfig `GPIO_SOFT_EXPANDER`).
#[cfg(feature = "soft-expander")]
pub mod expander;

/// Which samples of the kill-switch line count as a new press.
///
/// Pure logic, so the host suite includes this file with `#[path]`.
pub mod debounce;

/// JH7110 sys pin-controller interrupt block. Kernel wiring is `gpio`'s
/// `mmio` module. Host tests include the file with `#[path]`.
#[cfg(feature = "starfive")]
pub mod gpio_jh7110_irq;

/// Pins a kernel service reserves (fan supply, tachometer). `Gpio` ops skip them.
pub mod claim;

/// Pins the kernel stop holds. Every `gpio` backend shares this.
pub mod hold;

/// K1 register block. `gpio`'s `k1` module is the kernel side. The host
/// suite pulls the file in through `#[path]`.
#[cfg(feature = "spacemit")]
pub mod gpio_k1;
