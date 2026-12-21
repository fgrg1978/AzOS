// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A ring-3 line stays masked until its owning driver ACKs, or the budget is replenished.

#![no_std]
#![forbid(unsafe_code)]

pub use azos_irq_time_api::{IrqChip, IrqHost, Refusal, Share};

/// Message-signalled vectors, `first..first + count`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MsiRange {
    pub first: u32,
    pub count: u32,
}

/// One holder per vector. A device may still write the message after free, so the vector stays with the original slot.
pub trait MsiDomain: Sync {
    /// `n` consecutive vectors, or `None` when the domain cannot spare them.
    fn alloc(&self, n: u32) -> Option<MsiRange>;
    /// Message address for `cpu`, or `None` if that CPU cannot receive this domain.
    fn target(&self, cpu: u32) -> Option<u64>;
    /// Only a range [`alloc`](Self::alloc) handed out.
    fn free(&self, range: MsiRange);
}

pub mod lines;

#[cfg(not(target_os = "none"))]
pub mod fake;

pub mod chip;
pub use chip::{Chip, CHIP};

// arch-only: The RISC-V device tree selects PLIC or AIA.
#[cfg(target_arch = "riscv64")]
pub mod irqchip;

/// MSI identities requested for a hart that is not up yet.
pub mod msi_pending;

/// GIC version the aarch64 device tree selected.
pub mod gic;

/// Ring-3 ownership of external lines, delivered mask-until-ACK.
pub mod user_irq;
