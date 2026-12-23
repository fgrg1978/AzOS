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

/// One holder per vector. A device may still write the message after free, so a returned block is held until it is quiet.
pub trait MsiDomain: Sync {
    /// `n` consecutive vectors for the Domain `owner`, or `None` when the domain cannot spare them. `owner` is the Domain a
    /// confinement check will name; no domain reads it yet.
    fn alloc(&self, n: u32, owner: u32) -> Option<MsiRange>;
    /// Message address for `cpu`, or `None` if that CPU cannot receive this domain.
    fn target(&self, cpu: u32) -> Option<u64>;
    /// Only a range [`alloc`](Self::alloc) handed out, whole. `false` for any other. The caller has quieted the device first: its
    /// MSI disabled, the controller's table entry invalidated, nothing pending.
    fn free(&self, range: MsiRange) -> bool;
}

pub mod lines;

/// A legacy interrupt line shared by ring-3 drivers, told apart by the kernel through PCI 2.3 Interrupt Status.
pub mod intx;

/// Where the controller sends the lines of [`intx`].
pub mod shared;

#[cfg(not(target_os = "none"))]
pub mod fake;

pub mod chip;
pub use chip::{Chip, CHIP};

// arch-only: The RISC-V device tree selects PLIC or AIA.
#[cfg(target_arch = "riscv64")]
pub mod irqchip;

/// MSI identities asked of another hart's IMSIC file.
pub mod msi_pending;

/// The allocator of message identities each domain is built on.
pub mod msi_domain;

/// A prepared route held until its driver runs, given back once the source is quiet.
pub mod lease;

/// How many events a busy device waits for before it interrupts.
pub mod moderation;

/// The message vectors of a multi-queue device, each on its queue's CPU.
pub mod managed;

/// The interrupts of a CPU that stops or is back.
pub mod hotplug;

/// The descriptor of each hardware interrupt number, read without a lock.
pub mod desc;

/// The identities ring-3 MSI handlers hold, and their release behind the mailbox.
pub mod user_msi;

/// An inter-processor interrupt's interrupt-controller work on this CPU ([`IrqChip::ipi_work`]).
#[inline]
pub fn ipi_work() {
    CHIP.ipi_work();
}

/// GIC version the aarch64 device tree selected.
pub mod gic;

/// Ring-3 ownership of external lines, delivered mask-until-ACK.
pub mod user_irq;
