// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The interrupt controller contract: what the kernel does to an external
//! line, whichever controller this build drives, and the table of ring-3
//! lines that reaches the controller only through it.
//!
//! One zero-sized implementer per ISA, chosen by the target ([`CHIP`],
//! `chip`): the PLIC or the APLIC+IMSIC pair on riscv64 (the AIA branch is the
//! boot's device-tree choice, kept inside the chip), the GIC (v3, v2 or the
//! BCM2836 pair) on aarch64, the IOAPIC and LAPIC on x86_64, and the recording
//! [`fake`] on a host build. The register code is the ISA crates'
//! (`azos_arch::irq`); what sits here above it is the selection a boot makes
//! from the device tree (`irqchip`: PLIC or AIA; `gic`: GICv3 or GICv2), MSI
//! identities waiting for a hart (`msi_pending`) and ring-3 ownership of the
//! lines (`user_irq`). It all depends on the arch crates and the Kconfig
//! constants alone, so the crate sits below the scheduler and IPC, and both
//! call [`CHIP`] directly. The line table and IPC are written generic over
//! `C: IrqChip` so a host suite hands them a fake; the kernel passes `&CHIP`,
//! and every implementer's method is `#[inline]` over the register code, so a
//! call through the contract is the call it replaces.
//!
//! [`IrqChip`] is frozen at these eight line methods. Message-signalled
//! vectors and trigger configuration are not lines: they are [`MsiDomain`]'s.
//!
//! Invariants every implementer keeps:
//! * a line is claimed and completed on the CPU that took it, in the order
//!   claim, handler, complete;
//! * a ring-3 line is delivered mask-until-ACK: the entry masks it before it
//!   completes it, and only the owner's ACK (or the budget's replenishment)
//!   unmasks it;
//! * [`IrqChip::release_user`] masks before it forgets the ownership, so a
//!   CPU that still sees the line owned masks it again (harmless) and one
//!   that sees it unowned finds it masked.

#![no_std]
#![forbid(unsafe_code)]

/// The controller of the external lines.
pub trait IrqChip: Sync {
    /// The line this CPU was interrupted for, claimed; `None` when nothing is
    /// pending (a spurious entry). The caller completes what it claimed.
    fn claim(&self, cpu: u32) -> Option<u32>;
    /// Finish `line` on the CPU that claimed it.
    fn complete(&self, cpu: u32, line: u32);
    /// Stop `line` from being signalled until [`unmask`](Self::unmask); a
    /// pending edge is latched, not lost.
    fn mask(&self, line: u32);
    /// Deliver `line` again; a level line still asserted is taken at once.
    fn unmask(&self, line: u32);
    /// May ring 3 take `line`: a line this controller has that the kernel
    /// does not drive itself.
    fn bindable(&self, line: u32) -> bool;
    /// Does ring 3 hold `line` (the entry then delivers it mask-until-ACK)?
    fn owned(&self, line: u32) -> bool;
    /// Take `line` for ring 3, routed to `cpu` with the trigger the firmware
    /// gave, and enable it. The CPU it went to, which a controller may choose
    /// otherwise (riscv64: a hart without external interrupts falls back to
    /// the boot hart); `None` when the controller cannot deliver the line, and
    /// then nothing is left owned.
    fn route_user(&self, line: u32, cpu: u32) -> Option<u32>;
    /// Hand a ring-3 line back: masked, then no longer owned. A line ring 3
    /// does not hold is left alone.
    fn release_user(&self, line: u32);
}

/// A block of message-signalled vectors (x86_64: LAPIC vectors; riscv64 with
/// AIA: IMSIC identities; aarch64: ITS event ids), `first..first + count`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MsiRange {
    pub first: u32,
    pub count: u32,
}

/// The message-signalled half of a controller: vectors a device raises by
/// writing a message, which no line carries and no [`IrqChip`] masks.
/// Specified here; the implementers (the LAPIC, the IMSIC, the ITS) and the
/// move of today's boot-installed MSI ops (`lines::MsiOps`) onto it are the
/// follow-up.
///
/// Invariants: a vector is handed out once until it is freed; a vector freed
/// while a device may still hold its message is never handed to anyone else
/// (the caller keeps it for the slot that took it, `irq_bind`'s keep).
pub trait MsiDomain: Sync {
    /// `n` consecutive vectors, `None` when the domain has none left (or no
    /// message-signalled interrupts at all).
    fn alloc(&self, n: u32) -> Option<MsiRange>;
    /// The address a device writes a vector's message to so that it is
    /// raised on `cpu`; `None` when `cpu` cannot take this domain's vectors.
    fn target(&self, cpu: u32) -> Option<u64>;
    /// Give back vectors [`alloc`](Self::alloc) handed out.
    fn free(&self, range: MsiRange);
}

pub mod lines;

#[cfg(not(target_os = "none"))]
pub mod fake;

pub mod chip;
pub use chip::{Chip, CHIP};

// arch-only: PLIC or AIA is a RISC-V device-tree decision; x86_64 has one
// controller and no selection to make.
#[cfg(target_arch = "riscv64")]
pub mod irqchip;

/// MSI identities requested for a hart that is not up yet. Pure, so it builds
/// everywhere (host tests); `irqchip` is its user.
pub mod msi_pending;

/// GICv3 or GICv2: what an aarch64 device-tree node names. Pure, so it builds
/// everywhere (host tests).
pub mod gic;

/// Ring-3 ownership of external interrupt lines (mask-until-ACK). The bitmaps
/// build everywhere (host tests); the controller half is per ISA.
pub mod user_irq;
