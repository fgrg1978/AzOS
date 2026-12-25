// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! RISC-V-only extras with no counterpart on the other ISAs.

/// Physical Memory Protection: the policy table and the M-mode programming helpers.
pub mod pmp;

/// The H extension: G-stage tables, VS-mode entry/exit, `vs*` CSR state,
/// exit decode and interrupt injection.
pub mod hv;

/// The extensions the boot selected, probed again on each hart before it goes online.
pub mod commit;

/// Svnapot: 64 KiB NAPOT leaves, the encoders and the probe-gated switch
/// (Kconfig `RV_SVNAPOT`).
pub mod napot;

/// Ssqosid: the `srmcfg` resource-partition tag, its trap-safe probe and the
/// field widths (Kconfig `RV_SSQOSID`).
pub mod ssqosid;

/// IPIs and remote fences as messages to the interrupt files (Kconfig `RV_IPI_IMSIC`).
pub mod ipi;

/// Partition allocation (CBQRI capacity controllers, Kconfig `RV_CBQRI`) and
/// time protection, behind `Cpu::qos_controller` and `Cpu::time_protect`.
pub mod qos;

/// Which `e_flags` of a ring-3 image this machine runs.
pub mod user_isa;

/// `senvcfg`: which parts of the hart environment U-mode may use (cache-block
/// instructions, pointer masking), the trap-safe probe, and the per-hart
/// write (Kconfig `RV_SENVCFG`).
pub mod senvcfg;
