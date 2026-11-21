// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! aarch64-only extras with no counterpart on the other ISAs.

/// The words the task switch keeps per task (pure, so a host suite pins them).
pub mod callee_saved;
/// Hypervisor: resident EL2 stub, stage-2 tables, vGICv3, virtual timer.
pub mod hv;
/// Speculation mitigations (`A64_MIT_*`): the probe, the verdicts, `PSTATE.SSBS`.
pub mod mitigations;
/// Partition allocation (MPAM, Kconfig `A64_MPAM`) and time protection
/// (FEAT_SPECRES), behind `Cpu::qos_controller` and `Cpu::time_protect`.
pub mod qos;
/// SHA-256 on the ARMv8 Cryptographic Extension.
pub mod sha2_ce;
/// FEAT_TLBIRANGE: the shootdown's range decomposition (pure) and its probe.
pub mod tlbi_range;
/// FEAT_WFxT: the probe's verdict and the WFET deadline (`spin.rs`).
pub mod wfxt;
