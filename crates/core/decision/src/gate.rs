// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Boot DMA gate records: a PCI function kept off the bus.
use crate::{record, Rule, Verdict};

/// What the boot did with a function's DMA: bus master cleared before the drivers bind or after they settled, IOMMU Block, or
/// left mastering with nothing to confine it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum DmaGate {
    MasterBefore = 0,
    MasterAfter = 1,
    Block = 2,
    Unconfined = 3,
    /// Left unconfined by a signed `[device_allow.NAME]` row where the boot would have blocked it.
    Allowed = 4,
}

/// Record what `gate` did with the function `rid` (`bus << 8 | dev << 3 | fn`): refused its DMA, or let it through. `why` and `standing` as the `dma-gate` row numbers them.
/// Canary `dma-gate-unrecorded-canary`: the gate leaves no record.
pub fn record_dma_gate(rid: u32, gate: DmaGate, why: u8, standing: u8) {
    if cfg!(feature = "dma-gate-unrecorded-canary") {
        return;
    }
    let verdict = if matches!(gate, DmaGate::Unconfined | DmaGate::Allowed) { Verdict::Admit } else { Verdict::Refuse };
    record(Rule::DmaGate, verdict, rid, [gate as u64, u64::from(why), u64::from(standing)]);
}
