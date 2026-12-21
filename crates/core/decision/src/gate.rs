// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Boot DMA gate records: a PCI function kept off the bus.
use crate::{record, Rule, Verdict};

/// How [`record_dma_gate`] kept a function off the bus: bus master cleared before the drivers bind, after they settled, or IOMMU Block.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum DmaGate {
    MasterBefore = 0,
    MasterAfter = 1,
    Block = 2,
}

/// Record that the function `rid` (`bus << 8 | dev << 3 | fn`) was kept off the bus. `why` and `standing` as the `dma-gate` row numbers them.
/// Canary `dma-gate-unrecorded-canary`: the gate leaves no record.
pub fn record_dma_gate(rid: u32, gate: DmaGate, why: u8, standing: u8) {
    if cfg!(feature = "dma-gate-unrecorded-canary") {
        return;
    }
    record(Rule::DmaGate, Verdict::Refuse, rid, [gate as u64, u64::from(why), u64::from(standing)]);
}
