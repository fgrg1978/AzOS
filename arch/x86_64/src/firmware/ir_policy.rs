// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! What the boot makes of the firmware's IOMMU and interrupt-remapping tables under Kconfig `X86_INTR_REMAP` and `X86_IOMMU_REQUIRED`.

use azos_arch_api::isa::ExtPolicy;

/// What the boot says about it; the verdict's `refuse` is whether it stops there.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum IrNote {
    Silent,
    /// An offer its driver may still take: judged after PCI bring-up.
    Deferred,
    /// An offer nothing enables, by table name.
    OfferNotTaken(&'static str),
    /// An IOMMU (by name) whose tables offer no interrupt remapping.
    NoRemapping(&'static str),
    NoIommu,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct IrVerdict {
    pub refuse: bool,
    pub note: IrNote,
}

/// `offer`: the table that offers remapping (`AcpiInfo::intr_remap_offer`). `iommu`: the name of the DMA-remapping unit kind the
/// tables list (`AcpiInfo::iommu`). `driver`: is the driver built that may still take the offer of the table so named.
pub fn ir_verdict(
    offer: Option<&'static str>,
    iommu: Option<&'static str>,
    policy: ExtPolicy,
    iommu_required: bool,
    driver: &dyn Fn(&str) -> bool,
) -> IrVerdict {
    let strict = policy == ExtPolicy::Require;
    let (refuse, note) = match (offer, iommu) {
        (None, None) if iommu_required => (true, IrNote::NoIommu),
        (None, None) if policy.allowed() => (false, IrNote::NoIommu),
        (Some(table), _) if driver(table) && policy.allowed() => (false, IrNote::Deferred),
        (Some(table), _) => (strict, IrNote::OfferNotTaken(table)),
        (None, Some(name)) if policy.allowed() => (strict, IrNote::NoRemapping(name)),
        (None, _) => (false, IrNote::Silent),
    };
    IrVerdict { refuse, note }
}
