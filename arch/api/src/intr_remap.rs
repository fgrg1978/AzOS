// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The seam between an IOMMU's interrupt-remapping table and the interrupt controller that builds messages from it.

/// How an IOAPIC RTE names its table entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RemapFormat {
    /// VT-d: a format of its own, with the entry's index in it and the pin as its vector.
    Index,
    /// AMD-Vi: the RTE keeps the old format and its vector field is the entry's number in the IOAPIC's own table.
    Vector,
}

/// The message a function is programmed with, and what an IOAPIC RTE names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RemapMsg {
    pub address: u64,
    pub data: u32,
    pub index: u16,
    pub format: RemapFormat,
}

/// (requester id, vector, destination APIC id). A vector names one entry: a second route of it replaces the first.
pub type RemapRoute = fn(rid: u32, vector: u8, dest: u32) -> Option<RemapMsg>;

/// Drops the entry of a vector.
pub type RemapUnroute = fn(vector: u8);

/// Fail-closed: an ISA without the bridge answers `SUPPORTED == false`, `false` from `install`, `set_on` and `on`.
pub trait IntrRemap: Send + Sync {
    const SUPPORTED: bool;
    /// Before the boot seal. `false`, and nothing changed, when the ISA has no remapping or the firmware does not say what requester an
    /// interrupt controller is.
    fn intr_remap_install(&self, route: RemapRoute, unroute: RemapUnroute) -> bool;
    /// Once the unit translates and the router is installed. Returns whether remapping is now on.
    fn intr_remap_set_on(&self) -> bool;
    fn intr_remap_on(&self) -> bool;
    /// The unit must be enabled for 32-bit destination ids (x2APIC).
    fn intr_remap_wide_ids(&self) -> bool;
    /// A CPU has an APIC id above 255.
    fn intr_remap_far_ids(&self) -> bool;
    /// Converts every routed interrupt source to the remappable format; `false` while one still delivers in the compatibility format.
    fn intr_remap_sources_closed(&self) -> bool;
}

/// `IntrRemap` for an ISA with no remapping bridge.
#[macro_export]
macro_rules! impl_intr_remap_unsupported {
    ($ty:ty) => {
        impl $crate::IntrRemap for $ty {
            const SUPPORTED: bool = false;
            #[inline]
            fn intr_remap_install(&self, _: $crate::RemapRoute, _: $crate::RemapUnroute) -> bool {
                false
            }
            #[inline]
            fn intr_remap_set_on(&self) -> bool {
                false
            }
            #[inline]
            fn intr_remap_on(&self) -> bool {
                false
            }
            #[inline]
            fn intr_remap_wide_ids(&self) -> bool {
                false
            }
            #[inline]
            fn intr_remap_far_ids(&self) -> bool {
                false
            }
            #[inline]
            fn intr_remap_sources_closed(&self) -> bool {
                false
            }
        }
    };
}
