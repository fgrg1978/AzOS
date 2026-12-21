// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! VT-d interrupt remapping: the 128-bit interrupt remapping table entry (remapped format), the remappable-format MSI message, the
//! registers and the queued-invalidation descriptors the unit needs to take entries (spec rev 4.x chapters 5 and 9). The IRTE
//! layout is the one of Linux `struct irte` (include/linux/dmar.h); register offsets and descriptor fields follow the spec.

pub const REG_IQH: usize = 0x80;
pub const REG_IQT: usize = 0x88;
pub const REG_IQA: usize = 0x90;
pub const REG_IRTA: usize = 0xb8;

pub const GCMD_CFI: u32 = 1 << 23;
pub const GCMD_SIRTP: u32 = 1 << 24;
pub const GCMD_IRE: u32 = 1 << 25;
pub const GCMD_QIE: u32 = 1 << 26;
pub const GSTS_CFIS: u32 = 1 << 23;
pub const GSTS_IRTPS: u32 = 1 << 24;
pub const GSTS_IRES: u32 = 1 << 25;
pub const GSTS_QIES: u32 = 1 << 26;

pub const ECAP_QI: u64 = 1 << 1;
pub const ECAP_IR: u64 = 1 << 3;
pub const ECAP_EIM: u64 = 1 << 4;

/// Bytes of one IRTE and of one queued-invalidation descriptor (128-bit descriptors, `IQA.DW` clear).
pub const ENTRY_BYTES: usize = 16;
/// Entries of an IR table are `2^(S + 1)`, `S` in `IRTA` 3:0; the unit here tracks 256.
pub const MAX_LOG2_ENTRIES: u8 = 8;

const IRTE_P: u64 = 1;
const IRTE_DM: u64 = 1 << 2;
const IRTE_RH: u64 = 1 << 3;
const IRTE_TM: u64 = 1 << 4;
const IRTE_DLM_SHIFT: u32 = 5;
const IRTE_VECTOR_SHIFT: u32 = 16;
const IRTE_DST_SHIFT: u32 = 32;
/// xAPIC mode: the 8-bit APIC id sits in `DST` 15:8.
const IRTE_XAPIC_ID_SHIFT: u32 = 40;
const SVT_SID_SQ: u64 = 1 << 18;

const IQ_CC_TYPE: u64 = 1;
const IQ_IOTLB_TYPE: u64 = 2;
const IQ_IEC_TYPE: u64 = 4;
const IQ_IWD_TYPE: u64 = 5;
const IQ_GRAN_INDEX: u64 = 1 << 4;
const IQ_GRAN_GLOBAL: u64 = 1 << 4;
const IQ_IOTLB_DW: u64 = 1 << 6;
const IQ_IOTLB_DR: u64 = 1 << 7;
const IQ_IWD_STATUS_WRITE: u64 = 1 << 5;

const MSI_BASE: u64 = 0xfee0_0000;
const MSI_FORMAT: u64 = 1 << 4;
const MSI_SHV: u64 = 1 << 3;

/// How the interrupt reaches a CPU.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Delivery {
    pub vector: u8,
    /// APIC id (x2APIC mode: all 32 bits, else the low 8).
    pub dest: u32,
    /// Delivery mode, 3 bits (0 fixed, 1 lowest priority).
    pub mode: u8,
    pub logical: bool,
    pub level: bool,
}

/// An entry that remaps to `d` and accepts only requests whose requester id is `rid` (`SVT = 1`, all 16 bits compared).
pub const fn irte(d: Delivery, rid: u16, x2apic: bool) -> [u64; 2] {
    let dst = if x2apic { (d.dest as u64) << IRTE_DST_SHIFT } else { ((d.dest & 0xff) as u64) << IRTE_XAPIC_ID_SHIFT };
    let lo = IRTE_P
        | if d.logical { IRTE_DM } else { 0 }
        | if d.level { IRTE_TM } else { 0 }
        | ((d.mode & 7) as u64) << IRTE_DLM_SHIFT
        | (d.vector as u64) << IRTE_VECTOR_SHIFT
        | dst;
    [lo, rid as u64 | SVT_SID_SQ]
}

/// Lowest-priority delivery asks the unit to pick among the targets: the redirection hint.
pub const fn with_redirection_hint(e: [u64; 2]) -> [u64; 2] {
    [e[0] | IRTE_RH, e[1]]
}

/// The MSI address of the entry `index`, subhandle valid: the data register holds the offset added to `index`.
pub const fn msi_address(index: u16) -> u64 {
    MSI_BASE | ((index & 0x7fff) as u64) << 5 | MSI_FORMAT | MSI_SHV | ((index >> 15) as u64) << 2
}

/// The entry an address built by [`msi_address`] names.
pub const fn msi_index(address: u64) -> u16 {
    (((address >> 5) & 0x7fff) | ((address >> 2) & 1) << 15) as u16
}

/// The MSI data of the subhandle (zero for the entry `msi_address` names itself).
pub const fn msi_data(subhandle: u16) -> u32 {
    subhandle as u32
}

/// `IRTA`: table at `pa` (4 KiB aligned) of `2^log2_entries` entries; `x2apic` sets `EIME`.
pub const fn irta(pa: u64, log2_entries: u8, x2apic: bool) -> u64 {
    (pa & !0xfff) | if x2apic { 1 << 11 } else { 0 } | (log2_entries as u64 - 1)
}

/// `IQA` for a queue of `1 << (qs + 8)` 128-bit descriptors at `pa`.
pub const fn iqa(pa: u64, qs: u8) -> u64 {
    (pa & !0xfff) | qs as u64
}

/// Interrupt entry cache invalidation of the entries `index .. index + 2^mask` (`IM` 31:27, `IIDX` 47:32); `mask` 0 is one entry.
pub const fn iec_selective(index: u16, mask: u8) -> [u64; 2] {
    [IQ_IEC_TYPE | IQ_GRAN_INDEX | ((mask & 0x1f) as u64) << 27 | (index as u64) << 32, 0]
}

/// Interrupt entry cache invalidation of every entry.
pub const fn iec_global() -> [u64; 2] {
    [IQ_IEC_TYPE, 0]
}

/// Context-cache invalidation of every entry.
pub const fn context_global() -> [u64; 2] {
    [IQ_CC_TYPE | IQ_GRAN_GLOBAL, 0]
}

/// IOTLB invalidation of every domain, draining pending reads and writes.
pub const fn iotlb_global() -> [u64; 2] {
    [IQ_IOTLB_TYPE | IQ_GRAN_GLOBAL | IQ_IOTLB_DW | IQ_IOTLB_DR, 0]
}

/// Invalidation wait: once every earlier descriptor is done the unit writes `data` to `status_pa` (32 bits).
pub const fn wait_descriptor(data: u32, status_pa: u64) -> [u64; 2] {
    [IQ_IWD_TYPE | IQ_IWD_STATUS_WRITE | (data as u64) << 32, status_pa]
}
