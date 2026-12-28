// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! APLIC in MSI mode. A wired source becomes an MSI into the S-level IMSIC.
//! IDC delivery is not implemented. QEMU `virt,aia=aplic-imsic` gives S-mode
//! an MSI-mode domain.
//!
//! Only the S-domain is touched. Firmware owns the M-level root: it delegates
//! sources and programs `smsiaddrcfg`, which S-mode cannot. A source it did
//! not delegate reads back 0 from the child's `sourcecfg`. [`Aplic::wire_source`]
//! returns that 0.

const REG_DOMAINCFG: usize = 0x0000;
const REG_SOURCECFG_BASE: usize = 0x0004;
const REG_SETIENUM: usize = 0x1edc;
const REG_CLRIENUM: usize = 0x1fdc;
const REG_SETIPNUM_LE: usize = 0x2000;
const REG_TARGET_BASE: usize = 0x3004;

/// `domaincfg.IE` — domain-wide interrupt enable.
const DOMAINCFG_IE: u32 = 1 << 8;
/// `domaincfg.DM` — 1 selects MSI delivery mode.
const DOMAINCFG_DM: u32 = 1 << 2;

/// `sourcecfg.SM` values used here. 0 = inactive, 1 = detached,
/// 4/5 = edge rising/falling, 6/7 = level high/low.
pub const SOURCECFG_SM_INACTIVE: u32 = 0;
pub const SOURCECFG_SM_EDGE_RISE: u32 = 4;
pub const SOURCECFG_SM_LEVEL_HIGH: u32 = 6;

/// `sourcecfg.SM` of a line the device tree says triggers on its rising edge (`edge`) or while high.
pub const fn trigger_mode(edge: bool) -> u32 {
    if edge { SOURCECFG_SM_EDGE_RISE } else { SOURCECFG_SM_LEVEL_HIGH }
}

const TARGET_HART_IDX_SHIFT: u32 = 18;
const TARGET_HART_IDX_MASK: u32 = 0x3fff;
const TARGET_EIID_MASK: u32 = 0x7ff;

/// MSI-mode `target[i]`: hart index (the IMSIC file's, see
/// `super::imsic::File::index`) in bits 31:18, guest index (bits 17:12) is 0,
/// EIID in bits 10:0.
pub const fn msi_target(hart_index: u32, eiid: u32) -> u32 {
    ((hart_index & TARGET_HART_IDX_MASK) << TARGET_HART_IDX_SHIFT) | (eiid & TARGET_EIID_MASK)
}

/// One S-domain APLIC in MSI delivery mode.
pub struct Aplic {
    base: usize,
}

impl Aplic {
    /// `base` is the S-domain APLIC MMIO base. Map it in the kernel page
    /// tables before any method runs.
    pub const fn new(base: usize) -> Self {
        Aplic { base }
    }

    fn write(&self, off: usize, val: u32) {
        // SAFETY: `base` is the mapped S-domain APLIC (constructor
        // contract); every offset used here is inside its 32 KiB window.
        unsafe { azos_arch_api::mmio::write32(self.base + off, val) }
    }

    fn read(&self, off: usize) -> u32 {
        // SAFETY: as for `write`.
        unsafe { azos_arch_api::mmio::read32(self.base + off) }
    }

    /// MSI delivery on, and the domain enabled. Call this before configuring
    /// any source.
    pub fn init(&self) {
        self.write(REG_DOMAINCFG, DOMAINCFG_IE | DOMAINCFG_DM);
    }

    /// Wire `source` (1-based) level-high to identity `eiid` on logical CPU
    /// `hart`, and enable it. Read-back is `SOURCECFG_SM_LEVEL_HIGH` when the
    /// write stuck, or 0 when firmware did not delegate this source or `hart`
    /// has no IMSIC file.
    pub fn wire_source(&self, source: u32, hart: u32, eiid: u32) -> u32 {
        self.wire_source_sm(source, hart, eiid, SOURCECFG_SM_LEVEL_HIGH)
    }

    /// [`Self::wire_source`] with mode `sm` (`SOURCECFG_SM_*`). A ring-3 line
    /// takes its trigger from the device tree. Read-back is `sm` when that
    /// write stuck.
    pub fn wire_source_sm(&self, source: u32, hart: u32, eiid: u32, sm: u32) -> u32 {
        let Some(file) = super::imsic_file(hart) else { return 0 };
        if source == 0 {
            return 0;
        }
        let idx = (source - 1) as usize;
        self.write(REG_SOURCECFG_BASE + 4 * idx, sm);
        let readback = self.read(REG_SOURCECFG_BASE + 4 * idx);
        self.write(REG_TARGET_BASE + 4 * idx, msi_target(file.index, eiid));
        self.write(REG_SETIENUM, source);
        readback
    }

    /// Enable (`setienum`) or disable (`clrienum`) `source`. Mode and target
    /// stay as they are. Ring 3 uses this to mask a line until ACK.
    pub fn set_enabled(&self, source: u32, on: bool) {
        if source == 0 {
            return;
        }
        self.write(if on { REG_SETIENUM } else { REG_CLRIENUM }, source);
    }

    /// Disable `source` and set its mode inactive.
    pub fn unwire_source(&self, source: u32) {
        if source == 0 {
            return;
        }
        self.write(REG_CLRIENUM, source);
        self.write(REG_SOURCECFG_BASE + 4 * (source - 1) as usize, SOURCECFG_SM_INACTIVE);
    }

    /// Re-arm a level-sensitive source after its handler. In MSI mode the
    /// APLIC clears pending when it sends the MSI, and a line that stays
    /// asserted does not set pending again on its own. `setipnum_le` sets it
    /// only while the line is still asserted (AIA spec, "special consideration
    /// for level-sensitive interrupt sources"; Linux `aplic_msi_irq_eoi`).
    pub fn retrigger_level(&self, source: u32) {
        self.write(REG_SETIPNUM_LE, source);
    }
}
