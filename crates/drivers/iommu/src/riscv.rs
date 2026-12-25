// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! RISC-V IOMMU (spec 1.0; QEMU `riscv-iommu-pci`), PCI class 0x0806, registers
//! in BAR 0. `fsc` is `PPN[43:0] | MODE[63:60]` (Bare 0, Sv39 8, Sv48 9). `ta.PSCID` is bits 31:12 with `PDTV` clear.
//! `iohgatp` is Bare but for a device with an MSI window: the spec allows an MSI page table only under a second stage, so that one is identity.
//! DC is 32 bytes, or 64 with `MSI_FLAT`. A non-leaf DDT entry is `V | PPN<<10`. Fault record: `CAUSE[11:0]`, `TTYP[39:34]`, `DID[63:40]`, `iotval`, `iotval2`.

use crate::pgtable::{PtFormat, PtKind};
use crate::{
    rd64, wait_for, wr64, DmaFault, DomainMode, FaultKind, Flavour, IntrMsi, IommuError, IommuUnit, TableMem, Tags, PAGE,
    POLL, TAGS,
};
use azos_drvkit::Mmio;

pub const REG_CAP: usize = 0x00;
pub const REG_FCTL: usize = 0x08;
pub const REG_DDTP: usize = 0x10;
pub const REG_CQB: usize = 0x18;
pub const REG_CQH: usize = 0x20;
pub const REG_CQT: usize = 0x24;
pub const REG_FQB: usize = 0x28;
pub const REG_FQH: usize = 0x30;
pub const REG_FQT: usize = 0x34;
pub const REG_CQCSR: usize = 0x48;
pub const REG_FQCSR: usize = 0x4c;

pub const CAP_SV39: u64 = 1 << 9;
pub const CAP_SV48: u64 = 1 << 10;
pub const CAP_SV39X4: u64 = 1 << 17;
pub const CAP_MSI_FLAT: u64 = 1 << 22;
pub const CAP_MSI_MRIF: u64 = 1 << 23;

pub const DDTP_BUSY: u64 = 1 << 4;
pub const DDTP_MODE_2LVL: u64 = 3;
pub const DDTP_PPN_SHIFT: u32 = 10;

pub const QCSR_EN: u32 = 1 << 0;
pub const QCSR_MEM_FAULT: u32 = 1 << 8;
pub const QCSR_CMD_TO_OR_OVERFLOW: u32 = 1 << 9; // cqcsr.CMD_TO, fqcsr.FQOF
pub const QCSR_CMD_ILL: u32 = 1 << 10; // cqcsr only
pub const QCSR_ON: u32 = 1 << 16;
pub const QCSR_BUSY: u32 = 1 << 17;

pub const DC_TC_V: u64 = 1 << 0;
const ATP_MODE_SHIFT: u32 = 60;
const ATP_PPN_MASK: u64 = (1 << 44) - 1;
const TA_PSCID_SHIFT: u32 = 12;
const PSCID_MASK: u32 = (1 << 20) - 1;
pub const ATP_MODE_BARE: u64 = 0;
pub const ATP_MODE_SV39: u64 = 8;
pub const ATP_MODE_SV48: u64 = 9;
const GSCID_SHIFT: u32 = 44;
const MSIPTP_FLAT: u64 = 1;

/// Pages of a device's MSI window: each raises one interrupt identity, whatever the device writes there.
pub const MSI_PAGES: u64 = 64;
pub const MSI_WINDOW_BYTES: u64 = MSI_PAGES * PAGE;

const GSTAGE_BYTES: usize = 16 << 10;
/// V, R, W, U, A and D of a second-stage leaf.
const GSTAGE_LEAF: u64 = 0xd7;
const MSI_PTE_V: u64 = 1 << 0;
const MSI_PTE_MRIF: u64 = 1 << 1;
const MSI_NID_MSB: u32 = 60;

/// Sv39x4 root entry `i`: the gigabyte at its own address.
pub const fn gstage_leaf(i: usize) -> u64 {
    ((i as u64) << (30 - 12 + 10)) | GSTAGE_LEAF
}

/// MSI PTE in MRIF mode: a write is recorded in the file at `mrif` and answered with identity `id` written to the interrupt file `file`.
/// (`Basic` mode would pass the device's own data on, and with it every identity of the hart.)
pub const fn msi_pte(mrif: u64, file: u64, id: u32) -> [u64; 2] {
    let id = id as u64;
    [
        ((mrif >> 9) << 7) | MSI_PTE_MRIF | MSI_PTE_V,
        ((id >> 10) & 1) << MSI_NID_MSB | ((file >> 12) << 10) | (id & 0x3ff),
    ]
}

/// What gives a device its MSI window: the unit's identity second stage, and the window's page table and place.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MsiWindow {
    pub gstage: u64,
    pub table: u64,
    pub at: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeviceContext {
    pub tc: u64,
    pub iohgatp: u64,
    pub ta: u64,
    pub fsc: u64,
    pub msiptp: u64,
    pub msi_addr_mask: u64,
    pub msi_addr_pattern: u64,
}

impl DeviceContext {
    const OFF: DeviceContext =
        DeviceContext { tc: 0, iohgatp: 0, ta: 0, fsc: 0, msiptp: 0, msi_addr_mask: 0, msi_addr_pattern: 0 };

    /// Context for `mode`. `levels` 3 is Sv39 and 4 is Sv48. `Block` clears `tc.V` (cause 258, DDT entry not valid).
    pub fn encode(mode: DomainMode, levels: u8, pscid: u32) -> Self {
        match mode {
            DomainMode::Block => Self::OFF,
            DomainMode::Bypass => DeviceContext { tc: DC_TC_V, fsc: ATP_MODE_BARE << ATP_MODE_SHIFT, ..Self::OFF },
            DomainMode::Translate { root_pa } => {
                let m = if levels == 4 { ATP_MODE_SV48 } else { ATP_MODE_SV39 };
                DeviceContext {
                    tc: DC_TC_V,
                    ta: ((pscid & PSCID_MASK) as u64) << TA_PSCID_SHIFT,
                    fsc: (m << ATP_MODE_SHIFT) | ((root_pa >> 12) & ATP_PPN_MASK),
                    ..Self::OFF
                }
            }
        }
    }

    /// The same translation, with `w` under it. Two contexts of one GSCID must have one second stage and one MSI table, so each
    /// device has its own: its PSCID again.
    pub fn with_msi(self, w: &MsiWindow, gscid: u16) -> Self {
        DeviceContext {
            iohgatp: (ATP_MODE_SV39 << ATP_MODE_SHIFT) | ((gscid as u64) << GSCID_SHIFT) | ((w.gstage >> 12) & ATP_PPN_MASK),
            msiptp: (MSIPTP_FLAT << ATP_MODE_SHIFT) | ((w.table >> 12) & ATP_PPN_MASK),
            msi_addr_mask: MSI_PAGES - 1,
            msi_addr_pattern: w.at >> 12,
            ..self
        }
    }

    pub fn is_valid(&self) -> bool {
        self.tc & DC_TC_V != 0
    }

    /// The mode this context encodes, or `None` for a first-stage mode this crate does not emit.
    pub fn decode_mode(&self) -> Option<DomainMode> {
        if !self.is_valid() {
            return Some(DomainMode::Block);
        }
        match self.fsc >> ATP_MODE_SHIFT {
            ATP_MODE_BARE => Some(DomainMode::Bypass),
            ATP_MODE_SV39 | ATP_MODE_SV48 => Some(DomainMode::Translate { root_pa: (self.fsc & ATP_PPN_MASK) << 12 }),
            _ => None,
        }
    }

    /// 4 words, or 8 when `ext`.
    pub fn to_dwords(&self, ext: bool) -> ([u64; 8], usize) {
        ([
            self.tc, self.iohgatp, self.ta, self.fsc,
            self.msiptp, self.msi_addr_mask, self.msi_addr_pattern, 0,
        ], if ext { 8 } else { 4 })
    }
}

/// `(DDI[1], DDI[0])` of a requester id in a two-level DDT, or `None` if it
/// does not fit. Base format: 7 leaf bits and 9 above; extended: 6 and 9.
pub const fn ddt_index(dev: u32, ext: bool) -> Option<(usize, usize)> {
    let leaf_bits = if ext { 6 } else { 7 };
    if dev >= 1 << (leaf_bits + 9) {
        return None;
    }
    Some(((dev >> leaf_bits) as usize, (dev & ((1 << leaf_bits) - 1)) as usize))
}

pub const fn ddt_nonleaf(pa: u64) -> u64 {
    ((pa >> 12) << DDTP_PPN_SHIFT) | 1
}

/// `IODIR.INVAL_DDT` for `dev`: drop the cached device context.
pub const fn cmd_iodir_inval_ddt(dev: u32) -> [u64; 2] {
    // Opcode 3 (IODIR), func 0 (INVAL_DDT), DV (bit 33), DID (63:40).
    [3 | (1 << 33) | ((dev as u64 & 0xff_ffff) << 40), 0]
}

/// `IOTINVAL.VMA` for PSCID `pscid` (PSCV bit 32, PSCID 31:12), no address or
/// guest scope: every first-stage translation cached under that tag.
pub const fn cmd_iotinval_vma_pscid(pscid: u32) -> [u64; 2] {
    [1 | (((pscid & PSCID_MASK) as u64) << 12) | (1 << 32), 0]
}

/// `IOTINVAL.VMA` with GV (bit 33): every first-stage translation cached under GSCID `gscid` (59:44).
pub const fn cmd_iotinval_vma_gscid(gscid: u16) -> [u64; 2] {
    [1 | (1 << 33) | ((gscid as u64) << 44), 0]
}

/// `IOTINVAL.GVMA` (func3 1, bits 9:7) with GV: the second-stage translations and MSI page-table entries under GSCID `gscid`.
pub const fn cmd_iotinval_gvma_gscid(gscid: u16) -> [u64; 2] {
    [1 | (1 << 7) | (1 << 33) | ((gscid as u64) << 44), 0]
}

/// `IOFENCE.C` ordering prior reads and writes (PR, PW). AV stays clear, so
/// completion is the queue head reaching the command.
pub const fn cmd_iofence() -> [u64; 2] {
    [2 | (1 << 12) | (1 << 13), 0]
}

/// Cause codes this crate names (spec table "Fault causes").
pub mod cause {
    pub const INST_FAULT_S: u32 = 12;
    pub const RD_FAULT_S: u32 = 13;
    pub const WR_FAULT_S: u32 = 15;
    pub const RD_FAULT_G: u32 = 21;
    pub const WR_FAULT_G: u32 = 23;
    pub const DMA_DISABLED: u32 = 256;
    pub const DDT_LOAD_FAULT: u32 = 257;
    pub const DDT_INVALID: u32 = 258;
    pub const DDT_MISCONFIGURED: u32 = 259;
    pub const TTYP_BLOCKED: u32 = 260;
    /// A write to a page of the MSI window that raises nothing.
    pub const MSI_INVALID: u32 = 262;
    pub const DDT_CORRUPTED: u32 = 268;
}

/// A fault-queue record, reduced to what the DMA-fault row needs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FaultRecord {
    pub cause: u32,
    pub device_id: u32,
    pub iotval: u64,
}

impl FaultRecord {
    pub fn decode(buf: &[u8; 32]) -> Self {
        let hdr = u64::from_le_bytes(buf[0..8].try_into().unwrap());
        let iotval = u64::from_le_bytes(buf[16..24].try_into().unwrap());
        FaultRecord { cause: (hdr & 0xfff) as u32, device_id: ((hdr >> 40) & 0xff_ffff) as u32, iotval }
    }

    /// Lay a record out the way a unit does (tests of `decode`).
    pub fn encode(&self) -> [u8; 32] {
        let hdr = (self.cause as u64 & 0xfff) | ((self.device_id as u64 & 0xff_ffff) << 40);
        let mut buf = [0u8; 32];
        buf[0..8].copy_from_slice(&hdr.to_le_bytes());
        buf[16..24].copy_from_slice(&self.iotval.to_le_bytes());
        buf
    }
}

pub fn classify(record: &FaultRecord) -> DmaFault {
    let kind = match record.cause {
        cause::INST_FAULT_S | cause::RD_FAULT_S | cause::WR_FAULT_S | cause::RD_FAULT_G | cause::WR_FAULT_G | cause::MSI_INVALID => {
            FaultKind::UnmappedIova
        }
        cause::DMA_DISABLED
        | cause::DDT_LOAD_FAULT
        | cause::DDT_INVALID
        | cause::DDT_MISCONFIGURED
        | cause::TTYP_BLOCKED
        | cause::DDT_CORRUPTED => FaultKind::BadDeviceEntry,
        other => FaultKind::Other(other),
    };
    DmaFault { device_id: record.device_id, fault_addr: record.iotval, kind }
}

/// First PSCID of a translating device. PSCID 0 is left unused.
const PSCID_FIRST: u16 = 1;

const CQ_ENTRIES: u32 = 256; // 16 bytes each: one page
const FQ_ENTRIES: u32 = 128; // 32 bytes each: one page

pub struct RiscvIommu<M: Mmio> {
    mmio: M,
    mem: &'static dyn TableMem,
    ext: bool,
    pt: PtFormat,
    ddt_root: u64,
    cq: u64,
    cq_tail: u32,
    fq: u64,
    fq_head: u32,
    tags: Tags,
    /// It answers a message with an identity of the kernel's choosing.
    notices: bool,
    /// Made for the first window: the identity second stage and the file the messages are recorded in, which nobody reads.
    msi_shared: Option<(u64, u64)>,
    windows: [Option<Held>; TAGS],
}

/// The MSI window of a device.
#[derive(Clone, Copy)]
struct Held {
    dev: u32,
    window: MsiWindow,
    /// The device translates with it, or asked for it and its attach is still to come.
    claimed: bool,
}

impl<M: Mmio> RiscvIommu<M> {
    /// Queues on, device directory installed. Every DC stays invalid until `attach`.
    pub fn new(mmio: M, mem: &'static dyn TableMem) -> Result<Self, IommuError> {
        let caps = mmio.read64(REG_CAP);
        let levels = if caps & CAP_SV39 != 0 {
            3
        } else if caps & CAP_SV48 != 0 {
            4
        } else {
            return Err(IommuError::Unsupported("riscv-iommu: neither Sv39 nor Sv48 first stage"));
        };
        let ext = caps & CAP_MSI_FLAT != 0;

        let cq = mem.alloc_page().ok_or(IommuError::NoMemory)?;
        let fq = mem.alloc_page().ok_or(IommuError::NoMemory)?;
        // The unit writes the fault queue: no dirty zero lines over its records.
        mem.clean(fq, PAGE as usize);
        let ddt_root = mem.alloc_page().ok_or(IommuError::NoMemory)?;

        // The zeroed pages before the registers that hand them to the unit.
        azos_dma::order::io_wmb();
        // Command queue: LOG2SZ-1 in the low five bits, PPN above bit 10.
        mmio.write64(REG_CQB, ((cq >> 12) << 10) | (CQ_ENTRIES.trailing_zeros() as u64 - 1));
        mmio.write32(REG_CQCSR, QCSR_EN);
        if !wait_for(POLL, || {
            let c = mmio.read32(REG_CQCSR);
            c & QCSR_ON != 0 && c & QCSR_BUSY == 0
        }) {
            return Err(IommuError::Timeout("riscv-iommu: command queue did not come on"));
        }
        mmio.write64(REG_FQB, ((fq >> 12) << 10) | (FQ_ENTRIES.trailing_zeros() as u64 - 1));
        mmio.write32(REG_FQCSR, QCSR_EN);
        if !wait_for(POLL, || {
            let c = mmio.read32(REG_FQCSR);
            c & QCSR_ON != 0 && c & QCSR_BUSY == 0
        }) {
            return Err(IommuError::Timeout("riscv-iommu: fault queue did not come on"));
        }

        // DDTP is Off, so any table mode is legal here.
        mmio.write64(REG_DDTP, DDTP_MODE_2LVL | ((ddt_root >> 12) << DDTP_PPN_SHIFT));
        if !wait_for(POLL, || mmio.read64(REG_DDTP) & DDTP_BUSY == 0) {
            return Err(IommuError::Timeout("riscv-iommu: ddtp stayed busy"));
        }
        if mmio.read64(REG_DDTP) & 0xf != DDTP_MODE_2LVL {
            return Err(IommuError::Unsupported("riscv-iommu: two-level device directory refused"));
        }

        Ok(RiscvIommu {
            mmio,
            mem,
            ext,
            pt: PtFormat::new(PtKind::RiscvSv, levels),
            ddt_root,
            cq,
            cq_tail: 0,
            fq,
            fq_head: 0,
            tags: Tags::new(PSCID_FIRST, TAGS),
            notices: ext && caps & CAP_MSI_MRIF != 0 && caps & CAP_SV39X4 != 0,
            msi_shared: None,
            windows: [None; TAGS],
        })
    }

    pub fn extended_dc(&self) -> bool {
        self.ext
    }

    fn command(&mut self, cmd: [u64; 2]) -> Result<(), IommuError> {
        let slot = (self.cq_tail % CQ_ENTRIES) as usize * 2;
        wr64(self.mem, self.cq, slot, cmd[0]);
        wr64(self.mem, self.cq, slot + 1, cmd[1]);
        self.mem.clean(self.cq + slot as u64 * 8, 16);
        self.cq_tail = (self.cq_tail + 1) % CQ_ENTRIES;
        // The tail write is the doorbell: the command before it, for the unit.
        azos_dma::order::io_wmb();
        self.mmio.write32(REG_CQT, self.cq_tail);
        let tail = self.cq_tail;
        let done = wait_for(POLL, || {
            self.mmio.read32(REG_CQH) == tail
                || self.mmio.read32(REG_CQCSR) & (QCSR_CMD_ILL | QCSR_MEM_FAULT | QCSR_CMD_TO_OR_OVERFLOW) != 0
        });
        if !done {
            return Err(IommuError::Timeout("riscv-iommu: command queue did not drain"));
        }
        if self.mmio.read32(REG_CQCSR) & (QCSR_CMD_ILL | QCSR_MEM_FAULT | QCSR_CMD_TO_OR_OVERFLOW) != 0 {
            return Err(IommuError::Hardware("riscv-iommu: command rejected"));
        }
        Ok(())
    }

    fn invalidate_dc(&mut self, dev: u32) -> Result<(), IommuError> {
        self.command(cmd_iodir_inval_ddt(dev))?;
        self.command(cmd_iofence())
    }

    fn window_of(&self, dev: u32) -> Option<MsiWindow> {
        self.windows.iter().flatten().find(|w| w.dev == dev).map(|w| w.window)
    }

    fn claim_window(&mut self, dev: u32, claimed: bool) {
        if let Some(w) = self.windows.iter_mut().flatten().find(|w| w.dev == dev) {
            w.claimed = claimed;
        }
    }

    /// Drop what the unit holds of `dev`'s translations. Without a fence.
    fn drop_translations(&mut self, dev: u32, tag: u16) -> Result<(), IommuError> {
        self.command(cmd_iotinval_vma_pscid(tag as u32))?;
        if self.window_of(dev).is_some() {
            self.command(cmd_iotinval_vma_gscid(tag))?;
            self.command(cmd_iotinval_gvma_gscid(tag))?;
        }
        Ok(())
    }

    fn msi_shared(&mut self) -> Result<(u64, u64), IommuError> {
        if let Some(s) = self.msi_shared {
            return Ok(s);
        }
        let gstage = self.mem.alloc_aligned(GSTAGE_BYTES, GSTAGE_BYTES).ok_or(IommuError::NoMemory)?;
        for i in 0..GSTAGE_BYTES / 8 {
            wr64(self.mem, gstage, i, gstage_leaf(i));
        }
        self.mem.clean(gstage, GSTAGE_BYTES);
        let mrif = self.mem.alloc_page().ok_or(IommuError::NoMemory)?;
        // Every identity enabled (the odd words): a unit may send the notice of an enabled one only.
        for i in (1..64).step_by(2) {
            wr64(self.mem, mrif, i, u64::MAX);
        }
        self.mem.clean(mrif, PAGE as usize);
        self.msi_shared = Some((gstage, mrif));
        Ok((gstage, mrif))
    }

    /// Entry `i` of `dev`'s MSI table takes `pte`, or raises nothing. One that is valid moves to another interrupt file only: that is
    /// its second word, written whole, so no message is lost or raises half of each.
    fn set_msi_pte(&mut self, dev: u32, table: u64, i: usize, pte: Option<[u64; 2]>) -> Result<(), IommuError> {
        if let Some(pte) = pte {
            wr64(self.mem, table, 2 * i + 1, pte[1]);
            azos_dma::order::dma_wmb();
        }
        wr64(self.mem, table, 2 * i, pte.map_or(0, |p| p[0]));
        self.mem.clean(table + i as u64 * 16, 16);
        // The unit may have cached the entry as it was, an empty one too.
        if let Some(tag) = self.tags.of(dev) {
            self.command(cmd_iotinval_gvma_gscid(tag))?;
            self.command(cmd_iofence())?;
        }
        Ok(())
    }

    /// The entry of the table at `table` that raises `id`, or a free one.
    fn msi_entry(&self, table: u64, id: Option<u32>) -> Option<usize> {
        (0..MSI_PAGES as usize).find(|&i| {
            let valid = rd64(self.mem, table, 2 * i) & MSI_PTE_V != 0;
            match id {
                Some(id) => {
                    let e = rd64(self.mem, table, 2 * i + 1);
                    valid && ((e >> MSI_NID_MSB) & 1) << 10 | (e & 0x3ff) == id as u64
                }
                None => !valid,
            }
        })
    }

    /// The physical address of the DC of `dev`, allocating its leaf page.
    fn dc_slot(&mut self, dev: u32) -> Result<u64, IommuError> {
        let (i1, i0) = ddt_index(dev, self.ext).ok_or(IommuError::DeviceOutOfRange)?;
        let e = rd64(self.mem, self.ddt_root, i1);
        let leaf = if e & 1 != 0 {
            ((e >> DDTP_PPN_SHIFT) & ((1 << 44) - 1)) << 12
        } else {
            let leaf = self.mem.alloc_page().ok_or(IommuError::NoMemory)?;
            wr64(self.mem, self.ddt_root, i1, ddt_nonleaf(leaf));
            self.mem.clean(self.ddt_root + i1 as u64 * 8, 8);
            leaf
        };
        let dc_bytes = if self.ext { 64 } else { 32 };
        debug_assert!((i0 as u64 + 1) * dc_bytes <= PAGE);
        Ok(leaf + i0 as u64 * dc_bytes)
    }
}

impl<M: Mmio + Send> IommuUnit for RiscvIommu<M> {
    fn flavour(&self) -> Flavour {
        Flavour::Riscv
    }

    fn pt_format(&self) -> PtFormat {
        self.pt
    }

    /// A translating device gets a PSCID and returns it once the unit has dropped that tag.
    fn attach(&mut self, dev: u32, mode: DomainMode) -> Result<(), IommuError> {
        let slot = self.dc_slot(dev)?;
        let pscid = match mode {
            DomainMode::Translate { .. } => {
                self.tags.take(dev).ok_or(IommuError::Unsupported("riscv-iommu: out of PSCIDs"))?
            }
            _ => 0,
        };
        let mut dc = DeviceContext::encode(mode, self.pt.levels, pscid as u32);
        if let (Some(w), DomainMode::Translate { .. }) = (self.window_of(dev), mode) {
            dc = dc.with_msi(&w, pscid);
            self.claim_window(dev, true);
        }
        let (words, n) = dc.to_dwords(self.ext);
        // A cached valid context is invalidated, flushed, rewritten, then made valid last (spec 3.1.3).
        if rd64(self.mem, slot, 0) & DC_TC_V != 0 {
            wr64(self.mem, slot, 0, 0);
            self.mem.clean(slot, 8);
            self.invalidate_dc(dev)?;
        }
        for i in 1..n {
            wr64(self.mem, slot, i, words[i]);
        }
        self.mem.clean(slot, n * 8);
        azos_dma::order::dma_wmb();
        wr64(self.mem, slot, 0, words[0]);
        self.mem.clean(slot, 8);
        self.command(cmd_iodir_inval_ddt(dev))?;
        // This PSCID still names translations of the previous table. The tag is free only once those are gone.
        let Some(tag) = self.tags.of(dev) else {
            self.command(cmd_iofence())?;
            self.claim_window(dev, false);
            return Ok(());
        };
        self.drop_translations(dev, tag)?;
        self.command(cmd_iofence())?;
        if !matches!(mode, DomainMode::Translate { .. }) {
            self.tags.release(dev);
            self.claim_window(dev, false);
        }
        Ok(())
    }

    /// Only a translating device has translations cached, under its PSCID.
    fn flush(&mut self, dev: u32) -> Result<(), IommuError> {
        let Some(pscid) = self.tags.of(dev) else {
            return Ok(());
        };
        self.drop_translations(dev, pscid)?;
        self.command(cmd_iofence())
    }

    /// The table stays with `dev` until it stops translating, its window raises nothing, and another device needs one.
    fn msi_window(&mut self, dev: u32, at: u64) -> Result<Option<u64>, IommuError> {
        if !self.notices {
            return Ok(None);
        }
        if at % MSI_WINDOW_BYTES != 0 {
            return Err(IommuError::DeviceOutOfRange);
        }
        if let Some(w) = self.window_of(dev) {
            if w.at != at {
                return Err(IommuError::Unsupported("riscv-iommu: the device has its MSI window elsewhere"));
            }
            self.claim_window(dev, true);
            return Ok(Some(MSI_WINDOW_BYTES));
        }
        let gstage = self.msi_shared()?.0;
        let raises = |t: u64| (0..MSI_PAGES as usize).any(|i| rd64(self.mem, t, 2 * i) & MSI_PTE_V != 0);
        let free = self.windows.iter().position(|w| match w {
            None => true,
            Some(w) => !w.claimed && !raises(w.window.table),
        });
        let i = free.ok_or(IommuError::Unsupported("riscv-iommu: out of MSI windows"))?;
        let table = match self.windows[i] {
            Some(w) => w.window.table,
            None => self.mem.alloc_page().ok_or(IommuError::NoMemory)?,
        };
        self.mem.clean(table, PAGE as usize);
        self.windows[i] = Some(Held { dev, window: MsiWindow { gstage, table, at }, claimed: true });
        Ok(Some(MSI_WINDOW_BYTES))
    }

    fn msi_route(&mut self, dev: u32, id: u32, file: u64) -> Result<IntrMsi, IommuError> {
        let w = self.window_of(dev).ok_or(IommuError::Unsupported("riscv-iommu: the device has no MSI window"))?;
        if id == 0 || id > 0x7ff || file % PAGE != 0 {
            return Err(IommuError::DeviceOutOfRange);
        }
        let mrif = self.msi_shared()?.1;
        let i = self.msi_entry(w.table, Some(id)).or_else(|| self.msi_entry(w.table, None));
        let i = i.ok_or(IommuError::Unsupported("riscv-iommu: the device's MSI window is full"))?;
        let pte = msi_pte(mrif, file, id);
        if [rd64(self.mem, w.table, 2 * i), rd64(self.mem, w.table, 2 * i + 1)] != pte {
            self.set_msi_pte(dev, w.table, i, Some(pte))?;
        }
        // The page says which interrupt; the data only has to be an identity.
        Ok(IntrMsi { address: w.at + i as u64 * PAGE, data: 1 })
    }

    fn msi_unroute(&mut self, id: u32) -> Result<(), IommuError> {
        for n in 0..TAGS {
            let Some(Held { dev, window: w, .. }) = self.windows[n] else { continue };
            if let Some(i) = self.msi_entry(w.table, Some(id)) {
                self.set_msi_pte(dev, w.table, i, None)?;
            }
        }
        Ok(())
    }

    fn poll_faults(&mut self, sink: &mut dyn FnMut(DmaFault)) -> usize {
        let mut n = 0;
        // FQH is ours, FQT the unit's.
        while self.fq_head != self.mmio.read32(REG_FQT) % FQ_ENTRIES {
            let base = self.fq + (self.fq_head as u64) * 32;
            self.mem.invalidate(base, 32);
            let mut raw = [0u8; 32];
            for (i, chunk) in raw.chunks_exact_mut(8).enumerate() {
                chunk.copy_from_slice(&rd64(self.mem, base, i).to_le_bytes());
            }
            sink(classify(&FaultRecord::decode(&raw)));
            n += 1;
            self.fq_head = (self.fq_head + 1) % FQ_ENTRIES;
            self.mmio.write32(REG_FQH, self.fq_head);
        }
        // Overflow or a memory fault stops logging until these write-1-to-clear bits are cleared.
        let csr = self.mmio.read32(REG_FQCSR);
        if csr & (QCSR_MEM_FAULT | QCSR_CMD_TO_OR_OVERFLOW) != 0 {
            self.mmio.write32(REG_FQCSR, QCSR_EN | (csr & (QCSR_MEM_FAULT | QCSR_CMD_TO_OR_OVERFLOW)));
        }
        n
    }
}
