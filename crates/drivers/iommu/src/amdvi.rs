// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! AMD-Vi (spec rev 3.x). Host tests model the unit; QEMU's `amd-iommu` with `dma-remap=on` walks the tables. Command buffer and event log are polled. `NpCache` sits in the PCI capability, which this driver cannot read, so every new mapping is invalidated, not only a replaced one.
//! An all-zero DTE does not block: `V` clear passes DMA untranslated (AMD IOMMU spec, DTE `V`). Mode 0 with `V` and `TV` set is not a safe block either: QEMU treats it as pass-through. Blocking is `V` and `TV` set, `Mode` above 0 over a root page that is all zero (no present entry: `IO_PAGE_FAULT`), `IR`/`IW` clear. Bring-up writes that into every entry, and `attach` rewrites through it, never through zero. Interrupts: with `IV` clear the unit forwards them as they came, so sealing writes `IV` into every entry, with no table (`IntCtl` 0: aborted) until a requester is routed.

use crate::pgtable::{PtFormat, PtKind};
use crate::{
    rd64, wait_for, wr64, ApicIds, DmaFault, DomainMode, FaultKind, Flavour, IntrMsi, IommuError, IommuUnit, TableMem, Tags, POLL, TAGS,
};
use azos_drvkit::Mmio;

pub const REG_DEV_TABLE: usize = 0x0000;
pub const REG_CMD_BUF: usize = 0x0008;
pub const REG_EVT_LOG: usize = 0x0010;
pub const REG_CONTROL: usize = 0x0018;
pub const REG_EFR: usize = 0x0030;
pub const REG_CMD_HEAD: usize = 0x2000;
pub const REG_CMD_TAIL: usize = 0x2008;
pub const REG_EVT_HEAD: usize = 0x2010;
pub const REG_EVT_TAIL: usize = 0x2018;
pub const REG_STATUS: usize = 0x2020;

pub const CTRL_IOMMU_EN: u64 = 1 << 0;
pub const CTRL_EVT_LOG_EN: u64 = 1 << 2;
pub const CTRL_CMD_BUF_EN: u64 = 1 << 12;
/// `EFR.IASup`: the unit implements `INVALIDATE_IOMMU_ALL`.
pub const EFR_IASUP: u64 = 1 << 6;
pub const STATUS_EVT_OVERFLOW: u64 = 1 << 0;
pub const STATUS_EVT_LOG_RUN: u64 = 1 << 3;
pub const STATUS_CMD_BUF_RUN: u64 = 1 << 4;

/// Page-table depth, and the `Mode` a blocked entry carries.
const LEVELS: u8 = 4;

/// First domain id of a translating device. Id 1 is pass-through; 0 is unused.
const DOMAIN_FIRST: u16 = 2;
/// Commands between completion waits when bring-up invalidates entry by entry (the buffer holds 256).
const INV_BATCH: u32 = 64;

/// Command buffer and event log: 256 entries of 16 bytes (length code 8).
const LOG_LEN_CODE: u64 = 8;
const LOG_LEN_SHIFT: u32 = 56;
const LOG_BYTES: u64 = 4096;
const ENTRY: u64 = 16;

pub const DTE_BYTES: u64 = 32;
pub const DTE_V: u64 = 1 << 0;
pub const DTE_TV: u64 = 1 << 1;
const DTE_MODE_SHIFT: u32 = 9;
const DTE_ROOT_MASK: u64 = 0x000f_ffff_ffff_f000;
pub const DTE_IR: u64 = 1 << 61;
pub const DTE_IW: u64 = 1 << 62;
const DTE_INTCTL_PASS: u64 = 1 << 60;
const DTE_INTCTL_MASK: u64 = 3 << 60;
const DTE_INTCTL_REMAP: u64 = 2 << 60;
const DTE_IV: u64 = 1;
/// Qword 2 of a requester with no table once the unit is sealed: valid and `IntCtl` 0, so an interrupt of it is aborted. The pass bits
/// (INIT, external, NMI, LINT, bits 56-58 and 62-63) are clear, so those are aborted too.
pub const DTE_INTR_ABORT: u64 = DTE_IV;
const DTE_INTTABLEN_SHIFT: u32 = 1;
const DTE_INTTABLEN_MASK: u64 = 0xf << DTE_INTTABLEN_SHIFT;
const DTE_IRP_MASK: u64 = 0x000f_ffff_ffff_ffc0;
/// `IntTabLen` 9: 512 entries (2 KiB).
pub const INTTABLEN_512: u8 = 9;
pub const INTTAB_ENTRIES: usize = 1 << INTTABLEN_512;
pub const INTTAB_ALIGN: usize = 128;
/// Any address in the interrupt window is looked up by the MSI data alone.
pub const INTR_MSI_ADDRESS: u64 = 0xfee0_0000;

/// Qword 2 of a DTE whose interrupt table (128-byte aligned) is at `table_pa`: valid, every interrupt of the device goes through it.
pub const fn dte_intr_table(table_pa: u64, len: u8) -> u64 {
    DTE_INTCTL_REMAP | (table_pa & DTE_IRP_MASK) | (((len as u64) << DTE_INTTABLEN_SHIFT) & DTE_INTTABLEN_MASK) | DTE_IV
}

/// Qword 2 for a mode, given the qword 2 the entry holds (`old`) and the one the mode has with no table (`bare`). A device with a table
/// keeps it: remapping stays on while it translates or passes DMA; a blocked device aborts its interrupts and remembers where the table is.
pub const fn dte_with_old_table(old: u64, bare: u64, blocked: bool) -> u64 {
    let table = old & (DTE_IRP_MASK | DTE_INTTABLEN_MASK);
    if table & DTE_IRP_MASK == 0 {
        return bare;
    }
    if blocked { table | DTE_INTR_ABORT } else { table | DTE_INTCTL_REMAP | DTE_IV }
}

/// DTE for `mode`. `levels` is the table depth (1..=6). `Block` walks `zero_root`, a page of zeros, with no permission: `IO_PAGE_FAULT`, no domain id.
pub const fn encode_dte(mode: DomainMode, levels: u8, domain_id: u16, zero_root: u64) -> [u64; 4] {
    match mode {
        DomainMode::Block => {
            let mode = if cfg!(feature = "amd-block-mode-zero-canary") { 0 } else { levels as u64 & 7 };
            [DTE_V | DTE_TV | (mode << DTE_MODE_SHIFT) | (zero_root & DTE_ROOT_MASK), 0, 0, 0]
        }
        DomainMode::Bypass => [
            DTE_V | DTE_TV | DTE_IR | DTE_IW,
            domain_id as u64,
            DTE_INTCTL_PASS,
            0,
        ],
        DomainMode::Translate { root_pa } => [
            DTE_V
                | DTE_TV
                | ((levels as u64 & 7) << DTE_MODE_SHIFT)
                | (root_pa & DTE_ROOT_MASK)
                | DTE_IR
                | DTE_IW,
            domain_id as u64,
            DTE_INTCTL_PASS,
            0,
        ],
    }
}

const OP_COMPLETION_WAIT: u64 = 0x01;
const OP_INV_DEV_ENTRY: u64 = 0x02;
const OP_INV_IOMMU_PAGES: u64 = 0x03;
const OP_INV_INT_TABLE: u64 = 0x05;
const OP_INV_ALL: u64 = 0x08;
const OP_SHIFT: u32 = 28 + 32; // opcode is bits 31:28 of dword 1

pub const fn cmd_inv_dev_entry(dev: u32) -> [u64; 2] {
    [(dev as u64 & 0xffff) | (OP_INV_DEV_ENTRY << OP_SHIFT), 0]
}

/// `INVALIDATE_INTERRUPT_TABLE`: the unit drops what it cached of the interrupt table of requester id `dev`.
pub const fn cmd_inv_int_table(dev: u32) -> [u64; 2] {
    [(dev as u64 & 0xffff) | (OP_INV_INT_TABLE << OP_SHIFT), 0]
}

/// A 32-bit interrupt remapping table entry of the legacy format: valid, fixed delivery (`IntType` 0), `dest` an 8-bit APIC id.
pub const fn irte(vector: u8, dest: u8, logical: bool) -> u32 {
    1 | if logical { 1 << 6 } else { 0 } | (dest as u32) << 8 | (vector as u32) << 16
}

/// `INVALIDATE_IOMMU_PAGES` for every page of `domain_id` (`S`, address all ones, `PDE`).
pub const fn cmd_inv_pages_all(domain_id: u16) -> [u64; 2] {
    // Dword 1 is the domain id and opcode. Dwords 2-3 are the address, with S (bit 0) and PDE (bit 1) in the low bits of dword 2.
    let addr = 0x7fff_ffff_ffff_f000u64;
    [((domain_id as u64) << 32) | (OP_INV_IOMMU_PAGES << OP_SHIFT), addr | 0b11]
}

pub const fn cmd_inv_all() -> [u64; 2] {
    [OP_INV_ALL << OP_SHIFT, 0]
}

/// `COMPLETION_WAIT`: store `value` at 8-byte-aligned `store_pa` after every earlier command.
pub const fn cmd_completion_wait(store_pa: u64, value: u64) -> [u64; 2] {
    // Dword 0: store address bits 31:3 and S (bit 0). Dword 1: address bits 51:32 and the opcode. Dwords 2-3: the data.
    let d0 = (store_pa & 0xffff_fff8) | 1;
    let d1 = ((store_pa >> 32) & 0xf_ffff) | (OP_COMPLETION_WAIT << 28);
    [d0 | (d1 << 32), value]
}

pub mod event {
    pub const ILLEGAL_DEV_TABLE_ENTRY: u8 = 0x1;
    pub const IO_PAGE_FAULT: u8 = 0x2;
    pub const DEV_TAB_HW_ERROR: u8 = 0x3;
    pub const PAGE_TAB_HW_ERROR: u8 = 0x4;
}

/// Event-log entry (16 bytes): `DeviceID` in dword 0 bits 15:0, type in dword 1 bits 31:28, faulting address in dwords 2-3.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EventRecord {
    pub event_type: u8,
    pub device_id: u16,
    pub address: u64,
}

impl EventRecord {
    pub fn decode(q0: u64, q1: u64) -> Self {
        EventRecord { event_type: ((q0 >> 60) & 0xf) as u8, device_id: (q0 & 0xffff) as u16, address: q1 }
    }

    /// The two qwords a unit logs.
    pub fn encode(&self) -> (u64, u64) {
        ((self.device_id as u64) | ((self.event_type as u64) << 60), self.address)
    }
}

pub fn classify(r: &EventRecord) -> DmaFault {
    let kind = match r.event_type {
        event::IO_PAGE_FAULT => FaultKind::UnmappedIova,
        event::ILLEGAL_DEV_TABLE_ENTRY | event::DEV_TAB_HW_ERROR => FaultKind::BadDeviceEntry,
        other => FaultKind::Other(other as u32),
    };
    DmaFault { device_id: r.device_id as u32, fault_addr: r.address, kind }
}

pub struct AmdVi<M: Mmio> {
    mmio: M,
    mem: &'static dyn TableMem,
    pt: PtFormat,
    devtab: u64,
    max_dev: u32,
    cmd: u64,
    cmd_tail: u64,
    evt: u64,
    evt_head: u64,
    sem: u64,
    sem_seq: u64,
    zero_root: u64,
    tags: Tags,
    /// `EFR.IASup`.
    ia_sup: bool,
    /// No entry forwards an interrupt as it came.
    sealed: bool,
}

impl<M: Mmio> AmdVi<M> {
    /// Requester ids `0..=max_dev`. Every entry in the table, including the tail of the last page, starts blocking.
    pub fn new(mmio: M, mem: &'static dyn TableMem, max_dev: u32) -> Result<Self, IommuError> {
        if max_dev > 0xffff {
            return Err(IommuError::DeviceOutOfRange);
        }
        let bytes = ((max_dev as u64 + 1) * DTE_BYTES).next_multiple_of(4096);
        let devtab = mem
            .alloc_aligned(bytes as usize, (bytes as usize).next_power_of_two())
            .ok_or(IommuError::NoMemory)?;
        let cmd = mem.alloc_page().ok_or(IommuError::NoMemory)?;
        let evt = mem.alloc_page().ok_or(IommuError::NoMemory)?;
        let sem = mem.alloc_page().ok_or(IommuError::NoMemory)?;
        let zero_root = mem.alloc_page().ok_or(IommuError::NoMemory)?;
        // The unit writes the event log and the semaphore: no dirty zero lines over its records.
        mem.clean(evt, 4096);
        mem.clean(sem, 4096);
        for i in 0..4096 / 8 {
            wr64(mem, zero_root, i, 0);
        }
        mem.clean(zero_root, 4096);
        let block = encode_dte(DomainMode::Block, LEVELS, 0, zero_root)[0];
        for i in 0..bytes / DTE_BYTES {
            wr64(mem, devtab + i * DTE_BYTES, 0, block);
        }
        mem.clean(devtab, bytes as usize);
        let efr = mmio.read64(REG_EFR);

        // The filled tables before the registers that hand them to the unit.
        azos_dma::order::io_wmb();
        // Size field is 4 KiB pages minus one.
        mmio.write64(REG_DEV_TABLE, (devtab & DTE_ROOT_MASK) | (bytes / 4096 - 1));
        mmio.write64(REG_CMD_BUF, (cmd & DTE_ROOT_MASK) | (LOG_LEN_CODE << LOG_LEN_SHIFT));
        mmio.write64(REG_CMD_HEAD, 0);
        mmio.write64(REG_CMD_TAIL, 0);
        mmio.write64(REG_EVT_LOG, (evt & DTE_ROOT_MASK) | (LOG_LEN_CODE << LOG_LEN_SHIFT));
        mmio.write64(REG_EVT_HEAD, 0);
        mmio.write64(REG_EVT_TAIL, 0);
        // Enable with the buffers, not after them. QEMU runs the command buffer only while the unit is enabled, and the table already blocks every device.
        mmio.write64(REG_CONTROL, CTRL_CMD_BUF_EN | CTRL_EVT_LOG_EN | CTRL_IOMMU_EN);
        if !wait_for(POLL, || {
            mmio.read64(REG_STATUS) & (STATUS_CMD_BUF_RUN | STATUS_EVT_LOG_RUN) == STATUS_CMD_BUF_RUN | STATUS_EVT_LOG_RUN
        }) {
            return Err(IommuError::Timeout("amd-vi: command buffer and event log did not start"));
        }

        let mut unit = AmdVi {
            mmio,
            mem,
            pt: PtFormat::new(PtKind::AmdVi, LEVELS),
            devtab,
            max_dev,
            cmd,
            cmd_tail: 0,
            evt,
            evt_head: 0,
            sem,
            sem_seq: 0,
            zero_root,
            tags: Tags::new(DOMAIN_FIRST, TAGS),
            ia_sup: efr & EFR_IASUP != 0,
            sealed: false,
        };
        unit.invalidate_all()?;
        Ok(unit)
    }

    fn command(&mut self, cmd: [u64; 2]) -> Result<(), IommuError> {
        let slot = (self.cmd_tail / ENTRY) as usize * 2;
        wr64(self.mem, self.cmd, slot, cmd[0]);
        wr64(self.mem, self.cmd, slot + 1, cmd[1]);
        self.mem.clean(self.cmd + self.cmd_tail, ENTRY as usize);
        self.cmd_tail = (self.cmd_tail + ENTRY) % LOG_BYTES;
        // The tail write is the doorbell: the command before it, for the unit.
        azos_dma::order::io_wmb();
        self.mmio.write64(REG_CMD_TAIL, self.cmd_tail);
        Ok(())
    }

    /// Drop cached device-table and page-table state. `INVALIDATE_IOMMU_ALL` without `EFR.IASup` is `ILLEGAL_COMMAND`.
    fn invalidate_all(&mut self) -> Result<(), IommuError> {
        if self.ia_sup {
            self.command(cmd_inv_all())?;
            return self.wait_complete();
        }
        let mut batch = 0;
        let pages = (1..DOMAIN_FIRST + TAGS as u16).map(cmd_inv_pages_all);
        let devs = (0..=self.max_dev).map(cmd_inv_dev_entry);
        for cmd in devs.chain(pages) {
            self.command(cmd)?;
            batch += 1;
            if batch == INV_BATCH {
                self.wait_complete()?;
                batch = 0;
            }
        }
        self.wait_complete()
    }

    fn wait_complete(&mut self) -> Result<(), IommuError> {
        self.sem_seq += 1;
        let seq = self.sem_seq;
        self.command(cmd_completion_wait(self.sem, seq))?;
        let mem = self.mem;
        let sem = self.sem;
        if !wait_for(POLL, || {
            mem.invalidate(sem, 8);
            rd64(mem, sem, 0) == seq
        }) {
            return Err(IommuError::Timeout("amd-vi: command completion"));
        }
        Ok(())
    }

    /// Give `dev` an interrupt remapping table of [`INTTAB_ENTRIES`] entries, all invalid, and route its interrupts through it, whatever its
    /// DMA does: an IOAPIC does none.
    pub fn enable_intr_table(&mut self, dev: u32) -> Result<(), IommuError> {
        if dev > self.max_dev {
            return Err(IommuError::DeviceOutOfRange);
        }
        let slot = self.devtab + dev as u64 * DTE_BYTES;
        if rd64(self.mem, slot, 2) & DTE_IRP_MASK != 0 {
            return Err(IommuError::Unsupported("amd-vi: interrupt table already set"));
        }
        let bytes = INTTAB_ENTRIES * 4;
        let table = self.mem.alloc_aligned(bytes, INTTAB_ALIGN).ok_or(IommuError::NoMemory)?;
        self.mem.clean(table, bytes);
        self.write_intr(dev, dte_intr_table(table, INTTABLEN_512))
    }

    fn write_intr(&mut self, dev: u32, q2: u64) -> Result<(), IommuError> {
        let slot = self.devtab + dev as u64 * DTE_BYTES;
        wr64(self.mem, slot, 2, q2);
        self.mem.clean(slot, DTE_BYTES as usize);
        self.command(cmd_inv_dev_entry(dev))?;
        self.command(cmd_inv_int_table(dev))?;
        self.wait_complete()
    }

    /// Entry `index` of the table of `dev` (the MSI data of its interrupt, bits 10:0) takes `e` (`irte`), or `0` to take it away.
    pub fn set_irte(&mut self, dev: u32, index: usize, e: u32) -> Result<(), IommuError> {
        if dev > self.max_dev || index >= INTTAB_ENTRIES {
            return Err(IommuError::DeviceOutOfRange);
        }
        let table = rd64(self.mem, self.devtab + dev as u64 * DTE_BYTES, 2) & DTE_IRP_MASK;
        if table == 0 {
            return Err(IommuError::Unsupported("amd-vi: no interrupt table"));
        }
        let (word, shift) = (index / 2, (index % 2) as u32 * 32);
        let old = rd64(self.mem, table, word);
        wr64(self.mem, table, word, old & !(0xffff_ffffu64 << shift) | (e as u64) << shift);
        self.mem.clean(table + word as u64 * 8, 8);
        self.command(cmd_inv_int_table(dev))?;
        self.wait_complete()
    }

    fn release_domain(&mut self, dev: u32) -> Result<(), IommuError> {
        let Some(did) = self.tags.of(dev) else {
            return Ok(());
        };
        self.command(cmd_inv_pages_all(did))?;
        self.wait_complete()?;
        self.tags.release(dev);
        Ok(())
    }
}

impl<M: Mmio + Send> IommuUnit for AmdVi<M> {
    fn flavour(&self) -> Flavour {
        Flavour::AmdVi
    }

    fn pt_format(&self) -> PtFormat {
        self.pt
    }

    fn attach(&mut self, dev: u32, mode: DomainMode) -> Result<(), IommuError> {
        if dev > self.max_dev {
            return Err(IommuError::DeviceOutOfRange);
        }
        let did = match mode {
            DomainMode::Translate { .. } => {
                self.tags.take(dev).ok_or(IommuError::Unsupported("amd-vi: out of domains"))?
            }
            _ => 1,
        };
        let dte = encode_dte(mode, self.pt.levels, did, self.zero_root);
        let slot = self.devtab + dev as u64 * DTE_BYTES;
        // Blocking first: a not-valid entry passes DMA through. Then the body, then the qword that carries the mode.
        wr64(self.mem, slot, 0, encode_dte(DomainMode::Block, self.pt.levels, 0, self.zero_root)[0]);
        let bare = if self.sealed { DTE_INTR_ABORT } else { dte[2] };
        let intr = dte_with_old_table(rd64(self.mem, slot, 2), bare, matches!(mode, DomainMode::Block));
        for (i, q) in [dte[1], intr, dte[3]].into_iter().enumerate() {
            wr64(self.mem, slot, i + 1, q);
        }
        self.mem.clean(slot, DTE_BYTES as usize);
        azos_dma::order::dma_wmb();
        wr64(self.mem, slot, 0, dte[0]);
        self.mem.clean(slot, 8);
        self.command(cmd_inv_dev_entry(dev))?;
        self.wait_complete()?;
        match mode {
            DomainMode::Translate { .. } => Ok(()),
            _ => self.release_domain(dev),
        }
    }

    fn flush(&mut self, dev: u32) -> Result<(), IommuError> {
        // Only a translating device has a domain of its own to flush.
        let Some(did) = self.tags.of(dev) else {
            return Ok(());
        };
        self.command(cmd_inv_pages_all(did))?;
        self.wait_complete()
    }

    /// Nothing to turn on: a requester is remapped from its first route. An entry holds an 8-bit APIC id, which x2APIC delivers to as well
    /// as long as every CPU has one.
    fn intr_remap_enable(&mut self, ids: ApicIds) -> Result<(), IommuError> {
        if ids.above_255 {
            return Err(IommuError::Unsupported("amd-vi: APIC ids above 255 need the 128-bit entry format"));
        }
        Ok(())
    }

    /// Every entry of the table, a requester nobody knows too, stops forwarding interrupts as they came.
    fn intr_remap_seal(&mut self) -> Result<(), IommuError> {
        self.sealed = true;
        let bytes = ((self.max_dev as u64 + 1) * DTE_BYTES).next_multiple_of(4096);
        for i in 0..bytes / DTE_BYTES {
            let slot = self.devtab + i * DTE_BYTES;
            if rd64(self.mem, slot, 2) & DTE_IRP_MASK == 0 {
                wr64(self.mem, slot, 2, DTE_INTR_ABORT);
            }
        }
        self.mem.clean(self.devtab, bytes as usize);
        self.invalidate_all()
    }

    /// The entry is the vector: the MSI data of a device is the index into its own table.
    fn intr_route(&mut self, rid: u32, vector: u8, dest: u32) -> Result<IntrMsi, IommuError> {
        let dest = u8::try_from(dest).map_err(|_| IommuError::DeviceOutOfRange)?;
        if rid > self.max_dev {
            return Err(IommuError::DeviceOutOfRange);
        }
        let q2 = rd64(self.mem, self.devtab + rid as u64 * DTE_BYTES, 2);
        if q2 & DTE_IRP_MASK == 0 {
            self.enable_intr_table(rid)?;
        } else if q2 & DTE_INTCTL_MASK != DTE_INTCTL_REMAP {
            // Blocked since its last route.
            self.write_intr(rid, dte_with_old_table(q2, 0, false))?;
        }
        self.set_irte(rid, vector as usize, irte(vector, dest, false))?;
        Ok(IntrMsi { address: INTR_MSI_ADDRESS, data: vector as u32 })
    }

    fn intr_unroute(&mut self, rid: u32, msi: IntrMsi) -> Result<(), IommuError> {
        self.set_irte(rid, (msi.data & 0x7ff) as usize, 0)
    }

    fn poll_faults(&mut self, sink: &mut dyn FnMut(DmaFault)) -> usize {
        let mut n = 0;
        // The unit advances the tail; the head is ours.
        while self.evt_head != self.mmio.read64(REG_EVT_TAIL) % LOG_BYTES {
            self.mem.invalidate(self.evt + self.evt_head, ENTRY as usize);
            let q0 = rd64(self.mem, self.evt + self.evt_head, 0);
            let q1 = rd64(self.mem, self.evt + self.evt_head, 1);
            sink(classify(&EventRecord::decode(q0, q1)));
            n += 1;
            self.evt_head = (self.evt_head + ENTRY) % LOG_BYTES;
            self.mmio.write64(REG_EVT_HEAD, self.evt_head);
        }
        if self.mmio.read64(REG_STATUS) & STATUS_EVT_OVERFLOW != 0 {
            self.mmio.write64(REG_STATUS, STATUS_EVT_OVERFLOW);
        }
        n
    }
}
