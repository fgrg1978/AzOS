// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Intel VT-d (spec rev 4.x, legacy mode; QEMU `-device intel-iommu`). Faults are polled registers; the fault-event interrupt stays masked.
//! Caching mode (`CAP.CM`, QEMU `caching-mode=on`) may cache not-present entries, so every new mapping is invalidated, not only a replaced one.
//! Root: `P` bit 0, `CTP` 63:12. Context low: `P` 0, `FPD` 1, `TT` 3:2 (0 translate, 2 pass-through), `SLPTPTR` 63:12. High: `AW` 2:0 (1 = 39-bit, 2 = 48-bit), `DID` 23:8.

use core::sync::atomic::{fence, Ordering};

use crate::pgtable::{Perm, PtFormat, PtKind};
use crate::vtd_ir as ir;
use crate::{
    rd64, wait_for, wr64, DmaFault, DomainMode, FaultKind, Flavour, IntrMsi, IommuError, IommuUnit, TableMem, Tags, POLL,
};
use azos_drvkit::Mmio;

pub const REG_CAP: usize = 0x08;
pub const REG_ECAP: usize = 0x10;
pub const REG_GCMD: usize = 0x18;
pub const REG_GSTS: usize = 0x1c;
pub const REG_RTADDR: usize = 0x20;
pub const REG_CCMD: usize = 0x28;
pub const REG_FSTS: usize = 0x34;
pub const REG_FECTL: usize = 0x38;

pub const GCMD_TE: u32 = 1 << 31;
pub const GCMD_SRTP: u32 = 1 << 30;
pub const GCMD_WBF: u32 = 1 << 27;
pub const GSTS_TES: u32 = 1 << 31;
pub const GSTS_RTPS: u32 = 1 << 30;
pub const GSTS_WBFS: u32 = 1 << 27;
pub const FECTL_IM: u32 = 1 << 31;
pub const FSTS_PFO: u32 = 1 << 0;

pub const CCMD_ICC: u64 = 1 << 63;
pub const CCMD_GLOBAL: u64 = 1 << 61;
pub const IOTLB_IVT: u64 = 1 << 63;
pub const IOTLB_GLOBAL: u64 = 1 << 60;
pub const IOTLB_DRAIN_R: u64 = 1 << 49;
pub const IOTLB_DRAIN_W: u64 = 1 << 48;

pub const ECAP_PT: u64 = 1 << 6;
pub const CAP_RWBF: u64 = 1 << 4;
/// `CAP.SLLPS` bit 1: second-level tables take 1 GiB leaves.
pub const CAP_SLLPS_1G: u64 = 1 << 35;

/// `ECAP.IRO * 16` is the IOTLB-invalidate block; the register is 8 bytes into it.
pub const fn iotlb_reg(ecap: u64) -> usize {
    (((ecap >> 8) & 0x3ff) as usize) * 16 + 8
}

/// `CAP.FRO * 16`: the offset of the fault-recording registers.
pub const fn frcd_base(cap: u64) -> usize {
    (((cap >> 24) & 0x3ff) as usize) * 16
}

/// `CAP.NFR + 1`: how many fault-recording registers.
pub const fn frcd_count(cap: u64) -> usize {
    (((cap >> 40) & 0xff) as usize) + 1
}

/// Register bytes these capabilities need. Invalidate and fault blocks can sit past the first 4 KiB.
pub const fn register_span(cap: u64, ecap: u64) -> usize {
    let iotlb = iotlb_reg(ecap) + 8;
    let faults = frcd_base(cap) + frcd_count(cap) * 16;
    let top = if iotlb > faults { iotlb } else { faults };
    if top > 0x1000 { top } else { 0x1000 }
}

/// `CAP.SAGAW`: bit 1 = 39-bit (3-level), bit 2 = 48-bit (4-level).
pub const fn sagaw(cap: u64) -> u32 {
    ((cap >> 8) & 0x1f) as u32
}

/// Number of domain ids (`CAP.ND`: 16 << 2n).
pub const fn ndoms(cap: u64) -> u32 {
    1u32 << (4 + 2 * (cap & 7) as u32)
}

const ROOT_P: u64 = 1 << 0;
const CTX_P: u64 = 1 << 0;
const CTX_TT_SHIFT: u32 = 2;
pub const TT_TRANSLATE: u64 = 0;
pub const TT_PASSTHROUGH: u64 = 2;
const CTX_AW_MASK: u64 = 7;
const CTX_DID_SHIFT: u32 = 8;
const ADDR_MASK: u64 = !0xfff;

pub const fn root_entry(ctx_pa: u64) -> [u64; 2] {
    [(ctx_pa & ADDR_MASK) | ROOT_P, 0]
}

/// Context entry for `mode`. `aw` is 1 (39-bit) or 2 (48-bit). `Block` is not present.
pub const fn context_entry(mode: DomainMode, aw: u8, did: u16) -> [u64; 2] {
    let hi = (aw as u64 & CTX_AW_MASK) | ((did as u64) << CTX_DID_SHIFT);
    match mode {
        DomainMode::Block => [0, 0],
        DomainMode::Bypass => [CTX_P | (TT_PASSTHROUGH << CTX_TT_SHIFT), hi],
        DomainMode::Translate { root_pa } => [(root_pa & ADDR_MASK) | CTX_P | (TT_TRANSLATE << CTX_TT_SHIFT), hi],
    }
}

/// Fault reasons this crate names (VT-d spec, "Fault Reasons").
pub mod reason {
    pub const ROOT_ENTRY_NOT_PRESENT: u8 = 0x01;
    pub const CONTEXT_ENTRY_NOT_PRESENT: u8 = 0x02;
    pub const CONTEXT_ENTRY_INVALID: u8 = 0x03;
    pub const ADDR_ABOVE_MGAW: u8 = 0x04;
    pub const WRITE_NOT_PERMITTED: u8 = 0x05;
    pub const READ_NOT_PERMITTED: u8 = 0x06;
    pub const ROOT_TABLE_ACCESS: u8 = 0x08;
    pub const CONTEXT_TABLE_ACCESS: u8 = 0x09;
    pub const ROOT_ENTRY_RESERVED: u8 = 0x0a;
    pub const CONTEXT_ENTRY_RESERVED: u8 = 0x0b;
    pub const TT_BLOCKED: u8 = 0x0d;
}

/// Fault register: low `FI` 63:12, high `SID` 15:0, `FR` 39:32, `F` 63.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FaultRecord {
    pub reason: u8,
    pub source_id: u16,
    pub page_addr: u64,
}

pub const FRCD_F: u64 = 1 << 63;

impl FaultRecord {
    /// `None` when the register holds no fault (`F` clear).
    pub fn decode(lo: u64, hi: u64) -> Option<Self> {
        if hi & FRCD_F == 0 {
            return None;
        }
        Some(FaultRecord { reason: ((hi >> 32) & 0xff) as u8, source_id: (hi & 0xffff) as u16, page_addr: lo & ADDR_MASK })
    }

    /// The two qwords as a unit would hold them (tests of `decode`).
    pub fn encode(&self) -> (u64, u64) {
        (self.page_addr & ADDR_MASK, FRCD_F | ((self.reason as u64) << 32) | self.source_id as u64)
    }
}

pub fn classify(r: &FaultRecord) -> DmaFault {
    let kind = match r.reason {
        reason::ADDR_ABOVE_MGAW | reason::WRITE_NOT_PERMITTED | reason::READ_NOT_PERMITTED => FaultKind::UnmappedIova,
        reason::ROOT_ENTRY_NOT_PRESENT
        | reason::CONTEXT_ENTRY_NOT_PRESENT
        | reason::CONTEXT_ENTRY_INVALID
        | reason::ROOT_TABLE_ACCESS
        | reason::CONTEXT_TABLE_ACCESS
        | reason::ROOT_ENTRY_RESERVED
        | reason::CONTEXT_ENTRY_RESERVED
        | reason::TT_BLOCKED => FaultKind::BadDeviceEntry,
        other => FaultKind::Other(other as u32),
    };
    DmaFault { device_id: r.source_id as u32, fault_addr: r.page_addr, kind }
}

/// Domain id of every passed-through device: all of them use the pass-through type, or all of them the one identity table.
const DID_BYPASS: u16 = 1;
/// First domain id of a translating device. 0 is reserved in caching mode; 1 is [`DID_BYPASS`].
const DID_FIRST: u16 = 2;

const GIB: u64 = 1 << 30;
/// What one table of 1 GiB leaves spans.
const LEAF_TABLE_SPAN: u64 = 512 * GIB;

/// The invalidation queue every cache flush goes through once it is on: one page of 128-bit descriptors, each followed by a wait
/// descriptor whose status write says the unit got there.
struct Queue {
    base: u64,
    tail: usize,
    status: u64,
    seq: u32,
}

const QUEUE_ENTRIES: usize = 4096 / ir::ENTRY_BYTES;

struct IrTable {
    pa: u64,
    entries: usize,
    x2apic: bool,
    /// One bit per entry in use.
    used: [u64; 4],
}

pub struct Vtd<M: Mmio> {
    mmio: M,
    mem: &'static dyn TableMem,
    cap: u64,
    ecap: u64,
    pt: PtFormat,
    aw: u8,
    root: u64,
    gcmd: u32,
    tags: Tags,
    queue: Option<Queue>,
    ir: Option<IrTable>,
    /// Without `ECAP.PT`, what a passed-through function reaches: `[0, open_below)` mapped to itself.
    open_below: u64,
    /// Root and address width of that table, made for the first function that needs it.
    identity: Option<(u64, u8)>,
}

impl<M: Mmio> Vtd<M> {
    /// Empty root table, translation on. `window` is the register bytes `mmio` reaches.
    pub fn new(mmio: M, mem: &'static dyn TableMem, window: usize) -> Result<Self, IommuError> {
        let cap = mmio.read64(REG_CAP);
        let ecap = mmio.read64(REG_ECAP);
        if register_span(cap, ecap) > window && !cfg!(feature = "vtd-window-canary") {
            return Err(IommuError::Unsupported("vt-d: registers past the mapped window"));
        }
        let (levels, aw) = if sagaw(cap) & 0b010 != 0 {
            (3, 1)
        } else if sagaw(cap) & 0b100 != 0 {
            (4, 2)
        } else {
            return Err(IommuError::Unsupported("vt-d: neither 39-bit nor 48-bit second-level tables"));
        };
        if ecap & ECAP_PT == 0 && cfg!(feature = "vtd-needs-pt-canary") {
            return Err(IommuError::Unsupported("vt-d: no pass-through translation type"));
        }
        let root = mem.alloc_page().ok_or(IommuError::NoMemory)?;

        // Keep the fault-event interrupt masked: faults are polled.
        mmio.write32(REG_FECTL, FECTL_IM);

        // `CAP.ND` domain ids, minus 0 and the pass-through id.
        let slots = ndoms(cap) as usize - DID_FIRST as usize;
        let mut unit = Vtd {
            mmio,
            mem,
            cap,
            ecap,
            pt: PtFormat::new(PtKind::Vtd, levels),
            aw,
            root,
            gcmd: 0,
            tags: Tags::new(DID_FIRST, slots),
            queue: None,
            ir: None,
            open_below: 0,
            identity: None,
        };
        unit.write_buffer_flush()?;
        // Root table pointer, legacy mode (TTM = 0).
        unit.mmio.write64(REG_RTADDR, root);
        unit.command(GCMD_SRTP, GSTS_RTPS)?;
        unit.invalidate_all()?;
        unit.gcmd |= GCMD_TE;
        unit.command(0, GSTS_TES)?;
        Ok(unit)
    }

    /// Let a unit without the pass-through type serve [`DomainMode::Bypass`] with a table mapping `[0, top)` to itself.
    /// Without this call such a unit refuses it, and the function stays blocked.
    pub fn with_identity_below(mut self, top: u64) -> Self {
        self.open_below = top;
        self
    }

    /// The unit has the pass-through translation type.
    pub fn passes_through(&self) -> bool {
        self.ecap & ECAP_PT != 0 || cfg!(feature = "vtd-pt-assumed-canary")
    }

    fn identity_table(&mut self) -> Result<(u64, u8), IommuError> {
        if let Some(t) = self.identity {
            return Ok(t);
        }
        if self.open_below == 0 {
            return Err(IommuError::Unsupported("vt-d: no pass-through translation type"));
        }
        if self.cap & CAP_SLLPS_1G == 0 {
            return Err(IommuError::Unsupported("vt-d: no pass-through type and no 1 GiB pages"));
        }
        let gib = self.open_below.div_ceil(GIB);
        let tables = gib.div_ceil(512);
        let (levels, aw) = match sagaw(self.cap) {
            s if s & 0b010 != 0 && tables == 1 => (3, 1),
            s if s & 0b100 != 0 && tables <= 512 => (4, 2),
            _ => return Err(IommuError::Unsupported("vt-d: memory past the identity table's reach")),
        };
        let fmt = PtFormat::new(PtKind::Vtd, levels);
        let top = if levels == 4 { Some(self.mem.alloc_page().ok_or(IommuError::NoMemory)?) } else { None };
        let mut root = top;
        for t in 0..tables {
            let table = self.mem.alloc_page().ok_or(IommuError::NoMemory)?;
            for i in 0..(gib - t * 512).min(512) {
                wr64(self.mem, table, i as usize, fmt.upper_leaf_entry(t * LEAF_TABLE_SPAN + i * GIB, Perm::RW));
            }
            self.mem.clean(table, 4096);
            match top {
                Some(top) => wr64(self.mem, top, t as usize, fmt.table_entry(table, 2)),
                None => root = Some(table),
            }
        }
        let root = root.ok_or(IommuError::NoMemory)?;
        self.mem.clean(root, 4096);
        self.identity = Some((root, aw));
        Ok((root, aw))
    }

    /// Write `GCMD` (enabled bits plus one-shot `extra`) and wait until `GSTS` shows `status`.
    fn command(&mut self, extra: u32, status: u32) -> Result<(), IommuError> {
        self.mmio.write32(REG_GCMD, self.gcmd | extra);
        if !wait_for(POLL, || self.mmio.read32(REG_GSTS) & status != 0) {
            return Err(IommuError::Timeout("vt-d: global command not acknowledged"));
        }
        Ok(())
    }

    /// Units with `CAP.RWBF` buffer table writes: flush them before the unit reads.
    fn write_buffer_flush(&mut self) -> Result<(), IommuError> {
        if self.cap & CAP_RWBF == 0 {
            return Ok(());
        }
        self.mmio.write32(REG_GCMD, self.gcmd | GCMD_WBF);
        if !wait_for(POLL, || self.mmio.read32(REG_GSTS) & GSTS_WBFS == 0) {
            return Err(IommuError::Timeout("vt-d: write-buffer flush"));
        }
        Ok(())
    }

    /// Global context-cache then IOTLB invalidation; once queued invalidation is on the register interface must not be used.
    fn invalidate_all(&mut self) -> Result<(), IommuError> {
        if self.queue.is_some() {
            self.submit(ir::context_global())?;
            return self.submit(ir::iotlb_global());
        }
        self.mmio.write64(REG_CCMD, CCMD_ICC | CCMD_GLOBAL);
        if !wait_for(POLL, || self.mmio.read64(REG_CCMD) & CCMD_ICC == 0) {
            return Err(IommuError::Timeout("vt-d: context-cache invalidation"));
        }
        let reg = iotlb_reg(self.ecap);
        self.mmio.write64(reg, IOTLB_IVT | IOTLB_GLOBAL | IOTLB_DRAIN_R | IOTLB_DRAIN_W);
        if !wait_for(POLL, || self.mmio.read64(reg) & IOTLB_IVT == 0) {
            return Err(IommuError::Timeout("vt-d: IOTLB invalidation"));
        }
        Ok(())
    }

    /// Queued invalidation on: a 4 KiB queue and a status word the wait descriptors write.
    fn enable_queue(&mut self) -> Result<(), IommuError> {
        if self.queue.is_some() {
            return Ok(());
        }
        if self.ecap & ir::ECAP_QI == 0 {
            return Err(IommuError::Unsupported("vt-d: no queued invalidation"));
        }
        let base = self.mem.alloc_page().ok_or(IommuError::NoMemory)?;
        let status = self.mem.alloc_page().ok_or(IommuError::NoMemory)?;
        self.mem.clean(base, 4096);
        self.mem.clean(status, 4096);
        self.mmio.write64(ir::REG_IQA, ir::iqa(base, 0));
        self.mmio.write64(ir::REG_IQT, 0);
        self.gcmd |= ir::GCMD_QIE;
        self.command(0, ir::GSTS_QIES)?;
        self.queue = Some(Queue { base, tail: 0, status, seq: 0 });
        Ok(())
    }

    /// Queue `desc` and wait until the unit has executed it.
    fn submit(&mut self, desc: [u64; 2]) -> Result<(), IommuError> {
        let mem = self.mem;
        let q = self.queue.as_mut().ok_or(IommuError::Unsupported("vt-d: queued invalidation is off"))?;
        q.seq = q.seq.wrapping_add(1);
        let wait = ir::wait_descriptor(q.seq, q.status);
        for (i, d) in [desc, wait].into_iter().enumerate() {
            let at = ((q.tail + i) % QUEUE_ENTRIES) * 2;
            wr64(mem, q.base, at + 1, d[1]);
            wr64(mem, q.base, at, d[0]);
        }
        mem.clean(q.base, 4096);
        q.tail = (q.tail + 2) % QUEUE_ENTRIES;
        let (tail, status, seq) = (q.tail, q.status, q.seq);
        self.mmio.write64(ir::REG_IQT, (tail * ir::ENTRY_BYTES) as u64);
        let done = wait_for(POLL, || {
            mem.invalidate(status, 8);
            rd64(mem, status, 0) as u32 == seq
        });
        if done { Ok(()) } else { Err(IommuError::Timeout("vt-d: invalidation queue")) }
    }

    /// Interrupt remapping on with `2^log2_entries` entries (at most 256, what `intr_route` hands out), every one not present;
    /// compatibility-format interrupts still pass until [`Vtd::seal_intr_remap`].
    /// `x2apic` selects extended interrupt mode (32-bit destinations).
    pub fn enable_intr_remap(&mut self, log2_entries: u8, x2apic: bool) -> Result<(), IommuError> {
        if self.ecap & ir::ECAP_IR == 0 {
            return Err(IommuError::Unsupported("vt-d: no interrupt remapping"));
        }
        if x2apic && self.ecap & ir::ECAP_EIM == 0 {
            return Err(IommuError::Unsupported("vt-d: no extended interrupt mode"));
        }
        if self.ir.is_some() || !(1..=ir::MAX_LOG2_ENTRIES).contains(&log2_entries) {
            return Err(IommuError::Unsupported("vt-d: interrupt remapping table size"));
        }
        self.enable_queue()?;
        let entries = 1usize << log2_entries;
        let pa = self.mem.alloc_aligned(entries * ir::ENTRY_BYTES, 4096).ok_or(IommuError::NoMemory)?;
        self.mem.clean(pa, entries * ir::ENTRY_BYTES);
        self.mmio.write64(ir::REG_IRTA, ir::irta(pa, log2_entries, x2apic));
        self.command(ir::GCMD_SIRTP, ir::GSTS_IRTPS)?;
        self.submit(ir::iec_global())?;
        self.gcmd |= ir::GCMD_IRE | ir::GCMD_CFI;
        self.command(0, ir::GSTS_IRES | ir::GSTS_CFIS)?;
        self.ir = Some(IrTable { pa, entries, x2apic, used: [0; 4] });
        Ok(())
    }

    /// Refuse compatibility-format interrupts: from here every one that reaches the CPU went through an entry.
    pub fn seal_intr_remap(&mut self) -> Result<(), IommuError> {
        if self.ir.is_none() {
            return Err(IommuError::Unsupported("vt-d: interrupt remapping is off"));
        }
        self.gcmd &= !ir::GCMD_CFI;
        self.mmio.write32(REG_GCMD, self.gcmd);
        if !wait_for(POLL, || self.mmio.read32(REG_GSTS) & ir::GSTS_CFIS == 0) {
            return Err(IommuError::Timeout("vt-d: compatibility-format interrupts still pass"));
        }
        Ok(())
    }

    /// How many entries the interrupt remapping table has (0: off).
    pub fn intr_remap_entries(&self) -> usize {
        self.ir.as_ref().map_or(0, |t| t.entries)
    }

    /// Install `e` (`vtd_ir::irte`) at `index`, or take the entry away with `[0, 0]`, and flush the entry from the unit's cache. An
    /// entry in use is not present for a moment while it is rewritten.
    pub fn set_irte(&mut self, index: usize, e: [u64; 2]) -> Result<(), IommuError> {
        let t = self.ir.as_ref().ok_or(IommuError::Unsupported("vt-d: interrupt remapping is off"))?;
        if index >= t.entries {
            return Err(IommuError::DeviceOutOfRange);
        }
        let (pa, at) = (t.pa, index * 2);
        let slot = pa + (index * ir::ENTRY_BYTES) as u64;
        wr64(self.mem, pa, at, 0);
        self.mem.clean(slot, ir::ENTRY_BYTES);
        wr64(self.mem, pa, at + 1, e[1]);
        wr64(self.mem, pa, at, e[0]);
        self.mem.clean(slot, ir::ENTRY_BYTES);
        self.submit(ir::iec_selective(index as u16, 0))
    }

    fn context_slot(&mut self, dev: u32) -> Result<u64, IommuError> {
        if dev > 0xffff {
            return Err(IommuError::DeviceOutOfRange);
        }
        let bus = (dev >> 8) as usize;
        let devfn = (dev & 0xff) as u64;
        let root_lo = rd64(self.mem, self.root, bus * 2);
        let ctx = if root_lo & ROOT_P != 0 {
            root_lo & ADDR_MASK
        } else {
            let ctx = self.mem.alloc_page().ok_or(IommuError::NoMemory)?;
            let e = root_entry(ctx);
            wr64(self.mem, self.root, bus * 2 + 1, e[1]);
            wr64(self.mem, self.root, bus * 2, e[0]);
            self.mem.clean(self.root + bus as u64 * 16, 16);
            ctx
        };
        Ok(ctx + devfn * 16)
    }
}

impl<M: Mmio + Send> IommuUnit for Vtd<M> {
    fn flavour(&self) -> Flavour {
        Flavour::Vtd
    }

    fn pt_format(&self) -> PtFormat {
        self.pt
    }

    fn attach(&mut self, dev: u32, mode: DomainMode) -> Result<(), IommuError> {
        let (entry, aw) = match mode {
            DomainMode::Bypass if !self.passes_through() => {
                let (root_pa, aw) = self.identity_table()?;
                (DomainMode::Translate { root_pa }, aw)
            }
            _ => (mode, self.aw),
        };
        let slot = self.context_slot(dev)?;
        let did = match mode {
            DomainMode::Translate { .. } => {
                self.tags.take(dev).ok_or(IommuError::Unsupported("vt-d: out of domain ids"))?
            }
            _ => DID_BYPASS,
        };
        let e = context_entry(entry, aw, did);
        // Not present first, so the unit never sees a half-written entry.
        wr64(self.mem, slot, 0, 0);
        wr64(self.mem, slot, 1, e[1]);
        self.mem.clean(slot, 16);
        fence(Ordering::Release);
        wr64(self.mem, slot, 0, e[0]);
        self.mem.clean(slot, 16);
        self.write_buffer_flush()?;
        // The global invalidation drops IOTLB entries of the id this device gives up, so the id can be reused.
        self.invalidate_all()?;
        if !matches!(mode, DomainMode::Translate { .. }) {
            self.tags.release(dev);
        }
        Ok(())
    }

    fn flush(&mut self, _dev: u32) -> Result<(), IommuError> {
        self.invalidate_all()
    }

    fn intr_remap_enable(&mut self, ids: crate::ApicIds) -> Result<(), IommuError> {
        let x2apic = ids.x2apic;
        self.enable_intr_remap(8, x2apic)
    }

    fn intr_remap_seal(&mut self) -> Result<(), IommuError> {
        self.seal_intr_remap()
    }

    /// An entry compares the 16 bits of a bus, device and function: a function of another PCI segment would share it with its namesake here.
    fn intr_route(&mut self, rid: u32, vector: u8, dest: u32) -> Result<IntrMsi, IommuError> {
        let rid = u16::try_from(rid).map_err(|_| IommuError::Unsupported("vt-d: the requester is on a PCI segment above 0"))?;
        let t = self.ir.as_mut().ok_or(IommuError::Unsupported("vt-d: interrupt remapping is off"))?;
        let index = (0..t.entries).find(|&i| t.used[i / 64] >> (i % 64) & 1 == 0).ok_or(IommuError::Unsupported("vt-d: out of interrupt entries"))?;
        let d = ir::Delivery { vector, dest, mode: 0, logical: false, level: false };
        let e = ir::irte(d, rid, t.x2apic);
        t.used[index / 64] |= 1 << (index % 64);
        if let Err(err) = self.set_irte(index, e) {
            if let Some(t) = self.ir.as_mut() {
                t.used[index / 64] &= !(1 << (index % 64));
            }
            return Err(err);
        }
        Ok(IntrMsi { address: ir::msi_address(index as u16), data: ir::msi_data(0) })
    }

    fn intr_unroute(&mut self, _rid: u32, msi: IntrMsi) -> Result<(), IommuError> {
        let index = ir::msi_index(msi.address);
        self.set_irte(index as usize, [0, 0])?;
        if let Some(t) = self.ir.as_mut() {
            t.used[index as usize / 64] &= !(1 << (index % 64));
        }
        Ok(())
    }

    fn poll_faults(&mut self, sink: &mut dyn FnMut(DmaFault)) -> usize {
        let base = frcd_base(self.cap);
        let mut n = 0;
        for i in 0..frcd_count(self.cap) {
            let off = base + i * 16;
            let hi = self.mmio.read64(off + 8);
            if hi & FRCD_F == 0 {
                continue;
            }
            let lo = self.mmio.read64(off);
            if let Some(r) = FaultRecord::decode(lo, hi) {
                sink(classify(&r));
                n += 1;
            }
            // Write 1 to F to free the register.
            self.mmio.write64(off + 8, FRCD_F);
        }
        // Overflow (a fault was lost): write 1 to clear.
        if self.mmio.read32(REG_FSTS) & FSTS_PFO != 0 {
            self.mmio.write32(REG_FSTS, FSTS_PFO);
        }
        n
    }
}
