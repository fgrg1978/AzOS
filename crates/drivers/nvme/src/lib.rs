// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! NVMe wire protocol (NVMe 1.4 base): the arithmetic and encodings, nothing else.
//!
//! No MMIO, DMA memory, allocation or `unsafe`, so tests/host/nvme-tests checks every
//! field layout on the host and the driver (`crates/drivers/block/src/nvme.rs`) holds
//! no bit-twiddling. Formats other than 512-byte blocks decode, but the driver refuses them.
#![no_std]
#![forbid(unsafe_code)]

pub const REG_CAP: usize = 0x00;
pub const REG_VS: usize = 0x08;
pub const REG_INTMS: usize = 0x0c;
pub const REG_INTMC: usize = 0x10;
pub const REG_CC: usize = 0x14;
pub const REG_CSTS: usize = 0x1c;
pub const REG_AQA: usize = 0x24;
pub const REG_ASQ: usize = 0x28;
pub const REG_ACQ: usize = 0x30;
pub const DOORBELL_BASE: usize = 0x1000;

pub const CC_EN: u32 = 1 << 0;
pub const CSTS_RDY: u32 = 1 << 0;
pub const CSTS_CFS: u32 = 1 << 1;

// CC.SHN (section 3.1.5) and CSTS.SHST (section 3.1.6).
pub const CC_SHN_MASK: u32 = 0b11 << 14;
pub const CC_SHN_NORMAL: u32 = 0b01 << 14;
pub const CSTS_SHST_MASK: u32 = 0b11 << 2;
pub const CSTS_SHST_COMPLETE: u32 = 0b10 << 2;

/// Normal shutdown request (section 7.6.2); every other field, `EN` included, kept.
pub const fn cc_shutdown(cc: u32) -> u32 {
    cc & !CC_SHN_MASK | CC_SHN_NORMAL
}

pub const fn shutdown_complete(csts: u32) -> bool {
    csts & CSTS_SHST_MASK == CSTS_SHST_COMPLETE
}

/// Linux's ceiling (`nvme_init_ctrl_finish`): RTD3E is 32 bits of microseconds, and a
/// nonsense value must not hold a power-off for an hour.
pub const RTD3E_CAP_MS: u64 = 60_000;

/// RTD3E (`rtd3e_us`, 0 = not reported) in whole milliseconds, clamped to
/// `floor_ms..=max(floor_ms, RTD3E_CAP_MS)`.
pub const fn shutdown_timeout_ms(rtd3e_us: u32, floor_ms: u64) -> u64 {
    let rtd3e_ms = (rtd3e_us as u64).div_ceil(1000);
    let cap = if floor_ms > RTD3E_CAP_MS { floor_ms } else { RTD3E_CAP_MS };
    let t = if rtd3e_ms > floor_ms { rtd3e_ms } else { floor_ms };
    if t > cap { cap } else { t }
}

/// `CC.IOSQES` and `CC.IOCQES` take the log2 of these.
pub const SQE_BYTES: usize = 64;
pub const CQE_BYTES: usize = 16;
pub const SQES_LOG2: u32 = 6;
pub const CQES_LOG2: u32 = 4;

/// The controller memory page size programmed (`CC.MPS` = 0).
pub const PAGE_SIZE: usize = 4096;

/// `CAP` (section 3.1.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cap {
    /// A count; the register is 0-based.
    pub max_queue_entries: u32,
    /// `CQR`: queue memory must be physically contiguous (ours is one page each).
    pub contiguous_required: bool,
    pub ready_timeout_ms: u64,
    pub dstrd: u32,
    pub nvm_command_set: bool,
    pub mps_min_shift: u32,
    pub mps_max_shift: u32,
}

pub fn decode_cap(cap: u64) -> Cap {
    Cap {
        max_queue_entries: (cap & 0xffff) as u32 + 1,
        contiguous_required: cap >> 16 & 1 != 0,
        ready_timeout_ms: (cap >> 24 & 0xff) * 500,
        dstrd: (cap >> 32 & 0xf) as u32,
        nvm_command_set: cap >> 37 & 1 != 0,
        mps_min_shift: 12 + (cap >> 48 & 0xf) as u32,
        mps_max_shift: 12 + (cap >> 52 & 0xf) as u32,
    }
}

/// NVM command set, 4 KiB pages and round-robin arbitration are the zero fields.
pub const fn cc_enable() -> u32 {
    CC_EN | (SQES_LOG2 << 16) | (CQES_LOG2 << 20)
}

/// Both counts 2..=4096; the fields are 0-based.
pub const fn aqa(sq_entries: u32, cq_entries: u32) -> u32 {
    (sq_entries - 1) | ((cq_entries - 1) << 16)
}

/// Section 3.1.10: `0x1000 + (2 * qid + cq) * (4 << CAP.DSTRD)`.
pub const fn doorbell_offset(qid: u16, cq: bool, dstrd: u32) -> usize {
    let stride = 4usize << dstrd;
    DOORBELL_BASE + (2 * qid as usize + cq as usize) * stride
}

pub const fn ring_next(i: u16, depth: u16) -> u16 {
    if i + 1 >= depth { 0 } else { i + 1 }
}

/// One slot always stays empty, so full and empty differ.
pub const fn sq_full(head: u16, tail: u16, depth: u16) -> bool {
    ring_next(tail, depth) == head
}

pub const fn sq_used(head: u16, tail: u16, depth: u16) -> u16 {
    if tail >= head { tail - head } else { depth - head + tail }
}

/// Head and expected phase tag of the next completion: the phase starts at 1 (the
/// queue memory is zeroed) and flips every time the head wraps.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CqCursor {
    pub head: u16,
    pub phase: bool,
}

impl CqCursor {
    pub const fn new() -> Self {
        CqCursor { head: 0, phase: true }
    }

    pub fn advance(&mut self, depth: u16) {
        self.head = ring_next(self.head, depth);
        if self.head == 0 {
            self.phase = !self.phase;
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct Cqe {
    pub dw0: u32,
    pub dw1: u32,
    pub dw2: u32,
    pub dw3: u32,
}

impl Cqe {
    /// Equals the cursor's phase exactly when the controller wrote this entry this lap.
    pub const fn phase(&self) -> bool {
        self.dw3 >> 16 & 1 != 0
    }
    pub const fn cid(&self) -> u16 {
        self.dw3 as u16
    }
    /// SC (7:0) and SCT (10:8) from `dw3[27:17]`, without CRD, More and DNR; 0 is success.
    pub const fn status(&self) -> u16 {
        (self.dw3 >> 17 & 0x7ff) as u16
    }
    /// Every SQ slot before the controller's head when it posted this entry is free again.
    pub const fn sq_head(&self) -> u16 {
        self.dw2 as u16
    }
    pub const fn sq_id(&self) -> u16 {
        (self.dw2 >> 16) as u16
    }
    pub const fn is_success(&self) -> bool {
        self.status() == 0
    }
    pub const fn do_not_retry(&self) -> bool {
        self.dw3 >> 31 & 1 != 0
    }
}

pub const fn cqe_is_new(cqe: &Cqe, phase: bool) -> bool {
    cqe.phase() == phase
}

pub const fn status_type(status: u16) -> u8 {
    (status >> 8 & 7) as u8
}
pub const fn status_code(status: u16) -> u8 {
    status as u8
}

pub const OP_ADMIN_DELETE_SQ: u8 = 0x00;
pub const OP_ADMIN_CREATE_SQ: u8 = 0x01;
pub const OP_ADMIN_DELETE_CQ: u8 = 0x04;
pub const OP_ADMIN_CREATE_CQ: u8 = 0x05;
pub const OP_ADMIN_IDENTIFY: u8 = 0x06;
pub const OP_ADMIN_SET_FEATURES: u8 = 0x09;
pub const OP_NVM_FLUSH: u8 = 0x00;
pub const OP_NVM_WRITE: u8 = 0x01;
pub const OP_NVM_READ: u8 = 0x02;
/// Dataset Management (section 6.7): with the Deallocate attribute, a TRIM.
pub const OP_NVM_DSM: u8 = 0x09;

pub const CNS_NAMESPACE: u8 = 0x00;
pub const CNS_CONTROLLER: u8 = 0x01;
pub const FID_NUMBER_OF_QUEUES: u8 = 0x07;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sqe(pub [u32; 16]);

impl Sqe {
    const fn base(opcode: u8, cid: u16, nsid: u32) -> Self {
        let mut d = [0u32; 16];
        // CDW0: opcode 7:0, FUSE 9:8 = 0, PSDT 15:14 = 0 (PRPs), CID 31:16.
        d[0] = opcode as u32 | (cid as u32) << 16;
        d[1] = nsid;
        Sqe(d)
    }
    const fn prps(mut self, prp1: u64, prp2: u64) -> Self {
        self.0[6] = prp1 as u32;
        self.0[7] = (prp1 >> 32) as u32;
        self.0[8] = prp2 as u32;
        self.0[9] = (prp2 >> 32) as u32;
        self
    }
    pub const fn opcode(&self) -> u8 {
        self.0[0] as u8
    }
    pub const fn cid(&self) -> u16 {
        (self.0[0] >> 16) as u16
    }
    pub const fn nsid(&self) -> u32 {
        self.0[1]
    }
    pub const fn prp1(&self) -> u64 {
        self.0[6] as u64 | (self.0[7] as u64) << 32
    }
    pub const fn prp2(&self) -> u64 {
        self.0[8] as u64 | (self.0[9] as u64) << 32
    }
    pub const fn slba(&self) -> u64 {
        self.0[10] as u64 | (self.0[11] as u64) << 32
    }
    pub const fn nlb_field(&self) -> u16 {
        self.0[12] as u16
    }
    pub fn to_bytes(&self) -> [u8; SQE_BYTES] {
        let mut b = [0u8; SQE_BYTES];
        for (i, d) in self.0.iter().enumerate() {
            b[i * 4..i * 4 + 4].copy_from_slice(&d.to_le_bytes());
        }
        b
    }
}

pub const fn identify(cid: u16, nsid: u32, cns: u8, prp1: u64) -> Sqe {
    let mut s = Sqe::base(OP_ADMIN_IDENTIFY, cid, nsid).prps(prp1, 0);
    s.0[10] = cns as u32;
    s
}

/// Counts, not 0-based; the field is.
pub const fn set_number_of_queues(cid: u16, sq: u16, cq: u16) -> Sqe {
    let mut s = Sqe::base(OP_ADMIN_SET_FEATURES, cid, 0);
    s.0[10] = FID_NUMBER_OF_QUEUES as u32;
    s.0[11] = (sq as u32 - 1) | (cq as u32 - 1) << 16;
    s
}

/// Physically contiguous; interrupt vector `vector` when `interrupts`, else polled.
pub const fn create_io_cq(cid: u16, qid: u16, entries: u16, queue_pa: u64, vector: u16, interrupts: bool) -> Sqe {
    let mut s = Sqe::base(OP_ADMIN_CREATE_CQ, cid, 0).prps(queue_pa, 0);
    s.0[10] = qid as u32 | (entries as u32 - 1) << 16;
    // CDW11: PC (bit 0) = 1, IEN (bit 1), IV (31:16).
    s.0[11] = 1 | (interrupts as u32) << 1 | (vector as u32) << 16;
    s
}

pub const fn create_io_sq(cid: u16, qid: u16, entries: u16, queue_pa: u64, cqid: u16) -> Sqe {
    let mut s = Sqe::base(OP_ADMIN_CREATE_SQ, cid, 0).prps(queue_pa, 0);
    s.0[10] = qid as u32 | (entries as u32 - 1) << 16;
    // CDW11: PC (bit 0) = 1, QPRIO (2:1) = 0, CQID (31:16).
    s.0[11] = 1 | (cqid as u32) << 16;
    s
}

pub const fn delete_io_sq(cid: u16, qid: u16) -> Sqe {
    let mut s = Sqe::base(OP_ADMIN_DELETE_SQ, cid, 0);
    s.0[10] = qid as u32;
    s
}

pub const fn delete_io_cq(cid: u16, qid: u16) -> Sqe {
    let mut s = Sqe::base(OP_ADMIN_DELETE_CQ, cid, 0);
    s.0[10] = qid as u32;
    s
}

/// `count` is 1..=65536; the data is described by `prp1` / `prp2` ([`build_prps`]).
pub const fn read_write(cid: u16, nsid: u32, write: bool, slba: u64, count: u32, prp1: u64, prp2: u64) -> Sqe {
    let op = if write { OP_NVM_WRITE } else { OP_NVM_READ };
    let mut s = Sqe::base(op, cid, nsid).prps(prp1, prp2);
    s.0[10] = slba as u32;
    s.0[11] = (slba >> 32) as u32;
    // CDW12[15:0]: number of logical blocks, 0-based.
    s.0[12] = (count - 1) & 0xffff;
    s
}

pub const fn flush(cid: u16, nsid: u32) -> Sqe {
    Sqe::base(OP_NVM_FLUSH, cid, nsid)
}

/// Force Unit Access (CDW12 bit 30): durable on completion, whatever the volatile
/// write cache holds.
pub const fn with_fua(mut sqe: Sqe) -> Sqe {
    sqe.0[12] |= 1 << 30;
    sqe
}

pub const DSM_RANGE_BYTES: usize = 16;

/// TRIM of the `ranges` (1..=256) [`dsm_range`] descriptors at `prp1`.
pub const fn dataset_management_deallocate(cid: u16, nsid: u32, ranges: u32, prp1: u64) -> Sqe {
    let mut s = Sqe::base(OP_NVM_DSM, cid, nsid).prps(prp1, 0);
    // CDW10[7:0]: ranges, 0-based. CDW11 bit 2: attribute Deallocate.
    s.0[10] = (ranges - 1) & 0xff;
    s.0[11] = 1 << 2;
    s
}

pub fn dsm_range(slba: u64, count: u32) -> [u8; DSM_RANGE_BYTES] {
    let mut r = [0u8; DSM_RANGE_BYTES];
    r[4..8].copy_from_slice(&count.to_le_bytes());
    r[8..16].copy_from_slice(&slba.to_le_bytes());
    r
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PrpError {
    /// No data, or `pages` does not hold one entry per page touched.
    BadShape,
    /// More list entries than `list` holds; lists are not chained.
    ListTooSmall,
    Unaligned,
}

pub const fn pages_spanned(offset: usize, len: usize) -> usize {
    if len == 0 { 0 } else { (offset + len).div_ceil(PAGE_SIZE) }
}

/// `(prp1, prp2)` for `len` bytes from `first_offset` into `pages[0]`, `pages[i]` being
/// the physical, page-aligned i-th page touched: `prp2` is 0, the second page, or
/// `list_pa` with `list` holding `pages[1..]`. Every page after the first is used from
/// its start, so the device sees one contiguous transfer; only the last may be partial.
pub fn build_prps(
    pages: &[u64],
    first_offset: usize,
    len: usize,
    list_pa: u64,
    list: &mut [u64],
) -> Result<(u64, u64), PrpError> {
    let n = pages_spanned(first_offset, len);
    if n == 0 || first_offset >= PAGE_SIZE || pages.len() < n {
        return Err(PrpError::BadShape);
    }
    if pages[..n].iter().any(|p| p % PAGE_SIZE as u64 != 0) {
        return Err(PrpError::Unaligned);
    }
    let prp1 = pages[0] + first_offset as u64;
    match n {
        1 => Ok((prp1, 0)),
        2 => Ok((prp1, pages[1])),
        _ => {
            if n - 1 > list.len() {
                return Err(PrpError::ListTooSmall);
            }
            for i in 1..n {
                list[i - 1] = pages[i];
            }
            let prp2 = if cfg!(feature = "canary-prp") { pages[1] } else { list_pa };
            Ok((prp1, prp2))
        }
    }
}

pub const fn prp_list_entries(n_pages: usize) -> usize {
    if n_pages <= 2 { 0 } else { n_pages - 1 }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Controller {
    pub namespaces: u32,
    /// `MDTS`: maximum transfer as a power-of-two multiple of the minimum page, 0 = no limit.
    pub mdts: u8,
    /// `VWC` bit 0: Flush is meaningful and a write is durable only after it. Without a
    /// cache, Flush may be answered `Invalid Opcode` and is then a successful no-op.
    pub volatile_write_cache: bool,
    pub dataset_management: bool,
    /// `RTD3E`: expected shutdown time, microseconds; 0 = not reported.
    pub rtd3e_us: u32,
}

pub fn decode_controller(id: &[u8; 4096]) -> Controller {
    Controller {
        namespaces: u32::from_le_bytes([id[516], id[517], id[518], id[519]]),
        mdts: id[77],
        volatile_write_cache: id[525] & 1 != 0,
        dataset_management: id[520] & (1 << 2) != 0,
        rtd3e_us: u32::from_le_bytes([id[88], id[89], id[90], id[91]]),
    }
}

/// In 512-byte sectors, with 4 KiB pages.
pub const fn mdts_max_sectors(mdts: u8) -> u32 {
    if mdts == 0 || mdts >= 20 { u32::MAX } else { (PAGE_SIZE as u32 / 512) << mdts }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Namespace {
    pub blocks: u64,
    pub lba_shift: u8,
    /// The driver needs 0.
    pub metadata_bytes: u16,
}

pub fn decode_namespace(id: &[u8; 4096]) -> Namespace {
    let mut sz = [0u8; 8];
    sz.copy_from_slice(&id[0..8]);
    let flbas = id[26];
    // FLBAS[3:0] is the format index; with more than 16 formats, [6:5] are
    // its upper bits.
    let idx = (flbas & 0xf) as usize | ((flbas >> 5 & 3) as usize) << 4;
    let o = 128 + 4 * idx;
    let lbaf = u32::from_le_bytes([id[o], id[o + 1], id[o + 2], id[o + 3]]);
    Namespace {
        blocks: u64::from_le_bytes(sz),
        lba_shift: (lbaf >> 16 & 0xff) as u8,
        metadata_bytes: lbaf as u16,
    }
}

/// `(submission, completion)` counts granted, from the Set Features completion's dword 0.
pub const fn granted_queues(dw0: u32) -> (u16, u16) {
    ((dw0 as u16).wrapping_add(1), ((dw0 >> 16) as u16).wrapping_add(1))
}

// ---------------------------------------------------------------------
// What the driver decides (the policy `nvme.rs` runs, host-tested here)
// ---------------------------------------------------------------------

/// What a command of the I/O queue is, for reading its completion.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CmdKind {
    Data,
    Flush,
    Discard,
}

/// Generic status 0x001: Invalid Command Opcode.
pub const STATUS_INVALID_OPCODE: u16 = 0x001;

/// Does `status` of a command of kind `kind` mean the controller has no such
/// command, so there is nothing to do and nothing to wait for? Dataset
/// Management is optional (`ONCS`). Flush is mandatory in the NVM command
/// set: a controller that declared a volatile write cache and answers it
/// Invalid Opcode is broken, not cache-less, and its flush must not be taken
/// for "nothing to flush".
pub const fn answers_none(kind: CmdKind, status: u16, volatile_cache: bool) -> bool {
    if status != STATUS_INVALID_OPCODE {
        return false;
    }
    match kind {
        CmdKind::Data => false,
        CmdKind::Flush => !volatile_cache || cfg!(feature = "canary-vwc-flush"),
        CmdKind::Discard => true,
    }
}

/// A controller the driver is about to give pages back to the allocator
/// behind.
pub trait Quiesce {
    /// Ask the controller to stop (`CC.EN = 0`).
    fn disable(&mut self);
    /// Wait, bounded, until `CSTS.RDY` is 0. `false`: it did not drop in time
    /// (or the controller reports a fatal status).
    fn stopped(&mut self) -> bool;
}

/// Stop the controller and, only once it confirmed it (section 7.6.1: the
/// controller stops its DMA when `RDY` drops, not when `EN` is cleared), run
/// `free`, which gives back the pages it may have been writing. `false`: it
/// never confirmed and `free` did not run: the pages are leaked on purpose.
pub fn quiesce_then_free<Q: Quiesce>(c: &mut Q, free: impl FnOnce()) -> bool {
    c.disable();
    if c.stopped() || cfg!(feature = "canary-free-before-rdy") {
        free();
        return true;
    }
    false
}

/// Does `len` bytes from byte `off` lie inside a region of `total` bytes?
pub const fn span_fits(off: usize, len: usize, total: usize) -> bool {
    match off.checked_add(len) {
        Some(end) => end <= total || cfg!(feature = "canary-copy-span"),
        None => false,
    }
}

/// May a submission ring its queue's doorbell? Not while the controller is
/// being reset: it may be enabled again with only the admin queue, and a
/// doorbell of a queue it has not been told to create is undefined.
pub const fn may_ring(resetting: bool, live: bool) -> bool {
    live && (!resetting || cfg!(feature = "canary-ring-while-resetting"))
}
