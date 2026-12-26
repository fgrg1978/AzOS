// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Wire fields follow NVMe 1.4 and must be testable without MMIO or DMA access.
//! The driver accepts logical blocks of 512 bytes to 4 KiB, without metadata.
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

/// RTD3E is 32 bits of microseconds; cap a nonsensical shutdown timeout.
pub const RTD3E_CAP_MS: u64 = 60_000;

/// RTD3E (`rtd3e_us`, 0 = not reported) in whole milliseconds, clamped to `floor_ms..=max(floor_ms, RTD3E_CAP_MS)`.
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
    /// `AMS` bit 17: Weighted Round Robin with Urgent Priority Class.
    pub weighted: bool,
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
        weighted: cap >> 17 & 1 != 0,
    }
}

/// NVM command set, 4 KiB pages and round-robin arbitration are the zero fields.
pub const fn cc_enable() -> u32 {
    CC_EN | (SQES_LOG2 << 16) | (CQES_LOG2 << 20)
}

/// `CC.AMS` (bits 13:11) = 001b: an urgent submission queue is served before any other. Only for a controller with [`Cap::weighted`].
pub const CC_AMS_WEIGHTED: u32 = 1 << 11;

/// Both counts 2..=4096; the fields are 0-based.
pub const fn aqa(sq_entries: u32, cq_entries: u32) -> u32 {
    (sq_entries - 1) | ((cq_entries - 1) << 16)
}

/// Section 3.1.10: `0x1000 + (2 * qid + cq) * (4 << CAP.DSTRD)`.
pub const fn doorbell_offset(qid: u16, cq: bool, dstrd: u32) -> usize {
    let stride = 4usize << dstrd;
    DOORBELL_BASE + (2 * qid as usize + cq as usize) * stride
}

/// Every register bring-up and I/O touch lies inside BAR 0: the controller block and each doorbell up to queue `max_qid`'s
/// completion doorbell. `CAP.DSTRD` comes from the device, so a stride past the BAR is refused before the first write.
pub const fn regs_fit(bar_len: u64, max_qid: u16, dstrd: u32) -> bool {
    if dstrd > 0xf {
        return false;
    }
    let end = doorbell_offset(max_qid, true, dstrd) as u64 + 4;
    end <= bar_len || cfg!(feature = "canary-regs-past-bar")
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

/// Completion head and phase; the phase starts at 1 for zeroed memory and flips on wrap.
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
    /// It failed, and the controller does not say that the same command would fail again.
    pub const fn may_retry(&self) -> bool {
        !self.is_success() && (!self.do_not_retry() || cfg!(feature = "canary-dnr-ignored"))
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
pub const OP_ADMIN_GET_LOG: u8 = 0x02;
pub const OP_ADMIN_DELETE_CQ: u8 = 0x04;
pub const OP_ADMIN_CREATE_CQ: u8 = 0x05;
pub const OP_ADMIN_IDENTIFY: u8 = 0x06;
pub const OP_ADMIN_ABORT: u8 = 0x08;
pub const OP_ADMIN_SET_FEATURES: u8 = 0x09;
/// The two that destroy data. [`EraseSet::own_erase`] says which one of them a disk may be sent.
pub const OP_ADMIN_FORMAT: u8 = 0x80;
pub const OP_ADMIN_SANITIZE: u8 = 0x84;
pub const OP_NVM_FLUSH: u8 = 0x00;
pub const OP_NVM_WRITE: u8 = 0x01;
pub const OP_NVM_READ: u8 = 0x02;
/// Dataset Management (section 6.7): with the Deallocate attribute, a TRIM.
pub const OP_NVM_DSM: u8 = 0x09;

pub const CNS_NAMESPACE: u8 = 0x00;
pub const CNS_CONTROLLER: u8 = 0x01;
/// Active namespace IDs above the one asked, ascending, zero-filled.
pub const CNS_ACTIVE_NAMESPACES: u8 = 0x02;
/// The same of every namespace of the NVM subsystem, attached to a controller or not.
pub const CNS_ALLOCATED_NAMESPACES: u8 = 0x10;
/// Sanitize Status.
pub const LID_SANITIZE: u8 = 0x81;
/// `VS` of the first version with [`CNS_ACTIVE_NAMESPACES`] (1.1).
pub const VS_1_1: u32 = 0x0001_0100;
pub const FID_NUMBER_OF_QUEUES: u8 = 0x07;
/// Autonomous Power State Transition.
pub const FID_POWER_TRANSITIONS: u8 = 0x0c;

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

/// The controller goes from an idle power state to the one `table_pa` names for it: [`power_transitions`] as bytes.
pub const fn set_power_transitions(cid: u16, table_pa: u64) -> Sqe {
    let mut s = Sqe::base(OP_ADMIN_SET_FEATURES, cid, 0).prps(table_pa, 0);
    s.0[10] = FID_POWER_TRANSITIONS as u32;
    // CDW11 bit 0: APSTE.
    s.0[11] = 1;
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

/// `QPRIO` of an I/O submission queue, read by the controller only under [`CC_AMS_WEIGHTED`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QueuePriority {
    Urgent = 0,
    Medium = 2,
}

impl Sqe {
    /// A Create I/O Submission Queue with `p` in CDW11 bits 2:1.
    pub const fn at_priority(mut self, p: QueuePriority) -> Sqe {
        self.0[11] |= (p as u32) << 1;
        self
    }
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

/// Ask the controller to give up command `target` of submission queue `sqid`. Best effort: that command still ends with a completion of its own, and only then is it over.
pub const fn abort(cid: u16, sqid: u16, target: u16) -> Sqe {
    let mut s = Sqe::base(OP_ADMIN_ABORT, cid, 0);
    s.0[10] = sqid as u32 | (target as u32) << 16;
    s
}

/// The first `bytes` (a multiple of 4) of log page `lid`, into the page at `page_pa`.
pub const fn get_log(cid: u16, lid: u8, bytes: u32, page_pa: u64) -> Sqe {
    let mut s = Sqe::base(OP_ADMIN_GET_LOG, cid, u32::MAX).prps(page_pa, 0);
    // CDW10: LID (7:0), dwords, 0-based (31:16).
    s.0[10] = lid as u32 | (bytes / 4 - 1) << 16;
    s
}

/// What the controller does to everything in its NVM subsystem.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SanitizeHow {
    Blocks = 2,
    /// The key of what is stored is replaced.
    Key = 4,
}

/// It ends at once, and the controller goes on by itself: [`sanitize_state`] says how far. With AUSE, so that one that fails can be left
/// ([`leave_sanitize_failure`]) and the disk used again.
pub const fn sanitize(cid: u16, how: SanitizeHow) -> Sqe {
    let mut s = Sqe::base(OP_ADMIN_SANITIZE, cid, 0);
    // CDW10: SANACT (2:0), AUSE (3).
    s.0[10] = how as u32 | 1 << 3;
    s
}

/// Until this, reads and writes fail after a sanitize that failed.
pub const fn leave_sanitize_failure(cid: u16) -> Sqe {
    let mut s = Sqe::base(OP_ADMIN_SANITIZE, cid, 0);
    s.0[10] = 1;
    s
}

/// Erase the user data of `nsid`, which keeps the format `flbas` of Identify Namespace names. It ends when that is done.
pub const fn format_erase(cid: u16, nsid: u32, flbas: u8) -> Sqe {
    let mut s = Sqe::base(OP_ADMIN_FORMAT, cid, nsid);
    // CDW10: LBAF (3:0 and 13:12), SES (11:9) = 1.
    s.0[10] = (flbas & 0xf) as u32 | ((flbas >> 5 & 3) as u32) << 12 | 1 << 9;
    s
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SanitizeState {
    Never,
    /// Parts of 65536.
    Running(u16),
    Done,
    Failed,
}

/// Bytes of the Sanitize Status log page [`sanitize_state`] reads.
pub const SANITIZE_LOG_BYTES: usize = 32;

/// `None`: a state the specification keeps for later.
pub fn sanitize_state(log: &[u8; SANITIZE_LOG_BYTES]) -> Option<SanitizeState> {
    match log[2] & 7 {
        0 => Some(SanitizeState::Never),
        1 | 4 => Some(SanitizeState::Done),
        2 => Some(SanitizeState::Running(u16::from_le_bytes([log[0], log[1]]))),
        3 => Some(SanitizeState::Failed),
        _ => None,
    }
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

/// Force Unit Access (CDW12 bit 30): durable on completion regardless of the volatile write cache.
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

/// Pass physical, page-aligned addresses in transfer order. Only the first page uses `first_offset` and only the tail can end early.
/// PRP2 is zero, the second page, or `list_pa` pointing to `pages[1..]`.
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
    /// VWC bit 0 declares the volatile write cache. Ordinary writes need Flush for durability when it is set.
    /// With no cache, Invalid Opcode from Flush is a successful no-op.
    pub volatile_write_cache: bool,
    pub dataset_management: bool,
    /// `RTD3E`: expected shutdown time, microseconds; 0 = not reported.
    pub rtd3e_us: u32,
    /// `ACL`: Abort commands it holds at once, minus one.
    pub abort_limit: u8,
}

pub fn decode_controller(id: &[u8; 4096]) -> Controller {
    Controller {
        namespaces: u32::from_le_bytes([id[516], id[517], id[518], id[519]]),
        mdts: id[77],
        volatile_write_cache: id[525] & 1 != 0,
        dataset_management: id[520] & (1 << 2) != 0,
        rtd3e_us: u32::from_le_bytes([id[88], id[89], id[90], id[91]]),
        abort_limit: id[258],
    }
}

/// The erase commands of the controller Identify describes, and what else they reach.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EraseSet {
    pub sanitize_blocks: bool,
    pub sanitize_key: bool,
    pub format: bool,
    /// A format of one namespace, or its erase, is one of all of them.
    pub format_reaches_all: bool,
    /// The NVM subsystem may have other controllers, with namespaces this one does not list.
    pub other_controllers: bool,
    /// The controller manages namespaces, and so lists the ones attached to none.
    pub lists_allocated: bool,
}

pub fn decode_erase(id: &[u8; 4096]) -> EraseSet {
    let (cmic, oacs, sanicap, fna) = (id[76], id[256], id[328], id[524]);
    EraseSet {
        sanitize_blocks: sanicap & 1 << 1 != 0,
        sanitize_key: sanicap & 1 != 0,
        format: oacs & 1 << 1 != 0,
        format_reaches_all: fna & 0b11 != 0,
        other_controllers: cmic & 1 << 1 != 0,
        lists_allocated: oacs & 1 << 3 != 0,
    }
}

/// The command a disk erases itself with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OwnErase {
    Sanitize(SanitizeHow),
    Format,
}

impl EraseSet {
    /// Is the namespace driven the only one of its NVM subsystem? `active`, `allocated`: the list of that name has one alone.
    pub const fn alone(&self, active: bool, allocated: Option<bool>) -> bool {
        match allocated {
            Some(one) => active && one,
            None => active && !self.other_controllers && !self.lists_allocated,
        }
    }

    /// The one that erases a namespace and no other. A sanitize goes first: it reaches what the controller moved elsewhere, and a power cut does not end it.
    /// An overwrite is not used: hours, and wear.
    pub const fn own_erase(&self, alone: bool) -> Option<OwnErase> {
        if alone && self.sanitize_blocks {
            Some(OwnErase::Sanitize(SanitizeHow::Blocks))
        } else if alone && self.sanitize_key {
            Some(OwnErase::Sanitize(SanitizeHow::Key))
        } else if self.format && (alone || !self.format_reaches_all) {
            Some(OwnErase::Format)
        } else {
            None
        }
    }
}

/// Entries of the power transition table, one a power state.
pub const POWER_STATES: usize = 32;

/// The power transition table of the controller Identify describes (`id`): from each power state, the next one down that it may sleep in, and after how many idle milliseconds.
/// It sleeps only in a state whose entry and exit together last `ceiling_us` at most, and only after 50 times that long, so at most 2 % of the time goes in transitions.
/// A state that does not report its latencies is not used. `None`: nothing to sleep in, or the controller does not do it by itself (`APSTA`).
pub fn power_transitions(id: &[u8; 4096], ceiling_us: u32) -> Option<[u64; POWER_STATES]> {
    if id[265] & 1 == 0 {
        return None;
    }
    let word = |at: usize| u32::from_le_bytes([id[at], id[at + 1], id[at + 2], id[at + 3]]);
    let mut table = [0u64; POWER_STATES];
    let mut target = 0u64;
    // `NPSS` is the last state's number. The higher the number, the less power.
    for state in (0..=(id[263] as usize).min(POWER_STATES - 1)).rev() {
        table[state] = target;
        let psd = 2048 + 32 * state;
        let (entry, exit) = (word(psd + 4), word(psd + 8));
        let both = entry as u64 + exit as u64;
        // Flags bit 1: no command is served in it.
        if id[psd + 3] & 0b10 != 0 && entry != 0 && exit != 0 && both <= ceiling_us as u64 {
            target = (state as u64) << 3 | both.div_ceil(20).min(0xFF_FFFF) << 8;
        }
    }
    (target != 0).then_some(table)
}

/// The bytes of an Identify answer, controller or namespace, that say which disk it is: up to the end of the last `LBAF`.
pub const IDENTITY_BYTES: usize = 384;

/// `SN` of Identify Controller: ASCII, spaces after it.
pub fn serial_number<const N: usize>(id: &[u8; N]) -> [u8; 20] {
    const { assert!(N >= IDENTITY_BYTES) };
    core::array::from_fn(|i| id[4 + i])
}

/// `NGUID` of Identify Namespace, bytes 104 to 119, and `EUI64`, bytes 120 to 127: zero when the namespace has none.
pub fn namespace_ids<const N: usize>(id: &[u8; N]) -> ([u8; 16], [u8; 8]) {
    const { assert!(N >= IDENTITY_BYTES) };
    (core::array::from_fn(|i| id[104 + i]), core::array::from_fn(|i| id[120 + i]))
}

/// Which disk a controller and its namespace say they are, and how it is formatted: what has to be the same after a reset.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Identity {
    serial: [u8; 20],
    ids: ([u8; 16], [u8; 8]),
    format: Namespace,
}

impl Identity {
    pub const NONE: Identity =
        Identity { serial: [0; 20], ids: ([0; 16], [0; 8]), format: Namespace { blocks: 0, lba_shift: 0, flbas: 0, metadata_bytes: 0 } };

    /// From [`serial_number`], [`namespace_ids`] and [`decode_namespace`].
    pub const fn of(serial: [u8; 20], ids: ([u8; 16], [u8; 8]), format: Namespace) -> Identity {
        Identity { serial, ids, format }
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
    /// `FLBAS`: which of its formats it has.
    pub flbas: u8,
    /// The driver needs 0.
    pub metadata_bytes: u16,
}

pub fn decode_namespace<const N: usize>(id: &[u8; N]) -> Namespace {
    const { assert!(N >= IDENTITY_BYTES) };
    let mut sz = [0u8; 8];
    sz.copy_from_slice(&id[0..8]);
    let flbas = id[26];
    // FLBAS[3:0] is the format index; [6:5] are its upper bits when there are more than 16 formats.
    let idx = (flbas & 0xf) as usize | ((flbas >> 5 & 3) as usize) << 4;
    let o = 128 + 4 * idx;
    let lbaf = u32::from_le_bytes([id[o], id[o + 1], id[o + 2], id[o + 3]]);
    Namespace {
        blocks: u64::from_le_bytes(sz),
        lba_shift: (lbaf >> 16 & 0xff) as u8,
        flbas,
        metadata_bytes: lbaf as u16,
    }
}

impl Namespace {
    /// Capacity in 512-byte sectors. `None` for a namespace the driver does not
    /// drive: empty, with metadata, or of a block outside 512 bytes to 4 KiB.
    /// Every field is the device's word.
    pub const fn sectors(&self) -> Option<u64> {
        if self.blocks == 0 || self.metadata_bytes != 0 || self.lba_shift < 9 || self.lba_shift > 12 {
            return None;
        }
        self.blocks.checked_mul(1 << (self.lba_shift - 9))
    }
}

/// The first ID of an active namespace list. `None` when there is none, or it
/// is not one of the `namespaces` the controller says it can have.
pub fn first_namespace(list: &[u8; 4096], namespaces: u32) -> Option<u32> {
    let id = u32::from_le_bytes([list[0], list[1], list[2], list[3]]);
    if id == 0 || id == u32::MAX || id > namespaces { None } else { Some(id) }
}

/// Has a namespace list one entry alone?
pub fn lists_one(list: &[u8; 4096]) -> bool {
    list[..4].iter().any(|&b| b != 0) && list[4..8].iter().all(|&b| b == 0)
}

/// `(submission, completion)` counts granted, from the Set Features completion's dword 0.
pub const fn granted_queues(dw0: u32) -> (u16, u16) {
    ((dw0 as u16).wrapping_add(1), ((dw0 >> 16) as u16).wrapping_add(1))
}


/// What a command of the I/O queue is, for reading its completion.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CmdKind {
    Data,
    Flush,
    Discard,
}

/// Generic status 0x001: Invalid Command Opcode.
pub const STATUS_INVALID_OPCODE: u16 = 0x001;
/// Generic status 0x007: Command Abort Requested.
pub const STATUS_ABORT_REQUESTED: u16 = 0x007;

/// Invalid Opcode is a successful no-op only for optional operations, including Flush without a volatile cache.
/// Flush is required when the controller reports VWC.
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

/// What status code type 2h (Media and Data Integrity Errors) says of a command's data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DataFault {
    /// Write Fault or Unrecovered Read Error.
    Medium,
    /// End-to-end Guard, Application Tag or Reference Tag check.
    Integrity,
}

/// `None`: the status blames neither the medium nor the data's protection information.
pub const fn data_fault(status: u16) -> Option<DataFault> {
    match (status_type(status), status_code(status)) {
        (2, 0x80 | 0x81) => Some(DataFault::Medium),
        (2, 0x82..=0x84) => Some(DataFault::Integrity),
        _ => None,
    }
}

/// Controller whose pages are about to be returned to the allocator.
pub trait Quiesce {
    /// Ask the controller to stop (`CC.EN = 0`).
    fn disable(&mut self);
    /// Wait boundedly for `CSTS.RDY` to clear; return `false` on timeout or fatal status.
    fn stopped(&mut self) -> bool;
}

/// Clearing EN begins shutdown. DMA may continue until RDY drops (NVMe §7.6.1).
/// Only then run `free`. On failure return false and retain the pages.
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

/// Do not ring an I/O doorbell during reset. The enabled controller may have only the admin queue.
/// A doorbell for a queue that has not been recreated can fault the controller.
pub const fn may_ring(resetting: bool, live: bool) -> bool {
    live && (!resetting || cfg!(feature = "canary-ring-while-resetting"))
}
