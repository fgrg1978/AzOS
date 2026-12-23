// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Badge `n + 1` is partition `n` (`block.part.<n>`). Badge 0 is the whole medium, not a partition, and no row names it. Sectors are relative to the partition: the kernel adds the start, so a sector outside it cannot be spelled. A run past the partition's end is refused and recorded.
//! The data path is the io_ring (`OP_BLOCK_READ`, `OP_BLOCK_WRITE`): a sector is 512 bytes and a reply carries 64. `READ` reads, `WRITE` writes. At most four sectors, and a ring entry names a sector below 2^32 (`addr` and `reg`, low half first). [`BlockRequest::check`] is the refusal on either side.
//! `sectors` degrades on failure (`NOT_READY`, or a transport error that keeps the ring). The io_ring owns the data path's bounds.

use crate::outcome::{self, Out};
use azos_idl::{azos_interface, Reader, Wire, Writer};

pub const BLOCK_ID: u32 = 0x424C_4B20;
pub const SECTOR_BYTES: usize = 512;
pub const PARTS: u32 = 16;

pub const REQ_READ: u32 = 0;
pub const REQ_WRITE: u32 = 1;
/// Make every write that completed before this request durable. No sectors, no buffer.
pub const REQ_FLUSH: u32 = 2;
/// A hint that `count` sectors hold nothing worth keeping. The device may keep the data, and a read answers whatever the device chooses. No buffer.
pub const REQ_DISCARD: u32 = 3;

/// The write is durable when it completes, not only accepted by the device's volatile cache. Writes only.
pub const FLAG_FUA: u32 = 1 << 0;
/// Every write that completed before this request is made durable BEFORE this request starts. Writes only. A block of epoch `e` may not reach the device before the blocks of the epochs before it are stable.
pub const FLAG_PREFLUSH: u32 = 1 << 1;
pub const FLAGS_ALL: u32 = FLAG_FUA | FLAG_PREFLUSH;

/// No Domain. A request that names it is refused.
pub const OWNER_NONE: u32 = 0;
/// The kernel itself, before the scheduler has a Domain to name (boot reads) or from a context that belongs to none.
pub const OWNER_KERNEL: u32 = u32::MAX;

/// The descriptor `azos_drv_block::queue` queues, and the form it takes across an endpoint. The bytes are not in it.
/// `mem == 0` is a kernel buffer beside the descriptor. Otherwise `mem` is a MemObj handle in the owner's table and `mem_off` its byte offset. `count * 512` bytes for a read or a write.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BlockRequest {
    pub op: u32,
    pub flags: u32,
    /// First sector, in 512-byte sectors of the medium.
    pub sector: u64,
    /// 0 for a flush. At least 1 otherwise.
    pub count: u32,
    /// Nanoseconds from submission within which the request must have been started. Longer waits are not started and answer a deadline miss. 0: no deadline of its own (the device's command timeout still bounds it). Earlier deadlines start first, except under Kconfig `BLK_IOSCHED` `none` (arrival order).
    pub deadline_ns: u64,
    /// Domain key (`azos_sched::domain::Key`), or [`OWNER_KERNEL`]. [`OWNER_NONE`] is refused. Only requests of one owner are merged.
    pub owner: u32,
    /// The MemObj's handle word, whole.
    pub mem: u64,
    pub mem_off: u64,
}

impl BlockRequest {
    pub const fn rw(write: bool, sector: u64, count: u32, owner: u32) -> BlockRequest {
        BlockRequest {
            op: if write { REQ_WRITE } else { REQ_READ },
            flags: 0,
            sector,
            count,
            deadline_ns: 0,
            owner,
            mem: 0,
            mem_off: 0,
        }
    }

    pub const fn flush(owner: u32) -> BlockRequest {
        BlockRequest { op: REQ_FLUSH, flags: 0, sector: 0, count: 0, deadline_ns: 0, owner, mem: 0, mem_off: 0 }
    }

    pub const fn has_data(&self) -> bool {
        self.op == REQ_READ || self.op == REQ_WRITE
    }

    /// [`outcome::REFUSED`] when there is no owner to charge. [`outcome::BAD_ARGUMENT`] when the shape means nothing: unknown op or flag, flags on a read, a flush with sectors, a data request with none or whose last sector overflows, a MemObj offset with no MemObj.
    pub fn check(&self) -> Result<(), u32> {
        if self.owner == OWNER_NONE {
            return Err(outcome::REFUSED);
        }
        if self.flags & !FLAGS_ALL != 0 || (self.mem == 0 && self.mem_off != 0) {
            return Err(outcome::BAD_ARGUMENT);
        }
        let shaped = match self.op {
            REQ_READ => self.flags == 0 && self.count != 0,
            REQ_WRITE => self.count != 0,
            REQ_FLUSH => self.flags == 0 && self.count == 0 && self.sector == 0,
            REQ_DISCARD => self.flags == 0 && self.count != 0,
            _ => false,
        };
        if !shaped || (self.mem != 0 && !self.has_data()) {
            return Err(outcome::BAD_ARGUMENT);
        }
        if self.sector.checked_add(self.count as u64).is_none() {
            return Err(outcome::BAD_ARGUMENT);
        }
        Ok(())
    }
}

impl Wire for BlockRequest {
    const WORDS: usize = 8;
    const CAPS: usize = 0;
    fn put(&self, w: &mut Writer<'_>) {
        self.op.put(w);
        self.flags.put(w);
        self.sector.put(w);
        self.count.put(w);
        self.deadline_ns.put(w);
        self.owner.put(w);
        self.mem.put(w);
        self.mem_off.put(w);
    }
    fn get(r: &mut Reader<'_>) -> Self {
        let op = u32::get(r);
        let flags = u32::get(r);
        let sector = u64::get(r);
        let count = u32::get(r);
        let deadline_ns = u64::get(r);
        let owner = u32::get(r);
        let mem = u64::get(r);
        BlockRequest { op, flags, sector, count, deadline_ns, owner, mem, mem_off: u64::get(r) }
    }
}

#[azos_interface(id = 0x424C_4B20, level = 1)]
pub trait Block {
    /// The partition's length in sectors. `NOT_READY` when the kernel has not published the partition. Needs `READ`.
    #[idempotent]
    #[on_failure(degrade)]
    #[deadline_ns = 1_000_000]
    #[budget_us = 50]
    fn sectors(&self) -> Out<u64>;
}
