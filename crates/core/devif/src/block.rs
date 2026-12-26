// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! A badge is the partition of any disk with one GPT GUID (`block.gpt.<GUID>`, [`badge_of_guid`]), and has [`BY_GUID`]. No badge names a partition by its number, or a medium: [`INSTALL_TARGET`] becomes one only on a person's word. Sectors are relative to the partition: the kernel adds the start, so a sector outside it cannot be spelled. A run past the partition's end is refused and recorded.
//! The data path is the io_ring (`OP_BLOCK_READ`, `OP_BLOCK_WRITE`): a sector is 512 bytes and a reply carries 64. `READ` reads, `WRITE` writes. At most four sectors, and a ring entry names a sector below 2^32 (`addr` and `reg`, low half first). [`BlockRequest::check`] is the refusal on either side.
//! `sectors` degrades on failure (`NOT_READY`, or a transport error that keeps the ring). The io_ring owns the data path's bounds.

use crate::outcome::{self, Out};
use azos_idl::{azos_interface, Reader, Wire, Writer};

pub const BLOCK_ID: u32 = 0x424C_4B20;
pub const SECTOR_BYTES: usize = 512;

/// The badge is a digest of a partition's GUID. One without this bit names nothing. The bit above it stays clear: a denial record keeps there whether the refused access was a write.
pub const BY_GUID: u32 = 1 << 30;

/// The badge of `block.install_target`: the right to ask a person for one blank disk ([`Block::ask`]) and, once they said yes, to write it whole through the ring. Until then it reaches no sector.
pub const INSTALL_TARGET: u32 = 1;

/// The badge of the partition with this GPT GUID, as on the medium: what a holder of `block.gpt.<GUID>` looks its endpoint up by. FNV-1a, folded to 30 bits. The kernel grants none when two partitions have one badge.
pub const fn badge_of_guid(guid: &[u8; 16]) -> u32 {
    let (mut h, mut i) = (0x811C_9DC5u32, 0);
    while i < guid.len() {
        h = (h ^ guid[i] as u32).wrapping_mul(0x0100_0193);
        i += 1;
    }
    (h ^ h >> 30) & (BY_GUID - 1) | BY_GUID
}

pub use azos_abi::guid::from_text as guid_from_text;

pub const REQ_READ: u32 = 0;
pub const REQ_WRITE: u32 = 1;
/// Make every write that completed before this request durable. No sectors, no buffer.
/// One that fails says that of none of them, and a flush after it does not answer for them: write them again, then flush. The layer never tries again a flush that a device reset cut, since the volatile cache may not have outlived the reset.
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

/// A disk an installer may ask for: which one it says it is, and not where it is or who serves it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BlankDisk {
    /// What [`Block::ask`] takes: a number to show and to give back, and nothing else. Two disks with the same serial number differ in it, and a disk has another at each boot. Its short form (`azos_drv_api::block::DiskTag`) is in the kernel's question too, where the person finds the disk of the list again.
    pub name: u64,
    /// Zeros after `id_len` bytes: ASCII for [`BLANK_ID_SERIAL`], most significant byte first for [`BLANK_ID_WWN`].
    pub id: [u8; 20],
    pub id_kind: u8,
    pub id_len: u8,
    /// Log2 of the disk's logical block in bytes: what its partition table has to count in.
    pub block_shift: u8,
    /// Of 512 bytes, whatever the block is.
    pub sectors: u64,
}

pub const BLANK_ID_SERIAL: u8 = 1;
pub const BLANK_ID_WWN: u8 = 2;

impl Wire for BlankDisk {
    const WORDS: usize = 5;
    const CAPS: usize = 0;
    fn put(&self, w: &mut Writer<'_>) {
        let word = |at: usize| u64::from_le_bytes(core::array::from_fn(|i| self.id.get(at + i).copied().unwrap_or(0)));
        self.name.put(w);
        word(0).put(w);
        word(8).put(w);
        (word(16) | (self.id_kind as u64) << 32 | (self.id_len as u64) << 40 | (self.block_shift as u64) << 48).put(w);
        self.sectors.put(w);
    }
    fn get(r: &mut Reader<'_>) -> Self {
        let name = u64::get(r);
        let words = [u64::get(r), u64::get(r), u64::get(r)];
        let id = core::array::from_fn(|i| words[i / 8].to_le_bytes()[i % 8]);
        BlankDisk {
            name,
            id,
            id_kind: (words[2] >> 32) as u8,
            id_len: (words[2] >> 40) as u8,
            block_shift: (words[2] >> 48) as u8,
            sectors: u64::get(r),
        }
    }
}

/// [`Block::asked`]: nothing was asked.
pub const ASKED_NOTHING: u32 = 0;
/// The disk is on the trusted screen and nobody has answered.
pub const ASKED_WAITING: u32 = 1;
/// The disk is open: `sectors` answers, and the ring reads and writes it.
pub const ASKED_OPEN: u32 = 2;
/// The person did not say yes in time, or the code was typed where a program reads it. No question is put for a minute, twice as long after each further one.
pub const ASKED_REFUSED: u32 = 3;
/// The used disk is a blank one now ([`Block::erase`]). To write it is another question.
/// With [`ASKED_WHOLE`]: the disk erased all of itself, and what it held was looked for after. Without: zeros over its tables and the heads of its file systems, and what is further in stays until it is written over.
pub const ASKED_ERASED: u32 = 4;
/// They said yes, and the disk erases itself: [`asked_part`] says how far it is. It goes on alone; the kernel looks at it, and ends the erase, when it is asked again.
pub const ASKED_ERASING: u32 = 5;
pub const ASKED_WHOLE: u32 = 1 << 16;
/// They said yes, and the disk is not open: it left, another is in its place, something is written on one that was blank, or its erase failed. The list has what is there now.
pub const ASKED_NOT_DONE: u32 = 6;

/// The `ASKED_*` in an answer of [`Block::asked`].
pub const fn asked_state(answer: u32) -> u32 {
    answer & 0xFFFF
}

/// With [`ASKED_ERASING`]: parts of 65536 done. 0 throughout for a disk that does not say.
pub const fn asked_part(answer: u32) -> u16 {
    (answer >> 16) as u16
}

#[azos_interface(id = 0x424C_4B20, level = 2)]
pub trait Block {
    /// The partition's length in sectors. `NOT_READY` when the kernel has not published the partition. Needs `READ`.
    #[idempotent]
    #[on_failure(degrade)]
    #[deadline_ns = 1_000_000]
    #[budget_us = 50]
    fn sectors(&self) -> Out<u64>;

    // The rest is for `block.install_target` alone. Any other badge is `UNSUPPORTED`, and so is this one in a build without Kconfig `BLK_INSTALL_TARGET`.

    /// The `n`-th blank disk, never the boot disk. `NO_RESOURCE` past the last. The order says nothing. Needs `READ`.
    #[idempotent]
    #[on_failure(degrade)]
    #[effect(safe)]
    fn blank(&self, n: u32) -> Out<BlankDisk>;

    /// Have the kernel show the disk with this `name` to the person at the machine, with a code, where no program can write or read. It opens when they type the code with Ctrl and Alt held on an accepted keyboard, and the caller's next [`Block::asked`] finds the same disk there, still blank. Needs `WRITE`.
    /// It is the caller's: when the task that asked ends, the question and the disk go with it.
    /// `NO_RESOURCE` when no disk has the name. `REFUSED` when something is written on it, unless this build has one yes for both: the disk is then erased first. `BUSY` while another question is on the screen, and for a while after a no. `NOT_READY` when this machine has no such screen, or no randomness for a code.
    #[on_failure(degrade)]
    #[effect(reversible)]
    fn ask(&mut self, name: u64) -> Out<()>;

    /// [`asked_state`] is an `ASKED_*`, for whoever asks. Needs `READ`.
    #[idempotent]
    #[on_failure(degrade)]
    #[effect(safe)]
    fn asked(&mut self) -> Out<u32>;

    /// The disk is written: make it durable, read its partition table, and close it. Its partitions are then reached like any other, by a grant that names their GUID. Answers how many have a name. Write the tables last: a disk with one is no longer blank, so an installation cut short before that can start again. Needs `WRITE`.
    /// `NOT_READY` when no disk is open. `NO_RESOURCE` when no table with names is there: what was written is durable, so an installer calls this before it writes the table too. `FAULT` when it could not be made durable. `REFUSED` when the table gives a partition a GUID that another has already. After any of the three the disk is still open.
    #[on_failure(degrade)]
    #[effect(irreversible)]
    fn installed(&mut self) -> Out<u32>;

    /// The `n`-th disk with something written on it, never the boot disk. As [`Block::blank`]. Needs `READ`.
    #[idempotent]
    #[on_failure(degrade)]
    #[effect(safe)]
    fn used(&self, n: u32) -> Out<BlankDisk>;

    /// Ask the person, as [`Block::ask`] does, whether all that is on this used disk may be erased. On a yes the kernel ends every capability to its partitions and has the disk erase itself, if it has a command that reaches all of it and nothing else, and in any case writes zeros over its tables and the head of its file systems. Needs `WRITE`.
    /// As `ask`, but `BUSY` too when the kernel has a volume or its swap on the disk, `NO_RESOURCE` for a blank one, and `REFUSED` in a build that installs on empty disks only.
    #[on_failure(degrade)]
    #[effect(irreversible)]
    fn erase(&mut self, name: u64) -> Out<()>;
}
