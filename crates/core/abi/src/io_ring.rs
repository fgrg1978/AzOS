// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! Header, `SQ_FLAGS`, `DEADLINE` and `GEOMETRY` never move within a major. Ring 3 places the queues from the published [`Geometry`] alone.

#[cfg(target_has_atomic = "64")]
use core::sync::atomic::{AtomicU32, AtomicU64};

use crate::version::Header;

pub const HEADER: usize = 0;
pub const SQ_HEAD: usize = 8;
pub const SQ_TAIL: usize = 12;
pub const SQ_ENTRIES: usize = 16;
pub const CQ_HEAD: usize = 1040;
pub const CQ_TAIL: usize = 1044;
pub const CQ_ENTRIES: usize = 1048;
pub const DATA: usize = 1560;
pub const DATA_SIZE: usize = 2048;
pub const SQ_FLAGS: usize = 3608;
/// Absolute deadline, nanoseconds on `ClockId::MONO` (0 = none). Ring 3 writes it before `sq_tail`. The kernel reads it once per pass, and an entry is never refused for it.
pub const DEADLINE: usize = 3616;
pub const GEOMETRY: usize = DEADLINE + 8;
pub const TAIL: usize = GEOMETRY + core::mem::size_of::<Geometry>();
pub const TAIL_BATCH_SEQ: usize = TAIL;
pub const TAIL_PRINCIPAL_TAG: usize = TAIL + 8;
pub const TAIL_REPLAY: usize = TAIL + 16;
pub const RING_LAYOUT_SIZE: usize = TAIL + 24;
pub const SQ_ENTRY_SIZE: usize = 32;
pub const CQ_ENTRY_SIZE: usize = 16;

#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Geometry {
    pub sq_head_off: u32,
    pub sq_tail_off: u32,
    pub sq_off: u32,
    pub sq_entries: u32,
    pub cq_head_off: u32,
    pub cq_tail_off: u32,
    pub cq_off: u32,
    pub cq_entries: u32,
    pub data_off: u32,
    pub data_len: u32,
    pub map_len: u32,
    pub reserved: u32,
}

const _: () = assert!(core::mem::size_of::<Geometry>() == 48);
const _: () = assert!(GEOMETRY % 8 == 0);

#[repr(C)]
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub struct SqEntry {
    pub opcode: u16,
    pub flags: u16,
    pub param0: u32,
    pub param1: u32,
    pub param2: u32,
    pub addr: u16,
    pub reg: u16,
    /// Zero, or the entry is refused ([`SQE_P3`]). No opcode of this ABI reads it.
    pub param3: u32,
    pub user_data: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub struct CqEntry {
    pub user_data: u64,
    pub result: i32,
    pub flags: u32,
}

#[cfg(target_has_atomic = "64")]
#[repr(C)]
pub struct IoRing {
    pub header: AtomicU64,
    pub sq_head: AtomicU32,
    pub sq_tail: AtomicU32,
    pub sq_entries: [SqEntry; SQ_SIZE as usize],
    pub cq_head: AtomicU32,
    pub cq_tail: AtomicU32,
    pub cq_entries: [CqEntry; CQ_SIZE as usize],
    pub data_buf: [u8; DATA_SIZE],
    pub sq_flags: AtomicU32,
    pub deadline: AtomicU64,
    pub geometry: Geometry,
    pub tail: RingTail,
}

/// Anything other than zero refuses the pass (`Invalid`) with nothing consumed.
#[cfg(target_has_atomic = "64")]
#[repr(C)]
pub struct RingTail {
    pub batch_seq: AtomicU64,
    pub principal_tag: AtomicU64,
    /// Bit 0: the batch may be replayed. The other bits are reserved.
    pub replay: AtomicU32,
    pub reserved: AtomicU32,
}

#[cfg(target_has_atomic = "64")]
impl RingTail {
    /// Is every field zero? Canary `ring-tail-ignored-canary`: it always is.
    #[inline(always)]
    pub fn is_zero(&self) -> bool {
        use core::sync::atomic::Ordering::Relaxed;
        let any = self.batch_seq.load(Relaxed)
            | self.principal_tag.load(Relaxed)
            | u64::from(self.replay.load(Relaxed) | self.reserved.load(Relaxed));
        any == 0 || cfg!(feature = "ring-tail-ignored-canary")
    }
}

const _: () = {
    use core::mem::{offset_of, size_of};
    assert!(size_of::<SqEntry>() == SQ_ENTRY_SIZE);
    assert!(size_of::<CqEntry>() == CQ_ENTRY_SIZE);
    assert!(offset_of!(SqEntry, param3) == 20);
    assert!(offset_of!(SqEntry, user_data) == 24);
    assert!(Geometry::of_constants(RING_LAYOUT_SIZE as u32).fits());
};

#[cfg(target_has_atomic = "64")]
const _: () = {
    use core::mem::{offset_of, size_of};
    assert!(offset_of!(IoRing, header) == HEADER);
    assert!(offset_of!(IoRing, sq_head) == SQ_HEAD);
    assert!(offset_of!(IoRing, sq_tail) == SQ_TAIL);
    assert!(offset_of!(IoRing, sq_entries) == SQ_ENTRIES);
    assert!(offset_of!(IoRing, cq_head) == CQ_HEAD);
    assert!(offset_of!(IoRing, cq_tail) == CQ_TAIL);
    assert!(offset_of!(IoRing, cq_entries) == CQ_ENTRIES);
    assert!(offset_of!(IoRing, data_buf) == DATA);
    assert!(offset_of!(IoRing, sq_flags) == SQ_FLAGS);
    assert!(offset_of!(IoRing, deadline) == DEADLINE);
    assert!(offset_of!(IoRing, geometry) == GEOMETRY);
    assert!(offset_of!(IoRing, tail) == TAIL);
    assert!(offset_of!(RingTail, batch_seq) == 0);
    assert!(offset_of!(RingTail, principal_tag) == 8);
    assert!(offset_of!(RingTail, replay) == 16);
    assert!(size_of::<RingTail>() == RING_LAYOUT_SIZE - TAIL);
    // The tail fills the page's end, so the header's size is the structure's.
    assert!(size_of::<IoRing>() == RING_LAYOUT_SIZE);
};

impl Geometry {
    pub const fn of_constants(map_len: u32) -> Self {
        Self {
            sq_head_off: SQ_HEAD as u32,
            sq_tail_off: SQ_TAIL as u32,
            sq_off: SQ_ENTRIES as u32,
            sq_entries: SQ_SIZE,
            cq_head_off: CQ_HEAD as u32,
            cq_tail_off: CQ_TAIL as u32,
            cq_off: CQ_ENTRIES as u32,
            cq_entries: CQ_SIZE,
            data_off: DATA as u32,
            data_len: DATA_SIZE as u32,
            map_len,
            reserved: 0,
        }
    }

    /// Powers of two, aligned, inside `map_len`, and no two parts overlapping.
    pub const fn fits(&self) -> bool {
        if !self.sq_entries.is_power_of_two() || !self.cq_entries.is_power_of_two() {
            return false;
        }
        let parts: [(u64, u64, u64); 12] = [
            (HEADER as u64, 8, 8),
            (SQ_FLAGS as u64, 4, 4),
            (DEADLINE as u64, 8, 8),
            (GEOMETRY as u64, core::mem::size_of::<Geometry>() as u64, 8),
            (TAIL as u64, (RING_LAYOUT_SIZE - TAIL) as u64, 8),
            (self.sq_head_off as u64, 4, 4),
            (self.sq_tail_off as u64, 4, 4),
            (self.sq_off as u64, self.sq_entries as u64 * SQ_ENTRY_SIZE as u64, 8),
            (self.cq_head_off as u64, 4, 4),
            (self.cq_tail_off as u64, 4, 4),
            (self.cq_off as u64, self.cq_entries as u64 * CQ_ENTRY_SIZE as u64, 8),
            (self.data_off as u64, self.data_len as u64, 8),
        ];
        let mut i = 0;
        while i < parts.len() {
            let (off, len, align) = parts[i];
            if off % align != 0 || off + len > self.map_len as u64 {
                return false;
            }
            let mut j = i + 1;
            while j < parts.len() {
                let (o2, l2, _) = parts[j];
                if off < o2 + l2 && o2 < off + len {
                    return false;
                }
                j += 1;
            }
            i += 1;
        }
        true
    }
}

pub const IO_RING_MAJOR: u16 = 1;
pub const IO_RING_MINOR: u16 = 1;
pub const IO_RING_MIN_MINOR: u16 = 0;
/// Fixed for minor 0. [`RING_LAYOUT_SIZE`] grows when a later minor adds a field.
pub const IO_RING_MIN_SIZE: usize = 3672;
const _: () = assert!(IO_RING_MIN_SIZE == GEOMETRY + core::mem::size_of::<Geometry>() && RING_LAYOUT_SIZE >= IO_RING_MIN_SIZE);
pub const IO_RING_VERSION: Header = Header::new(IO_RING_MAJOR, IO_RING_MINOR, RING_LAYOUT_SIZE);
pub const SQ_SIZE: u32 = 32;
pub const CQ_SIZE: u32 = 32;

pub const SQ_F_SQPOLL: u32 = 1 << 0;
/// The poller has parked: publish `sq_tail`, then kick.
pub const SQ_F_NEED_WAKEUP: u32 = 1 << 1;
/// `result` is `-Status`.
pub const CQE_F_REFUSED: u32 = 1 << 0;
/// Accepted onto a queue, not yet durable or on the wire.
pub const CQE_F_QUEUED: u32 = 1 << 1;
/// Every write queued before this one reached the device, and the device flushed.
pub const CQE_F_DURABLE: u32 = 1 << 2;
/// `result` is a handle, all 32 bits of it: read `result as u32`, never by its sign.
pub const CQE_F_HANDLE: u32 = 1 << 3;
/// Only [`OP_NET_SEND`], [`OP_NET_RECV`], [`OP_FILE_READ`] and [`OP_FILE_WRITE`]. Any other opcode refuses it with `Invalid`.
pub const SQE_F_FIXED: u16 = 1 << 1;
/// The next entry runs only if this one completed now and succeeded. Otherwise it completes `Canceled` with [`CQE_F_REFUSED`] and does not run.
pub const SQE_F_LINK: u16 = 1 << 0;

pub const OP_NOP: u16 = 0;
pub const OP_CALL: u16 = 14;
/// Word 0 is the ring owner's Domain id for the decision record (`vdso::VTP_LAST_DECISION`), never the record's own id. Word 1 is the kind, word 2 the value. No receipt leaves the window as ring 3 wrote it.
pub const CALL_REFUSED_WORDS: usize = 3;
pub const CALL_WORDS: usize = crate::ipc_msg::MSG_WORDS_MAX;
pub const CALL_WINDOW: usize = CALL_WORDS * 8;
pub const OP_NET_SEND: u16 = 8;
pub const OP_NET_RECV: u16 = 9;
pub const OP_BUF_REGISTER: u16 = 10;
pub const OP_BUF_UNREGISTER: u16 = 11;
pub const OP_FILE_READ: u16 = 12;
pub const OP_FILE_WRITE: u16 = 13;
pub const OP_TIMER: u16 = 16;
pub const OP_NOTIFY_WAIT: u16 = 17;
pub const OP_SQPOLL_START: u16 = 18;
pub const OP_FSYNC: u16 = 19;
/// `addr` is the low half of the first sector and `reg` the high half, relative to the partition. `param2` is a multiple of 512.
pub const OP_BLOCK_READ: u16 = 20;
/// Refused while contained.
pub const OP_BLOCK_WRITE: u16 = 21;
pub const OP_NET_CONNECT: u16 = 22;
/// A full handle table is `TableFull` with [`CQE_F_REFUSED`], and the connection is then closed.
pub const OP_NET_ACCEPT: u16 = 23;

pub const SQE_F_KNOWN: u16 = SQE_F_LINK | SQE_F_FIXED;

pub const SQE_P0: u8 = 1 << 0;
pub const SQE_P1: u8 = 1 << 1;
pub const SQE_P2: u8 = 1 << 2;
pub const SQE_ADDR: u8 = 1 << 3;
pub const SQE_REG: u8 = 1 << 4;
/// No opcode of this ABI reads it, so it is zero in every entry.
pub const SQE_P3: u8 = 1 << 5;
pub const SQE_FIELDS_ALL: u8 = SQE_P0 | SQE_P1 | SQE_P2 | SQE_ADDR | SQE_REG | SQE_P3;

/// A field outside the set must be zero, or the entry is refused (`Invalid`), so a later version can give it a meaning. An unknown opcode is treated as reading every field. `user_data` is never checked.
pub const fn sqe_fields(op: u16, fixed: bool) -> u8 {
    let window = SQE_P0 | SQE_P1 | SQE_P2;
    match op {
        OP_NOP | OP_SQPOLL_START => 0,
        OP_NET_SEND | OP_NET_RECV | OP_FILE_READ | OP_FILE_WRITE if fixed => window | SQE_REG,
        OP_CALL | OP_NET_SEND | OP_NET_RECV | OP_FILE_READ | OP_FILE_WRITE | OP_NOTIFY_WAIT | OP_NET_CONNECT => window,
        OP_BUF_REGISTER => window | SQE_REG,
        OP_BUF_UNREGISTER => SQE_REG,
        OP_TIMER => SQE_P0 | SQE_P1,
        OP_FSYNC | OP_NET_ACCEPT => SQE_P0,
        OP_BLOCK_READ | OP_BLOCK_WRITE => window | SQE_ADDR | SQE_REG,
        _ => SQE_FIELDS_ALL,
    }
}
