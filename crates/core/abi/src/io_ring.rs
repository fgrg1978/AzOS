// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The io_ring page as ring 3 sees it: byte offsets inside the shared page,
//! ring sizes, opcodes and flag bits. ONE definition for both sides.
//!
//! [`IoRing`], [`SqEntry`] and [`CqEntry`] are the page's `#[repr(C)]`
//! layout, asserted against the offsets below; the kernel
//! (`crates/core/ipc/src/io_ring.rs`) uses them as they are.
//!
//! The version rule: the kernel publishes the page's [`Geometry`] and ring 3
//! (`crates/core/libsys/src/ring.rs`) places the queues and the data buffer
//! by it alone. A part moves, grows or is added only with a minor bump, which
//! ring 3 checks against [`IO_RING_MIN_MINOR`] and [`IO_RING_MIN_SIZE`]; the
//! header, `SQ_FLAGS`, `DEADLINE` and `GEOMETRY` never move within a major,
//! since ring 3 finds everything else through them. The offset and size
//! constants of the other parts are what this kernel writes.

#[cfg(target_has_atomic = "64")]
use core::sync::atomic::{AtomicU32, AtomicU64};

use crate::version::Header;

/// The version header ([`crate::version`]), written by the kernel at ring
/// setup as one little-endian word ([`Header::to_word`]) and never again.
pub const HEADER: usize = 0;
/// `sq_head` (kernel consumes from here).
pub const SQ_HEAD: usize = 8;
/// `sq_tail` (ring 3 produces to here).
pub const SQ_TAIL: usize = 12;
/// The SQ: `SQ_SIZE` entries of 32 bytes.
pub const SQ_ENTRIES: usize = 16;
/// `cq_head` (ring 3 consumes from here).
pub const CQ_HEAD: usize = 1040;
/// `cq_tail` (kernel produces to here).
pub const CQ_TAIL: usize = 1044;
/// The CQ: `CQ_SIZE` entries of 16 bytes.
pub const CQ_ENTRIES: usize = 1048;
/// The shared data buffer, `DATA_SIZE` bytes.
pub const DATA: usize = 1560;
/// Length of the data buffer.
pub const DATA_SIZE: usize = 2048;
/// `sq_flags`: `SQ_F_*`, written by the kernel.
pub const SQ_FLAGS: usize = 3608;
/// `deadline`: the absolute deadline, nanoseconds on `ClockId::MONO`, that the
/// entries of a pass are held to (0 = none). Ring 3 writes it before it
/// publishes `sq_tail`; the kernel reads it once per pass.
///
/// An `OP_CALL` entry carries it in the descriptor its interface reads, so the
/// effect it causes is held to what is left of it; being past it is no reason
/// for the kernel to refuse the entry (a stop must land). A block, file or
/// network entry may complete with `Status::Deadline` where the word is set, and
/// one that had not started then never starts; a kernel that does not hold such an
/// entry to it completes it late, so a program that sets the word handles both.
/// `OP_TIMER` and `OP_NET_CONNECT` carry their own and do not read this word.
pub const DEADLINE: usize = 3616;
/// The page's [`Geometry`], written by the kernel at setup before the header.
pub const GEOMETRY: usize = DEADLINE + 8;
/// Minor 1: the page's [`RingTail`], after the geometry.
pub const TAIL: usize = GEOMETRY + core::mem::size_of::<Geometry>();
/// [`RingTail::batch_seq`].
pub const TAIL_BATCH_SEQ: usize = TAIL;
/// [`RingTail::principal_tag`].
pub const TAIL_PRINCIPAL_TAG: usize = TAIL + 8;
/// [`RingTail::replay`].
pub const TAIL_REPLAY: usize = TAIL + 16;
/// The bytes of the page's layout, header included: what the header's `size` says.
pub const RING_LAYOUT_SIZE: usize = CQ_HANDLES + CQ_SIZE as usize * 8;
/// One 64-bit handle word per completion slot: the handle a completion with [`CQE_F_HANDLE`] gives, in the slot of its entry.
pub const CQ_HANDLES: usize = TAIL + 24;
/// Bytes of one SQ entry.
pub const SQ_ENTRY_SIZE: usize = 32;
/// Bytes of one CQ entry.
pub const CQ_ENTRY_SIZE: usize = 16;

/// Where the parts of the ring page are, as the kernel that made it laid them
/// out: byte offsets from the page's start, entry counts and lengths. Ring 3
/// reads it once and uses nothing else for these parts (the version rule in
/// the module doc).
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Geometry {
    /// `sq_head`, a `u32` the kernel advances.
    pub sq_head_off: u32,
    /// `sq_tail`, a `u32` ring 3 advances.
    pub sq_tail_off: u32,
    /// The SQ, `sq_entries` entries of [`SQ_ENTRY_SIZE`] bytes.
    pub sq_off: u32,
    /// SQ entries, a power of two.
    pub sq_entries: u32,
    /// `cq_head`, a `u32` ring 3 advances.
    pub cq_head_off: u32,
    /// `cq_tail`, a `u32` the kernel advances.
    pub cq_tail_off: u32,
    /// The CQ, `cq_entries` entries of [`CQ_ENTRY_SIZE`] bytes.
    pub cq_off: u32,
    /// CQ entries, a power of two.
    pub cq_entries: u32,
    /// The data buffer.
    pub data_off: u32,
    /// Bytes of the data buffer.
    pub data_len: u32,
    /// Bytes mapped at the page's address; every part lies inside them.
    pub map_len: u32,
    /// The array of [`CQ_HANDLES`], `cq_entries` words.
    pub cq_handles_off: u32,
}

const _: () = assert!(core::mem::size_of::<Geometry>() == 48);
const _: () = assert!(GEOMETRY % 8 == 0);

/// One SQ entry, written by ring 3 and read by the kernel once per pass.
#[repr(C)]
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub struct SqEntry {
    /// `OP_*`.
    pub opcode: u16,
    /// `SQE_F_*`.
    pub flags: u16,
    /// The low half of a capability's handle word ([`SqEntry::handle`]), a
    /// partition's badge, or a scalar.
    pub param0: u32,
    /// Offset into the data buffer (or into a registered buffer), or a scalar.
    pub param1: u32,
    /// Length in bytes, or an `OP_CALL`'s word count.
    pub param2: u32,
    /// Bits 0..16 of a block entry's first sector, or where in the data buffer a
    /// file entry's place word is ([`OP_FILE_READ`]).
    pub addr: u16,
    /// Bits 16..32 of a block entry's first sector, or a registered buffer's
    /// slot (also of a block entry with [`SQE_F_FIXED`]).
    pub reg: u16,
    /// The high half of the handle word of an entry that names a capability, or
    /// bits 32..64 of a block entry's first sector ([`SqEntry::block_sector`]);
    /// zero in any other, or the entry is refused.
    pub param3: u32,
    /// The caller's tag, copied into the completion and never checked.
    pub user_data: u64,
}

impl SqEntry {
    /// The 64-bit handle word of an entry that names a capability: low half in `param0`, high half in `param3`.
    pub const fn handle(&self) -> u64 {
        self.param0 as u64 | (self.param3 as u64) << 32
    }

    /// The `param0` and `param3` of a handle word, for [`Self::handle`].
    pub const fn handle_halves(word: u64) -> (u32, u32) {
        (word as u32, (word >> 32) as u32)
    }

    /// The first sector of a block entry, from `addr`, `reg` and `param3`, low to high: 64 bits. With
    /// [`SQE_F_FIXED`] `reg` is the buffer's slot and the sector is `addr` and `param3`, below
    /// [`FIXED_BLOCK_SECTORS`].
    pub const fn block_sector(&self) -> u64 {
        if self.flags & SQE_F_FIXED != 0 {
            return self.addr as u64 | (self.param3 as u64) << 16;
        }
        self.addr as u64 | (self.reg as u64) << 16 | (self.param3 as u64) << 32
    }
}

/// One CQ entry, written by the kernel and read by ring 3.
#[repr(C)]
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub struct CqEntry {
    /// The entry's [`SqEntry::user_data`].
    pub user_data: u64,
    /// A count or a status; `-Status` with [`CQE_F_REFUSED`], 0 with
    /// [`CQE_F_HANDLE`].
    pub result: i32,
    /// `CQE_F_*`.
    pub flags: u32,
}

/// The ring page as this kernel lays it out: the constants of this module
/// are its offsets, and [`Geometry::of_constants`] publishes them. Only where
/// 64-bit atomics exist (not riscv32, AzOS-micro, which has no io_ring); the
/// offsets and the entries are the same on every target.
#[cfg(target_has_atomic = "64")]
#[repr(C)]
pub struct IoRing {
    /// [`IO_RING_VERSION`] as its word, written by the kernel at setup and
    /// never again.
    pub header: AtomicU64,
    /// The kernel consumes from here.
    pub sq_head: AtomicU32,
    /// Ring 3 produces to here.
    pub sq_tail: AtomicU32,
    /// The SQ.
    pub sq_entries: [SqEntry; SQ_SIZE as usize],
    /// Ring 3 consumes from here.
    pub cq_head: AtomicU32,
    /// The kernel produces to here.
    pub cq_tail: AtomicU32,
    /// The CQ.
    pub cq_entries: [CqEntry; CQ_SIZE as usize],
    /// The data buffer.
    pub data_buf: [u8; DATA_SIZE],
    /// `SQ_F_*`, written by the kernel only; ring 3 reads it after
    /// publishing `sq_tail`.
    pub sq_flags: AtomicU32,
    /// [`DEADLINE`]: the deadline the entries of a pass are held to, absolute
    /// ns on `MONO`, 0 = none. Written by ring 3, read once per pass.
    pub deadline: AtomicU64,
    /// [`GEOMETRY`], written at setup before the header and never again.
    pub geometry: Geometry,
    /// [`TAIL`]: reserved, zero.
    pub tail: RingTail,
    /// [`CQ_HANDLES`].
    pub cq_handles: [AtomicU64; CQ_SIZE as usize],
}

/// The reserved tail of the ring page (minor 1): fields ring 3 writes and the
/// kernel reads once per pass. All zero today, and a pass over a page that
/// holds anything else is refused (`Invalid`) with nothing consumed.
#[cfg(target_has_atomic = "64")]
#[repr(C)]
pub struct RingTail {
    /// Sequence number of the batch the entries belong to.
    pub batch_seq: AtomicU64,
    /// A tag naming the principal the batch acts for.
    pub principal_tag: AtomicU64,
    /// Bit 0: the batch may be replayed. The other bits are reserved.
    pub replay: AtomicU32,
    /// Reserved.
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
    assert!(offset_of!(SqEntry, opcode) == 0);
    assert!(offset_of!(SqEntry, flags) == 2);
    assert!(offset_of!(SqEntry, param0) == 4);
    assert!(offset_of!(SqEntry, param1) == 8);
    assert!(offset_of!(SqEntry, param2) == 12);
    assert!(offset_of!(SqEntry, addr) == 16);
    assert!(offset_of!(SqEntry, reg) == 18);
    assert!(offset_of!(SqEntry, param3) == 20);
    assert!(offset_of!(SqEntry, user_data) == 24);
    assert!(offset_of!(CqEntry, user_data) == 0);
    assert!(offset_of!(CqEntry, result) == 8);
    assert!(offset_of!(CqEntry, flags) == 12);
    assert!(offset_of!(Geometry, sq_head_off) == 0);
    assert!(offset_of!(Geometry, sq_tail_off) == 4);
    assert!(offset_of!(Geometry, sq_off) == 8);
    assert!(offset_of!(Geometry, sq_entries) == 12);
    assert!(offset_of!(Geometry, cq_head_off) == 16);
    assert!(offset_of!(Geometry, cq_tail_off) == 20);
    assert!(offset_of!(Geometry, cq_off) == 24);
    assert!(offset_of!(Geometry, cq_entries) == 28);
    assert!(offset_of!(Geometry, data_off) == 32);
    assert!(offset_of!(Geometry, data_len) == 36);
    assert!(offset_of!(Geometry, map_len) == 40);
    assert!(offset_of!(Geometry, cq_handles_off) == 44);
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
    assert!(offset_of!(IoRing, cq_handles) == CQ_HANDLES);
    assert!(offset_of!(RingTail, batch_seq) == 0);
    assert!(offset_of!(RingTail, principal_tag) == 8);
    assert!(offset_of!(RingTail, replay) == 16);
    assert!(offset_of!(RingTail, reserved) == 20);
    assert!(size_of::<RingTail>() == CQ_HANDLES - TAIL);
    // The handles are the last field and fill the layout's end: no hidden padding,
    // so the header's size is the structure's.
    assert!(size_of::<IoRing>() == RING_LAYOUT_SIZE);
};

impl Geometry {
    /// The geometry the constants of this module spell, in a mapping of
    /// `map_len` bytes: what this kernel writes.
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
            cq_handles_off: CQ_HANDLES as u32,
        }
    }

    /// The geometry of a ring asked for with `sq` SQ entries, on pages of `page` bytes: the kernel
    /// lays it out once, at setup. [`SQ_SIZE`] is the one page of the constants. More entries keep
    /// that page for everything but the three arrays, which follow it with twice as many completions
    /// as submissions. `None` for a count that is no power of two, below [`SQ_SIZE`] or above
    /// [`SQ_SIZE_LIMIT`].
    pub const fn sized(sq: u32, page: u32) -> Option<Self> {
        if !sq.is_power_of_two() || sq < SQ_SIZE || sq > SQ_SIZE_LIMIT {
            return None;
        }
        if sq == SQ_SIZE {
            return Some(Self::of_constants(page));
        }
        let cq = sq * 2;
        let cq_off = page + sq * SQ_ENTRY_SIZE as u32;
        let cq_handles_off = cq_off + cq * CQ_ENTRY_SIZE as u32;
        let end = cq_handles_off + cq * 8;
        Some(Self {
            sq_off: page,
            sq_entries: sq,
            cq_off,
            cq_entries: cq,
            cq_handles_off,
            map_len: end.div_ceil(page) * page,
            ..Self::of_constants(page)
        })
    }

    /// Can ring 3 use it: entry counts that are powers of two, heads and tails
    /// 4-aligned, the queues and the data buffer 8-aligned, every part inside
    /// `map_len`, and no two parts, the fixed fields included, overlapping.
    pub const fn fits(&self) -> bool {
        if !self.sq_entries.is_power_of_two() || !self.cq_entries.is_power_of_two() {
            return false;
        }
        // (offset, length, alignment) of every part.
        let parts: [(u64, u64, u64); 13] = [
            (HEADER as u64, 8, 8),
            (SQ_FLAGS as u64, 4, 4),
            (DEADLINE as u64, 8, 8),
            (GEOMETRY as u64, core::mem::size_of::<Geometry>() as u64, 8),
            (TAIL as u64, (CQ_HANDLES - TAIL) as u64, 8),
            (self.sq_head_off as u64, 4, 4),
            (self.sq_tail_off as u64, 4, 4),
            (self.sq_off as u64, self.sq_entries as u64 * SQ_ENTRY_SIZE as u64, 8),
            (self.cq_head_off as u64, 4, 4),
            (self.cq_tail_off as u64, 4, 4),
            (self.cq_off as u64, self.cq_entries as u64 * CQ_ENTRY_SIZE as u64, 8),
            (self.data_off as u64, self.data_len as u64, 8),
            (self.cq_handles_off as u64, self.cq_entries as u64 * 8, 8),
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

/// The page's major. A part moved or added (the version rule in the module
/// doc), an opcode or a flag is a minor; nothing changes meaning. Ring 3
/// refuses a page of another major (`libsys::ring::Ring::adopt`).
pub const IO_RING_MAJOR: u16 = 1;
/// Minor 1 of the page: [`RingTail`], zero. One constant per published minor, unique and in sequence.
pub const IO_RING_MINOR_RING_TAIL: u16 = 1;
/// Minor 2: a block entry's first sector is 64 bits ([`SqEntry::block_sector`]), and [`OP_CANCEL`].
pub const IO_RING_MINOR_BLOCK_SECTOR: u16 = 2;
/// Minor 3: [`OP_DOMAIN_WAIT`] and [`SQE_F_SLOT`], reserved.
pub const IO_RING_MINOR_RESERVED_OPS: u16 = 3;
/// Minor 4: [`SQE_F_MULTISHOT`], [`CQE_F_MORE`], [`CQE_F_BUFFER`] and [`OP_BUF_PROVIDE`], reserved.
pub const IO_RING_MINOR_MULTISHOT: u16 = 4;
/// Minor 5: a capability is named by its 64-bit handle word ([`SqEntry::handle`]) and given by one ([`CQ_HANDLES`]).
pub const IO_RING_MINOR_HANDLE64: u16 = 5;
/// Minor 6: a file entry names its place ([`OP_FILE_READ`]).
pub const IO_RING_MINOR_FILE_PLACE: u16 = 6;
/// Minor 7: `SYS_RING_SETUP` takes the SQ entries, so the parts can lie past the first page ([`Geometry::sized`]).
pub const IO_RING_MINOR_SIZED: u16 = 7;
/// Minor 8: [`SQE_F_SLOT`] and [`OP_DOMAIN_WAIT`] are served, with the op that restricts a ring (`invoke::QUEUE_RING_RESTRICT`).
pub const IO_RING_MINOR_RESTRICT: u16 = 8;
/// Minor 9: [`OP_BLOCK_READ`] and [`OP_BLOCK_WRITE`] take [`SQE_F_FIXED`] ([`FIXED_BLOCK_SECTORS`]).
pub const IO_RING_MINOR_FIXED_BLOCK: u16 = 9;
/// The page's minor.
pub const IO_RING_MINOR: u16 = IO_RING_MINOR_FIXED_BLOCK;
/// The oldest minor ring 3 of this ABI takes.
pub const IO_RING_MIN_MINOR: u16 = IO_RING_MINOR_HANDLE64;
/// The bytes of the layout of [`IO_RING_MIN_MINOR`]: fixed, where
/// `RING_LAYOUT_SIZE` grows with the next minor's field.
pub const IO_RING_MIN_SIZE: usize = 3952;
const _: () = assert!(IO_RING_MIN_SIZE == CQ_HANDLES + CQ_SIZE as usize * 8 && RING_LAYOUT_SIZE >= IO_RING_MIN_SIZE);
/// The header the kernel writes at [`HEADER`].
pub const IO_RING_VERSION: Header = Header::new(IO_RING_MAJOR, IO_RING_MINOR, RING_LAYOUT_SIZE);
/// SQ entries of a ring set up without asking for a size.
pub const SQ_SIZE: u32 = 32;
/// The most SQ entries the layout can describe; a kernel serves up to Kconfig `IORING_SQ_MAX`.
pub const SQ_SIZE_LIMIT: u32 = 1 << 15;
/// CQ entries of a ring set up without asking for a size.
pub const CQ_SIZE: u32 = 32;

/// An SQ poller runs this ring.
pub const SQ_F_SQPOLL: u32 = 1 << 0;
/// The poller has parked: publish `sq_tail`, then kick.
pub const SQ_F_NEED_WAKEUP: u32 = 1 << 1;
/// `CqEntry::flags` bit: the kernel refused the entry; `result` is `-Status`.
pub const CQE_F_REFUSED: u32 = 1 << 0;
/// `CqEntry::flags` bit: the operation was accepted onto a queue (the FAT32
/// write-back cache, a NIC TX ring) and is not yet durable or on the wire.
pub const CQE_F_QUEUED: u32 = 1 << 1;
/// `CqEntry::flags` bit: an `OP_FSYNC` completed at a flush point: every
/// write queued before it reached the device and the device flushed.
pub const CQE_F_DURABLE: u32 = 1 << 2;
/// `CqEntry::flags` bit: the entry minted a capability into the ring owner's
/// table (an [`OP_NET_ACCEPT`]'s new `Cap<Socket>`); its handle word is in the
/// same slot of [`CQ_HANDLES`], to be read before `cq_head` passes the entry.
pub const CQE_F_HANDLE: u32 = 1 << 3;
/// Reserved `CqEntry::flags` bit: the entry is one of several its submission
/// will complete (a multishot entry); without it the entry is the last. The
/// kernel sets it only on a periodic [`OP_TIMER`] until it serves [`SQE_F_MULTISHOT`].
pub const CQE_F_MORE: u32 = 1 << 4;
/// Reserved `CqEntry::flags` bit: the entry used a buffer of a provided group
/// ([`OP_BUF_PROVIDE`]) and bits 31:16 are its index in the group
/// ([`CQE_BUFFER_SHIFT`]), never an address. The entry has no other spare word:
/// `flags` bits 15:0 stay `CQE_F_*`.
pub const CQE_F_BUFFER: u32 = 1 << 5;
/// Shift of the provided-buffer index in `CqEntry::flags`.
pub const CQE_BUFFER_SHIFT: u32 = 16;
/// `SqEntry::flags` bit: the entry's buffer is a REGISTERED one: `reg` is the
/// buffer's slot ([`OP_BUF_REGISTER`]), `param1` the byte offset inside it and
/// `param2` the length, in place of a window of the data buffer. Only the
/// data-moving opcodes take it ([`OP_NET_SEND`], [`OP_NET_RECV`],
/// [`OP_FILE_READ`], [`OP_FILE_WRITE`], [`OP_BLOCK_READ`], [`OP_BLOCK_WRITE`]);
/// any other opcode refuses it with `Invalid`.
pub const SQE_F_FIXED: u16 = 1 << 1;
/// The sectors a block entry with [`SQE_F_FIXED`] can name: its `reg` holds the
/// buffer's slot, so the first sector has 48 bits (`addr`, `param3`), 128 PiB
/// of 512-byte sectors into the partition.
pub const FIXED_BLOCK_SECTORS: u64 = 1 << 48;
/// `SqEntry::flags` bit: link the next entry to this one. The next entry
/// runs only if this one completed now and succeeded; otherwise it
/// completes with `Canceled` and `CQE_F_REFUSED` without running.
pub const SQE_F_LINK: u16 = 1 << 0;

/// No operation: completes with 0 (batching measurements).
pub const OP_NOP: u16 = 0;
/// An IDL call on an endpoint the kernel hosts, the ring twin of
/// `SYS_IPC_CALL`: `param0` is the `Cap<Endpoint>` handle, `param1` the byte
/// offset of the call's message window in the data buffer (a multiple of 8,
/// [`CALL_WINDOW`] bytes that fit the buffer) and `param2` the request's word
/// count (1 to [`CALL_WORDS`], the IDL header first). The kernel reads the
/// request words once, answers through the interface's own dispatch with
/// the checks of the call (the handle resolved in the ring owner's table, the
/// owner's profile listing the interface, the capability's op mask, the op's
/// class), and writes the reply over the window: status first, then the
/// return value, zeros past it. Completes with the reply's status word
/// (`azos_idl::STATUS_OK`, else the IDL error status); a refusal before the
/// interface ran carries `CQE_F_REFUSED` and leaves the window as it was.
pub const OP_CALL: u16 = 14;
/// What an [`OP_CALL`] entry refused before its interface ran, for a reason a
/// receipt can name, leaves in its message window: word 0 the receipt (the
/// ring owner's Domain's own id for the decision record, as
/// `vdso::VTP_LAST_DECISION`; never the record's own id), word 1 the kind of
/// what was refused, word 2 its value, the rest zeros. A refusal with no
/// receipt leaves the window as ring 3 wrote it.
pub const CALL_REFUSED_WORDS: usize = 3;
/// Words of an [`OP_CALL`] message: the message descriptor's inline words.
pub const CALL_WORDS: usize = crate::ipc_msg::MSG_WORDS_MAX;
/// Bytes of an [`OP_CALL`] message window.
pub const CALL_WINDOW: usize = CALL_WORDS * 8;
/// Queue a send on a socket: `param0` is a `Cap<Socket>` handle (WRITE), as the
/// `NODE_SEND` op takes it; completes `CQE_F_QUEUED` without waiting.
pub const OP_NET_SEND: u16 = 8;
/// Receive from a socket without waiting: `param0` is a `Cap<Socket>` handle
/// (`READ`), as the `NODE_RECV` op takes it; `param1`/`param2` the buffer
/// window the bytes land in. Completes with the byte count, `0` when nothing
/// is queued, `-1` for a socket that cannot receive and `Eof` once a stream
/// has ended. As every socket entry: `CapStale` when the socket closed.
pub const OP_NET_RECV: u16 = 9;
/// Register a buffer: pin a range of a `MemObj` this task already maps, so
/// that entries name it by slot ([`SQE_F_FIXED`]) and the kernel reaches it
/// without validating a user range per operation. `param0` is a `Cap<Shm>`
/// handle (`READ | WRITE | MAP`), `param1` the byte offset of the range in the
/// object, `param2` its length, `reg` the slot (`0..IORING_MAX_REGBUFS`) to
/// fill. The range must lie in one physically contiguous run of the object.
/// The slot must be free. Completes with `0`. Takes no `MemObj` slot of its
/// own: the object is the one the task already holds.
pub const OP_BUF_REGISTER: u16 = 10;
/// Unregister the buffer in slot `reg` and give the pin back. Completes with
/// `0`; `Invalid` for a slot that holds none.
pub const OP_BUF_UNREGISTER: u16 = 11;
/// Read a file through its `Cap<File>` (twin of the `NODE_READ` op). `addr` is
/// the offset in the data buffer, a multiple of 8, of the place word `NODE_READ`
/// takes in a register ([`Place`](crate::fs::Place)): the entry has no room for
/// 64 bits. The kernel reads it when it starts the entry, which may be after the
/// submit returned, so ring 3 leaves it alone until the completion.
/// `FILE_CURSOR` is `Invalid`.
pub const OP_FILE_READ: u16 = 12;
/// Write a file through its `Cap<File>` (twin of the `NODE_WRITE` op).
pub const OP_FILE_WRITE: u16 = 13;
/// Complete at an absolute deadline (twin of sleep-until). `param0 | param1 << 32` is the deadline in nanoseconds on the clock `param2` names ([`TIMER_CLOCK_MASK`]; 0 is the monotonic clock) and `param3` is the interval in microseconds: 0 completes once; otherwise the deadline repeats at `first + k * interval`, each completion carries [`CQE_F_MORE`] and the number of periods it stands for, and `OP_CANCEL` ends it. A `REAL` deadline follows the wall clock when it is stepped; [`TIMER_F_CANCEL_ON_STEP`] ends it at a step with `Canceled` instead. An interval is refused on a linked entry and below Kconfig `PORT_TIMER_MIN_INTERVAL_US`.
pub const OP_TIMER: u16 = 16;
/// [`OP_TIMER`] `param2` bits 0..8: the [`ClockId`](crate::time::ClockId) kind of the deadline.
pub const TIMER_CLOCK_MASK: u32 = 0xFF;
/// [`OP_TIMER`] `param2` bit 8: a step of the wall clock ends a `REAL` timer with `Canceled`.
pub const TIMER_F_CANCEL_ON_STEP: u32 = 1 << 8;
/// Wait on a notify word in a `Cap<Shm>` region.
pub const OP_NOTIFY_WAIT: u16 = 17;
/// Ask for a kernel SQ poller (topology permit required).
pub const OP_SQPOLL_START: u16 = 18;
/// Make the writes queued before it durable (twin of the `NODE_FSYNC` op);
/// completes with `CQE_F_DURABLE` after the flush, never by waiting in submit.
pub const OP_FSYNC: u16 = 19;
/// Read sectors of a partition into the data buffer: `param0` is the `block`
/// endpoint's badge (partition `n` is badge `n + 1`), `param1` the buffer
/// offset, `param2` the length in bytes (a multiple of 512), and the entry's
/// `addr`, `reg` and `param3` (low to high) the 64-bit first sector, relative
/// to the partition. Needs `READ`. With [`SQE_F_FIXED`] the bytes are those of
/// the registered buffer in slot `reg` at offset `param1`, and the first sector
/// is `addr` and `param3` ([`FIXED_BLOCK_SECTORS`]).
pub const OP_BLOCK_READ: u16 = 20;
/// Write sectors of a partition from the data buffer, as [`OP_BLOCK_READ`].
/// Needs `WRITE`, and is refused while contained.
pub const OP_BLOCK_WRITE: u16 = 21;
/// Connect a socket (the ring twin of the `NODE_CONNECT` op): `param0` a
/// `Cap<Socket>` handle (`WRITE`), `param1` the byte offset in the data buffer
/// of an `azos_abi::net::ConnectReq` (the peer and the deadline), `param2` its
/// length, `CONNECT_REQ_LEN`. The request is read once. The handshake is
/// started without waiting and the entry completes when it ends: `0`
/// connected, `TimedOut` at the deadline, `-1` refused or reset. A datagram
/// socket only fixes its peer and completes at once.
pub const OP_NET_CONNECT: u16 = 22;
/// Take one connection from a listening socket (the ring twin of the
/// `NODE_ACCEPT` op): `param0` the listener's `Cap<Socket>` handle (`READ`).
/// The entry completes when a connection is there, with [`CQE_F_HANDLE`] and
/// the new `Cap<Socket>` (`READ | WRITE | DELEGATE`, owned by the ring's owner)
/// in [`CQ_HANDLES`]; a full handle table is `TableFull` with `CQE_F_REFUSED`, the
/// connection then closed; an owner that can hold no more sockets is the same,
/// the connection then still waiting. N entries take N connections in one enter.
pub const OP_NET_ACCEPT: u16 = 23;
/// Withdraw the parked entries whose `user_data` is the 64-bit tag in `param0`
/// (low) and `param1` (high): a timer, a notify wait, an accept or a wait for a child. Each
/// completes with `Canceled` and `CQE_F_REFUSED` in the slot it reserved; this
/// entry completes with how many it withdrew, 0 when none is parked under the
/// tag (it ended, or never was). A tag held only by an entry that cannot be
/// withdrawn (a flush, a block request, a connect already started) is `Busy`
/// and leaves it running. Needs no authority: it touches the ring's own
/// entries.
pub const OP_CANCEL: u16 = 24;
/// Reap a child when it ends (the ring twin of `DOMAIN_WAIT` on the child's
/// handle): `param0` the child's `Cap<Domain>` (`READ`, op class `CLASS_WAIT`).
/// Completes with the child's `ExitNote::code()`, at once when it has ended,
/// else when it does. The handle is resolved again at every look, so one
/// revoked meanwhile completes `CapStale` and reaps nothing. `NotChild` when
/// the Domain holds no child of the ring's owner, or it was reaped. N entries
/// wait for N children in one enter.
pub const OP_DOMAIN_WAIT: u16 = 25;
/// Reserved: hand the kernel a group of buffers that completions pick from.
/// A completion that used one names it by its index in the entry's auxiliary
/// word, never by an address. The kernel refuses the opcode as unknown until
/// it serves it.
pub const OP_BUF_PROVIDE: u16 = 26;

/// [`SqEntry::flags`] bit: `param0` is the index of a handle in the list the
/// ring was restricted to (`invoke::QUEUE_RING_RESTRICT`), instead of the
/// handle; `param3` is then 0. The handle is checked against the owner's table
/// at every use, as if the entry had named it. On a block entry the listed
/// handle is the `block` endpoint's, and its badge the partition. `Invalid` for
/// an index past the list, on a ring with no list, and on an opcode that names
/// no capability ([`names_cap`]).
pub const SQE_F_SLOT: u16 = 1 << 2;

/// Reserved `SqEntry::flags` bit: the entry completes more than once, each
/// completion but the last with [`CQE_F_MORE`]. Not in [`SQE_F_KNOWN`]: an
/// entry carrying it is refused with `Invalid` until the kernel serves it.
pub const SQE_F_MULTISHOT: u16 = 1 << 3;

/// Every `SqEntry::flags` bit this ABI names; an entry with another is
/// refused with `Invalid` before it is read further.
pub const SQE_F_KNOWN: u16 = SQE_F_LINK
    | SQE_F_FIXED
    | SQE_F_SLOT
    | if cfg!(feature = "ring-multishot-flag-known-canary") { SQE_F_MULTISHOT } else { 0 };

/// Does an entry of `op` name a capability: by its handle word, or (a block entry) by its badge.
pub const fn names_cap(op: u16) -> bool {
    matches!(
        op,
        OP_NET_SEND | OP_NET_RECV | OP_BUF_REGISTER | OP_FILE_READ | OP_FILE_WRITE | OP_CALL | OP_NOTIFY_WAIT | OP_FSYNC
            | OP_BLOCK_READ | OP_BLOCK_WRITE | OP_NET_CONNECT | OP_NET_ACCEPT | OP_DOMAIN_WAIT
    )
}

/// [`sqe_fields`] bit: the entry reads `param0`.
pub const SQE_P0: u8 = 1 << 0;
/// [`sqe_fields`] bit: the entry reads `param1`.
pub const SQE_P1: u8 = 1 << 1;
/// [`sqe_fields`] bit: the entry reads `param2`.
pub const SQE_P2: u8 = 1 << 2;
/// [`sqe_fields`] bit: the entry reads `addr`.
pub const SQE_ADDR: u8 = 1 << 3;
/// [`sqe_fields`] bit: the entry reads `reg`.
pub const SQE_REG: u8 = 1 << 4;
/// [`sqe_fields`] bits of an entry whose `param0` and `param3` are a handle word ([`SqEntry::handle`]).
pub const SQE_HANDLE: u8 = SQE_P0 | SQE_P3;
/// [`sqe_fields`] bit: the entry reads `param3`, the word at bytes 20..24 of
/// the entry. Only the block opcodes read it (the sector's high half).
pub const SQE_P3: u8 = 1 << 5;
/// Every field [`sqe_fields`] can name.
pub const SQE_FIELDS_ALL: u8 = SQE_P0 | SQE_P1 | SQE_P2 | SQE_ADDR | SQE_REG | SQE_P3;

/// The parameter fields opcode `op` reads, `fixed` its [`SQE_F_FIXED`] bit.
/// A field outside the set must be zero, or the entry is refused with
/// `Invalid`, so a later version can give it a meaning. An opcode this ABI
/// does not name reads all of them (it is refused as unknown, not for its
/// fields). `user_data` is the caller's and is never checked.
pub const fn sqe_fields(op: u16, fixed: bool) -> u8 {
    let range = SQE_P1 | SQE_P2;
    match op {
        OP_NOP | OP_SQPOLL_START => 0,
        OP_FILE_READ | OP_FILE_WRITE if fixed => SQE_HANDLE | range | SQE_ADDR | SQE_REG,
        OP_FILE_READ | OP_FILE_WRITE => SQE_HANDLE | range | SQE_ADDR,
        OP_NET_SEND | OP_NET_RECV if fixed => SQE_HANDLE | range | SQE_REG,
        OP_CALL | OP_NET_SEND | OP_NET_RECV | OP_NOTIFY_WAIT | OP_NET_CONNECT => SQE_HANDLE | range,
        OP_BUF_REGISTER => SQE_HANDLE | range | SQE_REG,
        OP_BUF_UNREGISTER => SQE_REG,
        OP_TIMER => SQE_P0 | SQE_P1 | SQE_P2 | SQE_P3,
        OP_CANCEL => SQE_P0 | SQE_P1,
        OP_FSYNC | OP_NET_ACCEPT | OP_DOMAIN_WAIT => SQE_HANDLE,
        OP_BLOCK_READ | OP_BLOCK_WRITE => SQE_P0 | range | SQE_ADDR | SQE_REG | SQE_P3,
        _ => SQE_FIELDS_ALL,
    }
}
