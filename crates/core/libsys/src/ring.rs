// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! The io_ring, typed: one trap sets it up and maps its page, entries and
//! completions move through that page without a trap, and one trap per batch
//! ([`enter`]) runs what was queued. Dropping the [`Ring`] closes its
//! `Cap<IoRing>`, which frees the ring and unmaps the page.
//!
//! The page layout is `io_ring::IoRing` in `crates/core/ipc/src/io_ring.rs`,
//! pinned against `azos_abi::io_ring` at compile time. Where its queues and
//! data buffer are, and how large, is read from the page's
//! `azos_abi::io_ring::Geometry` at setup, never from the constants. The traps are the free
//! functions [`setup`], [`enter`] and [`destroy`], so a program's syscall row
//! can be derived from its `sys::ring::NAME(..)` calls
//! (`tests/host/seccomp-tests`); the entry builders and [`Ring::pop`] trap
//! nothing.

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use azos_abi::call_error::{IoError, RingError};
use azos_abi::cap::targets::{Endpoint, File, IoRing, Shm, Socket};
use azos_abi::cap::{Cap, CapRef};
use azos_abi::syscall_nr::{SYS_CAP_CLOSE, SYS_RING_ENTER, SYS_RING_SETUP};

use super::{syscall1, syscall3};

// The page layout, opcodes and flags: one definition in `crates/core/abi`, which the
// kernel's `IoRing` is asserted against at compile time.
pub use azos_abi::io_ring::{
    CqEntry, Geometry, SqEntry, CALL_REFUSED_WORDS, CALL_WINDOW, CALL_WORDS, CQE_F_DURABLE, CQE_F_HANDLE, CQE_F_QUEUED, CQE_F_REFUSED,
    CQ_ENTRY_SIZE, DEADLINE, GEOMETRY, HEADER, IO_RING_MAJOR, IO_RING_MIN_MINOR, IO_RING_MIN_SIZE, IO_RING_MINOR,
    IO_RING_VERSION, RING_LAYOUT_SIZE,
    OP_BLOCK_READ, OP_BLOCK_WRITE, OP_BUF_REGISTER, OP_BUF_UNREGISTER, OP_CALL, OP_FILE_READ, OP_FILE_WRITE, OP_FSYNC,
    OP_NET_ACCEPT, OP_NET_CONNECT, OP_NET_RECV, OP_NET_SEND, OP_NOP, OP_NOTIFY_WAIT, OP_SQPOLL_START, OP_TIMER, SQ_FLAGS,
    SQE_F_FIXED, SQE_F_LINK, SQ_ENTRY_SIZE, SQ_F_NEED_WAKEUP, SQ_F_SQPOLL,
};

/// An io_ring this task holds: its handle, the address of its page, and the
/// addresses and index masks of its parts, computed once from the page's
/// geometry when it was adopted.
pub struct Ring {
    cap: Cap<IoRing>,
    va: usize,
    sq_head: usize,
    sq_tail: usize,
    sq: usize,
    sq_mask: u32,
    cq_head: usize,
    cq_tail: usize,
    cq: usize,
    cq_mask: u32,
    data: usize,
    data_len: u32,
}

/// Where an entry's bytes are: a window of the ring's data buffer, or a range
/// of a buffer registered with [`Ring::register`].
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Buf {
    /// `len` bytes at offset `off` of the data buffer ([`Ring::data`]).
    Data { off: u32, len: u32 },
    /// `len` bytes at offset `off` of the buffer registered as `slot`.
    Fixed { slot: u16, off: u32, len: u32 },
}

/// One completion.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Cqe {
    tag: u64,
    word: i32,
    flags: u32,
}

impl Cqe {
    /// The tag the entry was queued with.
    #[inline(always)]
    pub const fn tag(&self) -> u64 {
        self.tag
    }

    /// What the entry answered: a count of bytes or completions, or a status
    /// (an `OP_CALL`'s IDL status, an `OP_TIMER`'s 1); `Err` with the errno
    /// when it failed or the kernel refused it before it ran.
    #[inline(always)]
    pub fn result(&self) -> Result<u32, IoError> {
        if self.word >= 0 {
            Ok(self.word as u32)
        } else {
            Err(io_error(self.word))
        }
    }

    /// The kernel refused the entry before running it (`CQE_F_REFUSED`).
    #[inline(always)]
    pub const fn refused(&self) -> bool {
        self.flags & CQE_F_REFUSED != 0
    }

    /// The operation is on a queue (a write-back cache, a TX ring), not yet
    /// durable or on the wire (`CQE_F_QUEUED`).
    #[inline(always)]
    pub const fn queued(&self) -> bool {
        self.flags & CQE_F_QUEUED != 0
    }

    /// An `OP_FSYNC` reached a flush point (`CQE_F_DURABLE`).
    #[inline(always)]
    pub const fn durable(&self) -> bool {
        self.flags & CQE_F_DURABLE != 0
    }

    /// The `Cap<Socket>` an `OP_NET_ACCEPT` minted into this task's table
    /// (`CQE_F_HANDLE`), the whole word; `None` for any other completion.
    /// [`Self::result`] does not read it: a handle's word may look negative.
    #[inline(always)]
    pub const fn accepted(&self) -> Option<u32> {
        if self.flags & CQE_F_HANDLE != 0 { Some(self.word as u32) } else { None }
    }
}

/// Set up a ring: allocate it, mint its `Cap<IoRing>` (`READ | WRITE`) and map
/// its page into this task, user RW and never executable. `Abi` for a page of
/// another layout than this program's, `Fault` for an address that is no page;
/// the handle is closed then.
#[inline(always)]
pub fn setup() -> Result<Ring, RingError> {
    let mut va = [0u8; 8];
    let r = unsafe { syscall3(SYS_RING_SETUP, va.as_mut_ptr() as u64, 0, 0) };
    if r <= 0 {
        return Err(ring_error(r));
    }
    Ring::adopt(unsafe { Cap::from_raw_unchecked(r as u32) }, u64::from_le_bytes(va) as usize)
}

/// Run the entries queued on `ring` through the kernel's op table (needs
/// `WRITE`): how many completed. Each entry is decided on its own; a refused
/// one still completes, [`Cqe::refused`], and is counted. `Full` when an entry
/// was pending and the completion queue had no room: nothing ran.
#[inline(always)]
pub fn enter(ring: &Ring) -> Result<u32, RingError> {
    let r = unsafe { syscall3(SYS_RING_ENTER, ring.cap.raw() as u64, 0, 0) };
    if r >= 0 {
        Ok(r as u32)
    } else {
        Err(ring_error(r))
    }
}

/// Free `ring` and learn whether the kernel took the handle (a drop frees it
/// too, and drops the answer). The handle is revoked by the same call. A
/// refusal hands the ring back: `Closed` while an SQ poller holds it in a
/// pass, so the caller may try again.
#[inline(always)]
pub fn destroy(ring: Ring) -> Result<(), (RingError, Ring)> {
    let r = unsafe { syscall1(SYS_CAP_CLOSE, ring.cap.raw() as u64) };
    if r >= 0 {
        let _closed = ring.cap.into_raw();
        Ok(())
    } else {
        Err((ring_error(r), ring))
    }
}

#[cold]
#[inline(never)]
fn ring_error(w: isize) -> RingError {
    RingError::from_word(w)
}

#[cold]
#[inline(never)]
fn io_error(w: i32) -> IoError {
    IoError::from_word(w as isize)
}

/// One call of a [`Ring`] in flight: the kernel-hosted endpoint a
/// generated `<Name>Ring` stub queues its `OP_CALL` entry on, and the
/// message window the entry uses, where its reply is read back
/// ([`CallSlot::reply_words`]). Each call in flight needs a window of its own.
#[derive(Clone, Copy)]
pub struct CallSlot<'a> {
    ring: &'a Ring,
    ep: CapRef<'a, Endpoint>,
    window: u32,
}

impl<'a> CallSlot<'a> {
    #[inline(always)]
    pub fn new(ring: &'a Ring, ep: CapRef<'a, Endpoint>, window: u32) -> Self {
        Self { ring, ep, window }
    }

    /// The window once the entry completed: the reply, status first.
    #[inline(always)]
    pub fn reply_words(&self) -> [u64; CALL_WORDS] {
        self.ring.reply(self.window)
    }
}

impl azos_idl::RingTransport for CallSlot<'_> {
    #[inline(always)]
    fn queue(&self, words: &[u64], tag: u64) -> bool {
        let window = if cfg!(feature = "call-slot-window-canary") { 0 } else { self.window };
        self.ring.call(self.ep, window, words, tag)
    }
}

impl Ring {
    /// The ring `cap` names, whose page is mapped at `va`: refused (and `cap`
    /// closed) for an address that is no page, a page whose header this ABI
    /// does not read (`azos_abi::version::check`), or a geometry whose parts do
    /// not fit the mapping it states ([`Geometry::fits`]).
    pub(crate) fn adopt(cap: Cap<IoRing>, va: usize) -> Result<Ring, RingError> {
        if va == 0 || va % super::PAGE_SIZE != 0 {
            return Err(RingError::Fault);
        }
        let mut ring = Ring {
            cap, va, sq_head: 0, sq_tail: 0, sq: 0, sq_mask: 0, cq_head: 0, cq_tail: 0, cq: 0, cq_mask: 0, data: 0, data_len: 0,
        };
        let w = ring.word64(HEADER).load(Ordering::Acquire);
        let h = azos_abi::version::Header::from_word(w);
        if azos_abi::version::check(h, IO_RING_MAJOR, IO_RING_MIN_MINOR, IO_RING_MIN_SIZE).is_err() {
            return Err(RingError::Abi);
        }
        // The header says the layout holds `GEOMETRY`; the kernel wrote it
        // before the header the load above acquired.
        let w = |i: usize| ring.word(va + GEOMETRY + 4 * i).load(Ordering::Relaxed);
        let geo = Geometry {
            sq_head_off: w(0),
            sq_tail_off: w(1),
            sq_off: w(2),
            sq_entries: w(3),
            cq_head_off: w(4),
            cq_tail_off: w(5),
            cq_off: w(6),
            cq_entries: w(7),
            data_off: w(8),
            data_len: w(9),
            map_len: w(10),
            reserved: w(11),
        };
        let geo = if cfg!(feature = "ring-geometry-constant-canary") { Geometry::of_constants(geo.map_len) } else { geo };
        if !geo.fits() {
            return Err(RingError::Abi);
        }
        let at = |off: u32| va + off as usize;
        (ring.sq_head, ring.sq_tail, ring.sq, ring.sq_mask) =
            (at(geo.sq_head_off), at(geo.sq_tail_off), at(geo.sq_off), geo.sq_entries - 1);
        (ring.cq_head, ring.cq_tail, ring.cq, ring.cq_mask) =
            (at(geo.cq_head_off), at(geo.cq_tail_off), at(geo.cq_off), geo.cq_entries - 1);
        (ring.data, ring.data_len) = (at(geo.data_off), geo.data_len);
        Ok(ring)
    }

    /// The ring's handle, for a port binding.
    #[inline(always)]
    pub fn cap(&self) -> CapRef<'_, IoRing> {
        self.cap.as_ref()
    }

    /// The `u32` at `addr`, a field of the ring page.
    #[inline(always)]
    fn word(&self, addr: usize) -> &AtomicU32 {
        // SAFETY: the ring page is mapped user RW while the handle lives, and
        // every address used is a 4-aligned field inside the mapping
        // (`Geometry::fits`).
        unsafe { &*(addr as *const AtomicU32) }
    }

    #[inline(always)]
    fn word64(&self, off: usize) -> &AtomicU64 {
        // SAFETY: as `word`; `HEADER` and `DEADLINE` are 8-aligned.
        unsafe { &*((self.va + off) as *const AtomicU64) }
    }

    /// Hold the entries of the next pass to the absolute deadline `ns`
    /// (nanoseconds on `ClockId::MONO`; 0 = none): the page's `DEADLINE` word,
    /// which the kernel reads once per pass. Write it before the entries are
    /// published. The effect an `OP_CALL` entry causes is held to what is left of it;
    /// the entry is never refused for it.
    #[inline(always)]
    pub fn set_deadline(&self, ns: u64) {
        self.word64(DEADLINE).store(ns, Ordering::Release);
    }

    /// Queue an entry that does nothing and completes 0. Every builder answers
    /// `false` when the SQ is full of entries the kernel has not consumed
    /// (nothing is written then).
    #[inline(always)]
    pub fn nop(&self, tag: u64) -> bool {
        self.push(OP_NOP, 0, [0, 0, 0], 0, tag)
    }

    /// Queue an entry that completes 1 at `deadline_ns` (absolute, on the
    /// time counter), at once for one already past.
    #[inline(always)]
    pub fn timer(&self, deadline_ns: u64, tag: u64) -> bool {
        self.push(OP_TIMER, 0, [deadline_ns as u32, (deadline_ns >> 32) as u32, 0], 0, tag)
    }

    /// Queue a read of `file` (needs `READ`) into `dst`, from where the file
    /// stands: completes with the byte count.
    #[inline(always)]
    pub fn read(&self, file: CapRef<'_, File>, dst: Buf, tag: u64) -> bool {
        self.push_buf(OP_FILE_READ, file.raw(), dst, tag)
    }

    /// Queue a write of `src` to `file` (needs `WRITE`).
    #[inline(always)]
    pub fn write(&self, file: CapRef<'_, File>, src: Buf, tag: u64) -> bool {
        self.push_buf(OP_FILE_WRITE, file.raw(), src, tag)
    }

    /// Queue a receive from `socket` (needs `READ`) into `dst`, without
    /// waiting: completes with the byte count, 0 when nothing is queued.
    #[inline(always)]
    pub fn recv(&self, socket: CapRef<'_, Socket>, dst: Buf, tag: u64) -> bool {
        self.push_buf(OP_NET_RECV, socket.raw(), dst, tag)
    }

    /// Queue a send of `src` on `socket` (needs `WRITE`): completes queued.
    #[inline(always)]
    pub fn send(&self, socket: CapRef<'_, Socket>, src: Buf, tag: u64) -> bool {
        self.push_buf(OP_NET_SEND, socket.raw(), src, tag)
    }

    /// Queue a connect of `socket` (needs `WRITE`) with the
    /// `azos_abi::net::ConnectReq` at data-buffer offset `off` (the peer and
    /// the deadline): completes when the handshake ends, `0` connected or
    /// `TimedOut` at the deadline.
    #[inline(always)]
    pub fn connect(&self, socket: CapRef<'_, Socket>, off: u32, tag: u64) -> bool {
        self.push(OP_NET_CONNECT, 0, [socket.raw(), off, azos_abi::net::CONNECT_REQ_LEN as u32], 0, tag)
    }

    /// Queue an accept on the listening `socket` (needs `READ`): completes
    /// when a connection is there, its new handle in [`Cqe::accepted`]. N
    /// entries take N connections in one enter.
    #[inline(always)]
    pub fn accept(&self, socket: CapRef<'_, Socket>, tag: u64) -> bool {
        self.push(OP_NET_ACCEPT, 0, [socket.raw(), 0, 0], 0, tag)
    }

    /// Queue a read (`write` false) or a write of `len` bytes (whole sectors)
    /// of the partition the `block` endpoint's badge `badge` names (partition
    /// `n` is badge `n + 1`), at data-buffer offset `off`, from the
    /// partition-relative `sector`. Needs `READ` (`WRITE`) on the endpoint.
    #[inline(always)]
    pub fn block(&self, write: bool, badge: u32, off: u32, len: u32, sector: u32, tag: u64) -> bool {
        let op = if write { OP_BLOCK_WRITE } else { OP_BLOCK_READ };
        // The entry's `addr` (low half) and `reg` (high half) spell the sector.
        self.push(op, 0, [badge, off, len], sector, tag)
    }

    /// Queue the registration of `len` bytes at byte `off` of `shm` (a region
    /// this task maps, with `READ | WRITE | MAP`) as buffer `slot`: completes 0.
    #[inline(always)]
    pub fn register(&self, shm: CapRef<'_, Shm>, off: u32, len: u32, slot: u16, tag: u64) -> bool {
        self.push(OP_BUF_REGISTER, 0, [shm.raw(), off, len], (slot as u32) << 16, tag)
    }

    /// Queue the release of buffer `slot`.
    #[inline(always)]
    pub fn unregister(&self, slot: u16, tag: u64) -> bool {
        self.push(OP_BUF_UNREGISTER, 0, [0, 0, 0], (slot as u32) << 16, tag)
    }

    /// Queue the IDL request `words` (the header first) on the kernel-hosted
    /// endpoint `ep`, in the message window at data-buffer offset `window`,
    /// where [`Ring::reply`] reads the answer once the entry completes with
    /// its status. Each call in flight needs a window of its own. `false` also
    /// for a request of no word or more than [`CALL_WORDS`], or a window that
    /// is misaligned or past the buffer.
    #[inline(always)]
    pub fn call(&self, ep: CapRef<'_, Endpoint>, window: u32, words: &[u64], tag: u64) -> bool {
        let at = window as usize;
        if words.is_empty() || words.len() > CALL_WORDS || at % 8 != 0 || at + CALL_WINDOW > self.data_len() {
            return false;
        }
        if self.room() == 0 {
            return false;
        }
        let win = self.data() as usize + at;
        for (i, w) in words.iter().enumerate() {
            // SAFETY: inside the data buffer (checked above), 8-aligned (the page
            // and its data offset are, and so is `window`); the kernel reads it only after
            // the `sq_tail` store `push` makes.
            unsafe { core::ptr::write_volatile((win + i * 8) as *mut u64, *w) };
        }
        self.push(OP_CALL, 0, [ep.raw(), window, words.len() as u32], 0, tag)
    }

    /// The message window at `window` once its [`Ring::call`] completed: the
    /// reply, status first, zeros past its last word.
    #[inline(always)]
    pub fn reply(&self, window: u32) -> [u64; CALL_WORDS] {
        let mut out = [0u64; CALL_WORDS];
        let at = window as usize;
        if at % 8 != 0 || at + CALL_WINDOW > self.data_len() {
            return out;
        }
        let win = self.data() as usize + at;
        for (i, o) in out.iter_mut().enumerate() {
            // SAFETY: as in `call`.
            *o = unsafe { core::ptr::read_volatile((win + i * 8) as *const u64) };
        }
        out
    }

    /// Queue the request for a kernel SQ poller (the topology must permit
    /// it): once it completes 0, entries run without [`enter`].
    #[inline(always)]
    pub fn sqpoll_start(&self, tag: u64) -> bool {
        self.push(OP_SQPOLL_START, 0, [0, 0, 0], 0, tag)
    }

    /// Queue an entry spelled word by word: `opcode`, `flags` (`SQE_F_*`),
    /// the three parameters and the `addr`/`reg` word. For a row that tests
    /// what the kernel refuses; a program queues through the builders above.
    #[inline(always)]
    pub fn push_raw(&self, opcode: u16, flags: u16, p: [u32; 3], addr_reg: u32, tag: u64) -> bool {
        self.push(opcode, flags, p, addr_reg, tag)
    }

    #[inline(always)]
    fn push_buf(&self, opcode: u16, p0: u32, buf: Buf, tag: u64) -> bool {
        match buf {
            Buf::Data { off, len } => self.push(opcode, 0, [p0, off, len], 0, tag),
            // The entry's `addr` (low half) is unused here; `reg` (high half) is the slot.
            Buf::Fixed { slot, off, len } => self.push(opcode, SQE_F_FIXED, [p0, off, len], (slot as u32) << 16, tag),
        }
    }

    #[inline(always)]
    fn push(&self, opcode: u16, flags: u16, p: [u32; 3], addr_reg: u32, tag: u64) -> bool {
        let sq_tail = self.word(self.sq_tail);
        let tail = sq_tail.load(Ordering::Relaxed);
        let head = self.word(self.sq_head).load(Ordering::Acquire);
        if tail.wrapping_sub(head) > self.sq_mask {
            return false;
        }
        let e = (self.sq + (tail & self.sq_mask) as usize * SQ_ENTRY_SIZE) as *mut SqEntry;
        let entry = SqEntry {
            opcode,
            flags,
            param0: p[0],
            param1: p[1],
            param2: p[2],
            addr: addr_reg as u16,
            reg: (addr_reg >> 16) as u16,
            param3: 0,
            user_data: tag,
        };
        // SAFETY: an SQ slot of the ring page, 8-aligned (`Geometry::fits`);
        // the kernel reads it only after the `sq_tail` store below publishes it.
        unsafe { core::ptr::write_volatile(e, entry) };
        sq_tail.store(tail.wrapping_add(1), Ordering::Release);
        true
    }

    /// SQ entries free for the builders: the SQ's entries less those the
    /// kernel has not consumed yet.
    #[inline(always)]
    pub fn room(&self) -> u32 {
        let tail = self.word(self.sq_tail).load(Ordering::Relaxed);
        (self.sq_mask + 1).saturating_sub(tail.wrapping_sub(self.word(self.sq_head).load(Ordering::Acquire)))
    }

    /// Does an SQ poller run this ring ([`Ring::sqpoll_start`] completed 0)?
    #[inline(always)]
    pub fn polled(&self) -> bool {
        self.word(self.va + SQ_FLAGS).load(Ordering::Acquire) & SQ_F_SQPOLL != 0
    }

    /// For a polled ring, after queueing: has the poller parked, so that one
    /// [`enter`] is needed to wake it? The fence orders the `sq_tail` store
    /// before the flag read, the mirror of the poller's own (set the flag,
    /// fence, re-read `sq_tail`), so an entry is never left with the poller
    /// asleep and no wake-up sent.
    #[inline(always)]
    pub fn needs_wakeup(&self) -> bool {
        core::sync::atomic::fence(Ordering::SeqCst);
        self.word(self.va + SQ_FLAGS).load(Ordering::SeqCst) & SQ_F_NEED_WAKEUP != 0
    }

    /// Take the oldest completion, if any.
    #[inline(always)]
    pub fn pop(&self) -> Option<Cqe> {
        let cq_head = self.word(self.cq_head);
        let head = cq_head.load(Ordering::Relaxed);
        let tail = self.word(self.cq_tail).load(Ordering::Acquire);
        if head == tail {
            return None;
        }
        let c = (self.cq + (head & self.cq_mask) as usize * CQ_ENTRY_SIZE) as *const CqEntry;
        // SAFETY: a CQ slot the kernel published before the `cq_tail` load,
        // 8-aligned (`Geometry::fits`).
        let e = unsafe { core::ptr::read_volatile(c) };
        let tag = if cfg!(feature = "cqe-tag-mismatch-canary") { head as u64 } else { e.user_data };
        cq_head.store(head.wrapping_add(1), Ordering::Release);
        Some(Cqe { tag, word: e.result, flags: e.flags })
    }

    /// Completions published and not yet taken.
    #[inline(always)]
    pub fn ready(&self) -> u32 {
        self.word(self.cq_tail).load(Ordering::Acquire).wrapping_sub(self.word(self.cq_head).load(Ordering::Relaxed))
    }

    /// The data buffer, where [`Buf::Data`] windows and call windows are.
    #[inline(always)]
    pub fn data(&self) -> *mut u8 {
        self.data as *mut u8
    }

    /// Bytes of the data buffer.
    #[inline(always)]
    pub fn data_len(&self) -> usize {
        self.data_len as usize
    }

    /// The address the ring page is mapped at.
    #[inline(always)]
    pub fn page(&self) -> *mut u8 {
        self.va as *mut u8
    }
}
