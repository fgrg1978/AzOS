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
    Geometry, CALL_REFUSED_WORDS, CALL_WINDOW, CALL_WORDS, CQE_F_DURABLE, CQE_F_HANDLE, CQE_F_QUEUED, CQE_F_REFUSED,
    CQ_ENTRY_SIZE, DEADLINE, GEOMETRY, HEADER, IO_RING_MAJOR, IO_RING_MIN_MINOR, IO_RING_MIN_SIZE, IO_RING_MINOR,
    IO_RING_VERSION, RING_LAYOUT_SIZE,
    OP_BLOCK_READ, OP_BLOCK_WRITE, OP_BUF_REGISTER, OP_BUF_UNREGISTER, OP_CALL, OP_FILE_READ, OP_FILE_WRITE, OP_FSYNC,
    OP_NET_ACCEPT, OP_NET_CONNECT, OP_NET_RECV, OP_NET_SEND, OP_NOP, OP_NOTIFY_WAIT, OP_SQPOLL_START, OP_TIMER, SQ_FLAGS,
    SQE_F_FIXED, SQE_F_LINK, SQ_ENTRY_SIZE, SQ_F_NEED_WAKEUP, SQ_F_SQPOLL,
};

/// An io_ring this task holds: its handle, the address of its page and the
/// page's geometry as setup read it.
pub struct Ring {
    cap: Cap<IoRing>,
    va: usize,
    geo: Geometry,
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
        if va == 0 || va % 4096 != 0 {
            return Err(RingError::Fault);
        }
        let mut ring = Ring { cap, va, geo: Geometry::default() };
        let w = ring.word64(HEADER).load(Ordering::Acquire);
        let h = azos_abi::version::Header::from_word(w);
        if azos_abi::version::check(h, IO_RING_MAJOR, IO_RING_MIN_MINOR, IO_RING_MIN_SIZE).is_err() {
            return Err(RingError::Abi);
        }
        // The header says the layout holds `GEOMETRY`; the kernel wrote it
        // before the header the load above acquired.
        let w = |i: u32| ring.word(GEOMETRY as u32 + 4 * i).load(Ordering::Relaxed);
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
        let geo = if cfg!(feature = "ring-geometry-constant-canary") { Geometry::of_constants(4096) } else { geo };
        if !geo.fits() {
            return Err(RingError::Abi);
        }
        ring.geo = geo;
        Ok(ring)
    }

    /// The ring's handle, for a port binding.
    #[inline(always)]
    pub fn cap(&self) -> CapRef<'_, IoRing> {
        self.cap.as_ref()
    }

    #[inline(always)]
    fn word(&self, off: u32) -> &AtomicU32 {
        // SAFETY: `va` is the ring page, mapped user RW while the handle
        // lives, and every offset used is a 4-aligned field inside the mapping
        // (`Geometry::fits`).
        unsafe { &*((self.va + off as usize) as *const AtomicU32) }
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
        // One read of the page address: the volatile stores below would make
        // the compiler read it again for the `sq_tail` store.
        let va = self.va;
        let g = &self.geo;
        // SAFETY: as in `word`.
        let sq_tail = unsafe { &*((va + g.sq_tail_off as usize) as *const AtomicU32) };
        let tail = sq_tail.load(Ordering::Relaxed);
        let head = self.word(g.sq_head_off).load(Ordering::Acquire);
        if tail.wrapping_sub(head) >= g.sq_entries {
            return false;
        }
        let e = va + g.sq_off as usize + (tail & (g.sq_entries - 1)) as usize * SQ_ENTRY_SIZE;
        // SAFETY: an SQ slot of the ring page; the kernel reads it only after
        // the `sq_tail` store below publishes it.
        unsafe {
            core::ptr::write_volatile(e as *mut u32, opcode as u32 | (flags as u32) << 16); // opcode, flags
            core::ptr::write_volatile((e + 4) as *mut u32, p[0]);
            core::ptr::write_volatile((e + 8) as *mut u32, p[1]);
            core::ptr::write_volatile((e + 12) as *mut u32, p[2]);
            // addr (low), reg (high), and `param3`, which no opcode reads, zero.
            core::ptr::write_volatile((e + 16) as *mut u64, addr_reg as u64);
            core::ptr::write_volatile((e + 24) as *mut u64, tag);
        }
        sq_tail.store(tail.wrapping_add(1), Ordering::Release);
        true
    }

    /// SQ entries free for the builders: the SQ's entries less those the
    /// kernel has not consumed yet.
    #[inline(always)]
    pub fn room(&self) -> u32 {
        let tail = self.word(self.geo.sq_tail_off).load(Ordering::Relaxed);
        self.geo.sq_entries.saturating_sub(tail.wrapping_sub(self.word(self.geo.sq_head_off).load(Ordering::Acquire)))
    }

    /// Does an SQ poller run this ring ([`Ring::sqpoll_start`] completed 0)?
    #[inline(always)]
    pub fn polled(&self) -> bool {
        self.word(SQ_FLAGS as u32).load(Ordering::Acquire) & SQ_F_SQPOLL != 0
    }

    /// For a polled ring, after queueing: has the poller parked, so that one
    /// [`enter`] is needed to wake it? The fence orders the `sq_tail` store
    /// before the flag read, the mirror of the poller's own (set the flag,
    /// fence, re-read `sq_tail`), so an entry is never left with the poller
    /// asleep and no wake-up sent.
    #[inline(always)]
    pub fn needs_wakeup(&self) -> bool {
        core::sync::atomic::fence(Ordering::SeqCst);
        self.word(SQ_FLAGS as u32).load(Ordering::SeqCst) & SQ_F_NEED_WAKEUP != 0
    }

    /// Take the oldest completion, if any.
    #[inline(always)]
    pub fn pop(&self) -> Option<Cqe> {
        let g = &self.geo;
        let head = self.word(g.cq_head_off).load(Ordering::Relaxed);
        let tail = self.word(g.cq_tail_off).load(Ordering::Acquire);
        if head == tail {
            return None;
        }
        let c = self.va + g.cq_off as usize + (head & (g.cq_entries - 1)) as usize * CQ_ENTRY_SIZE;
        // SAFETY: a CQ slot the kernel published before the `cq_tail` load.
        let cqe = unsafe {
            Cqe {
                #[cfg(not(feature = "cqe-tag-mismatch-canary"))]
                tag: core::ptr::read_volatile(c as *const u64),
                #[cfg(feature = "cqe-tag-mismatch-canary")]
                tag: head as u64,
                word: core::ptr::read_volatile((c + 8) as *const i32),
                flags: core::ptr::read_volatile((c + 12) as *const u32),
            }
        };
        self.word(g.cq_head_off).store(head.wrapping_add(1), Ordering::Release);
        Some(cqe)
    }

    /// Completions published and not yet taken.
    #[inline(always)]
    pub fn ready(&self) -> u32 {
        self.word(self.geo.cq_tail_off).load(Ordering::Acquire).wrapping_sub(self.word(self.geo.cq_head_off).load(Ordering::Relaxed))
    }

    /// The data buffer, where [`Buf::Data`] windows and call windows are.
    #[inline(always)]
    pub fn data(&self) -> *mut u8 {
        (self.va + self.geo.data_off as usize) as *mut u8
    }

    /// Bytes of the data buffer.
    #[inline(always)]
    pub fn data_len(&self) -> usize {
        self.geo.data_len as usize
    }
}
