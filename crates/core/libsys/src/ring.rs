// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// SPDX-FileCopyrightText: 2026 Fernando Rodriguez
//! One trap sets the ring up and maps its page. Entries and completions move on that page, and [`enter`] runs a batch. Dropping the [`Ring`] closes its `Cap<IoRing>`, which frees the ring and unmaps the page.
//! The layout is `io_ring::IoRing` in `crates/core/ipc/src/io_ring.rs`, pinned against `azos_abi::io_ring`. Offsets and sizes come from the page's `Geometry` at setup, never from the constants.
//! [`setup`], [`enter`], and [`destroy`] are free functions so a syscall row can be derived from `sys::ring::NAME(..)` calls. The entry builders and [`Ring::pop`] trap nothing.

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use azos_abi::call_error::{IoError, RingError};
use azos_abi::cap::rights::{Has, Read};
use azos_abi::cap::targets::{Domain, Endpoint, File, IoRing, NetDatagram, NetListener, NetStream, Shm, Socket};
use azos_abi::cap::{Cap, CapRef, CapTarget, HandleWord};
use azos_abi::exit_note::ExitNote;
use azos_abi::fs::Place;
use azos_abi::invoke::{QUEUE_RING_RESTRICT, RING_RESTRICT_F_SLOTS};
use azos_abi::syscall_nr::{SYS_CAP_CLOSE, SYS_RING_ENTER, SYS_RING_SETUP};

use super::{invoke_args, syscall1, syscall3};

// Page layout, opcodes, and flags: one definition in `crates/core/abi`, which the kernel's `IoRing` is asserted against at compile time.
pub use azos_abi::io_ring::{
    CqEntry, Geometry, SqEntry, CALL_REFUSED_WORDS, CALL_WINDOW, CALL_WORDS, CQE_F_DURABLE, CQE_F_HANDLE, CQE_F_QUEUED, CQE_F_REFUSED,
    CQ_ENTRY_SIZE, DEADLINE, GEOMETRY, HEADER, IO_RING_MAJOR, IO_RING_MIN_MINOR, IO_RING_MIN_SIZE, IO_RING_MINOR,
    IO_RING_VERSION, RING_LAYOUT_SIZE,
    OP_BLOCK_READ, OP_BLOCK_WRITE, OP_BUF_REGISTER, OP_BUF_UNREGISTER, OP_CALL, OP_DOMAIN_WAIT, OP_FILE_READ, OP_FILE_WRITE, OP_FSYNC,
    OP_CANCEL, OP_NET_ACCEPT, OP_NET_CONNECT, OP_NET_RECV, OP_NET_SEND, OP_NOP, OP_NOTIFY_WAIT, OP_SQPOLL_START, OP_TIMER, SQ_FLAGS,
    SQE_F_FIXED, SQE_F_LINK, SQE_F_SLOT, SQ_ENTRY_SIZE, SQ_F_NEED_WAKEUP, SQ_F_SQPOLL,
};

/// Handle, page address, and the addresses and index masks of its parts, computed once from the page geometry when it was adopted.
pub struct Ring<'l> {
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
    cq_handles: usize,
    data: usize,
    data_len: u32,
    /// The handle words of [`restrict_to`], in the kernel's order. Empty until then.
    list: &'l [HandleWord],
}

// The kernel reads the list of [`restrict_to`] as 64-bit words.
const _: () = assert!(core::mem::size_of::<HandleWord>() == core::mem::size_of::<u64>());

/// A window of the ring's data buffer, or a range of a buffer registered with [`Ring::register`].
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Buf {
    Data { off: u32, len: u32 },
    Fixed { slot: u16, off: u32, len: u32 },
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Cqe {
    tag: u64,
    word: i32,
    flags: u32,
    handle: u64,
}

impl Cqe {
    #[inline(always)]
    pub const fn tag(&self) -> u64 {
        self.tag
    }

    /// A count of bytes or completions, or a status (an `OP_CALL`'s IDL status, an `OP_TIMER`'s 1). `Err` when it failed or the kernel refused it before it ran.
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

    /// On a queue (a write-back cache, a TX ring), not yet durable or on the wire (`CQE_F_QUEUED`).
    #[inline(always)]
    pub const fn queued(&self) -> bool {
        self.flags & CQE_F_QUEUED != 0
    }

    /// An `OP_FSYNC` reached a flush point (`CQE_F_DURABLE`).
    #[inline(always)]
    pub const fn durable(&self) -> bool {
        self.flags & CQE_F_DURABLE != 0
    }

    /// The `Cap<Socket>` an `OP_NET_ACCEPT` minted into this task's table (`CQE_F_HANDLE`), the whole word. [`Self::result`] does not read it: a handle's word may look negative.
    #[inline(always)]
    pub const fn accepted(&self) -> Option<HandleWord> {
        if self.flags & CQE_F_HANDLE == 0 {
            return None;
        }
        match azos_abi::cap::CapHandle::from_wire(self.handle) {
            Some(h) => Some(h.to_word()),
            None => None,
        }
    }

    /// How the child of [`Ring::wait_child`] ended. `None` when the kernel refused the wait.
    #[inline(always)]
    pub const fn exit_note(&self) -> Option<ExitNote> {
        if self.refused() { None } else { Some(ExitNote::from_code(self.word)) }
    }
}

/// Allocate the ring, mint its `Cap<IoRing>` (`READ | WRITE`), and map the page user RW, never executable.
/// `Abi` for a page of another layout than this program's, `Fault` for an address that is no page. The handle is closed then.
#[inline(always)]
pub fn setup() -> Result<Ring<'static>, RingError> {
    setup_sized(0)
}

/// [`setup`] with `entries` submissions queued at once and twice as many completions: a power of two from 32 up to what the kernel was built to serve (0: the default, 32).
/// The pages count against the caller's memory. `Invalid` for a size the kernel does not serve: ask for less.
#[inline(always)]
pub fn setup_sized(entries: u32) -> Result<Ring<'static>, RingError> {
    let mut va = [0u8; 8];
    let r = unsafe { syscall3(SYS_RING_SETUP, va.as_mut_ptr() as u64, 0, entries as u64) };
    if r <= 0 {
        return Err(ring_error(r));
    }
    Ring::adopt(unsafe { Cap::from_raw_unchecked(r as azos_abi::cap::HandleWord) }, u64::from_le_bytes(va) as usize)
}

/// Run the queued entries (needs `WRITE`): how many completed. A refused one still completes, [`Cqe::refused`], and is counted.
/// `Full` when an entry was pending and the completion queue had no room: nothing ran.
/// 0 also when another pass holds the ring: the kernel runs the entries after it, and they complete as any do. `Full` then in a kernel built without its ring worker.
/// Entries a pass could not reach (the completion queue filled, a linked entry waits) stay queued and nobody comes back to them: after [`Ring::pop`], enter again while [`Ring::room`] is less than the queue's entries.
#[inline(always)]
pub fn enter(ring: &Ring) -> Result<u32, RingError> {
    let r = unsafe { syscall3(SYS_RING_ENTER, ring.cap.raw() as u64, 0, 0) };
    if r >= 0 {
        Ok(r as u32)
    } else {
        Err(ring_error(r))
    }
}

/// [`enter`], then hand every completion to `each`. When the completion queue was full it is emptied and entered once more; an error after that leaves the entries queued.
#[inline(always)]
pub fn enter_and_drain(ring: &Ring, mut each: impl FnMut(Cqe)) -> Result<(), RingError> {
    let mut drain = || {
        while let Some(c) = ring.pop() {
            each(c);
        }
    };
    if let Err(e) = enter(ring) {
        if e != RingError::Full {
            return Err(e);
        }
        drain();
        enter(ring)?;
    }
    drain();
    Ok(())
}

/// Give up every opcode of `ring` whose bit is not in `ops` (bit `i` for opcode `i`), for good: a later call takes away more and gives nothing back. An entry of one completes `Refused`, whoever runs it.
/// `Full` while a pass runs or an entry is parked ([`Ring::cancel`] withdraws it), with nothing changed.
#[inline(always)]
pub fn restrict(ring: &Ring, ops: u64) -> Result<(), RingError> {
    narrow(ring, ops, None)
}

/// [`restrict`], and from here on the ring's entries reach no capability but `handles`, once in its life: a stray write on the ring page names nothing else this program holds.
/// The builders go on taking the handles themselves and queue their place in the list. An entry for any other completes `Refused`, and so does [`Ring::block`] ([`Ring::block_on`] takes the endpoint).
/// The ring keeps `handles` borrowed. `Invalid` for more of them than the kernel takes (Kconfig `IORING_MAX_SLOTS`). `Full` also while a buffer is registered: register it after, by its listed handle.
#[inline(always)]
pub fn restrict_to<'l>(ring: &mut Ring<'l>, ops: u64, handles: &'l [HandleWord]) -> Result<(), RingError> {
    narrow(ring, ops, Some(handles))?;
    ring.list = handles;
    Ok(())
}

#[inline(always)]
fn narrow(ring: &Ring, ops: u64, list: Option<&[HandleWord]>) -> Result<(), RingError> {
    let flags = if list.is_some() { RING_RESTRICT_F_SLOTS } else { 0 };
    match invoke_args::<QUEUE_RING_RESTRICT, _>(ring.cap.raw(), (ops, flags, list)).0 {
        0 => Ok(()),
        r => Err(ring_error(r)),
    }
}

/// Free `ring` and learn whether the kernel took the handle (a drop frees it too, and drops the answer). The handle is revoked by the same call.
/// A refusal hands the ring back: `Closed` while an SQ poller holds it in a pass, so the caller may try again.
#[inline(always)]
pub fn destroy(ring: Ring<'_>) -> Result<(), (RingError, Ring<'_>)> {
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

/// One call in flight: the kernel-hosted endpoint a generated `<Name>Ring` stub queues `OP_CALL` on, and the window [`CallSlot::reply_words`] reads. Each call needs its own window.
#[derive(Clone, Copy)]
pub struct CallSlot<'a> {
    ring: &'a Ring<'a>,
    ep: CapRef<'a, Endpoint>,
    window: u32,
}

impl<'a> CallSlot<'a> {
    #[inline(always)]
    pub fn new(ring: &'a Ring<'a>, ep: CapRef<'a, Endpoint>, window: u32) -> Self {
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

/// What a ring entry can receive from.
pub trait Receives: CapTarget {}
impl Receives for Socket {}
impl Receives for NetStream {}
impl Receives for NetDatagram {}

/// What a ring entry can send on without naming a peer.
pub trait Sends: CapTarget {}
impl Sends for Socket {}
impl Sends for NetStream {}

/// What a ring entry can accept from.
pub trait Accepts: CapTarget {}
impl Accepts for Socket {}
impl Accepts for NetListener {}

impl Ring<'static> {
    /// The ring `cap` names, page at `va`. Refused, and `cap` closed, when `va` is not a page, `azos_abi::version::check` rejects the header, or [`Geometry::fits`] fails.
    pub(crate) fn adopt(cap: Cap<IoRing>, va: usize) -> Result<Self, RingError> {
        if va == 0 || va % super::page_size() != 0 {
            return Err(RingError::Fault);
        }
        let mut ring = Ring {
            cap, va, sq_head: 0, sq_tail: 0, sq: 0, sq_mask: 0, cq_head: 0, cq_tail: 0, cq: 0, cq_mask: 0, cq_handles: 0, data: 0, data_len: 0,
            list: &[],
        };
        let w = ring.word64(HEADER).load(Ordering::Acquire);
        let h = azos_abi::version::Header::from_word(w);
        if azos_abi::version::check(h, IO_RING_MAJOR, IO_RING_MIN_MINOR, IO_RING_MIN_SIZE).is_err() {
            return Err(RingError::Abi);
        }
        // The header says the layout holds `GEOMETRY`; the kernel wrote it before the header the load above acquired.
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
            cq_handles_off: w(11),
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
        (ring.cq_handles, ring.data, ring.data_len) = (geo.cq_handles_off as usize, at(geo.data_off), geo.data_len);
        Ok(ring)
    }
}

impl Ring<'_> {
    #[inline(always)]
    pub fn cap(&self) -> CapRef<'_, IoRing> {
        self.cap.as_ref()
    }

    #[inline(always)]
    fn word(&self, addr: usize) -> &AtomicU32 {
        // SAFETY: the ring page is mapped user RW while the handle lives, and every address used is a 4-aligned field inside the mapping (`Geometry::fits`).
        unsafe { &*(addr as *const AtomicU32) }
    }

    #[inline(always)]
    fn word64(&self, off: usize) -> &AtomicU64 {
        // SAFETY: as `word`; `HEADER` and `DEADLINE` are 8-aligned.
        unsafe { &*((self.va + off) as *const AtomicU64) }
    }

    /// Hold the next pass's entries to absolute `ns` nanoseconds on `ClockId::MONO` (0 = none). The kernel reads `DEADLINE` once per pass. Write it before the entries are published.
    /// The effect an `OP_CALL` causes is held to what is left of it, the entry itself is not refused for that. Any other entry may complete with `Deadline`.
    #[inline(always)]
    pub fn set_deadline(&self, ns: u64) {
        self.word64(DEADLINE).store(ns, Ordering::Release);
    }

    /// Queue an entry that does nothing and completes 0. Every builder returns `false` when the SQ is full of entries the kernel has not consumed, and writes nothing.
    #[inline(always)]
    pub fn nop(&self, tag: u64) -> bool {
        self.push(OP_NOP, 0, [0, 0, 0], 0, tag)
    }

    /// Completes 1 at absolute `deadline_ns` on the time counter, at once when that time has already passed.
    #[inline(always)]
    pub fn timer(&self, deadline_ns: u64, tag: u64) -> bool {
        self.push(OP_TIMER, 0, [deadline_ns as u32, (deadline_ns >> 32) as u32, 0], 0, tag)
    }

    /// Withdraw the parked entries (timer, notify wait, accept) whose tag is `target`. Each completes `Canceled`; this one completes with how many, `Busy` when the tag names only entries that cannot be withdrawn.
    #[inline(always)]
    pub fn cancel(&self, target: u64, tag: u64) -> bool {
        self.push(OP_CANCEL, 0, [target as u32, (target >> 32) as u32, 0], 0, tag)
    }

    /// Read `file` (needs `READ`) into `dst` at the place in the word at data offset `place` ([`Ring::put_place`]). Completes with the byte count.
    #[inline(always)]
    pub fn read(&self, file: CapRef<'_, File>, place: u16, dst: Buf, tag: u64) -> bool {
        self.push_file(OP_FILE_READ, file, place, dst, tag)
    }

    /// Queue a write of `src` to `file` (needs `WRITE`) at the place in the word at data offset `place`.
    #[inline(always)]
    pub fn write(&self, file: CapRef<'_, File>, place: u16, src: Buf, tag: u64) -> bool {
        self.push_file(OP_FILE_WRITE, file, place, src, tag)
    }

    /// Put the place of a file entry in the eight bytes at data offset `at`, a multiple of 8, and answer `at`. They are the
    /// entry's until it completes. `None`, and nothing is written, for bytes outside the buffer and for an offset past `OFFSET_MAX`.
    pub fn put_place(&self, at: u16, place: Place) -> Option<u16> {
        let word = place.word();
        if at % 8 != 0 || usize::from(at) + 8 > self.data_len() || place == Place::Cursor || Place::from_word(word) != Some(place) {
            return None;
        }
        // SAFETY: eight bytes inside the ring's mapped data buffer, checked above; volatile, because the kernel reads them.
        unsafe { core::ptr::write_volatile(self.data().add(usize::from(at)) as *mut [u8; 8], word.to_le_bytes()) };
        Some(at)
    }

    /// Receive from `socket` (needs `READ`) into `dst`, without waiting. Completes with the byte count, 0 when nothing is queued.
    #[inline(always)]
    pub fn recv<T: Receives>(&self, socket: CapRef<'_, T>, dst: Buf, tag: u64) -> bool {
        self.push_buf(OP_NET_RECV, socket.raw(), dst, tag)
    }

    /// Queue a send of `src` on `socket` (needs `WRITE`): completes queued.
    #[inline(always)]
    pub fn send<T: Sends>(&self, socket: CapRef<'_, T>, src: Buf, tag: u64) -> bool {
        self.push_buf(OP_NET_SEND, socket.raw(), src, tag)
    }

    /// Connect `socket` (needs `WRITE`) with the `azos_abi::net::ConnectReq` at data-buffer offset `off` (peer and deadline). Completes `0` when connected, or `TimedOut`.
    #[inline(always)]
    pub fn connect(&self, socket: CapRef<'_, Socket>, off: u32, tag: u64) -> bool {
        self.push_cap(OP_NET_CONNECT, 0, socket.raw(), [off, azos_abi::net::CONNECT_REQ_LEN as u32], 0, tag)
    }

    /// Accept on the listening `socket` (needs `READ`). The new handle is [`Cqe::accepted`]. N entries take N connections in one enter.
    #[inline(always)]
    pub fn accept<T: Accepts>(&self, socket: CapRef<'_, T>, tag: u64) -> bool {
        self.push_cap(OP_NET_ACCEPT, 0, socket.raw(), [0, 0], 0, tag)
    }

    /// Read (`write` false) or write `len` bytes (whole sectors) of the partition badge `badge` names (partition `n` is badge `n + 1`), at data offset `off`, from partition-relative `sector`.
    /// Needs `READ` (`WRITE`) on the endpoint. The window is the entry's until it completes, also after the caller stops waiting: [`Ring::cancel`] does not withdraw a block entry.
    #[inline(always)]
    pub fn block(&self, write: bool, badge: u32, off: u32, len: u32, sector: u64, tag: u64) -> bool {
        let op = if write { OP_BLOCK_WRITE } else { OP_BLOCK_READ };
        // The entry's `addr`, `reg` and `param3` spell the sector, low to high.
        self.push_wide(op, 0, [badge, off, len], sector, tag)
    }

    /// [`Ring::block`] on the partition the badge of `ep` names, for a ring whose list holds `ep` ([`restrict_to`]). Also `false` when it does not.
    #[inline(always)]
    pub fn block_on(&self, write: bool, ep: CapRef<'_, Endpoint>, off: u32, len: u32, sector: u64, tag: u64) -> bool {
        let (SQE_F_SLOT, index, _) = self.named(ep.raw()) else { return false };
        let op = if write { OP_BLOCK_WRITE } else { OP_BLOCK_READ };
        self.push_wide(op, SQE_F_SLOT, [index, off, len], sector, tag)
    }

    /// Reap `child` when it ends ([`Cqe::exit_note`]), at once if it has. One entry per child: a batch of them waits for all with one [`enter`], and each completes as its child ends.
    #[inline(always)]
    pub fn wait_child(&self, child: CapRef<'_, Domain, impl Has<Read>>, tag: u64) -> bool {
        self.push_cap(OP_DOMAIN_WAIT, 0, child.raw(), [0, 0], 0, tag)
    }

    /// Completes 1 at once when the `u32` at byte `off` of `shm` (needs `READ`) is not `seen`, else 0 when it no longer is.
    #[inline(always)]
    pub fn wait_word(&self, shm: CapRef<'_, Shm>, off: u32, seen: u32, tag: u64) -> bool {
        self.push_cap(OP_NOTIFY_WAIT, 0, shm.raw(), [off, seen], 0, tag)
    }

    /// Register `len` bytes at byte `off` of `shm` (mapped here, `READ | WRITE | MAP`) as buffer `slot`. Completes 0.
    #[inline(always)]
    pub fn register(&self, shm: CapRef<'_, Shm>, off: u32, len: u32, slot: u16, tag: u64) -> bool {
        self.push_cap(OP_BUF_REGISTER, 0, shm.raw(), [off, len], slot, tag)
    }

    #[inline(always)]
    pub fn unregister(&self, slot: u16, tag: u64) -> bool {
        self.push(OP_BUF_UNREGISTER, 0, [0, 0, 0], (slot as u32) << 16, tag)
    }

    /// Queue IDL `words` (header first) on kernel-hosted `ep`, in the window at data offset `window`, where [`Ring::reply`] reads the answer. Each call in flight needs its own window.
    /// Also `false` for no word, more than [`CALL_WORDS`], or a window that is misaligned or past the buffer.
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
            // SAFETY: inside the data buffer (checked above), 8-aligned (the page and its data offset are, and so is `window`); the kernel reads it only after the `sq_tail` store `push` makes.
            unsafe { core::ptr::write_volatile((win + i * 8) as *mut u64, *w) };
        }
        self.push_cap(OP_CALL, 0, ep.raw(), [window, words.len() as u32], 0, tag)
    }

    /// The window at `window` once [`Ring::call`] completed: the reply, status first, zeros past its last word.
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

    /// Ask for a kernel SQ poller (the topology must permit it). Once it completes 0, entries run without [`enter`].
    #[inline(always)]
    pub fn sqpoll_start(&self, tag: u64) -> bool {
        self.push(OP_SQPOLL_START, 0, [0, 0, 0], 0, tag)
    }

    /// `opcode`, `flags` (`SQE_F_*`), the three parameters, and the `addr`/`reg` word. For a row that tests what the kernel refuses. A program queues through the builders above.
    #[inline(always)]
    pub fn push_raw(&self, opcode: u16, flags: u16, p: [u32; 3], addr_reg: u32, tag: u64) -> bool {
        self.push(opcode, flags, p, addr_reg, tag)
    }

    #[inline(always)]
    fn push_file(&self, opcode: u16, file: CapRef<'_, File>, place: u16, buf: Buf, tag: u64) -> bool {
        let (flags, slot, off, len) = match buf {
            Buf::Data { off, len } => (0, 0, off, len),
            Buf::Fixed { slot, off, len } => (SQE_F_FIXED, slot, off, len),
        };
        let (listed, low, high) = self.named(file.raw());
        self.push_wide(opcode, flags | listed, [low, off, len], (high as u64) << 32 | (slot as u64) << 16 | u64::from(place), tag)
    }

    #[inline(always)]
    fn push_buf(&self, opcode: u16, cap: HandleWord, buf: Buf, tag: u64) -> bool {
        match buf {
            Buf::Data { off, len } => self.push_cap(opcode, 0, cap, [off, len], 0, tag),
            // The entry's `addr` (low half) is unused here; `reg` (high half) is the slot.
            Buf::Fixed { slot, off, len } => self.push_cap(opcode, SQE_F_FIXED, cap, [off, len], slot, tag),
        }
    }

    /// What an entry names `cap` by, as `(flag, param0, param3)`: its place in the ring's list, else its handle word ([`SqEntry::handle`]).
    #[inline(always)]
    fn named(&self, cap: HandleWord) -> (u16, u32, u32) {
        if let Some(i) = self.list.iter().position(|&w| w == cap) {
            return (SQE_F_SLOT, i as u32, 0);
        }
        let (low, high) = SqEntry::handle_halves(cap as u64);
        (0, low, high)
    }

    /// An entry that names a capability.
    #[inline(always)]
    fn push_cap(&self, opcode: u16, flags: u16, cap: HandleWord, p: [u32; 2], reg: u16, tag: u64) -> bool {
        let (listed, low, high) = self.named(cap);
        self.push_wide(opcode, flags | listed, [low, p[0], p[1]], (high as u64) << 32 | (reg as u64) << 16, tag)
    }

    #[inline(always)]
    fn push(&self, opcode: u16, flags: u16, p: [u32; 3], addr_reg: u32, tag: u64) -> bool {
        self.push_wide(opcode, flags, p, addr_reg as u64, tag)
    }

    #[inline(always)]
    fn push_wide(&self, opcode: u16, flags: u16, p: [u32; 3], addr_reg_param3: u64, tag: u64) -> bool {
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
            addr: addr_reg_param3 as u16,
            reg: (addr_reg_param3 >> 16) as u16,
            param3: (addr_reg_param3 >> 32) as u32,
            user_data: tag,
        };
        // SAFETY: an SQ slot of the ring page, 8-aligned (`Geometry::fits`); the kernel reads it only after the `sq_tail` store below publishes it.
        unsafe { core::ptr::write_volatile(e, entry) };
        sq_tail.store(tail.wrapping_add(1), Ordering::Release);
        true
    }

    /// SQ entries still free: the queue's entries minus those the kernel has not consumed.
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

    /// For a polled ring, after queueing: the poller has parked, so one [`enter`] must wake it.
    /// The fence orders the `sq_tail` store before the flag read, the mirror of the poller's own (set the flag, fence, re-read `sq_tail`), so an entry is never left with the poller asleep and no wake-up sent.
    #[inline(always)]
    pub fn needs_wakeup(&self) -> bool {
        core::sync::atomic::fence(Ordering::SeqCst);
        self.word(self.va + SQ_FLAGS).load(Ordering::SeqCst) & SQ_F_NEED_WAKEUP != 0
    }

    #[inline(always)]
    pub fn pop(&self) -> Option<Cqe> {
        let cq_head = self.word(self.cq_head);
        let head = cq_head.load(Ordering::Relaxed);
        let tail = self.word(self.cq_tail).load(Ordering::Acquire);
        if head == tail {
            return None;
        }
        let c = (self.cq + (head & self.cq_mask) as usize * CQ_ENTRY_SIZE) as *const CqEntry;
        // SAFETY: a CQ slot the kernel published before the `cq_tail` load, 8-aligned (`Geometry::fits`).
        let e = unsafe { core::ptr::read_volatile(c) };
        let tag = if cfg!(feature = "cqe-tag-mismatch-canary") { head as u64 } else { e.user_data };
        let handle = if e.flags & CQE_F_HANDLE != 0 {
            self.word64(self.cq_handles + (head & self.cq_mask) as usize * 8).load(Ordering::Relaxed)
        } else {
            0
        };
        cq_head.store(head.wrapping_add(1), Ordering::Release);
        Some(Cqe { tag, word: e.result, flags: e.flags, handle })
    }

    #[inline(always)]
    pub fn ready(&self) -> u32 {
        self.word(self.cq_tail).load(Ordering::Acquire).wrapping_sub(self.word(self.cq_head).load(Ordering::Relaxed))
    }

    /// The data buffer, where [`Buf::Data`] windows and call windows are.
    #[inline(always)]
    pub fn data(&self) -> *mut u8 {
        self.data as *mut u8
    }

    #[inline(always)]
    pub fn data_len(&self) -> usize {
        self.data_len as usize
    }

    /// Copy `bytes` to byte `off` of the data buffer. `false`, and nothing is copied, when they do not fit. While an entry over them is in flight the kernel may take any mix of old and new.
    pub fn fill(&mut self, off: usize, bytes: &[u8]) -> bool {
        let fits = self.holds(off, bytes.len());
        if fits {
            // SAFETY: inside the data buffer (`holds`), which is mapped user RW while the ring lives. `&mut self`: no other copy of this program runs.
            unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), self.data().add(off), bytes.len()) };
        }
        fits
    }

    /// Copy the data buffer from byte `off` on over `out`. `false`, and nothing is copied, when it ends before `out` does. What an entry reads there is whole once it completed.
    pub fn copy_out(&self, off: usize, out: &mut [u8]) -> bool {
        let fits = self.holds(off, out.len());
        if fits {
            // SAFETY: as in `fill`, which `&self` keeps out.
            unsafe { core::ptr::copy_nonoverlapping(self.data().add(off), out.as_mut_ptr(), out.len()) };
        }
        fits
    }

    fn holds(&self, off: usize, len: usize) -> bool {
        off.checked_add(len).is_some_and(|end| end <= self.data_len())
    }

    #[inline(always)]
    pub fn page(&self) -> *mut u8 {
        self.va as *mut u8
    }
}
